"""Async Telnet server: IAC negotiation, session state machine, event emission."""
from __future__ import annotations

import asyncio
import json
import random
from enum import Enum, auto
from typing import Optional

from classifier import classify_auth, classify_command, classify_connection, is_weak_cred
from config import settings
from fake_shell import FakeShell, get_persona
from logger import get_logger

log = get_logger(__name__)

# ── Telnet protocol constants ──────────────────────────────────────────────
IAC  = 0xFF
DONT = 0xFE
DO   = 0xFD
WONT = 0xFC
WILL = 0xFB
SB   = 0xFA
SE   = 0xF0

OPT_ECHO  = 0x01
OPT_SGA   = 0x03  # Suppress Go Ahead
OPT_TTYPE = 0x18
OPT_NAWS  = 0x1F

CRLF = b"\r\n"


class SessionState(Enum):
    NEGOTIATING = auto()
    LOGIN        = auto()
    PASSWORD     = auto()
    SHELL        = auto()
    CLOSED       = auto()


class TelnetSession:
    """Handle a single client connection."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        event_queue,        # EventQueue — injected to avoid circular imports
        node_id: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._eq = event_queue
        self._node_id = node_id
        self._persona = get_persona(settings.persona)
        self._shell = FakeShell(self._persona)
        self._state = SessionState.NEGOTIATING
        self._peer_ip, self._peer_port = writer.get_extra_info("peername")[:2]
        self._username: str = ""
        self._auth_attempts: int = 0
        self._echo_suppressed = False

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    async def run(self) -> None:
        try:
            async with asyncio.timeout(settings.session_timeout):
                await self._run_session()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as exc:
            log.debug("Session error", ip=self._peer_ip, error=str(exc))
        finally:
            await self._close()

    async def _run_session(self) -> None:
        await self._emit_connection()
        await self._negotiate_iac()
        await self._send(self._persona.banner.encode())
        await asyncio.sleep(random.uniform(0.05, 0.2))

        while self._state not in (SessionState.CLOSED,):
            if self._state == SessionState.LOGIN:
                await self._handle_login()
            elif self._state == SessionState.PASSWORD:
                await self._handle_password()
            elif self._state == SessionState.SHELL:
                await self._handle_shell()
            else:
                break

    # ------------------------------------------------------------------
    # IAC negotiation
    # ------------------------------------------------------------------

    async def _negotiate_iac(self) -> None:
        """Send initial options, consume client IAC responses within timeout."""
        # Tell client: we WILL echo, we WILL suppress GA, DO suppress GA
        await self._send(bytes([IAC, WILL, OPT_ECHO]))
        await self._send(bytes([IAC, WILL, OPT_SGA]))
        await self._send(bytes([IAC, DO,   OPT_SGA]))

        try:
            async with asyncio.timeout(settings.iac_timeout):
                # Drain any IAC responses the client sends
                while True:
                    byte = await self._reader.read(1)
                    if not byte:
                        break
                    if byte[0] != IAC:
                        # Non-IAC byte — put it back by unshifting is not possible;
                        # store it as pre-buffer
                        self._pre_buf = byte
                        break
                    # Read command + option
                    cmd = (await self._reader.read(1))[0]
                    if cmd in (WILL, WONT, DO, DONT):
                        await self._reader.read(1)  # option byte
                    elif cmd == SB:
                        # Read until IAC SE
                        while True:
                            b = (await self._reader.read(1))[0]
                            if b == IAC:
                                b2 = (await self._reader.read(1))[0]
                                if b2 == SE:
                                    break
        except asyncio.TimeoutError:
            pass

        self._state = SessionState.LOGIN
        self._pre_buf: bytes = getattr(self, "_pre_buf", b"")

    # ------------------------------------------------------------------
    # Login phase
    # ------------------------------------------------------------------

    async def _handle_login(self) -> None:
        await self._send(self._persona.login_prompt.encode())
        try:
            async with asyncio.timeout(settings.auth_timeout):
                line = await self._readline()
        except asyncio.TimeoutError:
            self._state = SessionState.CLOSED
            return

        self._username = line.strip()
        self._state = SessionState.PASSWORD

    # ------------------------------------------------------------------
    # Password phase
    # ------------------------------------------------------------------

    async def _handle_password(self) -> None:
        # Suppress echo for password
        await self._send(bytes([IAC, WONT, OPT_ECHO]))
        await self._send(self._persona.password_prompt.encode())

        try:
            async with asyncio.timeout(settings.auth_timeout):
                password = await self._readline()
        except asyncio.TimeoutError:
            self._state = SessionState.CLOSED
            return
        finally:
            # Restore echo
            await self._send(bytes([IAC, WILL, OPT_ECHO]))

        password = password.strip()
        self._auth_attempts += 1

        severity, tags = classify_auth(self._username, password)
        await self._emit_auth(self._username, password, severity, tags)

        await asyncio.sleep(random.uniform(0.3, 0.8))  # realistic login delay

        if settings.accept_weak_creds and is_weak_cred(self._username, password):
            await self._send(self._persona.motd.encode())
            self._state = SessionState.SHELL
        else:
            await self._send(b"\r\nLogin incorrect\r\n")
            if self._auth_attempts >= settings.max_auth_attempts:
                await asyncio.sleep(1)
                self._state = SessionState.CLOSED
            else:
                self._state = SessionState.LOGIN

    # ------------------------------------------------------------------
    # Shell phase
    # ------------------------------------------------------------------

    async def _handle_shell(self) -> None:
        await self._send(self._persona.shell_prompt.encode())

        try:
            async with asyncio.timeout(settings.read_timeout):
                cmd = await self._readline()
        except asyncio.TimeoutError:
            self._state = SessionState.CLOSED
            return

        cmd = cmd.strip()
        if not cmd:
            return  # Stay in shell, re-show prompt

        # Classify and emit
        severity, tags = classify_command(cmd)
        await self._emit_command(cmd, severity, tags)

        # Get response from fake shell
        response = self._shell.respond(cmd)

        if response == FakeShell.SENTINEL_EXIT:
            await self._send(b"\r\n")
            self._state = SessionState.CLOSED
            return

        if response:
            await self._send(response.encode())

        # On exploit detection + configured to disconnect
        if severity == "CRITICAL" and settings.disconnect_on_exploit:
            await asyncio.sleep(random.uniform(0.5, 2.0))
            self._state = SessionState.CLOSED

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _readline(self) -> str:
        """Read a line from the client, handling backspace and bare CR/LF."""
        buf = bytearray()
        if self._pre_buf:
            buf.extend(self._pre_buf)
            self._pre_buf = b""

        while True:
            chunk = await self._reader.read(1)
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(buf), None)
            b = chunk[0]

            if b == IAC:
                # Skip IAC sequences inline
                cmd_b = (await self._reader.read(1))[0]
                if cmd_b in (WILL, WONT, DO, DONT):
                    await self._reader.read(1)
                continue

            if b in (0x0D, 0x0A):  # CR or LF → end of line
                # Consume paired CR/LF
                try:
                    peek = await asyncio.wait_for(self._reader.read(1), timeout=0.05)
                    if peek and peek[0] not in (0x0D, 0x0A):
                        self._pre_buf = peek
                except asyncio.TimeoutError:
                    pass
                break

            if b == 0x7F or b == 0x08:  # Backspace / DEL
                if buf:
                    buf.pop()
                continue

            if b == 0x00:  # Null — skip
                continue

            buf.append(b)

        return buf.decode("utf-8", errors="replace")

    async def _send(self, data: bytes) -> None:
        try:
            self._writer.write(data)
            await self._writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            self._state = SessionState.CLOSED

    async def _close(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Event emitters
    # ------------------------------------------------------------------

    async def _emit_connection(self) -> None:
        from grpc_client import make_event
        severity, tags = classify_connection()
        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.telnet_port,
            event_type="CONNECTION",
            severity=severity,
            tags=tags,
        )
        await self._eq.push(event)
        log.info("Connection", ip=self._peer_ip, port=self._peer_port)

    async def _emit_auth(self, username: str, password: str, severity: str, tags: list) -> None:
        from grpc_client import make_event
        payload = json.dumps({"username": username, "password": password})
        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.telnet_port,
            event_type="AUTH_ATTEMPT",
            severity=severity,
            tags=tags,
            raw_payload=payload,
        )
        await self._eq.push(event)
        log.info("Auth attempt", ip=self._peer_ip, username=username, severity=severity)

    async def _emit_command(self, cmd: str, severity: str, tags: list) -> None:
        from grpc_client import make_event
        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.telnet_port,
            event_type="PAYLOAD",
            severity=severity,
            tags=tags,
            raw_payload=cmd,
        )
        is_critical = severity == "CRITICAL"
        await self._eq.push(event, priority=is_critical)
        log.info("Command", ip=self._peer_ip, cmd=cmd[:80], severity=severity)


# ------------------------------------------------------------------
# Server
# ------------------------------------------------------------------

_active_connections: int = 0


async def start_server(event_queue, node_id: str) -> asyncio.Server:
    """Start the async Telnet TCP server."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        global _active_connections
        if _active_connections >= settings.max_connections:
            writer.close()
            return
        _active_connections += 1
        try:
            session = TelnetSession(reader, writer, event_queue, node_id)
            await session.run()
        finally:
            _active_connections -= 1

    server = await asyncio.start_server(
        handle,
        host=settings.telnet_host,
        port=settings.telnet_port,
    )
    log.info(
        "Telnet honeypot listening",
        host=settings.telnet_host,
        port=settings.telnet_port,
        persona=settings.persona,
    )
    return server
