"""Async Modbus TCP server: pure asyncio, no third-party Modbus library.

Modbus TCP frame layout:
  MBAP header (6 bytes):
    transaction_id  : 2 bytes (big-endian uint16)
    protocol_id     : 2 bytes, always 0x0000
    length          : 2 bytes — byte count from unit_id to end of PDU
  PDU:
    unit_id         : 1 byte
    function_code   : 1 byte
    data            : variable
"""
from __future__ import annotations

import asyncio
import json
import random
import struct
from pathlib import Path
from typing import Optional

from classifier import (
    SCAN_REGISTER_THRESHOLD,
    classify_connection,
    classify_disconnect,
    classify_modbus_read,
    classify_modbus_scan,
    classify_modbus_write,
    classify_unknown_fc,
    is_read_fc,
    is_write_fc,
)
from config import settings
from logger import get_logger

log = get_logger(__name__)

# ── Modbus function codes ──────────────────────────────────────────────────
FC_READ_COILS              = 0x01
FC_READ_DISCRETE_INPUTS    = 0x02
FC_READ_HOLDING_REGISTERS  = 0x03
FC_READ_INPUT_REGISTERS    = 0x04
FC_WRITE_SINGLE_COIL       = 0x05
FC_WRITE_SINGLE_REGISTER   = 0x06
FC_WRITE_MULTIPLE_COILS    = 0x0F
FC_WRITE_MULTIPLE_REGISTERS = 0x10

# Exception response bit
EXCEPTION_BIT = 0x80

# Modbus exception codes
EXC_ILLEGAL_FUNCTION   = 0x01
EXC_ILLEGAL_DATA_ADDR  = 0x02
EXC_ILLEGAL_DATA_VALUE = 0x03

# Fake device identity
DEVICE_VENDOR   = "Siemens"
DEVICE_PRODUCT  = "SIMATIC S7-300"
DEVICE_FIRMWARE = "V3.2.6"

# ── Load PLC profile at import time ───────────────────────────────────────
_PROFILE_PATH = Path(__file__).parent / "data" / "modbus_profiles.json"
_PROFILE: dict = {}
if _PROFILE_PATH.exists():
    try:
        _PROFILE = json.loads(_PROFILE_PATH.read_text())
    except Exception:
        _PROFILE = {}

_HOLDING_REGS: dict[int, int] = {}
_COILS: dict[int, int] = {}

if _PROFILE:
    for addr_str, entry in _PROFILE.get("holding_registers", {}).items():
        _HOLDING_REGS[int(addr_str)] = entry.get("value", 0)
    for addr_str, entry in _PROFILE.get("coils", {}).items():
        _COILS[int(addr_str)] = entry.get("value", 0)


# ── Helpers ────────────────────────────────────────────────────────────────

def _get_holding_register(address: int) -> int:
    """Return a register value, using profile data or a realistic random fallback."""
    if address in _HOLDING_REGS:
        return _HOLDING_REGS[address]
    # Realistic-looking PLC register values for unmapped addresses
    return random.randint(1000, 3000)


def _get_coil(address: int) -> int:
    """Return a coil value (0 or 1)."""
    if address in _COILS:
        return _COILS[address]
    return random.randint(0, 1)


def _build_mbap(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Wrap a PDU in a Modbus TCP MBAP header."""
    length = 1 + len(pdu)  # unit_id (1) + PDU
    return struct.pack(">HHHB", transaction_id, 0, length, unit_id) + pdu


def _exception_pdu(function_code: int, exception_code: int) -> bytes:
    return bytes([function_code | EXCEPTION_BIT, exception_code])


def _read_bits_pdu(function_code: int, start: int, quantity: int, bit_getter) -> bytes:
    """Build a response PDU for coil/discrete-input read requests."""
    byte_count = (quantity + 7) // 8
    data = bytearray(byte_count)
    for i in range(quantity):
        bit = bit_getter(start + i) & 0x01
        if bit:
            data[i // 8] |= (1 << (i % 8))
    return bytes([function_code, byte_count]) + bytes(data)


def _read_registers_pdu(function_code: int, start: int, quantity: int, reg_getter) -> bytes:
    """Build a response PDU for register read requests."""
    byte_count = quantity * 2
    data = bytearray()
    for i in range(quantity):
        val = reg_getter(start + i) & 0xFFFF
        data += struct.pack(">H", val)
    return bytes([function_code, byte_count]) + bytes(data)


# ── Modbus PDU handler ─────────────────────────────────────────────────────

def handle_pdu(unit_id: int, pdu: bytes) -> tuple[bytes, Optional[str], Optional[int], Optional[int]]:
    """
    Parse a Modbus PDU and return (response_pdu, event_type, start_addr, quantity_or_value).

    event_type is one of: MODBUS_READ, MODBUS_WRITE, MODBUS_UNKNOWN_FC, or None.
    """
    if not pdu:
        return _exception_pdu(0, EXC_ILLEGAL_FUNCTION), "MODBUS_UNKNOWN_FC", None, None

    fc = pdu[0]

    # ── Read Coils (0x01) ──────────────────────────────────────────────────
    if fc == FC_READ_COILS:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_READ", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        resp = _read_bits_pdu(fc, start, qty, _get_coil)
        return resp, "MODBUS_READ", start, qty

    # ── Read Discrete Inputs (0x02) ────────────────────────────────────────
    elif fc == FC_READ_DISCRETE_INPUTS:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_READ", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        resp = _read_bits_pdu(fc, start, qty, lambda a: random.randint(0, 1))
        return resp, "MODBUS_READ", start, qty

    # ── Read Holding Registers (0x03) ──────────────────────────────────────
    elif fc == FC_READ_HOLDING_REGISTERS:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_READ", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        resp = _read_registers_pdu(fc, start, qty, _get_holding_register)
        return resp, "MODBUS_READ", start, qty

    # ── Read Input Registers (0x04) ────────────────────────────────────────
    elif fc == FC_READ_INPUT_REGISTERS:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_READ", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        resp = _read_registers_pdu(fc, start, qty, lambda a: random.randint(800, 1500))
        return resp, "MODBUS_READ", start, qty

    # ── Write Single Coil (0x05) ───────────────────────────────────────────
    elif fc == FC_WRITE_SINGLE_COIL:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_WRITE", None, None
        addr, value = struct.unpack(">HH", pdu[1:5])
        # Echo back the request (standard Modbus response for write single coil)
        resp = pdu[:5]
        return resp, "MODBUS_WRITE", addr, value

    # ── Write Single Register (0x06) ───────────────────────────────────────
    elif fc == FC_WRITE_SINGLE_REGISTER:
        if len(pdu) < 5:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_WRITE", None, None
        addr, value = struct.unpack(">HH", pdu[1:5])
        resp = pdu[:5]
        return resp, "MODBUS_WRITE", addr, value

    # ── Write Multiple Coils (0x0F) ────────────────────────────────────────
    elif fc == FC_WRITE_MULTIPLE_COILS:
        if len(pdu) < 6:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_WRITE", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        # Response: FC + start_addr + quantity
        resp = bytes([fc]) + struct.pack(">HH", start, qty)
        return resp, "MODBUS_WRITE", start, qty

    # ── Write Multiple Registers (0x10) ────────────────────────────────────
    elif fc == FC_WRITE_MULTIPLE_REGISTERS:
        if len(pdu) < 6:
            return _exception_pdu(fc, EXC_ILLEGAL_DATA_VALUE), "MODBUS_WRITE", None, None
        start, qty = struct.unpack(">HH", pdu[1:5])
        resp = bytes([fc]) + struct.pack(">HH", start, qty)
        return resp, "MODBUS_WRITE", start, qty

    # ── Unknown function code ──────────────────────────────────────────────
    else:
        return _exception_pdu(fc, EXC_ILLEGAL_FUNCTION), "MODBUS_UNKNOWN_FC", None, None


# ── Session ────────────────────────────────────────────────────────────────

class ModbusSession:
    """Handle a single Modbus TCP client connection."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        event_queue,   # EventQueue — injected to avoid circular imports
        node_id: str,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._eq = event_queue
        self._node_id = node_id
        self._peer_ip, self._peer_port = writer.get_extra_info("peername")[:2]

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
        await self._emit_connect()
        try:
            while True:
                await self._handle_request()
        finally:
            await self._emit_disconnect()

    async def _handle_request(self) -> None:
        # Read MBAP header: 6 bytes
        header = await self._reader.readexactly(6)
        transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", header)

        # length includes unit_id (1 byte), so PDU length = length - 1
        pdu_length = length - 1
        if pdu_length < 1:
            return

        pdu = await self._reader.readexactly(pdu_length)
        fc = pdu[0] if pdu else 0

        response_pdu, event_type, start_addr, qty_or_val = handle_pdu(unit_id, pdu)

        # Build and send Modbus TCP response
        response = _build_mbap(transaction_id, unit_id, response_pdu)
        try:
            self._writer.write(response)
            await self._writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            raise asyncio.IncompleteReadError(b"", None)

        if event_type:
            await self._emit_modbus_event(event_type, fc, unit_id, start_addr, qty_or_val)

    async def _close(self) -> None:
        try:
            self._writer.close()
            await self._writer.wait_closed()
        except Exception:
            pass

    # ── Event emitters ────────────────────────────────────────────────────

    async def _emit_connect(self) -> None:
        from grpc_client import make_event
        severity, tags = classify_connection()
        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.modbus_port,
            event_type="CONNECT",
            severity=severity,
            tags=tags,
            extra=json.dumps({
                "vendor": DEVICE_VENDOR,
                "product": DEVICE_PRODUCT,
                "firmware": DEVICE_FIRMWARE,
            }),
        )
        await self._eq.push(event)
        log.info("Modbus connection", ip=self._peer_ip, port=self._peer_port)

    async def _emit_disconnect(self) -> None:
        from grpc_client import make_event
        severity, tags = classify_disconnect()
        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.modbus_port,
            event_type="DISCONNECT",
            severity=severity,
            tags=tags,
        )
        await self._eq.push(event)
        log.info("Modbus disconnection", ip=self._peer_ip)

    async def _emit_modbus_event(
        self,
        event_type: str,
        function_code: int,
        unit_id: int,
        start_addr: Optional[int],
        qty_or_val: Optional[int],
    ) -> None:
        from grpc_client import make_event

        payload = json.dumps({
            "unit_id": unit_id,
            "function_code": hex(function_code),
            "start_address": start_addr,
            "quantity_or_value": qty_or_val,
            "vendor": DEVICE_VENDOR,
            "product": DEVICE_PRODUCT,
            "firmware": DEVICE_FIRMWARE,
        })

        # Determine severity/tags based on actual event type
        if event_type == "MODBUS_WRITE":
            severity, tags = classify_modbus_write(function_code)
            priority = True
        elif event_type == "MODBUS_UNKNOWN_FC":
            severity, tags = classify_unknown_fc(function_code)
            priority = False
        elif event_type == "MODBUS_READ":
            qty = qty_or_val or 0
            if qty > SCAN_REGISTER_THRESHOLD:
                event_type = "MODBUS_SCAN"
                severity, tags = classify_modbus_scan(qty)
            else:
                severity, tags = classify_modbus_read(function_code, qty)
            priority = False
        else:
            severity, tags = "LOW", ["scada", "modbus", "ics"]
            priority = False

        event = make_event(
            node_id=self._node_id,
            source_ip=self._peer_ip,
            source_port=self._peer_port,
            destination_port=settings.modbus_port,
            event_type=event_type,
            severity=severity,
            tags=tags,
            raw_payload=payload,
        )
        await self._eq.push(event, priority=priority)
        log.info(
            "Modbus request",
            ip=self._peer_ip,
            fc=hex(function_code),
            event_type=event_type,
            severity=severity,
            start_addr=start_addr,
            qty_or_val=qty_or_val,
        )


# ── Server ─────────────────────────────────────────────────────────────────

_active_connections: int = 0


async def start_server(event_queue, node_id: str) -> asyncio.Server:
    """Start the async Modbus TCP server."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        global _active_connections
        if _active_connections >= settings.max_connections:
            writer.close()
            return
        _active_connections += 1
        try:
            session = ModbusSession(reader, writer, event_queue, node_id)
            await session.run()
        finally:
            _active_connections -= 1

    server = await asyncio.start_server(
        handle,
        host=settings.listen_host,
        port=settings.modbus_port,
    )
    log.info(
        "Modbus TCP honeypot listening",
        host=settings.listen_host,
        port=settings.modbus_port,
        device=f"{DEVICE_VENDOR} {DEVICE_PRODUCT}",
        firmware=DEVICE_FIRMWARE,
    )
    return server
