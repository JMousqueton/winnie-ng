"""Telnet honeypot node entry point.

Runs three concurrent async tasks in a single event loop:
  1. Registrar     — one-shot startup, obtains mTLS cert from central server
  2. EventQueue    — background flush loop to gRPC
  3. Telnet server — accepts connections forever
"""
from __future__ import annotations

import asyncio
import signal

from config import settings
from logger import configure_logging, get_logger
from registrar import register

configure_logging()
log = get_logger(__name__)


async def main() -> None:
    # ── 1. Register with central server ────────────────────────────────────
    log.info("Starting Telnet honeypot node", name=settings.node_name)
    await register()

    # ── 2. Connect gRPC client and start event queue ───────────────────────
    from grpc_client import EventQueue, GRPCClient
    client = GRPCClient()
    await client.connect()
    eq = EventQueue(client)
    eq.start()

    # Resolve node_id from the registered node name (best-effort)
    node_id = settings.node_name  # server matches CN → node name

    # ── 3. Start Telnet server ─────────────────────────────────────────────
    from server import start_server
    telnet_server = await start_server(eq, node_id)

    # ── 4. Wait for shutdown signal ────────────────────────────────────────
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _handle_sig(*_):
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, _handle_sig)

    log.info("Node running — press Ctrl-C to stop")
    await stop_event.wait()

    # ── 5. Graceful shutdown ───────────────────────────────────────────────
    log.info("Shutting down")
    telnet_server.close()
    await telnet_server.wait_closed()
    await eq.stop()
    await client.close()
    log.info("Shutdown complete")


if __name__ == "__main__":
    asyncio.run(main())
