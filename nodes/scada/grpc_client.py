"""gRPC mTLS client with event queue and background flush."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import grpc
import grpc.aio

from config import settings
from logger import get_logger

log = get_logger(__name__)

try:
    from proto import honeypot_pb2, honeypot_pb2_grpc  # type: ignore
except ImportError as exc:
    raise ImportError("gRPC stubs missing — run `make gen-proto` first.") from exc


class GRPCClient:
    """mTLS gRPC channel to the central server."""

    def __init__(self) -> None:
        self._channel: Optional[grpc.aio.Channel] = None
        self._stub: Optional[honeypot_pb2_grpc.HoneypotServiceStub] = None

    async def connect(self) -> None:
        ca_cert = Path(settings.ca_cert_path).read_bytes()
        node_cert = Path(settings.node_cert_path).read_bytes()
        node_key = Path(settings.node_key_path).read_bytes()

        credentials = grpc.ssl_channel_credentials(
            root_certificates=ca_cert,
            private_key=node_key,
            certificate_chain=node_cert,
        )
        self._channel = grpc.aio.secure_channel(
            f"{settings.grpc_host}:{settings.grpc_port}",
            credentials,
        )
        self._stub = honeypot_pb2_grpc.HoneypotServiceStub(self._channel)
        log.info("gRPC channel opened", host=settings.grpc_host, port=settings.grpc_port)

    async def close(self) -> None:
        if self._channel:
            await self._channel.close()

    async def send_event(self, event: honeypot_pb2.Event) -> bool:
        try:
            resp = await self._stub.SendEvent(event, timeout=5)
            return resp.success
        except grpc.aio.AioRpcError as exc:
            log.warning("gRPC SendEvent failed", code=exc.code(), detail=exc.details())
            return False

    async def send_batch(self, events: list) -> tuple[int, int]:
        if not events:
            return 0, 0
        batch = honeypot_pb2.EventBatch(events=events)
        try:
            resp = await self._stub.SendBatch(batch, timeout=10)
            return resp.accepted, resp.rejected
        except grpc.aio.AioRpcError as exc:
            log.warning("gRPC SendBatch failed", code=exc.code(), detail=exc.details())
            return 0, len(events)


class EventQueue:
    """Buffer events and flush to server in batches."""

    def __init__(self, client: GRPCClient) -> None:
        self._client = client
        self._queue: asyncio.Queue = asyncio.Queue()
        self._flush_task: Optional[asyncio.Task] = None

    def start(self) -> None:
        self._flush_task = asyncio.create_task(self._flush_loop(), name="grpc-flush")

    async def stop(self) -> None:
        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass
        await self._drain()

    async def push(self, event: honeypot_pb2.Event, priority: bool = False) -> None:
        """Push an event. HIGH-priority events bypass the queue and send immediately."""
        if priority:
            ok = await self._client.send_event(event)
            if not ok:
                await self._queue.put(event)
        else:
            await self._queue.put(event)

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(settings.grpc_flush_interval)
            await self._drain()

    async def _drain(self) -> None:
        batch = []
        while not self._queue.empty() and len(batch) < settings.grpc_batch_size:
            batch.append(self._queue.get_nowait())
        if batch:
            accepted, rejected = await self._client.send_batch(batch)
            log.debug("Batch flushed", accepted=accepted, rejected=rejected)


def make_event(
    node_id: str,
    source_ip: str,
    source_port: int,
    destination_port: int,
    event_type: str,
    severity: str,
    tags: list[str],
    raw_payload: str = "",
    extra: str = "",
) -> honeypot_pb2.Event:
    return honeypot_pb2.Event(
        node_id=node_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        protocol="SCADA",
        source_ip=source_ip,
        source_port=source_port,
        destination_port=destination_port,
        event_type=event_type,
        raw_payload=raw_payload,
        severity=severity,
        tags=tags,
        extra=extra,
    )
