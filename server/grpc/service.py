"""Async gRPC servicer for HoneypotService.

Enforces mTLS, validates CN against node registry, geo-enriches events,
and writes to the DB with per-node token-bucket rate limiting.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

import grpc
from sqlalchemy import select, update

from server.logger import get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Lazy imports for generated stubs (created by `make gen-proto`)
# ---------------------------------------------------------------------------
try:
    from server.grpc import honeypot_pb2, honeypot_pb2_grpc  # type: ignore
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "gRPC stubs not found. Run `make gen-proto` first."
    ) from exc

# ---------------------------------------------------------------------------
# Valid enum values for fast validation
# ---------------------------------------------------------------------------
VALID_PROTOCOLS = {"SSH", "HTTP", "FTP", "DNS", "SMTP", "TELNET", "RDP", "CUSTOM"}
VALID_EVENT_TYPES = {"CONNECTION", "AUTH_ATTEMPT", "PAYLOAD", "SCAN", "EXPLOIT"}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

# Max events per batch call
MAX_BATCH_SIZE = 500

# ---------------------------------------------------------------------------
# Token-bucket rate limiter (in-memory, per node)
# ---------------------------------------------------------------------------


class TokenBucket:
    """Simple token bucket: 1000 events/minute per node."""

    RATE = 1000 / 60  # tokens per second
    CAPACITY = 1000

    def __init__(self) -> None:
        self._tokens: float = self.CAPACITY
        self._last_refill: float = time.monotonic()

    def consume(self, count: int = 1) -> bool:
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self.CAPACITY, self._tokens + elapsed * self.RATE)
        self._last_refill = now
        if self._tokens >= count:
            self._tokens -= count
            return True
        return False


class RateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, TokenBucket] = {}

    def check(self, node_id: str, count: int = 1) -> bool:
        if node_id not in self._buckets:
            self._buckets[node_id] = TokenBucket()
        return self._buckets[node_id].consume(count)


_rate_limiter = RateLimiter()


# ---------------------------------------------------------------------------
# Geo enrichment
# ---------------------------------------------------------------------------


def _is_public_ip(ip: str) -> bool:
    """Return True only if ip is a routable public address."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
        return (
            not addr.is_private
            and not addr.is_loopback
            and not addr.is_link_local
            and not addr.is_multicast
            and not addr.is_reserved
            and not addr.is_unspecified
        )
    except ValueError:
        return False


async def _geo_enrich(source_ip: str) -> Optional[dict]:
    """Fetch geo info from ip-api.com. Best-effort, 2 s timeout.

    Only called for public routable IPs — private/loopback addresses are
    skipped to avoid leaking internal topology to the external API.
    """
    if not _is_public_ip(source_ip):
        return None

    from server.config import settings

    try:
        import httpx

        url = f"{settings.geo_api_url}/{source_ip}"
        async with httpx.AsyncClient(timeout=settings.geo_timeout_seconds) as client:
            resp = await client.get(url)
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country"),
                    "country_code": data.get("countryCode"),
                    "city": data.get("city"),
                    "asn": data.get("as"),
                    "isp": data.get("isp"),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                }
    except Exception as exc:
        log.debug("Geo enrichment failed", ip=source_ip, error=str(exc))
    return None


# ---------------------------------------------------------------------------
# Servicer
# ---------------------------------------------------------------------------


class HoneypotServicer(honeypot_pb2_grpc.HoneypotServiceServicer):
    """Async gRPC servicer implementing HoneypotService."""

    def __init__(self, ca, session_factory) -> None:
        self._ca = ca
        self._session_factory = session_factory

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    async def _authenticate(self, context: grpc.aio.ServicerContext) -> Optional[str]:
        """Extract + verify client cert. Returns CN or aborts with UNAUTHENTICATED."""
        from server.db.models import Node, NodeStatusEnum

        # Extract peer cert from gRPC context
        peer_cert = None
        try:
            auth_context = dict(context.auth_context())
            certs = auth_context.get("x509_pem_cert", [])
            if certs:
                raw = certs[0]
                peer_cert = raw.decode() if isinstance(raw, bytes) else raw
        except Exception as exc:
            log.warning("Failed to extract peer cert", error=str(exc))

        if not peer_cert:
            await context.abort(
                grpc.StatusCode.UNAUTHENTICATED, "Client certificate required"
            )
            return None

        # Validate cert
        try:
            subject = self._ca.verify_client_cert(peer_cert)
        except ValueError as exc:
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, str(exc))
            return None

        cn = subject["common_name"]

        # Check node registry
        async with self._session_factory() as session:
            result = await session.execute(
                select(Node).where(Node.name == cn, Node.status == NodeStatusEnum.ACTIVE)
            )
            node = result.scalar_one_or_none()

        if node is None:
            await context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                f"Node '{cn}' not found or not ACTIVE",
            )
            return None

        return cn

    async def _update_last_seen(self, node_name: str) -> None:
        async with self._session_factory() as session:
            await session.execute(
                update(Node)  # type: ignore[call-arg]
                .where(Node.name == node_name)
                .values(last_seen_at=datetime.now(timezone.utc))
            )
            await session.commit()

    def _validate_event(self, event) -> list[str]:
        """Return list of validation error strings (empty = OK)."""
        import ipaddress

        errors: list[str] = []
        if not event.node_id:
            errors.append("node_id is required")
        if event.protocol.upper() not in VALID_PROTOCOLS:
            errors.append(f"invalid protocol: {event.protocol!r}")
        if event.event_type.upper() not in VALID_EVENT_TYPES:
            errors.append(f"invalid event_type: {event.event_type!r}")
        if event.severity.upper() not in VALID_SEVERITIES:
            errors.append(f"invalid severity: {event.severity!r}")
        try:
            if event.timestamp:
                datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        except ValueError:
            errors.append(f"unparseable timestamp: {event.timestamp!r}")
        try:
            ipaddress.ip_address(event.source_ip)
        except ValueError:
            errors.append(f"invalid source_ip: {event.source_ip!r}")
        return errors

    async def _persist_events(self, events: list, node_name: str) -> tuple[int, int]:
        """Geo-enrich and bulk-insert events. Returns (accepted, rejected)."""
        from server.db.models import Event, Node
        from sqlalchemy import select

        async with self._session_factory() as session:
            # Fetch node id
            result = await session.execute(select(Node).where(Node.name == node_name))
            node = result.scalar_one_or_none()
            if node is None:
                return 0, len(events)

            accepted = 0
            rejected = 0
            db_events = []

            for ev in events:
                errors = self._validate_event(ev)
                if errors:
                    log.warning("Event rejected", errors=errors)
                    rejected += 1
                    continue

                try:
                    ts = datetime.fromisoformat(
                        ev.timestamp.replace("Z", "+00:00")
                    ) if ev.timestamp else datetime.now(timezone.utc)
                except ValueError:
                    ts = datetime.now(timezone.utc)

                geo = None
                try:
                    geo = await asyncio.wait_for(
                        _geo_enrich(ev.source_ip),
                        timeout=2.0,
                    )
                except asyncio.TimeoutError:
                    pass

                db_events.append(Event(
                    id=str(uuid.uuid4()),
                    node_id=node.id,
                    timestamp=ts,
                    protocol=ev.protocol.upper(),
                    source_ip=ev.source_ip,
                    source_port=ev.source_port,
                    destination_port=ev.destination_port,
                    event_type=ev.event_type.upper(),
                    raw_payload=ev.raw_payload or None,
                    severity=ev.severity.upper(),
                    tags=list(ev.tags) if ev.tags else [],
                    geo=geo,
                    extra=ev.extra or None,
                ))
                accepted += 1

            session.add_all(db_events)
            await session.commit()

        return accepted, rejected

    # ------------------------------------------------------------------
    # RPC implementations
    # ------------------------------------------------------------------

    async def SendEvent(self, request, context: grpc.aio.ServicerContext):
        node_name = await self._authenticate(context)
        if node_name is None:
            return honeypot_pb2.IngestResponse(success=False, rejected=1)

        if not _rate_limiter.check(node_name, 1):
            await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "Rate limit exceeded")
            return honeypot_pb2.IngestResponse(success=False, rejected=1)

        await self._update_last_seen(node_name)
        accepted, rejected = await self._persist_events([request], node_name)

        return honeypot_pb2.IngestResponse(
            success=rejected == 0,
            accepted=accepted,
            rejected=rejected,
        )

    async def SendBatch(self, request, context: grpc.aio.ServicerContext):
        node_name = await self._authenticate(context)
        if node_name is None:
            return honeypot_pb2.IngestResponse(success=False, rejected=len(request.events))

        events = list(request.events)
        overflow = 0
        if len(events) > MAX_BATCH_SIZE:
            overflow = len(events) - MAX_BATCH_SIZE
            events = events[:MAX_BATCH_SIZE]

        if not _rate_limiter.check(node_name, len(events)):
            await context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "Rate limit exceeded")
            return honeypot_pb2.IngestResponse(success=False, rejected=len(request.events))

        await self._update_last_seen(node_name)
        accepted, rejected = await self._persist_events(events, node_name)
        rejected += overflow

        msg = ""
        if overflow:
            msg = f"Batch truncated: {overflow} events exceeded 500-event limit"

        return honeypot_pb2.IngestResponse(
            success=rejected == 0,
            accepted=accepted,
            rejected=rejected,
            message=msg,
        )


# Need to import Node here for _authenticate
from server.db.models import Node  # noqa: E402
