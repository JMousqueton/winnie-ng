"""Event query, filtering, pagination, and aggregated stats."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import distinct, func, select, and_
from sqlalchemy.ext.asyncio import AsyncSession

from server.db.models import Event, EventTypeEnum, Node, ProtocolEnum, SeverityEnum
from server.db.session import get_session
from server.logger import get_logger

log = get_logger(__name__)
router = APIRouter()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class EventResponse(BaseModel):
    id: str
    node_id: str
    timestamp: Optional[str]
    protocol: str
    source_ip: str
    source_port: int
    destination_port: int
    event_type: str
    raw_payload: Optional[str]
    severity: str
    tags: list[str]
    geo: Optional[dict]
    extra: Optional[dict]

    class Config:
        from_attributes = True


class PaginatedEvents(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[EventResponse]


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("", response_model=PaginatedEvents)
async def list_events(
    node_id: Optional[str] = None,
    protocol: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    date_from: Optional[str] = Query(default=None, description="ISO-8601 datetime"),
    date_to: Optional[str] = Query(default=None, description="ISO-8601 datetime"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
):
    """Paginated event list with optional filters."""
    filters = []
    if node_id:
        filters.append(Event.node_id == node_id)
    if protocol:
        filters.append(Event.protocol == protocol.upper())
    if event_type:
        filters.append(Event.event_type == event_type.upper())
    if severity:
        filters.append(Event.severity == severity.upper())
    if source_ip:
        filters.append(Event.source_ip == source_ip)
    if date_from:
        try:
            dt = datetime.fromisoformat(date_from.replace("Z", "+00:00")).replace(tzinfo=None)
            filters.append(Event.timestamp >= dt)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from — expected ISO 8601")
    if date_to:
        try:
            dt = datetime.fromisoformat(date_to.replace("Z", "+00:00")).replace(tzinfo=None)
            filters.append(Event.timestamp <= dt)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to — expected ISO 8601")

    where = and_(*filters) if filters else True

    total_result = await session.execute(select(func.count()).select_from(Event).where(where))
    total = total_result.scalar() or 0

    offset = (page - 1) * page_size
    result = await session.execute(
        select(Event)
        .where(where)
        .order_by(Event.timestamp.desc())
        .offset(offset)
        .limit(page_size)
    )
    events = result.scalars().all()

    return PaginatedEvents(
        total=total,
        page=page,
        page_size=page_size,
        items=[_event_to_response(e) for e in events],
    )


@router.get("/stats", response_model=dict)
async def get_stats(
    period: str = Query(default="24h", description="24h | 7d | 30d"),
    session: AsyncSession = Depends(get_session),
):
    """Aggregated stats: counts by dimension, top source IPs, hourly timeline."""
    from datetime import timedelta

    period_map = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
    if period not in period_map:
        raise HTTPException(status_code=400, detail="period must be 24h, 7d, or 30d")
    since = (datetime.now(timezone.utc) - period_map[period]).replace(tzinfo=None)
    since_filter = Event.timestamp >= since

    # Counts by protocol
    proto_result = await session.execute(
        select(Event.protocol, func.count().label("cnt"))
        .where(since_filter)
        .group_by(Event.protocol)
    )
    by_protocol = {row.protocol: row.cnt for row in proto_result}

    # Counts by severity
    sev_result = await session.execute(
        select(Event.severity, func.count().label("cnt"))
        .where(since_filter)
        .group_by(Event.severity)
    )
    by_severity = {row.severity: row.cnt for row in sev_result}

    # Counts by event_type
    type_result = await session.execute(
        select(Event.event_type, func.count().label("cnt"))
        .where(since_filter)
        .group_by(Event.event_type)
    )
    by_event_type = {row.event_type: row.cnt for row in type_result}

    # Top 10 source IPs
    top_ip_result = await session.execute(
        select(Event.source_ip, func.count().label("cnt"))
        .where(since_filter)
        .group_by(Event.source_ip)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_ips = [{"ip": row.source_ip, "count": row.cnt} for row in top_ip_result]

    # Unique attacking IPs
    uniq_result = await session.execute(
        select(func.count(distinct(Event.source_ip))).where(since_filter)
    )
    unique_ips = uniq_result.scalar() or 0

    # Critical events count
    crit_result = await session.execute(
        select(func.count()).where(since_filter, Event.severity == "CRITICAL")
    )
    critical_count = crit_result.scalar() or 0

    # Total today
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).replace(tzinfo=None)
    today_result = await session.execute(
        select(func.count()).where(Event.timestamp >= today_start)
    )
    events_today = today_result.scalar() or 0

    # Active nodes
    active_nodes_result = await session.execute(
        select(func.count()).select_from(Node).where(Node.status == "ACTIVE")
    )
    active_nodes = active_nodes_result.scalar() or 0

    # Hourly timeline (last 24 h only — for chart rendering)
    hourly: list[dict] = []
    if period == "24h":
        hourly_result = await session.execute(
            select(
                func.strftime("%Y-%m-%dT%H:00:00", Event.timestamp).label("hour"),
                func.count().label("cnt"),
            )
            .where(Event.timestamp >= since)
            .group_by(func.strftime("%Y-%m-%dT%H:00:00", Event.timestamp))
            .order_by(func.strftime("%Y-%m-%dT%H:00:00", Event.timestamp))
        )
        hourly = [{"hour": row.hour, "count": row.cnt} for row in hourly_result]

    # Top targeted ports
    port_result = await session.execute(
        select(Event.destination_port, func.count().label("cnt"))
        .where(since_filter)
        .group_by(Event.destination_port)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_ports = [{"port": row.destination_port, "count": row.cnt} for row in port_result]

    # Top geo (for intel page)
    # We look at geo JSON and extract country
    geo_result = await session.execute(
        select(Event.source_ip, Event.geo, func.count().label("cnt"))
        .where(since_filter, Event.geo.isnot(None))
        .group_by(Event.source_ip)
        .order_by(func.count().desc())
        .limit(20)
    )
    top_attackers = [
        {"ip": row.source_ip, "geo": row.geo, "count": row.cnt}
        for row in geo_result
    ]

    return {
        "period": period,
        "events_today": events_today,
        "active_nodes": active_nodes,
        "unique_attacking_ips": unique_ips,
        "critical_events": critical_count,
        "by_protocol": by_protocol,
        "by_severity": by_severity,
        "by_event_type": by_event_type,
        "top_source_ips": top_ips,
        "hourly_timeline": hourly,
        "top_ports": top_ports,
        "top_attackers": top_attackers,
    }


@router.get("/{event_id}", response_model=EventResponse)
async def get_event(event_id: str, session: AsyncSession = Depends(get_session)):
    """Full event detail."""
    result = await session.execute(select(Event).where(Event.id == event_id))
    event = result.scalar_one_or_none()
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return _event_to_response(event)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _event_to_response(event: Event) -> EventResponse:
    return EventResponse(
        id=event.id,
        node_id=event.node_id,
        timestamp=event.timestamp.isoformat() if event.timestamp else None,
        protocol=event.protocol,
        source_ip=event.source_ip,
        source_port=event.source_port,
        destination_port=event.destination_port,
        event_type=event.event_type.value if event.event_type else "",
        raw_payload=event.raw_payload,
        severity=event.severity.value if event.severity else "",
        tags=event.tags or [],
        geo=event.geo,
        extra=event.extra,
    )
