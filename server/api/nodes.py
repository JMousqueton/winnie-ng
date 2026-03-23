"""Node CRUD + certificate issuance / revocation."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from server.api.auth import require_api_key, require_node_registration_auth
from server.db.models import Event, IssuedCert, Node, NodeStatusEnum, ProtocolEnum, RegistrationToken
from server.db.session import get_session
from server import cert_manager
from server.logger import get_logger

log = get_logger(__name__)
router = APIRouter()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class NodeCreate(BaseModel):
    name: str
    protocol: str
    ip_address: str

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"{v!r} is not a valid IP address")
        return v


class NodeResponse(BaseModel):
    id: str
    name: str
    protocol: str
    ip_address: str
    status: str
    registered_at: Optional[str]
    last_seen_at: Optional[str]
    event_count: int
    cert_serial: Optional[int]

    class Config:
        from_attributes = True


class NodeRegisterResponse(BaseModel):
    node: NodeResponse
    cert_pem: str
    key_pem: str


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.post("", response_model=NodeRegisterResponse, status_code=status.HTTP_201_CREATED)
async def register_node(
    body: NodeCreate,
    session: AsyncSession = Depends(get_session),
    reg_token: Optional[RegistrationToken] = Depends(require_node_registration_auth),
):
    """Register a new honeypot node and issue its TLS certificate.

    Accepts either the main MANAGEMENT_API_KEY or a valid one-time
    registration token.  The token is consumed (marked used) on success.
    """
    proto = body.protocol.upper()
    if proto not in ProtocolEnum.__members__:
        raise HTTPException(status_code=400, detail="Invalid protocol")

    # Check name uniqueness — allow re-registration if the previous node was revoked
    existing = await session.execute(select(Node).where(Node.name == body.name))
    existing_node = existing.scalar_one_or_none()
    if existing_node:
        if existing_node.status != NodeStatusEnum.REVOKED:
            raise HTTPException(status_code=409, detail=f"Node name {body.name!r} already exists")
        # Clean up the revoked record so the new one can take its place
        await session.delete(existing_node)
        await session.flush()

    node = Node(
        id=str(uuid.uuid4()),
        name=body.name,
        protocol=ProtocolEnum[proto],
        ip_address=body.ip_address,
        registered_at=datetime.now(timezone.utc),
        status=NodeStatusEnum.PENDING,
    )
    session.add(node)
    await session.flush()

    cert_pem, key_pem = await cert_manager.issue(
        session=session,
        node=node,
        san_ips=[body.ip_address],
    )

    # Delete the one-time token immediately after use
    if reg_token is not None:
        log.info("Registration token consumed and deleted", label=reg_token.label, node=node.name)
        await session.delete(reg_token)

    log.info("Node registered", name=node.name, protocol=proto)

    return NodeRegisterResponse(
        node=_node_to_response(node, 0),
        cert_pem=cert_pem,
        key_pem=key_pem,
    )


@router.get("", response_model=list[NodeResponse], dependencies=[Depends(require_api_key)])
async def list_nodes(session: AsyncSession = Depends(get_session)):
    """List all registered nodes with event counts."""
    result = await session.execute(select(Node))
    nodes = result.scalars().all()

    out = []
    for node in nodes:
        count_result = await session.execute(
            select(func.count()).where(Event.node_id == node.id)
        )
        count = count_result.scalar() or 0
        out.append(_node_to_response(node, count))
    return out


@router.get("/{node_id}", response_model=NodeResponse, dependencies=[Depends(require_api_key)])
async def get_node(node_id: str, session: AsyncSession = Depends(get_session)):
    """Get node detail with cert info."""
    node = await _get_node_or_404(session, node_id)
    count_result = await session.execute(
        select(func.count()).where(Event.node_id == node.id)
    )
    count = count_result.scalar() or 0
    return _node_to_response(node, count)


@router.post("/{node_id}/approve", response_model=NodeResponse, dependencies=[Depends(require_api_key)])
async def approve_node(node_id: str, session: AsyncSession = Depends(get_session)):
    """Approve a PENDING node — allows it to connect via gRPC."""
    node = await _get_node_or_404(session, node_id)
    if node.status != NodeStatusEnum.PENDING:
        raise HTTPException(
            status_code=409,
            detail=f"Node is {node.status.value}, not PENDING",
        )
    node.status = NodeStatusEnum.ACTIVE
    await session.commit()
    log.info("Node approved", name=node.name)
    return _node_to_response(node, 0)


@router.delete("/{node_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_api_key)])
async def delete_node(node_id: str, session: AsyncSession = Depends(get_session)):
    """Revoke node certificate and mark node REVOKED."""
    node = await _get_node_or_404(session, node_id)
    if node.status == NodeStatusEnum.REVOKED:
        raise HTTPException(status_code=409, detail="Node is already revoked")
    await cert_manager.revoke(session=session, node=node)
    log.info("Node revoked", name=node.name)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _get_node_or_404(session: AsyncSession, node_id: str) -> Node:
    result = await session.execute(select(Node).where(Node.id == node_id))
    node = result.scalar_one_or_none()
    if node is None:
        raise HTTPException(status_code=404, detail="Node not found")
    return node


def _node_to_response(node: Node, event_count: int) -> NodeResponse:
    return NodeResponse(
        id=node.id,
        name=node.name,
        protocol=node.protocol.value if node.protocol else "",
        ip_address=node.ip_address,
        status=node.status.value if node.status else "",
        registered_at=node.registered_at.isoformat() if node.registered_at else None,
        last_seen_at=node.last_seen_at.isoformat() if node.last_seen_at else None,
        event_count=event_count,
        cert_serial=node.cert_serial,
    )
