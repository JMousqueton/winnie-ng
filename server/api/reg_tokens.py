"""Registration-token CRUD — one-time keys for node self-registration."""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.db.models import RegistrationToken
from server.db.session import get_session
from server.logger import get_logger

log = get_logger(__name__)
router = APIRouter()

_DEFAULT_TTL_HOURS = 24


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class TokenCreate(BaseModel):
    label: Optional[str] = None
    ttl_hours: int = _DEFAULT_TTL_HOURS


class TokenResponse(BaseModel):
    id: str
    token: str      # full value — only returned on creation
    label: Optional[str]
    created_at: str
    expires_at: str


class TokenSummary(BaseModel):
    id: str
    label: Optional[str]
    created_at: str
    expires_at: str


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post("", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def create_token(
    body: TokenCreate,
    session: AsyncSession = Depends(get_session),
):
    """Generate a new one-time registration token."""
    now = datetime.now(timezone.utc)
    token_value = "wnreg_" + secrets.token_urlsafe(32)
    token = RegistrationToken(
        id=str(uuid.uuid4()),
        token=token_value,
        label=body.label,
        created_at=now,
        expires_at=now + timedelta(hours=body.ttl_hours),
    )
    session.add(token)
    await session.commit()
    log.info("Registration token created", label=body.label, ttl_hours=body.ttl_hours)
    return _to_response(token)


@router.get("", response_model=list[TokenSummary])
async def list_tokens(session: AsyncSession = Depends(get_session)):
    """List all pending registration tokens."""
    result = await session.execute(
        select(RegistrationToken).order_by(RegistrationToken.created_at.desc())
    )
    return [_to_summary(t) for t in result.scalars().all()]


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_token(token_id: str, session: AsyncSession = Depends(get_session)):
    """Delete a registration token."""
    result = await session.execute(
        select(RegistrationToken).where(RegistrationToken.id == token_id)
    )
    token = result.scalar_one_or_none()
    if not token:
        raise HTTPException(status_code=404, detail="Token not found")
    await session.delete(token)
    await session.commit()
    log.info("Registration token deleted", id=token_id, label=token.label)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _to_response(t: RegistrationToken) -> dict:
    return {
        "id": t.id,
        "token": t.token,
        "label": t.label,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "expires_at": t.expires_at.isoformat() if t.expires_at else None,
    }


def _to_summary(t: RegistrationToken) -> dict:
    return {
        "id": t.id,
        "label": t.label,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "expires_at": t.expires_at.isoformat() if t.expires_at else None,
    }
