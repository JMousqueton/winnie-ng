"""Authentication dependencies for the management REST API and dashboard.

Three protection layers:
- REST API       → X-Api-Key header        (MANAGEMENT_API_KEY env var)
- Dashboard      → HTTP Basic Auth         (DASHBOARD_USER / DASHBOARD_PASSWORD env vars)
- Node register  → X-Api-Key as one-time   registration token (RegistrationToken table)

Both REST API and dashboard auth are disabled when their respective secret is
left empty — convenient for local development but a warning is logged at startup.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.config import settings
from server.db.session import get_session
from server.logger import get_logger

if TYPE_CHECKING:
    from server.db.models import RegistrationToken

log = get_logger(__name__)

_basic = HTTPBasic(auto_error=False)

# ---------------------------------------------------------------------------
# REST API — X-Api-Key
# ---------------------------------------------------------------------------

async def require_api_key(x_api_key: str = Header(default="")) -> None:
    """Dependency: enforce X-Api-Key on management API routes.

    Skipped entirely when MANAGEMENT_API_KEY is empty (dev mode).
    """
    key = settings.management_api_key
    if not key:
        return  # auth disabled

    if not secrets.compare_digest(x_api_key, key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
        )


# ---------------------------------------------------------------------------
# Dashboard — HTTP Basic Auth
# ---------------------------------------------------------------------------

async def require_dashboard_auth(
    credentials: HTTPBasicCredentials | None = Depends(_basic),
) -> None:
    """Dependency: enforce HTTP Basic Auth on dashboard routes.

    Skipped entirely when DASHBOARD_PASSWORD is empty (dev mode).
    """
    pwd = settings.dashboard_password
    if not pwd:
        return  # auth disabled

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Basic realm=\"HoneyNet\""},
        )

    user_ok = secrets.compare_digest(credentials.username, settings.dashboard_user)
    pass_ok = secrets.compare_digest(credentials.password, pwd)

    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic realm=\"HoneyNet\""},
        )


# ---------------------------------------------------------------------------
# Node registration — main API key OR one-time registration token
# ---------------------------------------------------------------------------

async def require_node_registration_auth(
    x_api_key: str = Header(default=""),
    session: AsyncSession = Depends(get_session),
) -> "Optional[RegistrationToken]":
    """Accept the main API key *or* a valid one-time registration token.

    Returns:
        None        — authenticated via main API key (or auth is disabled)
        token obj   — authenticated via registration token (caller must delete it)
    """
    from server.db.models import RegistrationToken  # avoid circular at module level

    api_key = settings.management_api_key

    # 1. Check against main management API key first
    if api_key and secrets.compare_digest(x_api_key, api_key):
        return None  # full API key — no token to consume

    # 2. Try as a one-time registration token
    if x_api_key:
        now = datetime.now(timezone.utc)
        result = await session.execute(
            select(RegistrationToken).where(
                RegistrationToken.token == x_api_key,
                RegistrationToken.expires_at > now,
            )
        )
        token = result.scalar_one_or_none()
        if token:
            return token

    # 3. If auth is disabled (dev mode), allow through
    if not api_key:
        return None

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized",
    )


# ---------------------------------------------------------------------------
# Startup warning
# ---------------------------------------------------------------------------

def warn_if_auth_disabled() -> None:
    if not settings.management_api_key:
        log.warning("MANAGEMENT_API_KEY is not set — REST API is unprotected")
    if not settings.dashboard_password:
        log.warning("DASHBOARD_PASSWORD is not set — dashboard is unprotected")
    if settings.dashboard_password and not settings.session_secret:
        raise RuntimeError(
            "SESSION_SECRET must be set when DASHBOARD_PASSWORD is configured. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    if not settings.session_secret:
        log.warning("SESSION_SECRET is not set — session cookies use a random per-process key (dev only)")
    if settings.dashboard_password and not settings.totp_secret:
        log.warning("TOTP_SECRET is not set — dashboard MFA is disabled")
