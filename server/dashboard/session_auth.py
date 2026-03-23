"""Session-based authentication helpers for the dashboard."""
from __future__ import annotations

import secrets

import pyotp
from fastapi import HTTPException, Request, status

from server.config import settings


def require_session_auth(request: Request) -> None:
    """Dependency: redirect to /login if the session is not authenticated.

    Skipped when DASHBOARD_PASSWORD is empty (dev mode).
    """
    if not settings.dashboard_password:
        return
    if not request.session.get("authenticated"):
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/login"},
        )


def verify_credentials(username: str, password: str) -> bool:
    """Constant-time comparison of username and password."""
    pwd = settings.dashboard_password
    if not pwd:
        return True
    user_ok = secrets.compare_digest(username, settings.dashboard_user)
    pass_ok = secrets.compare_digest(password, pwd)
    return user_ok and pass_ok


def verify_totp(code: str) -> bool:
    """Verify a TOTP code. Returns True if MFA is not configured."""
    secret = settings.totp_secret
    if not secret:
        return True
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)


def get_provisioning_uri() -> str:
    """Return the otpauth:// URI used to generate a QR code."""
    secret = settings.totp_secret
    if not secret:
        return ""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=settings.dashboard_user, issuer_name="HoneyNet")
