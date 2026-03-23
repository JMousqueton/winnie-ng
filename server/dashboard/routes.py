"""Dashboard routes: protected pages + login/MFA/logout flow."""
import time
from collections import defaultdict
from pathlib import Path
from threading import Lock

from fastapi import APIRouter, Body, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

# ---------------------------------------------------------------------------
# Simple in-memory rate limiter (per IP, sliding window)
# ---------------------------------------------------------------------------

_RATE_LIMIT_WINDOW = 60   # seconds
_RATE_LIMIT_MAX    = 5    # max attempts per window

_rate_counters: dict[str, list[float]] = defaultdict(list)
_rate_lock = Lock()


def _is_rate_limited(ip: str) -> bool:
    """Return True if the IP has exceeded the allowed attempts in the window."""
    now = time.monotonic()
    cutoff = now - _RATE_LIMIT_WINDOW
    with _rate_lock:
        timestamps = _rate_counters[ip]
        # Evict old entries
        _rate_counters[ip] = [t for t in timestamps if t > cutoff]
        if len(_rate_counters[ip]) >= _RATE_LIMIT_MAX:
            return True
        _rate_counters[ip].append(now)
        return False

from server.config import settings
from server.dashboard.session_auth import (
    get_provisioning_uri,
    require_session_auth,
    verify_credentials,
    verify_totp,
)

TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Unauthenticated: login / MFA / logout / MFA setup
auth_router = APIRouter()

# Protected dashboard pages
router = APIRouter()


# ---------------------------------------------------------------------------
# Auth routes (no session required)
# ---------------------------------------------------------------------------

@auth_router.get("/login", response_class=HTMLResponse, include_in_schema=False)
async def login_page(request: Request):
    if request.session.get("authenticated"):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@auth_router.post("/login", response_class=HTMLResponse, include_in_schema=False)
async def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
):
    ip = request.client.host if request.client else "unknown"
    if _is_rate_limited(ip):
        return templates.TemplateResponse(
            request, "login.html", {"error": "Too many attempts — please wait a minute"}, status_code=429
        )
    if not verify_credentials(username, password):
        return templates.TemplateResponse(
            request, "login.html", {"error": "Invalid username or password"}, status_code=401
        )

    if not settings.totp_secret:
        # MFA not configured — authenticate directly
        request.session["authenticated"] = True
        return RedirectResponse(url="/", status_code=303)

    # Proceed to MFA step
    request.session["pending_mfa"] = True
    return RedirectResponse(url="/mfa", status_code=303)


@auth_router.get("/mfa", response_class=HTMLResponse, include_in_schema=False)
async def mfa_page(request: Request):
    if request.session.get("authenticated"):
        return RedirectResponse(url="/", status_code=303)
    if not request.session.get("pending_mfa"):
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "mfa.html", {"error": None})


@auth_router.post("/mfa", response_class=HTMLResponse, include_in_schema=False)
async def mfa_post(request: Request, code: str = Form(...)):
    if not request.session.get("pending_mfa"):
        return RedirectResponse(url="/login", status_code=303)
    ip = request.client.host if request.client else "unknown"
    if _is_rate_limited(ip):
        return templates.TemplateResponse(
            request, "mfa.html", {"error": "Too many attempts — please wait a minute"}, status_code=429
        )
    if not verify_totp(code.strip()):
        return templates.TemplateResponse(
            request, "mfa.html", {"error": "Invalid code — try again"}, status_code=401
        )
    request.session.pop("pending_mfa", None)
    request.session["authenticated"] = True
    return RedirectResponse(url="/", status_code=303)


@auth_router.get("/logout", include_in_schema=False)
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=303)


@auth_router.post("/api/v1/auth/verify-totp", include_in_schema=False)
async def verify_totp_endpoint(request: Request, code: str = Body(..., embed=True)):
    """Quick verification endpoint used by the MFA setup page test form."""
    if settings.dashboard_password and not request.session.get("authenticated"):
        return JSONResponse({"ok": False}, status_code=401)
    ip = request.client.host if request.client else "unknown"
    if _is_rate_limited(ip):
        return JSONResponse({"ok": False, "detail": "Too many attempts"}, status_code=429)
    ok = verify_totp(code.strip())
    return JSONResponse({"ok": ok}, status_code=200 if ok else 400)


@auth_router.get("/setup-mfa", response_class=HTMLResponse, include_in_schema=False)
async def setup_mfa(request: Request):
    """Show TOTP setup page (QR code + raw secret).

    Accessible when authenticated or when dashboard auth is disabled (dev mode).
    """
    if settings.dashboard_password and not request.session.get("authenticated"):
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        request,
        "setup_mfa.html",
        {
            "totp_secret": settings.totp_secret,
            "provisioning_uri": get_provisioning_uri(),
            "mfa_enabled": bool(settings.totp_secret),
        },
    )


# ---------------------------------------------------------------------------
# Protected dashboard pages
# ---------------------------------------------------------------------------

@router.get("/", response_class=HTMLResponse, include_in_schema=False)
@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
async def overview(request: Request):
    return templates.TemplateResponse(request, "overview.html")


@router.get("/dashboard/events", response_class=HTMLResponse, include_in_schema=False)
async def events_page(request: Request):
    return templates.TemplateResponse(request, "events.html")


@router.get("/dashboard/nodes", response_class=HTMLResponse, include_in_schema=False)
async def nodes_page(request: Request):
    return templates.TemplateResponse(request, "nodes.html")


@router.get("/dashboard/intel", response_class=HTMLResponse, include_in_schema=False)
async def intel_page(request: Request):
    return templates.TemplateResponse(request, "intel.html")
