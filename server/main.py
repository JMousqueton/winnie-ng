"""FastAPI application factory + gRPC server startup.

Both share the same asyncio event loop via asyncio.get_event_loop().
"""
from __future__ import annotations

import asyncio
import signal
from contextlib import asynccontextmanager
from pathlib import Path

import secrets

import grpc
import grpc.aio
import uvicorn
from fastapi import Depends, FastAPI
from starlette.middleware.sessions import SessionMiddleware

from server.config import settings
from server.logger import configure_logging, get_logger

configure_logging()
log = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── Startup ──────────────────────────────────────────────────────
    from server.ca.bootstrap import bootstrap_ca
    from server.db.session import init_db

    from server.api.auth import warn_if_auth_disabled
    warn_if_auth_disabled()
    log.info("Starting HoneyNet server", http_port=settings.http_port, grpc_port=settings.grpc_port)
    await init_db()
    await bootstrap_ca()

    yield

    # ── Shutdown ─────────────────────────────────────────────────────
    from server.db.session import close_db

    log.info("Shutting down HoneyNet server")
    await close_db()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="HoneyNet Server",
        description="Distributed Honeypot Central Server",
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        lifespan=lifespan,
    )

    # ---------------------------------------------------------------
    # Routers
    # ---------------------------------------------------------------

    from server.api.ca import router as ca_router
    from server.api.nodes import router as nodes_router
    from server.api.events import router as events_router
    from server.api.health import router as health_router
    from server.api.reg_tokens import router as reg_tokens_router
    from server.api.auth import require_api_key
    from server.dashboard.routes import auth_router as dashboard_auth_router
    from server.dashboard.routes import router as dashboard_router
    from server.dashboard.session_auth import require_session_auth

    # Session middleware (must be added before routers are mounted).
    # In dev (no SESSION_SECRET set) a random per-process key is used —
    # sessions won't survive restarts, which is acceptable for local work.
    _session_key = settings.session_secret or secrets.token_hex(32)
    app.add_middleware(
        SessionMiddleware,
        secret_key=_session_key,
        session_cookie="hn_session",
        max_age=8 * 3600,  # 8-hour session
        https_only=settings.https_only,
        same_site="lax",
    )

    # CA cert + CRL: intentionally public (honeypot nodes need them)
    app.include_router(ca_router, prefix="/api/v1/ca", tags=["CA"])
    # Health: intentionally public (monitoring / load balancer probes)
    app.include_router(health_router, tags=["Health"])
    # Node registration: per-route auth (POST / accepts reg tokens; others need API key)
    app.include_router(nodes_router,  prefix="/api/v1/nodes",  tags=["Nodes"])
    # Events + reg-tokens: protected by X-Api-Key
    app.include_router(events_router,    prefix="/api/v1/events",    tags=["Events"],             dependencies=[Depends(require_api_key)])
    app.include_router(reg_tokens_router, prefix="/api/v1/reg-tokens", tags=["Registration Tokens"], dependencies=[Depends(require_api_key)])
    # Login / MFA / logout — no session required
    app.include_router(dashboard_auth_router, tags=["Auth"])
    # Dashboard pages — protected by session auth
    app.include_router(dashboard_router, tags=["Dashboard"], dependencies=[Depends(require_session_auth)])

    return app


async def serve_grpc() -> grpc.aio.Server:
    """Configure and start the async gRPC server with mTLS."""
    from server.ca.authority import ca
    from server.db.session import AsyncSessionLocal
    from server.grpc.service import HoneypotServicer

    try:
        from server.grpc import honeypot_pb2_grpc
    except ImportError:
        log.error("gRPC stubs missing — run `make gen-proto` then restart")
        return None

    # Load server TLS credentials
    server_cert = Path(settings.server_cert_path).read_bytes()
    server_key_pem = ca.get_server_key_pem().encode()
    root_ca_cert = Path(settings.ca_cert_path).read_bytes()

    credentials = grpc.ssl_server_credentials(
        [(server_key_pem, server_cert)],
        root_certificates=root_ca_cert,
        require_client_auth=True,
    )

    server = grpc.aio.server()
    honeypot_pb2_grpc.add_HoneypotServiceServicer_to_server(
        HoneypotServicer(ca=ca, session_factory=AsyncSessionLocal),
        server,
    )
    server.add_secure_port(f"{settings.host}:{settings.grpc_port}", credentials)
    await server.start()
    log.info("gRPC server started", port=settings.grpc_port)
    return server


async def main() -> None:
    """Run FastAPI + gRPC in the same asyncio event loop."""
    # Bootstrap DB + CA before gRPC starts (lifespan does this too, but
    # serve_grpc() needs the server cert on disk before uvicorn is up).
    from server.ca.bootstrap import bootstrap_ca
    from server.db.session import init_db

    await init_db()
    await bootstrap_ca()

    app = create_app()
    grpc_server = await serve_grpc()

    config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.http_port,
        log_level=settings.log_level.lower(),
        loop="asyncio",
    )
    server = uvicorn.Server(config)

    loop = asyncio.get_running_loop()

    def _handle_exit(*_):
        server.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, _handle_exit)

    try:
        await server.serve()
    finally:
        if grpc_server:
            log.info("Stopping gRPC server")
            await grpc_server.stop(grace=5)
        log.info("Server stopped")


if __name__ == "__main__":
    asyncio.run(main())
