"""Liveness and readiness health endpoints."""
from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()


@router.get("/healthz", summary="Liveness check")
async def liveness():
    return {"status": "ok"}


@router.get("/readyz", summary="Readiness: DB ping + CA key loaded")
async def readiness():
    errors: list[str] = []

    # DB ping
    try:
        from server.db.session import engine
        from sqlalchemy import text

        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        errors.append(f"db: {exc}")

    # CA loaded
    try:
        from server.ca.authority import ca

        if ca._root_cert is None:
            errors.append("ca: root cert not loaded")
    except Exception as exc:
        errors.append(f"ca: {exc}")

    if errors:
        return JSONResponse(
            status_code=503,
            content={"status": "not ready", "errors": errors},
        )
    return {"status": "ready"}
