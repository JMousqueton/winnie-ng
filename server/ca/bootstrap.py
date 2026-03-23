"""Idempotent CA bootstrap — run once at startup (or via python -m server.ca.bootstrap)."""
import asyncio

from server.logger import configure_logging, get_logger
from server.ca.authority import ca

log = get_logger(__name__)


async def bootstrap_ca() -> None:
    """Bootstrap the CA and refresh the CRL from DB if possible."""
    ca.bootstrap()

    # Attempt to refresh CRL from DB (best-effort — DB may not exist yet)
    try:
        from server.db.session import AsyncSessionLocal
        from server.db.models import IssuedCert
        from sqlalchemy import select

        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(IssuedCert).where(IssuedCert.revoked == True)  # noqa: E712
            )
            revoked = result.scalars().all()
            if revoked:
                ca.build_crl_from_list(list(revoked))
                log.info("CRL refreshed from DB", revoked_count=len(revoked))
    except Exception as exc:
        log.warning("CRL DB refresh skipped (DB may not be ready)", error=str(exc))


def main() -> None:
    configure_logging()
    asyncio.run(bootstrap_ca())
    log.info("CA bootstrap finished")


if __name__ == "__main__":
    main()
