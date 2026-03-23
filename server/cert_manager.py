"""High-level certificate management helpers used by the REST API."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from server.ca.authority import ca
from server.db.models import IssuedCert, Node, NodeStatusEnum
from server.logger import get_logger

log = get_logger(__name__)


async def issue(
    session: AsyncSession,
    node: Node,
    san_ips: list[str] | None = None,
    san_dns: list[str] | None = None,
    validity_days: int = 365,
) -> tuple[str, str]:
    """Issue a cert for *node*, persist the DB record, return (cert_pem, key_pem)."""
    common_name = node.name
    cert_pem, key_pem = ca.issue(
        common_name=common_name,
        san_ips=san_ips or [],
        san_dns=san_dns or [],
        validity_days=validity_days,
    )

    from cryptography import x509 as cx509
    from cryptography.hazmat.backends import default_backend

    parsed = cx509.load_pem_x509_certificate(cert_pem.encode(), default_backend())

    record = IssuedCert(
        node_id=node.id,
        common_name=common_name,
        not_before=parsed.not_valid_before_utc.replace(tzinfo=None),
        not_after=parsed.not_valid_after_utc.replace(tzinfo=None),
        cert_pem=cert_pem,
        revoked=False,
    )
    session.add(record)
    await session.flush()  # get the auto-increment serial

    node.cert_serial = record.serial
    # Node stays PENDING until an admin approves it from the dashboard
    await session.commit()
    await session.refresh(record)

    log.info("Cert issued", node=node.name, serial=record.serial)
    return cert_pem, key_pem


async def revoke(session: AsyncSession, node: Node) -> None:
    """Revoke the cert for *node* and rebuild the CRL."""
    result = await session.execute(
        select(IssuedCert).where(IssuedCert.node_id == node.id)
    )
    cert_record = result.scalar_one_or_none()
    if cert_record is None:
        return

    cert_record.revoked = True
    cert_record.revoked_at = datetime.now(timezone.utc)
    node.status = NodeStatusEnum.REVOKED
    await session.commit()

    # Rebuild CRL from all revoked certs
    result = await session.execute(
        select(IssuedCert).where(IssuedCert.revoked == True)  # noqa: E712
    )
    all_revoked = result.scalars().all()
    ca.build_crl_from_list(list(all_revoked))
    log.info("Cert revoked and CRL rebuilt", node=node.name)


async def list_issued(session: AsyncSession) -> list[IssuedCert]:
    result = await session.execute(select(IssuedCert))
    return list(result.scalars().all())


async def check_expiry(session: AsyncSession, days_ahead: int = 30) -> list[IssuedCert]:
    """Return certs expiring within *days_ahead* days."""
    from datetime import timedelta

    threshold = datetime.now(timezone.utc) + timedelta(days=days_ahead)
    result = await session.execute(
        select(IssuedCert).where(
            IssuedCert.not_after <= threshold.replace(tzinfo=None),
            IssuedCert.revoked == False,  # noqa: E712
        )
    )
    return list(result.scalars().all())
