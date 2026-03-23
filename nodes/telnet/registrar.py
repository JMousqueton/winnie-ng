"""Register this node with the central server and obtain mTLS certs."""
from __future__ import annotations

from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timezone

from config import settings
from logger import get_logger

log = get_logger(__name__)


async def register() -> None:
    """Idempotent: skip if valid certs already exist on disk."""
    cert_path = Path(settings.node_cert_path)
    key_path = Path(settings.node_key_path)
    ca_path = Path(settings.ca_cert_path)

    Path(settings.ca_cert_path).parent.mkdir(parents=True, exist_ok=True)

    # Always refresh the CA cert (picks up rotations)
    await _download_ca_cert(ca_path)

    if cert_path.exists() and key_path.exists():
        if _cert_still_valid(cert_path):
            log.info("Node already registered — certs valid", cert=str(cert_path))
            return
        log.warning("Existing cert expired or invalid — re-registering")

    await _register_node(cert_path, key_path)


async def _download_ca_cert(ca_path: Path) -> None:
    url = f"{settings.server_url}/api/v1/ca/root.crt"
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        ca_path.write_text(resp.text)
    log.info("CA cert downloaded", path=str(ca_path))


async def _register_node(cert_path: Path, key_path: Path) -> None:
    url = f"{settings.server_url}/api/v1/nodes"
    payload = {
        "name": settings.node_name,
        "protocol": "TELNET",
        "ip_address": settings.node_ip,
    }
    headers = {"X-Api-Key": settings.node_reg} if settings.node_reg else {}
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code == 409:
            log.warning("Node name already registered on server — certs may be missing locally")
            raise RuntimeError(
                f"Node '{settings.node_name}' already exists on the server but certs are missing locally. "
                "Delete the node via DELETE /api/v1/nodes/<id> and restart."
            )
        resp.raise_for_status()
        data = resp.json()

    cert_path.write_text(data["cert_pem"])
    key_path.write_text(data["key_pem"])
    log.info(
        "Node registered",
        name=settings.node_name,
        node_id=data["node"]["id"],
        cert_serial=data["node"].get("cert_serial"),
    )


def _cert_still_valid(cert_path: Path) -> bool:
    try:
        raw = cert_path.read_bytes()
        cert = x509.load_pem_x509_certificate(raw, default_backend())
        return cert.not_valid_after_utc > datetime.now(timezone.utc)
    except Exception:
        return False
