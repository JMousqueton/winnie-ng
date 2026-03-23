"""Pure-Python internal CA using the cryptography (PyCA) library.

Zero subprocess / CLI calls — everything is done via the cryptography API.
"""
from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding, ec, ed25519
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.backends import default_backend

from server.config import settings
from server.logger import get_logger

log = get_logger(__name__)

# CRL cached in memory; refreshed on startup and after every revocation
_crl_cache: Optional[bytes] = None


class CertificateAuthority:
    """Manages the internal honeypot CA lifecycle."""

    def __init__(self) -> None:
        self._root_key: Optional[rsa.RSAPrivateKey] = None
        self._root_cert: Optional[x509.Certificate] = None
        self._crl: Optional[bytes] = None

    # ------------------------------------------------------------------
    # Bootstrap
    # ------------------------------------------------------------------

    def bootstrap(self) -> None:
        """Idempotent. Generate root CA + server cert if they don't exist."""
        ca_dir = Path(settings.ca_cert_path).parent
        ca_dir.mkdir(parents=True, exist_ok=True)

        ca_cert_path = Path(settings.ca_cert_path)
        ca_key_path = Path(settings.ca_key_path)

        if ca_cert_path.exists() and ca_key_path.exists():
            log.info("CA already bootstrapped — loading from disk")
            self._load_root_ca()
        else:
            log.info("Generating new root CA")
            self._generate_root_ca()

        server_cert_path = Path(settings.server_cert_path)
        server_key_path = Path(settings.server_key_path)

        if not server_cert_path.exists() or not server_key_path.exists():
            log.info("Generating server TLS certificate")
            self._generate_server_cert()

        # Warm the CRL cache
        self._crl = self._load_or_build_crl_sync()
        log.info("CA bootstrap complete")

    # ------------------------------------------------------------------
    # Certificate issuance
    # ------------------------------------------------------------------

    def issue(
        self,
        common_name: str,
        san_ips: list[str] | None = None,
        san_dns: list[str] | None = None,
        validity_days: int = 365,
    ) -> tuple[str, str]:
        """Sign a new end-entity cert.

        Returns (cert_pem, private_key_pem).
        The caller is responsible for persisting the IssuedCert DB record.
        """
        san_ips = san_ips or []
        san_dns = san_dns or []

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )

        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

        san_list: list[x509.GeneralName] = []
        for ip in san_ips:
            san_list.append(x509.IPAddress(ipaddress.ip_address(ip)))
        for dns in san_dns:
            san_list.append(x509.DNSName(dns))

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._root_cert.subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
        )

        if san_list:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_list),
                critical=False,
            )

        cert = builder.sign(self._root_key, hashes.SHA256(), default_backend())

        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode()

        log.info("Issued certificate", cn=common_name, serial=cert.serial_number)
        return cert_pem, key_pem

    # ------------------------------------------------------------------
    # Revocation
    # ------------------------------------------------------------------

    def build_crl(self) -> bytes:
        """Build and sign a fresh CRL (DER format) from revoked serials."""
        from server.db.models import IssuedCert
        # Sync version — caller provides revoked list directly or loads async
        # The async path calls build_crl_from_list(); this sync stub is for
        # startup when we have no DB session available yet.
        return self._crl or b""

    def build_crl_from_list(self, revoked_certs: list) -> bytes:
        """Build CRL from a list of IssuedCert ORM objects.

        Called after DB session is available.
        """
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self._root_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=1))
        )

        for cert_record in revoked_certs:
            if cert_record.revoked:
                revoked_cert = (
                    x509.RevokedCertificateBuilder()
                    .serial_number(cert_record.serial)
                    .revocation_date(
                        cert_record.revoked_at or now
                    )
                    .build(default_backend())
                )
                builder = builder.add_revoked_certificate(revoked_cert)

        crl = builder.sign(self._root_key, hashes.SHA256(), default_backend())
        der = crl.public_bytes(serialization.Encoding.DER)
        self._crl = der
        return der

    def get_cached_crl(self) -> bytes:
        return self._crl or b""

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify_client_cert(self, cert_pem: str) -> dict:
        """Validate client cert: chain to root, expiry, CRL.

        Returns parsed subject dict.
        Raises ValueError on any failure.
        """
        try:
            cert = x509.load_pem_x509_certificate(
                cert_pem.encode(), default_backend()
            )
        except Exception as exc:
            raise ValueError(f"Cannot parse certificate: {exc}") from exc

        # Verify signature against root CA
        try:
            pub_key = self._root_cert.public_key()
            if isinstance(pub_key, rsa.RSAPublicKey):
                pub_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    asym_padding.PKCS1v15(),
                    cert.signature_hash_algorithm,
                )
            elif isinstance(pub_key, ec.EllipticCurvePublicKey):
                pub_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    ec.ECDSA(cert.signature_hash_algorithm),
                )
            else:
                # Ed25519 / Ed448 — no hash arg
                pub_key.verify(cert.signature, cert.tbs_certificate_bytes)
        except Exception as exc:
            raise ValueError(f"Certificate signature invalid: {exc}") from exc

        # Check validity window
        now = datetime.now(timezone.utc)
        if now < cert.not_valid_before_utc:
            raise ValueError("Certificate not yet valid")
        if now > cert.not_valid_after_utc:
            raise ValueError("Certificate has expired")

        # Check CRL
        if self._crl:
            try:
                crl = x509.load_der_x509_crl(self._crl, default_backend())
                revoked = crl.get_revoked_certificate_by_serial_number(
                    cert.serial_number
                )
                if revoked is not None:
                    raise ValueError("Certificate has been revoked")
            except ValueError:
                raise
            except Exception:
                pass  # Malformed CRL — fail open (log handled by caller)

        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name = cn[0].value if cn else ""

        san_ips: list[str] = []
        san_dns: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            san_ips = [str(ip) for ip in san_ext.value.get_values_for_type(x509.IPAddress)]
            san_dns = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        return {
            "common_name": common_name,
            "serial": cert.serial_number,
            "san_ips": san_ips,
            "san_dns": san_dns,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
        }

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    def get_root_cert_pem(self) -> str:
        return self._root_cert.public_bytes(serialization.Encoding.PEM).decode()

    def get_server_cert_pem(self) -> str:
        return Path(settings.server_cert_path).read_text()

    def get_server_key_pem(self) -> str:
        passphrase = settings.ca_key_pass.encode()
        raw = Path(settings.server_key_path).read_bytes()
        key = serialization.load_pem_private_key(raw, password=passphrase, backend=default_backend())
        return key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _generate_root_ca(self) -> None:
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend(),
        )

        now = datetime.now(timezone.utc)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "HoneypotCA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "HoneyNet"),
        ])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .sign(key, hashes.SHA256(), default_backend())
        )

        passphrase = settings.ca_key_pass.encode()
        encrypted_key = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
        )

        Path(settings.ca_key_path).write_bytes(encrypted_key)
        Path(settings.ca_cert_path).write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )

        self._root_key = key
        self._root_cert = cert

    def _load_root_ca(self) -> None:
        passphrase = settings.ca_key_pass.encode()

        raw_key = Path(settings.ca_key_path).read_bytes()
        self._root_key = serialization.load_pem_private_key(
            raw_key, password=passphrase, backend=default_backend()
        )

        raw_cert = Path(settings.ca_cert_path).read_bytes()
        self._root_cert = x509.load_pem_x509_certificate(raw_cert, default_backend())

    def _generate_server_cert(self) -> None:
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )

        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "honeypot-server")])

        san_list: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._root_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=settings.server_cert_validity_days))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName(san_list),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]),
                critical=False,
            )
            .sign(self._root_key, hashes.SHA256(), default_backend())
        )

        passphrase = settings.ca_key_pass.encode()
        encrypted_key = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
        )

        Path(settings.server_key_path).write_bytes(encrypted_key)
        Path(settings.server_cert_path).write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )

    def _load_or_build_crl_sync(self) -> bytes:
        """Build an empty CRL on first boot (no DB session available)."""
        now = datetime.now(timezone.utc)
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(self._root_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=1))
            .sign(self._root_key, hashes.SHA256(), default_backend())
        )
        return crl.public_bytes(serialization.Encoding.DER)


# Singleton — shared across the whole process
ca = CertificateAuthority()
