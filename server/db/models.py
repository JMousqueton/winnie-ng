"""SQLAlchemy ORM models for Node, Event, and Certificate tracking."""
import json
import uuid
from datetime import datetime
from enum import Enum as PyEnum
from typing import Optional

from sqlalchemy import JSON, Column, DateTime, Enum, ForeignKey, Integer, String, Text, Boolean, func
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class ProtocolEnum(str, PyEnum):
    """Protocol types for honeypot nodes."""
    SSH = "SSH"
    HTTP = "HTTP"
    FTP = "FTP"
    DNS = "DNS"
    SMTP = "SMTP"
    TELNET = "TELNET"
    RDP = "RDP"
    CUSTOM = "CUSTOM"


class EventTypeEnum(str, PyEnum):
    """Types of honeypot events."""
    CONNECTION = "CONNECTION"
    AUTH_ATTEMPT = "AUTH_ATTEMPT"
    PAYLOAD = "PAYLOAD"
    SCAN = "SCAN"
    EXPLOIT = "EXPLOIT"


class SeverityEnum(str, PyEnum):
    """Event severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class NodeStatusEnum(str, PyEnum):
    """Node registration status."""
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class Node(Base):
    """Honeypot node registration."""
    __tablename__ = "nodes"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False, unique=True)
    protocol = Column(Enum(ProtocolEnum), nullable=False)
    ip_address = Column(String, nullable=False)
    cert_serial = Column(Integer, nullable=True)  # FK to IssuedCert.serial
    status = Column(Enum(NodeStatusEnum), nullable=False, default=NodeStatusEnum.PENDING)
    registered_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_seen_at = Column(DateTime, nullable=True)

    # Relationships
    events = relationship("Event", back_populates="node", cascade="all, delete-orphan")
    issued_cert = relationship("IssuedCert", back_populates="node", uselist=False)

    def to_dict(self):
        """Convert to dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "protocol": self.protocol.value,
            "ip_address": self.ip_address,
            "status": self.status.value,
            "registered_at": self.registered_at.isoformat() if self.registered_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
            "event_count": len(self.events) if self.events else 0,
        }


class Event(Base):
    """Single honeypot event logged by a node."""
    __tablename__ = "events"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    node_id = Column(String, ForeignKey("nodes.id"), nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    protocol = Column(String, nullable=False, index=True)  # Denormalized for speed
    source_ip = Column(String, nullable=False, index=True)
    source_port = Column(Integer, nullable=False)
    destination_port = Column(Integer, nullable=False)
    event_type = Column(Enum(EventTypeEnum), nullable=False, index=True)
    raw_payload = Column(Text, nullable=True)
    severity = Column(Enum(SeverityEnum), nullable=False, index=True)
    tags = Column(JSON, nullable=True, default=list)  # List of IOC labels
    geo = Column(JSON, nullable=True)  # {country, city, asn}
    extra = Column(JSON, nullable=True)  # Free-form metadata

    # Relationships
    node = relationship("Node", back_populates="events")

    def to_dict(self):
        """Convert to dictionary."""
        return {
            "id": self.id,
            "node_id": self.node_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "protocol": self.protocol,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "event_type": self.event_type.value if self.event_type else None,
            "raw_payload": self.raw_payload,
            "severity": self.severity.value if self.severity else None,
            "tags": self.tags or [],
            "geo": self.geo or {},
            "extra": self.extra or {},
        }


class RegistrationToken(Base):
    """One-time token issued by the admin for a node to self-register."""
    __tablename__ = "registration_tokens"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    token = Column(String, nullable=False, unique=True, index=True)
    label = Column(String, nullable=True)  # human-readable hint, e.g. "paris-01"
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)


class IssuedCert(Base):
    """Tracks issued client certificates for nodes."""
    __tablename__ = "issued_certs"

    serial = Column(Integer, primary_key=True, autoincrement=True)
    node_id = Column(String, ForeignKey("nodes.id"), nullable=True, unique=True)
    common_name = Column(String, nullable=False)
    not_before = Column(DateTime, nullable=False)
    not_after = Column(DateTime, nullable=False, index=True)
    cert_pem = Column(Text, nullable=False)
    revoked = Column(Boolean, nullable=False, default=False)
    revoked_at = Column(DateTime, nullable=True)

    # Relationships
    node = relationship("Node", back_populates="issued_cert")

    def to_dict(self):
        """Convert to dictionary."""
        return {
            "serial": self.serial,
            "node_id": self.node_id,
            "common_name": self.common_name,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "revoked": self.revoked,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
        }
