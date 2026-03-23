"""Initial schema: nodes, events, issued_certs

Revision ID: 0001
Revises:
Create Date: 2024-01-01 00:00:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "nodes",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False, unique=True),
        sa.Column(
            "protocol",
            sa.Enum(
                "SSH", "HTTP", "FTP", "DNS", "SMTP", "TELNET", "RDP", "CUSTOM",
                name="protocolenum",
            ),
            nullable=False,
        ),
        sa.Column("ip_address", sa.String(), nullable=False),
        sa.Column("cert_serial", sa.Integer(), nullable=True),
        sa.Column(
            "status",
            sa.Enum("PENDING", "ACTIVE", "REVOKED", name="nodestatusenum"),
            nullable=False,
            server_default="PENDING",
        ),
        sa.Column("registered_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    )

    op.create_table(
        "issued_certs",
        sa.Column("serial", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("node_id", sa.String(), sa.ForeignKey("nodes.id"), nullable=True, unique=True),
        sa.Column("common_name", sa.String(), nullable=False),
        sa.Column("not_before", sa.DateTime(), nullable=False),
        sa.Column("not_after", sa.DateTime(), nullable=False, index=True),
        sa.Column("cert_pem", sa.Text(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
    )

    op.create_table(
        "events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("node_id", sa.String(), sa.ForeignKey("nodes.id"), nullable=False, index=True),
        sa.Column("timestamp", sa.DateTime(), nullable=False, index=True),
        sa.Column("protocol", sa.String(), nullable=False, index=True),
        sa.Column("source_ip", sa.String(), nullable=False, index=True),
        sa.Column("source_port", sa.Integer(), nullable=False),
        sa.Column("destination_port", sa.Integer(), nullable=False),
        sa.Column(
            "event_type",
            sa.Enum(
                "CONNECTION", "AUTH_ATTEMPT", "PAYLOAD", "SCAN", "EXPLOIT",
                name="eventtypeenum",
            ),
            nullable=False,
            index=True,
        ),
        sa.Column("raw_payload", sa.Text(), nullable=True),
        sa.Column(
            "severity",
            sa.Enum("LOW", "MEDIUM", "HIGH", "CRITICAL", name="severityenum"),
            nullable=False,
            index=True,
        ),
        sa.Column("tags", sa.JSON(), nullable=True),
        sa.Column("geo", sa.JSON(), nullable=True),
        sa.Column("extra", sa.JSON(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("events")
    op.drop_table("issued_certs")
    op.drop_table("nodes")
