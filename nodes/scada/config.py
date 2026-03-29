"""SCADA honeypot node configuration."""
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Node identity
    node_name: str = Field(default="scada-node-01")
    node_ip: str = Field(default="127.0.0.1")
    node_protocol: str = Field(default="SCADA")

    # Listeners
    listen_host: str = Field(default="0.0.0.0")
    modbus_port: int = Field(default=502)
    dnp3_port: int = Field(default=20000)
    bacnet_port: int = Field(default=47808)
    max_connections: int = Field(default=50)

    # Timeouts (seconds)
    session_timeout: float = Field(default=120.0)

    # Central server
    server_url: str = Field(default="http://127.0.0.1:8000")
    node_reg: str = Field(default="")  # one-time token generated from the dashboard
    grpc_host: str = Field(default="127.0.0.1")
    grpc_port: int = Field(default=50051)

    # Cert paths
    ca_cert_path: str = Field(default="./data/certs/ca.crt")
    node_cert_path: str = Field(default="./data/certs/node.crt")
    node_key_path: str = Field(default="./data/certs/node.key")

    # gRPC batching
    grpc_batch_size: int = Field(default=50)
    grpc_flush_interval: float = Field(default=5.0)

    # Logging
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
