"""Telnet honeypot node configuration."""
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
    node_name: str = Field(default="telnet-node-01")
    node_ip: str = Field(default="127.0.0.1")

    # Telnet listener
    telnet_host: str = Field(default="0.0.0.0")
    telnet_port: int = Field(default=2323)
    max_connections: int = Field(default=50)

    # Timeouts (seconds)
    iac_timeout: float = Field(default=3.0)
    auth_timeout: float = Field(default=30.0)
    session_timeout: float = Field(default=120.0)
    read_timeout: float = Field(default=10.0)

    # Persona: busybox | cisco | generic
    persona: str = Field(default="busybox")

    # Credential behaviour
    accept_weak_creds: bool = Field(default=True)
    disconnect_on_exploit: bool = Field(default=True)
    max_auth_attempts: int = Field(default=3)

    # Central server
    server_url: str = Field(default="http://127.0.0.1:8000")
    node_reg: str = Field(default="")  # one-time token generated from the dashboard
    grpc_host: str = Field(default="127.0.0.1")
    grpc_port: int = Field(default=50051)

    # Cert paths
    ca_cert_path: str = Field(default="./data/ca.crt")
    node_cert_path: str = Field(default="./data/node.crt")
    node_key_path: str = Field(default="./data/node.key")

    # gRPC batching
    grpc_batch_size: int = Field(default=50)
    grpc_flush_interval: float = Field(default=5.0)

    # Logging
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
