"""Application configuration via pydantic-settings (reads from .env)."""
from functools import lru_cache
from pathlib import Path

from pydantic import Field, computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Server
    host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8000)
    grpc_port: int = Field(default=50051)
    log_level: str = Field(default="INFO")

    # Database
    db_path: str = Field(default="./data/honeypot.db")

    # CA
    ca_key_pass: str = Field(default="change_me_in_production")
    ca_cert_path: str = Field(default="./data/ca/root_ca.crt")
    ca_key_path: str = Field(default="./data/ca/root_ca.key")
    server_cert_path: str = Field(default="./data/ca/server.crt")
    server_key_path: str = Field(default="./data/ca/server.key")

    # Management API key (X-Api-Key header). Empty = auth disabled (dev only).
    management_api_key: str = Field(default="")
    # Dashboard credentials
    dashboard_user: str = Field(default="admin")
    dashboard_password: str = Field(default="")
    # Session signing key (required when DASHBOARD_PASSWORD is set)
    session_secret: str = Field(default="")
    # TOTP secret (base32). Empty = MFA disabled.
    totp_secret: str = Field(default="")
    # Set True when serving behind a TLS-terminating proxy in production
    https_only: bool = Field(default=False)
    # Validity period in days for the server TLS certificate
    server_cert_validity_days: int = Field(default=825)

    # Geo enrichment
    geo_api_url: str = Field(default="https://ip-api.com/json")
    geo_timeout_seconds: int = Field(default=2)

    @computed_field
    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path}"

    @computed_field
    @property
    def ca_dir(self) -> Path:
        return Path(self.ca_cert_path).parent


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
