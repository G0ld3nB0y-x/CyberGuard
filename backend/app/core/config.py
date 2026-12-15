from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"  # development | test | production
    database_url: str = "postgresql+psycopg://cyberguard:cyberguard@localhost:5432/cyberguard"
    secret_key: str = Field(min_length=32)  # REQUIRED: no default on purpose

    access_token_minutes: int = 15
    refresh_token_days: int = 14
    email_token_hours: int = 24
    reset_token_minutes: int = 60
    invitation_days: int = 7

    cors_origins: str = "http://localhost:3000"
    frontend_url: str = "http://localhost:3000"
    cookie_secure: bool = False  # MUST be True behind HTTPS (production)

    require_email_verification: bool = True
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    rate_limit_enabled: bool = True

    # Assets / outbound safety
    max_assets_per_org: int = 500
    # Explicit internal deployment mode: allows RFC1918/ULA targets. Loopback, link-local and
    # cloud-metadata addresses stay blocked in every mode.
    internal_deployment_mode: bool = False
    verification_timeout_seconds: int = 5
    challenge_ttl_days: int = 7
    dns_resolvers: str = ""  # optional comma-separated resolvers for TXT checks (default: system)

    # Scans
    redis_url: str = "redis://localhost:6379/0"
    scan_execution_mode: str = "celery"  # celery (isolated worker) | inline (dev/tests only, refused in production)
    max_targets_per_scan: int = 20
    max_active_scans_per_org: int = 2
    scan_cooldown_minutes: int = 5       # minimum delay between two scans of the same asset
    scan_job_ttl_minutes: int = 30       # the scanner refuses jobs older than this (revocation window)
    scan_stuck_minutes: int = 45         # queued/running scans older than this are marked failed

    # Reports
    max_reports_per_org: int = 100
    report_max_findings: int = 100       # detailed findings in one PDF (the rest is summarised)

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "CyberGuard <no-reply@cyberguard.local>"

    @field_validator("secret_key")
    @classmethod
    def _reject_placeholder(cls, v: str) -> str:
        if v.lower().startswith("change-me"):
            raise ValueError("SECRET_KEY must be replaced by a real random value")
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
