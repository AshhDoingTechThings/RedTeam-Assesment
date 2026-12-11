"""Central configuration. Every value comes from the environment (or .env); nothing secret is hard-coded."""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RT_", env_file=".env", extra="ignore")

    environment: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "RED TEAM AI"
    api_base_url: str = "http://localhost:8000"
    web_origin: str = "http://localhost:3000"

    database_url: str = "postgresql+psycopg://redteam:redteam@localhost:5432/redteam"
    redis_url: str | None = "redis://localhost:6379/0"

    # Key material. In production these come from a KMS/secret manager via env injection.
    # master_key protects the credential vault and evidence objects (AES-256-GCM, HKDF-derived subkeys).
    master_key: SecretStr = Field(default=SecretStr(""))
    # Signs authorization records and scanner job envelopes (HMAC-SHA256).
    signing_key: SecretStr = Field(default=SecretStr(""))
    # Seals credentials for the scanner plane only; the control plane encrypts, scanners decrypt.
    scanner_key: SecretStr = Field(default=SecretStr(""))
    # Scanner job envelopes are signed with Ed25519. The control plane holds the private key (base64url seed, 32
    # bytes) and its key id; scanner workers hold only public keys: {"key-id": "base64url public key", ...}.
    job_signing_key: SecretStr = Field(default=SecretStr(""))
    job_signing_key_id: str = ""
    job_verify_keys: dict[str, str] = Field(default_factory=dict)

    session_ttl_minutes: int = 480
    session_idle_minutes: int = 60
    cookie_secure: bool = True
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    api_rate_limit_per_minute: int = 300
    rate_limit_user_per_minute: int = 600
    rate_limit_org_per_minute: int = 3000
    # Reverse proxies (web portal, ingress) whose X-Forwarded-For is trusted for client-IP attribution.
    # Empty: X-Forwarded-For is ignored and the TCP peer address is used.
    trusted_proxy_cidrs: list[str] = Field(default_factory=list)

    # Execution
    # celery: worker pools (staging/production); inline: background thread in the API process (single-node dev);
    # sync: run in the caller's thread (tests, CLI demos)
    execution_mode: Literal["inline", "celery", "sync"] = "inline"
    scanner_job_ttl_seconds: int = 900
    default_tool_timeout_seconds: int = 600
    max_tool_output_bytes: int = 20 * 1024 * 1024
    outbound_user_agent: str = "RedTeamAI-Assessment/0.1 (+authorized-security-assessment)"

    # Object storage
    storage_backend: Literal["local", "s3"] = "local"
    storage_local_path: str = "./var/objects"
    s3_endpoint: str = "localhost:9000"
    s3_bucket: str = "redteam-evidence"
    s3_access_key: SecretStr = Field(default=SecretStr(""))
    s3_secret_key: SecretStr = Field(default=SecretStr(""))
    s3_secure: bool = False

    # AI
    llm_provider: Literal["none", "anthropic"] = "none"
    llm_model: str = "claude-opus-5-5"
    llm_max_untrusted_chars: int = 4000

    # Platform-wide safety rails
    # External Discovery mode never reaches private networks. The only exception is the local security lab in
    # development/test (ignored in staging/production).
    black_box_lab_cidrs: list[str] = Field(default_factory=list)
    black_box_daily_limit_per_org: int = 25
    black_box_hourly_limit_per_target: int = 3
    public_intel_external_lookups: bool = True  # crt.sh certificate transparency and OSV advisory queries
    ct_log_url: str = "https://crt.sh"
    osv_api_url: str = "https://api.osv.dev"
    allow_private_targets_globally: bool = False  # never true in production; private targets need per-policy CIDRs
    dns_timeout_seconds: float = 5.0

    otel_exporter_endpoint: str | None = None
    # Bearer token Prometheus must present on /metrics. Unset: open in development, disabled in staging/production.
    metrics_token: SecretStr = Field(default=SecretStr(""))

    @field_validator("database_url")
    @classmethod
    def _normalize_db(cls, v: str) -> str:
        if v.startswith("postgresql://"):
            return v.replace("postgresql://", "postgresql+psycopg://", 1)
        return v

    def _key(self, secret: SecretStr, label: str) -> bytes:
        raw = secret.get_secret_value()
        if not raw:
            if self.environment in ("production", "staging"):
                raise RuntimeError(f"RT_{label.upper()} must be configured in {self.environment}")
            # Deterministic development-only key so local runs work; refused in staging/production.
            raw = f"insecure-development-{label}-key"
        try:
            decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            if len(decoded) >= 32:
                return decoded[:32]
        except (ValueError, TypeError):  # not base64: fall through and derive from the raw passphrase
            pass
        return hashlib.sha256(raw.encode()).digest()

    @property
    def master_key_bytes(self) -> bytes:
        return self._key(self.master_key, "master_key")

    @property
    def signing_key_bytes(self) -> bytes:
        return self._key(self.signing_key, "signing_key")

    @property
    def scanner_key_bytes(self) -> bytes:
        return self._key(self.scanner_key, "scanner_key")

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()
