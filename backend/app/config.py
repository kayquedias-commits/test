"""Deployment configuration loaded from environment variables / secrets manager.

This is the *deployment* tier of configuration: URLs, credentials, pool sizes,
limits and thresholds that are fixed for the lifetime of the process. Runtime,
change-controlled settings (fiscal calendars, per-jurisdiction precision rules,
retention policies, role/permission matrices) live in ``app_configuration``
records ("config-as-data") and are out of scope here.

The model is frozen and cached, so the resolved values — including
``ENVIRONMENT`` — are immutable for the process lifetime; a cached instance
serving a changed environment variable after boot is intentional.

This module is a dependency-free leaf: it imports only Pydantic and stdlib so
that API processes, generation workers and migrations all consume the same
validated contract. Unsafe production configurations raise here, at boot.
"""

from __future__ import annotations

import ipaddress
import re
import warnings
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import parse_qs

from pydantic import Field, SecretStr, TypeAdapter, ValidationInfo, field_validator, model_validator
from pydantic.networks import HttpUrl, PostgresDsn
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_HTTP_URL_ADAPTER: TypeAdapter[HttpUrl] = TypeAdapter(HttpUrl)

# Explicit-origin whitelist only: scheme + host (+ optional port). Rejects
# wildcards, "null", credentials, paths and trailing slashes.
_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9._-]+(:\d+)?$")

_PLACEHOLDER_SUBSTRINGS = (
    "change_me",
    "__from_secret_manager__",
    "placeholder",
    "todo",
    "fixme",
    "xxx",
    "1234",
    "admin",
)

_MIN_PRODUCTION_SECRET_LENGTH = 12

# RFC-1918 / loopback / link-local ranges — a config-time SSRF pre-check for
# outbound ports; runtime DNS-rebind protection belongs to the adapters.
_BLOCKED_PRODUCTION_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _query_of(url: object) -> dict[str, list[str]]:
    text = str(url)
    _, _, query = text.partition("?")
    return parse_qs(query, keep_blank_values=True)


class Settings(BaseSettings):
    """Validated, immutable deployment settings sourced from the environment."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        frozen=True,
    )

    # Runtime
    ENVIRONMENT: Literal["development", "staging", "production"]
    SERVICE_NAME: str = "finreport-backend"
    LOG_LEVEL: str = "INFO"
    METRICS_PORT: int = Field(8001, ge=1, le=65535)
    DATA_RESIDENCY_REGION: str
    GRACEFUL_SHUTDOWN_SECONDS: int = Field(30, ge=5, le=120)

    # Data tier
    DATABASE_URL: PostgresDsn
    DATABASE_READ_REPLICA_URL: PostgresDsn | None = None
    DB_POOL_SIZE: int = Field(20, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(10, ge=0, le=50)
    DB_POOL_RECYCLE: int = 3600
    DB_POOL_TIMEOUT: int = Field(5, ge=1, le=60)
    DB_AUDIT_POOL_SIZE: int = Field(5, ge=1, le=20)
    REDIS_URL: str

    # Auth — JWT_AUDIENCE also names the permission bundle the auth
    # middleware resolves for SoD (generation/approval/audit-mutation scopes
    # must not collapse into a single audience-scoped token).
    OIDC_ISSUER: HttpUrl
    OIDC_CLIENT_ID: str
    OIDC_CLIENT_SECRET: SecretStr
    OIDC_JWKS_URL: HttpUrl | None = None
    JWT_AUDIENCE: str
    JWT_ACCESS_TTL_SECONDS: int = Field(900, ge=60, le=3600)
    JWT_REFRESH_TTL_SECONDS: int = Field(28800, ge=3600, le=86400)
    REVOCATION_CHECK_WINDOW_SECONDS: int = Field(5, ge=0, le=60)

    # CORS — Assumed: wildcard-subdomain origins (e.g. https://*.example.com)
    # are a staging-only affordance; production requires explicit origins.
    CORS_ALLOWED_ORIGINS: Annotated[list[str], NoDecode]

    # External ports
    PDF_SERVICE_URL: HttpUrl | None = None
    PDF_SERVICE_API_KEY: SecretStr | None = None
    PDF_TIMEOUT_SECONDS: int = Field(15, ge=1, le=120)
    GL_SOURCE_BASE_URL: HttpUrl
    GL_SOURCE_KIND: Literal["mock_gl", "erp_gl"]
    GL_SOURCE_TIMEOUT_SECONDS: int = Field(8, ge=1, le=30)
    SMTP_URL: str | None = None

    # Rate limits
    RATE_LIMIT_AUTH_PER_MINUTE: int = Field(5, ge=1, le=60)
    RATE_LIMIT_GENERATE_PER_MINUTE: int = Field(30, ge=1, le=120)
    RATE_LIMIT_GET_PER_MINUTE: int = Field(200, ge=1, le=10000)
    RATE_LIMIT_DEFAULT_PER_MINUTE: int = Field(100, ge=1, le=10000)

    # Validation / precision defaults
    MAX_DATE_RANGE_YEARS: int = Field(5, ge=1, le=20)
    FUTURE_DATE_WINDOW_DAYS: int = Field(0, ge=0, le=365)
    DEFAULT_CURRENCY_PRECISION: int = Field(2, ge=0, le=8)
    DEFAULT_RATE_PRECISION: int = Field(4, ge=0, le=8)
    DEFAULT_ROUNDING: Literal[
        "ROUND_HALF_EVEN", "ROUND_HALF_UP", "ROUND_DOWN", "ROUND_CEILING", "ROUND_FLOOR"
    ] = "ROUND_HALF_EVEN"
    DEFAULT_NEGATIVE_CONVENTION: Literal["parentheses", "minus"] = "parentheses"

    # Async routing
    ASYNC_ROW_THRESHOLD: int = Field(100000, ge=1)
    ASYNC_RANGE_THRESHOLD_YEARS: int = Field(1, ge=1)
    WORKER_POOL_CAPACITY: int = Field(10, ge=1, le=100)
    EXPORT_MEMORY_CAP_MB: int = Field(512, ge=64, le=2048)

    # Audit
    AUDIT_OUTBOX_FLUSH_SECONDS: int = Field(5, ge=1, le=30)
    AUDIT_SYNC_FLUSH_MODE: Literal["outbox", "synchronous"] = "outbox"

    # Retention / scaling
    ARTIFACT_RETENTION_YEARS: int = Field(7, ge=7, le=30)
    AUDIT_RETENTION_YEARS: int = Field(7, ge=7, le=30)
    CLOSE_WINDOW_PEAK_SCALE_FACTOR: int = Field(3, ge=1, le=10)
    IDEMPOTENCY_KEY_TTL_HOURS: int = Field(24, ge=1, le=720)

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        """Accept a comma-separated env var (or a list) as a list of origins."""
        if value is None:
            return []
        if isinstance(value, str):
            # Empty segments are dropped: an "" origin is interpreted as
            # same-origin by some CORS middlewares.
            return [segment.strip() for segment in value.split(",") if segment.strip()]
        return value

    @field_validator(
        "SERVICE_NAME",
        "LOG_LEVEL",
        "DATA_RESIDENCY_REGION",
        "REDIS_URL",
        "OIDC_CLIENT_ID",
        "JWT_AUDIENCE",
        "SMTP_URL",
        "CORS_ALLOWED_ORIGINS",
        "OIDC_CLIENT_SECRET",
        "PDF_SERVICE_API_KEY",
        mode="after",
    )
    @classmethod
    def _reject_control_characters(cls, value: object, info: ValidationInfo) -> object:
        """Reject CR/LF/control chars so env values cannot forge JSON log lines."""
        if value is None:
            return value
        if isinstance(value, SecretStr):
            texts = [value.get_secret_value()]
        elif isinstance(value, str):
            texts = [value]
        elif isinstance(value, list):
            texts = [item for item in value if isinstance(item, str)]
        else:
            return value
        for text in texts:
            if not text.isprintable():
                # Field name only — never echo the value (may be a secret).
                raise ValueError(f"{info.field_name} must not contain control characters")
        return value

    @model_validator(mode="after")
    def _derive_jwks_url(self) -> "Settings":
        """Point OIDC_JWKS_URL at the issuer's discovery document when unset.

        The ``jwks_uri`` inside that document is fetched at runtime by the
        auth module — no network I/O happens at config-parse time.
        """
        if self.OIDC_JWKS_URL is None:
            derived = str(self.OIDC_ISSUER).rstrip("/") + "/.well-known/openid-configuration"
            object.__setattr__(self, "OIDC_JWKS_URL", _HTTP_URL_ADAPTER.validate_python(derived))
        return self

    @model_validator(mode="after")
    def _validate_auth_baseline(self) -> "Settings":
        """An empty audience disables ``aud`` validation in every environment."""
        if not self.JWT_AUDIENCE.strip():
            raise ValueError("JWT_AUDIENCE must be non-empty (aud validation would be a no-op)")
        return self

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def date_range_max_days(self) -> int:
        """Maximum report date range expressed in days."""
        return self.MAX_DATE_RANGE_YEARS * 365

    def async_threshold_exceeded(self, spans_years: float, estimated_rows: int) -> bool:
        """Pure sync/async routing predicate; values exactly at a threshold stay synchronous."""
        return (
            spans_years > self.ASYNC_RANGE_THRESHOLD_YEARS
            or estimated_rows > self.ASYNC_ROW_THRESHOLD
        )

    @model_validator(mode="after")
    def _validate_production_safety(self) -> "Settings":
        """Fail the boot of any production deployment that is unsafe to serve traffic."""
        if not self.is_production:
            return self

        for origin in self.CORS_ALLOWED_ORIGINS:
            if not origin or origin in {"*", "null"} or not _ORIGIN_RE.match(origin):
                raise ValueError(
                    "CORS_ALLOWED_ORIGINS must contain explicit scheme-qualified origins "
                    "in production (no wildcards, 'null', or empty entries)"
                )

        for name, value in self:
            if isinstance(value, SecretStr):
                secret = value.get_secret_value()
                if len(secret) < _MIN_PRODUCTION_SECRET_LENGTH:
                    raise ValueError(
                        f"{name} is shorter than {_MIN_PRODUCTION_SECRET_LENGTH} characters "
                        "in production"
                    )
                candidate = secret
            elif isinstance(value, str):
                candidate = value
            else:
                continue
            if any(token in candidate.lower() for token in _PLACEHOLDER_SUBSTRINGS):
                # Field name only in the message — never echo the offending value.
                raise ValueError(f"{name} contains a placeholder value in production")

        if not self.DATA_RESIDENCY_REGION.strip() or self.DATA_RESIDENCY_REGION.strip().lower() in {
            "*",
            "all",
        }:
            raise ValueError(
                "DATA_RESIDENCY_REGION must name a specific region in production "
                "(source of the 403 geo posture)"
            )

        for field_name in ("DATABASE_URL", "DATABASE_READ_REPLICA_URL"):
            url = getattr(self, field_name)
            if url is None:
                continue
            query = _query_of(url)
            ssl_modes = {mode.lower() for mode in query.get("sslmode", [])}
            if not (ssl_modes & {"require", "verify-ca", "verify-full"}) and "sslrootcert" not in query:
                raise ValueError(
                    f"{field_name} must set sslmode=require (or sslrootcert=) in production"
                )

        redis_query_keys = set(_query_of(self.REDIS_URL))
        if not str(self.REDIS_URL).startswith("rediss://") and "ssl" not in redis_query_keys:
            raise ValueError(
                "REDIS_URL must use the rediss:// scheme or an ssl=true query parameter "
                "in production"
            )

        if self.SMTP_URL is not None:
            smtp = self.SMTP_URL.lower()
            tls_ok = (
                smtp.startswith(("smtps://", "smtp+ssl://", "smtp+starttls://"))
                or "starttls=true" in smtp
                or "?ssl=true" in smtp
            )
            if not tls_ok:
                raise ValueError(
                    "SMTP_URL must use a TLS-capable scheme (smtps/smtp+ssl/smtp+starttls "
                    "or starttls=true) in production"
                )

        for field_name in ("GL_SOURCE_BASE_URL", "PDF_SERVICE_URL"):
            url = getattr(self, field_name)
            if url is None or url.host is None:
                continue
            try:
                host_ip = ipaddress.ip_address(url.host.strip("[]"))
            except ValueError:
                continue  # Hostname, not an IP literal; runtime adapters re-check DNS answers.
            if any(host_ip in network for network in _BLOCKED_PRODUCTION_NETWORKS):
                raise ValueError(
                    f"{field_name} must not target a private or loopback address in production"
                )

        if self.DEFAULT_ROUNDING != "ROUND_HALF_EVEN":
            warnings.warn(
                "DEFAULT_ROUNDING is not ROUND_HALF_EVEN; banker's rounding is the "
                "GAAP/IFRS-conformant default for aggregate financial reporting",
                UserWarning,
                stacklevel=1,
            )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide Settings singleton (O(1) after first boot).

    Tests construct ``Settings(...)`` directly to bypass this cache.
    """
    return Settings()
