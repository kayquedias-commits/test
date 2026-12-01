"""Wire-contract DTOs for the configuration, fiscal-calendar, data-source and
notification endpoint families (Module C interface adapters).

Response shapes are declared here and attached to routes via ``response_model``;
routers must return ``model_dump(mode="json", by_alias=True)`` output only. No
ORM or domain types cross this boundary — DTO<->domain translation lives in the
module-level mappers at the bottom of this file.
"""

from __future__ import annotations

import ipaddress
import json
import re
import zoneinfo
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal, Protocol

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from app.interface.schemas.common import PageEnvelope

_WIRE_CONFIG = ConfigDict(from_attributes=True, extra="forbid", str_strip_whitespace=True)

_CONFIG_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_CREDENTIAL_REF_RE = re.compile(r"^[A-Za-z0-9_/:-]{1,255}$")
# HTTPS only, host label + optional port + opaque path. Scheme allowlist is the
# DTO-boundary SSRF guard (CWE-918); the connector re-validates post-DNS.
_ENDPOINT_RE = re.compile(r"^https://[A-Za-z0-9.\-_]+(:[0-9]{1,5})?(/[A-Za-z0-9._/:\-]*)?$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

_MAX_CONFIG_VALUE_BYTES = 32768
_MAX_CONFIG_DEPTH = 5
_MAX_CONFIG_KEYS = 50
_MAX_PERIODS = 60
_MAX_HOLIDAYS = 400
_HOLIDAY_MIN = date(1900, 1, 1)
_HOLIDAY_MAX = date(2100, 12, 31)


def _validate_config_key(value: str) -> str:
    if not _CONFIG_KEY_RE.match(value) or ".." in value:
        raise ValueError("key must match ^[a-z0-9][a-z0-9._-]{0,127}$ without '..'")
    return value


def _check_config_leaves(node: Any, depth: int) -> None:
    """Reject over-deep nesting and non-JSON-native leaves (CWE-770, OWASP A08)."""
    if depth > _MAX_CONFIG_DEPTH:
        raise ValueError(f"configuration value nesting exceeds {_MAX_CONFIG_DEPTH} levels")
    if isinstance(node, dict):
        for key, child in node.items():
            if not isinstance(key, str):
                raise ValueError("configuration value keys must be strings")
            _check_config_leaves(child, depth + 1)
    elif isinstance(node, list):
        for child in node:
            _check_config_leaves(child, depth + 1)
    elif node is not None and not isinstance(node, (str, int, float)):
        raise ValueError("configuration values must be JSON scalars, lists or objects")


def _validate_config_value(value: dict[str, Any]) -> dict[str, Any]:
    """Bound the shape of an otherwise-open config payload.

    Semantic precision rules stay in the domain (``PrecisionConfig``); this only
    rejects structurally impossible or resource-exhausting payloads, failing
    fast on ``currency_dp``/``rate_dp`` with field-level detail.
    """
    if len(value) > _MAX_CONFIG_KEYS:
        raise ValueError(f"configuration value may declare at most {_MAX_CONFIG_KEYS} keys")
    try:
        serialized = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("configuration value must be JSON-serializable") from exc
    if len(serialized.encode("utf-8")) > _MAX_CONFIG_VALUE_BYTES:
        raise ValueError(f"configuration value exceeds {_MAX_CONFIG_VALUE_BYTES} bytes")
    _check_config_leaves(value, 1)
    for dp_field in ("currency_dp", "rate_dp"):
        if dp_field in value:
            dp = value[dp_field]
            if isinstance(dp, bool) or not isinstance(dp, int) or not 0 <= dp <= 8:
                raise ValueError(f"{dp_field} must be an integer between 0 and 8")
    return value


def _require_utc_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("timezone-aware UTC datetime required")
    return value


def _serialize_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat()


def _require_known_timezone(value: str) -> str:
    # Constructability is the exact-membership test: on slim images where
    # available_timezones() is empty, membership checks would be vacuously
    # permissive, so ZoneInfo construction is the authoritative allowlist.
    try:
        zoneinfo.ZoneInfo(value)
    except Exception as exc:  # zoneinfo raises ZoneInfoNotFoundError / ValueError
        raise ValueError("cutoff_tz must be a known IANA timezone") from exc
    return value


def _validate_credential_reference(value: str) -> str:
    if not _CREDENTIAL_REF_RE.match(value):
        raise ValueError("credential_reference must match ^[A-Za-z0-9_/:-]{1,255}$")
    if value.startswith("/") or ".." in value or "//" in value or "://" in value:
        raise ValueError("credential_reference must be a relative secrets-manager path or key id")
    return value


def _validate_endpoint(value: str) -> str:
    if len(value) > 512:
        raise ValueError("endpoint must be at most 512 characters")
    match = _ENDPOINT_RE.match(value)
    if not match:
        raise ValueError("endpoint must be an https:// URL without userinfo, query or fragment")
    authority = value[len("https://"):].split("/", 1)[0]
    host = authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority
    stripped = host.strip("[]")
    if _IPV4_RE.match(stripped) or ":" in stripped:
        try:
            address = ipaddress.ip_address(stripped)
        except ValueError as exc:
            raise ValueError("endpoint host is not a valid address") from exc
        if not address.is_global:
            raise ValueError("endpoint host must not be a loopback, private or link-local address")
    return value


class ConfigurationDTO(BaseModel):
    """A versioned configuration record (config-as-data read shape)."""

    model_config = _WIRE_CONFIG

    key: str
    value: dict[str, Any]
    version: int = Field(ge=1)
    superseded_by: str | None = Field(default=None, max_length=128)
    updated_at_utc: datetime | None = None
    updated_by: str | None = Field(default=None, max_length=128)

    @field_validator("key")
    @classmethod
    def _valid_key(cls, v: str) -> str:
        return _validate_config_key(v)

    @field_validator("value")
    @classmethod
    def _bounded_value(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_config_value(v)

    @field_serializer("updated_at_utc")
    def _dump_updated_at(self, v: datetime | None) -> str | None:
        return _serialize_utc(v)


class ConfigurationPutDTO(BaseModel):
    """Configuration write body; ``expected_version`` is the optimistic-concurrency guard."""

    model_config = _WIRE_CONFIG

    value: dict[str, Any]
    expected_version: int | None = Field(default=None, ge=1)
    note: str | None = Field(default=None, max_length=500)

    @field_validator("value")
    @classmethod
    def _bounded_value(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_config_value(v)


class FiscalPeriodDTO(BaseModel):
    """A single fiscal period edge pair — value object, UTC-anchored by invariant."""

    model_config = _WIRE_CONFIG

    label: str = Field(min_length=1, max_length=64)
    start_utc: AwareDatetime
    end_utc: AwareDatetime

    @field_validator("start_utc", "end_utc")
    @classmethod
    def _must_be_utc(cls, v: datetime) -> datetime:
        return _require_utc_aware(v)

    @model_validator(mode="after")
    def _ordered(self) -> "FiscalPeriodDTO":
        if self.start_utc >= self.end_utc:
            raise ValueError("end_utc must be after start_utc")
        return self

    @field_serializer("start_utc", "end_utc")
    def _dump_edges(self, v: datetime) -> str:
        return _serialize_utc(v)


class _FiscalCalendarFields(BaseModel):
    """Shared field set for fiscal-calendar read and upsert shapes."""

    model_config = _WIRE_CONFIG

    jurisdiction: str = Field(min_length=1, max_length=64)
    fy_start_month: int = Field(ge=1, le=12)
    periods: list[FiscalPeriodDTO] = Field(max_length=_MAX_PERIODS)
    holidays: list[date] = Field(max_length=_MAX_HOLIDAYS)
    cutoff_tz: str

    @field_validator("cutoff_tz")
    @classmethod
    def _valid_tz(cls, v: str) -> str:
        return _require_known_timezone(v)

    @field_validator("holidays")
    @classmethod
    def _valid_holiday_window(cls, v: list[date]) -> list[date]:
        for day in v:
            if not _HOLIDAY_MIN <= day <= _HOLIDAY_MAX:
                raise ValueError("holiday dates must fall between 1900-01-01 and 2100-12-31")
        return v


class FiscalCalendarDTO(_FiscalCalendarFields):
    """Admin-maintained fiscal calendar: the sole definer of report period edges."""

    calendar_id: str
    version: int | None = Field(default=None, ge=1)


class FiscalCalendarUpsertDTO(_FiscalCalendarFields):
    """Calendar upsert body — identity comes from ``jurisdiction``, not the client."""


class DataSourceDTO(BaseModel):
    """Data-source connection *metadata* only; credential material is never carried."""

    model_config = _WIRE_CONFIG

    source_id: str
    kind: str = Field(min_length=1, max_length=32)
    endpoint: str = Field(min_length=1, max_length=512)
    credential_reference: str = Field(min_length=1, max_length=255)
    schema_contract_id: str | None = Field(default=None, max_length=128)
    timeout_seconds: float = Field(ge=1.0, le=120.0)
    breaker_threshold: int = Field(ge=1, le=50)
    freshness_minutes: int = Field(ge=1, le=10080)
    fresh_until_utc: datetime | None = None
    stale: bool = False
    health: Literal["healthy", "degraded", "unavailable", "unknown"] = "unknown"

    @field_validator("endpoint")
    @classmethod
    def _valid_endpoint(cls, v: str) -> str:
        return _validate_endpoint(v)

    @field_validator("credential_reference")
    @classmethod
    def _valid_credential_reference(cls, v: str) -> str:
        return _validate_credential_reference(v)

    @field_serializer("fresh_until_utc")
    def _dump_fresh_until(self, v: datetime | None) -> str | None:
        return _serialize_utc(v)


class DataSourceUpsertDTO(BaseModel):
    """Data-source write body — declares no credential-material field of any name.

    Combined with ``extra="forbid"``, a payload carrying ``password``/``token``
    is a schema-level 422 (``extra_forbidden``) and can never reach persistence;
    only a secrets-manager reference crosses the wire.
    """

    model_config = _WIRE_CONFIG

    kind: str = Field(min_length=1, max_length=32)
    endpoint: str = Field(min_length=1, max_length=512)
    credential_reference: str = Field(min_length=1, max_length=255)
    schema_contract_id: str | None = Field(default=None, max_length=128)
    timeout_seconds: float = Field(ge=1.0, le=120.0)
    breaker_threshold: int = Field(ge=1, le=50)
    freshness_minutes: int = Field(ge=1, le=10080)

    @field_validator("endpoint")
    @classmethod
    def _valid_endpoint(cls, v: str) -> str:
        return _validate_endpoint(v)

    @field_validator("credential_reference")
    @classmethod
    def _valid_credential_reference(cls, v: str) -> str:
        return _validate_credential_reference(v)


class NotificationDTO(BaseModel):
    """One entry in the per-user notification feed (frontend bell badge)."""

    model_config = _WIRE_CONFIG

    id: str
    type: Literal[
        "report_generated",
        "report_pending_review",
        "report_approved",
        "report_rejected",
        "export_ready",
        "schedule_missed",
        "system",
    ]
    message: str = Field(min_length=1, max_length=500)
    report_id: str | None = None
    read: bool = False
    created_at_utc: datetime

    @field_serializer("created_at_utc")
    def _dump_created_at(self, v: datetime) -> str:
        return _serialize_utc(v)


NotificationPageDTO = PageEnvelope[NotificationDTO]
NotificationPageDTO.model_rebuild()


class NotificationReadResponseDTO(BaseModel):
    """Read-mark result with denormalized bell-badge count (one round-trip)."""

    model_config = _WIRE_CONFIG

    id: str
    read: bool
    unread_count: int = Field(ge=0)


class FiscalPeriodView(Protocol):
    """Structural view of a domain fiscal period (keeps this module domain-free)."""

    label: str
    start_utc: datetime
    end_utc: datetime


class FiscalCalendarView(Protocol):
    """Structural view of the domain ``FiscalCalendar`` aggregate."""

    calendar_id: str
    jurisdiction: str
    fy_start_month: int
    cutoff_tz: str
    version: int
    periods: list[FiscalPeriodView]
    holidays: list[date]


class DataSourceView(Protocol):
    """Structural view of the domain data-source configuration record."""

    source_id: str
    kind: str
    endpoint: str
    credential_reference: str
    schema_contract_id: str | None
    timeout_seconds: float
    breaker_threshold: int
    freshness_minutes: int
    fresh_until_utc: datetime | None
    stale: bool
    health: str


def from_domain_fiscal_calendar(calendar: FiscalCalendarView) -> FiscalCalendarDTO:
    """Map a domain fiscal calendar (any structurally compatible record) to its DTO."""
    return FiscalCalendarDTO(
        calendar_id=str(calendar.calendar_id),
        jurisdiction=calendar.jurisdiction,
        fy_start_month=calendar.fy_start_month,
        periods=[
            FiscalPeriodDTO(label=p.label, start_utc=p.start_utc, end_utc=p.end_utc)
            for p in calendar.periods
        ],
        holidays=list(calendar.holidays),
        cutoff_tz=calendar.cutoff_tz,
        version=calendar.version,
    )


def from_domain_data_source(source: DataSourceView) -> DataSourceDTO:
    """Map a domain data-source record to its wire DTO (reference, never secret)."""
    return DataSourceDTO(
        source_id=str(source.source_id),
        kind=source.kind,
        endpoint=source.endpoint,
        credential_reference=source.credential_reference,
        schema_contract_id=source.schema_contract_id,
        timeout_seconds=source.timeout_seconds,
        breaker_threshold=source.breaker_threshold,
        freshness_minutes=source.freshness_minutes,
        fresh_until_utc=source.fresh_until_utc,
        stale=source.stale,
        health=source.health,
    )
