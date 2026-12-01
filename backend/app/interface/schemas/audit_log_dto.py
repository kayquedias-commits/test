"""Interface-layer DTOs for audit-log querying and sealed-trail export.

Query-parameter shaping and export contracts for the Compliance/audit surface
(GET /api/v1/audit-logs, POST /api/v1/audit-logs/export, workflow §4.4). This
DTO is the sole sanctioned filter surface against the immutable, append-only
audit store: only indexed composite dimensions (actor+ts, action+ts,
resource+ts) can constrain the scan — no free-text vectors. Datetimes are
normalized to UTC here, the last boundary before the application layer (§2.4).

Leaf of the interface layer: imports only Pydantic, stdlib, and the shared
primitives in ``common.py``. ``to_query()`` lazily imports the application-layer
``AuditQuery`` frozen dataclass (Interface -> Application is an inward,
dependency-rule-legal edge; deferring the import keeps this module loadable
independently of the use-case module).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.interface.schemas.common import PageEnvelope

# String-literal allowlist mirroring the domain event-type vocabulary
# (app/domain/events.py). Kept as literals — never import domain event classes
# here (dependency rule). The two lists MUST stay in sync; adding a domain
# event requires a new member here AND a DB CHECK-constraint migration.
AuditActionLiteral = Literal[
    "report.generated",
    "report.approved",
    "report.rejected",
    "report.exported",
    "report.annotated",
    "user.created",
    "user.updated",
    "user.deactivated",
    "permission.changed",
    "role.changed",
    "config.updated",
    "calendar.updated",
    "template.created",
    "template.updated",
    "template.schedule_updated",
    "template.schedule_missed",
    "audit.exported",
    "login",
]

AuditOutcomeLiteral = Literal["success", "failure", "denied"]

# OIDC `sub` grammar: opaque actor/resource ids only (CWE-20). A format check,
# not just a length cap — keeps control characters out of parameterized
# predicates and log output.
_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9\-_.:]{1,64}$")
# Opaque base64url cursor token (unpadded, no '='): never parsed client-side,
# decoded only by interface/pagination.py before parameterized binding.
_CURSOR_RE = re.compile(r"^[A-Za-z0-9_\-]{1,512}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
# Server-generated export names only: prevents path traversal (CWE-22) and
# Content-Disposition injection via crafted filenames.
_FILENAME_RE = re.compile(r"^[a-z0-9\-_.]+\.json$")

# §5.3 max queryable date-range width (configurable in production; default 5 y)
# against a multi-million-row 7-year store (CWE-400).
_MAX_RANGE = timedelta(days=1825)
# Small skew tolerance so a slightly-future client clock is not a hard failure.
_FUTURE_TOLERANCE = timedelta(days=1)


def _utcnow() -> datetime:
    """Return the current time as a tz-aware UTC datetime."""
    return datetime.now(timezone.utc)


def _ensure_utc(value: datetime | None) -> datetime | None:
    """Reject naive datetimes and normalize aware ones to UTC.

    Naive input is a hard rejection, not silently coerced: assuming a server
    local zone would mask client bugs and create timezone-skew audit gaps
    (§2.4 UTC storage rule, §7 fiscal-cutoff edge case).
    """
    if value is None:
        return None
    if value.tzinfo is None:
        raise ValueError("datetimes must include a UTC offset")
    return value.astimezone(timezone.utc)


def _validate_range(from_: datetime | None, to_: datetime | None) -> None:
    """Enforce ordering, max-width, and bounded-future on a supplied range."""
    if from_ is not None and to_ is not None:
        if from_ > to_:
            raise ValueError("'from' must be <= 'to'")
        if (to_ - from_) > _MAX_RANGE:
            raise ValueError(f"date range must not exceed {_MAX_RANGE.days} days")
    if from_ is not None and from_ > _utcnow() + _FUTURE_TOLERANCE:
        raise ValueError("'from' must not be in the future")


class AuditQueryParams(BaseModel):
    """Query-string DTO for GET /api/v1/audit-logs (bound via ``Depends``).

    ``populate_by_name`` lets tests and internal mappers construct the model
    with the Python field names (``from_``/``to_``) while the public query
    grammar stays HTTP-idiomatic (``?from=...&to=...``). No payload fields, no
    jurisdiction/scope field: authorization context is injected by middleware
    after ``to_query()`` and can never be widened from the wire.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)

    user_id: str | None = Field(default=None, pattern=_OPAQUE_ID_RE.pattern)
    from_: datetime | None = Field(default=None, alias="from")
    to_: datetime | None = Field(default=None, alias="to")
    action: AuditActionLiteral | None = None
    resource_id: str | None = Field(default=None, pattern=_OPAQUE_ID_RE.pattern)
    cursor: str | None = Field(default=None, pattern=_CURSOR_RE.pattern)
    # §4.1 cursor pagination: limit clamped at the schema boundary; the use
    # case re-clamps defensively. Query binding delivers strings, so coercion
    # is intentional — only the le=200 bound is strict.
    limit: int = Field(default=50, ge=1, le=200)

    @field_validator("from_", "to_")
    @classmethod
    def _utc_required(cls, v: datetime | None) -> datetime | None:
        return _ensure_utc(v)

    @model_validator(mode="after")
    def _bounded_range(self) -> "AuditQueryParams":
        _validate_range(self.from_, self.to_)
        return self

    def to_query(self):
        """Map the HTTP shape onto the application-layer ``AuditQuery``.

        Single sanctioned translation point (ports-and-adapters): no other code
        path may bypass it. ``None`` filters pass through unchanged — the use
        case applies the caller's jurisdiction/row-level scope independently of
        which filters were supplied, so omitting a filter never drops an RLS
        predicate.
        """
        from app.application.use_cases.query_audit_log import AuditQuery

        return AuditQuery(
            actor_id=self.user_id,
            from_utc=self.from_,
            to_utc=self.to_,
            action=self.action,
            resource_id=self.resource_id,
            cursor=self.cursor,
            limit=min(self.limit, 200),
        )


class AuditLogEntryDTO(BaseModel):
    """Read-only list projection of an immutable ``AuditLogEntry``.

    Deliberately carries no payload/details/metadata field: full event payloads
    (PII, financial identifiers) appear only inside the sealed export bundle.
    ``extra='forbid'`` turns any accidental field leaking from the ORM-to-DTO
    mapper into a hard error rather than silent exposure. ``prev_hash`` /
    ``entry_hash`` are SHA-256 digests — zero PII — exposed so auditors can
    spot-check chain integrity without a full export.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: AuditActionLiteral
    actor_id: str = Field(pattern=_OPAQUE_ID_RE.pattern)
    resource_id: str | None = Field(default=None, pattern=_OPAQUE_ID_RE.pattern)
    # Redundant with event_type for wire-format stability; lets the two diverge
    # later (e.g. "attempted" vs "completed") without a breaking change.
    action: AuditActionLiteral
    timestamp_utc: datetime
    correlation_id: str = Field(min_length=1, max_length=64)
    outcome: AuditOutcomeLiteral
    prev_hash: str = Field(pattern=_SHA256_HEX_RE.pattern)
    entry_hash: str = Field(pattern=_SHA256_HEX_RE.pattern)


AuditLogPage = PageEnvelope[AuditLogEntryDTO]


class AuditExportRequestDTO(BaseModel):
    """Body DTO for POST /api/v1/audit-logs/export (Compliance/Admin-scoped).

    Unlike the list query, BOTH date bounds are mandatory: the export performs
    a full sequential chain-walk over the bounded set, and an open-ended
    request would be an unbounded 7-year scan. No ``limit``/``cursor`` — the
    date-range constraint IS the bound. Only ``json`` is supported in v1; any
    future format must be added to the Literal behind an explicit review.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)

    user_id: str | None = Field(default=None, pattern=_OPAQUE_ID_RE.pattern)
    from_: datetime | None = Field(default=None, alias="from")
    to_: datetime | None = Field(default=None, alias="to")
    action: AuditActionLiteral | None = None
    resource_id: str | None = Field(default=None, pattern=_OPAQUE_ID_RE.pattern)
    format: Literal["json"] = "json"

    @field_validator("from_", "to_")
    @classmethod
    def _utc_required(cls, v: datetime | None) -> datetime | None:
        return _ensure_utc(v)

    @model_validator(mode="after")
    def _closed_range_required(self) -> "AuditExportRequestDTO":
        if self.from_ is None or self.to_ is None:
            raise ValueError("export requires both 'from' and 'to' bounds")
        _validate_range(self.from_, self.to_)
        return self


class AuditExportResponseDTO(BaseModel):
    """Metadata envelope for a verified, sealed audit-trail export.

    The JSON bundle itself is the streamed response body
    (``Content-Disposition: attachment``); this DTO accompanies it so auditors
    can verify the bundle out-of-band. Constructed ONLY on the
    chain-verification-success path: a broken chain maps to the RFC 7807
    envelope in ``interface/errors.py`` with no forensic detail (no break index
    or hash) in the client response. ``terminal_hash`` anchors the exported
    subset, not the full 7-year chain, so a subset query cannot leak current
    chain state.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    # Server-generated name (e.g. audit_trail_<from>_<to>_<hash8>.json);
    # validated so a mapper bug fails loudly instead of leaking a crafted name.
    filename: str = Field(pattern=_FILENAME_RE.pattern)
    # Literal, never open str: a client-influenced content type could be
    # re-interpreted as HTML by a proxy or browser (CWE-79).
    content_type: Literal["application/json; charset=utf-8"]
    entry_count: int = Field(ge=0)
    chain_verified: bool
    terminal_hash: str = Field(pattern=_SHA256_HEX_RE.pattern)
