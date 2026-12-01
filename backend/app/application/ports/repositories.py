"""Application-layer repository ports — the single access contract per persisted table.

Every table created by ``0001_initial_schema`` has exactly one port here, so every
capability is implementable and testable with in-memory fakes and the persistence
engine stays swappable (Dependency Rule, section 3.1). Standard library and
``app.domain`` imports only: no session, engine, row-mapper, HTTP or cache type
crosses any signature; the import-boundary test and ``mypy --strict`` enforce that.

Negative space is contractual, mirroring ``app/application/ports/audit_log_repository.py``:

* ``ReportArtifactRepository`` has no update/patch/overwrite. Artifact content is
  write-once and a re-export appends a new row, so the only removal here is
  ``delete_expired`` -- regulation-mandated disposal after the retention horizon,
  not a general delete (a general delete would make section 6.1's 7-year floor an
  application-layer option).
* ``NotificationRepository`` mutates one column only (``read_at_utc``); it has no
  delete and no content update, which is what keeps the feed usable as evidence of
  what a user was told and when.
* ``IdempotencyKeyRepository`` has no free-form update and no ``set_state``: the
  reservation moves only through ``reserve`` / ``record_response`` / ``release`` /
  ``purge_expired``.

Method signatures are synchronous -- the minimal contract the shipped adapters
satisfy. An async adapter or use case wraps that same contract rather than
widening the port, so a fake and the Postgres adapter stay interchangeable
(section 10).

The carriers defined here (``Page``, the filter/sort value objects,
``RlsPredicate``/``RlsScope``, ``ConfigurationRecord``) are the shared vocabulary
the sibling port modules reuse, so two modules never invent two names for one
row-level-security scope or one page shape.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, unique
from typing import Any, Final, Generic, Literal, TypeVar, get_args

from app.domain.entities.data_source_config import DataSourceConfig
from app.domain.entities.fiscal_calendar import FiscalCalendar
from app.domain.entities.generation_job import GenerationJob, JobState
from app.domain.entities.report import Report
from app.domain.entities.report_template import ReportTemplate, ScheduleConfig
from app.domain.entities.user import User
from app.domain.errors import DomainError
from app.domain.events import AnyDomainEvent
from app.domain.value_objects.export_format import ExportFormat

__all__ = [
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "NOTIFICATION_EVENT_TYPES",
    "AppConfigurationRepository",
    "ConfigurationRecord",
    "DataSourceConfigRepository",
    "FiscalCalendarRepository",
    "GenerationJobRepository",
    "IdempotencyKeyRepository",
    "IdempotencyRecord",
    "IdempotencyReservation",
    "MarkReadResult",
    "NewNotification",
    "NewReportArtifact",
    "NotificationPage",
    "NotificationRepository",
    "NotificationRecord",
    "Page",
    "ReportArtifactRecord",
    "ReportArtifactRepository",
    "ReportFilters",
    "ReportRepository",
    "ReportSort",
    "ReportTemplateRepository",
    "Reservation",
    "ReservationState",
    "RlsPredicate",
    "RlsScope",
    "StoredResponse",
    "UserFilters",
    "UserRepository",
]

T = TypeVar("T")

_LOGGER = logging.getLogger(__name__)

DEFAULT_PAGE_SIZE: Final[int] = 50
MAX_PAGE_SIZE: Final[int] = 200

_PAGE_LIMIT_EXCEEDED: Final[str] = "PAGE_LIMIT_EXCEEDED"
_INVALID_FIELD: Final[str] = "INVALID_FIELD_FORMAT"

MAX_NOTIFICATION_TITLE_CHARS: Final[int] = 256
MAX_NOTIFICATION_BODY_CHARS: Final[int] = 4096
MAX_ARTIFACT_FILENAME_BYTES: Final[int] = 255

_SEVERITIES: Final[frozenset[str]] = frozenset({"info", "warning", "critical"})
_SORT_FIELDS: Final[frozenset[str]] = frozenset(
    {"created_at", "updated_at", "status", "version"}
)
_SORT_DIRECTIONS: Final[frozenset[str]] = frozenset({"asc", "desc"})
_ARTIFACT_MIME_TYPES: Final[frozenset[str]] = frozenset(
    {
        "application/pdf",
        "text/csv",
        "text/csv; charset=utf-8",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }
)
_HEX_DIGITS: Final[frozenset[str]] = frozenset("0123456789abcdef")

# Same codepoint set the domain rejects in event text (C0/C1 controls plus
# zero-width characters). Space is deliberately NOT in here.
_REJECTED_CODEPOINTS: Final[frozenset[str]] = frozenset(
    chr(code)
    for code in (
        *range(0x00, 0x20),
        0x7F,
        *range(0x80, 0xA0),
        *range(0x200B, 0x2010),
    )
)

# The feed mirrors the published language only; an adapter-invented event type
# would bypass the audit/recipient policy keyed on these class names.
NOTIFICATION_EVENT_TYPES: Final[frozenset[str]] = frozenset(
    event.__name__ for event in get_args(AnyDomainEvent)
)
if not NOTIFICATION_EVENT_TYPES:
    # Fail at import rather than let an empty allowlist silently reject every row.
    raise RuntimeError("notification event allowlist is empty")

def _violation(code: str, message: str, field: str) -> DomainError:
    """Build the domain-taxonomy error every port-level violation raises."""
    return DomainError(message, code, {"field": field})

def _as_utc(value: Any, name: str) -> datetime:
    """Return ``value`` UTC-aware, assuming UTC for naive storage reads."""
    if not isinstance(value, datetime):
        raise _violation(_INVALID_FIELD, f"{name} must be a datetime", name)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

def _text(
    value: Any, name: str, *, max_len: int, allow_none: bool = False
) -> str | None:
    """Validate one port-DTO text field: type, rejected codepoints, blankness, cap."""
    if value is None:
        if allow_none:
            return None
        raise _violation(_INVALID_FIELD, f"{name} is required", name)
    if type(value) is not str:
        raise _violation(_INVALID_FIELD, f"{name} must be a string", name)
    if any(char in value for char in _REJECTED_CODEPOINTS):
        raise _violation(_INVALID_FIELD, f"{name} contains control characters", name)
    if not value.strip():
        raise _violation(_INVALID_FIELD, f"{name} must not be blank", name)
    if len(value) > max_len:
        raise _violation(_INVALID_FIELD, f"{name} exceeds {max_len} characters", name)
    return value

def _id_text(value: Any, name: str, *, max_len: int) -> str:
    """Validate an identifier, accepting a driver-hydrated id's canonical text form."""
    return _text(value if isinstance(value, str) else str(value), name, max_len=max_len)

def _positive_int(value: Any, name: str) -> int:
    """Require a real int >= 1 (``bool`` rejected)."""
    if type(value) is not int or value < 1:
        raise _violation(_INVALID_FIELD, f"{name} must be an integer >= 1", name)
    return value

def _format(value: Any, name: str) -> ExportFormat:
    """Resolve one format field to ``ExportFormat``; the enum is reused, never redefined."""
    if isinstance(value, ExportFormat):
        return value
    try:
        return ExportFormat.parse(str(value))
    except DomainError as exc:
        raise _violation(_INVALID_FIELD, f"{name} is not a supported format", name) from exc

def _clamp_limit(limit: int | None) -> int:
    """Resolve a caller-supplied page size to the port's 1..200 window.

    ``None`` -> 50; ``0``/negative -> ``PAGE_LIMIT_EXCEEDED`` (a zero-row page
    would read as an empty result set rather than as a rejected request); ``> 200``
    -> clamped with a warning log, so an oversized request degrades instead of
    turning a listing into an unbounded scan of a million-row table.
    """
    if limit is None:
        return DEFAULT_PAGE_SIZE
    if type(limit) is not int:
        raise _violation(_INVALID_FIELD, "limit must be an integer", "limit")
    if limit < 1:
        raise _violation(_PAGE_LIMIT_EXCEEDED, "page limit must be at least 1", "limit")
    if limit > MAX_PAGE_SIZE:
        _LOGGER.warning(
            "page_limit_clamped", extra={"requested": limit, "applied": MAX_PAGE_SIZE}
        )
        return MAX_PAGE_SIZE
    return limit

# ---------------------------------------------------------------------------
# Shared envelope, query value objects, RLS carrier
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Page(Generic[T]):
    """One opaque-cursor page -- the shape every list endpoint wraps uniformly.

    ``next_cursor`` is opaque to callers: adapters encode a composite-key token and
    never a raw primary key, so cursors cannot be enumerated. ``total_estimate`` is
    optional by design -- an exact count would put ``COUNT(*)`` on the hot path of
    tables expected to reach millions of rows. ``freshness`` is the section 7
    staleness indicator: ``"stale"`` marks a circuit-breaker fallback to a
    last-known snapshot, which must never be presented as live data.
    """

    items: tuple[T, ...]
    next_cursor: str | None = None
    has_more: bool = False
    total_estimate: int | None = None
    freshness: str = "fresh"

    @classmethod
    def from_rows(
        cls,
        rows: Iterable[T],
        limit: int,
        cursor_fn: Callable[[T], str | None] | None = None,
        *,
        total_estimate: int | None = None,
        freshness: str = "fresh",
    ) -> "Page[T]":
        """Build a page from a ``limit + 1`` fetch using one shared trim rule.

        Adapters fetch one row past the page and hand the whole fetch here, so every
        implementation derives ``has_more``/``next_cursor`` identically: the extra
        row proves more exist and is dropped, and the cursor is taken from the last
        row actually returned. Without ``cursor_fn`` the page cannot advertise a
        next cursor, so ``has_more`` is reported as ``False`` rather than handing
        back a page the client cannot continue.
        """
        page_size = _clamp_limit(limit)
        fetched = tuple(rows)
        has_more = len(fetched) > page_size
        items = fetched[:page_size]
        next_cursor = None
        if has_more and cursor_fn is not None and items:
            next_cursor = cursor_fn(items[-1])
        if next_cursor is None:
            has_more = False
        return cls(
            items=items,
            next_cursor=next_cursor,
            has_more=has_more,
            total_estimate=total_estimate,
            freshness=freshness,
        )

@dataclass(frozen=True, slots=True)
class RlsPredicate:
    """Row-level-security scope for one read, populated from validated token claims only.

    Never construct this from a request body or query string: a client-supplied
    scope defeats the whole model (section 5.2, "never trust client-side
    filtering"). ``PermissionService.row_level_predicate(user)`` is the only
    intended producer.

    ``None`` and an empty set carry different meanings and must not be conflated:
    ``None`` means "no restriction expressed on this dimension" (Admin/global reads
    only), while an empty ``frozenset`` means "authorized for zero ids" and must
    select nothing. Adapters bind these as array parameters (``= ANY(:bound)``),
    never as interpolated SQL.
    """

    jurisdiction: str | None = None
    authorized_account_ids: frozenset[str] | None = None
    authorized_entity_ids: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.jurisdiction is not None:
            _text(self.jurisdiction, "jurisdiction", max_len=10)
        object.__setattr__(
            self,
            "authorized_account_ids",
            None
            if self.authorized_account_ids is None
            else frozenset(str(item) for item in self.authorized_account_ids),
        )
        object.__setattr__(
            self,
            "authorized_entity_ids",
            None
            if self.authorized_entity_ids is None
            else frozenset(str(item) for item in self.authorized_entity_ids),
        )

# Call-site/adapter spelling for the same carrier, so RLS reads share one type.
RlsScope = RlsPredicate

@dataclass(frozen=True, slots=True)
class ReportFilters:
    """Closed set of report-history filter dimensions; free-text filters unexpressible."""

    report_type: str | None = None
    entity_id: str | None = None
    from_utc: datetime | None = None
    to_utc: datetime | None = None
    lifecycle_state: str | None = None
    lineage_root_id: str | None = None
    updated_since: datetime | None = None

    def __post_init__(self) -> None:
        for name in ("from_utc", "to_utc", "updated_since"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _as_utc(value, name))
        if self.from_utc is not None and self.to_utc is not None:
            if self.from_utc > self.to_utc:
                raise _violation(
                    "INVALID_DATE_RANGE", "from_utc must not be after to_utc", "from_utc"
                )

@dataclass(frozen=True, slots=True)
class UserFilters:
    """User-directory filter dimensions; inactive principals excluded by default."""

    active_only: bool = True
    role: str | None = None

    def __post_init__(self) -> None:
        if type(self.active_only) is not bool:
            raise _violation(
                _INVALID_FIELD, "active_only must be a boolean", "active_only"
            )
        if self.role is not None:
            _text(self.role, "role", max_len=64)

@dataclass(frozen=True, slots=True)
class ReportSort:
    """Ordering request restricted to a closed field/direction vocabulary.

    The ``Literal`` constrains at type-check time and ``__post_init__`` at runtime;
    the adapter must still whitelist-map the field onto a column rather than
    interpolate it into ``ORDER BY``.
    """

    field: Literal["created_at", "updated_at", "status", "version"] = "created_at"
    direction: str = "desc"

    def __post_init__(self) -> None:
        if self.field not in _SORT_FIELDS:
            raise _violation(_INVALID_FIELD, "sort field is not sortable", "field")
        if self.direction not in _SORT_DIRECTIONS:
            raise _violation(
                _INVALID_FIELD, "sort direction must be 'asc' or 'desc'", "direction"
            )

@unique
class MarkReadResult(Enum):
    """Outcome of a notification read-state transition.

    ``NOT_FOUND_OR_NOT_OWNED`` deliberately merges two causes so the response
    cannot become an existence oracle for another user's notifications.
    """

    APPLIED = "applied"
    ALREADY_READ = "already_read"
    NOT_FOUND_OR_NOT_OWNED = "not_found_or_not_owned"

@unique
class ReservationState(Enum):
    """Idempotency reservation states -- the only vocabulary adapters may return."""

    RESERVED = "reserved"
    REPLAY = "replay"
    CONFLICT = "conflict"
    IN_PROGRESS = "in_progress"

@dataclass(frozen=True, slots=True)
class StoredResponse:
    """Replayable response envelope of a completed idempotent request.

    Carries response shaping only -- a status plus a small JSON object. Report
    rows, artifact bytes and financial figures must never be stored here: the
    idempotency table is not a second copy of the artifact store.
    """

    status_code: int
    body_json: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if type(self.status_code) is not int or not 100 <= self.status_code <= 599:
            raise _violation(
                _INVALID_FIELD,
                "status_code must be a valid HTTP status code",
                "status_code",
            )
        if self.body_json is not None and not isinstance(self.body_json, Mapping):
            raise _violation(_INVALID_FIELD, "body_json must be a JSON object", "body_json")

@dataclass(frozen=True, slots=True)
class IdempotencyReservation:
    """Result of one ``reserve`` call: the caller branches on ``state`` and nothing else.

    ``stored_status_code``/``stored_body_json`` are populated only for ``REPLAY``;
    ``expires_at_utc`` is what the API layer turns into ``Retry-After`` for
    ``IN_PROGRESS``. A ``CONFLICT`` maps to ``IdempotencyConflictError`` upstream and
    is non-retriable.
    """

    state: ReservationState
    expires_at_utc: datetime | None = None
    reserved_at_utc: datetime | None = None
    stored_status_code: int | None = None
    stored_body_json: Mapping[str, Any] | None = None
    report_id: str | None = None
    job_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, ReservationState):
            raise _violation(_INVALID_FIELD, "state must be a ReservationState", "state")
        for name in ("expires_at_utc", "reserved_at_utc"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _as_utc(value, name))

@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """Port-visible projection of one stored reservation."""

    key: str
    owner_scope: str
    request_hash: str
    state: ReservationState
    created_at_utc: datetime | None = None
    updated_at_utc: datetime | None = None
    expires_at_utc: datetime | None = None
    stored_response: StoredResponse | None = None
    report_id: str | None = None
    job_id: str | None = None

    def __post_init__(self) -> None:
        _id_text(self.key, "key", max_len=64)
        _id_text(self.owner_scope, "owner_scope", max_len=128)
        _id_text(self.request_hash, "request_hash", max_len=128)
        if not isinstance(self.state, ReservationState):
            raise _violation(_INVALID_FIELD, "state must be a ReservationState", "state")
        for name in ("created_at_utc", "updated_at_utc", "expires_at_utc"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _as_utc(value, name))

@dataclass(frozen=True, slots=True)
class Reservation:
    """Caller-side branch shape for a reservation outcome (literal spelling).

    Equivalent to ``IdempotencyReservation`` for callers switching on a plain
    literal; ``existing_body_hash`` is server-side material and must never be
    serialized to a client.
    """

    outcome: Literal["acquired", "replay", "conflict"]
    stored_response: str | None = None
    existing_body_hash: str | None = None

    def __post_init__(self) -> None:
        if self.outcome not in ("acquired", "replay", "conflict"):
            raise _violation(
                _INVALID_FIELD, "outcome is not a known reservation outcome", "outcome"
            )

@dataclass(frozen=True, slots=True)
class ConfigurationRecord:
    """One versioned configuration row as the port sees it (the ORM row never escapes).

    ``superseded_by`` is the pointer that makes the version chain walkable; ``None``
    marks the current version for ``key``.
    """

    key: str
    value: Mapping[str, Any]
    version: int
    superseded_by: int | None = None
    updated_by: str | None = None
    updated_at_utc: datetime | None = None

    def __post_init__(self) -> None:
        _id_text(self.key, "key", max_len=128)
        if not isinstance(self.value, Mapping):
            raise _violation(_INVALID_FIELD, "value must be a JSON object", "value")
        _positive_int(self.version, "version")
        if self.updated_at_utc is not None:
            object.__setattr__(
                self, "updated_at_utc", _as_utc(self.updated_at_utc, "updated_at_utc")
            )

# ---------------------------------------------------------------------------
# report_artifacts DTOs
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class NewReportArtifact:
    """A write-once artifact row supplied by the export path.

    Invariants mirror the table's CHECK constraints so a corrupt record is refused
    at the boundary as well as in the database (validation at both tiers, section
    5.3). ``payload`` is optional: when the bytes live in an object store the caller
    supplies only ``content_ref`` plus the size and digest it computed server-side.

    ``format``/``content_ref`` are the storage spellings; ``export_format`` and
    ``storage_uri`` are the specification spellings of the same two values.
    """

    report_id: str
    version_no: int
    format: ExportFormat
    mime_type: str
    filename: str
    byte_size: int
    integrity_sha256: str
    content_ref: str
    generated_by_user_id: str
    generated_at_utc: datetime
    retention_expires_at: datetime
    correlation_id: str
    payload: bytes | None = None

    @property
    def export_format(self) -> ExportFormat:
        """Specification spelling of ``format``."""
        return self.format

    @property
    def storage_uri(self) -> str:
        """Specification spelling of ``content_ref``."""
        return self.content_ref

    payload_ref: str | None = None

    def __post_init__(self) -> None:
        _id_text(self.report_id, "report_id", max_len=64)
        _positive_int(self.version_no, "version_no")
        object.__setattr__(self, "format", _format(self.format, "format"))
        if str(self.mime_type).strip() not in _ARTIFACT_MIME_TYPES:
            # MIME allowlist mirroring the column CHECK: a wrong declared type is how
            # a confusing-content download reaches a finance user (CWE-434).
            raise _violation(_INVALID_FIELD, "mime_type is not supported", "mime_type")
        filename = _text(self.filename, "filename", max_len=MAX_ARTIFACT_FILENAME_BYTES)
        if filename is not None and (
            "/" in filename or "\\" in filename or ".." in filename
        ):
            raise _violation(
                _INVALID_FIELD, "filename must be a bare name", "filename"
            )
        _positive_int(self.byte_size, "byte_size")
        integrity = _id_text(self.integrity_sha256, "integrity_sha256", max_len=64)
        if len(integrity) != 64 or not set(integrity) <= _HEX_DIGITS:
            raise _violation(
                _INVALID_FIELD,
                "integrity_sha256 must be a sha256 hex digest",
                "integrity_sha256",
            )
        _id_text(self.generated_by_user_id, "generated_by_user_id", max_len=256)
        _id_text(self.correlation_id, "correlation_id", max_len=64)
        if not str(self.content_ref).strip():
            # The table stores a store reference, never bytes: the reference is the
            # record's substance, so a row without one describes nothing.
            raise _violation(
                _INVALID_FIELD, "a payload reference is required", "content_ref"
            )
        generated_at = _as_utc(self.generated_at_utc, "generated_at_utc")
        retention = _as_utc(self.retention_expires_at, "retention_expires_at")
        if retention <= generated_at:
            raise _violation(
                "INVALID_RETENTION",
                "retention_expires_at must be later than generated_at_utc",
                "retention_expires_at",
            )
        if self.payload is not None:
            if not isinstance(self.payload, (bytes, bytearray, memoryview)):
                raise _violation(_INVALID_FIELD, "payload must be bytes", "payload")
            if len(self.payload) != self.byte_size:
                raise _violation(
                    "BYTE_SIZE_MISMATCH",
                    "payload length does not match byte_size",
                    "byte_size",
                )
        object.__setattr__(self, "generated_at_utc", generated_at)
        object.__setattr__(self, "retention_expires_at", retention)

@dataclass(frozen=True, slots=True)
class ReportArtifactRecord:
    """A stored artifact: identity and metadata, never the bytes.

    ``content_ref`` is an opaque pointer (a row reference or an object-store URI);
    the body is fetched through ``payload_for`` on the download path alone, so a
    200-row listing cannot carry 200 multi-megabyte blobs into memory, logs or an
    error envelope.
    """

    artifact_id: str
    report_id: str
    version_no: int
    format: ExportFormat
    byte_size: int
    integrity_sha256: str
    content_ref: str
    generated_by_user_id: str | None = None
    generated_at_utc: datetime | None = None
    retention_expires_at: datetime | None = None
    mime_type: str | None = None
    filename: str | None = None
    correlation_id: str | None = None

    @property
    def export_format(self) -> ExportFormat:
        """Specification spelling of ``format``."""
        return self.format

    @property
    def storage_uri(self) -> str:
        """Specification spelling of ``content_ref``."""
        return self.content_ref

    @property
    def payload_ref(self) -> str:
        """Download-path alias for the opaque payload pointer."""
        return self.content_ref

    def __post_init__(self) -> None:
        _id_text(self.artifact_id, "artifact_id", max_len=64)
        _id_text(self.report_id, "report_id", max_len=64)
        _positive_int(self.version_no, "version_no")
        _positive_int(self.byte_size, "byte_size")
        object.__setattr__(self, "format", _format(self.format, "format"))
        if not str(self.content_ref).strip():
            raise _violation(
                _INVALID_FIELD, "a payload reference is required", "content_ref"
            )
        if self.mime_type is not None:
            _text(self.mime_type, "mime_type", max_len=128, allow_none=True)
        if self.filename is not None:
            _text(self.filename, "filename", max_len=MAX_ARTIFACT_FILENAME_BYTES)
        if self.generated_by_user_id is not None:
            _id_text(self.generated_by_user_id, "generated_by_user_id", max_len=256)
        if self.correlation_id is not None:
            _id_text(self.correlation_id, "correlation_id", max_len=64)
        for name in ("generated_at_utc", "retention_expires_at"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, _as_utc(value, name))

# ---------------------------------------------------------------------------
# notifications DTOs
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class NewNotification:
    """One feed entry whose ``event_type`` must come from the domain event vocabulary.

    Title and body are stored as UTF-8 with no interpretation -- escaping stays the
    presentation layer's job -- but control characters are rejected so stored text
    cannot forge feed or log-aggregator records.
    """

    user_id: str
    event_type: str
    resource_type: str
    resource_id: str
    title: str
    body: str
    severity: str
    created_at_utc: datetime
    correlation_id: str
    report_version_no: int | None = None

    def __post_init__(self) -> None:
        _id_text(self.user_id, "user_id", max_len=256)
        event_type = _text(self.event_type, "event_type", max_len=64)
        if event_type not in NOTIFICATION_EVENT_TYPES:
            raise _violation(
                "INVALID_EVENT_TYPE",
                "event_type is not part of the domain event vocabulary",
                "event_type",
            )
        _id_text(self.resource_type, "resource_type", max_len=64)
        _id_text(self.resource_id, "resource_id", max_len=64)
        _text(self.title, "title", max_len=MAX_NOTIFICATION_TITLE_CHARS)
        _text(self.body, "body", max_len=MAX_NOTIFICATION_BODY_CHARS)
        if self.severity not in _SEVERITIES:
            raise _violation(
                _INVALID_FIELD,
                "severity must be info, warning or critical",
                "severity",
            )
        _id_text(self.correlation_id, "correlation_id", max_len=64)
        if self.report_version_no is not None:
            _positive_int(self.report_version_no, "report_version_no")
        object.__setattr__(
            self, "created_at_utc", _as_utc(self.created_at_utc, "created_at_utc")
        )

@dataclass(frozen=True, slots=True)
class NotificationRecord:
    """A stored feed entry plus its one mutable facet: ``read_at_utc``."""

    notification_id: str
    user_id: str
    event_type: str
    resource_type: str
    resource_id: str
    title: str
    body: str
    severity: str
    created_at_utc: datetime
    correlation_id: str
    read_at_utc: datetime | None = None
    report_version_no: int | None = None

    @property
    def is_unread(self) -> bool:
        """Derived, so the badge can never contradict ``read_at_utc``."""
        return self.read_at_utc is None

    def __post_init__(self) -> None:
        _id_text(self.notification_id, "notification_id", max_len=64)
        _id_text(self.user_id, "user_id", max_len=256)
        _text(self.event_type, "event_type", max_len=64)
        _id_text(self.resource_type, "resource_type", max_len=64)
        _id_text(self.resource_id, "resource_id", max_len=64)
        _text(self.title, "title", max_len=MAX_NOTIFICATION_TITLE_CHARS)
        _text(self.body, "body", max_len=MAX_NOTIFICATION_BODY_CHARS)
        if self.severity not in _SEVERITIES:
            raise _violation(
                _INVALID_FIELD,
                "severity must be info, warning or critical",
                "severity",
            )
        _id_text(self.correlation_id, "correlation_id", max_len=64)
        if self.report_version_no is not None:
            _positive_int(self.report_version_no, "report_version_no")
        created_at = _as_utc(self.created_at_utc, "created_at_utc")
        object.__setattr__(self, "created_at_utc", created_at)
        if self.read_at_utc is not None:
            read_at = _as_utc(self.read_at_utc, "read_at_utc")
            if read_at < created_at:
                # A stamp before creation would make an entry unreadable forever and
                # falsifies the "when was it seen" evidence the feed provides.
                raise _violation(
                    _INVALID_FIELD,
                    "read_at_utc cannot precede created_at_utc",
                    "read_at_utc",
                )
            object.__setattr__(self, "read_at_utc", read_at)

@dataclass(frozen=True, slots=True)
class NotificationPage:
    """Feed page carrying the unread badge alongside the slice.

    ``unread_count`` is a separate indexed count produced by the adapter, not a
    tally of ``items`` -- a partial page would otherwise leak a wrong badge.
    """

    items: tuple[NotificationRecord, ...]
    next_cursor: str | None = None
    has_more: bool = False
    unread_count: int = 0

    def __post_init__(self) -> None:
        if type(self.unread_count) is not int or self.unread_count < 0:
            raise _violation(
                _INVALID_FIELD, "unread_count must be >= 0", "unread_count"
            )
        object.__setattr__(self, "items", tuple(self.items))

# ---------------------------------------------------------------------------
# Retained ports
# ---------------------------------------------------------------------------

class ReportRepository(ABC):
    """Access contract for the ``Report`` aggregate root and its version chain."""

    @abstractmethod
    def get(self, report_id: str) -> Report | None: ...

    @abstractmethod
    def get_with_lock(self, report_id: str) -> Report | None:
        """Read for update inside the caller's transaction (``SELECT ... FOR UPDATE``).

        The approve/reject path takes this lock and holds it across the state
        transition, which is what makes a double-approval race lose instead of
        double-write. Not a general read: display paths use ``get`` so lock duration
        stays bounded to one transition.
        """
        ...

    @abstractmethod
    def add(self, report: Report) -> None:
        """Insert one version with its sections/rows in the caller's transaction.

        Row inserts are batched (1,000 rows per statement) so a large report is a
        handful of statements, inside the transaction that also writes the audit
        outbox row.
        """
        ...

    @abstractmethod
    def update(self, report: Report) -> None:
        """Persist a mutable artifact; raises ``ReportSealedError`` once sealed."""
        ...

    @abstractmethod
    def find_page(
        self,
        filters: ReportFilters,
        cursor: str | None,
        limit: int,
        rls: RlsPredicate | None,
        sort: ReportSort | None = None,
    ) -> Page[Report]:
        """Cursor-paged report history.

        ``rls`` is mandatory for every non-Admin caller; ``None`` is reserved for
        Admin/global reads and is a code-review signal. ``limit`` is clamped to 200.
        """
        ...

    @abstractmethod
    def find_versions(self, lineage_root_id: str) -> list[Report]:
        """Every version on one parameter lineage, oldest first, eager-loaded."""
        ...

    @abstractmethod
    def find_by_idempotency_key(self, key: str) -> Report | None: ...

    @abstractmethod
    def exists_same_entity_period_in_flight(
        self, entity_id: str, period_key: str
    ) -> bool:
        """Whether another generation for the same entity/period is running.

        Backs the ``concurrent_request`` response flag; a dedicated method so the
        check cannot degrade into an in-use-case scan of the full table.
        """
        ...

    @abstractmethod
    def pending_for_review(
        self, limit: int, cursor: str | None, rls: RlsPredicate | None
    ) -> Page[Report]:
        """Approval queue, oldest-waiting-first, RLS-scoped unless Admin-scoped."""
        ...

class ReportTemplateRepository(ABC):
    """Access contract for governed report templates and their schedules."""

    @abstractmethod
    def get(self, template_id: str) -> ReportTemplate | None: ...

    @abstractmethod
    def get_current(self, name: str) -> ReportTemplate | None: ...

    @abstractmethod
    def add_version(
        self, template: ReportTemplate, superseded_id: str | None
    ) -> None:
        """Insert a new version and, when supplied, mark ``superseded_id`` superseded."""
        ...

    @abstractmethod
    def list_page(self, cursor: str | None, limit: int) -> Page[ReportTemplate]: ...

    @abstractmethod
    def set_schedule(
        self, template_id: str, schedule: ScheduleConfig | None, actor_id: str
    ) -> None:
        """Replace or clear (``None``) a template's recurring-generation schedule.

        ``actor_id`` is the authenticated principal, carried so the caller's audit
        record names who changed the schedule.
        """
        ...

    @abstractmethod
    def due_for_execution(self, now_utc: datetime) -> list[ReportTemplate]:
        """Active, schedule-enabled, non-superseded templates whose window has passed."""
        ...

    @abstractmethod
    def record_run(
        self,
        template_id: str,
        outcome: str,
        last_run_at_utc: datetime,
        next_run_at_utc: datetime,
    ) -> None:
        """Close one scheduled run and arm the next window."""
        ...

class UserRepository(ABC):
    """Access contract for identity, role grants and effective permissions."""

    @abstractmethod
    def get(self, user_id: str) -> User | None: ...

    @abstractmethod
    def get_by_email(self, email: str) -> User | None: ...

    @abstractmethod
    def add(self, user: User) -> None: ...

    @abstractmethod
    def update(self, user: User) -> None: ...

    @abstractmethod
    def list_page(
        self, filters: UserFilters, cursor: str | None, limit: int
    ) -> Page[User]: ...

    @abstractmethod
    def effective_permissions(self, user_id: str) -> frozenset[str]:
        """Resolved additive permission set: role defaults plus live grants."""
        ...

    @abstractmethod
    def find_by_roles(self, roles: Sequence[str], limit: int) -> list[User]:
        """Recipient resolution for notification fan-out."""
        ...

    @abstractmethod
    def search(self, query: str, limit: int) -> list[User]:
        """Entity/user autocomplete; bounded by ``limit``, never unbounded."""
        ...

class FiscalCalendarRepository(ABC):
    """Access contract for per-jurisdiction fiscal-calendar configuration."""

    @abstractmethod
    def get(self, calendar_id: str) -> FiscalCalendar | None: ...

    @abstractmethod
    def get_for_jurisdiction(self, jurisdiction: str) -> FiscalCalendar | None: ...

    @abstractmethod
    def upsert(self, calendar: FiscalCalendar, actor_id: str) -> FiscalCalendar: ...

    @abstractmethod
    def list_all(self) -> list[FiscalCalendar]: ...

class AppConfigurationRepository(ABC):
    """Access contract for versioned, configuration-as-data records."""

    @abstractmethod
    def get_current(self, key: str) -> ConfigurationRecord | None: ...

    @abstractmethod
    def put_version(
        self, key: str, value: Mapping[str, Any], actor_id: str
    ) -> ConfigurationRecord:
        """Append a new version, point the previous one at it, return the new row."""
        ...

    @abstractmethod
    def history(
        self, key: str, cursor: str | None, limit: int
    ) -> Page[ConfigurationRecord]: ...

    @abstractmethod
    def permission_matrix(self) -> Mapping[str, tuple[str, ...]]:
        """Role -> permissions matrix as stored configuration, not code constants."""
        ...

class GenerationJobRepository(ABC):
    """Access contract for async generation jobs and queue depth."""

    @abstractmethod
    def add(self, job: GenerationJob) -> None: ...

    @abstractmethod
    def get(self, job_id: str) -> GenerationJob | None: ...

    @abstractmethod
    def transition(
        self,
        job_id: str,
        expected_state: JobState,
        new_state: JobState,
        **fields: Any,
    ) -> bool:
        """Compare-and-set one state transition; ``False`` means the race was lost.

        The guard lives in the ``WHERE`` clause, so a duplicate worker that picked up
        the same job becomes a no-op instead of a second terminal write.
        """
        ...

    @abstractmethod
    def due_for_poll(self, job_id: str, wait_seconds: int) -> GenerationJob | None:
        """Long-poll advisory read for one job's next state change."""
        ...

    @abstractmethod
    def depth(self) -> int:
        """Queue depth -- the autoscale and metrics signal."""
        ...

    @abstractmethod
    def list_page(
        self,
        state: JobState | None = None,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        rls: RlsPredicate | None = None,
    ) -> Page[GenerationJob]:
        """Admin generation log; ``rls=None`` only once Admin scope is confirmed."""
        ...

class DataSourceConfigRepository(ABC):
    """Access contract for upstream connection metadata (never credential material)."""

    @abstractmethod
    def list_all(self) -> list[DataSourceConfig]: ...

    @abstractmethod
    def get(self, source_id: str) -> DataSourceConfig | None: ...

    @abstractmethod
    def upsert(self, config: DataSourceConfig, actor_id: str) -> DataSourceConfig: ...

# ---------------------------------------------------------------------------
# Newly declared coverage: report_artifacts / notifications / idempotency_keys
# ---------------------------------------------------------------------------

class ReportArtifactRepository(ABC):
    """Write-once access to ``report_artifacts`` -- export files, one row per format.

    Payload bytes never ride along on a read: list/lookup methods return metadata
    plus an opaque reference, and ``payload_for`` is the single explicit fetch on the
    download path.
    """

    @abstractmethod
    def append(self, record: NewReportArtifact) -> ReportArtifactRecord:
        """Insert one artifact row and return it with its server-assigned id.

        Runs on the caller's business transaction so the artifact, its report version
        and the audit outbox row commit together. The integrity digest is computed
        server-side over the canonical bytes by the caller; adapters re-check size,
        format and digest shape before insert rather than trusting the page.
        """
        ...

    @abstractmethod
    def latest_for_version(
        self, report_id: str, version_no: int, export_format: ExportFormat
    ) -> ReportArtifactRecord | None:
        """Most recent artifact of one format for one version (re-export short-circuit)."""
        ...

    @abstractmethod
    def list_for_report(
        self,
        report_id: str,
        *,
        cursor: str | None,
        limit: int,
        rls: RlsScope,
    ) -> Sequence[ReportArtifactRecord]:
        """Paged artifact listing for one report -- metadata only, no payload column.

        ``rls`` is required, so there is no way to express an unscoped artifact listing
        through this port; adapters fail closed when the scope is missing or authorizes
        nothing.
        """
        ...

    @abstractmethod
    def payload_for(self, artifact_id: str) -> bytes:
        """Fetch one artifact body for the download path.

        Adapters must apply the same authorization decision ``list_for_report``
        reached before returning bytes -- otherwise the list's RLS scope would be
        bypassable by guessing an id -- and must verify the stored ``integrity_sha256``
        against the bytes served: serving unverified content breaks reproducibility
        (section 2.4).
        """
        ...

    @abstractmethod
    def find_retention_expired(
        self, now_utc: datetime, *, limit: int = 500
    ) -> Sequence[ReportArtifactRecord]:
        """Retention sweep: artifacts past their horizon, oldest first.

        Read-only, run under a service identity by the retention job (no user RLS
        applies), and bounded by ``limit`` so cost does not grow with table size.
        """
        ...

    @abstractmethod
    def delete_expired(self, artifact_ids: Sequence[str], *, actor_id: str) -> int:
        """Dispose expired artifacts and return how many rows were removed.

        Called exclusively by the internal retention scheduler -- never wired to an
        API endpoint, since an HTTP-reachable delete would let an authenticated caller
        destroy regulated records. Adapters re-assert the horizon in the ``WHERE``
        clause instead of trusting caller filtering, and ``actor_id`` is what the
        caller records in the audit trail.
        """
        ...

class NotificationRepository(ABC):
    """Append-only in-app feed mirroring the domain events in ``app/domain/events.py``."""

    @abstractmethod
    def append(self, record: NewNotification) -> NotificationRecord:
        """Write one feed entry and return it with its server-assigned id."""
        ...

    @abstractmethod
    def append_many(self, records: Sequence[NewNotification]) -> int:
        """Batch-write recipient fan-out in one statement; returns the row count.

        Fan-out arrives from the per-event recipient policy, so it is one statement
        rather than one insert per recipient.
        """
        ...

    @abstractmethod
    def list_for_user(
        self,
        user_id: str,
        *,
        unread_only: bool = False,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> NotificationPage:
        """One user's feed, newest first, with the unread badge.

        ``user_id`` is the authenticated principal (token ``sub``), not a
        client-chosen id: adapters must additionally verify it against the request's
        authenticated subject, because a port parameter an attacker controls is an
        authorization bypass. ``limit`` is clamped to 200.
        """
        ...

    @abstractmethod
    def mark_read(self, notification_id: str, user_id: str) -> MarkReadResult:
        """Set ``read_at_utc`` on a user's own unread notification.

        Ownership is enforced in the same statement (``WHERE id = :id AND user_id =
        :owner``); the merged ``NOT_FOUND_OR_NOT_OWNED`` result stops the response from
        disclosing whether someone else's notification exists.
        """
        ...

    @abstractmethod
    def mark_all_read(self, user_id: str) -> int:
        """Mark the principal's unread entries read; returns the affected count."""
        ...

    @abstractmethod
    def unread_count(self, user_id: str) -> int:
        """Badge count from an indexed predicate, never from a page of items."""
        ...

class IdempotencyKeyRepository(ABC):
    """Durable reservation store behind the no-duplicate-artifact guarantee.

    Transaction ownership is part of the contract, not an implementation detail:

    * ``reserve``, ``release`` and ``purge_expired`` commit in their **own short
      transaction** -- the claim must be visible to concurrent callers before
      generation starts and must survive a rolled-back generation, otherwise a timeout
      would erase the reservation and a retry would produce a second artifact.
    * ``record_response`` runs on the **caller's business transaction**, so the stored
      response becomes visible atomically with the artifact it describes; a rolled-back
      generation therefore leaves no replayable response behind.
    """

    @abstractmethod
    def reserve(
        self,
        key: str,
        *,
        owner_scope: str,
        request_hash: str,
        ttl_seconds: int | None = None,
    ) -> IdempotencyReservation:
        """Claim ``key`` for ``owner_scope`` or classify the existing row.

        ``RESERVED`` -> the caller may generate. ``REPLAY`` -> return the stored
        envelope unchanged. ``CONFLICT`` -> the key completed under a different
        ``request_hash`` or under a different owner; map to
        ``IdempotencyConflictError``, which is non-retriable. ``IN_PROGRESS`` ->
        another attempt still holds a live reservation; back off using
        ``expires_at_utc`` for ``Retry-After``.

        Generation work runs only on ``RESERVED``. ``request_hash`` is the
        server-computed digest of the canonical request body -- never a client-supplied
        value -- and is compared against the stored digest: that comparison is what
        distinguishes a safe retry from a different request reusing someone else's key.
        ``ttl_seconds`` is bounded by the adapter so a crashed worker's claim self-heals
        instead of burning the key forever.
        """
        ...

    @abstractmethod
    def record_response(
        self,
        key: str,
        *,
        owner_scope: str,
        status_code: int,
        body_json: Mapping[str, Any],
    ) -> bool:
        """Attach the completed response envelope to this owner's open reservation.

        Executes on the caller's in-transaction session and never opens, commits or
        closes one of its own. ``False`` means the guarded update matched nothing
        (already completed, foreign owner, or released), leaving any prior envelope
        untouched rather than overwriting it.
        """
        ...

    @abstractmethod
    def release(self, key: str, *, owner_scope: str) -> None:
        """Free this owner's claim so a failed generation does not burn the key.

        Owns its short transaction, so the free-up is durable whatever the enclosing
        business transaction decides.
        """
        ...

    @abstractmethod
    def find_for_replay(
        self, key: str, *, owner_scope: str
    ) -> IdempotencyReservation | None:
        """Classify an existing claim without claiming it; ``None`` when absent.

        Read-only and never creates a row: the classification path must not carry a
        side effect that could itself consume a key.
        """
        ...

    @abstractmethod
    def purge_expired(self, now_utc: datetime, *, limit: int = 500) -> int:
        """Delete up to ``limit`` reservations past ``now_utc``; returns the count.

        Owns its short transaction, is safe under concurrent invocation, and uses the
        supplied ``now_utc`` rather than a database clock so which keys were reclaimed
        stays deterministic and auditable.
        """
        ...
