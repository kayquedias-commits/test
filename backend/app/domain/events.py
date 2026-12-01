"""Domain event vocabulary — the published language of the report platform.

Events announce significant report-lifecycle and configuration state changes so the
Audit and Notification contexts can react without the producing contexts importing
them. Payloads carry identifiers, enums, timestamps and booleans only — never
``Decimal``/``CurrencyAmount`` monetary values or PII — so ``audit_outbox.payload``
rows and webhook bodies stay safe to retain for 7+ years under data minimization.

Publication is deliberately not this module's concern: there is no event bus,
dispatcher or ``asyncio`` in the domain. Use cases publish by calling
``UnitOfWork.write_audit_outbox(event)`` together with ``NotificationPort.emit(event)``;
that keeps the transactional coupling inside the modular monolith and defers the
immutable audit write to the outbox worker.

``event_to_payload`` keeps a canonical key order — ``event_id, event_name,
occurred_at_utc, correlation_id, actor_id, causation_id``, then the event's own fields
in ``dataclasses.fields()`` order — because that exact serialization is what the audit
chain hash digests.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Literal, Union

_UTC = timezone.utc

# C0/C1 control characters and zero-width code points: rejected so producer-supplied
# text cannot break JSON payloads or inject records into log aggregators / SIEMs.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")

MAX_FEEDBACK_EXCERPT_LEN = 512
MAX_REASON_LEN = 256

_EXPORT_FORMATS = ("pdf", "csv", "xlsx")
_EXECUTION_MODES = ("sync", "async")
_ROLE_CHANGES = ("granted", "revoked", "matrix_updated")


def _utcnow() -> datetime:
    """Current time as a UTC-aware datetime."""
    return datetime.now(_UTC)


def _new_event_id() -> str:
    """Freshly minted UUID v4 identifier for a domain event."""
    return str(uuid.uuid4())


def _as_utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware, assuming UTC for naive input and converting otherwise."""
    if value.tzinfo is None:
        return value.replace(tzinfo=_UTC)
    return value.astimezone(_UTC)


def _checked_text(
    value: Any,
    name: str,
    *,
    max_len: int,
    allow_none: bool = False,
) -> Any:
    """Validate one text field: str type, control-character free, non-blank, length-capped."""
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    if not cleaned.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(cleaned) > max_len:
        raise ValueError(f"{name} exceeds {max_len} characters")
    return cleaned


def _normalize_text(event: Any, names: tuple[str, ...], max_len: int = 128) -> None:
    """Strip and length-check the named text fields, writing the sanitized values back."""
    for name in names:
        object.__setattr__(event, name, _checked_text(getattr(event, name), name, max_len=max_len))


def _normalize_text_tuple(event: Any, name: str, max_len: int = 128) -> None:
    """Coerce a sequence-of-text field to a tuple, preserving hashability."""
    value = getattr(event, name)
    if value is None:
        return
    if isinstance(value, str):
        raise ValueError(f"{name} must be a tuple of strings")
    object.__setattr__(
        event,
        name,
        tuple(_checked_text(item, f"{name}[]", max_len=max_len) for item in value),
    )


def _checked_uuid4(value: Any, name: str) -> str:
    """Reject identifiers that are not canonical lowercase UUID v4 strings."""
    if not isinstance(value, str) or not _UUID4_RE.fullmatch(value):
        raise ValueError(f"{name} must be a UUID v4 string")
    return value


def _checked_positive_int(value: Any, name: str) -> int:
    """Require an integer >= 1."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value


def _checked_non_negative_int(value: Any, name: str) -> int:
    """Require an integer >= 0."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < 0:
        raise ValueError(f"{name} must be >= 0")
    return value


def _checked_choice(value: Any, allowed: tuple[str, ...], name: str) -> str:
    """Constrain a string field to a closed set at runtime."""
    if value not in allowed:
        raise ValueError(f"{name} must be one of: {', '.join(allowed)}")
    return value


def _checked_bool(value: Any, name: str) -> bool:
    """Reject truthy non-booleans before the value reaches a JSON payload."""
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class DomainEvent:
    """Marker base for every published event: identity, causation and timing envelope.

    ``event_id`` is a UUID v4 assigned at construction so consumers can deduplicate, and
    ``event_name`` is derived from the class name rather than supplied by the producer.
    """

    correlation_id: str
    actor_id: str
    occurred_at_utc: datetime = field(default_factory=_utcnow, compare=False)
    event_id: str = field(default_factory=_new_event_id, compare=False)
    causation_id: str | None = None
    # ClassVar semantics: derived from the class name, never provider-settable. Declared
    # as a non-init field because ``slots=True`` leaves no ``__dict__`` for
    # ``object.__setattr__`` to write a class attribute through.
    event_name: str = field(default="", init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Normalize the envelope and reject malformed identity/correlation values."""
        object.__setattr__(self, "event_name", self.__class__.__name__)
        object.__setattr__(self, "occurred_at_utc", _as_utc(self.occurred_at_utc))
        if not isinstance(self.correlation_id, str) or not _CORRELATION_ID_RE.fullmatch(
            self.correlation_id
        ):
            raise ValueError("correlation_id must match [A-Za-z0-9_-]{1,64}")
        _normalize_text(self, ("actor_id",))
        _checked_uuid4(self.event_id, "event_id")
        if self.causation_id is not None:
            _checked_uuid4(self.causation_id, "causation_id")
        self._validate()

    def _validate(self) -> None:
        """Hook for concrete-event invariants; runs after the envelope is normalized."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportGenerated(DomainEvent):
    """A report version was produced from a parameter set against a data snapshot.

    ``parameter_hash`` is supplied by the generation use case as a SHA-256 hex digest over
    the canonical serialization of the parameter set — the digest stands in for the
    parameters so filter values never reach the audit store.
    """

    report_id: str
    version_no: int
    lineage_root_id: str
    report_type: str
    entity_id: str
    parameter_hash: str
    data_snapshot_id: str
    execution_mode: Literal["sync", "async"]
    job_id: str | None
    row_count: int
    jurisdiction: str | None

    def _validate(self) -> None:
        _normalize_text(
            self, ("report_id", "lineage_root_id", "entity_id", "data_snapshot_id")
        )
        object.__setattr__(
            self, "report_type", _checked_text(self.report_type, "report_type", max_len=64)
        )
        object.__setattr__(
            self,
            "parameter_hash",
            _checked_text(self.parameter_hash, "parameter_hash", max_len=128),
        )
        object.__setattr__(
            self,
            "job_id",
            _checked_text(self.job_id, "job_id", max_len=128, allow_none=True),
        )
        object.__setattr__(
            self,
            "jurisdiction",
            _checked_text(self.jurisdiction, "jurisdiction", max_len=10, allow_none=True),
        )
        object.__setattr__(
            self,
            "execution_mode",
            _checked_choice(self.execution_mode, _EXECUTION_MODES, "execution_mode"),
        )
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))
        object.__setattr__(self, "row_count", _checked_non_negative_int(self.row_count, "row_count"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportSubmittedForReview(DomainEvent):
    """A generated report version entered the review queue (Draft -> Pending Review)."""

    report_id: str
    version_no: int
    generator_id: str

    def _validate(self) -> None:
        _normalize_text(self, ("report_id", "generator_id"))
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportApproved(DomainEvent):
    """A pending-review report version was approved and, when sealed, made immutable."""

    report_id: str
    version_no: int
    approver_id: str
    comment_present: bool
    sealed_at_utc: datetime | None

    def _validate(self) -> None:
        _normalize_text(self, ("report_id", "approver_id"))
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))
        object.__setattr__(
            self, "comment_present", _checked_bool(self.comment_present, "comment_present")
        )
        if self.sealed_at_utc is not None:
            sealed = _as_utc(self.sealed_at_utc)
            if sealed < self.occurred_at_utc:
                raise ValueError("sealed_at_utc cannot precede occurred_at_utc")
            object.__setattr__(self, "sealed_at_utc", sealed)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportRejected(DomainEvent):
    """A pending-review report version was rejected, optionally starting a re-generation.

    ``feedback_excerpt`` must be a redacted, length-capped summary prepared by the rejecting
    use case — never verbatim reviewer text carrying account identifiers or monetary values.
    ``regeneration_job_id`` is ``None`` when the reject path ran without generation capacity.
    The re-generation's own ``ReportGenerated`` event carries this event's ``event_id`` as its
    ``causation_id`` to close the lineage chain.
    """

    report_id: str
    version_no: int
    reviewer_id: str
    feedback_excerpt: str
    regeneration_job_id: str | None
    lineage_root_id: str

    def _validate(self) -> None:
        _normalize_text(self, ("report_id", "reviewer_id", "lineage_root_id"))
        object.__setattr__(
            self,
            "regeneration_job_id",
            _checked_text(self.regeneration_job_id, "regeneration_job_id", max_len=128, allow_none=True),
        )
        object.__setattr__(
            self,
            "feedback_excerpt",
            _checked_text(
                self.feedback_excerpt,
                "feedback_excerpt",
                max_len=MAX_FEEDBACK_EXCERPT_LEN,
            ),
        )
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportAnnotated(DomainEvent):
    """A reviewer annotated a pre-approval report version; the annotator is ``actor_id``."""

    report_id: str
    version_no: int

    def _validate(self) -> None:
        _normalize_text(self, ("report_id",))
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportExported(DomainEvent):
    """A report version was exported in a supported format.

    ``degraded`` carries the external PDF-service failure signal so the notification adapter
    can produce "PDF export unavailable — CSV/Excel still available" messaging without the
    export use case importing notification logic.
    """

    report_id: str
    version_no: int
    artifact_id: str
    export_format: str
    requested_by: str
    degraded: bool = False

    def _validate(self) -> None:
        _normalize_text(self, ("report_id", "artifact_id", "requested_by"))
        object.__setattr__(
            self,
            "export_format",
            _checked_choice(self.export_format, _EXPORT_FORMATS, "export_format"),
        )
        object.__setattr__(self, "degraded", _checked_bool(self.degraded, "degraded"))
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportArchived(DomainEvent):
    """An approved report version was archived (Published -> Archived); archiver is ``actor_id``."""

    report_id: str
    version_no: int

    def _validate(self) -> None:
        _normalize_text(self, ("report_id",))
        object.__setattr__(self, "version_no", _checked_positive_int(self.version_no, "version_no"))


@dataclass(frozen=True, slots=True, kw_only=True)
class AsyncJobCompleted(DomainEvent):
    """An asynchronously queued generation job reached its terminal state."""

    report_id: str
    job_id: str
    execution_mode: Literal["sync", "async"]

    def _validate(self) -> None:
        _normalize_text(self, ("report_id", "job_id"))
        object.__setattr__(
            self,
            "execution_mode",
            _checked_choice(self.execution_mode, _EXECUTION_MODES, "execution_mode"),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PermissionChanged(DomainEvent):
    """A user's roles or row-level restrictions changed; segregation-of-duties relevant."""

    target_user_id: str
    changed_by: str
    roles_before: tuple[str, ...]
    roles_after: tuple[str, ...]
    restrictions_changed: bool

    def _validate(self) -> None:
        _normalize_text(self, ("target_user_id", "changed_by"))
        _normalize_text_tuple(self, "roles_before")
        _normalize_text_tuple(self, "roles_after")
        object.__setattr__(
            self,
            "restrictions_changed",
            _checked_bool(self.restrictions_changed, "restrictions_changed"),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class RoleChanged(DomainEvent):
    """A role/permission grant or matrix edit — cache-invalidation trigger for the
    role -> permission LRU."""

    role: str
    permission: str | None
    change: Literal["granted", "revoked", "matrix_updated"]
    changed_by: str

    def _validate(self) -> None:
        _normalize_text(self, ("role", "changed_by"))
        object.__setattr__(
            self,
            "permission",
            _checked_text(self.permission, "permission", max_len=128, allow_none=True),
        )
        object.__setattr__(
            self, "change", _checked_choice(self.change, _ROLE_CHANGES, "change")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalendarUpdated(DomainEvent):
    """A jurisdiction's fiscal calendar configuration changed — cache-invalidation trigger
    for fiscal-calendar lookups."""

    calendar_id: str
    jurisdiction: str
    version: int
    changed_by: str

    def _validate(self) -> None:
        _normalize_text(self, ("calendar_id", "changed_by"))
        object.__setattr__(
            self,
            "jurisdiction",
            _checked_text(self.jurisdiction, "jurisdiction", max_len=10),
        )
        object.__setattr__(self, "version", _checked_positive_int(self.version, "version"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfigurationChanged(DomainEvent):
    """A versioned configuration record changed."""

    key: str
    version: int
    changed_by: str

    def _validate(self) -> None:
        _normalize_text(self, ("key", "changed_by"))
        object.__setattr__(self, "version", _checked_positive_int(self.version, "version"))


@dataclass(frozen=True, slots=True, kw_only=True)
class DataSourceUpdated(DomainEvent):
    """An upstream data-source connection configuration changed (never its credentials)."""

    source_id: str
    changed_by: str

    def _validate(self) -> None:
        _normalize_text(self, ("source_id", "changed_by"))


@dataclass(frozen=True, slots=True, kw_only=True)
class TemplateScheduleMissedRun(DomainEvent):
    """A template's scheduled generation window passed without a completed run.

    Producers must sanitize ``reason`` before constructing the event (strip paths,
    credentials and query text) — it reaches an admin-visible inbox. ``last_outcome`` is a
    short outcome label rather than a scheduler-specific enum, keeping the scheduler's
    vocabulary out of the domain.
    """

    template_id: str
    execution_window: str
    expected_at_utc: datetime
    last_outcome: str
    reason: str | None

    def _validate(self) -> None:
        _normalize_text(self, ("template_id",))
        object.__setattr__(
            self,
            "execution_window",
            _checked_text(self.execution_window, "execution_window", max_len=128),
        )
        object.__setattr__(
            self,
            "last_outcome",
            _checked_text(self.last_outcome, "last_outcome", max_len=64),
        )
        object.__setattr__(
            self,
            "reason",
            _checked_text(self.reason, "reason", max_len=MAX_REASON_LEN, allow_none=True),
        )
        object.__setattr__(self, "expected_at_utc", _as_utc(self.expected_at_utc))


DomainEventLike = Union[
    ReportGenerated,
    ReportSubmittedForReview,
    ReportApproved,
    ReportRejected,
    ReportAnnotated,
    ReportExported,
    ReportArchived,
    AsyncJobCompleted,
    PermissionChanged,
    RoleChanged,
    CalendarUpdated,
    ConfigurationChanged,
    DataSourceUpdated,
    TemplateScheduleMissedRun,
]
AnyDomainEvent = DomainEventLike

# Canonical audit ``action`` per event, keyed by event type. Values are plain strings so the
# domain never imports audit_log_entry.py (which would close an events <-> audit cycle); the
# audit repository resolves ``AuditAction(value)`` at the adapter boundary.
EVENT_AUDIT_ACTION: Mapping[type[DomainEvent], str] = MappingProxyType(
    {
        ReportGenerated: "report.generate",
        ReportSubmittedForReview: "report.submit_review",
        ReportApproved: "report.approve",
        ReportRejected: "report.reject",
        ReportAnnotated: "report.annotate",
        ReportExported: "report.export",
        ReportArchived: "report.archive",
        AsyncJobCompleted: "report.async_complete",
        PermissionChanged: "user.permission_change",
        RoleChanged: "role.matrix_change",
        CalendarUpdated: "config.calendar_update",
        TemplateScheduleMissedRun: "schedule.missed_run",
        ConfigurationChanged: "config.change",
        DataSourceUpdated: "datasource.update",
    }
)

# Who gets notified per event. The notification adapter resolves these recipient *classes*
# into concrete user ids, so producers never compute recipient lists and no fan-out list is
# persisted with the audit payload.
EVENT_NOTIFY_RECIPIENTS_POLICY: Mapping[
    type[DomainEvent],
    Literal["generator", "approvers", "role_admin", "role_compliance", "actor"],
] = MappingProxyType(
    {
        ReportGenerated: "generator",
        ReportSubmittedForReview: "approvers",
        ReportApproved: "generator",
        ReportRejected: "generator",
        ReportAnnotated: "generator",
        ReportExported: "actor",
        ReportArchived: "actor",
        AsyncJobCompleted: "generator",
        PermissionChanged: "role_compliance",
        RoleChanged: "role_admin",
        CalendarUpdated: "role_admin",
        ConfigurationChanged: "role_admin",
        DataSourceUpdated: "role_admin",
        TemplateScheduleMissedRun: "role_admin",
    }
)


def _event_subclasses(cls: type) -> tuple[type, ...]:
    """Every ``DomainEvent`` subclass declared in this module, recursively."""
    found: list[type] = []
    for child in cls.__subclasses__():
        found.append(child)
        found.extend(_event_subclasses(child))
    return tuple(found)


def _assert_vocabulary_is_complete() -> None:
    """Fail import if an event is unmapped, since an unmapped event silently drops audit rows."""
    events = _event_subclasses(DomainEvent)
    missing_action = sorted(e.__name__ for e in events if e not in EVENT_AUDIT_ACTION)
    missing_policy = sorted(e.__name__ for e in events if e not in EVENT_NOTIFY_RECIPIENTS_POLICY)
    if missing_action:
        raise RuntimeError("events without an EVENT_AUDIT_ACTION entry: " + ", ".join(missing_action))
    if missing_policy:
        raise RuntimeError(
            "events without an EVENT_NOTIFY_RECIPIENTS_POLICY entry: " + ", ".join(missing_policy)
        )


_assert_vocabulary_is_complete()

_ENVELOPE = ("event_id", "event_name", "occurred_at_utc", "correlation_id", "actor_id", "causation_id")


def _encode(value: Any) -> Any:
    """Convert one field value to its JSON-safe canonical form.

    Anything not listed here (notably ``Decimal`` or a money value object) raises, which is
    what keeps financial figures out of the 7-year audit payloads.
    """
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, datetime):
        return _as_utc(value).isoformat()
    if isinstance(value, tuple):
        # Sorted so payload hashes are stable regardless of the order roles were granted in.
        return sorted(_encode(item) for item in value)
    raise TypeError(f"unsupported event field type: {type(value).__name__}")


def event_to_payload(event: DomainEvent) -> dict[str, Any]:
    """Serialize an event for the ``audit_outbox.payload`` column and the webhook body.

    Keys are always present (``None`` becomes JSON ``null``, never the string ``"None"``) and
    ordered envelope-first then declared field order, so the audit hash chain is reproducible.
    Fields are enumerated explicitly rather than via ``dataclasses.asdict`` to keep derived
    attributes out of the payload.
    """
    payload: dict[str, Any] = {
        "event_id": event.event_id,
        "event_name": event.event_name,
        "occurred_at_utc": _encode(event.occurred_at_utc),
        "correlation_id": event.correlation_id,
        "actor_id": event.actor_id,
        "causation_id": event.causation_id,
    }
    for f in fields(event):
        if f.name in _ENVELOPE or not f.init:
            continue
        payload[f.name] = _encode(getattr(event, f.name))
    return payload


__all__ = [
    "DomainEvent",
    "AnyDomainEvent",
    "DomainEventLike",
    "ReportGenerated",
    "ReportSubmittedForReview",
    "ReportApproved",
    "ReportRejected",
    "ReportAnnotated",
    "ReportExported",
    "ReportArchived",
    "AsyncJobCompleted",
    "PermissionChanged",
    "RoleChanged",
    "CalendarUpdated",
    "ConfigurationChanged",
    "DataSourceUpdated",
    "TemplateScheduleMissedRun",
    "EVENT_AUDIT_ACTION",
    "EVENT_NOTIFY_RECIPIENTS_POLICY",
    "event_to_payload",
    "MAX_FEEDBACK_EXCERPT_LEN",
    "MAX_REASON_LEN",
]
