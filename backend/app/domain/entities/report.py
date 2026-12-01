"""``Report`` aggregate root — the lifecycle and immutability boundary (§3.2, §2.5).

Every write to a report artifact goes through this root: state transitions, approvals,
rejections, annotations, export registration and section assembly. The root owns the
invariants the business spec cannot express as column types — post-approval sealing, the
legal-transition table, generator-must-not-approver segregation of duties, and the
"re-generation produces a new version on the same parameter lineage" rule.

Standard library plus intra-domain imports only (Dependency Rule, §3.1): no framework,
ORM, transport or float arithmetic. Money is always :class:`CurrencyAmount`; missing
figures stay missing and never collapse to zero (§2.4 no-silent-coercion).

Domain events are accumulated in ``event_sinks`` and drained once by the calling use case
via :meth:`Report.pull_domain_events`, so the aggregate never publishes anything itself —
the Application layer owns the transaction and the outbox write.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hmac
import json
import re
import uuid
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import MISSING, dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal

from app.domain.errors import (
    DomainError,
    IllegalStateTransitionError,
    InsufficientPermissionError,
    NotFoundError,
    ReportSealedError,
)
from app.domain.events import (
    MAX_FEEDBACK_EXCERPT_LEN,
    DomainEvent,
    ReportApproved,
    ReportArchived,
    ReportGenerated,
    ReportRejected,
    ReportSubmittedForReview,
)
from app.domain.value_objects.currency_amount import EM_DASH, NA_DISPLAY, CurrencyAmount
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.filter_criteria import FilterCriteria
from app.domain.value_objects.precision_config import PrecisionConfig

__all__ = [
    "Annotation",
    "ApprovalRecord",
    "CellKind",
    "ColumnSpec",
    "ExportArtifactRef",
    "LifecycleState",
    "MissingDataFlag",
    "Report",
    "ReportCell",
    "ReportFooter",
    "ReportRow",
    "ReportSection",
    "SectionPage",
]

_UTC = timezone.utc

# Report types resolvable by template governance; free text would reach template lookup,
# export filenames and audit-log categorization (CWE-20 / CWE-94).
_VALID_REPORT_TYPES: frozenset[str] = frozenset(
    {
        "income_statement",
        "balance_sheet",
        "cash_flow",
        "trial_balance",
        "consolidated",
    }
)

_EXPORT_FORMATS: frozenset[str] = frozenset({"pdf", "csv", "xlsx"})

_MIN_PAGE_SIZE = 1
_DEFAULT_PAGE_SIZE = 50
_MAX_PAGE_SIZE = 200

_MAX_FEEDBACK_LEN = 4000
_MAX_ANNOTATION_LEN = 2000
_MAX_LABEL_LEN = 256
_MAX_TITLE_LEN = 256
_MAX_WIDTH_HINT = 4096
_MAX_LEVEL = 32
_ID_LIMIT = 128

# C0/C1 control characters and zero-width code points: rejected so stored text cannot
# forge audit-log or log-aggregator records (CWE-117).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")
_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_HASH_RE = re.compile(r"[0-9a-f]{64,128}")
_ENTITY_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")
_ACTOR_RE = re.compile(r"[A-Za-z0-9_.:@+\-]{1,256}")
_INTEGRITY_HASH_RE = re.compile(r"[0-9a-f]{64}")

# Gates the immutable-field guard so construction can still write its own fields.
_INIT_FLAG = "_initialized"
_IMMUTABLE_FIELDS: frozenset[str] = frozenset(
    {
        "report_id",
        "report_type",
        "entity_id",
        "parameter_hash",
        "data_snapshot_id",
        "lineage_root_id",
        "generated_by",
        "precision",
    }
)


def _utcnow() -> datetime:
    """Single clock seam for the aggregate; the ``deterministic_clock`` fixture patches this."""
    return datetime.now(_UTC)


def _as_utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware, assuming UTC for naive input."""
    if value.tzinfo is None:
        return value.replace(tzinfo=_UTC)
    return value.astimezone(_UTC)


def _new_report_id() -> str:
    """New opaque artifact identity (UUID v4: CSPRNG-backed and non-enumerable, CWE-639)."""
    return str(uuid.uuid4())


def _new_correlation_id() -> str:
    """Correlation id for an emitted event; events require ``[A-Za-z0-9_-]{1,64}``."""
    return uuid.uuid4().hex


def _invalid_field(name: str, reason: str) -> DomainError:
    """Structured validation failure carrying the offending field name only."""
    return DomainError(
        f"{name} is invalid.", "INVALID_FIELD_FORMAT", {"field": name, "reason": reason}
    )


def _require_text(
    value: Any, name: str, *, max_len: int, required: bool = True
) -> str | None:
    """Validate a stored text field: type, control characters, blankness, length cap."""
    if value is None:
        if required:
            raise _invalid_field(name, "required")
        return None
    if type(value) is not str:
        raise _invalid_field(name, "must be a string")
    if _CONTROL_CHARS_RE.search(value):
        raise _invalid_field(name, "contains control characters")
    if not value.strip():
        if required:
            raise _invalid_field(name, "must not be blank")
        return None
    if len(value) > max_len:
        raise _invalid_field(name, f"exceeds {max_len} characters")
    return value


def _require_pattern(value: Any, name: str, pattern: re.Pattern[str]) -> str:
    """Enforce an allowlist regex on an identifier that reaches logs, paths or SQL."""
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise _invalid_field(name, "does not match the expected format")
    return value


def _require_int(
    value: Any, name: str, *, minimum: int, maximum: int | None = None
) -> int:
    """Require a real int (``bool`` rejected) inside an inclusive bound."""
    if type(value) is not int:
        raise _invalid_field(name, "must be an integer")
    if value < minimum:
        raise _invalid_field(name, f"must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise _invalid_field(name, f"must be <= {maximum}")
    return value


def _freeze(mapping: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """Return a read-only projection of a caller-supplied mapping."""
    return MappingProxyType(dict(mapping) if mapping else {})


def _coerce_enum(enum_type: type[Enum], value: Any, name: str) -> Enum:
    """Accept an enum member or its string value; reject anything else."""
    if isinstance(value, enum_type):
        return value
    if type(value) is str:
        try:
            return enum_type(value)
        except ValueError as exc:
            allowed = ", ".join(str(member.value) for member in enum_type)
            raise _invalid_field(name, f"must be one of: {allowed}") from exc
    raise _invalid_field(name, "must be an enum member or its string value")


class LifecycleState(str, Enum):
    """Report lifecycle positions (§4.2): draft, review, approved, archived, revision."""

    DRAFT = "DRAFT"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    ARCHIVED = "ARCHIVED"
    REVISION_REQUIRED = "REVISION_REQUIRED"


_SEALING_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.APPROVED, LifecycleState.ARCHIVED}
)

_ALLOWED_TRANSITIONS: Mapping[LifecycleState, frozenset[LifecycleState]] = MappingProxyType(
    {
        LifecycleState.DRAFT: frozenset({LifecycleState.PENDING_REVIEW}),
        LifecycleState.PENDING_REVIEW: frozenset(
            {LifecycleState.APPROVED, LifecycleState.REVISION_REQUIRED}
        ),
        LifecycleState.REVISION_REQUIRED: frozenset({LifecycleState.PENDING_REVIEW}),
        LifecycleState.APPROVED: frozenset({LifecycleState.ARCHIVED}),
        # Terminal: an archived artifact is the 7-year retention state and reopens only
        # as a *new* version through next_version().
        LifecycleState.ARCHIVED: frozenset(),
    }
)


class CellKind(str, Enum):
    """Typed numeric semantics carried end-to-end so formatting cannot rewrite figures (§4.2)."""

    CURRENCY = "CURRENCY"
    RATE = "RATE"
    LABEL = "LABEL"
    COUNT = "COUNT"


@dataclass(frozen=True, slots=True)
class MissingDataFlag:
    """One disclosed missing figure: which account, which field, why (§7 edge-case table)."""

    account_code: str
    field_name: str
    reason: str

    def __post_init__(self) -> None:
        _require_text(self.account_code, "account_code", max_len=_MAX_LABEL_LEN)
        _require_text(self.field_name, "field_name", max_len=_MAX_LABEL_LEN)
        _require_text(self.reason, "reason", max_len=_MAX_LABEL_LEN)


@dataclass(frozen=True, slots=True)
class ColumnSpec:
    """Column descriptor; ``width_hint`` is a plain CSS-unit integer, no framework type."""

    key: str
    label: str
    kind: CellKind
    visible_default: bool = True
    width_hint: int = 120

    def __post_init__(self) -> None:
        _require_text(self.key, "key", max_len=64)
        _require_text(self.label, "label", max_len=_MAX_LABEL_LEN)
        object.__setattr__(self, "kind", _coerce_enum(CellKind, self.kind, "kind"))
        if type(self.visible_default) is not bool:
            raise _invalid_field("visible_default", "must be a boolean")
        _require_int(self.width_hint, "width_hint", minimum=0, maximum=_MAX_WIDTH_HINT)


@dataclass(frozen=True, slots=True)
class ReportCell:
    """One typed figure or label; a missing value stays missing, never becomes zero."""

    kind: CellKind
    value: CurrencyAmount | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", _coerce_enum(CellKind, self.kind, "kind"))
        if self.value is not None and not isinstance(self.value, CurrencyAmount):
            raise TypeError("ReportCell.value must be a CurrencyAmount or None")
        _require_text(self.label, "label", max_len=_MAX_LABEL_LEN, required=False)

    @property
    def display(self) -> str:
        """The only sanctioned stringification path for a cell (§7 sentinels)."""
        if self.value is None or self.value.is_missing:
            return NA_DISPLAY if self.kind in (CellKind.LABEL, CellKind.COUNT) else EM_DASH
        if self.kind in (CellKind.LABEL, CellKind.COUNT):
            return self.value.to_display_str("minus")
        return self.value.to_accounting_str()


@dataclass(slots=True)
class ReportRow:
    """A contained entity: one account line, ordered by the generation engine's total key."""

    row_id: str
    account_code: str
    account_label: str
    level: int
    is_subtotal: bool
    cells: tuple[ReportCell, ...]
    sort_key: tuple

    def __post_init__(self) -> None:
        _require_text(self.row_id, "row_id", max_len=_ID_LIMIT)
        _require_text(self.account_code, "account_code", max_len=_MAX_LABEL_LEN)
        _require_text(self.account_label, "account_label", max_len=_MAX_LABEL_LEN)
        _require_int(self.level, "level", minimum=0, maximum=_MAX_LEVEL)
        if type(self.is_subtotal) is not bool:
            raise _invalid_field("is_subtotal", "must be a boolean")
        cells = tuple(self.cells)
        if any(not isinstance(cell, ReportCell) for cell in cells):
            raise TypeError("ReportRow.cells must contain ReportCell instances")
        object.__setattr__(self, "cells", cells)
        object.__setattr__(self, "sort_key", tuple(self.sort_key))


@dataclass(slots=True)
class ReportSection:
    """A contained entity: one tabular section, frozen once handed to the aggregate."""

    section_id: str
    title: str
    columns: tuple[ColumnSpec, ...]
    rows: tuple[ReportRow, ...]
    presentation_hint: Mapping[str, Any] = MappingProxyType({})

    def __post_init__(self) -> None:
        _require_text(self.section_id, "section_id", max_len=_ID_LIMIT)
        _require_text(self.title, "title", max_len=_MAX_TITLE_LEN)
        columns = tuple(self.columns)
        rows = tuple(self.rows)
        if any(not isinstance(column, ColumnSpec) for column in columns):
            raise TypeError("ReportSection.columns must contain ColumnSpec instances")
        if any(not isinstance(row, ReportRow) for row in rows):
            raise TypeError("ReportSection.rows must contain ReportRow instances")
        keys = [column.key for column in columns]
        if len(keys) != len(set(keys)):
            raise _invalid_field("columns", "column keys must be unique")
        object.__setattr__(self, "columns", columns)
        object.__setattr__(self, "rows", rows)
        object.__setattr__(self, "presentation_hint", _freeze(self.presentation_hint))


@dataclass(frozen=True, slots=True)
class ReportFooter:
    """The mandated single-line disclosure: variance, precision, calendar, snapshot, version."""

    rounding_variance: CurrencyAmount
    precision_mode: str
    fiscal_calendar_id: str
    fiscal_label: str
    data_snapshot_id: str
    version_no: int
    missing_data_flags: tuple[MissingDataFlag, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.rounding_variance, CurrencyAmount):
            raise TypeError("rounding_variance must be a CurrencyAmount")
        if self.rounding_variance.is_missing:
            raise _invalid_field("rounding_variance", "must be a computed figure, not missing")
        _require_text(self.precision_mode, "precision_mode", max_len=64)
        _require_text(self.fiscal_calendar_id, "fiscal_calendar_id", max_len=_ID_LIMIT)
        _require_text(self.fiscal_label, "fiscal_label", max_len=_MAX_LABEL_LEN)
        _require_text(self.data_snapshot_id, "data_snapshot_id", max_len=_ID_LIMIT)
        _require_int(self.version_no, "version_no", minimum=1)
        flags = tuple(self.missing_data_flags)
        if any(not isinstance(flag, MissingDataFlag) for flag in flags):
            raise TypeError("missing_data_flags must contain MissingDataFlag instances")
        object.__setattr__(self, "missing_data_flags", flags)


@dataclass(frozen=True, slots=True)
class Annotation:
    """Append-only reviewer comment; identity plus author and UTC instant are preserved."""

    annotation_id: str
    actor_id: str
    text: str
    created_at_utc: datetime

    def __post_init__(self) -> None:
        _require_text(self.annotation_id, "annotation_id", max_len=_ID_LIMIT)
        _require_pattern(self.actor_id, "actor_id", _ACTOR_RE)
        _require_text(self.text, "text", max_len=_MAX_ANNOTATION_LEN)
        if not isinstance(self.created_at_utc, datetime):
            raise _invalid_field("created_at_utc", "must be a datetime")
        object.__setattr__(self, "created_at_utc", _as_utc(self.created_at_utc))


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """Terminal decision on a version; a blank comment is stored as ``None``, never ``""``."""

    decision: Literal["approved", "rejected"]
    actor_id: str
    comment: str | None
    decided_at_utc: datetime

    def __post_init__(self) -> None:
        if self.decision not in ("approved", "rejected"):
            raise _invalid_field("decision", "must be 'approved' or 'rejected'")
        _require_pattern(self.actor_id, "actor_id", _ACTOR_RE)
        _require_text(
            self.comment, "comment", max_len=_MAX_ANNOTATION_LEN, required=False
        )
        if not isinstance(self.decided_at_utc, datetime):
            raise _invalid_field("decided_at_utc", "must be a datetime")
        object.__setattr__(self, "decided_at_utc", _as_utc(self.decided_at_utc))


@dataclass(frozen=True, slots=True)
class ExportArtifactRef:
    """A produced export file plus the SHA-256 seal that makes it verifiable for 7 years."""

    artifact_id: str
    format: str
    created_at_utc: datetime
    integrity_hash: str

    def __post_init__(self) -> None:
        _require_text(self.artifact_id, "artifact_id", max_len=_ID_LIMIT)
        if self.format not in _EXPORT_FORMATS:
            raise _invalid_field(
                "format", f"must be one of: {', '.join(sorted(_EXPORT_FORMATS))}"
            )
        if not isinstance(self.created_at_utc, datetime):
            raise _invalid_field("created_at_utc", "must be a datetime")
        object.__setattr__(self, "created_at_utc", _as_utc(self.created_at_utc))
        # An export without a verifiable digest is a SOX evidence gap (CWE-353).
        if type(self.integrity_hash) is not str or not _INTEGRITY_HASH_RE.fullmatch(
            self.integrity_hash
        ):
            raise DomainError(
                "Export integrity hash must be a lowercase SHA-256 hex digest.",
                "INVALID_INTEGRITY_HASH",
                {"artifact_id": self.artifact_id},
            )


@dataclass(frozen=True, slots=True)
class SectionPage:
    """Immutable pagination slice; maps to the report DTO without exposing the aggregate."""

    section_id: str
    rows: tuple[ReportRow, ...]
    next_cursor: str | None
    has_more: bool
    total_rows: int


def _encode_cursor(index: int) -> str:
    """Encode a row offset into the opaque cursor the API echoes back untouched."""
    payload = json.dumps({"idx": index}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii")


def _decode_cursor(cursor: str, total_rows: int) -> int:
    """Decode an opaque cursor to a row offset; every malformation yields one error."""
    index: Any = None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        index = json.loads(raw.decode("utf-8"))["idx"]
    except (
        binascii.Error,
        UnicodeDecodeError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
    ):
        # Raw decode errors must never propagate: the adapter would render a 500.
        index = None
    if type(index) is not int or index < 0 or index > total_rows:
        raise DomainError(
            "Cursor is not valid for this section.",
            "INVALID_CURSOR",
            {"total_rows": total_rows},
        )
    return index


# ---------------------------------------------------------------------------
# Published-language binding for events whose payload vocabulary is owned by
# app/domain/events.py: fields are resolved against the event's declared
# __init__ parameters at call time, so the aggregate never hard-codes a keyword
# it has not verified, and an unmatched required field fails loudly with a
# domain-level integration error instead of a TypeError deep in a worker.
# ---------------------------------------------------------------------------

_FIELD_SEMANTICS: Mapping[str, str] = MappingProxyType(
    {
        "generator_id": "generated_by",
        "reviewer_id": "actor_id",
        "approver_id": "actor_id",
        "rejected_by": "actor_id",
        "rejector_id": "actor_id",
        "archived_by": "actor_id",
        "approved_by": "actor_id",
        "feedback": "feedback_excerpt",
        "excerpt": "feedback_excerpt",
        "annotation_text": "feedback_excerpt",
        "sealed_at_utc": "at_utc",
        "decided_at_utc": "at_utc",
        "archived_at_utc": "at_utc",
        "rejected_at_utc": "at_utc",
        "annotations_count": "annotation_count",
        "revision_count": "annotation_count",
        "comment_given": "comment_present",
        "feedback_given": "feedback_provided",
    }
)

_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {"correlation_id", "actor_id", "occurred_at_utc"}
)


def _build_event(event_type: type[DomainEvent], values: Mapping[str, Any]) -> DomainEvent:
    """Instantiate ``event_type`` passing only the payload fields it actually declares."""
    kwargs: dict[str, Any] = {}
    unresolved: list[str] = []
    for declared in fields(event_type):
        if not declared.init or declared.name in _ENVELOPE_FIELDS:
            continue
        optional = (
            declared.default is not MISSING or declared.default_factory is not MISSING
        )
        value = values.get(_FIELD_SEMANTICS.get(declared.name, declared.name))
        if value is None:
            if not optional:
                unresolved.append(declared.name)
            continue
        kwargs[declared.name] = value
    if unresolved:
        raise DomainError(
            "Domain event payload could not be populated.",
            "EVENT_CONTRACT_MISMATCH",
            {"event": event_type.__name__, "fields": sorted(unresolved)[:20]},
        )
    return event_type(
        correlation_id=_new_correlation_id(),
        actor_id=str(values["actor_id"]),
        occurred_at_utc=values["at_utc"],
        **kwargs,
    )


@dataclass(slots=True, repr=False)
class Report:
    """Aggregate root: the only write surface for a versioned report artifact.

    Construction happens through :meth:`from_assembly` (generation) or by the repository
    when reconstituting a stored version; every later change is a method call that
    re-checks the sealing and transition rules.
    """

    report_id: str
    report_type: str
    entity_id: str
    parameter_hash: str
    period: DateRange
    filters: FilterCriteria
    lineage_root_id: str
    generated_by: str
    data_snapshot_id: str = ""
    precision: PrecisionConfig = field(
        default_factory=PrecisionConfig.for_report, repr=False
    )
    version_no: int = 1
    lifecycle_state: LifecycleState = LifecycleState.DRAFT
    sections: list[ReportSection] = field(default_factory=list)
    footer: ReportFooter | None = field(default=None, repr=False)
    annotations: list[Annotation] = field(default_factory=list)
    approval: ApprovalRecord | None = None
    export_artifacts: list[ExportArtifactRef] = field(default_factory=list)
    feedback_history: list[tuple[str, str]] = field(default_factory=list)
    presentation_hints: dict[str, Any] = field(default_factory=dict)
    expected_row_count: int | None = None
    created_at_utc: datetime = field(default_factory=_utcnow)
    updated_at_utc: datetime = field(default_factory=_utcnow)
    event_sinks: list[DomainEvent] = field(default_factory=list, repr=False)
    # No default: under ``slots=True`` a class attribute would conflict with the slot, so
    # the flag is simply unset (read as False) until construction finishes.
    _initialized: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate identity/lineage fields and the approved-requires-a-record invariant."""
        _require_pattern(self.report_id, "report_id", _ID_RE)
        _require_pattern(self.lineage_root_id, "lineage_root_id", _ID_RE)
        _require_pattern(self.entity_id, "entity_id", _ENTITY_RE)
        _require_pattern(self.parameter_hash, "parameter_hash", _HASH_RE)
        _require_pattern(self.generated_by, "generated_by", _ACTOR_RE)
        # An empty snapshot id is legal only between assembly and snapshot attachment.
        if self.data_snapshot_id:
            _require_pattern(self.data_snapshot_id, "data_snapshot_id", _ID_RE)
        if self.report_type not in _VALID_REPORT_TYPES:
            raise _invalid_field("report_type", "is not a registered report type")
        _require_int(self.version_no, "version_no", minimum=1)
        object.__setattr__(
            self,
            "lifecycle_state",
            _coerce_enum(LifecycleState, self.lifecycle_state, "lifecycle_state"),
        )
        if not isinstance(self.period, DateRange):
            raise TypeError("period must be a DateRange")
        if not isinstance(self.filters, FilterCriteria):
            raise TypeError("filters must be FilterCriteria")
        if not isinstance(self.precision, PrecisionConfig):
            raise TypeError("precision must be a PrecisionConfig")
        # period.validate() deliberately not re-run: DateRange owns that invariant.
        for name in ("sections", "annotations", "export_artifacts", "feedback_history"):
            object.__setattr__(self, name, list(getattr(self, name)))
        if any(not isinstance(s, ReportSection) for s in self.sections):
            raise TypeError("sections must contain ReportSection instances")
        if any(not isinstance(a, Annotation) for a in self.annotations):
            raise TypeError("annotations must contain Annotation instances")
        if any(not isinstance(e, ExportArtifactRef) for e in self.export_artifacts):
            raise TypeError("export_artifacts must contain ExportArtifactRef instances")
        object.__setattr__(
            self, "feedback_history", [tuple(entry) for entry in self.feedback_history]
        )
        object.__setattr__(self, "presentation_hints", dict(self.presentation_hints))
        for name in ("created_at_utc", "updated_at_utc"):
            value = getattr(self, name)
            if not isinstance(value, datetime):
                raise _invalid_field(name, "must be a datetime")
            object.__setattr__(self, name, _as_utc(value))
        if self.expected_row_count is not None:
            _require_int(self.expected_row_count, "expected_row_count", minimum=0)
            if self.expected_row_count != self.total_row_count:
                # The determinism key was computed over this many rows; a mismatch means
                # the artifact drifted from what parameter_hash promises.
                raise DomainError(
                    "Recorded row count does not match the assembled sections.",
                    "ROW_COUNT_MISMATCH",
                    {
                        "expected_row_count": self.expected_row_count,
                        "actual_row_count": self.total_row_count,
                    },
                )
        if self.lifecycle_state in _SEALING_STATES and not (
            self.approval is not None and self.approval.decision == "approved"
        ):
            # Guards migration/DB corruption that sets a sealed state with no decision.
            raise DomainError(
                "A sealed report must carry an approved approval record.",
                "APPROVED_WITHOUT_APPROVAL_RECORD",
                {"lifecycle_state": self.lifecycle_state.value},
            )
        object.__setattr__(self, _INIT_FLAG, True)

    def __setattr__(self, name: str, value: Any) -> None:
        """Refuse post-construction writes to identity, determinism and provenance fields."""
        if name in _IMMUTABLE_FIELDS and getattr(self, _INIT_FLAG, False):
            raise DomainError(
                f"{name} cannot be changed after assembly.",
                "IMMUTABLE_FIELD",
                {"field": name},
            )
        object.__setattr__(self, name, value)

    def __repr__(self) -> str:
        """Identity-only repr: financial figures must never reach a traceback or log (CWE-532)."""
        return (
            f"Report(id={self.report_id}, state={self.lifecycle_state.value}, "
            f"version={self.version_no}, entity={self.entity_id})"
        )

    # -- invariants ---------------------------------------------------------

    @property
    def sealed(self) -> bool:
        """True once approved or archived; the switch that also makes the artifact cacheable."""
        return self.lifecycle_state in _SEALING_STATES

    @property
    def total_row_count(self) -> int:
        """Rows across every section — derived, so it cannot diverge from content."""
        return sum(len(section.rows) for section in self.sections)

    @property
    def content_row_count(self) -> int:
        """Non-subtotal rows, the figure reported on the generation audit event."""
        return sum(1 for row in self.all_rows() if not row.is_subtotal)

    @property
    def missing_data_flags(self) -> tuple[MissingDataFlag, ...]:
        """Missing-data disclosures carried by the footer; empty before assembly."""
        return () if self.footer is None else tuple(self.footer.missing_data_flags)

    def _assert_mutable(self, action: str) -> None:
        """Guard every mutator; a sealed artifact cannot change through any code path."""
        if self.sealed:
            raise ReportSealedError(
                f"Report {self.report_id} is {self.lifecycle_state.value} and cannot be modified.",
                {"report_id": self.report_id, "action": action},
            )

    def _transition(self, target: LifecycleState) -> None:
        """Move to ``target`` if the state machine permits, else report both states."""
        current = self.lifecycle_state
        if target not in _ALLOWED_TRANSITIONS[current]:
            raise IllegalStateTransitionError(
                f"Report transition {current.value} -> {target.value} is not permitted.",
                {"from_state": current.value, "to_state": target.value},
            )
        self.lifecycle_state = target

    def _timestamp(self, at_utc: datetime | None) -> datetime:
        """Resolve a caller-supplied time; production callers pass ``None`` (test seam only)."""
        return _utcnow() if at_utc is None else _as_utc(at_utc)

    # -- lifecycle ----------------------------------------------------------

    def submit_for_review(self, actor_id: str, at_utc: datetime | None = None) -> DomainEvent:
        """Draft (or revised) -> Pending Review; clears any prior decision before re-entry."""
        self._assert_mutable("submit_for_review")
        _require_pattern(actor_id, "actor_id", _ACTOR_RE)
        at = self._timestamp(at_utc)
        self._transition(LifecycleState.PENDING_REVIEW)
        # A resubmission after rejection must not inherit the previous verdict.
        self.approval = None
        self.updated_at_utc = at
        event = ReportSubmittedForReview(
            correlation_id=_new_correlation_id(),
            actor_id=actor_id,
            occurred_at_utc=at,
            report_id=self.report_id,
            version_no=self.version_no,
            generator_id=self.generated_by,
        )
        self.event_sinks.append(event)
        return event

    def approve(
        self,
        actor_id: str,
        comment: str | None = None,
        at_utc: datetime | None = None,
    ) -> DomainEvent:
        """Approve and seal the version; the generator may never approve their own artifact."""
        self._assert_mutable("approve")
        _require_pattern(actor_id, "actor_id", _ACTOR_RE)
        # Constant-time compare: a fast-fail comparison turns self-approval detection into
        # a timing oracle over report provenance (CWE-208 beneath CWE-862).
        if hmac.compare_digest(actor_id, self.generated_by):
            raise InsufficientPermissionError(
                "The generator of a report cannot approve it.",
                {
                    "action": "report.approve",
                    "resource": f"report:{self.report_id}",
                    "reason": "SOD_GENERATOR_CANNOT_APPROVE",
                },
            )
        at = self._timestamp(at_utc)
        clean_comment = _require_text(
            comment, "comment", max_len=_MAX_ANNOTATION_LEN, required=False
        )
        self._transition(LifecycleState.APPROVED)
        self.approval = ApprovalRecord("approved", actor_id, clean_comment, at)
        self.updated_at_utc = at
        event = ReportApproved(
            correlation_id=_new_correlation_id(),
            actor_id=actor_id,
            occurred_at_utc=at,
            report_id=self.report_id,
            version_no=self.version_no,
            approver_id=actor_id,
            comment_present=clean_comment is not None,
            sealed_at_utc=at,
        )
        self.event_sinks.append(event)
        return event

    def reject_with(
        self,
        actor_id: str,
        feedback: str,
        at_utc: datetime | None = None,
    ) -> DomainEvent:
        """Reject into Revision Required, recording feedback history and an annotation."""
        self._assert_mutable("reject_with")
        _require_pattern(actor_id, "actor_id", _ACTOR_RE)
        if type(feedback) is not str or not feedback.strip():
            raise DomainError(
                "Rejection requires non-empty feedback.",
                "REJECT_FEEDBACK_REQUIRED",
                {"report_id": self.report_id},
            )
        stripped = feedback.strip()
        if _CONTROL_CHARS_RE.search(stripped):
            raise _invalid_field("feedback", "contains control characters")
        if len(stripped) > _MAX_FEEDBACK_LEN:
            raise DomainError(
                f"Rejection feedback exceeds {_MAX_FEEDBACK_LEN} characters.",
                "FEEDBACK_TOO_LONG",
                {"report_id": self.report_id, "max_len": _MAX_FEEDBACK_LEN},
            )
        at = self._timestamp(at_utc)
        self._transition(LifecycleState.REVISION_REQUIRED)
        self.approval = None
        self.feedback_history.append((actor_id, stripped))
        self.annotations.append(
            Annotation(uuid.uuid4().hex, actor_id, stripped[:_MAX_ANNOTATION_LEN], at)
        )
        self.updated_at_utc = at
        event = _build_event(
            ReportRejected,
            {
                "report_id": self.report_id,
                "version_no": self.version_no,
                "lineage_root_id": self.lineage_root_id,
                "report_type": self.report_type,
                "entity_id": self.entity_id,
                "actor_id": actor_id,
                "generated_by": self.generated_by,
                "at_utc": at,
                "feedback_excerpt": stripped[:MAX_FEEDBACK_EXCERPT_LEN],
                "annotation_count": len(self.annotations),
                "comment_present": True,
                "feedback_provided": True,
            },
        )
        self.event_sinks.append(event)
        return event

    def append_annotation(
        self,
        actor_id: str,
        text: str,
        at_utc: datetime | None = None,
    ) -> Annotation:
        """Append a reviewer comment to a mutable artifact."""
        self._assert_mutable("append_annotation")
        _require_pattern(actor_id, "actor_id", _ACTOR_RE)
        cleaned = _require_text(text, "text", max_len=_MAX_ANNOTATION_LEN)
        at = self._timestamp(at_utc)
        annotation = Annotation(uuid.uuid4().hex, actor_id, str(cleaned), at)
        self.annotations.append(annotation)
        self.updated_at_utc = at
        return annotation

    def archive(self, actor_id: str, at_utc: datetime | None = None) -> DomainEvent:
        """Move an approved artifact to its terminal retention state."""
        _require_pattern(actor_id, "actor_id", _ACTOR_RE)
        at = self._timestamp(at_utc)
        # No _assert_mutable() here: APPROVED -> ARCHIVED is exactly the transition the
        # sealing rule still permits, and _ALLOWED_TRANSITIONS rejects it from every
        # other source state (ARCHIVED -> ARCHIVED included).
        self._transition(LifecycleState.ARCHIVED)
        self.updated_at_utc = at
        event = _build_event(
            ReportArchived,
            {
                "report_id": self.report_id,
                "version_no": self.version_no,
                "lineage_root_id": self.lineage_root_id,
                "report_type": self.report_type,
                "entity_id": self.entity_id,
                "actor_id": actor_id,
                "generated_by": self.generated_by,
                "at_utc": at,
                "annotation_count": len(self.annotations),
                "comment_present": bool(
                    self.approval is not None and self.approval.comment is not None
                ),
            },
        )
        self.event_sinks.append(event)
        return event

    def next_version(
        self,
        feedback_context: str | None = None,
        at_utc: datetime | None = None,
    ) -> "Report":
        """Start the re-generation cycle as a *new* Draft version on the same lineage.

        Never mutates ``self``: determinism requires the rejected version to stay
        byte-reproducible for audit, so the parameter set is carried over by value.
        """
        at = self._timestamp(at_utc)
        history = [tuple(entry) for entry in self.feedback_history]
        if feedback_context is not None:
            cleaned = _require_text(
                feedback_context, "feedback_context", max_len=_MAX_FEEDBACK_LEN
            )
            if cleaned:
                history.append((f"version:{self.version_no}", str(cleaned)))
        return Report(
            report_id=_new_report_id(),
            report_type=self.report_type,
            entity_id=self.entity_id,
            parameter_hash=self.parameter_hash,
            # The new version reads a fresh snapshot; attach_data_snapshot binds it later.
            data_snapshot_id="",
            period=copy.deepcopy(self.period),
            filters=copy.deepcopy(self.filters),
            precision=copy.deepcopy(self.precision),
            version_no=self.version_no + 1,
            lifecycle_state=LifecycleState.DRAFT,
            lineage_root_id=self.lineage_root_id,
            sections=[],
            footer=None,
            annotations=[],
            approval=None,
            export_artifacts=[],
            feedback_history=history,
            presentation_hints=dict(self.presentation_hints),
            created_at_utc=at,
            updated_at_utc=at,
        )

    # -- assembly -----------------------------------------------------------

    def replace_sections(self, sections: Iterable[ReportSection]) -> None:
        """Swap in freshly assembled sections; the only write path for row content."""
        self._assert_mutable("replace_sections")
        replacement = list(sections)
        for section in replacement:
            if not isinstance(section, ReportSection):
                raise TypeError("sections must contain ReportSection instances")
        ids = [section.section_id for section in replacement]
        if len(ids) != len(set(ids)):
            raise _invalid_field("sections", "section ids must be unique")
        self.sections = replacement
        self.updated_at_utc = _utcnow()

    def set_footer(self, footer: ReportFooter | None) -> None:
        """Replace the disclosure footer."""
        self._assert_mutable("set_footer")
        if footer is not None and not isinstance(footer, ReportFooter):
            raise TypeError("footer must be a ReportFooter or None")
        self.footer = footer
        self.updated_at_utc = _utcnow()

    def record_export(self, artifact: ExportArtifactRef) -> None:
        """Register a produced export file on a mutable artifact."""
        self._assert_mutable("record_export")
        if not isinstance(artifact, ExportArtifactRef):
            raise TypeError("artifact must be an ExportArtifactRef")
        self.export_artifacts.append(artifact)
        self.updated_at_utc = _utcnow()

    def attach_data_snapshot(self, snapshot_id: str) -> None:
        """Bind the source-data snapshot exactly once, at generation time."""
        self._assert_mutable("attach_data_snapshot")
        _require_pattern(snapshot_id, "data_snapshot_id", _ID_RE)
        if self.data_snapshot_id and self.data_snapshot_id != snapshot_id:
            # Provenance is write-once: re-pointing it would break reproducibility.
            raise DomainError(
                "data_snapshot_id is already bound to this artifact.",
                "IMMUTABLE_FIELD",
                {"field": "data_snapshot_id"},
            )
        object.__setattr__(self, "data_snapshot_id", snapshot_id)
        if self.footer is not None and self.footer.data_snapshot_id != snapshot_id:
            self.footer = ReportFooter(
                rounding_variance=self.footer.rounding_variance,
                precision_mode=self.footer.precision_mode,
                fiscal_calendar_id=self.footer.fiscal_calendar_id,
                fiscal_label=self.footer.fiscal_label,
                data_snapshot_id=snapshot_id,
                version_no=self.footer.version_no,
                missing_data_flags=self.footer.missing_data_flags,
            )
        self.updated_at_utc = _utcnow()

    # -- reads --------------------------------------------------------------

    def all_rows(self) -> Iterator[ReportRow]:
        """Every row in canonical (stored, deterministically sorted) section order."""
        for section in self.sections:
            yield from section.rows

    def section_page(
        self,
        section_id: str,
        cursor: str | None = None,
        limit: int = _DEFAULT_PAGE_SIZE,
    ) -> SectionPage:
        """Slice one section by opaque cursor; unknown sections are 404, bad cursors 400."""
        section = next(
            (s for s in self.sections if s.section_id == section_id), None
        )
        if section is None:
            # 404 rather than an empty page: an empty page would be an existence oracle.
            raise NotFoundError(
                "Report section not found.",
                {"resource_type": "report_section", "resource_id": str(section_id)},
            )
        rows = section.rows
        total = len(rows)
        page_size = (
            _DEFAULT_PAGE_SIZE
            if type(limit) is not int
            else max(_MIN_PAGE_SIZE, min(limit, _MAX_PAGE_SIZE))
        )
        start = 0 if cursor is None else _decode_cursor(str(cursor), total)
        end = min(start + page_size, total)
        has_more = end < total
        return SectionPage(
            section_id=section_id,
            rows=rows[start:end],
            next_cursor=_encode_cursor(end) if has_more else None,
            has_more=has_more,
            total_rows=total,
        )

    def sections_view(self) -> tuple[ReportSection, ...]:
        """Immutable projection of sections (no side-door mutation of a sealed artifact)."""
        return tuple(self.sections)

    def annotations_view(self) -> tuple[Annotation, ...]:
        """Immutable projection of the annotation thread."""
        return tuple(self.annotations)

    def export_artifacts_view(self) -> tuple[ExportArtifactRef, ...]:
        """Immutable projection of registered export files."""
        return tuple(self.export_artifacts)

    def feedback_history_view(self) -> tuple[tuple[str, str], ...]:
        """Immutable projection of the rejection-feedback chain for version comparison."""
        return tuple(tuple(entry) for entry in self.feedback_history)

    def presentation_hints_view(self) -> Mapping[str, Any]:
        """Read-only view of the presentation directives shipped to the client."""
        return _freeze(self.presentation_hints)

    def pull_domain_events(self) -> list[DomainEvent]:
        """Drain accumulated events; a second call returns ``[]`` (no double publish)."""
        drained = self.event_sinks
        self.event_sinks = []
        return drained

    # -- factory ------------------------------------------------------------

    @classmethod
    def from_assembly(
        cls,
        *,
        report_type: str,
        entity_id: str,
        period: DateRange,
        filters: FilterCriteria,
        parameter_hash: str,
        data_snapshot_id: str,
        sections: Iterable[ReportSection],
        generated_by: str,
        footer: ReportFooter | None = None,
        precision: PrecisionConfig | None = None,
        report_id: str | None = None,
        version_no: int = 1,
        lineage_root_id: str | None = None,
        presentation_hints: Mapping[str, Any] | None = None,
        created_at_utc: datetime | None = None,
        updated_at_utc: datetime | None = None,
        execution_mode: Literal["sync", "async"] = "sync",
        job_id: str | None = None,
        jurisdiction: str | None = None,
    ) -> "Report":
        """Build the freshly generated artifact and queue its ``ReportGenerated`` event.

        Precision is bound once here (``for_report()`` when unspecified) so a mid-generation
        admin edit to the global standard cannot alter an in-flight document. ``generated_by``
        must be the authenticated principal (JWT ``sub``) resolved by the caller: the
        aggregate has no identity source of its own and never accepts a later rewrite.
        """
        _require_pattern(data_snapshot_id, "data_snapshot_id", _ID_RE)
        if report_id is not None:
            _require_pattern(report_id, "report_id", _ID_RE)
        created = _utcnow() if created_at_utc is None else _as_utc(created_at_utc)
        updated = created if updated_at_utc is None else _as_utc(updated_at_utc)
        new_id = report_id if report_id is not None else _new_report_id()
        report = cls(
            report_id=new_id,
            report_type=report_type,
            entity_id=entity_id,
            parameter_hash=parameter_hash,
            data_snapshot_id=data_snapshot_id,
            period=period,
            filters=filters,
            precision=precision or PrecisionConfig.for_report(),
            version_no=version_no,
            lifecycle_state=LifecycleState.DRAFT,
            # First version of a lineage is its own root.
            lineage_root_id=lineage_root_id if lineage_root_id is not None else new_id,
            sections=list(sections),
            footer=footer,
            presentation_hints=dict(presentation_hints or {}),
            generated_by=generated_by,
            created_at_utc=created,
            updated_at_utc=updated,
        )
        report.event_sinks.append(
            ReportGenerated(
                correlation_id=_new_correlation_id(),
                actor_id=generated_by,
                occurred_at_utc=updated,
                report_id=report.report_id,
                version_no=report.version_no,
                lineage_root_id=report.lineage_root_id,
                report_type=report.report_type,
                entity_id=report.entity_id,
                parameter_hash=report.parameter_hash,
                data_snapshot_id=report.data_snapshot_id,
                execution_mode=execution_mode,
                job_id=job_id,
                row_count=report.content_row_count,
                jurisdiction=jurisdiction,
            )
        )
        return report
