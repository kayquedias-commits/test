"""Template & Configuration aggregate root (section 2.1, 3.2, 9).

A ``ReportTemplate`` is a governed parameter preset: it decouples *what to
generate* from *when to generate* and carries the deliberately-minimal
recurring-schedule capability (one cron-equivalent trigger per template).
Records are configuration-as-data — a content change never mutates history, it
produces a new version through :meth:`ReportTemplate.supersede_with`
(SOX change control, section 9).

Binding invariants enforced at this boundary:

* Zero outward dependencies: only ``app.domain`` modules and the standard
  library. The cron grammar below is intentionally minimal — five fields with
  ``*``, values, ranges, lists and steps — and is *not* the Quartz/Sun dialect
  (no names, no ``L``/``W``/``#``). Scheduling libraries stay in
  ``infrastructure/scheduling/template_scheduler.py``, which consumes
  :meth:`ReportTemplate.matches_window` as a pure predicate.
* ``validate()`` is the authoritative server-side gate; the frontend mirror
  cannot be trusted to have run it.
* ``derive_idempotency_key()`` is a pure SHA-256 over
  ``(template_id, version, execution_window)`` so a scheduler re-fire and a
  human submission for the same window resolve to one artifact
  (section 4.5 retry-safety).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Literal, Mapping

from app.domain.errors import (
    DomainError,
    InvalidDateRangeError,
    PrecisionOverflowError,
)
from app.domain.value_objects.filter_criteria import FilterCriteria, FilterCriterion
from app.domain.value_objects.precision_config import PrecisionConfig

__all__ = [
    "CronField",
    "FilterSchema",
    "FormattingConfig",
    "ReportTemplate",
    "ScheduleConfig",
    "TemplateValidationError",
]

_NAME_MAX = 256
_DESCRIPTION_MAX = 4096
_ID_MAX = 64
_VERSION_MAX = 1_000_000
_DIMENSIONS_MAX = 32
_COLUMNS_MAX = 200
_CHART_DIRECTIVES_MAX = 32
_CRON_MAX_LEN = 512
_CRON_FIELD_MAX_LEN = 128
_TIMEZONE_MAX = 64
_WINDOW_MAX = 128
_CONTEXT_LIST_MAX = 20

# Allowlists rather than blocklists everywhere below (section 5.3).
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-.:]{0,%d}" % (_ID_MAX - 1))

# The persisted supersession pointer is "<template_id>:v<version>" because the
# storage primary key is composite (template_id, version); it is therefore
# allowed to be slightly longer than a bare identifier.
_SUPERSEDED_BY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-.:]{0,71}")

_REPORT_TYPE_RE = re.compile(r"[a-z0-9_.\-]{1,64}")
_DIMENSION_RE = re.compile(r"[a-z_]{1,64}")
_COLUMN_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CHART_TYPE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_TIMEZONE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+/\-]{0,%d}" % (_TIMEZONE_MAX - 1))
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# Flat alternation with no nested quantifiers, so no input can trigger
# catastrophic backtracking (CWE-1333). Structural legality is checked again
# after the match; this pattern only bounds the character set and length.
_CRON_TOKEN_RE = re.compile(r"(?:\*(?:/\d{1,3})?|\d{1,3}(?:-\d{1,3})?(?:/\d{1,3})?)")

# Day-of-week is Mon=0, matching datetime.weekday() — deliberately not the
# cron/Sun=0 dialect, and not the Quartz 6/7-field dialect.
_CRON_SPECS: tuple[tuple[str, int, int], ...] = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day_of_month", 1, 31),
    ("month", 1, 12),
    ("day_of_week", 0, 6),
)

_OUTCOMES: frozenset[str] = frozenset({"idle", "succeeded", "failed", "missed"})
_RUN_OUTCOMES: frozenset[str] = frozenset({"succeeded", "failed", "missed"})
_NEGATIVE_CONVENTIONS: frozenset[str] = frozenset({"parentheses", "minus"})
_ACCOUNT_RANGE_DIMENSION = "account_range"

# Editable through supersede_with only; identity, version-chain and audit
# columns belong to the aggregate or the persistence layer.
_SUPERSEDABLE_KEYS: frozenset[str] = frozenset(
    {"name", "description", "report_type", "filter_schema", "formatting", "schedule"}
)

class TemplateValidationError(DomainError):
    """Validation failure raised by the template aggregate and its value objects."""

    # Concrete DomainError subclasses must fix a non-empty class-level code; the
    # per-raise code is passed through __init__ and overrides it.
    code = "TEMPLATE_INVALID"

    def __init__(
        self,
        message: str,
        code: str,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code, context)

def _err(message: str, code: str, **context: Any) -> TemplateValidationError:
    """Build a template error; messages stay static, context stays opaque."""
    return TemplateValidationError(message, code, context)

def _utc_now() -> datetime:
    """Current instant as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)

def _ensure_aware(value: datetime, field_name: str) -> datetime:
    """Reject naive datetimes: an unanchored instant misfires the schedule."""
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.tzinfo.utcoffset(value) is None
    ):
        raise InvalidDateRangeError(
            "Timestamp must be timezone-aware.",
            {"field": field_name, "reason": "naive_datetime"},
        )
    return value

def _render_value(value: str | Decimal) -> str:
    """Render one filter operand deterministically for the seed payload."""
    if isinstance(value, Decimal):
        # Plain notation only — an exponent form would render byte-differently
        # for equal values and destabilize the wizard seed.
        return format(value, "f")
    return str(value)

def _render_criterion(criterion: FilterCriterion) -> dict[str, Any]:
    """Project one default criterion onto the seed payload shape."""
    return {
        "dimension": criterion.dimension,
        "op": criterion.op,
        "values": [_render_value(value) for value in criterion.values],
    }

def _criteria_payload(criteria: FilterCriteria) -> list[dict[str, Any]]:
    """Order-independent seed rendering: sorted by ``(dimension, op)``."""
    return [
        _render_criterion(criterion)
        for criterion in sorted(criteria.items, key=lambda c: (c.dimension, c.op))
    ]

@dataclass(frozen=True, slots=True)
class CronField:
    """One parsed cron field holding its precomputed set of matching values."""

    name: str
    min_value: int
    max_value: int
    values: frozenset[int]

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", frozenset(self.values))

    def matches(self, value: int) -> bool:
        """Membership test — O(1), so per-minute polling stays negligible."""
        return value in self.values

def _parse_cron_field(token: str, name: str, lo: int, hi: int) -> CronField:
    """Expand one comma-separated field into its matching value set."""
    # Length cap applied before expansion: a megabyte of commas must be a
    # domain error, not a CPU/allocator exercise (CWE-400).
    if len(token) > _CRON_FIELD_MAX_LEN:
        raise _err(
            "Cron field is too long.",
            "INVALID_CRON_EXPRESSION",
            field=name,
            max_length=_CRON_FIELD_MAX_LEN,
        )
    span = hi - lo + 1
    values: set[int] = set()
    for part in token.split(","):
        if not part or _CRON_TOKEN_RE.fullmatch(part) is None:
            raise _err(
                "Cron field token is malformed.",
                "INVALID_CRON_EXPRESSION",
                field=name,
                token=part,
            )
        base, has_step, step_text = part.partition("/")
        step = 1
        if has_step:
            step = int(step_text)
            # step 0 would make the expansion below degenerate, and a step
            # wider than the field can only ever select its start value.
            if step < 1 or step > span:
                raise _err(
                    "Cron step out of bounds.",
                    "INVALID_CRON_EXPRESSION",
                    field=name,
                    token=part,
                )
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            low_text, _, high_text = base.partition("-")
            if not low_text.isdigit() or not high_text.isdigit():
                raise _err(
                    "Cron range is malformed.",
                    "INVALID_CRON_EXPRESSION",
                    field=name,
                    token=part,
                )
            start, end = int(low_text), int(high_text)
        else:
            # A bare value with a step is outside the supported grammar.
            if has_step:
                raise _err(
                    "Cron step requires a range or a wildcard.",
                    "INVALID_CRON_EXPRESSION",
                    field=name,
                    token=part,
                )
            start = end = int(base)
        if start < lo or end > hi or start > end:
            raise _err(
                "Cron value out of range.",
                "INVALID_CRON_EXPRESSION",
                field=name,
                token=part,
                min_value=lo,
                max_value=hi,
            )
        values.update(range(start, end + 1, step))
    return CronField(name=name, min_value=lo, max_value=hi, values=frozenset(values))

def _parse_cron(cron: str) -> tuple[CronField, ...]:
    """Parse the supported 5-field cron grammar into frozen ``CronField``s."""
    if type(cron) is not str:
        raise _err(
            "Cron expression must be a string.",
            "INVALID_CRON_EXPRESSION",
            field="cron",
        )
    if len(cron) > _CRON_MAX_LEN:
        raise _err(
            "Cron expression is too long.",
            "INVALID_CRON_EXPRESSION",
            field="cron",
            max_length=_CRON_MAX_LEN,
        )
    tokens = cron.strip().split()
    # Exactly five: a 6/7-field Quartz string is rejected rather than silently
    # truncated to the first five fields.
    if len(tokens) != len(_CRON_SPECS):
        raise _err(
            "Cron expression must have exactly five fields.",
            "INVALID_CRON_EXPRESSION",
            field_count=len(tokens),
        )
    return tuple(
        _parse_cron_field(token, name, lo, hi)
        for token, (name, lo, hi) in zip(tokens, _CRON_SPECS)
    )

def _normalize_dimensions(dimensions: Any) -> tuple[str, ...]:
    """Lowercase-normalize a dimension sequence into a tuple (CWE-180)."""
    return tuple(
        dimension.lower() if type(dimension) is str else dimension
        for dimension in tuple(dimensions)
    )

@dataclass(frozen=True, slots=True)
class FilterSchema:
    """The dimension policy a template permits, plus its seeded defaults."""

    allowed_dimensions: tuple[str, ...] = ()
    required_dimensions: tuple[str, ...] = ()
    default_criteria: FilterCriteria = FilterCriteria.EMPTY
    account_range_allowed: bool = True

    def __post_init__(self) -> None:
        # Normalization at construction so no consumer can bypass it; the
        # value objects themselves are never mutated after this point.
        object.__setattr__(
            self, "allowed_dimensions", _normalize_dimensions(self.allowed_dimensions)
        )
        object.__setattr__(
            self, "required_dimensions", _normalize_dimensions(self.required_dimensions)
        )
        if not isinstance(self.default_criteria, FilterCriteria):
            object.__setattr__(
                self, "default_criteria", FilterCriteria(tuple(self.default_criteria))
            )
        object.__setattr__(self, "account_range_allowed", bool(self.account_range_allowed))
        self._validate_shape()

    def validate(self) -> None:
        """Validate the schema shape and delegate criteria legality."""
        self._validate_shape()
        self.default_criteria.validate()

    def _validate_shape(self) -> None:
        """Check dimension legality and internal consistency."""
        if (
            len(self.allowed_dimensions) > _DIMENSIONS_MAX
            or len(self.required_dimensions) > _DIMENSIONS_MAX
        ):
            raise _err(
                "Filter schema declares too many dimensions.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                max_dimensions=_DIMENSIONS_MAX,
            )
        if type(self.account_range_allowed) is not bool:
            raise _err(
                "account_range_allowed must be a boolean.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                field="account_range_allowed",
            )
        for dimension in (*self.allowed_dimensions, *self.required_dimensions):
            if type(dimension) is not str or _DIMENSION_RE.fullmatch(dimension) is None:
                raise _err(
                    "Filter schema dimension is not a canonical identifier.",
                    "TEMPLATE_FILTER_SCHEMA_INVALID",
                    dimension=str(dimension)[:64],
                )
        for name, dimensions in (
            ("allowed_dimensions", self.allowed_dimensions),
            ("required_dimensions", self.required_dimensions),
        ):
            if len(set(dimensions)) != len(dimensions):
                raise _err(
                    "Filter schema dimensions must be unique.",
                    "TEMPLATE_FILTER_SCHEMA_INVALID",
                    field=name,
                )
        missing = sorted(set(self.required_dimensions) - set(self.allowed_dimensions))
        if missing:
            raise _err(
                "Required dimensions must be a subset of the allowed dimensions.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                missing=missing[:_CONTEXT_LIST_MAX],
            )
        if not self.account_range_allowed and _ACCOUNT_RANGE_DIMENSION in self.allowed_dimensions:
            raise _err(
                "Account range requires account_range_allowed.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                dimension=_ACCOUNT_RANGE_DIMENSION,
            )

    def accepts_criteria(self, criteria: FilterCriteria) -> None:
        """Reject criteria outside this schema — the data-restriction gate."""
        if not isinstance(criteria, FilterCriteria):
            criteria = FilterCriteria(tuple(criteria))
        criteria.validate()
        allowed = set(self.allowed_dimensions)
        for criterion in criteria.items:
            if criterion.dimension not in allowed:
                raise _err(
                    "Filter dimension is not permitted by this template.",
                    "TEMPLATE_FILTER_NOT_ALLOWED",
                    dimension=criterion.dimension,
                )
            # The account-range flag is a row-level-security gate: a template
            # that forbids it must not become a route to unrestricted accounts.
            if criterion.dimension == _ACCOUNT_RANGE_DIMENSION and not self.account_range_allowed:
                raise _err(
                    "Account range filters are not permitted by this template.",
                    "TEMPLATE_FILTER_NOT_ALLOWED",
                    dimension=criterion.dimension,
                )
        supplied = {criterion.dimension for criterion in criteria.items}
        missing = sorted(set(self.required_dimensions) - supplied)
        if missing:
            raise _err(
                "Required filter dimensions are missing.",
                "TEMPLATE_FILTER_REQUIRED",
                missing=missing[:_CONTEXT_LIST_MAX],
            )

@dataclass(frozen=True, slots=True)
class FormattingConfig:
    """Rendering policy with its precision standard frozen at construction."""

    precision: PrecisionConfig | None = None
    column_visibility: tuple[tuple[str, bool], ...] = ()
    chart_directives: tuple[tuple[str, str], ...] = ()
    negative_convention: str = "parentheses"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "column_visibility",
            tuple(tuple(pair) for pair in self.column_visibility),
        )
        object.__setattr__(
            self,
            "chart_directives",
            tuple(tuple(pair) for pair in self.chart_directives),
        )
        # Shape first: PrecisionConfig would raise its own code for an unknown
        # convention, which routes to the wrong API error family here.
        self._validate_shape()
        if self.precision is None:
            object.__setattr__(self, "precision", PrecisionConfig.for_report())
        elif isinstance(self.precision, PrecisionConfig):
            # One document, one negative-rendering convention: rebind the
            # injected precision to the config's own value so the two can
            # never disagree inside a single artifact.
            object.__setattr__(
                self,
                "precision",
                replace(self.precision, negative_convention=self.negative_convention),
            )
        else:
            raise PrecisionOverflowError(
                "PrecisionConfig instance required",
                {"field": "precision", "expected_type": "PrecisionConfig"},
            )

    def validate(self) -> None:
        """Re-check rendering shape and the bound precision's self-consistency."""
        self._validate_shape()
        self.precision.validate_precision(self.precision.rate_dp)

    def _validate_shape(self) -> None:
        """Validate tokens, pair shapes and the resource caps on both collections."""
        if (
            type(self.negative_convention) is not str
            or self.negative_convention not in _NEGATIVE_CONVENTIONS
        ):
            raise PrecisionOverflowError(
                "Unsupported negative convention",
                {
                    "field": "negative_convention",
                    "allowed": sorted(_NEGATIVE_CONVENTIONS),
                },
            )
        if (
            self.column_visibility is None
            or len(self.column_visibility) > _COLUMNS_MAX
            or self.chart_directives is None
            or len(self.chart_directives) > _CHART_DIRECTIVES_MAX
        ):
            raise _err(
                "Formatting collections exceed their configured limits.",
                "TEMPLATE_FORMATTING_INVALID",
                max_columns=_COLUMNS_MAX,
                max_chart_directives=_CHART_DIRECTIVES_MAX,
            )
        columns: set[str] = set()
        for pair in self.column_visibility:
            if len(pair) != 2:
                raise _err(
                    "Column visibility entries require (column, visible).",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="column_visibility",
                )
            column, visible = pair
            if type(column) is not str or _COLUMN_RE.fullmatch(column) is None:
                raise _err(
                    "Column name is not a canonical identifier.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="column_visibility",
                    column=str(column)[:64],
                )
            if type(visible) is not bool:
                raise _err(
                    "Column visibility must be a boolean.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="column_visibility",
                    column=column,
                )
            if column in columns:
                raise _err(
                    "Column visibility entries must be unique.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="column_visibility",
                    column=column,
                )
            columns.add(column)
        directives: set[str] = set()
        for pair in self.chart_directives:
            if len(pair) != 2:
                raise _err(
                    "Chart directive entries require (column, chart_type).",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="chart_directives",
                )
            column, chart_type = pair
            if type(column) is not str or _COLUMN_RE.fullmatch(column) is None:
                raise _err(
                    "Chart directive column is not a canonical identifier.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="chart_directives",
                    column=str(column)[:64],
                )
            if type(chart_type) is not str or _CHART_TYPE_RE.fullmatch(chart_type) is None:
                raise _err(
                    "Chart type is not a canonical identifier.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="chart_directives",
                    column=column,
                )
            if column in directives:
                raise _err(
                    "Chart directive columns must be unique.",
                    "TEMPLATE_FORMATTING_INVALID",
                    field="chart_directives",
                    column=column,
                )
            directives.add(column)

    def to_seed(self) -> dict[str, Any]:
        """Presentation projection consumed by the wizard seed payload."""
        return {
            "precision": self.precision.to_dict(),
            "column_visibility": {
                column: bool(visible) for column, visible in self.column_visibility
            },
            "chart_directives": {
                column: chart_type for column, chart_type in self.chart_directives
            },
            "negative_convention": self.negative_convention,
        }

@dataclass(frozen=True, slots=True)
class ScheduleConfig:
    """Cron-equivalent trigger state owned by exactly one template."""

    cron: str
    enabled: bool = False
    jurisdiction: str | None = None
    timezone: str = "UTC"
    last_run_at_utc: datetime | None = None
    next_run_at_utc: datetime | None = None
    last_outcome: Literal["idle", "succeeded", "failed", "missed"] = "idle"

    # Parsed once at construction so the scheduler poll path never re-parses
    # and an unparseable expression can never reach persistence.
    _cron_fields: tuple[CronField, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_cron_fields", _parse_cron(self.cron))
        self._validate_shape()

    def validate(self) -> None:
        """Re-check shape plus the last/next run monotonicity guard."""
        self._validate_shape()
        if (
            self.enabled
            and self.last_run_at_utc is not None
            and self.next_run_at_utc is not None
            and self.next_run_at_utc <= self.last_run_at_utc
        ):
            raise _err(
                "Scheduled next run does not follow the last run.",
                "TEMPLATE_SCHEDULE_NEXT_RUN_IN_PAST",
                field="next_run_at_utc",
            )

    def _validate_shape(self) -> None:
        """Validate the trigger tokens and that every instant is UTC-aware."""
        if type(self.enabled) is not bool:
            raise _err(
                "Schedule enabled flag must be a boolean.",
                "TEMPLATE_SCHEDULE_INVALID",
                field="enabled",
            )
        if (
            type(self.timezone) is not str
            or not self.timezone
            or len(self.timezone) > _TIMEZONE_MAX
            or ".." in self.timezone
            or _TIMEZONE_RE.fullmatch(self.timezone) is None
        ):
            # Charset and length guard only; IANA resolution belongs to the
            # scheduler adapter, which owns the tz database.
            raise _err(
                "Schedule timezone is invalid.",
                "INVALID_TIMEZONE",
                field="timezone",
            )
        if self.jurisdiction is not None and (
            type(self.jurisdiction) is not str
            or _ID_RE.fullmatch(self.jurisdiction) is None
        ):
            raise _err(
                "Schedule jurisdiction is not a canonical identifier.",
                "TEMPLATE_SCHEDULE_INVALID",
                field="jurisdiction",
            )
        if self.last_outcome not in _OUTCOMES:
            raise _err(
                "Unknown schedule outcome.",
                "TEMPLATE_SCHEDULE_OUTCOME_INVALID",
                outcome=str(self.last_outcome)[:16],
            )
        if self.last_run_at_utc is not None:
            _ensure_aware(self.last_run_at_utc, "last_run_at_utc")
        if self.next_run_at_utc is not None:
            _ensure_aware(self.next_run_at_utc, "next_run_at_utc")

    def cron_fields(self) -> tuple[CronField, ...]:
        """Return the precomputed field sets for the scheduler lease check."""
        return self._cron_fields

    def with_enabled(self, enabled: bool) -> ScheduleConfig:
        """Return a copy with the enabled flag replaced (never mutate)."""
        return replace(self, enabled=enabled)

    def with_bookkeeping(
        self,
        *,
        last_run_at_utc: datetime,
        last_outcome: str,
        next_run_at_utc: datetime | None,
    ) -> ScheduleConfig:
        """Return a copy carrying a completed run's scheduler bookkeeping."""
        return replace(
            self,
            last_run_at_utc=last_run_at_utc,
            last_outcome=last_outcome,  # type: ignore[arg-type]
            next_run_at_utc=next_run_at_utc,
        )

@dataclass(slots=True)
class ReportTemplate:
    """Aggregate root for a governed report parameter preset."""

    template_id: str
    name: str = ""
    description: str = ""
    report_type: str = ""
    filter_schema: FilterSchema = field(default_factory=FilterSchema)
    formatting: FormattingConfig = field(default_factory=FormattingConfig)
    schedule: ScheduleConfig | None = None
    version: int = 1
    superseded_by: str | None = None
    created_by: str | None = None
    created_at_utc: datetime | None = None
    updated_at_utc: datetime | None = None
    active: bool = True

    def __post_init__(self) -> None:
        # A caller may read timestamps back from storage but may not supply an
        # earlier one for a fresh record (audit evasion, CWE-1037).
        if self.created_at_utc is None:
            self.created_at_utc = _utc_now()
        if self.updated_at_utc is None:
            self.updated_at_utc = _utc_now()
        _ensure_aware(self.created_at_utc, "created_at_utc")
        _ensure_aware(self.updated_at_utc, "updated_at_utc")
        if self.formatting is None:
            # Precision is always bound and frozen: a template can never emit a
            # report whose precision drifts between runs.
            self.formatting = FormattingConfig()

    def validate(self) -> None:
        """Fail fast on the first invariant violation (authoritative gate)."""
        if type(self.template_id) is not str or _ID_RE.fullmatch(self.template_id) is None:
            raise _err(
                "Template identifier is not a canonical identifier.",
                "TEMPLATE_ID_INVALID",
                field="template_id",
            )
        if type(self.name) is not str or not self.name.strip():
            raise _err("Template name is required.", "TEMPLATE_NAME_REQUIRED")
        if len(self.name) > _NAME_MAX or _CONTROL_CHARS.search(self.name):
            raise _err(
                "Template name is malformed.",
                "TEMPLATE_NAME_INVALID",
                max_length=_NAME_MAX,
            )
        if type(self.description) is not str:
            raise _err(
                "Template description must be text.",
                "TEMPLATE_DESCRIPTION_INVALID",
                field="description",
            )
        if len(self.description) > _DESCRIPTION_MAX or _CONTROL_CHARS.search(
            self.description
        ):
            raise _err(
                "Template description is malformed.",
                "TEMPLATE_DESCRIPTION_INVALID",
                max_length=_DESCRIPTION_MAX,
            )
        if type(self.report_type) is not str or _REPORT_TYPE_RE.fullmatch(
            self.report_type
        ) is None:
            raise _err(
                "Report type is unknown or malformed.",
                "TEMPLATE_REPORT_TYPE_UNKNOWN",
                field="report_type",
            )
        if type(self.version) is not int or not 1 <= self.version <= _VERSION_MAX:
            raise _err(
                "Template version is out of bounds.",
                "TEMPLATE_VERSION_INVALID",
                field="version",
            )
        if type(self.active) is not bool:
            raise _err(
                "Template active flag must be a boolean.",
                "TEMPLATE_ID_INVALID",
                field="active",
            )
        if self.superseded_by is not None:
            if type(self.superseded_by) is not str or _SUPERSEDED_BY_RE.fullmatch(
                self.superseded_by
            ) is None:
                raise _err(
                    "Supersession pointer is not a canonical identifier.",
                    "TEMPLATE_ID_INVALID",
                    field="superseded_by",
                )
            if self.superseded_by == self.template_id:
                raise _err(
                    "A template cannot supersede itself.",
                    "SUPERSDEDE_BY_SELF",
                    template_id=self.template_id,
                )
            raise _err(
                "Superseded template versions are immutable.",
                "TEMPLATE_SUPERSEDED",
                template_id=self.template_id,
                superseded_by=self.superseded_by,
            )
        if not self.active and self.schedule is not None and self.schedule.enabled:
            raise _err(
                "Inactive templates cannot carry an enabled schedule.",
                "TEMPLATE_INACTIVE_NOT_SCHEDULABLE",
                template_id=self.template_id,
            )
        if self.schedule is not None:
            self.schedule.validate()
        if type(self.filter_schema) is not FilterSchema:
            raise _err(
                "Template requires a FilterSchema.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                field="filter_schema",
            )
        if type(self.formatting) is not FormattingConfig:
            raise _err(
                "Template requires a FormattingConfig.",
                "TEMPLATE_FORMATTING_INVALID",
                field="formatting",
            )
        self.formatting.validate()
        self.filter_schema.validate()

    @property
    def is_superseded(self) -> bool:
        """Whether this version has been replaced by a newer one."""
        return self.superseded_by is not None

    def _reject_superseded(self) -> None:
        """Guard shared by every mutation and execution path."""
        if self.superseded_by is not None:
            raise _err(
                "Superseded template versions cannot be used or modified.",
                "TEMPLATE_SUPERSEDED",
                template_id=self.template_id,
                superseded_by=self.superseded_by,
            )

    def supersede_with(
        self,
        changes: Mapping[str, Any],
        *,
        changed_by: str | None = None,
    ) -> ReportTemplate:
        """Return the next version and stamp this record as superseded.

        Only ``name``, ``description``, ``report_type``, ``filter_schema``,
        ``formatting`` and ``schedule`` are editable; identity, version and
        audit fields are aggregate-owned. The original's content is never
        rewritten — only its ``superseded_by`` pointer and ``updated_at_utc`` —
        so the configuration-change history stays append-only.
        """
        self._reject_superseded()
        if not isinstance(changes, Mapping):
            raise _err(
                "Template changes must be a mapping.",
                "TEMPLATE_CHANGE_KEY_UNSUPPORTED",
                field="changes",
            )
        payload = dict(changes)
        for key in sorted(payload):
            if key not in _SUPERSEDABLE_KEYS:
                raise _err(
                    "Template field cannot be changed through supersede_with.",
                    "TEMPLATE_CHANGE_KEY_UNSUPPORTED",
                    key=key,
                )
        candidate = ReportTemplate(
            template_id=self.template_id,
            name=payload.get("name", self.name),
            description=payload.get("description", self.description),
            report_type=payload.get("report_type", self.report_type),
            filter_schema=payload.get("filter_schema", self.filter_schema),
            formatting=payload.get("formatting", self.formatting),
            schedule=payload.get("schedule", self.schedule),
            version=self.version + 1,
            superseded_by=None,
            # Attribution follows the actor who performed the change; silent
            # inheritance would break SOX change control.
            created_by=changed_by if changed_by is not None else self.created_by,
            created_at_utc=_utc_now(),
            updated_at_utc=_utc_now(),
            active=True,
        )
        # Validate before touching the chain: a rejected edit must leave this
        # record fully active and runnable.
        candidate.validate()
        self.superseded_by = f"{self.template_id}:v{candidate.version}"
        self.updated_at_utc = _utc_now()
        return candidate

    def derive_idempotency_key(self, execution_window: str) -> str:
        """Stable generation key for ``(template_id, version, window)``.

        Determinism is the guarantee: no clock, no randomness, and never
        ``hash()`` (PYTHONHASHSEED-salted, CWE-330) — only SHA-256 over the
        canonical pre-image. Identical triples therefore produce a
        byte-identical key across processes and horizontally-scaled workers, so
        a scheduler re-fire and a human submission for the same window resolve
        to at most one artifact (section 4.5). The full 64-char hexdigest is
        returned untruncated. The report body is deliberately excluded:
        body-hash mismatch is detected by ``IdempotencyMiddleware``.
        """
        if (
            type(execution_window) is not str
            or not execution_window.strip()
            or len(execution_window) > _WINDOW_MAX
            or _CONTROL_CHARS.search(execution_window)
        ):
            raise _err(
                "Execution window is not a valid scheduling key component.",
                "TEMPLATE_WINDOW_INVALID",
                field="execution_window",
                max_length=_WINDOW_MAX,
            )
        pre_image = (
            f"{self.template_id.strip()}:{self.version}:{execution_window.strip()}"
        )
        return hashlib.sha256(pre_image.encode("utf-8")).hexdigest()

    def enable_schedule(
        self,
        cron: str | None = None,
        timezone: str = "UTC",
        jurisdiction: str | None = None,
    ) -> None:
        """Turn the template's trigger on, keeping prior run bookkeeping.

        Authorization (the ``template.schedule`` permission) is enforced by the
        use case; this guard only refuses states that can never be legal.
        ``jurisdiction`` is inherited from the previous schedule when omitted;
        ``timezone`` is always taken from the argument, whose default is UTC.
        """
        self._reject_superseded()
        if not self.active:
            raise _err(
                "Inactive templates cannot be scheduled.",
                "TEMPLATE_INACTIVE_NOT_SCHEDULABLE",
                template_id=self.template_id,
            )
        prior = self.schedule
        effective_cron = cron if cron is not None else (
            prior.cron if prior is not None else None
        )
        if effective_cron is None:
            raise _err(
                "A cron expression is required to enable a schedule.",
                "INVALID_CRON_EXPRESSION",
                field="cron",
            )
        effective_jurisdiction = (
            jurisdiction if jurisdiction is not None or prior is None else prior.jurisdiction
        )
        # A frozen value object is replaced, never mutated in place.
        self.schedule = ScheduleConfig(
            cron=effective_cron,
            enabled=True,
            jurisdiction=effective_jurisdiction,
            timezone=timezone,
            last_run_at_utc=None if prior is None else prior.last_run_at_utc,
            next_run_at_utc=None if prior is None else prior.next_run_at_utc,
            last_outcome="idle" if prior is None else prior.last_outcome,
        )
        self.updated_at_utc = _utc_now()

    def disable_schedule(self) -> None:
        """Turn the trigger off, preserving cron and history for re-enabling.

        Legal on an inactive template: disabling is the idempotent cleanup path.
        """
        self._reject_superseded()
        if self.schedule is not None:
            self.schedule = self.schedule.with_enabled(False)
        self.updated_at_utc = _utc_now()

    def accepts_criteria(self, criteria: FilterCriteria) -> None:
        """Shared guard used when a generation request seeds this template."""
        self._reject_superseded()
        if type(self.filter_schema) is not FilterSchema:
            raise _err(
                "Template requires a FilterSchema.",
                "TEMPLATE_FILTER_SCHEMA_INVALID",
                field="filter_schema",
            )
        self.filter_schema.accepts_criteria(criteria)

    def record_run(
        self,
        outcome: Literal["succeeded", "failed", "missed"],
        at_utc: datetime,
        next_run_at_utc: datetime | None = None,
    ) -> None:
        """Apply scheduler bookkeeping for one execution of this template."""
        self._reject_superseded()
        if not self.active:
            raise _err(
                "Inactive templates cannot record a run.",
                "TEMPLATE_INACTIVE_NOT_SCHEDULABLE",
                template_id=self.template_id,
            )
        if self.schedule is None or not self.schedule.enabled:
            raise _err(
                "Template has no enabled schedule.",
                "TEMPLATE_NOT_SCHEDULED",
                template_id=self.template_id,
            )
        if outcome not in _RUN_OUTCOMES:
            raise _err(
                "Unknown schedule outcome.",
                "TEMPLATE_SCHEDULE_OUTCOME_INVALID",
                outcome=str(outcome)[:16],
            )
        last_run_at_utc = _ensure_aware(at_utc, "at_utc")
        next_run = (
            None
            if next_run_at_utc is None
            else _ensure_aware(next_run_at_utc, "next_run_at_utc")
        )
        self.schedule = self.schedule.with_bookkeeping(
            last_run_at_utc=last_run_at_utc,
            last_outcome=outcome,
            next_run_at_utc=next_run,
        )
        self.updated_at_utc = _utc_now()

    def cron_fields(self) -> tuple[CronField, ...]:
        """The template's parsed cron fields, or empty when unscheduled."""
        return () if self.schedule is None else self.schedule.cron_fields()

    def matches_window(self, execution_window: datetime) -> bool:
        """Per-minute temporal eligibility for the scheduler lease check.

        Evaluates minute/hour/day-of-month/month/day-of-week (Mon=0) against
        the minimal grammar; it is not a full cron dialect implementation and
        intentionally knows nothing about leases or retries.
        """
        if self.schedule is None or not self.schedule.enabled:
            return False
        moment = _ensure_aware(execution_window, "execution_window")
        observed = (
            moment.minute,
            moment.hour,
            moment.day,
            moment.month,
            moment.weekday(),
        )
        return all(
            cron_field.matches(value)
            for cron_field, value in zip(self.schedule.cron_fields(), observed)
        )

    def default_parameter_set(
        self,
        entity_id: str,
        period_start: date,
        period_end: date,
    ) -> dict[str, Any]:
        """Seed payload the wizard and a template run both consume.

        The period is passed as explicit ``date`` bounds rather than a
        ``DateRange`` import to keep this module's declared dependency graph
        exact; the application layer maps the returned dict onto the
        generation request DTO, so no wire type crosses inward.
        """
        self._reject_superseded()
        if type(entity_id) is not str or _ID_RE.fullmatch(entity_id) is None:
            raise _err(
                "Entity identifier is not a canonical identifier.",
                "TEMPLATE_ENTITY_INVALID",
                field="entity_id",
            )
        if type(period_start) is not date or type(period_end) is not date:
            raise InvalidDateRangeError(
                "Period bounds must be dates.",
                {"field": "period", "reason": "wrong_type"},
            )
        if period_end < period_start:
            raise InvalidDateRangeError(
                "Period end precedes period start.",
                {
                    "start": period_start.isoformat(),
                    "end": period_end.isoformat(),
                    "reason": "inverted_range",
                },
            )
        return {
            "template_id": self.template_id,
            "template_version": self.version,
            "report_type": self.report_type,
            "entity_id": entity_id,
            "period_start": period_start.isoformat(),
            "period_end": period_end.isoformat(),
            "filters": _criteria_payload(self.filter_schema.default_criteria),
            "formatting": self.formatting.to_seed(),
            "schedule_enabled": bool(self.schedule and self.schedule.enabled),
            "timezone": "UTC" if self.schedule is None else self.schedule.timezone,
        }
