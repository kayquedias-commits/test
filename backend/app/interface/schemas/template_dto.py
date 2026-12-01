"""Template CRUD / schedule DTOs (Pydantic v2, interface layer only).

Boundary-shaping validation for report-template configuration; the
``ReportTemplate`` aggregate's ``validate()`` remains the authoritative
invariant backstop. ``validate_cron_expression`` is the single cron grammar
shared with ``template_scheduler`` — the scheduler MUST import this function
rather than duplicating a regex.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.interface.schemas.common import Links

ReportType = Literal["income_statement", "balance_sheet", "cash_flow", "trial_balance"]
# Mirrors the generation engine's strategy-registry keys exactly; a
# free-text report_type would enable arbitrary-key lookup in the resolver.

_CRON_FIELD_RE = re.compile(r"^[0-9,\-\*/]+$")
# (min, max) per positional field: minute, hour, day-of-month, month, day-of-week.
_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))
# Defense-in-depth: even though the scheduler parses rather than shells out,
# reject metacharacters so a future subprocess-based scheduler can't inherit
# an injection surface from stored expressions.
_CRON_METACHARS = (";", "|", "&", "$", "`", "(", ")", "{", "}", ">", "<", "\n", "\r")
_ELEMENT_RE = re.compile(r"^\d+(?:-\d+)?(?:/\d+)?$|^\*/\d+$")

# Allowlist (not blocklist) for template names; \w is unicode-aware so
# non-ASCII entity names stay valid.
_NAME_RE = re.compile(r"^[\w\s.,\-()/&]{1,200}$")
# Filter defaults flow into the generation engine's filter-binding and cache
# keys; reject template-injection / SQL-fragment / markup shapes.
_DEFAULT_VALUE_BAD_RE = re.compile(r"\{%|\{\{|__|\.\.|;|--|<|>|'")


def validate_cron_expression(cron: str) -> str:
    """Validate a standard 5-field cron expression and return it unchanged.

    Shared grammar for ``ScheduleDTO``/``SchedulePutDTO`` and the scheduler
    parser: exactly 5 whitespace-separated fields, each ``[0-9,-]`` plus
    ``*`` and ``/step`` elements, values within per-field bounds.
    """
    if any(token in cron for token in _CRON_METACHARS):
        raise ValueError("cron contains forbidden characters")
    fields = cron.split()
    # Exactly 5 fields: rejects 6-field (second-granularity) and macro forms
    # like "@yearly" or "?"-suffixed dialects the scheduler does not support.
    if len(fields) != 5:
        raise ValueError("cron must have exactly 5 fields")
    for field, (low, high) in zip(fields, _CRON_RANGES):
        if not _CRON_FIELD_RE.match(field):
            raise ValueError(f"invalid characters in cron field: {field!r}")
        for element in field.split(","):
            if element == "*":
                continue
            if not _ELEMENT_RE.match(element):
                raise ValueError(f"invalid cron element: {element!r} in field {field!r}")
            base, _, step = element.partition("/")
            if step and int(step) < 1:
                raise ValueError(f"cron step must be >= 1 in field {field!r}")
            if base == "*":
                continue
            bounds = base.split("-")
            for value in bounds:
                if not low <= int(value) <= high:
                    raise ValueError(
                        f"cron value {value} out of range {low}-{high} in field {field!r}"
                    )
            if len(bounds) == 2 and int(bounds[0]) > int(bounds[1]):
                raise ValueError(f"reversed cron range in field {field!r}")
    return cron


def _ensure_utc(value: datetime) -> datetime:
    """Reject naive datetimes and normalize aware ones to UTC."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError("datetimes must be timezone-aware")
    return value.astimezone(timezone.utc)


class TemplateFilterFieldDTO(BaseModel):
    """One filter dimension in a template's filter schema."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    dimension: Literal["department", "cost_center", "account_range", "entity"]
    field_type: Literal["text", "multi_select", "account_range"]
    required: bool = False
    default_values: (
        list[Annotated[str, StringConstraints(min_length=1, max_length=200)]] | None
    ) = Field(default=None, max_length=50)

    @field_validator("default_values")
    @classmethod
    def _safe_default_values(
        cls, v: list[str] | None
    ) -> list[str] | None:
        if v is None:
            return v
        for item in v:
            if _DEFAULT_VALUE_BAD_RE.search(item):
                raise ValueError("default value contains forbidden characters")
            if re.search(r"[\x00-\x1f\x7f]", item):
                raise ValueError("default value contains control characters")
        return v


class ColumnDefaultDTO(BaseModel):
    """Per-column display default in a template's formatting config."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    key: str = Field(min_length=1, max_length=80)
    visible: bool = True
    width_px: int = Field(default=120, ge=80, le=2000)


class ChartDirectiveDTO(BaseModel):
    """Chart-type hint for one report section."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    chart_type: Literal["bar", "line", "pie", "area", "none"]
    section_key: str = Field(min_length=1, max_length=80)


class TemplateFormattingDTO(BaseModel):
    """Formatting/precision preset; bounds mirror domain PrecisionConfig."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    negative_convention: Literal["parentheses", "minus", "explicit"] = "parentheses"
    column_defaults: list[ColumnDefaultDTO] = Field(default_factory=list, max_length=50)
    chart_directives: list[ChartDirectiveDTO] = Field(default_factory=list, max_length=20)
    currency_dp: int = Field(default=2, ge=0, le=2)
    rate_dp: int = Field(default=4, ge=0, le=4)
    rounding: Literal["half_even", "half_up", "down"] = "half_even"


class ScheduleDTO(BaseModel):
    """Schedule read shape; timestamps are system-managed (UTC-normalized)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cron: str = Field(min_length=9, max_length=64)
    enabled: bool = True
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None

    @field_validator("cron")
    @classmethod
    def _valid_cron(cls, v: str) -> str:
        return validate_cron_expression(v)

    @field_validator("last_run_at", "next_run_at")
    @classmethod
    def _utc_normalized(cls, v: datetime | None) -> datetime | None:
        return None if v is None else _ensure_utc(v)


class SchedulePutDTO(BaseModel):
    """Full-replacement body for PUT /templates/{id}/schedule."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cron: str = Field(min_length=9, max_length=64)
    enabled: bool = True

    @field_validator("cron")
    @classmethod
    def _valid_cron(cls, v: str) -> str:
        return validate_cron_expression(v)


class TemplateCreateDTO(BaseModel):
    """POST /templates request body (Admin/Approver-scoped at the router)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200, pattern=_NAME_RE.pattern)
    report_type: ReportType
    filter_schema: list[TemplateFilterFieldDTO] = Field(default_factory=list, max_length=50)
    formatting: TemplateFormattingDTO
    schedule: ScheduleDTO | None = None

    @model_validator(mode="after")
    def _unique_dimensions(self) -> "TemplateCreateDTO":
        dimensions = [f.dimension for f in self.filter_schema]
        duplicates = {d for d in dimensions if dimensions.count(d) > 1}
        if duplicates:
            raise ValueError(
                "duplicate filter dimensions: " + ", ".join(sorted(duplicates))
            )
        return self


class TemplatePatchDTO(BaseModel):
    """PATCH /templates/{id} body; None = field absent, [] = explicit clear.

    version/superseded_by are deliberately excluded — optimistic concurrency
    rides HTTP conditional-request headers (If-Match), never the body.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str | None = Field(default=None, min_length=1, max_length=200, pattern=_NAME_RE.pattern)
    report_type: ReportType | None = None
    # [] must survive model_dump(exclude_none=True) as the filter-reset
    # sentinel; only None means "leave unchanged".
    filter_schema: list[TemplateFilterFieldDTO] | None = Field(default=None, max_length=50)
    formatting: TemplateFormattingDTO | None = None
    schedule: ScheduleDTO | None = None

    @model_validator(mode="after")
    def _unique_dimensions(self) -> "TemplatePatchDTO":
        if self.filter_schema is None:
            return self
        dimensions = [f.dimension for f in self.filter_schema]
        duplicates = {d for d in dimensions if dimensions.count(d) > 1}
        if duplicates:
            raise ValueError(
                "duplicate filter dimensions: " + ", ".join(sorted(duplicates))
            )
        return self


class TemplateDTO(BaseModel):
    """Template response shape; exposes the version chain for the frontend."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    template_id: str = Field(min_length=1, max_length=36)
    name: str = Field(min_length=1, max_length=200)
    report_type: ReportType
    filter_schema: list[TemplateFilterFieldDTO] = Field(default_factory=list)
    formatting: TemplateFormattingDTO
    schedule: ScheduleDTO | None = None
    version: int = Field(ge=1)
    superseded_by: str | None = Field(default=None, max_length=36)
    # Opaque user UUID only — never an email or employee number.
    created_by: str = Field(min_length=1, max_length=36)
    created_at_utc: datetime
    updated_at_utc: datetime
    links: Links | None = Field(default=None, alias="_links")

    @field_validator("created_at_utc", "updated_at_utc")
    @classmethod
    def _utc_normalized(cls, v: datetime) -> datetime:
        return _ensure_utc(v)
