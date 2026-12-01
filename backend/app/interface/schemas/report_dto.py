"""Authoritative wire contracts for the report lifecycle (§4.2 data contracts).

Leaf module of ``app/interface/schemas``: imports only stdlib, Pydantic and
``common.py`` — never a domain, application or infrastructure type. DTOs here are
behavior-free validators/serializers; business rules (fiscal-calendar period
resolution, row-count heuristics, RBAC, Idempotency-Key header-vs-body
precedence) belong to the use cases and Module C middleware.

Two invariants the builders must honor beyond what these schemas can express:
* numeric figures travel as decimal strings (``NumericCellDTO``) and MUST be
  produced by ``dec()`` — no code path may emit a JSON float (fixed-point
  invariant across the wire);
* ``_links``, ``annotations``, ``missing_data_flags`` and ``lineage_root_id``
  must be pruned to the requesting user's permissions before serialization.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Annotated, ClassVar, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .common import Links, PageEnvelope

MAX_DATE_RANGE_YEARS = 5
MAX_FUTURE_WINDOW_DAYS = 31
MAX_FILTER_VALUES = 500

# Identifier grammar for dimension values, entity/account/report ids.
_ID_RE = re.compile(r"^[A-Za-z0-9_\-\.]{1,128}$")
_ACCOUNT_CODE_RE = re.compile(r"^[0-9]{4,12}$")
_ACCOUNT_RANGE_RE = re.compile(r"^[0-9]{4,12}(?::[0-9]{4,12})?$")
# Fixed-point wire grammar: the em-dash is the literal U+2014 sentinel (never a
# range such as [—–], which would collide with en-dash data). Integers and
# exponent notation are rejected by design — dec() always emits a decimal point.
_NUMERIC_CELL_RE = re.compile(r"^(-?[0-9]+\.[0-9]{1,4}|—|N/A)$")
_ROUNDING_VARIANCE_RE = re.compile(r"^-?[0-9]+\.[0-9]{1,4}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAME_ORIGIN_PATH_RE = re.compile(r"^/api/[\w\-./%]{1,512}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_TRACEBACK_RE = re.compile(r"Traceback|File \"|at line |\bSQL\b", re.IGNORECASE)
_MISSING_CELL = "—"


def _reject_control_chars(value: str) -> str:
    if _CONTROL_CHARS_RE.search(value):
        raise ValueError("control characters are not allowed")
    return value


def dec(value: Decimal | None, dp: int = 2) -> str:
    """Encode one Decimal (or a null) as a wire numeric-cell string.

    Sole Decimal -> wire path: ``None`` becomes the ``—`` sentinel (never zero),
    otherwise the value is quantized half-even at ``max(dp, 1)`` places and
    rendered in plain fixed-point notation — never via ``float`` and never via
    ``str()`` on an unquantized Decimal (exponent-notation hazard).
    """
    if value is None:
        return _MISSING_CELL
    effective_dp = max(dp, 1)
    quantized = value.quantize(Decimal(1).scaleb(-effective_dp), rounding=ROUND_HALF_EVEN)
    return format(quantized, "f")


# --------------------------------------------------------------------------- #
# Request contracts — closed schemas: extra="forbid" blocks mass assignment
# (CWE-915), strict=True blocks type-coercion, Literals are allowlists (§5.3).
# --------------------------------------------------------------------------- #


class FilterDTO(BaseModel):
    """One filter predicate; ``values`` are allowlisted ids, never free text."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, str_strip_whitespace=True)

    dimension: Literal["department", "cost_center", "account_range", "entity"]
    op: Literal["eq", "in", "range"]
    values: list[str] = Field(min_length=1, max_length=MAX_FILTER_VALUES)

    @model_validator(mode="after")
    def _values_match_dimension(self) -> "FilterDTO":
        if self.op == "eq" and len(self.values) != 1:
            raise ValueError("'eq' requires exactly one value")
        if self.op == "range":
            if len(self.values) != 2:
                raise ValueError("'range' requires exactly two values")
            if self.dimension == "account_range" and any(
                not _ACCOUNT_CODE_RE.fullmatch(v) for v in self.values
            ):
                raise ValueError("account_range bounds must be plain account codes")
        if self.dimension == "account_range":
            pattern = _ACCOUNT_RANGE_RE
        else:
            pattern = _ID_RE
        for value in self.values:
            if not pattern.fullmatch(value):
                raise ValueError(f"'{value}' is not a valid {self.dimension} identifier")
        return self


class FormattingOptionsDTO(BaseModel):
    """Presentation directives supplied with a generation request."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, str_strip_whitespace=True)

    negative_convention: Literal["minus", "parentheses"] = "parentheses"
    column_visibility: list[str] | None = Field(default=None, max_length=64)
    chart_directives: list[Literal["bar", "line", "area", "pie"]] | None = Field(
        default=None, max_length=12
    )
    hide_zero_rows: bool = False

    @field_validator("column_visibility")
    @classmethod
    def _bounded_columns(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        for name in v:
            if not 1 <= len(name) <= 256:
                raise ValueError("column names must be 1..256 characters")
            _reject_control_chars(name)
        return v


class PrecisionOptionsDTO(BaseModel):
    """Numeric-precision cap mirror (§5.3): <= 2 dp currency, <= 4 dp rates."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    currency_dp: int = Field(default=2, ge=0, le=2)
    rate_dp: int = Field(default=4, ge=0, le=4)
    rounding: Literal["half_even", "half_up", "down"] = "half_even"


class GenerateRequestDTO(BaseModel):
    """Generation command body (the deterministic input key).

    The Idempotency-Key header takes precedence over ``idempotency_key``; that
    precedence — and rejecting a header/body mismatch — is owned by the Module C
    middleware, not by this DTO. Date bounds are read from ClassVars so runtime
    configuration is injected once via ``build_generate_request_dto`` instead of
    being read per request.
    """

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    _max_range_years: ClassVar[int] = MAX_DATE_RANGE_YEARS
    _future_window_days: ClassVar[int] = MAX_FUTURE_WINDOW_DAYS

    report_type: str = Field(min_length=1, max_length=64)
    period_start: date
    period_end: date
    entity_id: str = Field(min_length=1, max_length=64, pattern=_ID_RE.pattern)
    filters: list[FilterDTO] = Field(default_factory=list, max_length=20)
    formatting_options: FormattingOptionsDTO = Field(default_factory=FormattingOptionsDTO)
    precision_options: PrecisionOptionsDTO = Field(default_factory=PrecisionOptionsDTO)
    template_id: str | None = Field(default=None, max_length=64)
    idempotency_key: UUID

    @field_validator("report_type", "template_id")
    @classmethod
    def _no_control_chars(cls, v: str | None) -> str | None:
        return v if v is None else _reject_control_chars(v)

    @model_validator(mode="after")
    def _bounded_period(self) -> "GenerateRequestDTO":
        if self.period_start > self.period_end:
            raise ValueError("period_start must not be after period_end")
        try:
            limit = self.period_start.replace(year=self.period_start.year + self._max_range_years)
        except ValueError:  # 29 February in a non-leap target year
            limit = self.period_start.replace(
                year=self.period_start.year + self._max_range_years, day=28
            )
        if self.period_end > limit:
            raise ValueError(f"period span must not exceed {self._max_range_years} years")
        if self.period_end > date.today() + timedelta(days=self._future_window_days):
            raise ValueError("period_end is beyond the accepted future-date window")
        return self


def build_generate_request_dto(
    max_date_range_years: int = MAX_DATE_RANGE_YEARS,
    future_window_days: int = MAX_FUTURE_WINDOW_DAYS,
) -> type[GenerateRequestDTO]:
    """Bind settings-derived bounds into a request schema at app-boot time."""
    if not 1 <= max_date_range_years <= 20:
        raise ValueError("max_date_range_years must be within 1..20")
    if not 0 <= future_window_days <= 3650:
        raise ValueError("future_window_days must be within 0..3650")
    return type(
        f"GenerateRequestDTO_{max_date_range_years}y",
        (GenerateRequestDTO,),
        {
            "__doc__": GenerateRequestDTO.__doc__,
            "_max_range_years": max_date_range_years,
            "_future_window_days": future_window_days,
        },
    )


class ApproveRequestDTO(BaseModel):
    """Approve command: only an optional note crosses the wire."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    comment: str | None = Field(default=None, min_length=1, max_length=2000)

    @field_validator("comment")
    @classmethod
    def _no_control_chars(cls, v: str | None) -> str | None:
        return v if v is None else _reject_control_chars(v)


class RejectRequestDTO(BaseModel):
    """Reject command; feedback is mandatory so re-generation carries context."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    feedback: str = Field(min_length=1, max_length=4000)

    @field_validator("feedback")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return _reject_control_chars(v)


class AnnotationRequestDTO(BaseModel):
    """Reviewer annotation write command (read shape is ``AnnotationDTO``)."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    text: str = Field(min_length=1, max_length=4000)

    @field_validator("text")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return _reject_control_chars(v)


class ExportRequestDTO(BaseModel):
    """Export command; ``format`` is a closed set, never echoed into a path."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    format: Literal["pdf", "csv", "xlsx"]


# --------------------------------------------------------------------------- #
# Response contracts — extra="allow" tolerates additive fields for forward
# compatibility; values are server-built so validation stays as declared.
# --------------------------------------------------------------------------- #


NumericCellDTO = Annotated[
    str,
    StringConstraints(pattern=_NUMERIC_CELL_RE.pattern, strict=True),
]

LifecycleStateDTO = Literal["Draft", "Pending_Review", "Published", "Archived"]


class ReportRowDTO(BaseModel):
    """One tabular row; ``level`` bounds account-hierarchy depth."""

    model_config = ConfigDict(extra="allow")

    account_code: str = Field(max_length=64)
    label: str = Field(max_length=256)
    level: int = Field(ge=0, le=12)
    is_subtotal: bool
    cells: list[NumericCellDTO] = Field(default_factory=list, max_length=64)


class ColumnDTO(BaseModel):
    """Column descriptor; ``type`` is the frontend cell-render discriminator."""

    model_config = ConfigDict(extra="allow")

    key: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=256)
    type: Literal["decimal", "integer", "text", "date"]


class ReportSectionDTO(BaseModel):
    """A rendered section; ``total_estimate`` is the full-row count behind the slice."""

    model_config = ConfigDict(extra="allow")

    section_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    columns: list[ColumnDTO] = Field(min_length=1, max_length=64)
    rows: list[ReportRowDTO] = Field(default_factory=list)
    total_estimate: int | None = Field(default=None, ge=0)


class MissingFlagDTO(BaseModel):
    """Metadata flag for a null/missing data point (never coerced to zero)."""

    model_config = ConfigDict(extra="allow")

    field: str = Field(min_length=1, max_length=128)
    section_id: str = Field(min_length=1, max_length=64)
    reason: Literal["no_data", "out_of_period", "excluded_by_filter"]


class AnnotationDTO(BaseModel):
    """Read-only annotation projection (write path: ``AnnotationRequestDTO``).

    The response builder must filter this list by the viewer's role before
    serialization — Generators see only feedback addressed to them, Approvers
    see every annotation within their jurisdiction.
    """

    model_config = ConfigDict(extra="allow")

    annotation_id: UUID
    author_id: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=4000)
    created_at_utc: datetime

    @field_validator("author_id", "text")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return _reject_control_chars(v)


class PresentationHintsDTO(BaseModel):
    """Server-computed display defaults so the client re-computes nothing."""

    model_config = ConfigDict(extra="allow")

    negative_convention: Literal["minus", "parentheses"] = "parentheses"
    column_visibility: list[str] | None = Field(default=None, max_length=64)
    chart_directives: list[Literal["bar", "line", "area", "pie"]] | None = Field(
        default=None, max_length=12
    )
    hide_zero_rows: bool = False


class ReportMetadataDTO(BaseModel):
    """Provenance and numeric-disclosure block for a generated artifact.

    ``report_id`` is an opaque identifier (sequential ids enable enumeration);
    ``rounding_variance`` is a decimal string, never a float. ``lineage_root_id``
    exposes the re-generation chain, so ancestors outside the caller's
    jurisdiction must be pruned upstream.
    """

    model_config = ConfigDict(extra="allow")

    report_id: str = Field(min_length=1, max_length=128, pattern=_ID_RE.pattern)
    version_no: int = Field(ge=1)
    lifecycle_state: LifecycleStateDTO
    parameter_hash: str = Field(pattern=_SHA256_RE.pattern)
    data_snapshot_id: str = Field(min_length=1, max_length=128)
    fiscal_calendar_id: str = Field(min_length=1, max_length=64)
    fiscal_label: str = Field(min_length=1, max_length=128)
    generated_at_utc: datetime
    precision_mode: str = Field(min_length=1, max_length=64)
    rounding_variance: str = Field(pattern=_ROUNDING_VARIANCE_RE.pattern)
    missing_data_flags: list[MissingFlagDTO] = Field(default_factory=list, max_length=200)
    lineage_root_id: str | None = Field(default=None, max_length=128)
    annotations: list[AnnotationDTO] = Field(default_factory=list, max_length=200)
    template_id: str | None = Field(default=None, max_length=64)
    template_version: int | None = Field(default=None, ge=1)

    @field_validator(
        "report_id",
        "data_snapshot_id",
        "fiscal_calendar_id",
        "fiscal_label",
        "precision_mode",
        "lineage_root_id",
        "template_id",
    )
    @classmethod
    def _no_control_chars(cls, v: str | None) -> str | None:
        return v if v is None else _reject_control_chars(v)


class ReportResponseDTO(BaseModel):
    """Full report read model (200 body).

    Serialize with ``model_dump(by_alias=True)`` / ``model_dump_json(by_alias=True)``
    so the HATEOAS key is ``_links`` on the wire. Relations must already be
    permission-filtered by the builder (see ``Links``).
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    report_metadata: ReportMetadataDTO
    data_sections: list[ReportSectionDTO] = Field(min_length=1)
    presentation_hints: PresentationHintsDTO
    links: Links = Field(alias="_links")


class ReportSummaryDTO(BaseModel):
    """List-page projection: seven scalars, no sections or annotations."""

    model_config = ConfigDict(extra="allow")

    report_id: str = Field(min_length=1, max_length=128, pattern=_ID_RE.pattern)
    report_type: str = Field(min_length=1, max_length=64)
    entity_id: str = Field(min_length=1, max_length=64)
    lifecycle_state: LifecycleStateDTO
    version_no: int = Field(ge=1)
    generated_at_utc: datetime
    lineage_root_id: str | None = Field(default=None, max_length=128)

    @field_validator("report_type", "entity_id")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return _reject_control_chars(v)


ReportSummaryPage = PageEnvelope[ReportSummaryDTO]


class JobAcceptedDTO(BaseModel):
    """202 body for an async-routed generation request.

    ``reasons`` carries the row-estimator's human-readable explanation (e.g.
    "date range > 1 year") so the client needs no separate explain endpoint.
    """

    model_config = ConfigDict(extra="allow")

    job_id: UUID
    status_url: str = Field(pattern=_SAME_ORIGIN_PATH_RE.pattern)
    mode: Literal["sync", "async"]
    reasons: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("reasons")
    @classmethod
    def _bounded_reasons(cls, v: list[str]) -> list[str]:
        for reason in v:
            if not 1 <= len(reason) <= 256:
                raise ValueError("reasons must be 1..256 characters each")
            _reject_control_chars(reason)
        return v


class JobStatusDTO(BaseModel):
    """Async job projection polled at ``GET /api/v1/reports/jobs/{jobId}``."""

    model_config = ConfigDict(extra="allow")

    state: Literal["Queued", "Running", "Succeeded", "Failed", "Cancelled"]
    progress_pct: int = Field(default=0, ge=0, le=100)
    eta_seconds: int | None = Field(default=None, ge=0)
    result_report_id: str | None = Field(default=None, max_length=128)
    failure_reason: str | None = Field(default=None, max_length=512)

    @field_validator("failure_reason")
    @classmethod
    def _safe_failure_reason(cls, v: str | None) -> str | None:
        if v is None:
            return v
        _reject_control_chars(v)
        if _TRACEBACK_RE.search(v):
            raise ValueError("failure_reason must not contain internal error text")
        return v
