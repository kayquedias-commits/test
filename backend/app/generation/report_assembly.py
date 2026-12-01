"""Final report-aggregate assembly: strategy output -> immutable ``Report`` (§2.3).

Terminus of the generation pipeline. Strategy drafts, frozen precision, the fiscal
boundary and the missing-data flags become the domain artifact that persistence,
approval and export all consume. Construction-only and side-effect free: no ORM object,
no session, no event publish, no outbox write — the aggregate queues its own
``ReportGenerated`` event and the calling use case drains it and owns the transaction
(§3.2, §7.3 outbox).

Presentation is *not* decided here: amounts travel as ``CurrencyAmount`` verbatim and
display strings are produced by the DTO/export layer, so no figure can be rewritten by
formatting (§2.4). A missing numeric cell carries no amount at all, which is
structurally distinct from zero (§7); the empty-result path instead produces a real
artifact of genuine zeros — the opposite disclosure to missing data.

Canonical ordering is enforced at this boundary as the last line of defense: the whole
row set is byte-lexicographically ordered here, before any repository or DTO slicing
exists, so page boundaries cannot shift the canonical serialization (§2.4).

Stdlib plus domain entities, value objects and the strategy port only (Dependency Rule
§3.1): no HTTP, persistence, ORM or auth types. This module is deliberately
authorization-agnostic — row-level security is applied upstream at the data-access
boundary, and a second policy here would drift from the canonical one (§5.2).
"""

from __future__ import annotations

import logging
import re
import unicodedata
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

from app.domain.entities.report import (
    CellKind,
    ColumnSpec,
    MissingDataFlag,
    Report,
    ReportCell,
    ReportFooter,
    ReportRow,
    ReportSection,
)
from app.domain.errors import DomainError
from app.domain.value_objects.currency_amount import EM_DASH, CurrencyAmount
from app.domain.value_objects.period_boundary import PeriodBoundary
from app.domain.value_objects.precision_config import PrecisionConfig
from app.generation.templates_registry import (
    NULL_DISPLAY,
    REGISTRY,
    AggregatedGroup,
    CellValue,
    ReportStrategy,
    RollupRow,
    SectionDraft,
    StrategyInput,
)

__all__ = ["EMPTY_RESULT_NOTE", "build_report"]

logger = logging.getLogger(__name__)

_ASSEMBLY_VALIDATION_FAILURE = "ASSEMBLY_VALIDATION_FAILURE"
_ASSEMBLY_INTEGRITY_FAILURE = "ASSEMBLY_INTEGRITY_FAILURE"

# Exception bodies carry a static message and a field name only: offending values can be
# account identifiers or fiscal labels, which belong in logs and never in a response body
# (CWE-209, §8.1).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")
_PARAMETER_HASH_RE = re.compile(r"[0-9a-f]{64}")
_SNAPSHOT_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_SECTION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_SECTION_ID_STRIP_RE = re.compile(r"[^A-Za-z0-9_\-]+")

# 100k rows is the async threshold (§7.2) and the flag ceiling matches
# null_handling.DEFAULT_MAX_FLAGS, so assembly cannot be the stage that exhausts the
# 512 MB worker budget (CWE-400).
_MAX_ROWS = 100_000
_MAX_FLAGS = 10_000
_MAX_FLAGS_PER_ROW = 4
_MAX_LABEL_LEN = 256
_MAX_FISCAL_LABEL_LEN = 32
_MAX_ID_LEN = 64
_MAX_HINTS_SECTIONS = 50

# Rounding variance is a sub-unit residue by construction; the magnitude bound is a
# hostile-input guard rather than an accounting rule (§5.3).
_ZERO = Decimal("0")
_MAX_VARIANCE_MAGNITUDE = Decimal("1e12")
_MAX_VARIANCE_SCALE = 10

_RATE_TOKENS: tuple[str, ...] = ("pct", "percent", "ratio", "rate", "margin")
_LABEL_TOKENS: tuple[str, ...] = ("account", "name", "label", "group", "description")
_LABEL_COLUMNS: frozenset[str] = frozenset(
    {"account", "account_code", "account_name", "label", "name", "group"}
)

EMPTY_RESULT_NOTE = "empty result set — zero-value artifact"
_EMPTY_RESULT_ROW_LABEL = "No records match the selected filters"

_ROUNDING_LABELS: Mapping[str, str] = {
    "ROUND_HALF_EVEN": "banker's rounding",
    "ROUND_HALF_UP": "half-up rounding",
    "ROUND_DOWN": "truncation",
    "ROUND_CEILING": "ceiling rounding",
    "ROUND_FLOOR": "floor rounding",
}


def _fail(message: str, field: str, code: str = _ASSEMBLY_VALIDATION_FAILURE) -> None:
    """Log the offending field name (never its value), then raise the domain error."""
    logger.error("report assembly rejected: %s (field=%s, code=%s)", message, field, code)
    raise DomainError(message, code, {"field": field})


def _safe_text(value: Any, field: str, max_len: int = _MAX_LABEL_LEN) -> str:
    """Require bounded, control-character-free text before it reaches the aggregate.

    The aggregate root applies the same rules; failing here attributes the rejection to
    the assembly stage in the log instead of surfacing an opaque constructor error.
    """
    if not isinstance(value, str):
        _fail("Text value must be a string.", field)
    # NFC, matching determinism.canonical_json, so composed and decomposed spellings of
    # one account name produce byte-identical artifacts (§2.4, CWE-176).
    normalized = unicodedata.normalize("NFC", value).strip()
    if not normalized:
        _fail("Text value must not be blank.", field)
    if _CONTROL_CHARS_RE.search(normalized):
        # C0/C1 and zero-width code points let stored text forge log and audit lines
        # downstream of this artifact (CWE-117).
        _fail("Text value contains control characters.", field)
    if len(normalized) > max_len:
        _fail("Text value exceeds the allowed length.", field)
    return normalized


def _plain_text(value: str) -> str:
    """Neutralize markup metacharacters in strings the client renders verbatim.

    ``&`` survives (legal in names such as ``A&T``); angle brackets do not, so a
    template-authored label cannot carry a tag toward the renderer (§5.3, CWE-79).
    """
    return value.replace("<", "").replace(">", "")


def _validate_strategy(strategy: Any) -> ReportStrategy:
    """Require a registry-vetted strategy, closing the callable-spoofing vector.

    Identity comparison against the registry entry is the point: a look-alike descriptor
    carrying an arbitrary ``section_builder`` must never be invoked (CWE-94, CWE-502).
    """
    if not isinstance(strategy, ReportStrategy):
        _fail("Strategy must be a registered ReportStrategy.", "strategy")
    try:
        registered = REGISTRY.resolve(strategy.report_type)
    except DomainError:
        _fail("Strategy is not a registered report type.", "strategy.report_type")
    if registered is not strategy:
        _fail("Strategy is not the registered descriptor for its report type.", "strategy")
    if not callable(strategy.section_builder) or not strategy.column_keys:
        _fail("Strategy descriptor is incomplete.", "strategy")
    return strategy


def _validate_boundary(boundary: Any) -> PeriodBoundary:
    """Require the fiscal boundary; the value object already guarantees start < end."""
    if not isinstance(boundary, PeriodBoundary):
        _fail("Period boundary must be a PeriodBoundary.", "boundary")
    return boundary


def _validate_precision(precision: Any) -> PrecisionConfig:
    """Require the frozen per-document precision instance; nothing is re-rounded here."""
    if not isinstance(precision, PrecisionConfig):
        _fail("Precision must be a frozen PrecisionConfig.", "precision")
    return precision


def _validate_parameter_hash(parameter_hash: Any) -> str:
    """Require the 64-char SHA-256 hex digest, passed through unnormalized (§2.4)."""
    if (
        not isinstance(parameter_hash, str)
        or _PARAMETER_HASH_RE.fullmatch(parameter_hash) is None
    ):
        _fail("Parameter hash must be a SHA-256 hex digest.", "parameter_hash")
    return parameter_hash


def _validate_snapshot_id(snapshot_id: Any) -> str:
    """Require the opaque server-generated snapshot id used as the provenance link."""
    if not isinstance(snapshot_id, str) or _SNAPSHOT_ID_RE.fullmatch(snapshot_id) is None:
        _fail("Data snapshot id must be an opaque identifier.", "snapshot_id")
    return snapshot_id


def _validate_variance(variance: Any) -> Decimal:
    """Require a finite, bounded, plain-scale Decimal variance for the footer."""
    if not isinstance(variance, Decimal):
        _fail("Rounding variance must be a Decimal.", "variance")
    if not variance.is_finite():
        _fail("Rounding variance must be finite.", "variance")
    if variance.copy_abs() > _MAX_VARIANCE_MAGNITUDE:
        _fail("Rounding variance exceeds the allowed magnitude.", "variance")
    if -variance.as_tuple().exponent > _MAX_VARIANCE_SCALE:
        _fail("Rounding variance has too many decimal places.", "variance")
    return variance


def _validate_rows(rollup_rows: Any) -> tuple[Any, ...]:
    """Require a homogeneous, bounded sequence of ``RollupRow`` or ``AggregatedGroup``.

    Homogeneity is an exact-type check, not duck typing: a foreign object carrying a
    hostile ``__iter__`` must fail here rather than corrupt the artifact structure
    (CWE-20).
    """
    if not isinstance(rollup_rows, (list, tuple)):
        _fail("Rollup rows must be a sequence.", "rollup_rows")
    if len(rollup_rows) > _MAX_ROWS:
        _fail("Rollup row count exceeds the synchronous assembly bound.", "rollup_rows")
    rows = tuple(rollup_rows)
    if not all(
        type(row) is RollupRow or type(row) is AggregatedGroup for row in rows
    ):
        _fail("Rollup rows must be RollupRow or AggregatedGroup instances.", "rollup_rows")
    if any(type(row) is AggregatedGroup for row in rows) and any(
        type(row) is RollupRow for row in rows
    ):
        _fail("Rollup rows must be a homogeneous list.", "rollup_rows")
    return rows


def _validate_flags(flags: Any, row_count: int) -> tuple[MissingDataFlag, ...]:
    """Require well-formed missing-data flags within a bounded count.

    Coordinates are deliberately *not* filtered against the rendered rows here: the
    caller that derived the flags owns them, and the empty-result artifact must disclose
    the same gaps the aggregation stage found (§7). Referential integrity is checked
    later, against the finished sections.
    """
    if flags is None:
        return ()
    if not isinstance(flags, (list, tuple)):
        _fail("Missing-data flags must be a sequence.", "flags")
    if not all(isinstance(flag, MissingDataFlag) for flag in flags):
        _fail("Missing-data flags must be MissingDataFlag instances.", "flags")
    if len(flags) > _MAX_FLAGS:
        _fail("Missing-data flag count exceeds the allowed bound.", "flags")
    if row_count and len(flags) > row_count * _MAX_FLAGS_PER_ROW:
        _fail("Missing-data flag count exceeds the per-row bound.", "flags")
    return tuple(flags)


def _strategy_input(rollup_rows: Sequence[Any]) -> StrategyInput:
    """Adapt either accepted rollup shape to the strategy's canonical input."""
    if not rollup_rows:
        return StrategyInput()
    if isinstance(rollup_rows[0], AggregatedGroup):
        return StrategyInput(groups=tuple(rollup_rows))
    buckets: dict[str, list[RollupRow]] = {}
    for row in rollup_rows:
        buckets.setdefault(row.group_key, []).append(row)
    return StrategyInput(
        groups=tuple(
            AggregatedGroup(
                group_key=key,
                label=key,
                rows=tuple(
                    sorted(buckets[key], key=lambda item: (item.level, item.account_code))
                ),
            )
            for key in sorted(buckets)
        )
    )


def _column_kind(key: str) -> CellKind:
    """Classify one column by name so typed semantics travel with the figure (§4.2)."""
    lowered = key.lower()
    if lowered in _LABEL_COLUMNS or any(token in lowered for token in _LABEL_TOKENS):
        return CellKind.LABEL
    if any(token in lowered for token in _RATE_TOKENS):
        return CellKind.RATE
    return CellKind.CURRENCY


def _column_dp(kind: CellKind, precision: PrecisionConfig) -> int:
    """Resolve the document's decimal scale for one column kind (§2.2 uniformity)."""
    return precision.rate_dp if kind is CellKind.RATE else precision.currency_dp


def _label_from_key(key: str) -> str:
    """Human-readable column header derived from its canonical snake_case key."""
    return key.replace("_", " ").strip().title()


def _column_specs(keys: Sequence[str]) -> tuple[ColumnSpec, ...]:
    """Build typed, client-safe column descriptors in the given order."""
    return tuple(
        ColumnSpec(
            key=key,
            label=_plain_text(_label_from_key(key)),
            kind=_column_kind(key),
            visible_default=True,
        )
        for key in keys
    )


def _cell(
    value: CellValue,
    kind: CellKind,
    precision: PrecisionConfig,
    zero_fill: bool,
    row_label: str,
) -> ReportCell:
    """Convert one strategy cell into a typed domain cell.

    Amounts are wrapped, never re-rounded: the strategy preserved exact ``Decimal``
    values and uniform precision is a document-level decision (§2.2). A missing numeric
    cell carries no amount, which is structurally distinct from zero (§7); in zero-fill
    mode the same cell becomes a genuine ``0.00`` figure instead, so an empty artifact
    contains no missing sentinel anywhere.
    """
    if kind is CellKind.LABEL:
        display = value.display
        if display is None or display in ("", NULL_DISPLAY):
            display = row_label if zero_fill else EM_DASH
        return ReportCell(kind=kind, value=None, label=_safe_text(display, "cell.label"))
    if value.is_null:
        if zero_fill:
            return ReportCell(
                kind=kind, value=CurrencyAmount.zero(_column_dp(kind, precision))
            )
        return ReportCell(kind=kind, value=None)
    return ReportCell(
        kind=kind,
        value=CurrencyAmount.from_decimal(value.value, _column_dp(kind, precision)),
    )


def _sort_key(section_id: str, label: str, row_key: str, position: int) -> tuple[bytes, ...]:
    """Byte-lexicographic ordering key — never locale-dependent collation (§2.4).

    Locale-sensitive string comparison would let one input produce two byte-different
    artifacts, defeating idempotency collision detection and the artifact digest
    (CWE-345). The trailing position keeps the order total where labels repeat.
    """
    return (
        section_id.encode("utf-8"),
        label.encode("utf-8"),
        row_key.encode("utf-8"),
        position.to_bytes(8, "big"),
    )


def _row_key(draft_index: int, row_index: int) -> str:
    """Stable opaque row key: draft- and position-qualified, independent of account data."""
    return f"r{draft_index:04d}-{row_index:06d}"


def _section_id(title: str, index: int, used: set[str]) -> str:
    """Deterministic URL-safe section id derived from the section title, made unique."""
    slug = _SECTION_ID_STRIP_RE.sub("-", title).strip("-")[:_MAX_ID_LEN]
    candidate = slug if _SECTION_ID_RE.fullmatch(slug) else ""
    if not candidate:
        candidate = f"section-{index:04d}"
    if candidate in used:
        suffix = f"-{index:04d}"
        candidate = f"{candidate[: _MAX_ID_LEN - len(suffix)]}{suffix}"
    used.add(candidate)
    return candidate


def _ordered_columns(draft: SectionDraft, strategy: ReportStrategy) -> tuple[ColumnSpec, ...]:
    """Order and type a section's columns against the strategy's total-ordered contract.

    The strategy's ``column_keys`` sequence is authoritative, so a draft declaring its
    columns in a different order still renders identically on every run; keys the
    strategy never declared are dropped rather than appended (§2.4).
    """
    declared = set(draft.column_keys)
    specs = _column_specs(
        [key for key in strategy.column_keys if key in declared]
    )
    if not specs:
        _fail(
            "Section declares no columns the strategy recognizes.",
            "draft.column_keys",
            _ASSEMBLY_INTEGRITY_FAILURE,
        )
    return specs


def _empty_result_row(strategy: ReportStrategy, precision: PrecisionConfig) -> ReportRow:
    """The mandated zero-value row for an empty result set (§7 edge-case table).

    Label columns repeat the row label rather than the em-dash and every numeric column
    carries a real ``0.00``: an empty period is a fact about the data, not absent data.
    """
    cells: dict[str, ReportCell] = {}
    for key in strategy.column_keys:
        kind = _column_kind(key)
        if kind is CellKind.LABEL:
            cells[key] = ReportCell(kind=kind, value=None, label=_EMPTY_RESULT_ROW_LABEL)
        else:
            cells[key] = ReportCell(
                kind=kind, value=CurrencyAmount.zero(_column_dp(kind, precision))
            )
    return ReportRow(
        row_key=_row_key(0, 0),
        label=_EMPTY_RESULT_ROW_LABEL,
        cells=cells,
        is_subtotal=False,
    )


def _skeleton_section(
    strategy: ReportStrategy, precision: PrecisionConfig, used_ids: set[str]
) -> ReportSection:
    """Build the one-section empty skeleton when a strategy yields no drafts at all.

    Strategies that iterate account groups legitimately return nothing for an empty
    snapshot; the artifact contract still requires a section, so its columns come
    straight from the strategy descriptor.
    """
    title = _safe_text(strategy.name or strategy.report_type, "strategy.name")
    return ReportSection(
        section_id=_section_id(title, 0, used_ids),
        title=title,
        columns=_column_specs(strategy.column_keys),
        rows=(_empty_result_row(strategy, precision),),
    )


def _build_section(
    draft_index: int,
    draft: SectionDraft,
    strategy: ReportStrategy,
    precision: PrecisionConfig,
    used_ids: set[str>,
    zero_fill: bool,
) -> tuple[ReportSection, list[tuple[str, str]]]:
    """Convert one section draft into an ordered ``ReportSection`` plus its row index."""
    columns = _ordered_columns(draft, strategy)
    kinds = {spec.key: spec.kind for spec in columns}
    title = _safe_text(draft.title, "section.title")
    section_id = _section_id(title, draft_index, used_ids)

    staged: list[tuple[tuple[bytes, ...], ReportRow]] = []
    for row_index, row in enumerate(draft.rows):
        label = _safe_text(row.label, f"section[{section_id}].label")
        cells: dict[str, ReportCell] = {}
        for position, key in enumerate(strategy.column_keys):
            if key not in kinds or position >= len(row.cells):
                continue
            cells[key] = _cell(row.cells[position], kinds[key], precision, zero_fill, label)
        if not cells:
            continue
        row_key = _row_key(draft_index, row_index)
        staged.append(
            (
                _sort_key(section_id, label, row_key, row_index),
                ReportRow(
                    row_key=row_key,
                    label=label,
                    cells=cells,
                    is_subtotal=bool(row.is_subtotal),
                ),
            )
        )

    # Whole-section order, applied before any page slicing exists downstream.
    staged.sort(key=lambda item: item[0])
    rows = tuple(item[1] for item in staged)
    if not rows and zero_fill:
        rows = (_empty_result_row(strategy, precision),)

    return (
        ReportSection(
            section_id=section_id,
            title=title,
            columns=columns,
            rows=rows,
        ),
        [(section_id, row.row_key) for row in rows],
    )


def _precision_mode(precision: PrecisionConfig) -> str:
    """Deterministic human-readable precision disclosure for the footer (§7).

    ``PrecisionConfig`` exposes no ``summary()``; the text is composed only from its
    already-validated allowlisted fields, so a precision change always changes the
    footer string and therefore the artifact digest.
    """
    negative_label = (
        "parentheses for negatives"
        if precision.negative_convention == "parentheses"
        else "minus sign for negatives"
    )
    mode = _ROUNDING_LABELS.get(precision.rounding, precision.rounding)
    return (
        f"{precision.currency_dp}dp currency / {precision.rate_dp}dp rates, "
        f"{mode}, {negative_label}"
    )[:_MAX_LABEL_LEN]


def _footer(
    boundary: PeriodBoundary,
    snapshot_id: str,
    variance: Decimal,
    precision: PrecisionConfig,
    version_no: int,
    flags: Sequence[MissingDataFlag],
) -> ReportFooter:
    """Build the single disclosure footer the frontend renders as one line (§4.2).

    ``rounding_variance`` stays a ``Decimal`` inside the domain: stringifying it is the
    DTO's transformation, and coercing it early would let a formatter alter a figure.
    """
    return ReportFooter(
        rounding_variance=variance,
        precision_mode=_precision_mode(precision),
        fiscal_calendar_id=_safe_text(boundary.calendar_id, "boundary.calendar_id", _MAX_ID_LEN),
        fiscal_label=_safe_text(boundary.fiscal_label, "boundary.fiscal_label", _MAX_FISCAL_LABEL_LEN),
        data_snapshot_id=snapshot_id,
        version_no=version_no,
        missing_data_flags=tuple(flags),
    )


def _chart_directives(sections: Sequence[ReportSection]) -> list[dict[str, Any]]:
    """Derive one plain-data chart directive per section from its own column types (§4.2).

    Values are strings only: directives travel as data, so the frontend performs no
    financial computation and never receives a framework object.
    """
    directives: list[dict[str, Any]] = []
    for section in sections[:_MAX_HINTS_SECTIONS]:
        columns = tuple(section.columns)
        if not columns:
            continue
        x_axis = next(
            (spec.key for spec in columns if spec.kind is CellKind.LABEL), columns[0].key
        )
        series = [
            spec.key for spec in columns if spec.kind in (CellKind.CURRENCY, CellKind.RATE)
        ]
        if series:
            directives.append(
                {"section_id": section.section_id, "type": "bar", "x": x_axis, "y": series[:2]}
            )
    return directives


def _presentation_hints(
    sections: Sequence[ReportSection],
    parameter_hash: str,
    snapshot_id: str,
    flags: Sequence[MissingDataFlag],
    empty_result: bool,
    precision: PrecisionConfig,
) -> dict[str, Any]:
    """Assemble the client-facing presentation block and the artifact metadata (§4.2).

    ``metadata`` travels inside the hints mapping because the aggregate exposes no
    free-form metadata field; the DTO layer serializes it as the response's
    ``report_metadata`` projection. Missing-data flags are reproduced verbatim — the
    footnote renderer must show exactly what the aggregation stage found — and the
    artifact body carries no requesting-identity or denied-scope detail (§7, CWE-200).
    """
    return {
        "column_defaults_visible": [
            spec.key
            for section in sections
            for spec in section.columns
            if spec.visible_default
        ],
        "chart_directives": _chart_directives(sections),
        "metadata": {
            "empty_result": empty_result,
            "note": EMPTY_RESULT_NOTE if empty_result else None,
            "parameter_hash": parameter_hash,
            "data_snapshot_id": snapshot_id,
            "precision_mode": _precision_mode(precision),
            "missing_data_flags": [
                {
                    "account_code": flag.account_code,
                    "field_name": flag.field_name,
                    "reason": flag.reason,
                }
                for flag in flags
            ],
        },
    }


def _assert_flag_integrity(
    sections: Sequence[ReportSection],
    flags: Sequence[MissingDataFlag],
    empty_result: bool,
) -> None:
    """Reject a missing-data flag whose field names no rendered column.

    A flag pointing at a column that never appeared would annotate a figure the reader
    cannot see — a phantom disclosure that misstates data availability to an auditor
    (§7, CWE-200). Skipped for the empty-result artifact, whose zero-value skeleton is
    not a rendering of the caller's findings and whose flags must survive untouched.
    """
    if not flags or empty_result:
        return
    known_fields = {spec.key for section in sections for spec in section.columns}
    if any(flag.field_name not in known_fields for flag in flags):
        _fail(
            "Missing-data flag references a field that was not rendered.",
            "flags",
            _ASSEMBLY_INTEGRITY_FAILURE,
        )


def build_report(
    strategy: ReportStrategy,
    boundary: PeriodBoundary,
    parameter_hash: str,
    snapshot_id: str,
    rollup_rows: "list[RollupRow] | list[AggregatedGroup]",
    precision: PrecisionConfig,
    flags: "list[MissingDataFlag]",
    variance: Decimal,
    *,
    entity_id: str,
    period: Any,
    filters: Any,
    generated_by: str,
    version_no: int = 1,
    lineage_root_id: str | None = None,
    execution_mode: str = "sync",
    job_id: str | None = None,
    jurisdiction: str | None = None,
    created_at_utc: Any = None,
) -> Report:
    """Assemble the complete ``Report`` aggregate in ``DRAFT`` state via its root (§2.3).

    Columns follow the strategy's total-ordered contract, rows are byte-lexicographically
    ordered over the *whole* set, and the footer carries the rounding-variance, precision,
    fiscal-calendar and snapshot disclosures plus the missing-data flags verbatim. An empty
    ``rollup_rows`` is a supported outcome rather than an error: the use case routes a
    caught ``EmptyResultError`` here and receives a real artifact whose figures are genuine
    zeros and whose variance is exactly zero (§7).

    ``version_no``/``lineage_root_id`` serve the rejection cycle — the re-generation passes
    the original lineage root and ``N+1``; the defaults remain v1 with root = self.

    ``entity_id``, ``period`` and ``filters`` complete the aggregate's identity: they are
    parts of the parameter set the strategy output does not carry, and the root re-validates
    them, so this function never relaxes their invariants.
    """
    checked_strategy = _validate_strategy(strategy)
    checked_boundary = _validate_boundary(boundary)
    checked_precision = _validate_precision(precision)
    checked_hash = _validate_parameter_hash(parameter_hash)
    checked_snapshot = _validate_snapshot_id(snapshot_id)
    checked_variance = _validate_variance(variance)
    rows = _validate_rows(rollup_rows)
    checked_flags = _validate_flags(flags, len(rows))

    empty_result = not rows
    if empty_result and checked_variance != _ZERO:
        # A non-zero variance with no rows would make two "empty" artifacts differ,
        # breaking reproducibility for the empty-result class (§2.4).
        _fail(
            "Empty result sets must carry a zero rounding variance.",
            "variance",
            _ASSEMBLY_INTEGRITY_FAILURE,
        )

    section_drafts = tuple(checked_strategy.section_builder(_strategy_input(rows)))

    used_ids: set[str] = set()
    sections: list[ReportSection] = []
    row_index: list[tuple[str, str]] = []
    for draft_index, draft in enumerate(section_drafts):
        section, staged_rows = _build_section(
            draft_index, draft, checked_strategy, checked_precision, used_ids, empty_result
        )
        sections.append(section)
        row_index.extend(staged_rows)

    if not sections:
        # Strategies that iterate account groups yield no draft at all for an empty
        # snapshot; the empty-result contract still requires a section skeleton (§7).
        if not empty_result:
            _fail(
                "Strategy produced no sections to assemble.",
                "strategy.section_builder",
                _ASSEMBLY_INTEGRITY_FAILURE,
            )
        sections.append(_skeleton_section(checked_strategy, checked_precision, used_ids))
        row_index.extend((sections[0].section_id, row.row_key) for row in sections[0].rows)

    report = Report.from_assembly(
        report_type=checked_strategy.report_type,
        entity_id=_safe_text(entity_id, "entity_id", 128),
        period=period,
        filters=filters,
        parameter_hash=checked_hash,
        data_snapshot_id=checked_snapshot,
        sections=sections,
        generated_by=_safe_text(generated_by, "generated_by"),
        footer=_footer(
            checked_boundary,
            checked_snapshot,
            checked_variance,
            checked_precision,
            version_no,
            checked_flags,
        ),
        precision=checked_precision,
        version_no=version_no,
        lineage_root_id=lineage_root_id,
        presentation_hints=_presentation_hints(
            sections,
            checked_hash,
            checked_snapshot,
            checked_flags,
            empty_result,
            checked_precision,
        ),
        execution_mode=execution_mode,
        job_id=job_id,
        jurisdiction=jurisdiction,
        created_at_utc=created_at_utc,
    )

    _assert_flag_integrity(sections, checked_flags, empty_result)

    # Ids, counts and booleans only — never row content or monetary figures (§8.1).
    logger.info(
        "report assembled: report_id=%s sections=%d rows=%d empty_result=%s",
        report.report_id,
        len(sections),
        len(row_index),
        empty_result,
    )
    return report
