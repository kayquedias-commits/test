"""Strategy-pattern registry mapping report types to generation descriptors.

Implements template-driven generation (section 1.2): the engine resolves a
``ReportStrategy`` by report type and executes a generic aggregation pipeline
over its descriptor. Report types differ only in the descriptor -- which
sections are built, whether hierarchy rollup applies, and the total-ordered
column contract -- so a new report type is a registration, never an engine edit.

Registration happens once, at import time. Not safe for dynamic module reload;
changing strategy registration requires a full process restart. A duplicate
registration therefore raises at import so a broken build fails the process
instead of serving an inconsistent registry.

Values reaching the API layer: ``resolve()`` failures carry only the opaque
identifier supplied by the caller -- never the list of valid report types,
``column_keys``, or internal strategy names (CWE-200).

Precision note: builders preserve exact ``Decimal`` values and apply no
rounding; uniform precision application and rounding-variance disclosure belong
to the engine, not to the descriptor (sections 2.2, 5).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Callable

from app.domain.errors import DomainError

__all__ = [
    "BALANCE_SHEET_STRATEGY",
    "CASH_FLOW_STRATEGY",
    "INCOME_STATEMENT_STRATEGY",
    "NULL_DISPLAY",
    "REGISTRY",
    "TRIAL_BALANCE_STRATEGY",
    "AggregatedGroup",
    "CellValue",
    "ReportStrategy",
    "RollupRow",
    "SectionDraft",
    "SectionDrafts",
    "SectionRow",
    "StrategyInput",
    "StrategyRegistry",
]

_REPORT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
_BUILDER_MODULE_PREFIX = "app.generation"

UNKNOWN_REPORT_TYPE = "UNKNOWN_REPORT_TYPE"
STRATEGY_ALREADY_REGISTERED = "STRATEGY_ALREADY_REGISTERED"
INVALID_REPORT_TYPE_IDENTIFIER = "INVALID_REPORT_TYPE_IDENTIFIER"
INVALID_STRATEGY_BUILDER = "INVALID_STRATEGY_BUILDER"
EMPTY_COLUMN_KEYS = "EMPTY_COLUMN_KEYS"
INVALID_PARAMETER = "INVALID_PARAMETER"

# Null/missing data renders as a sentinel and is never coerced to zero (section 7).
NULL_DISPLAY = "—"
_ZERO = Decimal("0")
_PERIOD_COLUMN_COUNT = 3

_INCOME_GROUP_ORDER: tuple[str, ...] = (
    "revenue",
    "cost_of_sales",
    "gross_profit",
    "operating_expenses",
    "operating_income",
    "other_income",
    "net_income",
)
_BALANCE_GROUP_ORDER: tuple[str, ...] = ("assets", "liabilities", "equity")
_CASH_FLOW_SECTIONS: tuple[tuple[str, str], ...] = (
    ("operating", "Operating Activities"),
    ("investing", "Investing Activities"),
    ("financing", "Financing Activities"),
)

@dataclass(frozen=True)
class CellValue:
    """Typed numeric cell: a null value always keeps its display sentinel."""

    value: Decimal | None = None
    display: str | None = None

    def __post_init__(self) -> None:
        if self.display is None:
            sentinel = NULL_DISPLAY if self.value is None else str(self.value)
            object.__setattr__(self, "display", sentinel)

    @property
    def is_null(self) -> bool:
        """True when the underlying data point is missing rather than zero."""
        return self.value is None

_NULL_CELL = CellValue()

@dataclass(frozen=True)
class RollupRow:
    """A single hierarchy row produced by the aggregation pipeline."""

    account_code: str = ""
    account_name: str = ""
    group_key: str = ""
    level: int = 0
    cells: tuple[CellValue, ...] = ()
    debit: CellValue = _NULL_CELL
    credit: CellValue = _NULL_CELL

@dataclass(frozen=True)
class AggregatedGroup:
    """Rollup totals for one account group, plus the rows inside it."""

    group_key: str = ""
    label: str = ""
    cells: tuple[CellValue, ...] = ()
    rows: tuple[RollupRow, ...] = ()

@dataclass(frozen=True)
class SectionRow:
    """One rendered row within a section draft."""

    label: str = ""
    cells: tuple[CellValue, ...] = ()
    is_subtotal: bool = False

@dataclass(frozen=True)
class SectionDraft:
    """A titled, column-constrained block of rows awaiting assembly."""

    title: str = ""
    column_keys: tuple[str, ...] = ()
    rows: tuple[SectionRow, ...] = ()

SectionDrafts = tuple[SectionDraft, ...]

@dataclass(frozen=True)
class StrategyInput:
    """Canonical strategy input.

    Only value-object fields are permitted here: a mutable container or a
    clock read would break the determinism invariant (section 2.4).
    ``beginning_cash`` is supplied by the engine from the prior-period snapshot.
    """

    periods: tuple[str, ...] = ()
    groups: tuple[AggregatedGroup, ...] = ()
    beginning_cash: Decimal | None = None

def _sub(left: Decimal | None, right: Decimal | None) -> Decimal | None:
    """Subtract null-safely: a missing operand yields a missing result."""
    if left is None or right is None:
        return None
    return left - right

def _add(left: Decimal | None, right: Decimal | None) -> Decimal | None:
    """Add null-safely so a missing opening balance is never read as zero."""
    if left is None or right is None:
        return None
    return left + right

def _ratio(numerator: Decimal | None, denominator: Decimal | None) -> Decimal | None:
    """Divide null-safely, yielding the sentinel instead of dividing by zero."""
    if numerator is None or denominator is None or denominator == _ZERO:
        return None
    return numerator / abs(denominator)

def _cell(value: Decimal | None) -> CellValue:
    """Wrap a computed Decimal (or a missing value) as a displayable cell."""
    return CellValue(value) if value is not None else _NULL_CELL

def _sum_values(values: list[Decimal] | tuple[Decimal, ...]) -> Decimal | None:
    """Sum decimals, returning the null sentinel when nothing is present."""
    total: Decimal | None = None
    for value in values:
        total = value if total is None else total + value
    return total

def _combine_cells(cell_sets: list[tuple[CellValue, ...]]) -> tuple[CellValue, ...]:
    """Element-wise sum of several cell tuples of possibly differing width."""
    width = max((len(cells) for cells in cell_sets), default=0)
    combined: list[CellValue] = []
    for index in range(width):
        values = [
            cells[index].value
            for cells in cell_sets
            if index < len(cells) and cells[index].value is not None
        ]
        combined.append(_cell(_sum_values(values)))
    return tuple(combined)

def _merge_groups(groups: list[AggregatedGroup]) -> AggregatedGroup:
    """Collapse duplicate group keys into one deterministic group."""
    if len(groups) == 1:
        return groups[0]
    rows = sorted(
        (row for group in groups for row in group.rows),
        key=lambda row: (row.level, row.account_code),
    )
    return AggregatedGroup(
        group_key=groups[0].group_key,
        label=groups[0].label or groups[0].group_key,
        cells=_combine_cells([group.cells for group in groups]),
        rows=tuple(rows),
    )

def _groups_by_key(groups: tuple[AggregatedGroup, ...]) -> dict[str, AggregatedGroup]:
    """Index groups by key, merging repeats so output never depends on input order."""
    buckets: dict[str, list[AggregatedGroup]] = {}
    for group in groups:
        buckets.setdefault(group.group_key, []).append(group)
    return {key: _merge_groups(items) for key, items in buckets.items()}

def _in_known_order(
    by_key: dict[str, AggregatedGroup], order: tuple[str, ...]
) -> list[AggregatedGroup]:
    """Known group keys first in ``order``, unknown keys alphabetically after."""
    known = [by_key[key] for key in order if key in by_key]
    known_keys = set(order)
    extras = sorted(key for key in by_key if key not in known_keys)
    return known + [by_key[key] for key in extras]

def _sorted_rows(group: AggregatedGroup) -> list[RollupRow]:
    """Rows inside a group ordered by hierarchy level then account code."""
    return sorted(group.rows, key=lambda row: (row.level, row.account_code))

def _row_total(row: RollupRow) -> Decimal | None:
    """Total a row across its aggregate cells."""
    return _sum_values([cell.value for cell in row.cells if cell.value is not None])

def _group_total(group: AggregatedGroup) -> Decimal | None:
    """Total a group, preferring the pipeline's rollup cells over re-summing rows."""
    rolled = _sum_values([cell.value for cell in group.cells if cell.value is not None])
    if rolled is not None:
        return rolled
    return _sum_values(
        [
            value
            for value in (_row_total(row) for row in group.rows)
            if value is not None
        ]
    )

def _period_columns(
    cells: tuple[CellValue, ...], period_count: int
) -> tuple[CellValue, ...]:
    """Project aggregate cells onto (period_1..3, variance, variance_pct)."""
    width = min(period_count, _PERIOD_COLUMN_COUNT)
    periods: list[Decimal | None] = []
    for index in range(_PERIOD_COLUMN_COUNT):
        source = cells[index].value if index < width and index < len(cells) else None
        periods.append(source)
    variance = _sub(periods[0], periods[1])
    variance_pct = _ratio(variance, periods[1])
    return tuple(_cell(value) for value in (*periods, variance, variance_pct))

def _label_cell(text: str) -> CellValue:
    """Carry a non-numeric label (account code/name) in a cell without coercion."""
    return CellValue(None, text if text else NULL_DISPLAY)

def _balance(debit: Decimal | None, credit: Decimal | None) -> Decimal | None:
    """Debit minus credit, treating a one-sided entry as zero on the missing side."""
    if debit is None and credit is None:
        return None
    return (debit or _ZERO) - (credit or _ZERO)

def _spread(group_key: str, primary_keys: tuple[str, ...], total: Decimal | None,
            trailing: int) -> tuple[CellValue, ...]:
    """Place ``total`` in the column named by ``group_key``, nulling the rest."""
    values = [total if group_key == key else None for key in primary_keys]
    return tuple(_cell(value) for value in values) + (_NULL_CELL,) * trailing

def _build_income_statement_sections(data: StrategyInput) -> SectionDrafts:
    """Multi-period P&L rows with hierarchy rollups and a subtotal per group."""
    period_count = len(data.periods) or _PERIOD_COLUMN_COUNT
    rows: list[SectionRow] = []
    for group in _in_known_order(_groups_by_key(data.groups), _INCOME_GROUP_ORDER):
        for row in _sorted_rows(group):
            rows.append(
                SectionRow(
                    label=row.account_name or row.account_code,
                    cells=_period_columns(row.cells, period_count),
                )
            )
        total = _group_total(group)
        subtotal_cells = group.cells if group.cells else (_cell(total),)
        rows.append(
            SectionRow(
                label=f"{group.label or group.group_key} Total",
                cells=_period_columns(subtotal_cells, period_count),
                is_subtotal=True,
            )
        )
    return (
        SectionDraft(
            title="Income Statement",
            column_keys=INCOME_STATEMENT_STRATEGY.column_keys,
            rows=tuple(rows),
        ),
    )

def _build_balance_sheet_sections(data: StrategyInput) -> SectionDrafts:
    """Point-in-time snapshot: each group's total lands in its own balance column."""
    columns = ("assets", "liabilities", "equity")
    totals: dict[str, Decimal | None] = {key: None for key in columns}
    rows: list[SectionRow] = []
    for group in _in_known_order(_groups_by_key(data.groups), _BALANCE_GROUP_ORDER):
        for row in _sorted_rows(group):
            rows.append(
                SectionRow(
                    label=row.account_name or row.account_code,
                    cells=_spread(group.group_key, columns, _row_total(row), 1),
                )
            )
        total = _group_total(group)
        if group.group_key in totals:
            totals[group.group_key] = total
        rows.append(
            SectionRow(
                label=f"{group.label or group.group_key} Total",
                cells=_spread(group.group_key, columns, total, 1),
                is_subtotal=True,
            )
        )
    rows.append(
        SectionRow(
            label="Net Position",
            cells=(
                _cell(totals["assets"]),
                _cell(totals["liabilities"]),
                _cell(totals["equity"]),
                _cell(
                    _sub(
                        _sub(totals["assets"], totals["liabilities"]),
                        totals["equity"],
                    )
                ),
            ),
            is_subtotal=True,
        )
    )
    return (
        SectionDraft(
            title="Balance Sheet",
            column_keys=BALANCE_SHEET_STRATEGY.column_keys,
            rows=tuple(rows),
        ),
    )

def _build_cash_flow_sections(data: StrategyInput) -> SectionDrafts:
    """Three categorized activity sections plus the beginning/ending cash linkage."""
    by_key = _groups_by_key(data.groups)
    titles = dict(_CASH_FLOW_SECTIONS)
    category_keys = tuple(titles)
    drafts: list[SectionDraft] = []
    category_totals: dict[str, Decimal | None] = {key: None for key in category_keys}

    ordered_keys = list(category_keys) + sorted(
        key for key in by_key if key not in category_totals
    )
    for key in ordered_keys:
        group = by_key[key]
        title = titles.get(key, f"{key.replace('_', ' ').title()} Activities")
        rows: list[SectionRow] = []
        for row in _sorted_rows(group):
            rows.append(
                SectionRow(
                    label=row.account_name or row.account_code,
                    cells=_spread(key, category_keys, _row_total(row), 3),
                )
            )
        total = _group_total(group)
        if key in category_totals:
            category_totals[key] = total
        rows.append(
            SectionRow(
                label=f"{group.label or title} Total",
                cells=_spread(key, category_keys, total, 3),
                is_subtotal=True,
            )
        )
        drafts.append(
            SectionDraft(
                title=title,
                column_keys=CASH_FLOW_STRATEGY.column_keys,
                rows=tuple(rows),
            )
        )

    net_change = _sum_values(
        [
            value
            for value in (category_totals[key] for key in category_keys)
            if value is not None
        ]
    )
    beginning = data.beginning_cash
    ending = _add(beginning, net_change)
    blanks: tuple[CellValue, ...] = (_NULL_CELL,) * len(category_keys)
    drafts.append(
        SectionDraft(
            title="Cash and Cash Equivalents",
            column_keys=CASH_FLOW_STRATEGY.column_keys,
            rows=(
                SectionRow(
                    label="Net Change in Cash",
                    cells=blanks + (_cell(net_change), _NULL_CELL, _NULL_CELL),
                ),
                SectionRow(
                    label="Beginning Cash",
                    cells=blanks + (_NULL_CELL, _cell(beginning), _NULL_CELL),
                ),
                SectionRow(
                    label="Ending Cash",
                    cells=blanks + (_cell(net_change), _cell(beginning), _cell(ending)),
                    is_subtotal=True,
                ),
            ),
        )
    )
    return tuple(drafts)

def _build_trial_balance_sections(data: StrategyInput) -> SectionDrafts:
    """Flat debit/credit listing: hierarchy rollup applies, section collapse does not."""
    rows_flat = [row for group in data.groups for row in group.rows]
    rows: list[SectionRow] = []
    for row in sorted(rows_flat, key=lambda item: item.account_code):
        rows.append(
            SectionRow(
                label=row.account_name or row.account_code,
                cells=(
                    _label_cell(row.account_code),
                    _label_cell(row.account_name),
                    row.debit,
                    row.credit,
                    _cell(_balance(row.debit.value, row.credit.value)),
                ),
            )
        )
    debit_total = _sum_values(
        [row.debit.value for row in rows_flat if row.debit.value is not None]
    )
    credit_total = _sum_values(
        [row.credit.value for row in rows_flat if row.credit.value is not None]
    )
    rows.append(
        SectionRow(
            label="TOTAL",
            cells=(
                _label_cell(""),
                _label_cell("TOTAL"),
                _cell(debit_total),
                _cell(credit_total),
                _cell(_balance(debit_total, credit_total)),
            ),
            is_subtotal=True,
        )
    )
    return (
        SectionDraft(
            title="Trial Balance",
            column_keys=TRIAL_BALANCE_STRATEGY.column_keys,
            rows=tuple(rows),
        ),
    )

@dataclass(frozen=True)
class ReportStrategy:
    """Immutable descriptor of how one report type is assembled."""

    name: str
    report_type: str
    section_builder: Callable[[StrategyInput], SectionDrafts]
    rollup_enabled: bool = False
    column_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.report_type, str) or not self.report_type.strip():
            raise DomainError(
                "Report strategy requires a non-empty report_type.",
                INVALID_REPORT_TYPE_IDENTIFIER,
            )
        if not isinstance(self.name, str) or not self.name.strip():
            raise DomainError(
                "Report strategy requires a non-empty display name.",
                INVALID_PARAMETER,
                {"report_type": self.report_type},
            )
        if (
            not isinstance(self.column_keys, tuple)
            or not self.column_keys
            or not all(
                isinstance(key, str) and key.strip() for key in self.column_keys
            )
        ):
            raise DomainError(
                "Report strategy column_keys must be a non-empty tuple of "
                "non-empty strings.",
                EMPTY_COLUMN_KEYS,
                {"report_type": self.report_type},
            )

class StrategyRegistry:
    """Storage and lookup for report strategies -- no report semantics of its own."""

    def __init__(self) -> None:
        self._strategies: dict[str, ReportStrategy] = {}

    def register(self, report_type: str, strategy: ReportStrategy) -> None:
        """Add a strategy, failing fast on duplicate or unvetted registrations."""
        if not isinstance(report_type, str) or not report_type.strip():
            raise DomainError(
                "report_type must be a non-empty identifier.", INVALID_PARAMETER
            )
        if len(report_type) > 64 or not _REPORT_TYPE_PATTERN.match(report_type):
            raise DomainError(
                "report_type must be snake_case, 2-63 characters.",
                INVALID_REPORT_TYPE_IDENTIFIER,
            )
        if report_type != strategy.report_type:
            raise DomainError(
                "Strategy report_type does not match its registration key.",
                INVALID_REPORT_TYPE_IDENTIFIER,
                {"report_type": report_type},
            )
        if report_type in self._strategies:
            raise DomainError(
                f"Report type '{report_type}' is already registered.",
                STRATEGY_ALREADY_REGISTERED,
                {"report_type": report_type},
            )
        builder = strategy.section_builder
        builder_module = getattr(builder, "__module__", "")
        if not callable(builder) or (
            builder_module != __name__
            and not builder_module.startswith(_BUILDER_MODULE_PREFIX)
        ):
            # Vetted-callable allowlist: registration must never accept a
            # caller-supplied callable (CWE-94).
            raise DomainError(
                "Strategy section_builder is not a vetted generation-engine callable.",
                INVALID_STRATEGY_BUILDER,
                {"report_type": report_type},
            )
        self._strategies[report_type] = strategy

    def resolve(self, report_type: str) -> ReportStrategy:
        """Return the strategy for ``report_type`` or raise a typed domain error."""
        if (
            not isinstance(report_type, str)
            or not report_type.strip()
            or len(report_type) > 64
        ):
            raise DomainError(
                "report_type must be a non-empty identifier.", INVALID_PARAMETER
            )
        try:
            return self._strategies[report_type]
        except KeyError:
            raise DomainError(
                f"Report type '{report_type}' is not registered.",
                UNKNOWN_REPORT_TYPE,
                {"report_type": report_type},
            ) from None

    def known_types(self) -> tuple[str, ...]:
        """Sorted report types for capability discovery; never expose the dict."""
        return tuple(sorted(self._strategies))

INCOME_STATEMENT_STRATEGY = ReportStrategy(
    name="Income Statement",
    report_type="income_statement",
    section_builder=_build_income_statement_sections,
    rollup_enabled=True,
    column_keys=("period_1", "period_2", "period_3", "variance", "variance_pct"),
)

BALANCE_SHEET_STRATEGY = ReportStrategy(
    name="Balance Sheet",
    report_type="balance_sheet",
    section_builder=_build_balance_sheet_sections,
    rollup_enabled=True,
    column_keys=("assets", "liabilities", "equity", "net_position"),
)

CASH_FLOW_STRATEGY = ReportStrategy(
    name="Cash Flow Statement",
    report_type="cash_flow",
    section_builder=_build_cash_flow_sections,
    rollup_enabled=True,
    column_keys=(
        "operating",
        "investing",
        "financing",
        "net_change",
        "beginning_cash",
        "ending_cash",
    ),
)

TRIAL_BALANCE_STRATEGY = ReportStrategy(
    name="Trial Balance",
    report_type="trial_balance",
    section_builder=_build_trial_balance_sections,
    rollup_enabled=True,
    column_keys=("account_code", "account_name", "debit", "credit", "balance"),
)

REGISTRY = StrategyRegistry()
REGISTRY.register("income_statement", INCOME_STATEMENT_STRATEGY)
REGISTRY.register("balance_sheet", BALANCE_SHEET_STRATEGY)
REGISTRY.register("cash_flow", CASH_FLOW_STRATEGY)
REGISTRY.register("trial_balance", TRIAL_BALANCE_STRATEGY)
