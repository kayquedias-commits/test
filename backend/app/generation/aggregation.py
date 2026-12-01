"""Module A aggregation primitives: sign-preserving accumulation and deterministic grouping.

Every numeric step is Decimal-exact via ``CurrencyAmount.add``; ``ROUND_HALF_EVEN`` is
applied exactly once, at the terminal ``scale``, so intermediate folds carry no
double-rounding and negatives keep their sign (sections 2.2, 2.4). MISSING sentinels are
excluded from the fold but stay count-visible, so a null point never coerces a group
total to zero (section 7). Group ordering is an explicit lexicographic total order over
the canonical key encoding — never dict insertion order or ``repr`` (section 2.4).

Precondition (determinism contract): ``records`` arrive already row-level-security
filtered and stably ordered from the ACL; intra-group tie-breaks use ``account_code``
then input position, so the ACL's stable ordering is part of the reproducibility key.
Standard library only, per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from app.domain.entities.financial_record import FinancialTransaction
from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.filter_criteria import FilterCriteria

__all__ = [
    "AggregatedGroup",
    "GROUPING_DIMENSIONS",
    "MAX_GROUPS",
    "accumulate",
    "aggregate",
]

#: Canonical grouping axes. The active set is the subset actually declared in the
#: criteria (first-appearance order preserved); this tuple is the fallback order.
GROUPING_DIMENSIONS: tuple[str, ...] = ("department", "cost_center", "account_range")

#: Sentinel pair for records carrying none of the active grouping dimensions: they
#: land in this bucket rather than being silently dropped (no silent data loss).
NO_DIMENSION = "__none__"

#: Fail-fast guard against adversarial or pathological dimension cardinality
#: (CWE-400). Truncation is never permitted: a clean generation failure beats a
#: silently incomplete financial total.
MAX_GROUPS = 10_000

# Dimension values arrive from upstream text fields; cap their UTF-8 footprint so
# hostile strings cannot inflate the group-key tuples (CWE-20).
_MAX_KEY_BYTES = 256

# ASCII control separators cannot appear in ACL-validated codes or control-character
# -free text, so the sort encoding is injective and version-stable.
_FIELD_SEP = "\x1f"
_PAIR_SEP = "\x1e"


@dataclass(frozen=True, slots=True)
class AggregatedGroup:
    """Immutable fold result for one canonical group.

    An intermediate computation artifact for ``report_assembly``, not an aggregate
    root: it carries no lifecycle and is never mutated after construction.
    """

    group_key: tuple[tuple[str, str], ...]
    dimension: str
    values: tuple[CurrencyAmount, ...]
    total: CurrencyAmount
    record_count: int
    has_missing: bool


def accumulate(values: Iterable[CurrencyAmount], precision: int) -> CurrencyAmount:
    """Exact fold over non-missing amounts, scaled once at ``precision``.

    MISSING operands are skipped from the sum (the caller tracks them via
    ``has_missing``); if no non-missing value is present the result is MISSING,
    never a coerced zero — the SOX-relevant distinction between "no data" and
    "zero balance". ``PrecisionOverflowError`` propagates from ``CurrencyAmount``
    for out-of-bound precision or magnitude; it is a configuration error and must
    not be retried.
    """
    # Zero-precision start keeps the fold exact; add() is exact under the shared
    # Decimal context, so the only quantization anywhere is the terminal scale.
    accumulator = CurrencyAmount.zero(0)
    seen_value = False
    for amount in values:
        if amount.is_missing:
            continue
        accumulator = accumulator.add(amount)
        seen_value = True
    if not seen_value:
        return CurrencyAmount.missing()
    return accumulator.scale(precision, "ROUND_HALF_EVEN")


def aggregate(
    records: Sequence[FinancialTransaction],
    criteria: FilterCriteria,
    precision: int = 2,
) -> list[AggregatedGroup]:
    """Bucket records by canonical group keys and fold each bucket to a total.

    Empty ``records`` returns ``[]`` — materializing the zero-value artifact is
    ``report_assembly``'s responsibility, not this module's. Output groups are
    ordered by an explicit total order over the canonical key encoding, making the
    result shuffle-invariant with respect to group order and byte-stable for
    caching and audit replay (section 2.4). A group whose exact fold is zero keeps
    ``total == CurrencyAmount.zero(precision)`` with ``record_count > 0``.
    """
    criteria.validate()
    if not records:
        return []

    dimensions = _grouping_dimensions(criteria)

    # Single O(n) pass; memory scales with unique groups, not record count.
    buckets: dict[
        tuple[tuple[str, str], ...], list[tuple[int, str, CurrencyAmount]]
    ] = {}
    for index, record in enumerate(records):
        pairs = tuple(
            sorted(
                (d, v)
                for d, v in ((d, _dimension_value(record, d)) for d in dimensions)
                if v is not None
            )
        )
        key = pairs or ((NO_DIMENSION, NO_DIMENSION),)
        bucket = buckets.get(key)
        if bucket is None:
            if len(buckets) + 1 > MAX_GROUPS:
                # Static message: no offending values are echoed (CWE-209).
                raise ValueError(
                    "grouping cardinality exceeds the maximum supported group count"
                )
            bucket = []
            buckets[key] = bucket
        bucket.append((index, record.account_code, record.amount))

    groups: list[AggregatedGroup] = []
    for key, members in buckets.items():
        # Deterministic intra-group order: account_code, then stable input position.
        members.sort(key=lambda member: (member[1], member[0]))
        amounts = tuple(member[2] for member in members)
        groups.append(
            AggregatedGroup(
                group_key=key,
                dimension=key[0][0],
                values=amounts,
                total=accumulate(amounts, precision),
                record_count=len(amounts),
                has_missing=any(amount.is_missing for amount in amounts),
            )
        )
    groups.sort(key=_group_order_key)
    return groups


def _grouping_dimensions(criteria: FilterCriteria) -> tuple[str, ...]:
    """Derive active grouping axes from criteria, preserving declaration order.

    Criteria without any canonical grouping dimension (including ``EMPTY``, the
    documented identity element) fall back to the full canonical set; records
    lacking every value then land in the sentinel group instead of being dropped.
    """
    declared = tuple(
        dict.fromkeys(
            item.dimension
            for item in criteria.items
            if item.dimension in GROUPING_DIMENSIONS
        )
    )
    return declared or GROUPING_DIMENSIONS


def _dimension_value(record: FinancialTransaction, dimension: str) -> str | None:
    """Read one grouping value off a record; ``None`` marks the record ungrouped."""
    if dimension == "department":
        raw = record.department
    elif dimension == "cost_center":
        raw = record.cost_center
    else:
        # account_range has no dedicated field on the canonical record; the
        # deterministic coarse bucket is the code's leading segment.
        raw = record.account_code[:4]
    if raw is None or not raw.strip():
        return None
    # Reserved-token collision check: a real value equal to the sentinel would
    # silently merge unrelated records into the ungrouped bucket.
    if raw == NO_DIMENSION:
        raise ValueError("dimension value collides with the reserved sentinel token")
    if len(raw.encode("utf-8")) > _MAX_KEY_BYTES:
        # Dimension names are allowlist-validated, so naming them is safe; the
        # offending value is never echoed.
        raise ValueError(
            f"dimension value exceeds the length limit for {dimension!r}"
        )
    return raw


def _group_order_key(group: AggregatedGroup) -> str:
    """Injective total-order encoding of a canonical group key (never ``repr``)."""
    return _FIELD_SEP.join(
        f"{name}{_PAIR_SEP}{value}" for name, value in group.group_key
    )
