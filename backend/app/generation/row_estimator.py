"""Sync/async routing gate for generation requests (sections 1.2, 7.2).

The synchronous-with-async-escape pattern requires an explicit, auditable
classification before any heavy computation: standard reports must finish
within the < 10 s p95 SLA, while oversized workloads are diverted to the
queue so the synchronous bulkhead pool (capacity 10) survives close-cycle
stampedes. Encoding the rule as a pure function keeps the threshold policy
unit-testable and single-sourced, and produces the ``reasons`` strings that
appear verbatim in the 202 body and the audit trail.

O(1), stateless, clock-free, and I/O-free: it runs on the request path. The
decision is a *point-in-time* classification -- once a job is enqueued the
worker must not re-derive it, even if thresholds have since changed. The
``async_*`` keyword overrides exist for tests only; production wiring must
never forward user- or template-controlled values into them (a config-as-data
misconfiguration here is an availability control bypass).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

from app.domain.value_objects.date_range import DateRange
from app.generation.snapshot import SYNC_MAX_ROWS, RowEstimate

__all__ = [
    "ASYNC_RANGE_YEARS",
    "ASYNC_ROW_THRESHOLD",
    "ASYNC_ROW_HARD_CEILING",
    "RoutingDecision",
    "route_decision",
]

ASYNC_RANGE_YEARS = 1.0

# Single-sourced from snapshot.py's sync envelope so the estimation reason and
# the routing gate can never drift apart; keyword overrides are test-only.
ASYNC_ROW_THRESHOLD = SYNC_MAX_ROWS

# Ceiling independent of any threshold override: even a misconfigured (too
# high) async_row_threshold must never admit a ten-million-row aggregation to
# the synchronous pool.
ASYNC_ROW_HARD_CEILING = 10_000_000

# Static reason copy. Interpolation below is integer/numeric only -- never an
# entity name, filter value, report type, or financial figure -- so the 202
# body and audit trail stay free of user data without a redaction pass.
_INVALID_RANGE_REASON = "invalid date range; routed to async for safety"


@dataclass(frozen=True, slots=True)
class RoutingDecision:
    """Immutable sync/async classification with ordered, human-readable reasons.

    ``reasons`` is a tuple, not a list: ``frozen=True`` blocks field
    reassignment only, and this object feeds the immutable audit trail and the
    202 body after the trust boundary. Sync decisions carry an empty tuple by
    design (the estimation basis is deliberately excluded to keep responses
    lean). The object carries no HTTP-semantic fields: the controller maps
    ``mode`` to 200/202 and must never string-match ``reasons``.
    """

    mode: Literal["sync", "async"]
    reasons: tuple[str, ...]


def _is_valid_threshold(value: float) -> bool:
    """True for positive finite numbers only; rejects NaN, inf, and non-numerics."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    if math.isnan(value) or math.isinf(value):
        return False
    return value > 0


def _years_label(years: float) -> str:
    """Render integer-valued year thresholds as ``1``, not ``1.0``, in copy."""
    return str(int(years)) if float(years).is_integer() else str(years)


def route_decision(
    date_range: DateRange,
    estimate: RowEstimate,
    *,
    async_range_years: float = ASYNC_RANGE_YEARS,
    async_row_threshold: int = ASYNC_ROW_THRESHOLD,
) -> RoutingDecision:
    """Classify a generation request as synchronous or asynchronous.

    Pure function of its arguments; never raises for large-but-valid inputs.
    Raises ``ValueError`` only for contract violations that must fail loudly:
    a non-numeric or non-positive threshold (config fault) or a negative
    ``estimated_rows`` (snapshot/adapter corruption).
    """
    if not (_is_valid_threshold(async_range_years)
            and _is_valid_threshold(async_row_threshold)):
        raise ValueError(
            "async_range_years and async_row_threshold must be positive "
            "finite numbers"
        )

    # A None estimate (absent upstream statistic) is conservatively sync-safe;
    # a negative one is adapter corruption and must not silently evaluate as
    # "small" against the threshold.
    rows = 0 if estimate.estimated_rows is None else estimate.estimated_rows
    if rows < 0:
        raise ValueError("estimated_rows must be non-negative; snapshot corruption")

    # Fail-closed: any unexpected arithmetic fault routes async, protecting the
    # synchronous pool rather than bypassing the gate. Exact-1.0 float drift is
    # not a concern here: spans_years() divides an integer day count by 365.25,
    # so a 365-day span yields 0.9993... (sync) and 366 yields 1.0020... (async).
    try:
        span_years = date_range.spans_years()
    except (TypeError, ValueError, OverflowError):
        return RoutingDecision(mode="async", reasons=(_INVALID_RANGE_REASON,))
    if (
        isinstance(span_years, bool)
        or not isinstance(span_years, (int, float))
        or math.isnan(span_years)
        or math.isinf(span_years)
        or span_years < 0
    ):
        return RoutingDecision(mode="async", reasons=(_INVALID_RANGE_REASON,))

    # Fixed insertion order (span, then row-count): the list position is part
    # of the 202 API contract -- clients and tests read reasons[0] as the
    # primary trigger. Integer-only interpolation keeps audit bytes reproducible.
    reasons: list[str] = []
    if span_years > async_range_years:
        reasons.append(f"date range exceeds {_years_label(async_range_years)} year")

    effective_row_threshold = min(async_row_threshold, ASYNC_ROW_HARD_CEILING)
    if rows > effective_row_threshold:
        reasons.append(
            f"estimated row count {rows} exceeds threshold {effective_row_threshold}"
        )

    if reasons:
        return RoutingDecision(mode="async", reasons=tuple(reasons))
    return RoutingDecision(mode="sync", reasons=())
