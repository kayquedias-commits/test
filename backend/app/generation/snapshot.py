"""Consistent-read snapshot descriptor and workload estimate (sections 2.3, 2.5).

Two concerns converge here: provenance (every persisted artifact records the
``snapshot_id`` of the consistent read it was computed from) and the async
escape valve (the sync/async routing decision must be made *before* expensive
computation). Both are modelled as plain value objects plus one O(1) heuristic,
so the gate is unit-testable with no database, no upstream source, and no clock:
``taken_at_utc`` is supplied by the caller (the ACL read), never read here.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass

from app.domain.value_objects.date_range import DateRange

__all__ = [
    "DataSnapshot",
    "RowEstimate",
    "estimate",
    "ROWS_PER_RECORD_DEFAULT",
    "SYNC_MAX_ROWS",
    "SYNC_MAX_MONTHS",
]

# Conservative default multiplier; callers refine it with caller-supplied
# statistics (per-report-type rows-per-record) at the use-case boundary.
ROWS_PER_RECORD_DEFAULT = 1

# Sync-envelope values compared by generation/row_estimator.py with a strict
# `>` (exactly 100_000 rows stays synchronous). Module constants rather than
# keyword arguments: neither may be caller-overridable, or the async safety
# valve could be steered from the request path.
SYNC_MAX_ROWS = 100_000
SYNC_MAX_MONTHS = 12

# Opaque-token allowlist. Rejects path-traversal sequences, CRLF/log forging,
# ANSI control payloads, and markup that would reach a log line, a metrics
# label, an object-store key, or an HTML-rendered audit-log viewer.
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")

# Upper bound on the adapter-reported row count: a misbehaving upstream must
# not inflate the estimate into absurd multipliers, and the product with
# rows_per_record stays inside a sane integer range.
_MAX_RECORD_COUNT = 10_000_000

# Both bounds are DoS controls on a caller-supplied statistic: a tiny
# multiplier would push a real 100k-row workload *under* the async threshold
# (starving the synchronous path), a huge one would force every routine request
# async (starving the worker pool).
_MIN_ROWS_PER_RECORD = 1
_MAX_ROWS_PER_RECORD = 1000

# Sentinel/epoch-far-future dates from an adapter bug would corrupt the
# provenance chain auditors rely on; nothing legitimate is generated this late.
_YEAR_SANITY_CEILING = 2100


@dataclass(frozen=True, slots=True)
class DataSnapshot:
    """Descriptor of one consistent read: opaque id, UTC instant, row count."""

    snapshot_id: str
    taken_at_utc: datetime.datetime
    record_count: int

    def __post_init__(self) -> None:
        # ValueError (never assert) for every rule below: these validate
        # server-side ACL output, so a failure indicates a programming or
        # adapter fault -- assertions stripped under `python -O` would let
        # malformed provenance through silently.
        if not _SNAPSHOT_ID_RE.fullmatch(self.snapshot_id):
            raise ValueError(
                "snapshot_id must be a non-empty opaque token of 1-64 "
                "alphanumeric, hyphen, or underscore characters"
            )
        if (
            self.taken_at_utc.tzinfo is None
            or self.taken_at_utc.utcoffset() != datetime.timedelta(0)
        ):
            # A naive timestamp would be reinterpreted in local time downstream,
            # shifting provenance and making two identical reports look like
            # different snapshots (section 2.4 determinism, section 2.5 UTC).
            raise ValueError("taken_at_utc must be timezone-aware and UTC")
        if self.taken_at_utc.year >= _YEAR_SANITY_CEILING:
            raise ValueError(
                f"taken_at_utc year must be before {_YEAR_SANITY_CEILING}"
            )
        if not 0 <= self.record_count <= _MAX_RECORD_COUNT:
            raise ValueError(
                f"record_count must be between 0 and {_MAX_RECORD_COUNT}"
            )


@dataclass(frozen=True, slots=True)
class RowEstimate:
    """Estimated workload plus the human-readable basis for it.

    ``reasons`` is a tuple, not a list: ``frozen=True`` blocks field
    reassignment only, so a list would leave the audit payload and 202 body
    mutable after the trust boundary.
    """

    estimated_rows: int
    reasons: tuple[str, ...]


def estimate(
    snapshot: DataSnapshot,
    date_range: DateRange,
    *,
    rows_per_record: int = ROWS_PER_RECORD_DEFAULT,
) -> RowEstimate:
    """Estimate rows to process for ``snapshot`` over ``date_range``.

    O(1) and clock-free: it runs on the request path ahead of any heavy
    computation, so the caller can choose between computing and handing off
    within the SLA-protection budget. A zero ``record_count`` yields an
    estimate of 0 rather than an error -- empty-result handling belongs to
    report assembly, not to routing.
    """
    if not _MIN_ROWS_PER_RECORD <= rows_per_record <= _MAX_ROWS_PER_RECORD:
        raise ValueError(
            "rows_per_record must be between "
            f"{_MIN_ROWS_PER_RECORD} and {_MAX_ROWS_PER_RECORD}"
        )

    estimated_rows = snapshot.record_count * rows_per_record

    # Fixed insertion order (empty-source | record-count, then span) with
    # integer-only interpolation: byte-reproducible for audit payloads and free
    # of locale, floats, and any entity/filter string that could forge a log.
    reasons: list[str] = []
    if snapshot.record_count == 0:
        reasons.append("empty source — zero-value artifact expected")
    else:
        reasons.append(
            f"source has {snapshot.record_count} records at "
            f"{rows_per_record} rows/record"
        )

    # Inclusive count of calendar months the period touches. DateRange exposes
    # day/ year granularity only; fiscal-aware spans belong to that VO.
    months = (
        (date_range.end.year - date_range.start.year) * 12
        + (date_range.end.month - date_range.start.month)
        + 1
    )
    if months > SYNC_MAX_MONTHS:
        reasons.append(
            f"range spans {months} months "
            f"(beyond the {SYNC_MAX_MONTHS}-month sync envelope)"
        )

    return RowEstimate(estimated_rows=estimated_rows, reasons=tuple(reasons))
