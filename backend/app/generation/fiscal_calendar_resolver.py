"""Fiscal-calendar resolution of report periods (Module A, Generation Engine).

Single translation point between the calendar-day ``DateRange`` a generator
picks and the UTC ``PeriodBoundary`` the aggregation pipeline consumes. All
period arithmetic stays inside the :class:`FiscalCalendar` aggregate --
``resolve_period`` is the oracle -- and this module only guards its inputs,
selects the fiscal label, and copies calendar provenance onto the boundary.

Authorization precondition: the caller must hand in a calendar it obtained
*after* the RBAC and jurisdiction checks; this resolver does not authorize. No
user-selected timezone, host clock, or environment setting enters period math
(sections 2.4, 7 "timezone boundary at period start/end").
"""

from __future__ import annotations

import re

from app.domain.entities.fiscal_calendar import FiscalCalendar, FiscalPeriod
from app.domain.errors import InvalidDateRangeError
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.period_boundary import PeriodBoundary

__all__ = ["FiscalCalendarResolver"]

# Algorithmic-complexity ceiling (CWE-407): 100 years of monthly rows. A larger
# table is an admin misconfiguration, and scanning it is not free under the
# 10 s generation SLA.
_MAX_PERIODS = 1200

_MONTHS_PER_FISCAL_YEAR = 12
_FISCAL_MONTHS_PER_QUARTER = 3

# Allowlist for labels this module generates itself; calendar-supplied labels
# carry their own charset/cap validation inside PeriodBoundary.
_GENERATED_LABEL_RE = re.compile(r"FY\d{4}(?: (?:Q[1-4]|P(?:0[1-9]|1[0-2])))?")


class FiscalCalendarResolver:
    """Stateless mapping of a ``DateRange`` to a fiscal-period ``PeriodBoundary``.

    Constructor takes no dependencies: the calendar is injected per call by the
    caller (which owns lookup/caching), so resolution is a pure function and is
    safe for concurrent generation workers sharing one instance.
    """

    __slots__ = ()

    def resolve(self, calendar: FiscalCalendar, range: DateRange) -> PeriodBoundary:
        """Resolve ``range`` against ``calendar`` into a UTC period boundary.

        Deterministic and side-effect free: equal inputs return equal,
        hash-equal frozen value objects.

        Args:
            calendar: Already-authorized fiscal calendar for the report's
                jurisdiction.
            range: Upstream-validated report period, cheaply re-asserted here.

        Returns:
            The boundary produced by the calendar, relabelled with the
            fiscal-year label when the range is period-aligned.

        Raises:
            InvalidDateRangeError: The range is inverted, or the calendar handed
                in is unusable. Misalignment and missing coverage surface as the
                entity's own domain errors from ``resolve_period``.
        """
        if not isinstance(calendar, FiscalCalendar):
            raise InvalidDateRangeError(
                "A fiscal calendar is required to resolve a report period.",
                {"field": "calendar"},
            )
        if not isinstance(range, DateRange):
            raise InvalidDateRangeError(
                "Report period must be a DateRange.",
                {"field": "period"},
            )
        if (
            isinstance(calendar.fy_start_month, bool)
            or not isinstance(calendar.fy_start_month, int)
            or not 1 <= calendar.fy_start_month <= 12
        ):
            # Stale or partially hydrated cache entries must fail here rather
            # than silently misstate a period edge.
            raise InvalidDateRangeError(
                "Fiscal calendar fiscal-year start month is invalid.",
                {"calendar_id": calendar.calendar_id, "field": "fy_start_month"},
            )
        if not calendar.periods:
            raise InvalidDateRangeError(
                "Fiscal calendar has no configured periods.",
                {"calendar_id": calendar.calendar_id},
            )
        if len(calendar.periods) > _MAX_PERIODS:
            raise InvalidDateRangeError(
                "Fiscal calendar period table exceeds the configured maximum.",
                {
                    "calendar_id": calendar.calendar_id,
                    "period_count": len(calendar.periods),
                },
            )

        # Re-assert only the clock-free rule: DateRange.validate() reads
        # ``date.today()`` when ``today`` is not injected, which would make
        # resolution depend on when it runs (section 2.4 reproducibility).
        if range.start > range.end:
            raise InvalidDateRangeError(
                "Report period start is after end.",
                {
                    "reason": "inverted",
                    "start": range.start.isoformat(),
                    "end": range.end.isoformat(),
                },
            )

        boundary = calendar.resolve_period(range)

        label = self.resolve_label(calendar, boundary)
        if label == boundary.fiscal_label:
            return boundary
        # calendar_id and cutoff_tz are copied verbatim: the report metadata's
        # fiscal-calendar reference must pin the exact calendar version used.
        return PeriodBoundary(
            boundary.start_utc,
            boundary.end_utc,
            label,
            calendar.calendar_id,
            calendar.cutoff_tz,
        )

    def resolve_label(self, calendar: FiscalCalendar, boundary: PeriodBoundary) -> str:
        """Derive the ``FY{year}[ Q{n}| P{nn}]`` label for a resolved boundary.

        Numbering is anchored on the calendar's own period rows, so a label can
        never contradict stored configuration. Ranges the period table does not
        explain keep the boundary's existing label, with raw endpoints preserved
        in ``start_utc``/``end_utc``.
        """
        matched = self._exactly_tiling_periods(calendar, boundary)
        if matched is None:
            # The boundary's edges are not this calendar's own period edges --
            # possible only when a boundary from another calendar version is
            # passed to the public method.
            fallback = self._unanchored_label(calendar, boundary)
            return boundary.fiscal_label if fallback is None else fallback

        first = matched[0]
        if first.fiscal_year != matched[-1].fiscal_year:
            return boundary.fiscal_label

        fiscal_months = self._fiscal_months(matched)
        if fiscal_months is None:
            return boundary.fiscal_label

        if fiscal_months == _MONTHS_PER_FISCAL_YEAR and self._starts_fiscal_year(first):
            return self._approved(f"FY{first.fiscal_year:04d}", boundary)
        if fiscal_months == _FISCAL_MONTHS_PER_QUARTER:
            quarter = self._quarter_of(first)
            if quarter is None:
                return boundary.fiscal_label
            return self._approved(f"FY{first.fiscal_year:04d} Q{quarter}", boundary)
        if fiscal_months == 1 and first.month_sequence is not None:
            return self._approved(
                f"FY{first.fiscal_year:04d} P{first.month_sequence:02d}",
                boundary,
            )
        return boundary.fiscal_label

    def _exactly_tiling_periods(
        self, calendar: FiscalCalendar, boundary: PeriodBoundary
    ) -> tuple[FiscalPeriod, ...] | None:
        """Periods tiling ``boundary`` edge-to-edge, or None when it is unaligned.

        Exact tiling *is* the alignment test: both edges must coincide with
        period edges and the run must be contiguous. Declining instead of
        approximating keeps a non-aligned request from being relabelled as a
        clean quarter.
        """
        matched = tuple(
            period
            for period in calendar.periods
            if period.overlaps(boundary.start_utc, boundary.end_utc)
        )
        if not matched:
            return None
        if (
            matched[0].start_utc != boundary.start_utc
            or matched[-1].end_utc != boundary.end_utc
        ):
            return None
        if not all(
            current.adjacent_to(next_period)
            for current, next_period in zip(matched, matched[1:])
        ):
            return None
        return matched

    def _fiscal_months(self, matched: tuple[FiscalPeriod, ...]) -> int | None:
        """Fiscal-month count of a run; None when a row's grain is ambiguous."""
        months = 0
        for period in matched:
            if period.quarter is not None and period.month_sequence is None:
                months += _FISCAL_MONTHS_PER_QUARTER
            elif period.month_sequence is not None and period.quarter is None:
                months += 1
            else:
                return None
        return months

    def _quarter_of(self, period: FiscalPeriod) -> int | None:
        """Quarter of ``period`` within its fiscal year; None if not derivable."""
        if period.quarter is not None:
            return period.quarter
        if period.month_sequence is None:
            return None
        if (period.month_sequence - 1) % _FISCAL_MONTHS_PER_QUARTER != 0:
            # Three months straddling a quarter boundary is not a quarter.
            return None
        return (period.month_sequence - 1) // _FISCAL_MONTHS_PER_QUARTER + 1

    def _starts_fiscal_year(self, period: FiscalPeriod) -> bool:
        """Whether ``period`` is the first unit of its fiscal year."""
        return period.quarter == 1 or period.month_sequence == 1

    def _unanchored_label(
        self, calendar: FiscalCalendar, boundary: PeriodBoundary
    ) -> str | None:
        """Label from ``fy_start_month`` alone, for month-exact unanchored edges.

        Secondary path only, and declined for anything ambiguous: without the
        period table there is no cutoff-zone offset to consult, so month
        boundaries are compared as equal UTC day/time rather than derived.
        """
        start = boundary.start_utc
        end = boundary.end_utc
        if start.day != end.day or start.time() != end.time():
            return None
        whole_months = (end.year - start.year) * 12 + (end.month - start.month)
        if whole_months < 1:
            return None

        fy_start = calendar.fy_start_month
        fiscal_year = start.year if start.month >= fy_start else start.year - 1
        month_in_fy = ((start.month - fy_start) % 12) + 1

        if whole_months == _MONTHS_PER_FISCAL_YEAR and month_in_fy == 1:
            candidate = f"FY{fiscal_year:04d}"
        elif (
            whole_months == _FISCAL_MONTHS_PER_QUARTER
            and (month_in_fy - 1) % _FISCAL_MONTHS_PER_QUARTER == 0
        ):
            quarter = (month_in_fy - 1) // _FISCAL_MONTHS_PER_QUARTER + 1
            candidate = f"FY{fiscal_year:04d} Q{quarter}"
        elif whole_months == 1:
            candidate = f"FY{fiscal_year:04d} P{month_in_fy:02d}"
        else:
            return None
        return self._approved(candidate, boundary)

    def _approved(self, candidate: str, boundary: PeriodBoundary) -> str:
        """Return ``candidate`` only if it satisfies the fiscal-label contract.

        Labels land in report metadata and in frontend period pickers, so
        generated text is checked against an allowlist rather than trusted --
        a malformed format degrades to the calendar's own label instead of
        escaping as display content (CWE-79, defence in depth).
        """
        if _GENERATED_LABEL_RE.fullmatch(candidate) is None:
            return boundary.fiscal_label
        return candidate
