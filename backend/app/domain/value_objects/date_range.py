"""Bounded report-period value object (sections 5.3, 7).

Calendar-day granularity only: period *instant* edges (fiscal cutoffs, UTC
storage) belong to ``PeriodBoundary``, never here. ``datetime.date`` cannot
carry a ``tzinfo``, which structurally enforces the section 2.4 rule that a
period is never defined against a user-local timezone.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Any

from app.domain.errors import InvalidDateRangeError

__all__ = ["DateRange"]

# Divisor contract shared with Settings.ASYNC_RANGE_THRESHOLD_YEARS and
# generation/row_estimator.py: changing it moves the sync/async boundary.
_DAYS_PER_YEAR = 365.25

# Upper bound on days per year. A 365 multiplier would falsely reject a legal
# 5-year span straddling leap years (Feb 2020 - Feb 2025 is 1827 days).
_LEAP_SAFE_DAYS_PER_YEAR = 366


@dataclass(frozen=True, slots=True)
class DateRange:
    """Inclusive report period: two calendar dates, no identity, no mutation."""

    start: datetime.date
    end: datetime.date

    def __post_init__(self) -> None:
        # Exact-type check, not isinstance: datetime.datetime subclasses
        # datetime.date, and accepting one would smuggle time/tz state into
        # canonical_key() and break artifact determinism. TypeError rather than
        # InvalidDateRangeError because this is a programming error, not a
        # user-correctable input failure -- it must not reach the RFC 7807
        # validation-error pipeline.
        for name, value in (("start", self.start), ("end", self.end)):
            if type(value) is not datetime.date:
                raise TypeError(
                    f"DateRange.{name} must be a datetime.date, "
                    f"got {type(value).__name__}"
                )

    @property
    def duration_days(self) -> int:
        """Exclusive day count; a single-day period has duration 0."""
        return (self.end - self.start).days

    def spans_years(self) -> float:
        """Approximate span in years -- async-routing metadata only.

        Float is acceptable here solely because the result is compared against
        a routing threshold; it must never enter ``CurrencyAmount`` arithmetic.
        """
        return self.duration_days / _DAYS_PER_YEAR

    def canonical_key(self) -> str:
        """Locale-free key feeding ``generation/determinism.parameter_hash``.

        Numeric-only strftime directives keep the output independent of
        ``LC_TIME``; format changes are breaking for the determinism contract.
        Not a cryptographic hash -- concatenate with the other parameter
        dimensions before hashing.
        """
        return f"{self.start:%Y%m%d}-{self.end:%Y%m%d}"

    def validate(
        self,
        max_years: int = 5,
        future_window_days: int = 0,
        today: datetime.date | None = None,
    ) -> None:
        """Enforce ordering, span cap, and future window; raises InvalidDateRangeError.

        Bounds are arguments rather than imported config so the VO stays pure
        under Configuration-as-Data (section 9): the domain computes, the
        use-case supplies policy. ``today`` is an injected test clock
        (section 10) -- production callers must omit it.
        """
        today = datetime.date.today() if today is None else today

        if self.start > self.end:
            raise InvalidDateRangeError(
                "Report period start is after end.",
                self._context("inverted", max_years, future_window_days),
            )
        if self.duration_days > max_years * _LEAP_SAFE_DAYS_PER_YEAR:
            raise InvalidDateRangeError(
                f"Report period exceeds the maximum of {max_years} years.",
                self._context("span_exceeded", max_years, future_window_days),
            )
        if self.end > today + datetime.timedelta(days=future_window_days):
            raise InvalidDateRangeError(
                "Report period extends beyond the allowed future window.",
                self._context("future_window", max_years, future_window_days),
            )

    def _context(
        self, reason: str, max_years: int, future_window_days: int
    ) -> dict[str, Any]:
        """Error context: structural period parameters only, never financial data."""
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "max_years": max_years,
            "future_window_days": future_window_days,
            "reason": reason,
        }
