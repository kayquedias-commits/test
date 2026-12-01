"""Domain suite: DateRange bound enforcement and fiscal period resolution.

Locks the period-definition invariants at the innermost layer: bounded ranges
(ordered, configurable span cap, configurable future window) and the rule that
period edges come from the configured fiscal calendar's cutoff timezone, never
from the host or the requesting user's timezone. Pure computation: the only
temporal source is the deterministic clock fixture, injected as ``today=``.
"""

from __future__ import annotations

import math
import os
import re
import time
from collections.abc import Callable, Iterable
from datetime import date, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from app.domain.entities.fiscal_calendar import FiscalCalendar, FiscalPeriod
from app.domain.errors import DomainError, InvalidDateRangeError
from app.domain.value_objects.date_range import DateRange

_US_CUTOFF_TZ = "America/New_York"
_UK_CUTOFF_TZ = "Europe/London"

# Unset plus one DST-active zone on each side of UTC and one zone whose offset
# is not a whole number of hours (+5:30).
_LOCAL_TZ_SWEEP = ("UTC", "America/New_York", "Asia/Kolkata", "Europe/London", "")

_CANONICAL_KEY_RE = re.compile(r"\A[0-9]{8}-[0-9]{8}\Z")

# The span guard is leap-safe: a 365-day year would falsely reject a legal
# five-year span straddling a leap day, so the cap is max_years * 366 days.
_LEAP_SAFE_DAYS_PER_YEAR = 366

# Large enough to retire the future-window guard where only span matters.
_SPAN_ONLY_FUTURE_WINDOW = 36_500

def _today(clock: Callable[[], datetime]) -> date:
    """Calendar day taken from the injected deterministic clock."""
    return clock().date()

def _fiscal_ordinal(year: int, month: int, fy_start_month: int) -> tuple[int, int]:
    """(fiscal_year, quarter) of a period starting ``month`` of ``year``.

    Assumed convention: a fiscal year is named by the calendar year it starts
    in, so an Apr-start calendar places Jan-Mar 2024 in FY2023 Q4.
    """
    fiscal_year = year if month >= fy_start_month else year - 1
    quarter = ((month - fy_start_month) % 12) // 3 + 1
    return fiscal_year, quarter

def _quarter_grid(
    cutoff_tz: str, first_start: date, count: int, fy_start_month: int
) -> tuple[FiscalPeriod, ...]:
    """Contiguous quarterly table whose edges are local midnights in ``cutoff_tz``."""
    zone = ZoneInfo(cutoff_tz)
    periods: list[FiscalPeriod] = []
    for index in range(count):
        start_offset = first_start.month - 1 + 3 * index
        start_year = first_start.year + start_offset // 12
        start_month = start_offset % 12 + 1
        end_offset = start_offset + 3
        end_year = first_start.year + end_offset // 12
        end_month = end_offset % 12 + 1
        fiscal_year, quarter = _fiscal_ordinal(start_year, start_month, fy_start_month)
        periods.append(
            FiscalPeriod(
                period_code=f"FP-{fiscal_year}-Q{quarter}",
                label=f"FY{fiscal_year:04d} Q{quarter}",
                fiscal_year=fiscal_year,
                quarter=quarter,
                month_sequence=None,
                start_utc=datetime(start_year, start_month, 1, tzinfo=zone).astimezone(
                    timezone.utc
                ),
                end_utc=datetime(end_year, end_month, 1, tzinfo=zone).astimezone(
                    timezone.utc
                ),
            )
        )
    return tuple(periods)

def _calendar(
    *,
    calendar_id: str,
    jurisdiction: str,
    fy_start_month: int,
    cutoff_tz: str,
    currency_code: str,
    first_start: date,
    period_count: int,
    holidays: Iterable[date] = (),
) -> FiscalCalendar:
    """Build and validate a calendar through the aggregate's public constructor."""
    calendar = FiscalCalendar(
        calendar_id=calendar_id,
        jurisdiction=jurisdiction,
        name=f"{jurisdiction} demo fiscal calendar",
        fy_start_month=fy_start_month,
        cutoff_tz=cutoff_tz,
        currency_code=currency_code,
        holidays=frozenset(holidays),
        periods=_quarter_grid(cutoff_tz, first_start, period_count, fy_start_month),
    )
    calendar.validate()
    return calendar

def _us_calendar(holidays: Iterable[date] = ()) -> FiscalCalendar:
    """Jan-start calendar: fiscal years 2022-2025, US Eastern cutoff."""
    return _calendar(
        calendar_id="CAL-US-DEMO",
        jurisdiction="US",
        fy_start_month=1,
        cutoff_tz=_US_CUTOFF_TZ,
        currency_code="USD",
        first_start=date(2022, 1, 1),
        period_count=16,
        holidays=holidays,
    )

def _uk_calendar(holidays: Iterable[date] = ()) -> FiscalCalendar:
    """Apr-start calendar: fiscal years 2022-2024, UK cutoff."""
    return _calendar(
        calendar_id="CAL-GB-DEMO",
        jurisdiction="GB",
        fy_start_month=4,
        cutoff_tz=_UK_CUTOFF_TZ,
        currency_code="GBP",
        first_start=date(2022, 4, 1),
        period_count=12,
        holidays=holidays,
    )

_THIRD_QUARTER_2024 = DateRange(date(2024, 7, 1), date(2024, 9, 30))
_FIRST_QUARTER_2024 = DateRange(date(2024, 1, 1), date(2024, 3, 31))

def test_start_after_end_rejected(deterministic_clock: Callable[[], datetime]) -> None:
    """An inverted range is refused as a domain validation error, not a warning."""
    inverted = DateRange(date(2024, 6, 30), date(2024, 1, 1))

    with pytest.raises(InvalidDateRangeError) as caught:
        inverted.validate(today=_today(deterministic_clock))

    error = caught.value
    assert error.code == "INVALID_DATE_RANGE"
    assert error.context["reason"] == "inverted"
    assert "after end" in str(error)
    assert isinstance(error, DomainError)
    # Only the InfrastructureError hierarchy carries retry semantics: a
    # validation failure must never be retried by the API layer.
    assert not hasattr(error, "retryable")

@pytest.mark.parametrize(
    "start, end",
    [
        (None, date(2024, 3, 31)),
        ("2024-01-01", date(2024, 3, 31)),
        (date(2024, 1, 1), "2024-03-31"),
        (
            datetime(2024, 1, 1, tzinfo=timezone.utc),
            datetime(2024, 3, 31, tzinfo=timezone.utc),
        ),
    ],
)
def test_non_date_bounds_rejected_as_type_errors(start: Any, end: Any) -> None:
    """Non-``date`` bounds fail closed as TypeError, never silently coerced.

    A ``datetime`` carries time and offset state that would leak into
    ``canonical_key()`` and break artifact determinism, so the guard is an
    exact-type check raising TypeError by design -- a programming error, not a
    user-correctable input failure, and it must not reach the RFC 7807 pipeline.
    """
    with pytest.raises(TypeError) as caught:
        DateRange(start, end)

    assert not isinstance(caught.value, DomainError)

def test_max_span_boundary_allowed(deterministic_clock: Callable[[], datetime]) -> None:
    """A span at exactly the leap-safe cap, and one day past five years, pass."""
    today = _today(deterministic_clock)
    start = date(2019, 1, 1)
    at_cap = DateRange(start, start + timedelta(days=5 * _LEAP_SAFE_DAYS_PER_YEAR))

    assert at_cap.duration_days == 5 * _LEAP_SAFE_DAYS_PER_YEAR
    at_cap.validate(
        max_years=5, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
    )

    # Day-granularity input cannot express "5 years + 1 microsecond", so the
    # coarse unit is the boundary: plain 5 years + 1 day stays inside the cap.
    DateRange(date(2019, 1, 1), date(2024, 1, 2)).validate(
        max_years=5, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
    )

    leap_pair = DateRange(date(2020, 2, 29), date(2025, 3, 1))
    assert leap_pair.duration_days > 5 * 365
    assert leap_pair.duration_days <= 5 * _LEAP_SAFE_DAYS_PER_YEAR
    leap_pair.validate(
        max_years=5, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
    )

def test_max_span_rejected(deterministic_clock: Callable[[], datetime]) -> None:
    """One day past the cap -- and an all-time range -- are refused."""
    today = _today(deterministic_clock)
    start = date(2019, 1, 1)
    over_cap = DateRange(
        start, start + timedelta(days=5 * _LEAP_SAFE_DAYS_PER_YEAR + 1)
    )

    with pytest.raises(InvalidDateRangeError) as caught:
        over_cap.validate(
            max_years=5, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
        )
    assert caught.value.code == "INVALID_DATE_RANGE"
    assert caught.value.context["reason"] == "span_exceeded"
    assert "maximum of 5 years" in str(caught.value)

    # Mechanical proof an unbounded range cannot reach the aggregation engine:
    # the comparison is on integer day counts, so the off-by-one is pinned.
    with pytest.raises(InvalidDateRangeError) as unbounded:
        DateRange(date.min, date.max).validate(today=today)
    assert unbounded.value.context["reason"] == "span_exceeded"

def test_max_span_is_config_as_data(deterministic_clock: Callable[[], datetime]) -> None:
    """The span cap is supplied by the caller, so ops can tighten it per config."""
    today = _today(deterministic_clock)
    DateRange(date(2022, 1, 1), date(2023, 12, 31)).validate(
        max_years=2, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
    )

    with pytest.raises(InvalidDateRangeError) as caught:
        DateRange(date(2021, 1, 1), date(2024, 1, 1)).validate(
            max_years=2, future_window_days=_SPAN_ONLY_FUTURE_WINDOW, today=today
        )
    assert caught.value.context["max_years"] == 2
    assert caught.value.context["reason"] == "span_exceeded"

    # max_years=0 is an explicit, not implicit, "single day only" policy.
    DateRange(date(2024, 6, 1), date(2024, 6, 1)).validate(max_years=0, today=today)
    with pytest.raises(InvalidDateRangeError):
        DateRange(date(2024, 6, 1), date(2024, 6, 2)).validate(max_years=0, today=today)

def test_future_window_rejected(deterministic_clock: Callable[[], datetime]) -> None:
    """With a zero window, any period extending past today's date is refused."""
    today = _today(deterministic_clock)
    assert today == date(2024, 6, 30)

    DateRange(date(2024, 6, 1), today).validate(today=today)

    # The guard tests the range's tail: a period's end is what can reach past
    # the available data window, so the first breach is end == today + 1 day.
    with pytest.raises(InvalidDateRangeError) as caught:
        DateRange(date(2024, 6, 1), date(2024, 7, 1)).validate(today=today)
    assert caught.value.code == "INVALID_DATE_RANGE"
    assert caught.value.context["reason"] == "future_window"
    assert "future window" in str(caught.value)

def test_future_window_widened_by_config(
    deterministic_clock: Callable[[], datetime],
) -> None:
    """A jurisdiction may open a forward window without any code change."""
    today = _today(deterministic_clock)
    future_range = DateRange(date(2024, 7, 15), date(2024, 7, 20))

    with pytest.raises(InvalidDateRangeError):
        future_range.validate(today=today)

    future_range.validate(max_years=5, future_window_days=90, today=today)
    with pytest.raises(InvalidDateRangeError) as caught:
        DateRange(date(2024, 7, 15), date(2024, 12, 20)).validate(
            max_years=5, future_window_days=90, today=today
        )
    assert caught.value.context["future_window_days"] == 90

def test_spans_years_is_fractional_and_finite() -> None:
    """``spans_years`` is a float routing hint: fractional, leap-aware, finite."""
    assert _FIRST_QUARTER_2024.duration_days == 90
    assert _FIRST_QUARTER_2024.spans_years() == pytest.approx(90 / 365.25)
    assert DateRange(
        date(2024, 1, 1), date(2025, 1, 1)
    ).spans_years() == pytest.approx(366 / 365.25)
    assert DateRange(date(2024, 6, 30), date(2024, 6, 30)).spans_years() == 0.0

    extreme = DateRange(date.min, date.max).spans_years()
    assert math.isfinite(extreme) and extreme > 0

def test_canonical_key_is_stable_and_machine_readable() -> None:
    """The determinism fingerprint is fixed-format numeric and run-stable.

    Format changes break the idempotency-key and artifact-version derivation
    that consume it; it is an internal parameter fingerprint, never a public
    resource identifier in a URL.
    """
    first = DateRange(date(2024, 1, 1), date(2024, 3, 31))
    second = DateRange(date(2024, 1, 1), date(2024, 3, 31))

    assert first.canonical_key() == "20240101-20240331"
    assert first.canonical_key() == second.canonical_key()
    assert _CANONICAL_KEY_RE.fullmatch(first.canonical_key())
    assert first.canonical_key() < DateRange(
        date(2024, 4, 1), date(2024, 6, 30)
    ).canonical_key()

@pytest.mark.parametrize("local_tz", _LOCAL_TZ_SWEEP)
def test_resolve_period_uses_fiscal_cutoff_not_local_tz(
    local_tz: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Period edges are host-TZ invariant: the fiscal cutoff instant is the edge.

    Sweeping ``TZ`` (including unset) must not move a single second of the
    resolved instants -- the mechanical form of "never the user's local
    timezone". The 2024 Q3 window sits entirely in EDT, so both edges are the
    04:00Z conversions of local midnight.
    """
    calendar = _us_calendar()
    original_tz = os.environ.get("TZ")
    try:
        if local_tz:
            monkeypatch.setenv("TZ", local_tz)
        else:
            monkeypatch.delenv("TZ", raising=False)
        # Without tzset the C-level localtime keeps the previous zone and the
        # assertion would pass vacuously on a UTC container.
        time.tzset()

        boundary = calendar.resolve_period(_THIRD_QUARTER_2024)

        assert boundary.start_utc == datetime(2024, 7, 1, 4, tzinfo=timezone.utc)
        assert boundary.end_utc == datetime(2024, 10, 1, 4, tzinfo=timezone.utc)
        assert boundary.start_utc.tzinfo is timezone.utc
        assert boundary.end_utc.tzinfo is timezone.utc
        assert boundary.fiscal_label == "FY2024 Q3"
        assert boundary.calendar_id == "CAL-US-DEMO"
        assert boundary.cutoff_tz == _US_CUTOFF_TZ
        assert boundary.canonical_key() == (
            "CAL-US-DEMO:20240701T040000Z:20241001T040000Z"
        )
        assert boundary == calendar.resolve_period(_THIRD_QUARTER_2024)
        # A local reinterpretation of the same calendar day would shift the edge.
        assert boundary.start_utc != datetime(
            2024, 7, 1, tzinfo=ZoneInfo("Asia/Tokyo")
        ).astimezone(timezone.utc)
        assert boundary.contains(datetime(2024, 7, 1, 4, tzinfo=timezone.utc))
        assert not boundary.contains(boundary.end_utc)
    finally:
        if original_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original_tz
        time.tzset()

def test_resolve_period_across_dst_keeps_half_open_instant_edges() -> None:
    """A quarter spanning the DST fallback gains one real hour of wall time."""
    calendar = _us_calendar()

    boundary = calendar.resolve_period(DateRange(date(2024, 10, 1), date(2024, 12, 31)))

    assert boundary.fiscal_label == "FY2024 Q4"
    assert boundary.start_utc == datetime(2024, 10, 1, 4, tzinfo=timezone.utc)
    assert boundary.end_utc == datetime(2025, 1, 1, 5, tzinfo=timezone.utc)
    # 92 local calendar days, the last of them 25 hours long.
    assert boundary.end_utc - boundary.start_utc == timedelta(days=92, hours=1)

def test_resolve_period_across_fy_start_flips_labels_at_fiscal_year() -> None:
    """The same calendar days map to different quarters per jurisdiction.

    The fiscal-year label flips at the configured fiscal start (April for the
    UK calendar), never at January 1.
    """
    us_calendar = _us_calendar()
    uk_calendar = _uk_calendar()

    assert us_calendar.resolve_period(_THIRD_QUARTER_2024).fiscal_label == "FY2024 Q3"
    assert uk_calendar.resolve_period(_THIRD_QUARTER_2024).fiscal_label == "FY2024 Q2"
    assert us_calendar.resolve_period(_FIRST_QUARTER_2024).fiscal_label == "FY2024 Q1"
    assert uk_calendar.resolve_period(_FIRST_QUARTER_2024).fiscal_label == "FY2023 Q4"

    # A different configured cutoff means a different UTC instant for the same day.
    assert uk_calendar.resolve_period(_THIRD_QUARTER_2024).start_utc == datetime(
        2024, 7, 1, 1, tzinfo=timezone.utc
    )

    at_uk_fy_start = datetime(2024, 4, 1, 12, tzinfo=timezone.utc)
    assert uk_calendar.fiscal_year_of(at_uk_fy_start) == 2024
    assert uk_calendar.fiscal_year_of(at_uk_fy_start - timedelta(days=1)) == 2023
    assert us_calendar.fiscal_year_of(at_uk_fy_start) == 2024
    assert us_calendar.fiscal_year_of(at_uk_fy_start - timedelta(days=1)) == 2024

def test_holiday_cutoff_boundary_annotations_never_move_period_edges(
    deterministic_clock: Callable[[], datetime],
) -> None:
    """Holiday configuration annotates metadata; period edges stay calendar-driven.

    A holiday falling on a period's final day must not truncate or extend the
    resolved window, resolution must stay idempotent, and a holiday outside the
    period must be inert rather than shifting a boundary.
    """
    assert _today(deterministic_clock) == date(2024, 6, 30)

    base = _us_calendar(holidays=[date(2024, 12, 25)])
    assert base.is_holiday(date(2024, 9, 30)) is False

    with_holiday = base.supersede_with(
        {"holidays": frozenset(base.holidays) | {date(2024, 9, 30)}}
    )
    assert with_holiday.version == base.version + 1
    assert with_holiday.is_holiday(date(2024, 9, 30)) is True
    assert with_holiday.is_holiday_range(_THIRD_QUARTER_2024) is True

    resolved = with_holiday.resolve_period(_THIRD_QUARTER_2024)
    assert resolved == with_holiday.resolve_period(_THIRD_QUARTER_2024)
    assert resolved == base.resolve_period(_THIRD_QUARTER_2024)
    assert resolved.end_utc == datetime(2024, 10, 1, 4, tzinfo=timezone.utc)

    inert = with_holiday.supersede_with(
        {"holidays": frozenset(with_holiday.holidays) | {date(2025, 12, 25)}}
    )
    assert inert.is_holiday(date(2025, 12, 25)) is True
    assert inert.resolve_period(_THIRD_QUARTER_2024) == resolved
    assert inert.is_holiday_range(_FIRST_QUARTER_2024) is False
