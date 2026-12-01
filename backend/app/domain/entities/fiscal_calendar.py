"""Per-jurisdiction fiscal-calendar configuration (Template & Configuration context).

Report periods are financial facts, not calendar guesses: period start/end
instants are evaluated against this calendar's stored ``cutoff_tz`` and never
against the requesting user's ambient timezone (sections 2.4, 7 "timezone
boundary at period start/end"). ``resolve_period`` is the single oracle that
maps a calendar-day ``DateRange`` onto a ``PeriodBoundary``, which is what
makes generated reports reproducible across users and geographies.

Configuration-as-data with a version chain: admins mutate a calendar only
through :meth:`FiscalCalendar.supersede_with`, a pure factory that returns a
new, validated instance (``version`` + 1) -- the aggregate itself is frozen
write-once, so an in-flight generation or cached entry can never have its
period edges rewritten under it (CWE-472).

Monthly and quarterly grids are both supported (a period carries ``quarter``
for quarterly grids or ``month_sequence`` for monthly ones); 4-4-5 retail
calendars are explicitly out of scope.

Domain leaf module: standard library plus the domain error taxonomy and the
``DateRange``/``PeriodBoundary`` value objects only. No clock reads anywhere:
resolution is a pure function of the stored period table and the input range,
so reproducibility never depends on when resolution runs.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from app.domain.errors import DomainError, InvalidDateRangeError
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.period_boundary import PeriodBoundary

__all__ = [
    "FiscalCalendar",
    "FiscalPeriod",
]

_MAX_NAME_CHARS = 256

# Fixed codepoint, never locale-resolved (section 2.4 determinism): the same
# dash the frontend dates.ts mirror emits.
_EN_DASH = "\u2013"

# Mirrors PeriodBoundary's calendar_id pattern exactly: a calendar that passes
# validate() can always emit a valid PeriodBoundary (shared vocabulary, CWE-20).
_CALENDAR_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_JURISDICTION_RE = re.compile(r"[A-Z]{2}(?:-[A-Z]{2})?")
# Length/charset gate applied BEFORE any ZoneInfo lookup so malformed strings
# never reach the tz database (probe/DoS prevention, CWE-20/CWE-400).
_CUTOFF_TZ_RE = re.compile(r"[A-Za-z0-9_+/-]{1,64}")
_PERIOD_CODE_RE = re.compile(r"[A-Za-z0-9_.\-]{1,32}")
# Mirrors PeriodBoundary's fiscal-label charset/cap so single-period labels
# pass through unchanged and generated labels can never fail downstream.
_PERIOD_LABEL_RE = re.compile(r"[A-Za-z0-9 .\u2013\u2014()\u2019\-]{1,32}")
_CURRENCY_CODE_RE = re.compile(r"[A-Z]{3}")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

# Mutable through supersede_with(); identity, the version counter and the
# supersession pointer are managed by the aggregate/repository, never a body.
_MUTABLE_FIELDS = frozenset(
    {
        "name",
        "fy_start_month",
        "periods",
        "holidays",
        "cutoff_tz",
        "currency_code",
        "effective_from_utc",
        "active",
    }
)
_MANAGED_FIELDS = frozenset({"calendar_id", "version", "superseded_by"})

def _as_utc(value: Any, subject: str) -> datetime:
    """Return ``value`` as a ``timezone.utc``-normalized aware datetime.

    Naive input is refused, never assumed or localized in process-local time:
    a silent tz shift here would misstate a financial period boundary (CWE-295).
    """
    if not isinstance(value, datetime):
        raise TypeError(f"{subject} must be a datetime, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise DomainError(
            f"{subject} must be timezone-aware",
            "CALENDAR_PERIOD_NAIVE_TIMESTAMP",
            {"field": subject},
        )
    return value.astimezone(timezone.utc)

@dataclass(frozen=True, slots=True)
class FiscalPeriod:
    """Half-open ``[start_utc, end_utc)`` fiscal window; owned by a calendar.

    No identity of its own: a period exists only inside the ``periods`` table
    of its :class:`FiscalCalendar` aggregate. ``end_utc`` is exclusive, so the
    instant equal to ``end_utc`` belongs to the adjacent period, structurally
    matching the ``>= :start AND < :end`` predicate repositories emit.
    """

    period_code: str
    label: str
    fiscal_year: int
    quarter: int | None
    month_sequence: int | None
    start_utc: datetime
    end_utc: datetime

    def __post_init__(self) -> None:
        """Normalize edges to UTC and reject naive ones at construction."""
        for name in ("start_utc", "end_utc"):
            value = getattr(self, name)
            if not isinstance(value, datetime):
                raise TypeError(
                    f"FiscalPeriod.{name} must be a datetime, "
                    f"got {type(value).__name__}"
                )
            if value.tzinfo is None or value.utcoffset() is None:
                raise DomainError(
                    f"FiscalPeriod.{name} must be timezone-aware",
                    "CALENDAR_PERIOD_NAIVE_TIMESTAMP",
                    {"field": name},
                )
            if value.tzinfo is not timezone.utc:
                # Normalize rather than refuse: DB-hydrated rows may carry a
                # non-UTC tzinfo; only naive values are a defect.
                object.__setattr__(self, name, value.astimezone(timezone.utc))
        if (
            isinstance(self.fiscal_year, bool)
            or not isinstance(self.fiscal_year, int)
            or self.fiscal_year < 1
        ):
            raise DomainError(
                "fiscal_year must be a positive integer",
                "CALENDAR_PERIOD_FIELDS_INVALID",
                {
                    "period_code": (
                        self.period_code if isinstance(self.period_code, str) else "?"
                    )
                },
            )
        if self.quarter is not None and (
            isinstance(self.quarter, bool)
            or not isinstance(self.quarter, int)
            or not 1 <= self.quarter <= 4
        ):
            raise DomainError(
                "quarter must be None or an integer between 1 and 4",
                "CALENDAR_PERIOD_FIELDS_INVALID",
            )
        if self.month_sequence is not None and (
            isinstance(self.month_sequence, bool)
            or not isinstance(self.month_sequence, int)
            or not 1 <= self.month_sequence <= 12
        ):
            raise DomainError(
                "month_sequence must be None or an integer between 1 and 12",
                "CALENDAR_PERIOD_FIELDS_INVALID",
            )

    def contains(self, moment_utc: datetime) -> bool:
        """Half-open ``[start_utc, end_utc)`` membership for an aware instant."""
        if not isinstance(moment_utc, datetime):
            raise TypeError("moment_utc must be a datetime")
        if moment_utc.tzinfo is None or moment_utc.utcoffset() is None:
            # Fail closed: assuming UTC would mask a tz bug upstream (CWE-754).
            raise DomainError(
                "Naive instants are rejected; supply a timezone-aware value",
                "CALENDAR_PERIOD_NAIVE_TIMESTAMP",
            )
        instant = moment_utc.astimezone(timezone.utc)
        return self.start_utc <= instant < self.end_utc

    def overlaps(self, start_utc: datetime, end_utc: datetime) -> bool:
        """Whether ``[start_utc, end_utc)`` intersects this half-open window."""
        start = _as_utc(start_utc, "start_utc")
        end = _as_utc(end_utc, "end_utc")
        return start < self.end_utc and end > self.start_utc

    def adjacent_to(self, other: FiscalPeriod) -> bool:
        """Whether ``other`` abuts this period exactly, sharing one edge."""
        if not isinstance(other, FiscalPeriod):
            raise TypeError("other must be a FiscalPeriod")
        return self.end_utc == other.start_utc or other.end_utc == self.start_utc

def _period_unit(period: FiscalPeriod) -> str | None:
    """Locale-free ordinal token for a period: ``Q3`` or ``M06``; None if neither."""
    if period.quarter is not None:
        return f"Q{period.quarter}"
    if period.month_sequence is not None:
        return f"M{period.month_sequence:02d}"
    return None

class _PeriodGrid:
    """Private bisect index over a start-sorted, non-overlapping period tuple.

    Indexing strategy is an implementation detail of the aggregate: consumers
    reach lookup through ``FiscalCalendar.period_for``/``resolve_period`` only.
    The early-break scan below relies on the aggregate invariant enforced by
    ``validate()`` -- periods sorted by ``start_utc`` with strictly increasing
    ``end_utc`` -- so building a grid over an unvalidated table is unsupported,
    matching the "validate at the write boundary" contract.
    """

    __slots__ = ("_periods", "_starts")

    def __init__(self, periods: tuple[FiscalPeriod, ...]) -> None:
        self._periods = periods
        self._starts = [p.start_utc for p in periods]

    def period_at(self, instant_utc: datetime) -> FiscalPeriod | None:
        """O(log n) containing-period lookup; None when the instant is uncovered."""
        index = bisect_right(self._starts, instant_utc) - 1
        if index < 0:
            return None
        period = self._periods[index]
        return period if period.contains(instant_utc) else None

    def overlapping(self, start_utc: datetime, end_utc: datetime) -> tuple[FiscalPeriod, ...]:
        """Every period intersecting ``[start_utc, end_utc)`` in ascending order."""
        upper = bisect_left(self._starts, end_utc)
        collected: list[FiscalPeriod] = []
        for index in range(upper - 1, -1, -1):
            period = self._periods[index]
            if period.end_utc <= start_utc:
                break
            collected.append(period)
        collected.reverse()
        return tuple(collected)

@dataclass(frozen=True, slots=True)
class FiscalCalendar:
    """Aggregate root for one jurisdiction's fiscal-calendar configuration.

    Identity is ``calendar_id``; every edit produces a new, validated instance
    via :meth:`supersede_with` with ``version`` strictly incremented, which is
    what lets the repository persist the supersession chain with a CAS update
    and lets the in-process cache key on ``calendar_id:version``. The instance
    is write-once: fields are normalized only inside ``__post_init__``, after
    which the frozen dataclass refuses every assignment. All stored instants
    are UTC-aware; naive timestamps are refused at construction so a tz bug
    fails loudly instead of shifting a period edge.
    """

    calendar_id: str
    jurisdiction: str
    name: str
    fy_start_month: int
    periods: tuple[FiscalPeriod, ...]
    holidays: frozenset[date]
    cutoff_tz: str
    currency_code: str | None = None
    version: int = 1
    superseded_by: str | None = None
    effective_from_utc: datetime | None = None
    active: bool = True
    _grid: Any = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Coerce collections to immutable types and normalize timestamps."""
        if isinstance(self.periods, str) or not isinstance(self.periods, Iterable):
            raise DomainError(
                "periods must be an iterable of FiscalPeriod",
                "CALENDAR_PERIOD_TYPE_INVALID",
                {"periods_type": type(self.periods).__name__},
            )
        periods = tuple(self.periods)
        for period in periods:
            if not isinstance(period, FiscalPeriod):
                raise DomainError(
                    "periods must contain FiscalPeriod instances only",
                    "CALENDAR_PERIOD_TYPE_INVALID",
                    {"element_type": type(period).__name__},
                )
        object.__setattr__(self, "periods", periods)

        if isinstance(self.holidays, str) or not isinstance(self.holidays, Iterable):
            raise DomainError(
                "holidays must be an iterable of datetime.date",
                "CALENDAR_HOLIDAY_NAIVE",
                {"holidays_type": type(self.holidays).__name__},
            )
        holidays = frozenset(self.holidays)
        for holiday in holidays:
            # datetime subclasses date, so the datetime probe must come first.
            if isinstance(holiday, datetime) or not isinstance(holiday, date):
                raise DomainError(
                    "holidays must be calendar dates, not timestamps",
                    "CALENDAR_HOLIDAY_NAIVE",
                    {"element_type": type(holiday).__name__},
                )
        object.__setattr__(self, "holidays", holidays)

        if self.effective_from_utc is not None:
            object.__setattr__(
                self,
                "effective_from_utc",
                _as_utc(self.effective_from_utc, "effective_from_utc"),
            )

    @property
    def grid(self) -> _PeriodGrid:
        """Lazily built bisect index; fresh on every (copied) instance."""
        cached = self._grid
        if cached is None:
            cached = _PeriodGrid(self.periods)
            object.__setattr__(self, "_grid", cached)
        return cached

    def validate(self) -> None:
        """Enforce every aggregate invariant; raises ``DomainError`` with a stable code.

        Called by the Admin write path (``ManageConfigurationUseCase.upsert_calendar``)
        before persistence and mirrored there by DB CHECK constraints (dual
        validation). Naive period timestamps cannot reach this method at all --
        ``FiscalPeriod.__post_init__`` refuses them -- so comparisons below are
        safe. Ordering checks run inverted -> unordered -> overlapping so the
        root-cause code surfaces first (fail-loudly rule). Messages carry field
        names only, never raw Admin-supplied values (log-forging prevention).
        """
        if not isinstance(self.calendar_id, str) or (
            _CALENDAR_ID_RE.fullmatch(self.calendar_id) is None
        ):
            raise DomainError(
                "calendar_id must match [A-Za-z0-9_-]{1,64}",
                "CALENDAR_ID_REQUIRED",
                {"calendar_id_type": type(self.calendar_id).__name__},
            )
        if not isinstance(self.jurisdiction, str) or (
            _JURISDICTION_RE.fullmatch(self.jurisdiction) is None
        ):
            raise DomainError(
                "jurisdiction must be an ISO 3166-1 alpha-2 code "
                "with optional subdivision",
                "JURISDICTION_REQUIRED",
                {"field": "jurisdiction"},
            )
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or len(self.name) > _MAX_NAME_CHARS
            or _CONTROL_CHARS_RE.search(self.name)
        ):
            # name is rendered in the admin console and the audit trail: a
            # control character here would forge log records (CWE-117).
            raise DomainError(
                f"name must be non-empty, control-character-free and "
                f"within {_MAX_NAME_CHARS} characters",
                "CALENDAR_NAME_INVALID",
                {"field": "name"},
            )
        if (
            isinstance(self.fy_start_month, bool)
            or not isinstance(self.fy_start_month, int)
            or not 1 <= self.fy_start_month <= 12
        ):
            raise DomainError(
                "fy_start_month must be an integer between 1 and 12",
                "FY_START_MONTH_INVALID",
                {"field": "fy_start_month"},
            )
        self._zone()  # raises CUTOFF_TZ_UNKNOWN on any malformed or unknown zone
        if self.currency_code is not None and (
            not isinstance(self.currency_code, str)
            or _CURRENCY_CODE_RE.fullmatch(self.currency_code) is None
        ):
            raise DomainError(
                "currency_code must be an ISO 4217 alpha-3 code or None",
                "CALENDAR_CURRENCY_INVALID",
                {"field": "currency_code"},
            )
        if (
            isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or self.version < 1
        ):
            raise DomainError(
                "version must be an integer of at least 1",
                "CALENDAR_VERSION_INVALID",
                {"field": "version"},
            )

        if not self.periods:
            raise DomainError(
                "a fiscal calendar must contain at least one period",
                "CALENDAR_PERIODS_EMPTY",
                {"calendar_id": self.calendar_id},
            )

        for period in self.periods:
            if not isinstance(period.period_code, str) or (
                _PERIOD_CODE_RE.fullmatch(period.period_code) is None
            ):
                raise DomainError(
                    "period_code must match [A-Za-z0-9_.-]{1,32}",
                    "CALENDAR_PERIOD_CODE_INVALID",
                    {"field": "period_code"},
                )
            if not isinstance(period.label, str) or (
                _PERIOD_LABEL_RE.fullmatch(period.label) is None
            ):
                raise DomainError(
                    "period label is malformed or exceeds 32 characters",
                    "CALENDAR_PERIOD_LABEL_INVALID",
                    {"period_code": period.period_code},
                )
            if period.end_utc <= period.start_utc:
                raise DomainError(
                    "period end must be strictly after its start",
                    "CALENDAR_PERIOD_INVERTED",
                    {"period_code": period.period_code},
                )

        for current, following in zip(self.periods, self.periods[1:]):
            if current.start_utc >= following.start_utc:
                raise DomainError(
                    "periods must be strictly sorted by start_utc",
                    "CALENDAR_PERIODS_NOT_SORTED_BY_START",
                    {
                        "period_code": current.period_code,
                        "next_period_code": following.period_code,
                    },
                )
            if current.end_utc > following.end_utc:
                raise DomainError(
                    "period ends must increase with period starts",
                    "CALENDAR_PERIOD_UNORDERED",
                    {
                        "period_code": current.period_code,
                        "next_period_code": following.period_code,
                    },
                )
            if current.end_utc > following.start_utc:
                raise DomainError(
                    "adjacent periods overlap",
                    "CALENDAR_PERIOD_OVERLAP",
                    {
                        "period_code": current.period_code,
                        "next_period_code": following.period_code,
                    },
                )

        codes = [p.period_code for p in self.periods]
        duplicates = sorted({code for code in codes if codes.count(code) > 1})
        if duplicates:
            raise DomainError(
                "duplicate period_code in calendar",
                "CALENDAR_DUPLICATE_PERIOD_CODE",
                {"period_codes": duplicates},
            )

        for holiday in self.holidays:
            # Defensive re-check: __post_init__ rejects the same shape, but
            # validate() is the documented write-boundary gate as well.
            if isinstance(holiday, datetime) or not isinstance(holiday, date):
                raise DomainError(
                    "holidays must be calendar dates, not timestamps",
                    "CALENDAR_HOLIDAY_NAIVE",
                    {"element_type": type(holiday).__name__},
                )

        if self.effective_from_utc is not None and (
            self.effective_from_utc.tzinfo is None
            or self.effective_from_utc.utcoffset() is None
        ):
            raise DomainError(
                "effective_from_utc must be timezone-aware",
                "CALENDAR_PERIOD_NAIVE_TIMESTAMP",
                {"field": "effective_from_utc"},
            )

    def resolve_period(self, range: DateRange) -> PeriodBoundary:
        """Map a validated ``DateRange`` to the UTC fiscal window it covers.

        Deterministic and clock-free: the wall-date range is localized at
        calendar-midnight in the stored ``cutoff_tz`` (exclusive end), so the
        user's ambient timezone can never enter the period definition (section
        2.4). Never silently widens a request: partial coverage, interior gaps
        and out-of-grid ranges all raise rather than snap to the nearest edge.

        Error precedence: an entirely unmatched range raises
        ``FISCAL_RANGE_UNBOUNDED`` when the calendar predates it and
        ``FISCAL_PERIOD_NOT_FOUND`` otherwise; a matched run that fails to
        cover the request raises ``FISCAL_PERIOD_INCOMPLETE``, except for a
        discontinuity strictly interior to this calendar's own coverage, which
        is a configuration defect and raises ``FISCAL_PERIOD_GAP_DETECTED``.
        """
        if not isinstance(range, DateRange):
            raise TypeError("range must be a DateRange")
        if range.start > range.end:
            raise InvalidDateRangeError(
                "Report period start is after end.",
                {
                    "start": range.start.isoformat(),
                    "end": range.end.isoformat(),
                    "reason": "inverted",
                },
            )

        zone = self._zone()
        start_utc = datetime.combine(range.start, time.min, tzinfo=zone).astimezone(
            timezone.utc
        )
        end_utc = datetime.combine(
            range.end + timedelta(days=1), time.min, tzinfo=zone
        ).astimezone(timezone.utc)

        matched = self.grid.overlapping(start_utc, end_utc)
        coverage = self.coverage_bounds()

        if not matched:
            if coverage is not None and start_utc >= coverage[1]:
                raise DomainError(
                    "the fiscal calendar predates the requested range",
                    "FISCAL_RANGE_UNBOUNDED",
                    {"calendar_id": self.calendar_id, "jurisdiction": self.jurisdiction},
                )
            raise DomainError(
                "no fiscal period overlaps the requested range",
                "FISCAL_PERIOD_NOT_FOUND",
                {"calendar_id": self.calendar_id, "jurisdiction": self.jurisdiction},
            )

        if matched[0].start_utc > start_utc or matched[-1].end_utc < end_utc:
            raise DomainError(
                "the requested range extends beyond the periods loaded in this calendar",
                "FISCAL_PERIOD_INCOMPLETE",
                {"calendar_id": self.calendar_id, "period_code": matched[0].period_code},
            )

        self._check_contiguous(matched, coverage)

        label = self._fiscal_label(matched)
        if _PERIOD_LABEL_RE.fullmatch(label) is None:
            # Cap/charset mirrors PeriodBoundary: fail here with a calendar-
            # scoped code rather than as an opaque boundary rejection.
            raise DomainError(
                "generated fiscal label is malformed or exceeds 32 characters",
                "FISCAL_LABEL_OVERFLOW",
                {"calendar_id": self.calendar_id, "fiscal_year": matched[0].fiscal_year},
            )

        return PeriodBoundary(start_utc, end_utc, label, self.calendar_id, self.cutoff_tz)

    def period_for(self, instant_utc: datetime) -> FiscalPeriod:
        """The period containing ``instant_utc``; raises ``FISCAL_PERIOD_NOT_FOUND``."""
        instant = _as_utc(instant_utc, "instant_utc")
        period = self.grid.period_at(instant)
        if period is None:
            raise DomainError(
                "no fiscal period contains the given instant",
                "FISCAL_PERIOD_NOT_FOUND",
                {"calendar_id": self.calendar_id},
            )
        return period

    def fiscal_year_of(self, instant_utc: datetime) -> int:
        """Fiscal year of the period containing ``instant_utc``."""
        return self.period_for(instant_utc).fiscal_year

    def label_for(self, instant_utc: datetime) -> str:
        """Display label (e.g. ``FY2024 Q3``) of the period containing the instant."""
        return self.period_for(instant_utc).label

    def periods_for_fiscal_year(self, fy: int) -> tuple[FiscalPeriod, ...]:
        """All periods belonging to fiscal year ``fy``, in calendar order."""
        return tuple(p for p in self.periods if p.fiscal_year == fy)

    def fiscal_year_bounds(self, fy: int) -> tuple[datetime, datetime]:
        """``(earliest start_utc, latest end_utc)`` of fiscal year ``fy``."""
        periods = self.periods_for_fiscal_year(fy)
        if not periods:
            raise DomainError(
                "fiscal year is not covered by this calendar",
                "FISCAL_PERIOD_NOT_FOUND",
                {"calendar_id": self.calendar_id, "fiscal_year": fy},
            )
        return (
            min(p.start_utc for p in periods),
            max(p.end_utc for p in periods),
        )

    def is_holiday(self, d: date) -> bool:
        """Whether a calendar date is a configured holiday (metadata only)."""
        if isinstance(d, datetime) or not isinstance(d, date):
            raise DomainError(
                "is_holiday expects a datetime.date",
                "CALENDAR_HOLIDAY_NAIVE",
                {"element_type": type(d).__name__},
            )
        return d in self.holidays

    def is_holiday_range(self, range: DateRange) -> bool:
        """Whether any configured holiday falls inside the inclusive date range.

        Holidays never move period boundaries -- they only annotate report
        metadata so a period cut off at a jurisdictional holiday reads correctly.
        """
        if not isinstance(range, DateRange):
            raise TypeError("range must be a DateRange")
        return any(range.start <= holiday <= range.end for holiday in self.holidays)

    def coverage_bounds(self) -> tuple[datetime, datetime] | None:
        """Outermost covered instants ``(first start_utc, last end_utc)`` or None."""
        if not self.periods:
            return None
        return (self.periods[0].start_utc, self.periods[-1].end_utc)

    def supersede_with(self, changes: Mapping[str, Any]) -> FiscalCalendar:
        """Return a validated copy carrying ``changes`` with ``version`` + 1.

        Pure factory: never mutates ``self`` (which is frozen anyway), so
        holders of this snapshot -- an in-flight generation, a cached entry --
        are unaffected. The returned instance is the new active version
        (``superseded_by`` is None); the repository stamps the previous row's
        ``superseded_by`` with the new version's identifier inside its
        compare-and-set transaction. Identity, the version counter and the
        supersession pointer cannot be supplied by a request body: accepting
        them would let an admin payload rewrite provenance (CWE-472).
        """
        if not isinstance(changes, Mapping):
            raise DomainError(
                "changes must be a mapping of field names to values",
                "CALENDAR_UNKNOWN_CHANGE",
            )

        unknown = sorted(key for key in changes if key not in _MUTABLE_FIELDS)
        if unknown:
            managed = [key for key in unknown if key in _MANAGED_FIELDS]
            if managed:
                raise DomainError(
                    "fields are managed and cannot be superseded: "
                    + ", ".join(managed),
                    "CALENDAR_FIELD_IMMUTABLE",
                    {"fields": managed},
                )
            raise DomainError(
                "unknown fiscal-calendar fields: " + ", ".join(unknown),
                "CALENDAR_UNKNOWN_CHANGE",
                {"fields": unknown},
            )

        candidate = replace(
            self, **dict(changes), version=self.version + 1, superseded_by=None
        )
        candidate.validate()
        return candidate

    def summary(self) -> dict[str, Any]:
        """Data-minimized projection for ``FiscalCalendarDTO`` mapping.

        Deliberately excludes period rows and holiday contents: list/summary
        responses need identifiers, the version chain and coverage counts; the
        full period table is served by the dedicated detail endpoint.
        """
        return {
            "calendar_id": self.calendar_id,
            "jurisdiction": self.jurisdiction,
            "name": self.name,
            "fy_start_month": self.fy_start_month,
            "cutoff_tz": self.cutoff_tz,
            "currency_code": self.currency_code,
            "version": self.version,
            "active": self.active,
            "superseded_by": self.superseded_by,
            "effective_from_utc": (
                None
                if self.effective_from_utc is None
                else self.effective_from_utc.isoformat()
            ),
            "period_count": len(self.periods),
            "holiday_count": len(self.holidays),
        }

    def _zone(self) -> ZoneInfo:
        """Resolve ``cutoff_tz`` behind an allowlist gate, failing as one code.

        The charset/length regex runs before the lookup so malformed strings
        never reach the tz database, and every lookup failure folds into
        ``CUTOFF_TZ_UNKNOWN`` uniformly -- discriminating ValueError/KeyError/
        OSError would turn this into a timezone-database probe oracle (CWE-200).
        """
        if not isinstance(self.cutoff_tz, str) or (
            _CUTOFF_TZ_RE.fullmatch(self.cutoff_tz) is None
        ):
            raise DomainError(
                "cutoff_tz must be a well-formed IANA zone name",
                "CUTOFF_TZ_UNKNOWN",
                {"field": "cutoff_tz", "cutoff_tz_type": type(self.cutoff_tz).__name__},
            )
        try:
            return ZoneInfo(self.cutoff_tz)
        except Exception as exc:
            raise DomainError(
                "cutoff_tz is not a known IANA timezone",
                "CUTOFF_TZ_UNKNOWN",
                {"field": "cutoff_tz"},
            ) from exc

    def _check_contiguous(
        self,
        matched: tuple[FiscalPeriod, ...],
        coverage: tuple[datetime, datetime] | None,
    ) -> None:
        """Reject a matched run whose periods do not tile the request.

        A hole touching either edge of the calendar's own coverage means the
        grid was simply not loaded far enough for this request (incomplete
        load, caller-correctable); a hole strictly interior to the calendar's
        coverage is a misconfiguration in the calendar itself.
        """
        for current, following in zip(matched, matched[1:]):
            if current.adjacent_to(following):
                continue
            interior = (
                coverage is not None
                and current.end_utc > coverage[0]
                and following.start_utc < coverage[1]
            )
            if interior:
                raise DomainError(
                    "fiscal calendar contains an interior period gap",
                    "FISCAL_PERIOD_GAP_DETECTED",
                    {
                        "calendar_id": self.calendar_id,
                        "period_codes": [current.period_code, following.period_code],
                    },
                )
            raise DomainError(
                "the periods loaded for this range are not contiguous",
                "FISCAL_PERIOD_INCOMPLETE",
                {
                    "calendar_id": self.calendar_id,
                    "period_codes": [current.period_code, following.period_code],
                },
            )

    @staticmethod
    def _fiscal_label(matched: tuple[FiscalPeriod, ...]) -> str:
        """Build the stable ``fiscal_label`` for a contiguous matched run.

        Pure f-strings with fixed specifiers -- no strftime locale directives,
        no locale formatting -- so labels are byte-stable across machines:
        one period -> its own label; one fiscal year -> ``FY2024 Q1-Q3`` (or
        ``FY2024 M01-M06``); across years -> ``FY2023 Q4-FY2024 Q2``. Falls
        back to the endpoints' own labels when neither carries an ordinal.
        """
        if len(matched) == 1:
            return matched[0].label
        first, last = matched[0], matched[-1]
        first_unit = _period_unit(first)
        last_unit = _period_unit(last)
        if first_unit and last_unit:
            if first.fiscal_year == last.fiscal_year:
                return f"FY{first.fiscal_year:04d} {first_unit}{_EN_DASH}{last_unit}"
            return (
                f"FY{first.fiscal_year:04d} {first_unit}{_EN_DASH}"
                f"FY{last.fiscal_year:04d} {last_unit}"
            )
        return f"{first.label}{_EN_DASH}{last.label}"
