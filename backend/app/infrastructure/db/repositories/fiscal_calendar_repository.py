"""SQL adapter for the ``FiscalCalendar`` aggregate (Configuration context).

One indexed SELECT resolves the jurisdiction calendar on the generation hot
path: period and holiday tables ride as JSONB columns on the parent row, so no
child-table load exists to regress into an N+1 against the 10 s p95 SLA.
Hydration re-asserts the aggregate's own ``validate()`` — stored-config
corruption surfaces as a calendar-scoped ``DomainError`` here, at the
persistence boundary, never as a silently wrong period downstream.

Writes are versioned supersessions scoped to the caller's Unit of Work: the
adapter never opens, commits, rolls back, or closes the injected session, and
the row lock taken inside ``upsert`` serializes concurrent admin edits without
ever touching the lock-free read path.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.application.ports.repositories import FiscalCalendarRepository
from app.domain.entities.fiscal_calendar import FiscalCalendar, FiscalPeriod
from app.domain.errors import DomainError, NotFoundError
from app.infrastructure.db.models import FiscalCalendarORM

__all__ = ["SqlFiscalCalendarRepository"]

_LOGGER = logging.getLogger(__name__)

# Same allowlist the aggregate applies (fiscal_calendar._JURISDICTION_RE):
# validated here so a malformed identifier is refused before the query
# planner ever sees it (CWE-20).
_JURISDICTION_RE = re.compile(r"[A-Z]{2}(?:-[A-Z]{2})?")

# Defense-in-depth against stored-JSONB bloat (CWE-770): DTO validation caps
# admin payloads far below this, but hydration and writes must survive a write
# path that bypassed the DTO layer.
_MAX_JSONB_BYTES = 64 * 1024

_MAX_ACTOR_CHARS = 128

# Single-organization deployment: jurisdictions are bounded; the cap keeps a
# polluted table from turning list_all() into an unbounded result set.
_LIST_ALL_ROW_CAP = 50

_PERIOD_KEYS = frozenset(
    {
        "period_code",
        "label",
        "fiscal_year",
        "quarter",
        "month_sequence",
        "start_utc",
        "end_utc",
    }
)


def _require_jurisdiction(value: Any) -> str:
    """Return ``value`` as a canonical jurisdiction code or refuse it."""
    if not isinstance(value, str) or _JURISDICTION_RE.fullmatch(value) is None:
        raise DomainError(
            "jurisdiction must be an ISO-3166 style code (e.g. DE, US-DE)",
            "INVALID_JURISDICTION_FORMAT",
        )
    return value


def _require_calendar_id(value: Any) -> uuid.UUID:
    """Return ``value`` as the UUID the persistence tier stores for a calendar."""
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise DomainError(
            "calendar_id must be a UUID string",
            "INVALID_CALENDAR_ID_FORMAT",
        ) from exc


def _require_actor_id(actor_id: Any) -> str:
    """Refuse an upsert whose audit record would have no accountable actor."""
    if (
        not isinstance(actor_id, str)
        or not actor_id.strip()
        or len(actor_id) > _MAX_ACTOR_CHARS
    ):
        raise DomainError(
            "upsert requires the authenticated actor id for the audit record",
            "MISSING_ACTOR_ID",
        )
    return actor_id


def _enforce_jsonb_budget(periods_json: list[dict[str, Any]], holidays_json: list[str], calendar_id: str) -> None:
    """Cap the serialized JSONB documents before read or write (CWE-770)."""
    for column, payload in (("periods", periods_json), ("holidays", holidays_json)):
        if len(json.dumps(payload, separators=(",", ":"))) > _MAX_JSONB_BYTES:
            raise DomainError(
                f"stored fiscal-calendar {column} document exceeds the size cap",
                "FISCAL_CALENDAR_BLOATED",
                {"calendar_id": calendar_id, "field": column},
            )


def _period_to_dict(period: FiscalPeriod) -> dict[str, Any]:
    """Serialize one owned ``FiscalPeriod`` into its JSONB document shape."""
    return {
        "period_code": period.period_code,
        "label": period.label,
        "fiscal_year": period.fiscal_year,
        "quarter": period.quarter,
        "month_sequence": period.month_sequence,
        "start_utc": period.start_utc.isoformat(),
        "end_utc": period.end_utc.isoformat(),
    }


def _period_from_dict(payload: Any, calendar_id: str) -> FiscalPeriod:
    """Rebuild a ``FiscalPeriod`` from JSONB, rejecting foreign structure.

    Exact key-set and type checks before any domain construction keep a
    tampered or migration-mangled document from materialising as a plausible
    but wrong period (CWE-502).
    """
    if not isinstance(payload, dict) or frozenset(payload) != _PERIOD_KEYS:
        raise DomainError(
            "stored fiscal period document has an unexpected structure",
            "FISCAL_CALENDAR_CORRUPT",
            {"calendar_id": calendar_id},
        )
    try:
        start_utc = datetime.fromisoformat(payload["start_utc"])
        end_utc = datetime.fromisoformat(payload["end_utc"])
    except (ValueError, TypeError) as exc:
        raise DomainError(
            "stored fiscal period document has malformed timestamps",
            "FISCAL_CALENDAR_CORRUPT",
            {"calendar_id": calendar_id, "period_code": str(payload.get("period_code"))},
        ) from exc
    return FiscalPeriod(
        period_code=payload["period_code"],
        label=payload["label"],
        fiscal_year=payload["fiscal_year"],
        quarter=payload["quarter"],
        month_sequence=payload["month_sequence"],
        start_utc=start_utc,
        end_utc=end_utc,
    )


def _holiday_from_iso(value: Any, calendar_id: str) -> date:
    """Parse one JSONB holiday entry; malformed documents fail closed."""
    try:
        return date.fromisoformat(value)
    except (ValueError, TypeError) as exc:
        raise DomainError(
            "stored fiscal-calendar holiday document has malformed dates",
            "FISCAL_CALENDAR_CORRUPT",
            {"calendar_id": calendar_id},
        ) from exc


class SqlFiscalCalendarRepository(FiscalCalendarRepository):
    """PostgreSQL-backed ``FiscalCalendar`` repository (single-query reads)."""

    def __init__(self, session: Session) -> None:
        # The caller's Unit of Work owns commit/rollback; this adapter only
        # flushes within the ambient transaction.
        self._session = session

    def get(self, calendar_id: str) -> FiscalCalendar:
        """Resolve one calendar by its identifier; raises ``NotFoundError`` if absent."""
        parsed_id = _require_calendar_id(calendar_id)
        row = self._session.scalars(
            select(FiscalCalendarORM).where(FiscalCalendarORM.calendar_id == parsed_id)
        ).first()
        if row is None:
            _LOGGER.warning(
                "fiscal_calendar_not_found",
                extra={"calendar_id": str(parsed_id)},
            )
            raise NotFoundError(
                "fiscal calendar not found",
                {"resource_type": "fiscal_calendar", "resource_id": str(parsed_id)},
            )
        return self._hydrate(row)

    def get_for_jurisdiction(self, jurisdiction: str) -> FiscalCalendar:
        """The generation engine's calendar resolution path for ``jurisdiction``.

        A jurisdiction without a configured calendar is a hard generation
        precondition failure: a typed error is raised, never a ``None`` or an
        implicit default that could leak another jurisdiction's periods.
        """
        code = _require_jurisdiction(jurisdiction)
        row = self._session.scalars(
            select(FiscalCalendarORM).where(FiscalCalendarORM.jurisdiction == code)
        ).first()
        if row is None:
            # Uniform message for absent-vs-inactive rows: no existence oracle.
            _LOGGER.warning("fiscal_calendar_missing", extra={"jurisdiction": code})
            raise DomainError(
                "no fiscal calendar is configured for this jurisdiction",
                "FISCAL_CALENDAR_MISSING",
                {"jurisdiction": code},
            )
        calendar = self._hydrate(row)
        _LOGGER.debug(
            "fiscal_calendar_resolved",
            extra={
                "jurisdiction": code,
                "calendar_id": calendar.calendar_id,
                "version": calendar.version,
            },
        )
        return calendar

    def upsert(self, calendar: FiscalCalendar, actor_id: str) -> FiscalCalendar:
        """Insert or version-supersede the jurisdiction's calendar row.

        The existing row is locked ``FOR UPDATE`` so two concurrent admin
        edits cannot lose an increment; the persisted ``version`` (never a
        client-supplied one) is what the returned entity — and therefore the
        caller's audit record and ``CalendarUpdated`` event — cites.
        """
        actor = _require_actor_id(actor_id)
        jurisdiction = _require_jurisdiction(calendar.jurisdiction)
        if (
            isinstance(calendar.version, bool)
            or not isinstance(calendar.version, int)
            or calendar.version < 1
        ):
            raise DomainError(
                "fiscal calendar version must be a positive integer",
                "INVALID_CALENDAR_VERSION",
                {"calendar_id": calendar.calendar_id},
            )

        periods_json = [_period_to_dict(p) for p in calendar.periods]
        holidays_json = [day.isoformat() for day in calendar.holidays]
        _enforce_jsonb_budget(periods_json, holidays_json, calendar.calendar_id)

        existing = self._session.scalars(
            select(FiscalCalendarORM)
            .where(FiscalCalendarORM.jurisdiction == jurisdiction)
            .with_for_update()
        ).first()

        if existing is None:
            row = FiscalCalendarORM(
                calendar_id=_require_calendar_id(calendar.calendar_id),
                jurisdiction=jurisdiction,
                fy_start_month=calendar.fy_start_month,
                periods=periods_json,
                holidays=holidays_json,
                cutoff_tz=calendar.cutoff_tz,
                version=1,
            )
            self._session.add(row)
        else:
            # Monotonic increment off the locked row's stored version: the
            # input snapshot's version never participates (CWE-362).
            existing.fy_start_month = calendar.fy_start_month
            existing.periods = periods_json
            existing.holidays = holidays_json
            existing.cutoff_tz = calendar.cutoff_tz
            existing.version = existing.version + 1
            existing.updated_at_utc = datetime.now(timezone.utc)
            row = existing

        try:
            self._session.flush()
        except IntegrityError as exc:
            # Race against a concurrent insert for the same jurisdiction; the
            # use case retries inside a fresh transaction.
            _LOGGER.warning(
                "fiscal_calendar_upsert_conflict",
                extra={"jurisdiction": jurisdiction, "actor_id": actor},
            )
            raise DomainError(
                "a fiscal calendar already exists for this jurisdiction; retry",
                "FISCAL_CALENDAR_CONFLICT",
                {"jurisdiction": jurisdiction},
            ) from exc

        calendar = self._hydrate(row)
        _LOGGER.info(
            "fiscal_calendar_upserted",
            extra={
                "jurisdiction": jurisdiction,
                "calendar_id": calendar.calendar_id,
                "version": calendar.version,
                "actor_id": actor,
            },
        )
        return calendar

    def list_all(self) -> list[FiscalCalendar]:
        """Unscoped list. Caller MUST hold Admin or Compliance scope. See ManageConfigurationUseCase."""
        rows = self._session.scalars(
            select(FiscalCalendarORM)
            .order_by(FiscalCalendarORM.jurisdiction)
            .limit(_LIST_ALL_ROW_CAP)
        ).all()
        return [self._hydrate(row) for row in rows]

    def _hydrate(self, row: FiscalCalendarORM) -> FiscalCalendar:
        """Map an ORM row to a fully validated domain aggregate, then expunge it.

        ``FiscalCalendar.validate()`` runs post-construction so corrupted
        stored JSONB raises here with the ``calendar_id`` attached, and the
        ORM row never escapes the adapter (expunged from the identity map).
        """
        calendar_id = str(row.calendar_id)
        try:
            periods = list(row.periods or [])
            holidays = list(row.holidays or [])
            _enforce_jsonb_budget(periods, holidays, calendar_id)
            calendar = FiscalCalendar(
                calendar_id=calendar_id,
                jurisdiction=row.jurisdiction,
                name=f"{row.jurisdiction} Fiscal Calendar",
                fy_start_month=row.fy_start_month,
                periods=tuple(
                    _period_from_dict(item, calendar_id) for item in periods
                ),
                holidays=tuple(
                    _holiday_from_iso(item, calendar_id) for item in holidays
                ),
                cutoff_tz=row.cutoff_tz,
                # Non-persisted aggregate context: row presence is the
                # liveness marker, the chain pointer is the row's own
                # versioned identity, and no activation date is stored.
                currency_code="USD",
                version=row.version,
                active=True,
                superseded_by=None,
                effective_from_utc=None,
            )
            calendar.validate()
        except DomainError as exc:
            if exc.code == "FISCAL_CALENDAR_CORRUPT":
                raise
            raise DomainError(
                "stored fiscal calendar failed domain validation",
                "FISCAL_CALENDAR_CORRUPT",
                {"calendar_id": calendar_id, "reason": exc.code},
            ) from exc
        self._session.expunge(row)
        return calendar
