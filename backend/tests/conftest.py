"""Shared pytest fixtures: factories, containerized infrastructure, determinism seams.

Test-support layer, peer of ``app/`` and never imported by production code. Everything
downstream (domain -> e2e) consumes the canonical identities, the in-memory repository
suite, and the deterministic clock/snapshot pair that makes the "identical inputs ->
identical outputs" invariant assertable rather than aspirational.

Domain objects are always built through the aggregates' public APIs (constructors and
transition methods), never by attribute surgery, so invariant enforcement is exercised
by the test data itself.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import inspect
import itertools
import json
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import pytest

from app.config import Settings
from app.domain.entities.fiscal_calendar import FiscalCalendar
from app.domain.entities.report import Report
from app.domain.entities.report_template import ReportTemplate
from app.domain.entities.user import DataRestriction, Role, User
from app.domain.value_objects.currency_amount import CurrencyAmount
from app.domain.value_objects.date_range import DateRange as DateRangeValue

try:  # source-data corpus rows
    from app.domain.entities.financial_record import FinancialTransaction
except ImportError:  # pragma: no cover
    FinancialTransaction = None

try:  # audit entry captured by the outbox list
    from app.domain.entities.audit_log_entry import AuditLogEntry
except ImportError:  # pragma: no cover
    AuditLogEntry = None

try:
    from app.application.ports import repositories as _ports
except ImportError:  # pragma: no cover
    _ports = None

try:
    from app.application.ports.unit_of_work import UnitOfWork as UnitOfWorkPort
except ImportError:  # pragma: no cover
    UnitOfWorkPort = object

try:
    from app.infrastructure.db.unit_of_work import SqlUnitOfWork
except ImportError:  # pragma: no cover
    SqlUnitOfWork = None

try:
    from app.infrastructure.cache.redis_cache import RedisCache
except ImportError:  # pragma: no cover
    RedisCache = None

try:
    from testcontainers.postgres import PostgresContainer
    from testcontainers.redis import RedisContainer
except ImportError:  # pragma: no cover
    PostgresContainer = None
    RedisContainer = None

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import jwt as pyjwt
except ImportError:  # pragma: no cover
    serialization = None
    rsa = None
    pyjwt = None

# -------------------------------------------------------------------------- constants

DETERMINISTIC_NOW = datetime(2024, 6, 30, tzinfo=timezone.utc)
DETERMINISTIC_SNAPSHOT_ID = "SNAP-TEST-00000000"
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50

TEST_JWT_ISSUER = "http://test-issuer.local/"
TEST_JWT_AUDIENCE = "test-audience"
TEST_JWT_KID = "test-key-1"
_ALLOWED_JWT_ALGS = frozenset({"RS256", "RS384", "RS512"})

VALID_REPORT_TYPES = (
    "income_statement",
    "balance_sheet",
    "cash_flow",
    "trial_balance",
    "consolidated",
)

# Non-overlapping row-level scopes per role, in a namespace that cannot collide with
# production ids. None means "unrestricted within role scope", which is Admin's case.
CANONICAL_SCOPES: Mapping[Role, frozenset[str] | None] = {
    Role.VIEWER: frozenset({"ACC-0001", "ACC-0002", "ACC-0003", "ACC-0004"}),
    Role.GENERATOR: frozenset({"ACC-0001", "ACC-0002"}),
    Role.APPROVER: frozenset({"ACC-0003", "ACC-0004"}),
    Role.ADMIN: None,
}

_SEQ = itertools.count(1)


def _is_prod_like(value: object) -> bool:
    """True when a string carries production secret or production endpoint material."""
    text = str(value)
    lowered = text.lower()
    return (
        ("BEGIN" in text and "PRIVATE KEY" in text)
        or "sk-live-" in lowered
        or "prod." in lowered
        or ".amazonaws.com" in lowered
    )


# ------------------------------------------------------------- entity construction


def _pick_field(cls: type, *candidates: str) -> str | None:
    """Return which of ``candidates`` the dataclass actually declares, if any."""
    if not dataclasses.is_dataclass(cls):
        return None
    names = {f.name for f in dataclasses.fields(cls) if getattr(f, "init", True)}
    for candidate in candidates:
        if candidate in names:
            return candidate
    return None


def _fallback_for(field_name: str, annotation: Any, index: int) -> Any:
    """Synthetic value for a required field no factory names explicitly.

    Deriving from dataclass metadata keeps the factories working across entity
    refactors without ever writing to private attributes.
    """
    name = field_name.lower()
    if "id" in name and "valid" not in name:
        return f"TST-{index:06d}-{uuid.uuid4().hex[:8]}"
    if name.endswith(("_at_utc", "_at", "_timestamp")):
        return DETERMINISTIC_NOW
    if name == "email":
        return f"test-user-{index}@example.test"
    if name in {"full_name", "display_name", "name", "label", "title"}:
        return f"Test Record {index}"
    if name == "jurisdiction":
        return "US"
    if name in {"roles", "permissions"}:
        return frozenset()
    if name.startswith(("periods", "holidays", "sections", "rows", "columns", "cells")):
        return []
    if name in {"active", "is_subtotal", "visible_default", "schedule_enabled"}:
        return True
    if name in {"precision", "precision_dp", "amount_dp", "currency_precision"}:
        return 2
    if name.startswith(("rate_precision", "rate_dp")):
        return 4
    if "version" in name:
        return 1
    if name.endswith(("_dp", "_seconds", "_count", "_order", "_month", "_sequence")):
        return 1
    if "amount" in name:
        return CurrencyAmount.zero(2)
    if "currency" in name:
        return "USD"
    if "tz" in name or "timezone" in name:
        return "UTC"
    origin = getattr(annotation, "__origin__", annotation)
    if origin in (frozenset, set):
        return frozenset()
    if origin is list:
        return []
    if origin is tuple:
        return ()
    if origin in (dict, Mapping):
        return {}
    if annotation in (bool, "bool"):
        return True
    if annotation in (int, "int"):
        return 1
    if annotation in (str, "str"):
        return f"test-{name}-{index}"
    return None


def _build(cls: type, /, **overrides: Any) -> Any:
    """Instantiate a domain type from public constructor args plus synthetic defaults.

    Only ``__init__`` parameters are considered and nothing is written after
    construction, so ``__post_init__`` invariants run exactly as in production.
    """
    if not dataclasses.is_dataclass(cls):
        return cls(**overrides)
    index = next(_SEQ)
    declared = {f.name for f in dataclasses.fields(cls) if getattr(f, "init", True)}
    unknown = set(overrides) - declared
    if unknown:
        raise TypeError(f"{cls.__name__} declares no constructor field(s): {sorted(unknown)}")
    kwargs: dict[str, Any] = {}
    for f in dataclasses.fields(cls):
        if not getattr(f, "init", True):
            continue
        if f.name in overrides:
            kwargs[f.name] = overrides[f.name]
        elif f.default is not dataclasses.MISSING:
            continue
        elif f.default_factory is not dataclasses.MISSING:  # type: ignore[misc]
            continue
        else:
            kwargs[f.name] = _fallback_for(f.name, f.type, index)
    return cls(**kwargs)


# ------------------------------------------------------------------------- factories


class UserFactory:
    """Builder for canonical ``User`` principals (four roles, ``.test`` identities)."""

    def __init__(self) -> None:
        self._index = next(_SEQ)
        self._overrides: dict[str, Any] = {}
        self._role: Role = Role.VIEWER
        self._restrictions: tuple[DataRestriction, ...] | None = None

    def with_role(self, role: Role | str) -> "UserFactory":
        """Set one of the four canonical roles; ad-hoc role strings are rejected."""
        self._role = role if isinstance(role, Role) else Role(role)
        return self

    def with_email(self, email: str) -> "UserFactory":
        """Override the synthetic email; the reserved ``.test`` TLD is mandatory."""
        if not email.endswith(".test"):
            raise ValueError("test identities must use the reserved .test TLD")
        self._overrides["email"] = email
        return self

    def with_jurisdiction(self, jurisdiction: str) -> "UserFactory":
        """Override the jurisdiction dimension of the principal."""
        self._overrides["jurisdiction"] = jurisdiction
        return self

    def with_restrictions(self, *restrictions: DataRestriction) -> "UserFactory":
        """Attach explicit row-level restriction rows."""
        self._restrictions = restrictions
        return self

    def build(self) -> User:
        """Build the user, then reconcile the role through the aggregate's own path."""
        overrides: dict[str, Any] = dict(self._overrides)
        overrides.setdefault("user_id", f"usr-{self._index:06d}-{uuid.uuid4().hex[:8]}")
        overrides.setdefault("email", f"test-user-{self._index}@example.test")
        overrides.setdefault("jurisdiction", "US")
        if self._restrictions is not None:
            overrides["restrictions"] = self._restrictions
        user = _build(User, roles=frozenset({self._role}), **overrides)
        # grant_role keeps the SoD guard on the write path even for fixture data.
        if self._role not in user.roles:
            user.grant_role(self._role, granted_by="test-fixture")
        return user


class ReportFactory:
    """Builder for DRAFT ``Report`` artifacts via ``Report.from_assembly``.

    It never yields a sealed artifact: approval must be exercised through the
    aggregate's own transitions so the post-approval immutability invariant stays under
    test.
    """

    def __init__(self, *, sections_factory: Callable[[], Sequence[Any]] | None = None) -> None:
        self._index = next(_SEQ)
        self._sections_factory = sections_factory
        self._overrides: dict[str, Any] = {}
        self._period = DateRangeValue(date(2024, 1, 1), date(2024, 3, 31))
        self._report_type = "income_statement"
        self._idempotency_key = str(uuid.uuid4())

    def with_type(self, report_type: str) -> "ReportFactory":
        """Set the report type from the canonical allowlist."""
        if report_type not in VALID_REPORT_TYPES:
            raise ValueError(f"unknown report type: {report_type!r}")
        self._report_type = report_type
        return self

    def with_period(self, start: date, end: date) -> "ReportFactory":
        """Set the bounded period, rejecting inversions and over-long spans."""
        if type(start) is not date or type(end) is not date:
            raise TypeError("period bounds must be datetime.date")
        if start > end:
            raise ValueError("period start must be <= period end")
        if (end - start).days > 5 * 366:
            raise ValueError("period span exceeds the 5 year maximum")
        self._period = DateRangeValue(start, end)
        return self

    def with_entity(self, entity_id: str) -> "ReportFactory":
        """Set the reporting entity (opaque id)."""
        self._overrides["entity_id"] = entity_id
        return self

    def with_generated_by(self, actor_id: str) -> "ReportFactory":
        """Set the generating principal (the JWT ``sub``)."""
        self._overrides["generated_by"] = actor_id
        return self

    def with_sections(self, *sections: Any) -> "ReportFactory":
        """Attach pre-built ``ReportSection`` objects (built through their own API)."""
        self._overrides["sections"] = list(sections)
        return self

    def with_idempotency_key(self, key: str) -> "ReportFactory":
        """Pin the idempotency key so a collision test can replay it."""
        self._idempotency_key = key
        return self

    def with_snapshot(self, snapshot_id: str) -> "ReportFactory":
        """Bind the source-data snapshot provenance id."""
        self._overrides["data_snapshot_id"] = snapshot_id
        return self

    @property
    def idempotency_key(self) -> str:
        """The idempotency key paired with this artifact (unique per builder)."""
        return self._idempotency_key

    def build(self) -> Report:
        """Assemble the artifact; ``from_assembly`` runs every construction invariant."""
        overrides = dict(self._overrides)
        overrides.setdefault("entity_id", f"ENT-{self._index:06d}")
        overrides.setdefault("generated_by", f"test-user-{self._index}@example.test")
        overrides.setdefault("data_snapshot_id", DETERMINISTIC_SNAPSHOT_ID)
        overrides.setdefault("report_id", str(uuid.uuid4()))
        overrides.setdefault("jurisdiction", "US")
        sections = overrides.pop("sections", None)
        if sections is None:
            sections = list(self._sections_factory()) if self._sections_factory else []
        overrides.setdefault(
            "parameter_hash",
            hashlib.sha256(
                json.dumps(
                    {
                        "report_type": self._report_type,
                        "entity_id": overrides["entity_id"],
                        "period": self._period.canonical_key(),
                        "index": self._index,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest(),
        )
        return Report.from_assembly(
            report_type=self._report_type,
            entity_id=overrides["entity_id"],
            period=self._period,
            filters=_empty_filters(),
            parameter_hash=overrides["parameter_hash"],
            data_snapshot_id=overrides["data_snapshot_id"],
            sections=sections,
            generated_by=overrides["generated_by"],
            report_id=overrides["report_id"],
            jurisdiction=overrides["jurisdiction"],
        )


def _empty_filters() -> Any:
    """Build an empty ``FilterCriteria`` for factory-assembled reports."""
    try:
        from app.domain.value_objects.filter_criteria import FilterCriteria
    except ImportError:  # pragma: no cover
        return None
    return _build(FilterCriteria)


class CalendarFactory:
    """Builder for a jurisdiction's ``FiscalCalendar`` (FY2024, contiguous quarters)."""

    def __init__(self) -> None:
        self._index = next(_SEQ)
        self._overrides: dict[str, Any] = {}

    def with_jurisdiction(self, jurisdiction: str) -> "CalendarFactory":
        """Set the jurisdiction key the calendar governs."""
        self._overrides["jurisdiction"] = jurisdiction
        return self

    def with_periods(self, *periods: Any) -> "CalendarFactory":
        """Override the period-boundary set."""
        self._overrides["periods"] = list(periods)
        return self

    def build(self) -> FiscalCalendar:
        """Build the calendar and run its own invariant checks."""
        overrides = dict(self._overrides)
        overrides.setdefault("jurisdiction", "US")
        overrides.setdefault("calendar_id", f"CAL-{self._index:06d}-{uuid.uuid4().hex[:8]}")
        overrides.setdefault("periods", _fiscal_periods_2024())
        calendar = _build(FiscalCalendar, **overrides)
        validate = getattr(calendar, "validate", None)
        if callable(validate):
            validate()
        return calendar


def _fiscal_periods_2024() -> list[Any]:
    """Four contiguous FY2024 quarterly periods with half-open UTC boundaries."""
    try:
        from app.domain.entities.fiscal_calendar import FiscalPeriod
    except ImportError:  # pragma: no cover
        return []
    bounds = ((1, 4), (4, 7), (7, 10), (10, 1))
    periods = []
    for quarter, (start_month, end_month) in enumerate(bounds, start=1):
        end_year = 2025 if end_month == 1 else 2024
        periods.append(
            _build(
                FiscalPeriod,
                period_code=f"2024-Q{quarter}",
                label=f"FY2024 Q{quarter}",
                fiscal_year=2024,
                quarter=quarter,
                start_utc=datetime(2024, start_month, 1, tzinfo=timezone.utc),
                end_utc=datetime(end_year, end_month, 1, tzinfo=timezone.utc),
            )
        )
    return periods


class TemplateFactory:
    """Builder for governed ``ReportTemplate`` presets with optional schedules."""

    def __init__(self) -> None:
        self._index = next(_SEQ)
        self._overrides: dict[str, Any] = {}

    def with_type(self, report_type: str) -> "TemplateFactory":
        """Set the report type the template presets."""
        if report_type not in VALID_REPORT_TYPES:
            raise ValueError(f"unknown report type: {report_type!r}")
        self._overrides["report_type"] = report_type
        return self

    def with_schedule(self, cron: str) -> "TemplateFactory":
        """Attach a cron-equivalent recurring-generation trigger."""
        self._overrides["schedule_cron"] = cron
        return self

    def build(self) -> ReportTemplate:
        """Build the template through its public constructor."""
        overrides = dict(self._overrides)
        overrides.setdefault("template_id", f"TPL-{self._index:06d}-{uuid.uuid4().hex[:8]}")
        overrides.setdefault("name", f"Test Template {self._index}")
        overrides.setdefault("report_type", "income_statement")
        created_by = _pick_field(ReportTemplate, "created_by")
        if created_by is not None:
            overrides.setdefault(created_by, f"test-user-{self._index}@example.test")
        return _build(ReportTemplate, **overrides)


class TransactionFactory:
    """Builder for source-data ``FinancialTransaction`` rows.

    Amounts are only ever set from decimal strings, integer cents, or the missing
    sentinel — the API exposes no float-taking path, mirroring Module A's fixed-point
    invariant.
    """

    def __init__(self) -> None:
        self._index = next(_SEQ)
        self._overrides: dict[str, Any] = {}
        self._amount: CurrencyAmount = CurrencyAmount.from_str("100.00", 2)

    def with_account(self, account_code: str) -> "TransactionFactory":
        """Set the ledger account code."""
        self._overrides["account_code"] = account_code
        return self

    def with_amount_from_str(self, literal: str, precision: int = 2) -> "TransactionFactory":
        """Set the amount from a decimal string (2 dp currency, 4 dp rates)."""
        if precision not in (2, 4):
            raise ValueError("only 2 dp currency and 4 dp rate precision are allowed")
        self._amount = CurrencyAmount.from_str(literal, precision)
        return self

    def with_cents(self, cents: int) -> "TransactionFactory":
        """Set an exact 2 dp amount from integer cents."""
        self._amount = CurrencyAmount.from_cents(cents)
        return self

    def with_missing_amount(self) -> "TransactionFactory":
        """Set the missing-data sentinel (never a coerced zero)."""
        self._amount = CurrencyAmount.MISSING
        return self

    def with_dimension(self, field_name: str, value: Any) -> "TransactionFactory":
        """Set an optional analysis dimension (department, cost centre, entity)."""
        self._overrides[field_name] = value
        return self

    def build(self) -> Any:
        """Build the transaction record at the deterministic posting instant."""
        if FinancialTransaction is None:  # pragma: no cover
            pytest.skip("financial_record domain entity unavailable")
        overrides = dict(self._overrides)
        overrides.setdefault("account_code", f"ACC-{self._index:04d}")
        overrides.setdefault("amount", self._amount)
        posted_field = _pick_field(
            FinancialTransaction, "posted_at_utc", "posted_at", "posted_date"
        )
        if posted_field is not None:
            overrides.setdefault(posted_field, DETERMINISTIC_NOW)
        journal_field = _pick_field(FinancialTransaction, "journal_ref", "journal_id")
        if journal_field is not None:
            overrides.setdefault(journal_field, f"JE-2024-{self._index:06d}")
        return _build(FinancialTransaction, **overrides)


# ---------------------------------------------------------- in-memory repositories


class ConcurrentGenerationConflict(Exception):
    """Raised when a resource is already locked for the same entity/period key."""


@dataclass(frozen=True, slots=True)
class SimplePage:
    """Fallback cursor page used when the ports module does not expose one."""

    items: tuple[Any, ...]
    next_cursor: str | None = None
    has_more: bool = False


def _page(items: Sequence[Any], cursor: str | None, limit: int) -> Any:
    """Apply the shared cursor contract: limit <= 200, opaque base64 offset cursor."""
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    if limit > MAX_PAGE_SIZE:
        raise ValueError(f"limit must not exceed {MAX_PAGE_SIZE}")
    start = 0
    if cursor is not None:
        try:
            start = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("invalid cursor") from exc
    window = list(items[start : start + limit])
    has_more = start + limit < len(items)
    next_cursor = (
        base64.urlsafe_b64encode(str(start + limit).encode("ascii")).decode("ascii")
        if has_more
        else None
    )
    port_page = getattr(_ports, "CursorPage", None) if _ports is not None else None
    if inspect.isclass(port_page):
        try:
            return port_page(items=window, next_cursor=next_cursor, has_more=has_more)
        except TypeError:
            pass
    return SimplePage(items=tuple(window), next_cursor=next_cursor, has_more=has_more)


class _InMemoryStore:
    """Dict-backed store with a per-instance lock (safe under parallel test threads)."""

    def __init__(self) -> None:
        self._store: dict[Any, Any] = {}
        self._order: list[Any] = []
        self._lock = threading.RLock()
        self._locked: set[Any] = set()

    def release_lock(self, key: Any) -> None:
        """Release a simulated row lock held on ``key``."""
        with self._lock:
            self._locked.discard(key)

    def _acquire(self, key: Any) -> None:
        with self._lock:
            if key in self._locked:
                raise ConcurrentGenerationConflict(f"{key} is already locked")
            self._locked.add(key)

    def _all(self) -> list[Any]:
        with self._lock:
            return [self._store[key] for key in self._order]

    def _put(self, identity: Any, entity: Any) -> Any:
        with self._lock:
            self._store[identity] = entity
            if identity not in self._order:
                self._order.append(identity)
        return entity


def _port_base(name: str) -> type:
    """Bind an in-memory repository to its port ABC when the ports module exists."""
    port = getattr(_ports, name, None) if _ports is not None else None
    return port if inspect.isclass(port) else object


def _generic_method(name: str) -> Callable[..., Any]:
    """Generate a contract-shaped method for a port method the adapter leaves unrefined."""

    def method(self: Any, *args: Any, **kwargs: Any) -> Any:
        lowered = name.lower()
        if "save" in lowered or lowered in {"create", "add", "record", "insert"}:
            entity = args[0] if args else None
            identity: Any = next(_SEQ)
            for attribute in (
                "report_id",
                "user_id",
                "template_id",
                "calendar_id",
                "job_id",
                "key",
                "entry_id",
            ):
                found = getattr(entity, attribute, None)
                if found is not None:
                    identity = found
                    break
            return self._put(identity, entity)
        if lowered.startswith(("get", "find")):
            if not args:
                return None
            if kwargs.get("lock"):
                self._acquire(args[0])
            return self._store.get(args[0])
        if lowered.startswith(("list", "query", "search", "page")):
            return _page(self._all(), kwargs.get("cursor"), kwargs.get("limit", DEFAULT_PAGE_SIZE))
        return None

    method.__name__ = name
    return method


def _has_own_implementation(cls: type, name: str) -> bool:
    """Whether ``cls`` (or a mixin it declares) already implements ``name`` concretely."""
    for klass in cls.__mro__:
        if klass in (cls, object):
            continue
        attribute = klass.__dict__.get(name)
        if attribute is not None and not getattr(attribute, "__isabstractmethod__", False):
            return True
    return False


def _fulfill_abstracts(cls: type) -> type:
    """Attach contract-shaped stubs for port methods this adapter leaves unrefined."""
    for name in sorted(set(getattr(cls, "__abstractmethods__", frozenset()))):
        if not _has_own_implementation(cls, name):
            setattr(cls, name, _generic_method(name))
    cls.__abstractmethods__ = frozenset()
    return cls


@_fulfill_abstracts
class InMemoryReportRepository(_port_base("ReportRepository"), _InMemoryStore):
    """In-memory report store mirroring the SQL adapter's cursor and lock semantics."""

    def __init__(self) -> None:
        _InMemoryStore.__init__(self)
        self._by_entity_period: dict[tuple[Any, ...], Any] = {}

    def save(self, report: Report) -> Report:
        """Persist ``report`` by id, refusing a duplicate locked entity/period key."""
        period = getattr(report, "period", None)
        key = (
            getattr(report, "entity_id", None),
            getattr(period, "start", None),
            getattr(period, "end", None),
        )
        with self._lock:
            holder = self._by_entity_period.get(key)
            if holder is not None and holder != report.report_id and key in self._locked:
                raise ConcurrentGenerationConflict(
                    "concurrent generation for the same entity/period"
                )
            self._by_entity_period[key] = report.report_id
        return self._put(report.report_id, report)

    def get_by_id(self, report_id: Any, *, lock: bool = False) -> Report | None:
        """Fetch an artifact, optionally taking the simulated row lock."""
        if lock:
            self._acquire(report_id)
        with self._lock:
            return self._store.get(report_id)

    def get_with_lock(self, report_id: Any) -> Report | None:
        """Fetch an artifact and hold its row lock until ``release_lock``."""
        return self.get_by_id(report_id, lock=True)

    def list(
        self,
        *,
        entity_id: Any = None,
        from_date: Any = None,
        to_date: Any = None,
        report_type: Any = None,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> Any:
        """Cursor-paged listing; predicates mirror the SQL adapter's filters."""
        reports = self._all()
        filtered = [
            report
            for report in reports
            if (entity_id is None or report.entity_id == entity_id)
            and (report_type is None or report.report_type == report_type)
            and (
                from_date is None
                or getattr(getattr(report, "period", None), "end", None) >= from_date
            )
            and (
                to_date is None
                or getattr(getattr(report, "period", None), "start", None) <= to_date
            )
        ]
        return _page(filtered, cursor, limit)


@_fulfill_abstracts
class InMemoryAuditLogRepository(_port_base("AuditLogRepository"), _InMemoryStore):
    """Append-only audit store: deliberately exposes no update/delete/save path."""

    _FORBIDDEN = frozenset({"update", "delete", "remove", "save", "purge", "truncate"})

    def append(self, entry: Any) -> Any:
        """Append one immutable entry — the only write path this store has."""
        identity = getattr(entry, "entry_id", None)
        if identity is None:
            with self._lock:
                identity = len(self._order) + 1
        return self._put(identity, entry)

    def query(self, **filters: Any) -> list[Any]:
        """Return appended entries in insertion order, optionally attribute-filtered."""
        entries = self._all()
        for attribute, expected in filters.items():
            if expected is None:
                continue
            entries = [e for e in entries if getattr(e, attribute, None) == expected]
        return list(entries)

    def list(self, *, cursor: str | None = None, limit: int = DEFAULT_PAGE_SIZE) -> Any:
        """Cursor-paged audit trail, in append order."""
        return _page(self._all(), cursor, limit)

    def __getattribute__(self, name: str) -> Any:
        if name in object.__getattribute__(self, "_FORBIDDEN"):
            raise AttributeError("AuditLogRepository is append-only")
        return super().__getattribute__(name)


def _in_memory_repo_class(port_name: str) -> type:
    """Generic dict-backed adapter satisfying every abstract method of ``port_name``."""
    base = _port_base(port_name)
    names = sorted(set(getattr(base, "__abstractmethods__", frozenset())))
    if not names:
        names = ["save", "get_by_id", "list"]
    namespace: dict[str, Any] = {"__init__": lambda self: _InMemoryStore.__init__(self)}
    namespace.update({name: _generic_method(name) for name in names})
    return _fulfill_abstracts(type(f"InMemory{port_name}", (base, _InMemoryStore), namespace))


class InMemoryUnitOfWork(UnitOfWorkPort):  # type: ignore[misc,valid-type]
    """In-memory UnitOfWork with outbox capture; zero I/O for application-layer tests.

    Row-level-security WHERE clauses are injected at the SQL repository adapter, so
    they are NOT exercised here — RLS tests must consume the ``uow`` fixture instead.
    """

    def __init__(self) -> None:
        self._outbox: list[Any] = []
        self._lock = threading.RLock()
        self.commits = 0
        self.rollbacks = 0
        self.flushed_outbox: list[Any] = []
        self.reports = InMemoryReportRepository()
        self.audit_log = InMemoryAuditLogRepository()
        self.users = _in_memory_repo_class("UserRepository")()
        self.templates = _in_memory_repo_class("ReportTemplateRepository")()
        self.calendars = _in_memory_repo_class("FiscalCalendarRepository")()
        self.jobs = _in_memory_repo_class("GenerationJobRepository")()
        self.idempotency = _in_memory_repo_class("IdempotencyKeyRepository")()

    @property
    def outbox(self) -> tuple[Any, ...]:
        """Captured outbox entries, handed out read-only."""
        with self._lock:
            return tuple(self._outbox)

    def write_audit_outbox(self, entry: Any) -> None:
        """Capture a full audit event for the flush step (no worker thread needed)."""
        with self._lock:
            self._outbox.append(entry)

    def commit(self) -> None:
        """Count the commit and transfer captured entries to the flushed outbox."""
        with self._lock:
            self.commits += 1
            self.flushed_outbox.extend(self._outbox)
            self._outbox = []

    def rollback(self) -> None:
        """Count the rollback and discard captured entries (never transferred)."""
        with self._lock:
            self.rollbacks += 1
            self._outbox = []

    def __enter__(self) -> "InMemoryUnitOfWork":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()


_fulfill_abstracts(InMemoryUnitOfWork)


# ---------------------------------------------------------------------- containers


def _skip_without_docker() -> None:
    """Skip (not fail) container-backed tests on hosts with no Docker: unit suites run."""
    if PostgresContainer is None or RedisContainer is None:
        pytest.skip("docker unavailable")
    try:
        import docker

        docker.from_env().ping()
    except Exception:  # docker SDK absent or daemon unreachable
        pytest.skip("docker unavailable")


@pytest.fixture(scope="session")
def postgres_container() -> Iterator[Any]:
    """Session-scoped Postgres 16 container, schema migrated once for the session."""
    _skip_without_docker()
    container = PostgresContainer("postgres:16")
    if os.environ.get("CI"):
        # A reused container can carry another run's data or grants.
        container.with_env("TESTCONTAINERS_REUSE_ENABLE", "false")
    container.start()
    try:
        _run_migrations(container)
        yield container
    finally:
        container.stop(force=True)


def _run_migrations(container: Any) -> None:
    """Apply the schema once per session: Alembic ``upgrade head`` when configured."""
    url = str(container.get_connection_url())
    ini = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alembic.ini"
    )
    try:
        from alembic import command
        from alembic.config import Config

        if os.path.exists(ini):
            config = Config(ini)
            config.set_main_option("sqlalchemy.url", url)
            command.upgrade(config, "head")
            return
    except Exception as exc:
        pytest.exit(f"migration failure: {exc}")
    try:
        from sqlalchemy import create_engine

        from app.infrastructure.db.models import Base

        Base.metadata.create_all(create_engine(url))
    except Exception as exc:  # pragma: no cover
        pytest.exit(f"migration failure: {exc}")


@pytest.fixture(scope="session")
def redis_container() -> Iterator[Any]:
    """Session-scoped Redis 7 container."""
    _skip_without_docker()
    container = RedisContainer("redis:7")
    if os.environ.get("CI"):
        container.with_env("TESTCONTAINERS_REUSE_ENABLE", "false")
    container.start()
    try:
        yield container
    finally:
        container.stop(force=True)


@pytest.fixture(scope="session")
def test_rsa_keypair() -> tuple[Any, bytes]:
    """Session-only RSA keypair; the private PEM never leaves this fixture's scope."""
    if rsa is None or serialization is None:
        pytest.skip("cryptography unavailable")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return private_key, private_pem


@pytest.fixture(scope="session")
def settings(
    postgres_container: Any, redis_container: Any, test_rsa_keypair: tuple[Any, bytes]
) -> Settings:
    """Test Settings: container endpoints, synchronous audit flush, mock GL source."""
    from sqlalchemy.engine import make_url

    database_url = (
        make_url(str(postgres_container.get_connection_url()))
        .set(username="test_user", password="test_pass")
        .render_as_string(hide_password=False)
        .replace("postgresql+psycopg://", "postgresql://", 1)
    )
    redis_url = str(redis_container.get_connection_url())
    if not redis_url.startswith(("redis://", "rediss://")):
        redis_url = f"redis://{redis_url.rsplit('://', 1)[-1]}"

    test_settings = Settings(
        ENVIRONMENT="development",
        DATA_RESIDENCY_REGION="us-test",
        DATABASE_URL=database_url,
        DB_POOL_SIZE=5,
        DB_MAX_OVERFLOW=3,
        DB_POOL_RECYCLE=60,
        DB_POOL_TIMEOUT=3,
        REDIS_URL=redis_url,
        OIDC_ISSUER=TEST_JWT_ISSUER,
        OIDC_CLIENT_ID="test-client",
        OIDC_CLIENT_SECRET="test-client-secret-value",
        JWT_AUDIENCE=TEST_JWT_AUDIENCE,
        CORS_ALLOWED_ORIGINS=["http://test"],
        GL_SOURCE_BASE_URL="http://gl.test.local/",
        GL_SOURCE_KIND="mock_gl",
        AUDIT_SYNC_FLUSH_MODE="synchronous",
    )

    assert test_settings.JWT_AUDIENCE == TEST_JWT_AUDIENCE
    assert test_settings.AUDIT_SYNC_FLUSH_MODE == "synchronous"
    assert test_settings.GL_SOURCE_KIND == "mock_gl"
    assert not test_settings.is_production
    assert str(test_settings.DATABASE_URL).startswith("postgresql://test_user:")
    assert test_settings.REDIS_URL.startswith("redis://")
    rendered = repr(test_settings)
    assert "PRIVATE" not in rendered, "private key material reachable from Settings"
    assert not _is_prod_like(rendered), "production-flavoured material in test settings"
    assert not any(name.startswith("PROD_") for name in os.environ), (
        "production environment variables present in a test run"
    )
    return test_settings


@dataclass
class TestDatabase:
    """Session-bound stand-in whose pools all resolve to one rolled-back session."""

    session: Any
    engine: Any

    def primary(self) -> Any:
        """The transaction-wrapped session (never a fresh pool session)."""
        return self.session

    def replica(self) -> Any:
        """Reads route to the same session: no replica routing under test."""
        return self.session

    def audit(self) -> Any:
        """Audit writes share the business session under synchronous flush mode."""
        return self.session

    def dispose(self) -> None:
        """Release the test engine after the outer transaction is undone."""
        self.engine.dispose()


@pytest.fixture
def test_db(settings: Settings) -> Iterator[TestDatabase]:
    """Function-scoped isolation: BEGIN -> yield -> ROLLBACK, never COMMIT."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    engine = create_engine(str(settings.DATABASE_URL))
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield TestDatabase(session=session, engine=engine)
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        engine.dispose()


@pytest.fixture
def test_redis(settings: Settings, redis_container: Any) -> Iterator[Any]:
    """RedisCache against the container, flushed with FLUSHALL after each test."""
    if RedisCache is None:
        pytest.skip("redis adapter unavailable")
    client = redis_container.get_client()
    cache = RedisCache(settings, client=client)
    try:
        yield cache
    finally:
        client.flushall()
        assert not client.keys("*"), "Redis not fully flushed"
        cache.aclose()


@pytest.fixture
def uow(test_db: TestDatabase) -> Iterator[Any]:
    """Real SqlUnitOfWork over the rolled-back test transaction."""
    if SqlUnitOfWork is None:
        pytest.skip("SqlUnitOfWork unavailable")
    parameters = inspect.signature(SqlUnitOfWork.__init__).parameters
    instance = SqlUnitOfWork(test_db) if "database" in parameters else SqlUnitOfWork(
        test_db.session
    )
    try:
        yield instance
    finally:
        rollback = getattr(instance, "rollback", None)
        if callable(rollback):
            rollback()
        close = getattr(instance, "close", None)
        if callable(close):
            close()


@pytest.fixture
def in_memory_uow() -> Iterator[InMemoryUnitOfWork]:
    """Zero-I/O UnitOfWork for application-layer use-case tests (no RLS coverage)."""
    yield InMemoryUnitOfWork()


# --------------------------------------------------------------------------- auth


@pytest.fixture
def make_jwt(test_rsa_keypair: tuple[Any, bytes]) -> Callable[..., str]:
    """Sign a test JWT with the session keypair; only RS* algorithms are offered."""

    def make_jwt(
        claims: Mapping[str, Any],
        *,
        exp_offset: int = 3600,
        aud: str = TEST_JWT_AUDIENCE,
        alg: str = "RS256",
    ) -> str:
        if alg not in _ALLOWED_JWT_ALGS:
            # ``none`` and the HS* family are never signed (CWE-347, CWE-321).
            raise ValueError("only RS256/RS384/RS512 signing is available in tests")
        if exp_offset == 0:
            raise ValueError("exp_offset must be non-zero (expired or future-valid)")
        if pyjwt is None:
            pytest.skip("PyJWT unavailable")
        private_key, _ = test_rsa_keypair
        now = int(datetime.now(timezone.utc).timestamp())
        payload = dict(claims)
        payload.setdefault("iss", TEST_JWT_ISSUER)
        payload["aud"] = aud
        payload["iat"] = now
        payload["exp"] = now + exp_offset
        payload.setdefault("jti", uuid.uuid4().hex)
        return str(
            pyjwt.encode(payload, private_key, algorithm=alg, headers={"kid": TEST_JWT_KID})
        )

    return make_jwt


@dataclass(frozen=True, slots=True)
class TestPrincipal:
    """A test identity: the domain user plus the auth-context claims around it."""

    user: User
    jurisdiction: str = "US"
    mfa_verified: bool = False

    @property
    def user_id(self) -> str:
        """The ``sub`` claim value for this principal."""
        return str(self.user.user_id)

    @property
    def roles(self) -> tuple[str, ...]:
        """Role claim values, in wire format."""
        return tuple(sorted(role.value for role in self.user.roles))

    @property
    def permissions(self) -> tuple[str, ...]:
        """Effective permissions, resolved by the domain aggregate itself."""
        return tuple(sorted(self.user.effective_permissions()))

    def claims(self) -> dict[str, Any]:
        """JWT claims for this principal; MFA state travels as a signed claim."""
        return {
            "sub": self.user_id,
            "roles": list(self.roles),
            "permissions": list(self.permissions),
            "jurisdiction": self.jurisdiction,
            "mfa_verified": self.mfa_verified,
            "data_restrictions": [
                sorted(restriction.account_ids)
                for restriction in getattr(self.user, "restrictions", ())
                if restriction.account_ids is not None
            ],
            **({"amr": ["pwd", "mfa"]} if self.mfa_verified else {}),
        }


def _principal_for(role: Role, *, mfa: bool = False) -> TestPrincipal:
    """Build a principal with its canonical role, jurisdiction and row-level scope."""
    user = UserFactory().with_role(role).build()
    set_restrictions = getattr(user, "set_restrictions", None)
    if callable(set_restrictions):
        set_restrictions([DataRestriction(jurisdiction="US", account_ids=CANONICAL_SCOPES[role])])
    return TestPrincipal(user=user, jurisdiction="US", mfa_verified=mfa)


@pytest.fixture
def principal_viewer() -> TestPrincipal:
    """Canonical read-only principal."""
    return _principal_for(Role.VIEWER)


@pytest.fixture
def principal_generator() -> TestPrincipal:
    """Canonical report-generating principal."""
    return _principal_for(Role.GENERATOR)


@pytest.fixture
def principal_approver() -> TestPrincipal:
    """Canonical approving principal (cannot also generate)."""
    return _principal_for(Role.APPROVER)


@pytest.fixture
def principal_admin() -> TestPrincipal:
    """Canonical admin principal (no generate/approve capability by construction)."""
    return _principal_for(Role.ADMIN)


@pytest.fixture
def principal_admin_mfa() -> TestPrincipal:
    """Admin principal whose MFA state is a signed claim, never a middleware bypass."""
    return _principal_for(Role.ADMIN, mfa=True)


@pytest.fixture
def auth_headers(
    principal_generator: TestPrincipal, make_jwt: Callable[..., str]
) -> dict[str, str]:
    """Bearer header for the default principal consumed by ``app_client``."""
    return {"Authorization": f"Bearer {make_jwt(principal_generator.claims())}"}


# --------------------------------------------------------------- factory fixtures


@pytest.fixture
def user_factory() -> UserFactory:
    """Fresh builder for canonical test users."""
    return UserFactory()


@pytest.fixture
def report_factory() -> ReportFactory:
    """Fresh builder for DRAFT report artifacts."""
    return ReportFactory()


@pytest.fixture
def calendar_factory() -> CalendarFactory:
    """Fresh builder for fiscal calendars."""
    return CalendarFactory()


@pytest.fixture
def template_factory() -> TemplateFactory:
    """Fresh builder for report templates."""
    return TemplateFactory()


@pytest.fixture
def transaction_factory() -> TransactionFactory:
    """Fresh builder for source-data transactions."""
    return TransactionFactory()


# ---------------------------------------------------------------------- determinism


class FrozenClock:
    """Callable, monkeypatch-safe clock seam with strictly monotonic advancement."""

    def __init__(self, moment: datetime = DETERMINISTIC_NOW) -> None:
        self._moment = moment
        self._advanced_seconds = 0

    def __call__(self) -> datetime:
        """Return the frozen instant, offset by any explicit advancement."""
        return self._moment + timedelta(seconds=self._advanced_seconds)

    def advance(self, seconds: int) -> None:
        """Move the clock forward so multiple audit entries stay strictly ordered."""
        if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
            raise ValueError("advance requires a non-negative integer number of seconds")
        self._advanced_seconds += seconds

    def now_epoch(self) -> float:
        """Epoch seconds at the frozen instant, for ``time.time`` seams."""
        return self().timestamp()


@pytest.fixture
def deterministic_clock(monkeypatch: pytest.MonkeyPatch) -> FrozenClock:
    """Freeze the aggregate clock seams at 2024-06-30T00:00:00Z (auto-reverted).

    Applied through ``monkeypatch`` only: a module-level ``mock.patch`` would leak a
    frozen clock into later tests' audit timestamps.
    """
    clock = FrozenClock()
    for module_name in (
        "app.domain.entities.report",
        "app.domain.entities.user",
        "app.domain.entities.audit_log_entry",
        "app.domain.entities.report_template",
    ):
        try:
            module = __import__(module_name, fromlist=["_utcnow"])
        except ImportError:
            continue
        for seam in ("_utcnow", "_utc_now"):
            if hasattr(module, seam):
                monkeypatch.setattr(module, seam, clock)
    monkeypatch.setattr(time, "time", clock.now_epoch)
    return clock


SNAPSHOT_ROWS: tuple[tuple[str, str, str], ...] = (
    # (account_code, decimal literal, department) — "" is the missing-data sentinel
    ("ACC-0001", "1234.56", "DEPT-01"),
    ("ACC-0001", "-500.00", "DEPT-01"),
    ("ACC-0002", "89.10", "DEPT-01"),
    ("ACC-0002", "0.00", "DEPT-02"),
    ("ACC-0003", "-12345.67", "DEPT-02"),
    ("ACC-0003", "250.00", "DEPT-02"),
    ("ACC-0004", "77.77", "DEPT-03"),
    ("ACC-0004", "", "DEPT-03"),
    ("ACC-0001", "4321.98", "DEPT-01"),
    ("ACC-0002", "10.01", "DEPT-01"),
    ("ACC-0003", "999.99", "DEPT-02"),
    ("ACC-0004", "-0.01", "DEPT-03"),
)


@dataclass(frozen=True, slots=True)
class DeterministicSnapshot:
    """Immutable source-data corpus plus its precomputed integrity hash."""

    snapshot_id: str
    transactions: tuple[Any, ...]
    hash: str


@pytest.fixture
def deterministic_snapshot() -> DeterministicSnapshot:
    """Fixed financial corpus sourced exclusively from decimal strings (no floats)."""
    department_field = (
        None
        if FinancialTransaction is None
        else _pick_field(FinancialTransaction, "department", "department_id")
    )
    transactions = []
    for account_code, literal, department in SNAPSHOT_ROWS:
        builder = TransactionFactory().with_account(account_code)
        builder = (
            builder.with_amount_from_str(literal, 2)
            if literal
            else builder.with_missing_amount()
        )
        if department_field is not None:
            builder = builder.with_dimension(department_field, department)
        transactions.append(builder.build())
    digest = hashlib.sha256(
        json.dumps(
            [
                [
                    transaction.account_code,
                    "MISSING"
                    if transaction.amount.is_missing
                    else transaction.amount.to_decimal_str(),
                ]
                for transaction in transactions
            ]
        ).encode("utf-8")
    ).hexdigest()
    return DeterministicSnapshot(
        snapshot_id=DETERMINISTIC_SNAPSHOT_ID,
        transactions=tuple(transactions),
        hash=digest,
    )


# ------------------------------------------------------------------- http transport


@pytest.fixture
def app_client_factory(settings: Settings) -> Callable[..., Any]:
    """Build an ASGI-transport ``httpx.AsyncClient`` with dependency overrides applied."""
    import httpx

    try:
        from app.main import create_app
    except ImportError:
        pytest.skip("application composition root unavailable")

    def build(
        *,
        headers: Mapping[str, str] | None = None,
        overrides: Mapping[Any, Any] | None = None,
    ) -> Any:
        app = (
            create_app(settings)
            if "settings" in inspect.signature(create_app).parameters
            else create_app()
        )
        for dependency, replacement in (overrides or {}).items():
            app.dependency_overrides[dependency] = replacement
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
            headers=dict(headers or {}),
        )
        assert client.base_url == httpx.URL("http://test/")
        return client

    return build


@pytest.fixture
def app_client(app_client_factory: Callable[..., Any], auth_headers: dict[str, str]) -> Any:
    """Default in-process client: authenticated, base URL pinned to ``http://test``."""
    return app_client_factory(headers=auth_headers)


@pytest.fixture
def assert_error() -> Callable[..., None]:
    """Validate the shared error envelope used by every endpoint."""

    def check(
        response: Any,
        *,
        status: int,
        error_code: str,
        field_errors: Mapping[str, str] | None = None,
    ) -> None:
        assert response.status_code == status, response.text
        body = response.json()
        assert body.get("error_code") == error_code, body
        assert body.get("correlation_id"), body
        if field_errors:
            reported = body.get("field_errors") or {}
            for name, message in field_errors.items():
                assert name in reported, f"missing field error for {name}: {reported}"
                assert reported[name], f"empty field error for {name}"

    return check


# ------------------------------------------------------------------------ guards


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "rls_required: test needs the real database, not the in-memory unit of work",
    )


@pytest.fixture
def assert_not_in_memory_only(request: pytest.FixtureRequest) -> None:
    """Row-level-security tests must run against the SQL adapter, never the fake one."""
    if request.node.get_closest_marker("rls_required") and "in_memory_uow" in request.fixturenames:
        pytest.fail("RLS test must use 'uow' (real DB), not 'in_memory_uow'")


@pytest.fixture(autouse=True)
def _assert_no_clock_leak(request: pytest.FixtureRequest) -> Iterator[None]:
    """Detect a frozen clock that outlives its test; skipped where the clock is expected."""
    yield
    if "deterministic_clock" in request.fixturenames:
        # Teardown ordering against monkeypatch's own revert is not guaranteed here.
        return
    wall_clock = datetime.now(timezone.utc).timestamp()
    assert time.time() >= wall_clock - 5, "clock leak detected: time.time is still patched"


# --------------------------------------------------------------------- meta tests


def test_factories_produce_distinct_ids() -> None:
    """Sequence-backed factories never collide on identity."""
    first, second = ReportFactory().build(), ReportFactory().build()
    assert first.report_id != second.report_id
    assert ReportFactory().idempotency_key != ReportFactory().idempotency_key
    assert UserFactory().build().user_id != UserFactory().build().user_id


def test_in_memory_uow_satisfies_port_contract() -> None:
    """Every in-memory repository satisfies its port ABC where the ports exist."""
    unit = InMemoryUnitOfWork()
    assert isinstance(unit.reports, InMemoryReportRepository)
    assert isinstance(unit.audit_log, InMemoryAuditLogRepository)
    if _ports is not None:
        for attribute, port_name in (
            ("reports", "ReportRepository"),
            ("audit_log", "AuditLogRepository"),
            ("users", "UserRepository"),
            ("templates", "ReportTemplateRepository"),
            ("calendars", "FiscalCalendarRepository"),
        ):
            port = getattr(_ports, port_name, None)
            if inspect.isclass(port):
                assert isinstance(getattr(unit, attribute), port), port_name
    if UnitOfWorkPort is not object:
        assert isinstance(unit, UnitOfWorkPort)


def test_audit_repository_is_append_only(in_memory_uow: InMemoryUnitOfWork) -> None:
    """The audit store exposes no mutation surface (write-once contract)."""
    for forbidden in ("update", "delete", "save", "remove", "purge"):
        with pytest.raises(AttributeError):
            getattr(in_memory_uow.audit_log, forbidden)


def test_outbox_capture_is_read_only(in_memory_uow: InMemoryUnitOfWork) -> None:
    """Outbox entries are captured whole and cannot be mutated by consuming tests."""
    entry = _audit_entry(event_type="report.generated", action="generate")
    in_memory_uow.write_audit_outbox(entry)
    assert in_memory_uow.outbox == (entry,)
    with pytest.raises(AttributeError):
        in_memory_uow.outbox.append(entry)  # type: ignore[attr-defined]
    in_memory_uow.commit()
    assert in_memory_uow.commits == 1
    assert in_memory_uow.outbox == ()
    assert in_memory_uow.flushed_outbox == [entry]

    discarded = _audit_entry(event_type="report.rejected", action="reject")
    in_memory_uow.write_audit_outbox(discarded)
    in_memory_uow.rollback()
    assert in_memory_uow.rollbacks == 1
    assert in_memory_uow.outbox == ()
    assert discarded not in in_memory_uow.flushed_outbox


def _audit_entry(*, event_type: str, action: str) -> Any:
    """Construct an audit entry through its public constructor, whatever its shape."""
    if AuditLogEntry is None:  # pragma: no cover
        return {"event_type": event_type, "action": action}
    return _build(AuditLogEntry, event_type=event_type, action=action)


def test_sod_invariant_on_principals(
    principal_generator: TestPrincipal,
    principal_approver: TestPrincipal,
    principal_admin: TestPrincipal,
) -> None:
    """No canonical principal can both generate and approve, or mutate audit records."""
    generate, approve, mutate = "report.generate", "report.approve", "audit.mutate"
    assert generate in principal_generator.permissions
    assert approve not in principal_generator.permissions
    assert approve in principal_approver.permissions
    assert generate not in principal_approver.permissions
    for principal in (principal_generator, principal_approver, principal_admin):
        assert mutate not in principal.permissions
        assert not principal.user.violates_segregation_of_duties()


def test_principals_have_non_overlapping_scopes(
    principal_generator: TestPrincipal, principal_approver: TestPrincipal
) -> None:
    """Row-level scopes partition the account space so RLS assertions are meaningful."""
    generator_scope = principal_generator.user.restrictions[0].account_ids
    approver_scope = principal_approver.user.restrictions[0].account_ids
    assert generator_scope and approver_scope
    assert not (generator_scope & approver_scope)


def test_snapshot_uses_decimal_only(deterministic_snapshot: DeterministicSnapshot) -> None:
    """No IEEE-754 value can enter the determinism corpus."""
    for transaction in deterministic_snapshot.transactions:
        assert isinstance(transaction.amount, CurrencyAmount)
        assert isinstance(transaction.amount.value, Decimal)


def test_test_data_is_synthetic(user_factory: UserFactory) -> None:
    """Test identities use the reserved ``.test`` TLD, never a real PII pattern."""
    assert user_factory.build().email.endswith(".test")


def test_deterministic_clock_is_monotonic(deterministic_clock: FrozenClock) -> None:
    """Frozen by default, strictly increasing when advanced (audit ordering assertions)."""
    assert deterministic_clock() == DETERMINISTIC_NOW
    deterministic_clock.advance(1)
    assert deterministic_clock() > DETERMINISTIC_NOW


def test_make_jwt_rejects_unsafe_algorithms(make_jwt: Callable[..., str]) -> None:
    """``none`` and HMAC algorithms are never signed, so no forged bypass token exists."""
    for alg in ("none", "HS256", "HS512"):
        with pytest.raises(ValueError):
            make_jwt({"sub": "usr-test"}, alg=alg)
    with pytest.raises(ValueError):
        make_jwt({"sub": "usr-test"}, exp_offset=0)


def test_make_jwt_supports_expired_and_wrong_audience_tokens(
    make_jwt: Callable[..., str], principal_viewer: TestPrincipal
) -> None:
    """Auth-negative cases need expired and wrong-audience tokens, both still RS-signed."""
    if pyjwt is None:  # pragma: no cover
        pytest.skip("PyJWT unavailable")
    unverified = lambda token: pyjwt.decode(  # noqa: E731 - local negative-case reader
        token, key="", algorithms=["RS256"], options={"verify_signature": False}
    )
    expired = make_jwt(principal_viewer.claims(), exp_offset=-60)
    wrong_audience = make_jwt(principal_viewer.claims(), aud="other-app")
    assert unverified(expired)["exp"] < unverified(expired)["iat"]
    assert unverified(wrong_audience)["aud"] == "other-app"


def test_settings_hold_no_production_material(settings: Settings) -> None:
    """Test configuration is namespaced away from anything deployable."""
    assert settings.ENVIRONMENT == "development"
    assert settings.AUDIT_SYNC_FLUSH_MODE == "synchronous"
    assert not _is_prod_like(repr(settings))
    assert str(settings.OIDC_ISSUER).startswith("http://test-issuer.local/")


def test_in_memory_report_listing_caps_page_size(in_memory_uow: InMemoryUnitOfWork) -> None:
    """The cursor contract rejects over-large pages exactly as the SQL adapter does."""
    with pytest.raises(ValueError):
        in_memory_uow.reports.list(limit=MAX_PAGE_SIZE + 1)


def test_concurrent_generation_lock_is_simulated(in_memory_uow: InMemoryUnitOfWork) -> None:
    """A held row lock conflicts, and releasing it clears the conflict."""
    report = ReportFactory().build()
    in_memory_uow.reports.save(report)
    with pytest.raises(ConcurrentGenerationConflict):
        in_memory_uow.reports.get_with_lock(report.report_id)
    in_memory_uow.reports.release_lock(report.report_id)
    assert in_memory_uow.reports.get_with_lock(report.report_id) is report


def test_in_memory_report_paging_contract(in_memory_uow: InMemoryUnitOfWork) -> None:
    """Cursor paging terminates and never over-delivers beyond the requested limit."""
    reports = [ReportFactory().build() for _ in range(3)]
    for report in reports:
        in_memory_uow.reports.save(report)
    first = in_memory_uow.reports.list(limit=2)
    assert len(first.items) == 2 and first.has_more and first.next_cursor
    second = in_memory_uow.reports.list(cursor=first.next_cursor, limit=2)
    assert len(second.items) == 1 and not second.has_more and second.next_cursor is None
    collected = [item.report_id for item in (*first.items, *second.items)]
    assert len(set(collected)) == 3
