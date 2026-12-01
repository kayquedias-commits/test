"""Deterministic mock GL source: the reference ``ExternalDataSourcePort`` adapter.

Frameworks & Drivers ring (section 3.1): this is one interchangeable implementation of
the ACL port, wired by ``app.dependencies`` in dev/test so generation and the E2E
lifecycle run without an ERP. Read-only by construction — the reporting scope owns no
bookkeeping, so no write-shaped method exists here.

Design constraints that make it a faithful stand-in rather than a toy:

* Determinism (section 2.4): every value derives from a SHA-256 keyed on
  ``(seed, boundary.canonical_key(), account_code)``. No wall-clock value enters any
  RNG, so identical inputs replay byte-identically across processes and restarts
  (Python's builtin ``hash`` is deliberately unused: PYTHONHASHSEED would break it).
* The ACL mapper is on the real data path: rows are emitted in upstream wire shape
  (plain decimal-string amounts, null tokens) and translated by ``AclMapper``, so the
  fixed-point choke point and schema translation are exercised in E2E too.
* Row-level security is enforced *inside* the read (section 5.2). A permissive mock
  would make every RLS assertion pass vacuously and train callers into relying on
  caller-side filtering.
* Timeout/breaker behaviour is real: reads run through the injected breaker so the
  open/half-open/recovery paths are genuinely reachable.

Self-identifying: ``MOCK_SOURCE_NAME`` appears in ``source_id``, ``snapshot_id`` and
every ``detail_code``. The primary control against shipping this to production stays
in the DI wiring; every artifact it produces is greppable for ``mock`` regardless.
"""

from __future__ import annotations

import hashlib
import logging
import random
import re
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, NoReturn

from app.application.ports.external_data_source_port import (
    FRESHNESS_STALE_WINDOW_MINUTES,
    HEADER_FRESH,
    HEADER_STALE,
    MAX_ACCOUNT_CODES_PER_READ,
    CancellationToken,
    ExternalDataSourcePort,
    FreshnessInfo,
    HealthStatus,
    SourceSnapshot,
)
from app.domain.entities.financial_record import AccountNode
from app.domain.entities.user import DataRestriction
from app.domain.errors import (
    DomainError,
    ExternalServiceTimeoutError,
    InsufficientPermissionError,
    InvalidDateRangeError,
    PartialDataIncompleteError,
    SourceUnavailableError,
)
from app.domain.value_objects.period_boundary import PeriodBoundary
from app.infrastructure.data_sources.acl_mapper import AclMapper
from app.infrastructure.data_sources.circuit_breaker import CircuitBreaker

__all__ = [
    "MOCK_ENTITY_IDS",
    "MOCK_JURISDICTIONS",
    "MOCK_SOURCE_NAME",
    "MockGlSource",
    "UnavailableGLSource",
]

_LOG = logging.getLogger(__name__)

MOCK_SOURCE_NAME: str = "mock-gl"

# Bounded allowlists, never blocklists (section 5.3). Identifiers are never echoed
# back in an error message, so a malformed value cannot be reflected into a log or
# an RFC 7807 body.
_SEED_RE = re.compile(r"[A-Za-z0-9_\-]{1,128}")
_ACCOUNT_CODE_RE = re.compile(r"[A-Za-z0-9._\-]{1,64}")

_ALLOWED_PRECISION: frozenset[int] = frozenset({2, 4})
_MAX_RECORDS_PER_ACCOUNT = 10_000
_MAX_RECORDS_PER_READ = 200_000
_MAX_LATENCY_MS = 30_000.0
_MAX_SPAN_DAYS = 1830
_MAX_MISSING_REPORTED = 20

# Synthetic-data shape: a small deterministic subset is null, zero or negative so
# null_handling, sign preservation and accounting parentheses are exercised without
# extra fixtures.
_MISSING_EVERY_N = 20
_ZERO_EVERY_N = 13
_NEGATIVE_EVERY_N = 10

_NULL_WIRE_TOKEN = "N/A"
_DEPARTMENTS: tuple[str, ...] = ("Operations", "Finance", "HR", "IT", "Sales")
_JOURNAL_REF_DIGEST_CHARS = 20

# Obviously-synthetic identifiers only: no realistic company names, no person names,
# no ID-shaped numbers (CWE-201).
MOCK_ENTITY_IDS: tuple[str, ...] = ("MOCK-ENTITY-001", "MOCK-ENTITY-002")
MOCK_JURISDICTIONS: tuple[str, ...] = ("US", "EU")

# (code, name, parent, normal_balance). Five group roots over 24 leaf accounts is
# enough to exercise account_rollup parent/child summing and aggregation grouping.
_ACCOUNT_TREE: tuple[tuple[str, str, str | None, str], ...] = (
    ("1000", "Mock Assets", None, "debit"),
    ("2000", "Mock Liabilities", None, "credit"),
    ("3000", "Mock Equity", None, "credit"),
    ("4000", "Mock Revenue", None, "credit"),
    ("5000", "Mock Expenses", None, "debit"),
    ("1001", "Mock Cash", "1000", "debit"),
    ("1002", "Mock Receivables", "1000", "debit"),
    ("1010", "Mock Prepaid", "1000", "debit"),
    ("1200", "Mock Fixed Assets", "1000", "debit"),
    ("2001", "Mock Payables", "2000", "credit"),
    ("2010", "Mock Accruals", "2000", "credit"),
    ("2500", "Mock Notes Payable", "2000", "credit"),
    ("2600", "Mock Tax Payable", "2000", "credit"),
    ("3001", "Mock Common Stock", "3000", "credit"),
    ("3100", "Mock Retained Earnings", "3000", "credit"),
    ("3200", "Mock Paid-In Capital", "3000", "credit"),
    ("4001", "Mock Product Revenue", "4000", "credit"),
    ("4002", "Mock Service Revenue", "4000", "credit"),
    ("4500", "Mock Other Income", "4000", "credit"),
    ("5001", "Mock COGS", "5000", "debit"),
    ("5100", "Mock Direct Labor", "5000", "debit"),
    ("6001", "Mock Salaries", "5000", "debit"),
    ("6010", "Mock Rent", "5000", "debit"),
    ("6020", "Mock Utilities", "5000", "debit"),
    ("6030", "Mock Insurance", "5000", "debit"),
    ("6040", "Mock Depreciation", "5000", "debit"),
    ("7001", "Mock Marketing", "5000", "debit"),
    ("7002", "Mock Travel", "5000", "debit"),
    ("7003", "Mock IT Services", "5000", "debit"),
)

# Hierarchy-only codes: rollup parents, never carry journal rows of their own.
_GROUP_ROOT_CODES: frozenset[str] = frozenset(
    code for code, _, parent, _ in _ACCOUNT_TREE if parent is None
)
# An in-tree account with no backing rows: makes the source-side partial-data
# contract reachable without extra fixtures.
_ROWLESS_ACCOUNT_CODES: frozenset[str] = frozenset({"1010"})

# Each account's owning entity/jurisdiction is fixed by its group, so RLS narrowing
# genuinely removes rows instead of being a no-op.
_ACCOUNT_DIMENSIONS: dict[str, tuple[str, str]] = {
    "1": (MOCK_ENTITY_IDS[0], MOCK_JURISDICTIONS[0]),
    "2": (MOCK_ENTITY_IDS[0], MOCK_JURISDICTIONS[1]),
    "3": (MOCK_ENTITY_IDS[1], MOCK_JURISDICTIONS[1]),
    "4": (MOCK_ENTITY_IDS[0], MOCK_JURISDICTIONS[0]),
    "5": (MOCK_ENTITY_IDS[1], MOCK_JURISDICTIONS[0]),
}

_NODE_BY_CODE: dict[str, tuple[str, str | None, str]] = {
    code: (name, parent, side) for code, name, parent, side in _ACCOUNT_TREE
}
_ALL_CODES: frozenset[str] = frozenset(_NODE_BY_CODE)

_TIMEOUT_ELAPSED_MS = 5000

def _utc_now() -> datetime:
    """Current timezone-aware UTC instant."""
    return datetime.now(timezone.utc)

def _as_utc(instant: datetime) -> datetime:
    """Re-base an injected clock's instant onto ``timezone.utc``.

    ``SourceSnapshot`` checks tzinfo by identity, so a patched ambient timezone must
    not be able to break the invariant (section 2.4).
    """
    if instant.tzinfo is None:
        return instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)

def _derive_rng(seed: str, canonical_key: str, discriminator: str) -> random.Random:
    """Seed one RNG purely from inputs; identical inputs replay identically."""
    material = f"{seed}|{canonical_key}|{discriminator}".encode("utf-8")
    return random.Random(hashlib.sha256(material).digest())

def _amount_literal(cents: int) -> str:
    """Render integer cents as an exact plain decimal string; never a float."""
    sign = "-" if cents < 0 else ""
    magnitude = abs(cents)
    return f"{sign}{magnitude // 100}.{magnitude % 100:02d}"

def _resolve_transaction_mapper(mapper: AclMapper) -> Callable[..., Any]:
    """Bind the mapper's upstream-row translation entry point, failing fast if absent."""
    for name in (
        "map_transaction",
        "to_transaction",
        "map_financial_transaction",
        "map_record",
        "map_row",
    ):
        method = getattr(mapper, name, None)
        if callable(method):
            return method
    raise TypeError("AclMapper exposes no transaction translation method")

class MockGlSource(ExternalDataSourcePort):
    """Deterministic, read-only GL stand-in implementing the ACL port.

    Amounts are produced as integer cents, travel as plain decimal strings through
    :class:`~app.infrastructure.data_sources.acl_mapper.AclMapper`, and reach the
    domain as fixed-point ``CurrencyAmount`` values, so the precision invariant holds
    for generated data too (section 2.2).
    """

    source_id: str = MOCK_SOURCE_NAME
    source_kind: str = "mock_ledger"
    required_for_readiness: bool = True

    def __init__(
        self,
        *,
        seed: str = "fin-report-mock",
        precision: int = 2,
        records_per_account: int = 40,
        latency_ms: float = 0.0,
        failure_rate: float = 0.0,
        breaker: CircuitBreaker | None = None,
        clock: Callable[[], datetime] = _utc_now,
        freshness_minutes: int = FRESHNESS_STALE_WINDOW_MINUTES,
        mapper: AclMapper | None = None,
    ) -> None:
        """Configure the generator; invalid configuration fails here, not at read time.

        ``breaker`` is injected and never constructed internally: one instance per
        dependency keeps a failing mock from opening a shared GL circuit.
        """
        if not isinstance(seed, str) or _SEED_RE.fullmatch(seed) is None:
            raise ValueError(
                "seed must match [A-Za-z0-9_-]{1,128} (non-secret test identifier)"
            )
        if isinstance(precision, bool) or precision not in _ALLOWED_PRECISION:
            raise ValueError("precision must be 2 or 4")
        if (
            isinstance(records_per_account, bool)
            or not isinstance(records_per_account, int)
            or not 1 <= records_per_account <= _MAX_RECORDS_PER_ACCOUNT
        ):
            raise ValueError(
                f"records_per_account must be between 1 and {_MAX_RECORDS_PER_ACCOUNT}"
            )
        if (
            not isinstance(latency_ms, (int, float))
            or isinstance(latency_ms, bool)
            or not 0.0 <= float(latency_ms) <= _MAX_LATENCY_MS
        ):
            raise ValueError(f"latency_ms must be between 0 and {_MAX_LATENCY_MS}")
        if (
            not isinstance(failure_rate, (int, float))
            or isinstance(failure_rate, bool)
            or not 0.0 <= float(failure_rate) <= 1.0
        ):
            raise ValueError("failure_rate must be between 0.0 and 1.0")
        if (
            isinstance(freshness_minutes, bool)
            or not isinstance(freshness_minutes, int)
            or freshness_minutes < 1
        ):
            raise ValueError("freshness_minutes must be an integer >= 1")
        if not callable(clock):
            raise TypeError("clock must be callable")

        resolved = mapper if mapper is not None else AclMapper()
        if not isinstance(resolved, AclMapper):
            raise TypeError("mapper must be an AclMapper")

        self._seed = seed
        self._precision = precision
        self._records_per_account = records_per_account
        self._latency_ms = float(latency_ms)
        self._failure_rate = float(failure_rate)
        self._breaker = breaker
        self._clock = clock
        self._freshness_minutes = freshness_minutes
        self._map_transaction = _resolve_transaction_mapper(resolved)
        self._last_snapshot_at_utc: datetime | None = None

    def read_balances(
        self,
        boundary: PeriodBoundary,
        accounts: Sequence[str] | None,
        restrictions: DataRestriction,
        cancellation_token: CancellationToken,
    ) -> SourceSnapshot:
        """Read one deterministic, RLS-filtered snapshot of the synthetic ledger.

        Raises:
            CancellationRequestedError: token already cancelled or cancelled mid-read;
                nothing is returned and therefore nothing can be persisted.
            DomainError: malformed or over-many account codes (``INVALID_ACCOUNT_CODE``
                / ``TOO_MANY_ACCOUNTS``).
            InsufficientPermissionError: the restriction set denies everything.
            SourceUnavailableError: injected fault (``failure_rate``) or open breaker.
            PartialDataIncompleteError: an in-scope account has no backing rows.
        """
        # First, before the breaker: a session-timeout cancel must never be counted
        # as an upstream fault on behalf of other callers.
        cancellation_token.raise_if_cancelled()

        canonical_key = self._validated_request(boundary, accounts, restrictions)
        effective = self._authorized_codes(accounts, restrictions)

        if not effective:
            # Legitimate "nothing in scope": an empty snapshot, not an error, so the
            # empty-filter case still yields the zero-value artifact.
            return self._snapshot(boundary, (), ())

        if len(effective) * self._records_per_account > _MAX_RECORDS_PER_READ:
            # Resource cap checked before generation or a breaker slot is used.
            raise ValueError("Requested record count exceeds the mock source cap")

        records, missing = self._read_via_breaker(
            boundary, effective, canonical_key, cancellation_token
        )

        # Raised outside the breaker wrapper: a legitimately empty account is a
        # data-completeness condition, not a service outage, and must not open the
        # circuit even though the breaker counts this error type as retriable.
        if missing:
            _LOG.warning(
                "mock gl source reported incomplete accounts",
                extra={
                    "event": "mock_gl_partial_data",
                    "source_name": MOCK_SOURCE_NAME,
                    "account_codes": list(missing[:5]),
                },
            )
            raise PartialDataIncompleteError(
                "Mock GL source: requested accounts have no backing rows",
                context={
                    "missing_dimensions": list(missing[:_MAX_MISSING_REPORTED]),
                    "missing_truncated": len(missing) > _MAX_MISSING_REPORTED,
                },
            )

        return self._snapshot(boundary, effective, records)

    def health(self) -> HealthStatus:
        """Readiness view of the mock; never raises, always self-identifies."""
        state = "ok"
        detail = "mock"
        try:
            if self._breaker is not None:
                breaker_state = self._breaker.state
                if breaker_state == "open":
                    state, detail = "degraded", "mock-breaker-open"
                elif breaker_state == "half_open":
                    state, detail = "degraded", "mock-breaker-half-open"
        except Exception:  # noqa: BLE001 - a readiness probe must not propagate
            state, detail = "degraded", "mock-state-unknown"
        return HealthStatus(state=state, detail_code=detail)

    def freshness(self) -> FreshnessInfo:
        """Staleness view; fails towards stale, which is the safe direction."""
        last: datetime | None = None
        is_stale = True
        try:
            last = self._last_snapshot_at_utc
            if last is not None:
                is_stale = self._clock() - last >= timedelta(minutes=self._freshness_minutes)
        except Exception:  # noqa: BLE001 - conservative fallback, never raises
            last, is_stale = None, True
        return FreshnessInfo(
            last_snapshot_at_utc=last,
            is_stale=is_stale,
            header_value=HEADER_STALE if is_stale else HEADER_FRESH,
        )

    def _validated_request(
        self,
        boundary: PeriodBoundary,
        accounts: Sequence[str] | None,
        restrictions: DataRestriction,
    ) -> str:
        """Validate everything that must not consume a breaker slot or reach upstream."""
        if not isinstance(boundary, PeriodBoundary):
            raise TypeError("boundary must be a PeriodBoundary")
        if not isinstance(restrictions, DataRestriction):
            raise TypeError("restrictions must be a DataRestriction")
        if (boundary.end_utc - boundary.start_utc) > timedelta(days=_MAX_SPAN_DAYS):
            raise InvalidDateRangeError(
                "Requested period exceeds the mock source span limit",
                context={"reason": "span_exceeds_maximum", "max_years": 5},
            )

        if accounts is not None:
            if isinstance(accounts, (str, bytes)) or not isinstance(accounts, Sequence):
                raise TypeError("accounts must be a sequence of account codes")
            if len(accounts) > MAX_ACCOUNT_CODES_PER_READ:
                raise DomainError(
                    message="Too many account codes requested",
                    code="TOO_MANY_ACCOUNTS",
                )
            for code in accounts:
                # Static message: never echo the value, which may itself be a probe
                # string that would be reflected into logs or an RFC 7807 body.
                if not isinstance(code, str) or (
                    _ACCOUNT_CODE_RE.fullmatch(code.strip()) is None
                ):
                    raise DomainError(
                        message="Malformed account code requested",
                        code="INVALID_ACCOUNT_CODE",
                    )
            if len(accounts) * self._records_per_account > _MAX_RECORDS_PER_READ:
                raise ValueError("Requested record count exceeds the mock source cap")

        return boundary.canonical_key()

    def _authorized_codes(
        self, accounts: Sequence[str] | None, restrictions: DataRestriction
    ) -> tuple[str, ...]:
        """Intersect the request with the row-level scope; never widen it.

        Out-of-scope codes are silently dropped rather than reported, so the mock is
        not an oracle for which accounts exist (API1 BOLA). An explicit ``frozenset()``
        is deny-all and surfaces as a denial instead of an unscoped or empty read.
        """
        if restrictions.account_ids is not None and not restrictions.account_ids:
            raise InsufficientPermissionError(
                "Data restriction denies all accounts",
                context={"action": "read_balances", "resource": "financial_records"},
            )
        if restrictions.entity_ids is not None and not restrictions.entity_ids:
            raise InsufficientPermissionError(
                "Data restriction denies all entities",
                context={"action": "read_balances", "resource": "financial_records"},
            )

        requested = (
            set(_ALL_CODES)
            if accounts is None
            else {code.strip() for code in accounts}
        )
        if restrictions.account_ids is not None:
            requested &= set(restrictions.account_ids)

        effective: list[str] = []
        for code in sorted(requested):
            if code not in _ALL_CODES or code in _GROUP_ROOT_CODES:
                # Unknown codes carry no enumeration signal; group roots are hierarchy
                # structure only and never carry journal rows.
                continue
            entity_id, jurisdiction = _ACCOUNT_DIMENSIONS[code[0]]
            if not restrictions.allows_entity(entity_id):
                continue
            if not restrictions.allows_jurisdiction(jurisdiction):
                continue
            effective.append(code)
        return tuple(effective)

    def _read_via_breaker(
        self,
        boundary: PeriodBoundary,
        effective: tuple[str, ...],
        canonical_key: str,
        cancellation_token: CancellationToken,
    ) -> tuple[tuple[Any, ...], tuple[str, ...]]:
        """Run the guarded read through the injected breaker, or unguarded if none."""
        if self._breaker is None:
            return self._read(boundary, effective, canonical_key, cancellation_token)
        return self._breaker.call(
            self._read, boundary, effective, canonical_key, cancellation_token
        )

    def _read(
        self,
        boundary: PeriodBoundary,
        effective: tuple[str, ...],
        canonical_key: str,
        cancellation_token: CancellationToken,
    ) -> tuple[tuple[Any, ...], tuple[str, ...]]:
        """Produce the upstream-shaped rows and translate them through the ACL."""
        if self._latency_ms > 0:
            time.sleep(self._latency_ms / 1000.0)
            # Re-check: the artificial delay must not swallow a cancellation that
            # arrived while we were sleeping (section 7, session timeout).
            cancellation_token.raise_if_cancelled()

        if self._failure_rate > 0.0:
            fault_roll = _derive_rng(self._seed, canonical_key, "fault").random()
            if fault_roll < self._failure_rate:
                _LOG.warning(
                    "mock gl source unavailable",
                    extra={
                        "event": "mock_gl_source_unavailable",
                        "source_name": MOCK_SOURCE_NAME,
                        "breaker_state": (
                            self._breaker.state if self._breaker is not None else None
                        ),
                    },
                )
                raise SourceUnavailableError(
                    "Mock GL source: connection refused",
                    context={"breaker_open": False, "retry_after_seconds": 0},
                    external_service=MOCK_SOURCE_NAME,
                )

        records: list[Any] = []
        missing: list[str] = []
        for code in effective:
            # Cooperative cancellation at account-group granularity: a wide request
            # abandons promptly and returns nothing, so no partial artifact exists.
            cancellation_token.raise_if_cancelled()
            if code in _ROWLESS_ACCOUNT_CODES:
                missing.append(code)
                continue
            for raw in self._iter_rows(boundary, code, canonical_key):
                translated = self._map_transaction(raw)
                if isinstance(translated, (list, tuple)):
                    records.extend(self._with_precision(item) for item in translated)
                else:
                    records.append(self._with_precision(translated))

        # Order is part of the byte-level determinism guarantee; the engine may not
        # re-sort it, so it is fixed here.
        records.sort(
            key=lambda record: (record.account_code, getattr(record, "journal_ref", ""))
        )
        return tuple(records), tuple(missing)

    def _with_precision(self, record: Any) -> Any:
        """Re-quantize one translated record's amount when a non-default precision is set."""
        if self._precision == 2 or record.amount.is_missing:
            return record
        return replace(record, amount=record.amount.scale(self._precision))

    def _iter_rows(
        self, boundary: PeriodBoundary, account_code: str, canonical_key: str
    ) -> Iterator[dict[str, Any]]:
        """Yield one account's rows lazily, so peak memory is one account group."""
        rng = _derive_rng(self._seed, canonical_key, account_code)
        entity_id, _ = _ACCOUNT_DIMENSIONS[account_code[0]]
        side = _NODE_BY_CODE[account_code][2]
        span_seconds = max(
            1, int((boundary.end_utc - boundary.start_utc).total_seconds()) - 1
        )

        for index in range(self._records_per_account):
            if index % _MISSING_EVERY_N == 0:
                # A null upstream point: becomes CurrencyAmount.MISSING inside the
                # ACL, never coerced to zero here.
                amount = _NULL_WIRE_TOKEN
            else:
                cents = rng.randint(1, 250_000)
                if index % _NEGATIVE_EVERY_N == 0:
                    cents = -cents
                if index % _ZERO_EVERY_N == 0:
                    cents = 0
                # Credit-normal accounts carry the opposite sign so sign handling is
                # exercised in both directions.
                if side == "credit":
                    cents = -cents
                amount = _amount_literal(cents)

            # Derived from the boundary only, so no posting date falls outside the
            # half-open [start, end) window.
            posted_at = boundary.start_utc + timedelta(
                seconds=rng.randrange(span_seconds)
            )
            digest = hashlib.sha256(
                f"{self._seed}|{canonical_key}|{account_code}|{index}".encode("utf-8")
            ).hexdigest()
            department = _DEPARTMENTS[rng.randrange(len(_DEPARTMENTS))]

            yield {
                "account_code": account_code,
                "name": _NODE_BY_CODE[account_code][0],
                "entity_id": entity_id,
                "amount": amount,
                "posted_at": posted_at.isoformat(),
                "journal_ref": f"MOCKJE-{digest[:_JOURNAL_REF_DIGEST_CHARS]}",
                "department": department,
                "cost_center": f"CC-{department[:3].upper()}-{index % 10:02d}",
                "period_start": boundary.start_utc.isoformat(),
                "period_end": boundary.end_utc.isoformat(),
                "calendar_id": boundary.calendar_id,
                "fiscal_label": boundary.fiscal_label,
                "cutoff_tz": "UTC",
                "balance_side": side,
            }

    def _snapshot(
        self,
        boundary: PeriodBoundary,
        effective: Sequence[str],
        records: tuple[Any, ...],
    ) -> SourceSnapshot:
        """Materialize the snapshot with stable provenance and eager account tree."""
        taken_at = _as_utc(self._clock())
        # Provenance identity: order-independent over the account scope, and keyed on
        # the boundary's canonical key so a different period changes it.
        snapshot_id = "mockgl-" + hashlib.sha256(
            f"{self._seed}|{boundary.canonical_key()}|{','.join(sorted(effective))}".encode(
                "utf-8"
            )
        ).hexdigest()[:16]

        self._last_snapshot_at_utc = taken_at
        return SourceSnapshot(
            records=records,
            account_tree=self._tree_for(effective),
            snapshot_id=snapshot_id,
            taken_at_utc=taken_at,
            fresh_until_utc=taken_at + timedelta(minutes=self._freshness_minutes),
            source_id=MOCK_SOURCE_NAME,
            row_count=len(records),
            is_partial=False,
            missing_account_codes=(),
        )

    def _tree_for(self, effective: Sequence[str]) -> tuple[AccountNode, ...]:
        """Return in-scope nodes plus their ancestors, so rollups need no lookup."""
        needed: set[str] = set(effective)
        for code in effective:
            parent = _NODE_BY_CODE[code][1]
            while parent is not None:
                needed.add(parent)
                parent = _NODE_BY_CODE[parent][1]

        nodes: list[AccountNode] = []
        for code, name, parent, side in _ACCOUNT_TREE:
            if code not in needed:
                continue
            nodes.append(
                AccountNode(
                    code=code,
                    name=name,
                    parent=parent,
                    normal_balance=side,  # type: ignore[arg-type]
                    level=1 if parent is None else 2,
                )
            )
        return tuple(nodes)

class UnavailableGLSource(ExternalDataSourcePort):
    """Always-failing upstream adapter for degraded-mode contracts.

    Swappable with :class:`MockGlSource` from the wiring site's point of view, so
    ``dependencies.py`` selects one on an environment flag. Simulates data-plane
    faults only: auth-shaped failures belong to Module D and are never faked here.
    """

    source_id: str = MOCK_SOURCE_NAME
    source_kind: str = "mock_ledger"
    required_for_readiness: bool = True

    _FAILURE_MODES: frozenset[str] = frozenset({"unavailable", "timeout"})

    def __init__(
        self,
        *,
        failure_mode: Literal["unavailable", "timeout"] = "unavailable",
        breaker: CircuitBreaker | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        """Select the upstream fault; both kinds count toward the injected breaker."""
        if failure_mode not in self._FAILURE_MODES:
            raise ValueError("failure_mode must be 'unavailable' or 'timeout'")
        if not callable(clock):
            raise TypeError("clock must be callable")

        self._failure_mode = failure_mode
        self._breaker = breaker
        self._clock = clock

    def read_balances(
        self,
        boundary: PeriodBoundary,
        accounts: Sequence[str] | None,
        restrictions: DataRestriction,
        cancellation_token: CancellationToken,
    ) -> SourceSnapshot:
        """Fail a generation attempt the way an unreachable or slow upstream would."""
        cancellation_token.raise_if_cancelled()
        if self._breaker is None:
            return self._fail()
        return self._breaker.call(self._fail)

    def health(self) -> HealthStatus:
        """Report the dependency as down; never raises."""
        return HealthStatus(state="down", detail_code="mock-unavailable")

    def freshness(self) -> FreshnessInfo:
        """Never-polled: no snapshot has ever been taken, so conservatively stale."""
        return FreshnessInfo(
            last_snapshot_at_utc=None,
            is_stale=True,
            header_value=HEADER_STALE,
        )

    def _fail(self) -> NoReturn:
        """Raise the selected upstream fault; never returns a snapshot."""
        if self._failure_mode == "timeout":
            raise ExternalServiceTimeoutError(
                "Mock GL source: read timed out",
                context={
                    "service_name": MOCK_SOURCE_NAME,
                    "elapsed_ms": _TIMEOUT_ELAPSED_MS,
                },
                external_service=MOCK_SOURCE_NAME,
            )
        raise SourceUnavailableError(
            "Mock GL source: connection refused",
            context={"breaker_open": False, "retry_after_seconds": 0},
            external_service=MOCK_SOURCE_NAME,
        )
