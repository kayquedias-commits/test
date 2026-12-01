"""Anti-Corruption Layer port for reading upstream ERP/GL/banking/payroll data.

Application-layer contract only (section 3.2 ACL); concrete adapters live in
``app/infrastructure/data_sources/`` (``acl_mapper.py``, ``mock_gl_source.py``,
``registry.py``, ``circuit_breaker.py``). Upstream field names die inside
``acl_mapper.py``: no vendor-shaped struct, ORM row, HTTP response or driver type
may appear in any signature here, which is what makes this seam the single
absorber of upstream schema drift. Every carrier and return type is a domain
shape, so the Report Generation context never learns that an ERP exists.

Read-only **by construction**: this port declares no write, insert, update,
delete, mutate, or execute method. That is a security property and not hygiene --
section 2.5 ("no writes/mutations to source data") plus the stated boundary that
this application does not own raw-ledger management. A CI contract test MUST
assert no method name on this ABC matches ``(write|insert|update|delete|mutate|execute)``.

Row-level-security chokepoint: every read of upstream financial data routes
through ``read_balances``, so no report can be assembled from unauthorized
accounts regardless of what the request asked for. The predicate is applied
server-side inside the adapter as bound parameters, never string-interpolated
(CWE-89, CWE-639).

The four project imports are load-bearing, not incidental: they keep ORM, HTTP,
and driver types structurally unreachable from this port. The import allowlist
enforced by the CI static guard is exactly ``{abc, collections.abc, dataclasses,
datetime, re, types, typing, app.domain.entities.financial_record,
app.domain.entities.user, app.domain.errors,
app.domain.value_objects.period_boundary}``. Standard library only otherwise,
per the Dependency Rule (section 3.1).
"""

from __future__ import annotations

import abc
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Literal, Protocol

from app.domain.entities.financial_record import (
    AccountBalance,
    AccountNode,
    FinancialTransaction,
)
from app.domain.entities.user import DataRestriction
from app.domain.errors import (
    CancellationRequestedError,  # noqa: F401 -- named normatively by CancellationToken
    DomainError,
    ExternalServiceTimeoutError,  # noqa: F401 -- named normatively in read_balances
    InsufficientPermissionError,  # noqa: F401 -- named normatively in read_balances
    PartialDataIncompleteError,  # noqa: F401 -- named normatively in read_balances
    SourceUnavailableError,  # noqa: F401 -- named normatively in read_balances
)
from app.domain.value_objects.period_boundary import PeriodBoundary

__all__ = [
    "HEADER_FRESH",
    "HEADER_STALE",
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_TIMEOUT_SECONDS",
    "BREAKER_FAILURE_THRESHOLD",
    "BREAKER_WINDOW_SECONDS",
    "BREAKER_HALF_OPEN_INTERVAL_SECONDS",
    "BREAKER_CLOSE_SUCCESSES",
    "BREAKER_FAIL_FAST_BUDGET_MS",
    "FRESHNESS_STALE_WINDOW_MINUTES",
    "MAX_ACCOUNT_CODES_PER_READ",
    "MAX_MISSING_ACCOUNT_CODES",
    "MAX_ID_CHARS",
    "MAX_DETAIL_CODE_CHARS",
    "SourceSnapshot",
    "HealthStatus",
    "FreshnessInfo",
    "CancellationToken",
    "ExternalDataSourcePort",
]

# Single owner of the X-Data-Freshness wording: one code path must not say
# "stale" while another says "outdated" or omits the header entirely, which is
# how users end up acting on stale financial data unknowingly.
HEADER_FRESH: str = "fresh"
HEADER_STALE: str = "stale (< 15min)"

# Ceiling, not a suggestion: auth, validation, aggregation and persistence must
# all still fit the 10 s p95 SLA around this call (section 6.3).
DEFAULT_TIMEOUT_SECONDS: int = 5
MAX_TIMEOUT_SECONDS: int = 8

BREAKER_FAILURE_THRESHOLD: int = 5
BREAKER_WINDOW_SECONDS: int = 30
BREAKER_HALF_OPEN_INTERVAL_SECONDS: int = 60
BREAKER_CLOSE_SUCCESSES: int = 3
BREAKER_FAIL_FAST_BUDGET_MS: int = 5

FRESHNESS_STALE_WINDOW_MINUTES: int = 15

# Bounds on a single read: an unbounded account list is uncontrolled resource
# consumption against both the upstream and the 10-slot generation bulkhead.
MAX_ACCOUNT_CODES_PER_READ: int = 10_000
MAX_MISSING_ACCOUNT_CODES: int = 200
MAX_ID_CHARS: int = 64
MAX_DETAIL_CODE_CHARS: int = 64

# Allowlists, not blocklists (section 5.3). Identifiers are never echoed back in
# an error message, so a malformed value cannot be reflected into a log or an
# RFC 7807 body. ':' is permitted only for opaque provenance ids.
_ID_RE = re.compile(r"[A-Za-z0-9._:\-]{1,64}")
_ACCOUNT_CODE_RE = re.compile(r"[A-Za-z0-9._\-]{1,64}")

_HEALTH_STATES: frozenset[str] = frozenset({"ok", "degraded", "down"})


def _validate_opaque_id(value: object, field_name: str, *, account_grade: bool) -> None:
    """Assert a bounded, pattern-conforming identifier without echoing it."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value or len(value) > MAX_ID_CHARS:
        raise DomainError(
            message=f"{field_name} must be non-empty and within the length cap",
            code="INVALID_IDENTIFIER",
        )
    pattern = _ACCOUNT_CODE_RE if account_grade else _ID_RE
    if pattern.fullmatch(value) is None:
        raise DomainError(
            message=f"{field_name} contains disallowed characters",
            code="INVALID_IDENTIFIER",
        )


def _validate_utc_instant(value: object, field_name: str, *, optional: bool) -> None:
    """Reject non-``datetime`` and any instant not exactly on ``timezone.utc``."""
    if value is None and optional:
        return
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime")
    # Identity check, not equality: a spoofed tzinfo subclass must not pass.
    if value.tzinfo is not timezone.utc:
        raise DomainError(
            message=f"{field_name} must be a timezone-aware UTC datetime",
            code="INVALID_TIMESTAMP",
        )


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    """One consistent upstream read: the descriptor the generation engine consumes.

    A read-model carrier, not an aggregate root. The ``Report`` aggregate stores
    ``snapshot_id`` as a provenance foreign key (``reports.data_snapshot_id``) and
    echoes it in the report footer; it never holds a live reference to this object,
    so a long-lived artifact cannot silently re-interpret stale upstream state.

    Contract binding every adapter:

    * ``snapshot_id`` MUST be an opaque UUID or HMAC-derived token minted by the
      adapter -- never a passthrough upstream identifier (an ERP journal sequence,
      database LSN, or file path would disclose infrastructure topology to anyone
      who views or exports a report, CWE-200).
    * Determinism: identical ``(boundary, accounts, restrictions)`` against an
      unchanged upstream MUST yield a byte-identical record set and the identical
      ``snapshot_id``. A patched ambient timezone MUST NOT change either.
    * ``records`` order is adapter-defined (typically account code, then
      transaction date, then sequence number) and is part of the byte-level
      determinism guarantee: the engine MUST NOT re-sort it.
    * ``row_count`` equals ``len(records)`` and is the allocation hint the
      persistence layer uses to pre-size batch-insert buffers.
    * ``account_tree`` is returned eagerly with ``records`` so hierarchy rollups
      happen in memory; the engine must never issue a per-account lookup (N+1).
    * ``is_partial`` is the *per-record* gap condition, semantically distinct from
      a wholly unavailable source. ``records == ()`` with ``is_partial=False``
      means "genuinely zero activity in scope" -- a legitimate business state
      rendered as zero-value rows. ``is_partial=True`` means "incomplete: do not
      generate", and the engine MUST NOT render it as an empty or zero result.
    * Immutability is enforced, not requested: frozen slots plus tuples mean any
      mutation attempt from the engine raises ``FrozenInstanceError``.
    """

    records: tuple[FinancialTransaction | AccountBalance, ...]
    account_tree: tuple[AccountNode, ...]
    snapshot_id: str
    taken_at_utc: datetime
    fresh_until_utc: datetime
    source_id: str
    row_count: int
    is_partial: bool = False
    missing_account_codes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Re-check every snapshot invariant; an inconsistent snapshot cannot exist."""
        if not isinstance(self.records, tuple) or not isinstance(self.account_tree, tuple):
            raise TypeError("records and account_tree must be tuples")
        for record in self.records:
            if not isinstance(record, (FinancialTransaction, AccountBalance)):
                raise TypeError(
                    "records may contain only FinancialTransaction and AccountBalance; "
                    "upstream-shaped rows must be mapped by acl_mapper first"
                )
        for node in self.account_tree:
            if not isinstance(node, AccountNode):
                raise TypeError("account_tree may contain only AccountNode descriptors")

        _validate_opaque_id(self.snapshot_id, "snapshot_id", account_grade=False)
        _validate_opaque_id(self.source_id, "source_id", account_grade=True)
        _validate_utc_instant(self.taken_at_utc, "taken_at_utc", optional=False)
        _validate_utc_instant(self.fresh_until_utc, "fresh_until_utc", optional=False)
        if self.fresh_until_utc < self.taken_at_utc:
            raise DomainError(
                message="fresh_until_utc must not precede taken_at_utc",
                code="INCONSISTENT_SNAPSHOT",
            )

        if isinstance(self.row_count, bool) or not isinstance(self.row_count, int):
            raise TypeError("row_count must be an integer")
        if self.row_count != len(self.records):
            raise DomainError(
                message="row_count must equal len(records)",
                code="INCONSISTENT_SNAPSHOT",
            )

        if not isinstance(self.is_partial, bool):
            raise TypeError("is_partial must be a bool")
        if not isinstance(self.missing_account_codes, tuple):
            raise TypeError("missing_account_codes must be a tuple")
        # The partial/complete signal must be self-consistent: a snapshot flagged
        # partial with no named gap cannot be audited, and one flagged complete
        # while carrying gaps would masquerade as a full ledger read.
        if self.is_partial and not self.missing_account_codes:
            raise DomainError(
                message="is_partial requires at least one missing account code",
                code="INCONSISTENT_SNAPSHOT",
            )
        if not self.is_partial and self.missing_account_codes:
            raise DomainError(
                message="missing_account_codes requires is_partial",
                code="INCONSISTENT_SNAPSHOT",
            )
        if len(self.missing_account_codes) > MAX_MISSING_ACCOUNT_CODES:
            raise DomainError(
                message=(
                    "missing_account_codes exceeds the disclosure cap; truncate and "
                    "note truncation in the error context"
                ),
                code="INCONSISTENT_SNAPSHOT",
            )
        for code in self.missing_account_codes:
            _validate_opaque_id(code, "missing_account_codes entry", account_grade=True)


@dataclass(frozen=True, slots=True)
class HealthStatus:
    """Data-source readiness snapshot consumed by ``GET /health`` aggregation.

    * ``state`` is the only value the public surface exposes; the API adapter MUST
      fold it into a binary available/unavailable and MUST NOT serialize
      ``detail_code`` or ``latency_ms`` to unauthenticated callers -- both reveal
      internal topology (CWE-200).
    * ``detail_code`` carries internal reason codes (``'BREAKER_OPEN'``,
      ``'PROBE_FAILED'``, ``'DNS_FAILURE'``) for admin and structured-log use.
    * ``healthy`` is the aggregation predicate: only ``'ok'`` counts as healthy, so
      a degraded source never silently satisfies a readiness gate.
    """

    state: Literal["ok", "degraded", "down"]
    checked_at_utc: datetime
    latency_ms: int | None
    detail_code: str | None

    def __post_init__(self) -> None:
        """Re-check the carrier invariants, including the unenforced ``Literal``."""
        # Literal[...] is not enforced at runtime, so the allowlist is checked here.
        if self.state not in _HEALTH_STATES:
            raise DomainError(
                message="state must be 'ok', 'degraded' or 'down'",
                code="INVALID_HEALTH_STATE",
            )
        _validate_utc_instant(self.checked_at_utc, "checked_at_utc", optional=False)
        if self.latency_ms is not None and (
            isinstance(self.latency_ms, bool)
            or not isinstance(self.latency_ms, int)
            or self.latency_ms < 0
        ):
            raise DomainError(
                message="latency_ms must be None or a non-negative integer",
                code="INVALID_LATENCY",
            )
        if self.detail_code is not None:
            if not isinstance(self.detail_code, str) or (
                len(self.detail_code) > MAX_DETAIL_CODE_CHARS
            ):
                raise DomainError(
                    message="detail_code must be within the length cap",
                    code="INVALID_DETAIL_CODE",
                )
            if _ACCOUNT_CODE_RE.fullmatch(self.detail_code) is None:
                raise DomainError(
                    message="detail_code contains disallowed characters",
                    code="INVALID_DETAIL_CODE",
                )

    @property
    def healthy(self) -> bool:
        """Whether this source satisfies a readiness gate."""
        return self.state == "ok"


@dataclass(frozen=True, slots=True)
class FreshnessInfo:
    """Staleness state and the authoritative ``X-Data-Freshness`` header value.

    ``header_value`` is the single owner of that wording: it is written verbatim
    into the HTTP response header and into report metadata, so degraded reads
    always carry a staleness marker and users cannot mistake cached data for a
    live ledger read. ``is_stale`` and ``header_value`` MUST agree -- a mismatch is
    exactly the misconfiguration that lets stale financial data read as fresh.

    This port performs no caching; it only produces the metadata. The caching
    layer consumes ``FreshnessInfo`` (and ``SourceSnapshot.fresh_until_utc``) to
    decide hit / miss / serve-stale.
    """

    last_snapshot_at_utc: datetime | None
    fresh_until_utc: datetime | None
    is_stale: bool
    header_value: str

    def __post_init__(self) -> None:
        """Re-check the header/staleness coupling that consumers depend on."""
        _validate_utc_instant(self.last_snapshot_at_utc, "last_snapshot_at_utc", optional=True)
        _validate_utc_instant(self.fresh_until_utc, "fresh_until_utc", optional=True)
        if not isinstance(self.is_stale, bool):
            raise TypeError("is_stale must be a bool")
        expected = HEADER_STALE if self.is_stale else HEADER_FRESH
        if self.header_value != expected:
            raise DomainError(
                message="header_value must be the freshness header for the given is_stale value",
                code="INCONSISTENT_FRESHNESS",
            )


class CancellationToken(Protocol):
    """Cooperative-cancellation contract the port is allowed to mandate.

    Declared here (protocol only, no implementation) so the port can require
    cancellation without importing asyncio, threading, or a framework primitive:
    implementations are supplied at the interface/worker boundary and application
    tests substitute a trivial never/cancelled token.
    """

    @property
    def cancelled(self) -> bool:
        """Whether cancellation has already been requested. Never raises."""
        ...

    @property
    def deadline_utc(self) -> datetime | None:
        """Server-authoritative wall-clock deadline, or ``None`` when unset.

        Derived at the request-handler boundary from server configuration, never
        from a client-supplied header or body field -- otherwise a client could set
        an arbitrarily long deadline and pin a generation worker (CWE-400).
        """
        ...

    def cancel(self, reason: str | None = None) -> None:
        """Request cancellation; idempotent and safe to call from any thread."""
        ...

    def raise_if_cancelled(self) -> None:
        """Raise if already cancelled; no-op otherwise.

        Implementations MUST raise ``CancellationRequestedError`` (code
        ``CANCELLATION_REQUESTED``, non-retriable, mapped to HTTP 408 by the API
        layer). Adapters MUST call it between page/batch reads and, on raising,
        discard everything already fetched and return **no** snapshot -- a partial
        artifact must never reach persistence.
        """
        ...


class ExternalDataSourcePort(abc.ABC):
    """Upstream financial-data read port; implemented by an infrastructure adapter.

    The sole ingress of upstream data into the domain, which is what makes the
    security and resilience properties below load-bearing rather than advisory.

    Closed-world source identity: ``source_id`` and ``descriptor()['source_id']``
    MUST come from the registered-source allowlist (``registry.py``) and MUST NOT
    be client-controllable -- a caller must never be able to point a read at an
    arbitrary upstream by injecting a ``source_id`` string. ``descriptor()`` output
    (``source_id``, ``kind``, ``required_for_readiness``) is internal topology: it
    is served only on admin/health surfaces behind ``role=admin`` and never on a
    general GET endpoint. ``required_for_readiness`` is read-only to non-Admins and
    its changes are Admin-only audited actions, since a Generator clearing the flag
    would make health checks pass while the ledger source is down and suppress the
    degradation signal.

    Resilience contract, declared here so consumers (engine, worker, health check,
    degradation path) depend on semantics and not on an adapter's internals:

    * Per-call timeout ≤ ``timeout_seconds`` and ≤ ``MAX_TIMEOUT_SECONDS``; on
      breach the adapter aborts and raises ``ExternalServiceTimeoutError``.
    * Breaker opens after ``BREAKER_FAILURE_THRESHOLD`` consecutive failures inside
      ``BREAKER_WINDOW_SECONDS``. While open, ``read_balances`` raises
      ``SourceUnavailableError`` in under ``BREAKER_FAIL_FAST_BUDGET_MS`` ms with
      **no upstream I/O at all** -- fail fast, no queue pile-up, and no way for an
      attacker who can provoke upstream failures to amplify them into a
      self-inflicted DoS on the 10-slot generation bulkhead (CWE-400).
    * Half-open probe every ``BREAKER_HALF_OPEN_INTERVAL_SECONDS``; closes after
      ``BREAKER_CLOSE_SUCCESSES`` consecutive successes.
    * While open, callers MAY serve previously generated artifacts, but every such
      response MUST carry ``X-Data-Freshness: <FreshnessInfo.header_value>``.
    * Retryability is carried by the exceptions themselves:
      ``SourceUnavailableError.retryable`` and ``ExternalServiceTimeoutError.retryable``
      are ``True`` (exponential backoff, base 1 s, factor 2, ≤ 5 attempts, ≤ 30 s
      total, ±20 % jitter); ``PartialDataIncompleteError.retryable`` is ``False``.

    Credentials never cross this interface: read-only service-account material is
    resolved from the secret manager inside the adapter (section 4.6). The port's
    read-only interface is necessary but not sufficient -- the provisioned upstream
    credential MUST also be SELECT/read-only, verified at provisioning time.
    """

    # Adapters MUST override these with the registry key and source kind; the
    # defaults exist so the descriptor shape is stable for a partially configured
    # adapter rather than emitting None into the health surface.
    source_id: str = ""
    source_kind: str = "external_ledger"
    required_for_readiness: bool = True

    _timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    _breaker_threshold: int = BREAKER_FAILURE_THRESHOLD

    @property
    def timeout_seconds(self) -> int:
        """Per-call ceiling for this source; workers read it instead of hardcoding."""
        return self._timeout_seconds

    @property
    def breaker_threshold(self) -> int:
        """Consecutive-failure count that trips this source's circuit."""
        return self._breaker_threshold

    @abc.abstractmethod
    def read_balances(
        self,
        boundary: PeriodBoundary,
        accounts: Sequence[str] | None,
        restrictions: DataRestriction,
        cancellation_token: CancellationToken,
    ) -> SourceSnapshot:
        """Read one consistent snapshot of ledger records and the account hierarchy.

        Normative rules every implementation MUST satisfy (re-checked by the ACL
        contract suite):

        1. Period edges come exclusively from ``boundary`` -- a fiscal-calendar
           cutoff expressed as UTC half-open ``[start_utc, end_utc)``. The user's
           local timezone MUST NOT enter the predicate; adapters SHOULD express it
           as the boundary's own ``>= :start AND < :end`` comparison.
        2. ``restrictions`` is applied **server-side inside the adapter** as the
           row-level-security filter, bound as parameters
           (``WHERE account_code = ANY(:authorized_accounts)``), never interpolated
           into SQL text (CWE-89). Jurisdiction/entity dimensions are bound the
           same way, including via ``SET LOCAL`` session variables under database
           RLS policies.
        3. ``accounts`` is a *request*, never a permission grant. The effective
           scope is the **intersection** ``accounts ∩ restrictions.account_ids`` --
           never a union. Postcondition, asserted by the contract test: every
           returned record's account code is permitted by ``restrictions``. A single
           out-of-scope record in the result is a critical security defect, not a
           warning (CWE-639, API1 BOLA).
        4. ``accounts=None`` means "every account the restriction set allows" --
           explicitly NOT "every account in the ledger".
        5. ``restrictions`` dimensions are tri-state (see ``DataRestriction``):
           ``None`` is unrestricted within the role scope (jurisdiction/entity
           filters still apply), while an explicit ``frozenset()`` is deny-all and
           MUST surface as ``InsufficientPermissionError``. Deny-all must never be
           read as "no predicate", and never as an empty snapshot.
        6. Every ``accounts`` entry MUST be validated against the canonical code
           allowlist ``[A-Za-z0-9._-]{1,64}`` *before* a query is constructed; a
           malformed code raises ``DomainError`` with code
           ``'INVALID_ACCOUNT_CODE'``. More than ``MAX_ACCOUNT_CODES_PER_READ``
           codes raises ``DomainError`` with code ``'TOO_MANY_ACCOUNTS'``. Neither
           case may be silently filtered or passed through to the query builder.
        7. ``boundary`` is re-validated locally before any upstream call (positive
           duration, span within the configured maximum, no dates outside the
           configured fiscal window); adversarial ranges are rejected here rather
           than forwarded to the ERP.
        8. Amounts are parsed as fixed-point decimal strings via the ACL mapper --
           never ``float()``. IEEE-754 imprecision in an aggregate total is a
           financial-integrity vector, not merely a precision concern. A null
           upstream point arrives as ``CurrencyAmount.MISSING``, never ``None`` and
           never coerced to zero.
        9. Exactly one snapshot identity per call. ``account_tree`` is returned
           eagerly with ``records`` (single CTE or one bulk upstream call scoped by
           ``restrictions``), so rollups need no per-account lookup. Internal
           page/batch reads are transparent to the caller.
        10. ``cancellation_token.raise_if_cancelled()`` MUST be honoured between
            page/batch reads; already-fetched pages are discarded atomically and
            nothing is returned.

        Blocking call. Executes only inside the generation worker bulkhead
        (capacity 10) or the scheduler-triggered generation path -- never from a
        synchronous GET handler.

        Raises:
            SourceUnavailableError: the source is wholly unreachable, or the
                circuit is open. Adapters MUST NOT catch-and-substitute an empty
                ``SourceSnapshot``: zero rows returned for an outage is
                indistinguishable from a legitimate "no activity" report and would
                let a plausible-looking report be generated from nothing.
                Accepts only ``message``, ``context`` and ``external_service``, so
                the resilience fields travel as ``context`` keys, which the adapter
                MUST populate: ``breaker_open`` (``bool``) and
                ``retry_after_seconds`` (``int``, ``0`` while the breaker is open).
                ``external_service`` is the registry ``source_id``.
            PartialDataIncompleteError: the source answered but required account
                data is absent (the ``is_partial`` condition). Non-retryable. Its
                context key ``missing_dimensions`` holds at most 20 strings, so
                truncate ``missing_account_codes`` to 20 and mark the truncation in
                context rather than overflowing the envelope.
            ExternalServiceTimeoutError: ``timeout_seconds`` exceeded before
                completion. Constructed with ``external_service=<source_id>`` so
                retries route to that source's breaker.
            InsufficientPermissionError: the restriction scope denies every
                requested account (deny-all), rather than returning an unscoped or
                empty read.
            CancellationRequestedError: cooperative cancellation mid-read, raised
                from ``CancellationToken.raise_if_cancelled()``.
        """

    @abc.abstractmethod
    def health(self) -> HealthStatus:
        """Return a cheap readiness snapshot; MUST NOT raise under any condition.

        DNS failure, TLS handshake timeout, connection refused, HTTP 5xx, a
        malformed health payload, and an open breaker all fold into ``state``
        (``'down'``, or ``'degraded'`` when half-open or the breaker is open) with
        an explanatory ``detail_code``. A readiness probe that raises would let one
        failing dependency cascade into a 503 on every endpoint.

        Must stay cheap: a probe is never a ledger read, never an unbounded query,
        and never blocks longer than its own short probe timeout.
        """

    @abc.abstractmethod
    def freshness(self) -> FreshnessInfo:
        """Return current staleness state; MUST NOT raise.

        Sole authority on the ``X-Data-Freshness`` value: callers write
        ``header_value`` verbatim rather than composing their own wording. On any
        internal error an implementation returns a conservative
        ``is_stale=True`` / ``HEADER_STALE`` result, because failing towards "fresh"
        is the direction that misleads a finance user.

        Unavailable or never-polled sources report ``last_snapshot_at_utc=None``;
        the staleness window is ``FRESHNESS_STALE_WINDOW_MINUTES``.
        """

    def descriptor(self) -> Mapping[str, Any]:
        """Read-only registry metadata projection for source discovery and health.

        Returned mapping is immutable so a consumer cannot mutate registry state
        through the projection. Internal topology -- admin/health surfaces only.
        """
        return MappingProxyType(
            {
                "source_id": self.source_id,
                "kind": self.source_kind,
                "required_for_readiness": self.required_for_readiness,
            }
        )

    def aclose(self) -> None:
        """Release the adapter's connection pool during graceful shutdown.

        Called once inside the 30 s drain window (section 11). Implementations MUST
        first drain or cancel in-flight reads: releasing a pool underneath a
        half-populated read can leave a truncated snapshot that passes the
        ``is_partial`` check and reaches persistence, breaking the
        no-partial-artifact invariant. No-op for fakes and local adapters.
        """
        return None
