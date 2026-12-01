"""Application port for the immutable, append-only audit store.

The absence of a mutation API here *is* the contract: compliance officers and
internal auditors must be able to prove the trail cannot have been edited, and
that claim is only credible if the application's own abstraction has no
mutation path. ``AuditLogRepository`` therefore publishes exactly five methods
(``append``, ``append_many``, ``query``, ``export_sealed``, ``verify_chain``) and
no ``update*``/``delete*``/``purge*``/``truncate*``/``remove*``/``set_*``/
``clear*``/``drop*``/``wipe*``/``__setitem__``/``__delitem__`` -- restated in the
class docstring and enforced structurally by ``__init_subclass__`` plus the CI
scan of ``dir()``.

Tamper resistance rests on three independent layers; removing any one collapses
the claim, so each names the others here:

1. this port -- zero mutation surface (structural test in
   ``tests/infrastructure/test_audit_append_only.py``);
2. the adapter/DB -- migration ``0001`` issues ``REVOKE UPDATE, DELETE ON
   audit_logs`` and a ``BEFORE UPDATE OR DELETE`` trigger raises;
3. the hash chain -- each row's ``chain_hash`` links its predecessor
   (``app/domain/entities/audit_log_entry.GENESIS_HASH`` anchors the first row),
   recomputed by ``verify_chain``.

Retention (7+ years default) is storage-tier/archival policy and DB partition
lifecycle (``DETACH PARTITION``), never an application mutation API: a code path
that *can* delete audit rows is a code path that eventually will.

Write-path modes (section 7.3): ``append`` carries the synchronous,
security-sensitive flushes (login, token issuance, permission change, account
deactivation, data-source credential edit) which must be durable before the HTTP
response returns; ``append_many`` is the batched outbox-worker path (flush every
500 ms or 50 entries). ``AUDIT_SYNC_FLUSH_MODE=outbox|synchronous`` selects the
global mode. A synchronous-mode audit failure fails the business action; it is
never swallowed.

``actor_id`` inside every ``AuditLogEntry`` must originate exclusively from the
validated JWT ``sub`` claim resolved by the auth middleware -- never from a
request-body field (CWE-290). Row-level-security predicates (jurisdiction,
authorized accounts) are likewise derived from caller claims injected by the
use case, never from a caller-supplied filter mapping.

Read-path indexes named for traceability with migration ``0001`` (DDL owned
there): ``(timestamp_utc, entry_id)``, ``(actor_id, timestamp_utc)``,
``(action, timestamp_utc)``, ``(resource_id, timestamp_utc)``.

Required API scopes: ``audit.read`` for ``query``, ``audit.export`` for
``export_sealed``, ``audit.integrity`` for ``verify_chain``. Payloads carry
identifiers only -- per ``AuditLogEntry``, financial values, secrets and
extraneous PII are rejected at the entry boundary, which is what makes 7-year
retention lawful under data-minimization expectations.
"""

from __future__ import annotations

import abc
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.application.ports.repositories import Page
from app.domain.entities.audit_log_entry import AuditAction, AuditLogEntry
from app.domain.errors import DomainError, InvalidDateRangeError

__all__ = [
    "AUDIT_CURSOR_INVALID_CODE",
    "AUDIT_DUPLICATE_ENTRY_CODE",
    "AUDIT_FLUSH_BATCH_SIZE",
    "AUDIT_FLUSH_INTERVAL_MS",
    "AUDIT_QUERY_INVALID_CODE",
    "AUDIT_QUERY_INVALID_KEY_CODE",
    "AUDIT_UNKNOWN_ACTION_CODE",
    "AUDIT_EXPORT_QUERY_KEYS",
    "AUDIT_SYNC_FLUSH_MODE_ENV_VAR",
    "DEFAULT_QUERY_LIMIT",
    "MAX_QUERY_LIMIT",
    "MAX_UNBOUNDED_VERIFY_WINDOW_YEARS",
    "MIN_QUERY_LIMIT",
    "AuditLogRepository",
    "AuditQuery",
    "SealedTrailBundle",
    "clamp_query_limit",
    "normalize_to_utc",
]

# Raised by every implementation when a UNIQUE(entry_id) violation occurs. The
# duplicate is a *finding*, not a silent no-op: entry_id uniqueness is the
# idempotency anchor the outbox worker advances its checkpoint on.
AUDIT_DUPLICATE_ENTRY_CODE = "AUDIT_DUPLICATE_ENTRY"
AUDIT_QUERY_INVALID_CODE = "AUDIT_QUERY_INVALID"
AUDIT_QUERY_INVALID_KEY_CODE = "AUDIT_QUERY_INVALID_KEY"
AUDIT_UNKNOWN_ACTION_CODE = "AUDIT_UNKNOWN_ACTION"
AUDIT_CURSOR_INVALID_CODE = "AUDIT_CURSOR_INVALID"

MIN_QUERY_LIMIT = 1
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 200

AUDIT_FLUSH_BATCH_SIZE = 50
AUDIT_FLUSH_INTERVAL_MS = 500
AUDIT_SYNC_FLUSH_MODE_ENV_VAR = "AUDIT_SYNC_FLUSH_MODE"

# Performance guard for parameterless verify_chain over a multi-year store.
MAX_UNBOUNDED_VERIFY_WINDOW_YEARS = 5

# Allowlist for the untyped Mapping export_sealed accepts. A key outside this set
# is rejected rather than interpolated into SQL (CWE-89), so the loose typing
# cannot become an injection surface.
AUDIT_EXPORT_QUERY_KEYS = frozenset(
    {
        "user_id",
        "from_utc",
        "to_utc",
        "action",
        "resource_id",
        "from_entry_id",
        "to_entry_id",
    }
)

_MAX_ACTOR_ID_CHARS = 128
_MAX_RESOURCE_ID_CHARS = 256
_MAX_ENTRY_ID_CHARS = 36
_MAX_JURISDICTION_CHARS = 10

# Same character class as the entity's opaque identifiers: excludes control
# characters and whitespace so a filter value cannot inject log/SIEM records.
_OPAQUE_ID_RE = re.compile(r"[A-Za-z0-9\-_.]+")

_FORBIDDEN_MUTATION_PREFIXES = (
    "update",
    "delete",
    "purge",
    "truncate",
    "remove",
    "set_",
    "clear",
    "drop",
    "wipe",
)
_FORBIDDEN_MUTATION_NAMES = frozenset({"__setitem__", "__delitem__"})

def _validate_opaque_id(value: Any, name: str, *, max_len: int) -> str:
    """Validate a filter identifier: single-line, allowlisted charset, length-capped."""
    if (
        not isinstance(value, str)
        or not _OPAQUE_ID_RE.fullmatch(value)
        or len(value) > max_len
    ):
        raise DomainError(
            f"{name} must match [A-Za-z0-9-_.]{{1,{max_len}}}",
            AUDIT_QUERY_INVALID_CODE,
            {"field": name},
        )
    return value

def _validate_aware_utc(value: Any, name: str) -> datetime:
    """Return ``value`` as UTC-aware; naive or non-datetime input is refused."""
    if not isinstance(value, datetime):
        raise InvalidDateRangeError(
            f"{name} must be a datetime", {"reason": f"{name}_type_invalid"}
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise InvalidDateRangeError(
            "audit range bounds must be timezone-aware UTC",
            {"reason": f"{name}_naive"},
        )
    return value.astimezone(timezone.utc)

def _canonical_actions(value: Any) -> str:
    """Return the canonical action literal(s) for a single value or comma list.

    Resolution is an enum *lookup*, never ``getattr``: an unknown or
    attacker-supplied string is rejected instead of accepted, and matching stays
    exact (no ``LIKE``, no regex) so the trail cannot be wildcard-probed.
    """
    if isinstance(value, AuditAction):
        return value.value
    if not isinstance(value, str) or not value.strip():
        raise DomainError(
            "action must be a canonical audit action",
            AUDIT_UNKNOWN_ACTION_CODE,
            {"field": "action"},
        )
    parts = [item.strip() for item in value.split(",") if item.strip()]
    if not parts:
        raise DomainError(
            "action must be a canonical audit action",
            AUDIT_UNKNOWN_ACTION_CODE,
            {"field": "action"},
        )
    try:
        return ",".join(AuditAction(part).value for part in parts)
    except ValueError as exc:
        raise DomainError(
            f"unknown audit action: {value!r}",
            AUDIT_UNKNOWN_ACTION_CODE,
            {"field": "action"},
        ) from exc

def clamp_query_limit(limit: int) -> int:
    """Clamp a page size into the contract range ``[1, 200]``.

    Clamped rather than rejected so a misconfigured client cannot drive an
    unbounded read (``LIMIT 999999``) or a zero-row scan through the read path.
    Bulk export goes through ``export_sealed``, which streams.
    """
    if limit < MIN_QUERY_LIMIT:
        return MIN_QUERY_LIMIT
    if limit > MAX_QUERY_LIMIT:
        return MAX_QUERY_LIMIT
    return int(limit)

def normalize_to_utc(to_utc: datetime) -> datetime:
    """Extend ``to_utc`` to the end of its second so the bound is inclusive.

    Applied to the stored microsecond precision only: a caller that passes an
    exact instant keeps that instant's second, so the port never silently widens
    a range by a day. Date-granularity widening (``to=2025-01-15`` to that
    date's end-of-day) is the interface layer's mapping decision.
    """
    return _validate_aware_utc(to_utc, "to_utc").replace(microsecond=999999)

@dataclass(frozen=True, slots=True)
class AuditQuery:
    """Validated audit-log filter set, reused by ``QueryAuditLogUseCase``.

    Mirrors the ``GET /api/v1/audit-logs`` filter parameters after validation.
    The actor field is named ``actor_id`` (the API parameter is ``user_id``,
    mapped by ``from_mapping``) because ``AuditLogEntry.matches`` -- the
    predicate in-memory fakes share with the Postgres adapter -- reads
    ``actor_id``; naming it ``user_id`` would make the fake filter nothing at all.
    """

    actor_id: str | None = None
    from_utc: datetime | None = None
    to_utc: datetime | None = None
    action: str | None = None
    resource_id: str | None = None
    # Server-injected row-level-security scope: never populated from a
    # client-supplied filter mapping (see AUDIT_EXPORT_QUERY_KEYS).
    jurisdiction: str | None = None
    # Chain-order bounds; consumed by the streaming export/verification scan,
    # not by matches() (display order is timestamp DESC, entry_id ASC).
    from_entry_id: str | None = None
    to_entry_id: str | None = None

    def __post_init__(self) -> None:
        """Normalize and validate every filter; absent filters stay ``None``."""
        if self.actor_id is not None:
            object.__setattr__(
                self,
                "actor_id",
                _validate_opaque_id(
                    self.actor_id, "actor_id", max_len=_MAX_ACTOR_ID_CHARS
                ),
            )
        if self.resource_id is not None:
            object.__setattr__(
                self,
                "resource_id",
                _validate_opaque_id(
                    self.resource_id, "resource_id", max_len=_MAX_RESOURCE_ID_CHARS
                ),
            )
        if self.jurisdiction is not None:
            object.__setattr__(
                self,
                "jurisdiction",
                _validate_opaque_id(
                    self.jurisdiction, "jurisdiction", max_len=_MAX_JURISDICTION_CHARS
                ),
            )
        for field_name in ("from_entry_id", "to_entry_id"):
            value = getattr(self, field_name)
            if value is not None:
                object.__setattr__(
                    self,
                    field_name,
                    _validate_opaque_id(value, field_name, max_len=_MAX_ENTRY_ID_CHARS),
                )
        if self.from_entry_id is not None and self.to_entry_id is not None:
            if self.from_entry_id > self.to_entry_id:
                raise DomainError(
                    "from_entry_id must not exceed to_entry_id",
                    AUDIT_QUERY_INVALID_CODE,
                    {"field": "from_entry_id"},
                )

        if self.action is not None:
            object.__setattr__(self, "action", _canonical_actions(self.action))

        if self.from_utc is not None:
            object.__setattr__(
                self, "from_utc", _validate_aware_utc(self.from_utc, "from_utc")
            )
        if self.to_utc is not None:
            object.__setattr__(self, "to_utc", normalize_to_utc(self.to_utc))

        # Checked after normalization so a same-day range cannot fail closed on
        # the raw input while succeeding on the value actually used to filter.
        if self.from_utc is not None and self.to_utc is not None:
            if self.from_utc > self.to_utc:
                raise InvalidDateRangeError(
                    "from_utc must not exceed to_utc",
                    {
                        "start": self.from_utc.isoformat(),
                        "end": self.to_utc.isoformat(),
                        "reason": "audit_range_inverted",
                    },
                )

    @classmethod
    def from_mapping(cls, query: Mapping[str, Any]) -> "AuditQuery":
        """Build a query from an untyped filter mapping, rejecting unknown keys.

        ``export_sealed`` accepts ``Mapping[str, Any]``; this is the single place
        where that freedom is closed down. ``jurisdiction`` is absent from the
        allowlist on purpose: an RLS scope supplied by the caller would let a
        Compliance officer of one jurisdiction enumerate another's trail.
        """
        if not isinstance(query, Mapping):
            raise DomainError(
                "audit query must be a mapping",
                AUDIT_QUERY_INVALID_CODE,
                {"field": "query"},
            )
        for key in query:
            if key not in AUDIT_EXPORT_QUERY_KEYS:
                raise DomainError(
                    f"unallowed audit query key: {key!r}",
                    AUDIT_QUERY_INVALID_KEY_CODE,
                    {"field": str(key)},
                )
        return cls(
            actor_id=query.get("user_id"),
            from_utc=query.get("from_utc"),
            to_utc=query.get("to_utc"),
            action=query.get("action"),
            resource_id=query.get("resource_id"),
            from_entry_id=query.get("from_entry_id"),
            to_entry_id=query.get("to_entry_id"),
        )

    def to_filters(self) -> dict[str, Any]:
        """Return the normalized non-``None`` filters an adapter must bind as parameters."""
        return {
            name: value
            for name, value in (
                ("actor_id", self.actor_id),
                ("from_utc", self.from_utc),
                ("to_utc", self.to_utc),
                ("action", self.action),
                ("resource_id", self.resource_id),
                ("jurisdiction", self.jurisdiction),
                ("from_entry_id", self.from_entry_id),
                ("to_entry_id", self.to_entry_id),
            )
            if value is not None
        }

    def matches(self, entry: AuditLogEntry) -> bool:
        """Whether ``entry`` satisfies this query; delegates to the entity predicate.

        Delegation is what keeps in-memory fakes and the SQL adapter exercising
        identical semantics (``to_utc`` inclusive of ``:59.999999``, ``action``
        exact match on the canonical literal).
        """
        return entry.matches(self)

@dataclass(frozen=True, slots=True)
class SealedTrailBundle:
    """Use-case-level outcome of a sealed regulatory export.

    ``content`` is a self-contained JSON-lines bundle: one line per entry in
    ``query`` order plus a trailing manifest carrying ``first_entry_hash``
    (SHA-256 of the first serialized line), ``last_chain_hash``, ``entry_count``,
    ``verified_at_utc``, ``query_digest`` (SHA-256 over the canonical-JSON
    validated filter set, so a reviewer can confirm *which* slice was exported
    without re-running it), ``algorithm`` (explicitly ``"SHA-256"`` so a future
    algorithm migration is auditable, CWE-327) and ``signature`` (HMAC-SHA256 over
    the manifest under a dedicated secrets-manager key, never the JWT signing key
    and never passed through the request path) so provenance is independently
    verifiable.

    ``chain_verified=False`` means the recomputed linkage did not hold: the bundle
    must never be forwarded to a regulator without the interface layer surfacing
    ``X-Audit-Chain-Warning: unverified`` and a manifest ``chain_status:
    "UNVERIFIED"``. Response headers are ``Content-Disposition: attachment`` with
    ``Cache-Control: no-store`` so audit material is not retained by browsers or
    CDNs. Output is byte-stable for identical query and store state.
    """

    content: bytes
    entry_count: int
    chain_verified: bool
    last_chain_hash: str

class AuditLogRepository(abc.ABC):
    """Port for the append-only audit store: append, read, verify, seal.

    Negative contract (normative): implementations add no mutating operation.
    This base rejects any subclass defining a member whose name starts with
    ``update``, ``delete``, ``purge``, ``truncate``, ``remove``, ``set_``,
    ``clear``, ``drop`` or ``wipe``, or defines ``__setitem__``/``__delitem__``
    -- including underscore-prefixed variants, which a ``dir()``-prefix test alone
    would miss. Adapters must never issue ``UPDATE`` or ``DELETE`` against the
    audit table for any reason, including retention: expiry is storage-tier and DB
    partition-lifecycle policy.

    Adapters additionally must not expose ``flush``/``commit``/``rollback`` or leak
    ``Session``/``Query``/ORM model objects across this boundary; entries cross in
    and out as frozen ``AuditLogEntry`` values only.
    """

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        violations = sorted(
            name
            for name in vars(cls)
            if name.startswith(_FORBIDDEN_MUTATION_PREFIXES)
            or name in _FORBIDDEN_MUTATION_NAMES
        )
        if violations:
            raise TypeError(
                f"{cls.__name__} may not define a mutation API on the append-only "
                f"audit port: {violations}"
            )

    @abc.abstractmethod
    def append(self, entry: AuditLogEntry) -> None:
        """Write one entry, once. The only single-row write path.

        Contract for implementations:

        * ``UNIQUE(entry_id)`` violation (a re-delivered outbox row) must raise
          ``DomainError("audit entry already exists", AUDIT_DUPLICATE_ENTRY_CODE,
          {"entry_id": ...})`` -- never a silent no-op and never an UPDATE.
        * Never issue ``UPDATE``/``DELETE``; the write is a single-row ``INSERT``
          inside its own short transaction, so an audit failure cannot roll back
          business state (and, in synchronous mode, must instead fail the business
          action outright).
        * Bind the entry to the current chain tip with
          ``AuditLogEntry.with_prev_hash`` immediately before the insert; ``None``
          anchors on ``GENESIS_HASH`` and is valid only for the very first row.
        * ``entry.actor_id`` is caller-provided and caller-authenticated: it must
          originate from the validated JWT ``sub`` (or the documented
          ``system``/``scheduler`` sentinels for automated actors), never from a
          request-body field (CWE-290).
        * Validate ``entry.payload`` against the registered schema for
          ``entry.action`` at append time; financial-amount and secret-pattern keys
          are rejected here as a second line of defence behind the entity.
        * Used for the synchronous security-sensitive flushes of section 7.3
          (``entry.is_security_sensitive()``); ``AUDIT_SYNC_FLUSH_MODE=synchronous``
          forces this path for all events.
        * Permitted callers are the write-side use cases and the outbox worker
          only; read paths (``QueryAuditLogUseCase``) must never append, which is
          what keeps generation/approval scopes segregated from audit reads.
        """
        ...

    @abc.abstractmethod
    def append_many(self, entries: Sequence[AuditLogEntry]) -> int:
        """Flush a batch of entries in emission order; return the number written.

        Contract for implementations:

        * This is the outbox-worker path of section 7.3: batches of
          ``AUDIT_FLUSH_BATCH_SIZE`` (50) entries or ``AUDIT_FLUSH_INTERVAL_MS``
          (500 ms), whichever fires first, inside one short transaction separate
          from the originating business transaction.
        * Append order is chain order and must be preserved: a multi-row single
          statement ``INSERT`` (``COPY`` is permitted above 1,000 rows), never a
          set that Postgres may reorder. Chain linkage is bound per entry
          immediately before the write, so batch boundaries cannot break it.
        * The returned count is what the worker compares against its batch size to
          advance the checkpoint; a partial write is an error, not a shortfall.
        * Duplicate ``entry_id`` anywhere in the batch raises
          ``AUDIT_DUPLICATE_ENTRY`` and rolls the batch back, so the worker retries
          deterministically instead of leaving a half-written segment.
        * ``AUDIT_SYNC_FLUSH_MODE=outbox`` routes all events, including
          security-sensitive ones, through this path; that is the documented open
          conflict between audit-store availability and business-transaction
          isolation.
        """
        ...

    @abc.abstractmethod
    def query(
        self,
        user_id: str | None = None,
        from_utc: datetime | None = None,
        to_utc: datetime | None = None,
        action: str | None = None,
        resource_id: str | None = None,
        cursor: str | None = None,
        limit: int = DEFAULT_QUERY_LIMIT,
    ) -> Page[AuditLogEntry]:
        """Read one page of the trail, newest first, filters optional.

        Contract for implementations (mirrors ``GET /api/v1/audit-logs`` 1:1):

        * Build an ``AuditQuery(actor_id=user_id, ...)`` first: identifier shape,
          canonical action vocabulary, UTC-aware bounds, ``to_utc`` end-of-second
          inclusivity and range inversion are decided there so the in-memory fake
          and the adapter cannot drift. Inverted ranges raise
          ``InvalidDateRangeError``.
        * ``limit`` passes through ``clamp_query_limit`` (``[1, 200]``; default 50).
        * Total, stable ordering ``(timestamp_utc DESC, entry_id ASC)`` -- the
          secondary key keeps pagination deterministic when rows share a timestamp.
        * ``cursor`` is opaque base64 of ``{"timestamp_utc": ..., "entry_id":
          ...}`` from the previous page. Decode, require both keys and correct
          types, then keyset-seek with ``WHERE (timestamp_utc, entry_id) <
          (:cursor_ts, :cursor_id)``. Never ``OFFSET``. Malformed input raises
          ``DomainError(..., AUDIT_CURSOR_INVALID_CODE)`` for a 400-level mapping.
        * Every filter value is bound as a DB-API parameter; no string
          interpolation of any kind (CWE-89). ``action`` is exact-match on the
          canonical vocabulary -- no ``LIKE``, no regex.
        * Apply the caller's row-level-security predicate (jurisdiction,
          authorized entities) from claims injected by the use case, never from
          these arguments: ``user_id``/``resource_id`` are filters, not an
          authorization boundary.
        * Scan paths are the composite indexes named in this module's docstring.
          No caching: the audit store is the system of record for compliance and
          staleness is incompatible with proving the trail intact.
        * Required scope of the calling request: ``audit.read``.
        * Return the shared ``Page`` envelope with ``items`` in the order above,
          ``next_cursor`` (``None`` on the last page) and ``has_more``.
        """
        ...

    @abc.abstractmethod
    def export_sealed(self, query: Mapping[str, Any]) -> bytes:
        """Produce a self-contained, hash-chain-verified trail bundle for regulators.

        Contract for implementations:

        * Validate ``query`` through ``AuditQuery.from_mapping`` before touching
          storage: any key outside ``AUDIT_EXPORT_QUERY_KEYS`` raises
          ``DomainError(..., AUDIT_QUERY_INVALID_KEY_CODE)`` rather than reaching
          SQL, and values are parameter-bound (CWE-89).
        * Stream. Use a server-side cursor or keyset pagination over the chain
          order and hash incrementally; materializing a 7-year trail into a list
          before hashing is prohibited (memory-exhaustion DoS). Memory cap per
          export worker: 64 MB.
        * Entry order matches ``query`` order, and the output is byte-stable for
          identical query and store state, so ``query_digest`` is reproducible.
        * Manifest per ``SealedTrailBundle``: ``first_entry_hash``,
          ``last_chain_hash``, ``entry_count`` (equal to the range's ``COUNT(*)``),
          ``verified_at_utc``, ``query_digest``, ``algorithm`` (``"SHA-256"``) and
          the HMAC ``signature`` under the export key from the secrets manager.
        * Verification is computed as the bundle is written; if the chain does not
          hold, emit the bundle with ``chain_verified=False`` and manifest
          ``chain_status: "UNVERIFIED"`` -- never a silently "clean" bundle.
        * The export is itself audited: append an ``AuditAction.EXPORT`` entry
          recording who exported which query digest and how many entries, never the
          entry contents.
        * Required scope of the calling request: ``audit.export`` (Compliance /
          Audit roles). Ranges wider than ~30 days are orchestrated as
          ``202 Accepted`` plus a background job above this port; the method itself
          stays synchronous and returns bytes.
        """
        ...

    @abc.abstractmethod
    def verify_chain(
        self,
        from_utc: datetime | None = None,
        to_utc: datetime | None = None,
    ) -> bool:
        """Recompute the hash-chain linkage over a range; ``False`` means tampering.

        Contract for implementations:

        * Walk the stored range in chain order (``entry_id ASC``), never display
          order, and recompute
          ``SHA-256(f"{prev_hash or GENESIS_HASH}|{payload_hash}|{timestamp_iso}")``
          exactly as ``AuditLogEntry.__post_init__`` does, comparing against the
          stored ``chain_hash`` and verifying each row's ``prev_hash`` equals the
          previous row's ``chain_hash``.
        * The first row's ``prev_hash`` must anchor on ``GENESIS_HASH``, which is a
          deploy-time constant owned by migration ``0001``; adapters must refuse to
          verify against a genesis digest held in a mutable configuration row, or a
          forged chain would verify as intact.
        * ``False`` is a *finding*, not a caller error and must not raise: an
          auditor scanning seven years should get a result plus an alert, not a
          crashed compliance workflow. It must never be silent -- log ``ERROR``
          with ``event="audit.chain_integrity_failure"``, the failing ``entry_id``,
          ``expected_hash`` and ``actual_hash``, and increment the
          ``audit_chain_integrity_failed_total`` metric so the alerting pipeline
          fires (section 8.3).
        * Bounds are optional; a parameterless call must be capped at
          ``MAX_UNBOUNDED_VERIFY_WINDOW_YEARS`` (5 years) as a performance guard,
          which is not a security boundary. Implementations may verify only the
          delta since the last successful verification when the caller asks for the
          default window.
        * Read-only, non-transactional (or ``REPEATABLE READ`` snapshot) scan;
          never takes a write lock and never participates in a business
          transaction. No caching.
        * Required scope of the calling request: ``audit.integrity``.
        """
        ...
