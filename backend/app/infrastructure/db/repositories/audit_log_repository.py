"""Append-only SQL adapter for the audit-log port, plus the outbox flusher.

Two infrastructure services share one module because they share one invariant
chain: ``SqlAuditLogRepository`` is the *only* writer of ``audit_logs`` and every
row it writes is linked to its predecessor (SHA-256 chain), while
``OutboxFlusher`` is the mechanical transport that drains the transactional
outbox into that store. Neither performs authorization: callers arrive already
scoped by the API/adapter tier.

Mutation surface is deliberately absent -- there is no ``update*``/``delete*``/
``set*`` callable here, no ``UPDATE``/``DELETE`` statement targeting
``audit_logs``, and the migration-side ``REVOKE``/trigger pair is the independent
backstop (7-year retention, SOX access logging).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import random
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Generic, TypeVar

from sqlalchemy import func, insert, select, text, update
from sqlalchemy.orm import Session

from app.application.ports.audit_log_repository import AuditLogRepository
from app.domain.entities.audit_log_entry import (
    GENESIS_HASH,
    AuditAction,
    AuditEventType,
    AuditLogEntry,
    AuditOutcome,
)
from app.domain.errors import DomainError, InvalidDateRangeError
from app.infrastructure.db.models import AuditLogORM, AuditOutboxORM
from app.infrastructure.db.session import Database

__all__ = [
    "Page",
    "OutboxFlusher",
    "SqlAuditLogRepository",
]

T = TypeVar("T")

_LOGGER = logging.getLogger(__name__)

# Single-writer namespace for the audit chain, allocated exclusively to this
# adapter and mirrored in the migration header so no other component can claim
# it and silently race the chain.
_ADVISORY_LOCK_KEY: Final[int] = 0x2C9F1C70

_MAX_PAGE_LIMIT: Final[int] = 200
_DEFAULT_PAGE_LIMIT: Final[int] = 50
_APPEND_BATCH_LIMIT: Final[int] = 50
_READ_CHUNK: Final[int] = 1000

_BACKOFF_CAP_SECONDS: Final[int] = 60
_JITTER_LOW: Final[float] = 0.8
_JITTER_HIGH: Final[float] = 1.2

# Export ceilings: the sealed trail is streamed, but the response contract is
# bytes, so the window and row count must be bounded up front (CWE-400).
_EXPORT_MAX_SPAN_YEARS: Final[int] = 5
_EXPORT_MAX_ROWS: Final[int] = 1_000_000
_EXPORT_HMAC_ENV: Final[str] = "AUDIT_EXPORT_HMAC_KEY"

# Assumed: ``audit_logs.resource_id`` is nullable in the schema while the value
# object forbids a blank, so a NULL is surfaced with this sentinel instead of
# failing the read of an otherwise valid row.
_NO_RESOURCE: Final[str] = "-"

_QUERY_FILTERS: Final[frozenset[str]] = frozenset(
    {"user_id", "from_utc", "to_utc", "action", "resource_id"}
)

_ENTRY_REQUIRED_FIELDS: Final[tuple[str, ...]] = (
    "event_type",
    "actor_id",
    "action",
    "timestamp_utc",
    "correlation_id",
)

# Candidate persistence names per value-object field: the ORM mirror is the
# single source of column truth, and reads resolve through this table rather
# than assuming a column exists.
_ROW_FIELDS: Final[dict[str, tuple[str, ...]]] = {
    "entry_id": ("entry_id",),
    "event_type": ("event_type",),
    "actor_id": ("actor_id", "user_id"),
    "resource_id": ("resource_id",),
    "action": ("action",),
    "timestamp_utc": ("timestamp_utc",),
    "correlation_id": ("correlation_id",),
    "outcome": ("outcome",),
    "payload": ("payload",),
    "jurisdiction": ("jurisdiction",),
    "request_id": ("request_id",),
    "prev_hash": ("prev_hash",),
}

_OUTBOX_TIMESTAMP_FIELDS: Final[tuple[str, ...]] = (
    "timestamp_utc",
    "created_at_utc",
    "enqueued_at",
)


@dataclass(frozen=True)
class Page(Generic[T]):
    """Immutable cursor page: ``next_cursor`` is the last ``seq`` when more remain."""

    items: tuple[T, ...]
    next_cursor: int | None = None
    has_more: bool = False


def _columns(mapper: Any) -> frozenset[str]:
    """Return the persisted column names of an ORM-mapped table."""
    return frozenset(mapper.__table__.columns.keys())


def _read(row: Any, names: Iterable[str]) -> Any:
    for name in names:
        value = getattr(row, name, None)
        if value is not None:
            return value
    return None


def _as_utc(value: Any, name: str) -> dt.datetime:
    """Return ``value`` as UTC-aware; naive or non-datetime input is refused."""
    if not isinstance(value, dt.datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise DomainError(f"{name} must be a timezone-aware datetime", "AUDIT_TIMESTAMP_NAIVE")
    return value.astimezone(dt.timezone.utc)


def _action_values(action: Any) -> tuple[str, ...]:
    """Resolve the ``action`` filter against the ``AuditAction`` allowlist.

    A lookup, never a pass-through: an unrecognized string must never reach the
    ``WHERE`` clause as an arbitrary predicate.
    """
    raw = action.value if isinstance(action, AuditAction) else str(action)
    wanted = tuple(item.strip() for item in raw.split(",") if item.strip())
    if not wanted:
        raise DomainError("action filter must not be blank", "AUDIT_UNKNOWN_ACTION")
    values: list[str] = []
    for item in wanted:
        try:
            values.append(AuditAction(item).value)
        except ValueError as exc:
            raise DomainError(
                f"unknown audit action: {item!r}", "AUDIT_UNKNOWN_ACTION"
            ) from exc
    return tuple(values)


def _entry_from_row(row: Any) -> AuditLogEntry:
    """Rebuild a construction-only ``AuditLogEntry`` from a persisted row."""
    payload = _read(row, _ROW_FIELDS["payload"])
    if isinstance(payload, str):
        payload = json.loads(payload)
    kwargs: dict[str, Any] = {
        "event_type": _read(row, _ROW_FIELDS["event_type"]),
        "actor_id": _read(row, _ROW_FIELDS["actor_id"]),
        "resource_id": _read(row, _ROW_FIELDS["resource_id"]) or _NO_RESOURCE,
        "action": _read(row, _ROW_FIELDS["action"]),
        "timestamp_utc": _read(row, _ROW_FIELDS["timestamp_utc"]),
        "correlation_id": _read(row, _ROW_FIELDS["correlation_id"]),
        "outcome": _read(row, _ROW_FIELDS["outcome"]) or AuditOutcome.SUCCESS,
        "payload": payload,
        "prev_hash": _read(row, _ROW_FIELDS["prev_hash"]),
        "entry_id": _read(row, _ROW_FIELDS["entry_id"]),
        "jurisdiction": _read(row, _ROW_FIELDS["jurisdiction"]),
        "request_id": _read(row, _ROW_FIELDS["request_id"]),
    }
    missing = [name for name in _ENTRY_REQUIRED_FIELDS if kwargs.get(name) is None]
    if missing:
        raise DomainError(
            "audit row is missing required columns",
            "AUDIT_SCHEMA_MISMATCH",
            {"seq": int(getattr(row, "seq", 0) or 0), "columns": missing},
        )
    return AuditLogEntry(**{k: v for k, v in kwargs.items() if v is not None})


class SqlAuditLogRepository(AuditLogRepository):
    """Write-once audit store: hash-chained appends, indexed reads, sealed export."""

    def __init__(self, database: Database) -> None:
        self._database = database
        self._columns = _columns(AuditLogORM)
        for required in ("seq", "payload_hash", "chain_hash", "prev_hash"):
            if required not in self._columns:
                raise DomainError(
                    f"audit_logs is missing the {required} column",
                    "AUDIT_SCHEMA_MISMATCH",
                    {"column": required},
                )

    def append(self, entry: AuditLogEntry) -> None:
        """Append one entry synchronously -- the path security events require."""
        self._append_chunk((entry,))

    def append_many(self, entries: Sequence[AuditLogEntry]) -> int:
        """Append ``entries`` in batches, routing security events one-by-one."""
        pending = tuple(entries)
        if not pending:
            return 0

        appended = 0
        for entry in pending:
            if entry.is_security_sensitive():
                self._append_chunk((entry,))
                appended += 1

        batched = tuple(e for e in pending if not e.is_security_sensitive())
        for start in range(0, len(batched), _APPEND_BATCH_LIMIT):
            appended += self._append_chunk(batched[start : start + _APPEND_BATCH_LIMIT])
        return appended

    def query(
        self,
        user_id: str | None = None,
        from_utc: dt.datetime | None = None,
        to_utc: dt.datetime | None = None,
        action: str | None = None,
        resource_id: str | None = None,
        cursor: int | None = None,
        limit: int = _DEFAULT_PAGE_LIMIT,
    ) -> Page[AuditLogEntry]:
        """Return one ``seq``-descending cursor page matching the supplied filters."""
        resolved_limit = self._validate_limit(limit)
        predicates = self._predicates(user_id, from_utc, to_utc, action, resource_id)
        if cursor is not None:
            predicates.append(self._cursor_predicate(cursor))

        session = self._database.replica()
        with self._database.transaction(session, "READ COMMITTED") as txn:
            rows = (
                txn.execute(
                    select(AuditLogORM)
                    .where(*predicates)
                    .order_by(AuditLogORM.seq.desc())
                    .limit(resolved_limit + 1)
                )
                .scalars()
                .all()
            )

        items = tuple(_entry_from_row(row) for row in rows[:resolved_limit])
        has_more = len(rows) > resolved_limit
        return Page(
            items=items,
            next_cursor=int(rows[resolved_limit - 1].seq) if has_more and items else None,
            has_more=has_more,
        )

    def export_sealed(self, **query_filters: Any) -> bytes:
        """Stream the filtered window as JSONL chain proofs plus an attestation."""
        unknown = set(query_filters) - _QUERY_FILTERS
        if unknown:
            raise DomainError(
                "unsupported sealed-export filter",
                "AUDIT_INVALID_FILTER",
                {"filters": sorted(unknown)},
            )

        to_utc = _as_utc(query_filters.get("to_utc") or _now(), "to_utc")
        from_utc = query_filters.get("from_utc")
        if from_utc is None:
            from_utc = to_utc - dt.timedelta(days=365 * _EXPORT_MAX_SPAN_YEARS)
        else:
            from_utc = _as_utc(from_utc, "from_utc")
        if from_utc > to_utc:
            raise InvalidDateRangeError(
                "sealed export window is inverted",
                {"reason": "export_window_inverted"},
            )
        span_years = (to_utc - from_utc).total_seconds() / (365 * 86400)
        if span_years > _EXPORT_MAX_SPAN_YEARS:
            raise InvalidDateRangeError(
                "sealed export window exceeds the maximum span",
                {"max_years": _EXPORT_MAX_SPAN_YEARS, "reason": "export_span"},
            )
        filters = {**query_filters, "from_utc": from_utc, "to_utc": to_utc}

        # Continuity of prev_hash links can only be asserted over an unfiltered
        # walk: a filtered slice legitimately skips rows, so its predecessor is
        # absent and every link would look broken (false AUDIT_CHAIN_BROKEN).
        contiguous = all(
            filters.get(name) is None for name in ("user_id", "action", "resource_id")
        )
        predicates = self._predicates(
            filters.get("user_id"),
            filters.get("from_utc"),
            filters.get("to_utc"),
            filters.get("action"),
            filters.get("resource_id"),
        )

        body_parts: list[str] = []
        total = 0
        first_seq: int | None = None
        last_seq: int | None = None
        last_payload_hash: str | None = None
        last_chain_hash: str | None = None
        expected_prev = GENESIS_HASH

        after = 0
        while True:
            session = self._database.replica()
            with self._database.transaction(session, "READ COMMITTED") as txn:
                rows = (
                    txn.execute(
                        select(AuditLogORM)
                        .where(*predicates, AuditLogORM.seq > after)
                        .order_by(AuditLogORM.seq.asc())
                        .limit(_READ_CHUNK)
                    )
                    .scalars()
                    .all()
                )
            if not rows:
                break

            for row in rows:
                entry = _entry_from_row(row)
                stored_payload_hash = str(row.payload_hash)
                stored_chain_hash = str(row.chain_hash)
                stored_prev_hash = row.prev_hash or GENESIS_HASH
                if contiguous and stored_prev_hash != expected_prev:
                    self._raise_chain_broken(int(row.seq), "prev_hash")
                if entry.compute_payload_hash() != stored_payload_hash:
                    self._raise_chain_broken(int(row.seq), "payload_hash")
                if entry.chain_hash != stored_chain_hash:
                    self._raise_chain_broken(int(row.seq), "chain_hash")

                total += 1
                if total > _EXPORT_MAX_ROWS:
                    raise DomainError(
                        "sealed export exceeds the maximum row count",
                        "EXPORT_RANGE_EXCEEDED",
                        {"max_rows": _EXPORT_MAX_ROWS},
                    )

                first_seq = int(row.seq) if first_seq is None else first_seq
                last_seq = int(row.seq)
                last_payload_hash = stored_payload_hash
                last_chain_hash = stored_chain_hash
                expected_prev = stored_payload_hash

                body_parts.append(
                    json.dumps(
                        {
                            "seq": int(row.seq),
                            "entry": entry.to_dict(),
                            "prev_hash": stored_prev_hash,
                            "hash": stored_chain_hash,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                )

            after = int(rows[-1].seq)
            if len(rows) < _READ_CHUNK:
                break

        body = "".join(f"{part}\n" for part in body_parts)
        attestation: dict[str, Any] = {
            "head_seq": last_seq,
            "head_hash": last_chain_hash,
            "head_payload_hash": last_payload_hash,
            "first_seq": first_seq,
            "last_seq": last_seq,
            "total_entries": total,
            "contiguous_chain": contiguous,
            "export_timestamp_utc": _now().isoformat().replace("+00:00", "Z"),
            "filter": self._serializable_filters(filters),
        }
        key = os.environ.get(_EXPORT_HMAC_ENV)
        if key:
            attestation["export_hmac"] = hmac.new(
                key.encode("utf-8"), body.encode("utf-8"), hashlib.sha256
            ).hexdigest()
        else:
            # Unsigned exports stay possible for local/test use, but never silently.
            _LOGGER.warning("audit_export_hmac_key_missing", extra={"entries": total})

        attestation_line = json.dumps(
            {"_attestation": attestation}, sort_keys=True, separators=(",", ":")
        )
        # Count and identifiers only: export payload content must not reach logs.
        _LOGGER.info("audit_sealed_export", extra={"entries": total, "head_seq": last_seq})
        return f"{body}---\n{attestation_line}\n".encode("utf-8")

    def verify_chain(self) -> bool:
        """Walk the whole chain; False (logged at ERROR) on the first broken link."""
        try:
            self._walk_chain()
        except DomainError as exc:
            _LOGGER.error(
                "audit_chain_broken",
                extra={"seq": exc.context.get("seq"), "reason": exc.context.get("reason")},
            )
            return False
        return True

    def _walk_chain(self) -> None:
        """Raise ``DomainError("AUDIT_CHAIN_BROKEN")`` at the first broken link."""
        after = 0
        expected_prev = GENESIS_HASH
        while True:
            # Primary, not replica: a lagging copy would report false breaks.
            session = self._database.primary()
            with self._database.transaction(session, "READ COMMITTED") as txn:
                rows = (
                    txn.execute(
                        select(AuditLogORM)
                        .where(AuditLogORM.seq > after)
                        .order_by(AuditLogORM.seq.asc())
                        .limit(_READ_CHUNK)
                    )
                    .scalars()
                    .all()
                )
            if not rows:
                return
            for row in rows:
                entry = _entry_from_row(row)
                stored_payload_hash = str(row.payload_hash)
                if (row.prev_hash or GENESIS_HASH) != expected_prev:
                    self._raise_chain_broken(int(row.seq), "prev_hash")
                if entry.compute_payload_hash() != stored_payload_hash:
                    self._raise_chain_broken(int(row.seq), "payload_hash")
                if entry.chain_hash != str(row.chain_hash):
                    self._raise_chain_broken(int(row.seq), "chain_hash")
                expected_prev = stored_payload_hash
                after = int(row.seq)
            if len(rows) < _READ_CHUNK:
                return

    @staticmethod
    def _raise_chain_broken(seq: int, reason: str) -> None:
        """Surface a break as a typed domain error -- never retried, always escalated."""
        raise DomainError(
            "audit chain integrity failure", "AUDIT_CHAIN_BROKEN", {"seq": seq, "reason": reason}
        )

    def _validate_limit(self, limit: Any) -> int:
        if isinstance(limit, bool) or not isinstance(limit, int):
            try:
                limit = int(limit)
            except (TypeError, ValueError) as exc:
                raise DomainError("limit must be an integer", "AUDIT_INVALID_LIMIT") from exc
        if limit < 1:
            raise DomainError("limit must be at least 1", "AUDIT_INVALID_LIMIT")
        return min(limit, _MAX_PAGE_LIMIT)

    def _cursor_predicate(self, cursor: Any) -> Any:
        if isinstance(cursor, bool) or not isinstance(cursor, int):
            try:
                cursor = int(cursor)
            except (TypeError, ValueError) as exc:
                raise DomainError(
                    "cursor must be a positive seq value", "AUDIT_INVALID_CURSOR"
                ) from exc
        if cursor < 1:
            raise DomainError("cursor must be a positive seq value", "AUDIT_INVALID_CURSOR")
        return AuditLogORM.seq < cursor

    def _predicates(
        self,
        user_id: str | None,
        from_utc: dt.datetime | None,
        to_utc: dt.datetime | None,
        action: str | None,
        resource_id: str | None,
    ) -> list[Any]:
        """Build fully parameterized ``WHERE`` terms for the composite indexes."""
        predicates: list[Any] = []
        if user_id is not None:
            predicates.append(AuditLogORM.actor_id == str(user_id))
        if resource_id is not None:
            predicates.append(AuditLogORM.resource_id == str(resource_id))
        if action is not None:
            values = _action_values(action)
            predicates.append(
                AuditLogORM.action == values[0]
                if len(values) == 1
                else AuditLogORM.action.in_(values)
            )
        if from_utc is not None:
            predicates.append(AuditLogORM.timestamp_utc >= _as_utc(from_utc, "from_utc"))
        if to_utc is not None:
            predicates.append(AuditLogORM.timestamp_utc <= _as_utc(to_utc, "to_utc"))
        return predicates

    @staticmethod
    def _serializable_filters(filters: dict[str, Any]) -> dict[str, Any]:
        return {
            key: (
                value.isoformat().replace("+00:00", "Z")
                if isinstance(value, dt.datetime)
                else str(value)
            )
            for key, value in sorted(filters.items())
            if value is not None and key in _QUERY_FILTERS
        }

    def _append_chunk(self, entries: Sequence[AuditLogEntry]) -> int:
        """Append a linked chunk in one audit-pool transaction under an advisory lock."""
        if not entries:
            return 0

        session = self._database.audit()
        with self._database.transaction(session, "SERIALIZABLE") as txn:
            # Transaction-scoped: auto-released on COMMIT/ROLLBACK/connection loss,
            # which a session-level pg_advisory_lock would not guarantee.
            txn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _ADVISORY_LOCK_KEY})

            pending = self._without_duplicates(txn, entries)
            if not pending:
                return 0

            prev_hash = self._head_hash(txn)
            values: list[dict[str, Any]] = []
            for entry in pending:
                linked = entry.with_prev_hash(prev_hash)
                values.append(self._row_values(linked))
                prev_hash = linked.payload_hash

            txn.execute(insert(AuditLogORM), values)
            return len(values)

    def _without_duplicates(
        self, txn: Session, entries: Sequence[AuditLogEntry]
    ) -> tuple[AuditLogEntry, ...]:
        """Skip entries whose ``entry_id`` is already durable (crash-replay idempotency)."""
        if "entry_id" not in self._columns:
            return tuple(entries)
        identifiers = [entry.entry_id for entry in entries]
        existing = set(
            txn.execute(
                select(AuditLogORM.entry_id).where(AuditLogORM.entry_id.in_(identifiers))
            )
            .scalars()
            .all()
        )
        return tuple(entry for entry in entries if entry.entry_id not in existing)

    def _head_hash(self, txn: Session) -> str:
        """Return the newest ``payload_hash`` to link onto, or the genesis anchor."""
        head = txn.execute(
            select(AuditLogORM.payload_hash).order_by(AuditLogORM.seq.desc()).limit(1)
        ).scalar_one_or_none()
        return str(head) if head is not None else GENESIS_HASH

    def _row_values(self, entry: AuditLogEntry) -> dict[str, Any]:
        row = entry.to_dict()
        # The value object renders ISO text for export; persistence takes the aware
        # datetime so the driver binds timestamptz rather than a string literal.
        row["timestamp_utc"] = entry.timestamp_utc
        return {key: value for key, value in row.items() if key in self._columns}


class OutboxFlusher:
    """Drain due ``audit_outbox`` rows into the hash-chained audit store."""

    def __init__(self, database: Database, max_batch: int = 50, max_attempts: int = 8) -> None:
        self._database = database
        self._repository = SqlAuditLogRepository(database)
        self._columns = _columns(AuditOutboxORM)
        self._max_batch = self._positive_int(max_batch, "max_batch", _APPEND_BATCH_LIMIT)
        self._max_attempts = self._positive_int(max_attempts, "max_attempts", None)
        for required in ("status", "attempts", "next_retry_at"):
            if required not in self._columns:
                raise DomainError(
                    f"audit_outbox is missing the {required} column",
                    "AUDIT_SCHEMA_MISMATCH",
                    {"column": required},
                )

    def flush_batch(self) -> int:
        """Flush one batch of due outbox rows and return the number appended."""
        claimed, rejected = self._claim_due()

        # Unparseable rows can never flush, so they dead-letter immediately rather
        # than retrying forever and starving the FIFO queue behind them.
        if rejected:
            self._record_failures(rejected, _UNPARSEABLE, force_dead=True)

        if not claimed:
            return 0

        identifiers = tuple(row_id for row_id, _ in claimed)
        entries = tuple(entry for _, entry in claimed)

        try:
            flushed = self._repository.append_many(entries)
        except Exception as exc:
            self._record_failures(identifiers, exc, force_dead=False)
            return 0

        self._mark_flushed(identifiers)
        return flushed

    @staticmethod
    def _positive_int(value: Any, name: str, upper: int | None) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            try:
                value = int(value)
            except (TypeError, ValueError) as exc:
                raise DomainError(f"{name} must be an integer", "AUDIT_INVALID_CONFIG") from exc
        if value < 1:
            raise DomainError(f"{name} must be at least 1", "AUDIT_INVALID_CONFIG")
        return min(value, upper) if upper is not None else value

    def _claim_due(self) -> tuple[tuple[tuple[int, AuditLogEntry], ...], tuple[int, ...]]:
        """Lock the next due rows, keeping concurrent workers' batches disjoint."""
        session = self._database.audit()
        with self._database.transaction(session, "READ COMMITTED") as txn:
            rows = (
                txn.execute(
                    select(AuditOutboxORM)
                    .where(
                        AuditOutboxORM.status == "pending",
                        AuditOutboxORM.next_retry_at <= func.now(),
                    )
                    .order_by(AuditOutboxORM.id.asc())
                    .limit(self._max_batch)
                    .with_for_update(skip_locked=True)
                )
                .scalars()
                .all()
            )
            # Rows expire at commit, so entries are materialized while still locked.
            entries: list[tuple[int, AuditLogEntry]] = []
            rejected: list[int] = []
            for row in rows:
                try:
                    entries.append((int(row.id), _outbox_entry(row)))
                except Exception:
                    rejected.append(int(row.id))
            return tuple(entries), tuple(rejected)

    def _mark_flushed(self, identifiers: Sequence[int]) -> None:
        """Record durability of the append with its own short transaction."""
        session = self._database.audit()
        values: dict[str, Any] = {"status": "flushed"}
        if "flushed_at" in self._columns:
            values["flushed_at"] = _now()
        with self._database.transaction(session, "READ COMMITTED") as txn:
            txn.execute(
                update(AuditOutboxORM)
                .where(AuditOutboxORM.id.in_(tuple(identifiers)))
                .values(**values)
            )

    def _record_failures(
        self, identifiers: Sequence[int], cause: BaseException, *, force_dead: bool
    ) -> None:
        """Back off per row, dead-lettering at ``max_attempts`` without deleting."""
        dead: list[int] = []
        session = self._database.audit()
        with self._database.transaction(session, "READ COMMITTED") as txn:
            for row_id in identifiers:
                attempts = self._attempts_of(txn, row_id) + 1
                values: dict[str, Any] = {"attempts": attempts}
                if force_dead or attempts >= self._max_attempts:
                    values["status"] = "dead"
                    dead.append(row_id)
                else:
                    delay = min(2 ** attempts, _BACKOFF_CAP_SECONDS)
                    delay *= random.uniform(_JITTER_LOW, _JITTER_HIGH)
                    values["next_retry_at"] = _now() + dt.timedelta(seconds=delay)
                txn.execute(
                    update(AuditOutboxORM)
                    .where(AuditOutboxORM.id == row_id)
                    .values(**values)
                )

        if dead:
            # Dead rows are forensic evidence: retained, never deleted.
            _LOGGER.error(
                "audit_outbox_dead_lettered",
                extra={
                    "count": len(dead),
                    "outbox_ids": list(dead),
                    "reason": type(cause).__name__,
                },
            )
            self._emit_dead_letter_audits(dead, cause)

    @staticmethod
    def _attempts_of(txn: Session, row_id: int) -> int:
        attempts = txn.execute(
            select(AuditOutboxORM.attempts).where(AuditOutboxORM.id == row_id)
        ).scalar_one_or_none()
        return int(attempts) if attempts is not None else 0

    def _emit_dead_letter_audits(self, dead: Sequence[int], cause: BaseException) -> None:
        """Record the loss of audit events itself -- a compliance event in its own right."""
        for row_id in dead:
            try:
                self._repository.append(
                    AuditLogEntry(
                        event_type=AuditEventType.SECURITY_EVENT,
                        actor_id="system",
                        resource_id=str(row_id),
                        action=AuditAction.OUTBOX_DEAD_LETTER,
                        timestamp_utc=_now(),
                        correlation_id=f"outbox-{row_id}",
                        outcome=AuditOutcome.FAILED,
                        payload={"reason": type(cause).__name__},
                    )
                )
            except Exception:
                # The audit store is the thing that failed; nothing else to try.
                _LOGGER.error("audit_dead_letter_audit_failed", extra={"outbox_id": row_id})


_UNPARSEABLE = DomainError(
    "audit outbox row could not be deserialized", "AUDIT_OUTBOX_UNPARSEABLE"
)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _outbox_entry(row: Any) -> AuditLogEntry:
    """Rebuild the value object an enqueuing transaction recorded."""
    payload = getattr(row, "payload", None)
    if isinstance(payload, str):
        payload = json.loads(payload)
    resource_id = _read(row, ("resource_id",)) or _NO_RESOURCE
    return AuditLogEntry(
        event_type=_read(row, ("event_type",)),
        actor_id=_read(row, ("actor_id", "user_id")),
        resource_id=resource_id,
        action=_read(row, ("action",)),
        timestamp_utc=_read(row, _OUTBOX_TIMESTAMP_FIELDS),
        correlation_id=_read(row, ("correlation_id",)) or f"outbox-{row.id}",
        outcome=_read(row, ("outcome",)) or AuditOutcome.SUCCESS,
        payload=payload,
        entry_id=_read(row, ("entry_id",)),
        jurisdiction=_read(row, ("jurisdiction",)),
        request_id=_read(row, ("request_id",)),
        prev_hash=None,
    )
