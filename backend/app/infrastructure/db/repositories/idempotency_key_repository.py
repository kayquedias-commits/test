"""Postgres adapter for the generation idempotency reservation port.

Postgres is the authoritative, durable reservation store behind the
no-duplicate-artifact guarantee; Redis is only a replay fast-path whose loss
must degrade to a slower, still-correct query here rather than admit a
duplicate artifact.

Transaction discipline is the contract of this module: ``reserve``, ``release``
and ``purge_expired`` commit in their own short transaction (they must be visible
to concurrent callers before generation work starts and must survive a rolled-back
business transaction), while ``record_response`` runs on the caller's session so
the stored response envelope becomes visible atomically with the report artifact.

Connectivity failures are remapped to ``DatabaseConnectionError`` and propagate
unchanged so the middleware's breaker can retry and then fail closed: proceeding
without a reservation is the unsafe default for this guarantee.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
from contextlib import contextmanager
from typing import Any, Callable, Final, Iterator

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DisconnectionError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    IdempotencyKeyRepository,
    IdempotencyReservation,
    ReservationState,
    StoredResponse,
)
from app.domain.errors import DatabaseConnectionError
from app.infrastructure.db.models import IdempotencyKeyORM

__all__ = ["PostgresIdempotencyKeyRepository", "SqlAlchemyIdempotencyKeyRepository"]

# 64 chars is the narrower of the model's String(64) column and the migration's
# 16..128 length check; only the intersection is accepted by both tiers.
_KEY_MIN_CHARS: Final[int] = 16
_KEY_MAX_CHARS: Final[int] = 64
_OWNER_MAX_CHARS: Final[int] = 128
_BODY_HASH_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")

_MIN_TTL_SECONDS: Final[int] = 60
_MAX_TTL_SECONDS: Final[int] = 604_800
DEFAULT_TTL_SECONDS: Final[int] = 86_400

# Table-bloat guard: the envelope is small response shaping, never report rows.
_MAX_BODY_BYTES: Final[int] = 262_144
_MAX_PURGE_LIMIT: Final[int] = 5_000

# One reserve call may retry the decision ladder at most this often when a
# concurrent release/purge makes the observed row vanish mid-decision.
_RESERVE_ATTEMPTS: Final[int] = 3

_CONNECTIVITY_ERRORS: Final[tuple[type[BaseException], ...]] = (
    OperationalError,
    DisconnectionError,
    PoolTimeoutError,
)

# Reservation state has no column: a NULL `response` means in-progress, a
# populated `response` means completed. The envelope is {status_code, body};
# report_id/job_id stay in their own columns so replay never stores report rows.
_RESERVATION_COLUMNS: Final[tuple[Any, ...]] = (
    IdempotencyKeyORM.actor_id,
    IdempotencyKeyORM.body_hash,
    IdempotencyKeyORM.response,
    IdempotencyKeyORM.report_id,
    IdempotencyKeyORM.job_id,
    IdempotencyKeyORM.expires_at,
)

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)


def _as_utc(value: dt.datetime) -> dt.datetime:
    """Return ``value`` tz-aware in UTC, treating naive DB/fixture values as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)


class PostgresIdempotencyKeyRepository(IdempotencyKeyRepository):
    """Idempotency reservation store backed by the ``idempotency_keys`` table.

    Every statement is a single parameterized Core construct against indexed
    columns; reservation state is decided inside ``WHERE`` clauses so there is no
    check-then-act window in which two workers both believe they hold the key.
    """

    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        read_session_factory: Callable[[], Session] | None = None,
        default_ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> None:
        """Bind write/read session factories and the default reservation TTL.

        Args:
            session_factory: Zero-arg factory returning a write session
                (``Database.primary``). A factory, not a bound session, because
                ``reserve``/``release``/``purge_expired`` own short transactions.
            read_session_factory: Optional read session (``Database.replica``)
                used by ``find_for_replay`` only; state-deciding reads always use
                the primary.
            default_ttl_seconds: Reservation/replay window applied when a caller
                does not pass ``ttl_seconds``; supplied from ``Settings``.
        """
        if not _MIN_TTL_SECONDS <= default_ttl_seconds <= _MAX_TTL_SECONDS:
            raise ValueError("default_ttl_seconds must be between 60 and 604800")
        self._session_factory = session_factory
        self._read_session_factory = read_session_factory or session_factory
        self._default_ttl_seconds = int(default_ttl_seconds)

    def reserve(
        self,
        key: str,
        *,
        owner_scope: str,
        request_hash: str,
        ttl_seconds: int | None = None,
        now_utc: dt.datetime | None = None,
    ) -> IdempotencyReservation:
        """Atomically claim ``key`` for ``owner_scope`` or classify the existing row.

        Returns ``RESERVED`` when this call created (or took over) the
        reservation, ``REPLAY`` carrying the stored envelope when the same actor
        previously completed the identical request, ``CONFLICT`` when the key is
        already completed with a different hash or held under a different actor,
        and ``IN_PROGRESS`` when a live reservation is held by a prior attempt.

        The caller runs generation work only on a ``RESERVED`` result.
        """
        self._validate_key(key)
        self._validate_owner(owner_scope)
        self._validate_request_hash(request_hash)

        ttl = self._default_ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        if not _MIN_TTL_SECONDS <= ttl <= _MAX_TTL_SECONDS:
            raise ValueError("ttl_seconds must be between 60 and 604800")

        # Caller-supplied clock is the seam that keeps expiry behaviour testable
        # at short TTLs; production passes None and gets the server clock.
        now = _as_utc(now_utc) if now_utc is not None else dt.datetime.now(dt.timezone.utc)
        expires_at = now + dt.timedelta(seconds=ttl)

        for _ in range(_RESERVE_ATTEMPTS):
            outcome = self._reserve_once(
                key,
                owner_scope=owner_scope,
                request_hash=request_hash,
                now=now,
                expires_at=expires_at,
            )
            if outcome is not None:
                return outcome

        # The row kept vanishing under a concurrent release/purge. Fail closed to
        # a retry-later state; a synthetic RESERVED would permit a duplicate.
        _LOGGER.warning(
            "idempotency_reserve_contended",
            extra={"key": self._log_key(key), "actor": self._actor_ref(owner_scope)},
        )
        return self._reservation(ReservationState.IN_PROGRESS, expires_at_utc=expires_at)

    def record_response(
        self,
        key: str,
        *,
        session: Session,
        owner_scope: str,
        status_code: int,
        body_json: dict[str, Any],
        report_id: Any = None,
        job_id: Any = None,
    ) -> bool:
        """Store the completed response envelope on the caller's business transaction.

        ``session`` is required and must be the caller's in-transaction session:
        this method never opens, commits, or closes a session, so a rolled-back
        generation transaction also discards the envelope and a retry re-generates
        instead of replaying a ``report_id`` that never committed. Returns False
        when the guarded update matched nothing (already completed, foreign
        owner, or released), leaving any prior envelope untouched.
        """
        self._validate_key(key)
        self._validate_owner(owner_scope)
        envelope = self._envelope(status_code, body_json)

        recorded = session.execute(
            update(IdempotencyKeyORM)
            .where(
                IdempotencyKeyORM.key == key,
                IdempotencyKeyORM.actor_id == owner_scope,
                IdempotencyKeyORM.response.is_(None),
            )
            .values(response=envelope, report_id=report_id, job_id=job_id)
        ).rowcount
        return bool(recorded)

    def release(self, key: str, *, owner_scope: str) -> bool:
        """Delete an actor's own reservation so a failed generation does not burn the key.

        Commits in its own short transaction: the free-up must be durable
        regardless of the enclosing business transaction's outcome. Returns False
        when no reservation for that actor existed.
        """
        self._validate_key(key)
        self._validate_owner(owner_scope)

        with self._short_transaction() as session:
            deleted = session.execute(
                delete(IdempotencyKeyORM).where(
                    IdempotencyKeyORM.key == key,
                    IdempotencyKeyORM.actor_id == owner_scope,
                )
            ).rowcount
        return bool(deleted)

    def purge_expired(self, now_utc: dt.datetime, *, limit: int = 500) -> int:
        """Physically delete up to ``limit`` reservations past ``now_utc``.

        Idempotent and safe under concurrent invocation; returns the deleted row
        count. Physical deletion (not a flag) is what makes purged response
        envelopes irrecoverable.
        """
        if now_utc is None or now_utc.tzinfo is None:
            raise ValueError("now_utc must be a timezone-aware datetime")
        if not 1 <= int(limit) <= _MAX_PURGE_LIMIT:
            raise ValueError(f"limit must be between 1 and {_MAX_PURGE_LIMIT}")
        cutoff = _as_utc(now_utc)

        with self._short_transaction() as session:
            # IN (SELECT ... LIMIT) is the Postgres stand-in for DELETE ... LIMIT;
            # the ordered subquery rides ix_idempotency_keys_expires_at.
            victims = (
                select(IdempotencyKeyORM.key)
                .where(IdempotencyKeyORM.expires_at <= cutoff)
                .order_by(IdempotencyKeyORM.expires_at)
                .limit(int(limit))
            )
            deleted = session.execute(
                delete(IdempotencyKeyORM).where(IdempotencyKeyORM.key.in_(victims))
            ).rowcount
        return int(deleted)

    def find_for_replay(self, key: str, owner_scope: str) -> IdempotencyReservation | None:
        """Look up a completed, unexpired replay for the Redis fast-path miss.

        Read-only and replica-eligible: a stale answer here is harmless because
        the authoritative admission decision is always the subsequent ``reserve``
        on the primary. Returns None for absent, foreign-owned, still in-progress,
        or expired rows.
        """
        self._validate_key(key)
        self._validate_owner(owner_scope)

        with self._short_transaction(read_only=True) as session:
            row = self._fetch(session, key)

        if row is None or row["actor_id"] != owner_scope or not row["response"]:
            return None
        if _as_utc(row["expires_at"]) <= dt.datetime.now(dt.timezone.utc):
            return None

        stored = self._stored_response(row["response"])
        return self._reservation(
            ReservationState.REPLAY,
            expires_at_utc=row["expires_at"],
            reserved_at_utc=None,
            stored=stored,
            report_id=row["report_id"],
            job_id=row["job_id"],
        )

    def _reserve_once(
        self,
        key: str,
        *,
        owner_scope: str,
        request_hash: str,
        now: dt.datetime,
        expires_at: dt.datetime,
    ) -> IdempotencyReservation | None:
        """Run one claim-or-classify pass in its own short transaction.

        Returns None when the observed row vanished or another caller won a
        takeover, which makes the caller re-run the ladder.
        """
        with self._short_transaction() as session:
            inserted = session.execute(
                pg_insert(IdempotencyKeyORM)
                .values(
                    key=key,
                    actor_id=owner_scope,
                    body_hash=request_hash,
                    response=None,
                    report_id=None,
                    job_id=None,
                    expires_at=expires_at,
                )
                .on_conflict_do_nothing(index_elements=["key"])
            ).rowcount
            if inserted == 1:
                return self._reservation(
                    ReservationState.RESERVED,
                    expires_at_utc=expires_at,
                    reserved_at_utc=now,
                )

            row = self._fetch(session, key)
            if row is None:
                return None

            # Actor isolation is checked before any hash/replay comparison: `key`
            # is the primary key, so a second actor cannot hold an independent row,
            # and replaying across actors would disclose another user's artifact.
            if row["actor_id"] != owner_scope:
                _LOGGER.warning(
                    "idempotency_key_foreign_owner",
                    extra={"key": self._log_key(key), "actor": self._actor_ref(owner_scope)},
                )
                return self._reservation(
                    ReservationState.CONFLICT, expires_at_utc=row["expires_at"]
                )

            live = _as_utc(row["expires_at"]) > now
            if row["response"] and live:
                if row["body_hash"] == request_hash:
                    return self._reservation(
                        ReservationState.REPLAY,
                        expires_at_utc=row["expires_at"],
                        stored=self._stored_response(row["response"]),
                        report_id=row["report_id"],
                        job_id=row["job_id"],
                    )
                # The stored and supplied hashes are server-side only; neither is
                # logged nor returned, so a conflict leaks no payload material.
                return self._reservation(
                    ReservationState.CONFLICT, expires_at_utc=row["expires_at"]
                )
            if not row["response"] and live:
                # Middleware derives Retry-After from expires_at_utc for this state.
                return self._reservation(
                    ReservationState.IN_PROGRESS, expires_at_utc=row["expires_at"]
                )

            # Expired holder (crashed worker) or expired completed row: one atomic
            # compare-and-set. The expiry guard lives in the WHERE clause, so two
            # racing takeovers serialize on the row lock and exactly one wins.
            took = session.execute(
                update(IdempotencyKeyORM)
                .where(
                    IdempotencyKeyORM.key == key,
                    IdempotencyKeyORM.expires_at <= now,
                )
                .values(
                    actor_id=owner_scope,
                    body_hash=request_hash,
                    response=None,
                    report_id=None,
                    job_id=None,
                    expires_at=expires_at,
                )
            ).rowcount
            if took != 1:
                return None

            confirmed = self._fetch(session, key)
            if (
                confirmed is None
                or confirmed["actor_id"] != owner_scope
                or confirmed["response"]
            ):
                _LOGGER.warning(
                    "idempotency_takeover_recheck_failed",
                    extra={"key": self._log_key(key), "actor": self._actor_ref(owner_scope)},
                )
                return self._reservation(
                    ReservationState.IN_PROGRESS, expires_at_utc=expires_at
                )

            _LOGGER.info(
                "idempotency_reservation_taken_over",
                extra={"key": self._log_key(key), "actor": self._actor_ref(owner_scope)},
            )
            return self._reservation(
                ReservationState.RESERVED,
                expires_at_utc=expires_at,
                reserved_at_utc=now,
            )

    @contextmanager
    def _short_transaction(self, *, read_only: bool = False) -> Iterator[Session]:
        """Yield a session inside one self-committing transaction, mapped on failure.

        Session creation is inside the guarded block so a pool-checkout timeout is
        remapped too. Integrity/programming/data errors are deliberately not
        caught: they are caller bugs and must propagate with their own typing.
        """
        factory = self._read_session_factory if read_only else self._session_factory
        try:
            session = factory()
        except _CONNECTIVITY_ERRORS as exc:
            raise DatabaseConnectionError(
                "idempotency store unavailable", context={"reason": "checkout_failed"}
            ) from exc
        try:
            with session:
                with session.begin():
                    yield session
        except _CONNECTIVITY_ERRORS as exc:
            # Fail closed: the middleware's breaker retries, then returns 503
            # rather than generating without a reservation.
            _LOGGER.error(
                "idempotency_store_unavailable",
                extra={"reason": "connection_failure", "read_only": read_only},
            )
            raise DatabaseConnectionError(
                "idempotency store unavailable", context={"reason": "connection_failure"}
            ) from exc

    @staticmethod
    def _fetch(session: Session, key: str) -> Any | None:
        """Read the reservation columns for ``key`` as a plain row mapping."""
        return session.execute(
            select(*_RESERVATION_COLUMNS)
            .where(IdempotencyKeyORM.key == key)
            .limit(1)
        ).mappings().first()

    @staticmethod
    def _reservation(
        state: ReservationState,
        *,
        expires_at_utc: dt.datetime,
        reserved_at_utc: dt.datetime | None = None,
        stored: StoredResponse | None = None,
        report_id: Any = None,
        job_id: Any = None,
    ) -> IdempotencyReservation:
        """Build the port record; only rows this call created carry ``reserved_at_utc``."""
        return IdempotencyReservation(
            state=state,
            reserved_at_utc=reserved_at_utc,
            expires_at_utc=expires_at_utc,
            stored_status_code=None if stored is None else stored.status_code,
            stored_body_json=None if stored is None else stored.body_json,
            report_id=report_id,
            job_id=job_id,
        )

    @staticmethod
    def _stored_response(payload: Any) -> StoredResponse | None:
        """Decode a stored envelope, tolerating rows that predate the envelope shape."""
        if not isinstance(payload, dict) or "status_code" not in payload:
            return None
        return StoredResponse(
            status_code=int(payload["status_code"]),
            body_json=payload.get("body"),
        )

    @staticmethod
    def _envelope(status_code: int, body_json: dict[str, Any]) -> dict[str, Any]:
        """Shape the replayable envelope, rejecting invalid statuses and oversized bodies."""
        if not 100 <= int(status_code) <= 599:
            raise ValueError("status_code must be a valid HTTP status code")
        if not isinstance(body_json, dict):
            raise ValueError("body_json must be a JSON object")
        # Cap measured on the serialized form: an oversized envelope would bloat
        # the JSONB column, and the error message must not echo the payload.
        if len(json.dumps(body_json, default=str).encode("utf-8")) > _MAX_BODY_BYTES:
            raise ValueError("body_json exceeds the stored response size limit")
        return {"status_code": int(status_code), "body": body_json}

    @staticmethod
    def _log_key(key: str) -> str:
        """Mask a key for logging: enough to correlate, not enough to replay."""
        return key[:8] + "..."

    @staticmethod
    def _actor_ref(owner_scope: str) -> str:
        """One-way reference to the owner scope for logs (never the raw subject)."""
        return hashlib.sha256(owner_scope.encode("utf-8")).hexdigest()[:12]

    @staticmethod
    def _validate_key(key: str) -> None:
        """Reject keys the persistence tier would truncate or reject (400, not 500)."""
        if not isinstance(key, str) or not _KEY_MIN_CHARS <= len(key) <= _KEY_MAX_CHARS:
            raise ValueError(f"key must be between {_KEY_MIN_CHARS} and {_KEY_MAX_CHARS} characters")

    @staticmethod
    def _validate_owner(owner_scope: str) -> None:
        """Reject an empty or over-wide owner scope before it reaches the driver."""
        if not isinstance(owner_scope, str) or not owner_scope.strip():
            raise ValueError("owner_scope must be a non-empty string")
        if len(owner_scope) > _OWNER_MAX_CHARS:
            raise ValueError(f"owner_scope must not exceed {_OWNER_MAX_CHARS} characters")

    @staticmethod
    def _validate_request_hash(request_hash: str) -> None:
        """Require a lowercase SHA-256 hex digest, mirroring the column CHECK."""
        if not isinstance(request_hash, str) or not _BODY_HASH_RE.match(request_hash):
            raise ValueError("request_hash must be a 64-character lowercase hex digest")


SqlAlchemyIdempotencyKeyRepository = PostgresIdempotencyKeyRepository
