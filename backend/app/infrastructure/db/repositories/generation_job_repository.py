"""SQL adapter implementing the ``GenerationJobRepository`` port.

Infrastructure layer only: ``GenerationJobORM`` never crosses a public method
signature, return type or error payload — reads are rebuilt into the
``GenerationJob`` aggregate by ``_to_domain`` and writes enumerate columns
explicitly.

Transition discipline: legality is the aggregate's call (``GenerationJob``
validates the state machine before this adapter is reached); the
``WHERE state = :expected`` clause on ``transition`` is the second, storage-level
guard that makes concurrent claims atomic. A zero-row CAS never retries here —
retrying is the worker's decision, so the adapter re-reads for log context and
raises ``ConcurrentGenerationConflictError``.

Query discipline: zero ``text()`` and zero string-built SQL; ``JobState`` values
are allowlisted through the domain enum before any statement is composed. The
frozen command payload is persisted and read back but never logged, never
echoed into an error context, and never carries result data.

Transaction discipline: the caller owns commit/rollback (``Database.transaction``
or ``SqlUnitOfWork``); this adapter flushes at most and never commits, closes or
begins a session of its own.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import time
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any, Final

from sqlalchemy import func, select, tuple_, update
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    GenerationJobRepository,
    Page,
    RlsPredicate,
)
from app.domain.entities.generation_job import GenerationJob, JobFailure, JobState
from app.domain.errors import (
    ConcurrentGenerationConflictError,
    DomainError,
    IllegalStateTransitionError,
    InsufficientPermissionError,
    NotFoundError,
)
from app.infrastructure.db.models import GenerationJobORM

__all__ = ["SqlGenerationJobRepository"]

_LOGGER = logging.getLogger(__name__)

# Hard ceilings enforced inside the adapter: a caller-supplied wait budget or
# progress figure is never trusted with a pool slot or a gauge value.
_MAX_POLL_WAIT_SECONDS: Final[float] = 20.0
_POLL_INTERVAL_SECONDS: Final[float] = 0.5
_MAX_PAYLOAD_BYTES: Final[int] = 64 * 1024
_MAX_PAYLOAD_DEPTH: Final[int] = 4
_MAX_FAILURE_REASON_CHARS: Final[int] = 128

# ``generation_jobs`` has one column per persisted concern; everything else the
# aggregate carries (requester identity, attempt bookkeeping, operator detail)
# round-trips inside the payload under this reserved key. It is storage metadata,
# not part of the worker's generation command.
_AGGREGATE_KEY: Final[str] = "_aggregate"

_STATE_VALUES: Final[frozenset[str]] = frozenset(state.value for state in JobState)

# Enqueue-time command keys. Anything else is a schema violation: a payload key
# nobody declared is how a connector credential or a raw SQL fragment reaches a
# JSONB column, so the allowlist fails closed instead of persisting it.
_ALLOWED_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "report_type",
        "period_start",
        "period_end",
        "entity_id",
        "filters",
        "formatting_options",
        "precision",
        "columns",
        "snapshot_id",
        "data_snapshot_id",
        "requested_by",
        "actor_id",
        "roles",
        "jurisdiction",
        "data_restrictions",
        "idempotency_key",
        "correlation_id",
        "template_id",
        "webhook_url",
        "source_name",
        "deadline_utc",
        "enqueued_at_utc",
        "parameter_hash",
        "max_attempts",
    }
)

# Unambiguous credential shapes are scanned everywhere. A bare long hex run is
# not: parameter hashes and snapshot ids are legitimately 64-char hex, so that
# pattern is applied only under key names that already look secret-bearing.
_UNIVERSAL_SECRET_PATTERNS: Final[tuple[re.Pattern[str], ...]] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp|mssql|clickhouse)://",
        r"\bbearer\s+[a-z0-9._~+/-]{8,}",
        r"\b(?:api[-_]?key|secret|token|password|passwd|credential)s?\s*[:=]",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"\bAKIA[0-9A-Z]{16}\b",
        r":[^/\s]{3,}@",
    )
)
_HEX_SECRET_PATTERN: Final[re.Pattern[str]] = re.compile(r"\b[0-9a-f]{32,}\b", re.IGNORECASE)
_SECRET_LIKELY_KEY_PARTS: Final[tuple[str, ...]] = (
    "key",
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
)

_CONTROL_CHARS: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")

# Attribute spellings tolerated on the RLS carrier, in priority order: the one
# owner dimension it may express, and the entity dimension it may narrow to.
_RLS_SUBJECT_ATTRS: Final[tuple[str, ...]] = (
    "subject",
    "subject_id",
    "user_id",
    "actor_id",
    "sub",
    "owner",
)
_RLS_SUBJECT_SET_ATTRS: Final[tuple[str, ...]] = (
    "subjects",
    "user_ids",
    "actor_ids",
    "authorized_subjects",
)
_RLS_ENTITY_SET_ATTRS: Final[tuple[str, ...]] = (
    "entity_ids",
    "authorized_entities",
    "entities",
    "allowed_entities",
)

# Aggregate-only members mirrored into the payload envelope.
_AGGREGATE_TEXT_FIELDS: Final[tuple[str, ...]] = (
    "report_type",
    "entity_id",
    "parameter_hash",
    "requested_by",
    "idempotency_key",
    "template_id",
    "webhook_url",
    "failure_detail",
    "progress_detail",
)
_AGGREGATE_MOMENT_FIELDS: Final[tuple[str, ...]] = (
    "enqueued_at_utc",
    "started_at_utc",
    "finished_at_utc",
)
_AGGREGATE_CONTROL_FIELDS: Final[tuple[str, ...]] = (
    "attempt",
    "max_attempts",
    "snapshot_drift",
    "failure_reason",
)
_KNOWN_AGGREGATE_KEYS: Final[frozenset[str]] = frozenset(
    (
        *_AGGREGATE_TEXT_FIELDS,
        *_AGGREGATE_MOMENT_FIELDS,
        *_AGGREGATE_CONTROL_FIELDS,
    )
)
# The aggregate's ``__post_init__`` demands non-blank identity; a row missing one
# is stored-data corruption, not a value to paper over.
_REQUIRED_AGGREGATE_KEYS: Final[tuple[str, ...]] = (
    "report_type",
    "entity_id",
    "parameter_hash",
    "requested_by",
)

def _state_value(state: Any, name: str) -> str:
    """Resolve a transition endpoint to its column value via the enum allowlist.

    Applied before any statement is constructed: a ``JobState``-shaped object or
    a raw string arriving from a replayed worker message is not allowed anywhere
    near the SQL, so the enum's own values are the only admissible spelling.
    """
    if isinstance(state, JobState) and state.value in _STATE_VALUES:
        return state.value
    raise DomainError(
        "job state is not recognised.", "INVALID_JOB_STATE", {"field": name}
    )

def _to_uuid(value: Any, resource_id: str) -> uuid.UUID:
    """Parse a port/path-supplied job id; an unparseable id is simply absent."""
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise NotFoundError(
            "generation job not found",
            {"resource_type": "generation_job", "resource_id": str(resource_id)},
        ) from None

def _report_uuid(value: Any) -> uuid.UUID | None:
    """Parse a result-artifact reference; a forged non-UUID reference is rejected."""
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise DomainError(
            "result_report_id must be a report identifier.",
            "INVALID_REPORT_ID",
            {"field": "result_report_id"},
        ) from None

def _utc(value: datetime | None) -> datetime | None:
    """UTC-aware read-back; naive storage values are UTC by storage rule."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)

def _moment(value: Any) -> str | None:
    """Serialize one aggregate timestamp for the payload envelope."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)

def _reason_text(reason: Any) -> str | None:
    """Bound and control-char-strip the failure reason that lands in the column.

    ``JobFailure`` members are persisted as their wire value; free text is
    accepted because the taxonomy is deliberately extensible, but it never
    carries control characters and is capped. The operator-facing detail lives on
    the aggregate, not in this column.
    """
    if reason is None:
        return None
    text = reason.value if isinstance(reason, JobFailure) else str(reason)
    text = _CONTROL_CHARS.sub("", text).strip()
    if not text:
        raise DomainError(
            "failure_reason must not be blank.",
            "INVALID_FAILURE_REASON",
            {"field": "failure_reason"},
        )
    return text[:_MAX_FAILURE_REASON_CHARS]

def _payload_guard(node: Any, *, key: str, depth: int) -> None:
    """Reject payload content that is not JSON data or looks like a secret."""
    if isinstance(node, str):
        lowered = key.lower()
        if any(pattern.search(node) for pattern in _UNIVERSAL_SECRET_PATTERNS):
            raise DomainError(
                "payload contains a disallowed credential pattern.",
                "INVALID_PAYLOAD",
                {"field": key, "reason": "credential_pattern"},
            )
        if any(part in lowered for part in _SECRET_LIKELY_KEY_PARTS) and (
            _HEX_SECRET_PATTERN.search(node)
        ):
            raise DomainError(
                "payload contains a disallowed credential pattern.",
                "INVALID_PAYLOAD",
                {"field": key, "reason": "credential_pattern"},
            )
        return
    if node is None or isinstance(node, (bool, int, float, str)):
        return
    if isinstance(node, Mapping):
        if depth >= _MAX_PAYLOAD_DEPTH:
            raise DomainError(
                "payload nesting exceeds the permitted depth.",
                "INVALID_PAYLOAD",
                {"field": key, "max_depth": _MAX_PAYLOAD_DEPTH},
            )
        for child_key, child in node.items():
            _payload_guard(child, key=f"{key}.{child_key}", depth=depth + 1)
        return
    if isinstance(node, (list, tuple)):
        if depth >= _MAX_PAYLOAD_DEPTH:
            raise DomainError(
                "payload nesting exceeds the permitted depth.",
                "INVALID_PAYLOAD",
                {"field": key, "max_depth": _MAX_PAYLOAD_DEPTH},
            )
        for item in node:
            _payload_guard(item, key=key, depth=depth + 1)
        return
    raise DomainError(
        "payload must contain JSON values only.",
        "INVALID_PAYLOAD",
        {"field": key},
    )

def _clean_command(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the frozen generation command and return it as plain JSON.

    Unknown keys are rejected rather than stored: the enqueue path is the only
    moment with enough context to reject a stray value, and a persisted stray
    value later becomes an untraceable field in a worker replay.
    """
    if not isinstance(payload, Mapping):
        raise DomainError(
            "payload must be a mapping.", "INVALID_PAYLOAD", {"field": "payload"}
        )
    unexpected = sorted(str(key) for key in payload if str(key) not in _ALLOWED_PAYLOAD_KEYS)
    if unexpected:
        # Key names only — the values may legitimately carry identifiers.
        _LOGGER.warning("job_payload_rejected_keys", extra={"keys": unexpected})
        raise DomainError(
            "payload contains undeclared keys.",
            "INVALID_PAYLOAD",
            {"field": "payload", "unexpected_keys": unexpected[:20]},
        )
    cleaned = {str(key): value for key, value in payload.items()}
    try:
        encoded = json.dumps(cleaned)
    except (TypeError, ValueError):
        raise DomainError(
            "payload must contain JSON values only.",
            "INVALID_PAYLOAD",
            {"field": "payload"},
        ) from None
    if len(encoded.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise DomainError(
            "payload exceeds the permitted size.",
            "INVALID_PAYLOAD",
            {"field": "payload", "max_bytes": _MAX_PAYLOAD_BYTES},
        )
    for key, value in cleaned.items():
        _payload_guard(value, key=str(key), depth=1)
    return cleaned

def _envelope_of(payload: Mapping[str, Any], job: GenerationJob) -> dict[str, Any]:
    """Frozen command plus the aggregate-only fields the table has no column for."""
    envelope = dict(payload)
    aggregate: dict[str, Any] = {
        name: getattr(job, name) for name in _AGGREGATE_TEXT_FIELDS
    }
    aggregate.update(
        {name: _moment(getattr(job, name, None)) for name in _AGGREGATE_MOMENT_FIELDS}
    )
    aggregate["attempt"] = int(job.attempt)
    aggregate["max_attempts"] = int(job.max_attempts)
    aggregate["snapshot_drift"] = bool(job.snapshot_drift)
    aggregate["failure_reason"] = _reason_text(job.failure_reason)
    envelope[_AGGREGATE_KEY] = aggregate
    return envelope

def _cursor_key(job: GenerationJob) -> str:
    """Stable keyset token for one row; opaque and never a bare primary key."""
    raw = f"{job.enqueued_at_utc.isoformat()}|{job.job_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")

def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    """Reverse ``_cursor_key``; a malformed token is the client error the router maps."""
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
        stamp, _, job_id = raw.partition("|")
        parsed = datetime.fromisoformat(stamp)
        return _utc(parsed) or datetime.min.replace(tzinfo=timezone.utc), uuid.UUID(job_id)
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        raise DomainError(
            "cursor is not valid.", "INVALID_CURSOR", {"field": "cursor"}
        ) from None

def _clamp_limit(limit: int | None) -> int:
    """Resolve a page size to the port's 1..200 window."""
    if limit is None:
        return DEFAULT_PAGE_SIZE
    if type(limit) is not int:
        raise DomainError("limit must be an integer.", "INVALID_FIELD_FORMAT", {"field": "limit"})
    if limit < 1:
        raise DomainError(
            "page limit must be at least 1.", "PAGE_LIMIT_EXCEEDED", {"field": "limit"}
        )
    if limit > MAX_PAGE_SIZE:
        _LOGGER.warning(
            "page_limit_clamped", extra={"requested": limit, "applied": MAX_PAGE_SIZE}
        )
        return MAX_PAGE_SIZE
    return limit

def _parse_moment(value: Any) -> datetime | None:
    """Read one envelope timestamp back; an unparseable stamp reads as absent."""
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None

def _rls_texts(rls: RlsPredicate, names: Iterable[str]) -> frozenset[str]:
    """Collect one authorized set from the RLS carrier, tolerating its spellings."""
    values: list[str] = []
    for name in names:
        value = getattr(rls, name, None)
        if value is None:
            continue
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, Iterable) and not isinstance(value, (bytes, Mapping)):
            values.extend(str(item) for item in value)
        else:
            values.append(str(value))
    return frozenset(values)

def _authorized(job: GenerationJob, rls: RlsPredicate | None) -> bool:
    """Decide one row against the RLS carrier; an uninterpretable scope denies.

    ``generation_jobs`` has no owner or entity column — both live in the payload
    envelope — so the scope is applied to hydrated rows rather than in SQL. An
    empty authorized set denies rather than falls open.
    """
    if rls is None:
        return True
    subjects = _rls_texts(rls, _RLS_SUBJECT_ATTRS) | _rls_texts(rls, _RLS_SUBJECT_SET_ATTRS)
    entities = _rls_texts(rls, _RLS_ENTITY_SET_ATTRS)
    if not subjects and not entities:
        raise InsufficientPermissionError(
            "job listing requires an authorized scope",
            {"resource": "generation_job", "action": "list"},
        )
    if subjects and job.requested_by not in subjects:
        return False
    if entities and job.entity_id not in entities:
        return False
    return True

class SqlGenerationJobRepository(GenerationJobRepository):
    """Persistence adapter for the async generation-job state machine."""

    def __init__(self, session: Session) -> None:
        """Bind the adapter to one caller-owned session (write or read pool)."""
        self._session = session

    # -- writes --------------------------------------------------------------

    def add(self, job: GenerationJob, payload: Mapping[str, Any]) -> None:
        """Persist the queued job with its frozen command payload, exactly once.

        The caller's transaction owns durability: the 202 response and the job
        row must become visible together, so nothing is committed here. Payload
        contents are never logged — only ``job_id`` and the state.
        """
        job_uuid = _to_uuid(job.job_id, job.job_id)
        cleaned = _clean_command(payload)
        row = GenerationJobORM(
            job_id=job_uuid,
            state=_state_value(job.state, "state"),
            progress_pct=job.progress_pct,
            data_snapshot_id=job.data_snapshot_id,
            result_report_id=_report_uuid(job.result_report_id),
            eta_seconds=job.eta_seconds,
            failure_reason=_reason_text(job.failure_reason),
            payload=_envelope_of(cleaned, job),
        )
        self._session.add(row)
        self._session.flush()
        _LOGGER.info(
            "generation_job_queued",
            extra={"job_id": str(job_uuid), "state": job.state.value},
        )

    def transition(
        self,
        job_id: str,
        expected: JobState,
        new: JobState,
        progress_pct: int | None = None,
        result_report_id: str | None = None,
        failure_reason: Any = None,
    ) -> GenerationJob:
        """Move one job's state by atomic compare-and-set and return the new row.

        A single ``UPDATE ... WHERE job_id = :id AND state = :expected`` is the
        whole write: no read-modify-write, so two workers claiming one queued job
        cannot both win, and a terminal row can never be resurrected.
        """
        job_uuid = _to_uuid(job_id, job_id)
        expected_value = _state_value(expected, "expected")
        new_value = _state_value(new, "new")

        if progress_pct is not None and (
            type(progress_pct) is not int or not 0 <= progress_pct <= 100
        ):
            raise DomainError(
                "progress_pct must be an integer in [0, 100].",
                "INVALID_PROGRESS",
                {"field": "progress_pct"},
            )
        report_uuid = _report_uuid(result_report_id)
        reason = _reason_text(failure_reason)

        # Un-hydratable rows are refused before the write: the aggregate rejects
        # a SUCCEEDED job without an artifact and an active job carrying one.
        if new is JobState.SUCCEEDED and report_uuid is None:
            raise IllegalStateTransitionError(
                "job cannot succeed without a result report id",
                {"job_id": str(job_uuid), "from": expected_value, "to": new_value},
            )
        if new is JobState.FAILED and reason is None:
            raise IllegalStateTransitionError(
                "job cannot fail without a failure reason",
                {"job_id": str(job_uuid), "from": expected_value, "to": new_value},
            )
        if new in (JobState.QUEUED, JobState.RUNNING) and report_uuid is not None:
            raise IllegalStateTransitionError(
                "an active job cannot carry a result report id",
                {"job_id": str(job_uuid), "from": expected_value, "to": new_value},
            )

        values: dict[str, Any] = {"state": new_value}
        if progress_pct is not None:
            values["progress_pct"] = progress_pct
        if report_uuid is not None:
            values["result_report_id"] = report_uuid
        if reason is not None:
            values["failure_reason"] = reason

        statement = (
            update(GenerationJobORM)
            .where(
                GenerationJobORM.job_id == job_uuid,
                GenerationJobORM.state == expected_value,
            )
            .values(**values)
            .returning(GenerationJobORM)
            .execution_options(synchronize_session="fetch")
        )
        row = self._session.execute(statement).unique().scalars().first()

        if row is None:
            # The re-read is log context only, and may itself lag: the conflict
            # exception is the authoritative signal the worker branches on.
            actual = self._read(job_uuid)
            _LOGGER.warning(
                "generation_job_cas_conflict",
                extra={
                    "job_id": str(job_uuid),
                    "expected": expected_value,
                    "attempted": new_value,
                    "actual": actual.state.value if actual is not None else "missing",
                },
            )
            raise ConcurrentGenerationConflictError(
                "generation job state changed concurrently",
                {
                    "job_id": str(job_uuid),
                    "expected": expected_value,
                    "attempted": new_value,
                    "actual": actual.state.value if actual is not None else "missing",
                },
            )
        return self._to_domain(row)

    # -- reads ---------------------------------------------------------------

    def get(self, job_id: str) -> GenerationJob:
        """Reconstruct one job by its opaque identifier."""
        job_uuid = _to_uuid(job_id, job_id)
        job = self._read(job_uuid)
        if job is None:
            raise NotFoundError(
                "generation job not found",
                {"resource_type": "generation_job", "resource_id": str(job_uuid)},
            )
        return job

    def due_for_poll(self, job_id: str, wait_seconds: int) -> GenerationJob:
        """Bounded server-side wait for the next state change of one job.

        The wait budget is clamped here rather than trusted from the API layer,
        and each read closes the transaction it opened, so a waiter never pins a
        pooled connection for the length of the hold.
        """
        job_uuid = _to_uuid(job_id, job_id)
        budget = _MAX_POLL_WAIT_SECONDS
        if wait_seconds is not None:
            budget = min(max(float(wait_seconds), 0.0), _MAX_POLL_WAIT_SECONDS)
        deadline = time.monotonic() + budget

        job = self._read(job_uuid)
        if job is None:
            raise NotFoundError(
                "generation job not found",
                {"resource_type": "generation_job", "resource_id": str(job_uuid)},
            )

        started = time.monotonic()
        while not job.long_poll_satisfied(time.monotonic() - started):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(_POLL_INTERVAL_SECONDS, remaining))
            refreshed = self._read(job_uuid)
            if refreshed is None:
                break
            job = refreshed
        return job

    def depth(self) -> int:
        """Count queued jobs — the ``QUEUE_DEPTH`` autoscale and metrics signal."""
        statement = (
            select(func.count())
            .select_from(GenerationJobORM)
            .where(GenerationJobORM.state == JobState.QUEUED.value)
        )
        return int(self._session.execute(statement).scalar_one())

    def list_page(
        self,
        state: JobState | None = None,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        rls: RlsPredicate | None = None,
    ) -> Page[GenerationJob]:
        """Keyset-paged generation log, oldest first, under an optional scope.

        ``rls=None`` is the Admin-scope path and is logged as such; a supplied
        scope that authorizes nothing yields an empty page rather than all rows.
        Because the owning subject lives in the payload envelope, the scope
        filters hydrated rows, so a scoped page may return fewer than ``limit``
        rows while more remain.
        """
        page_size = _clamp_limit(limit)
        statement = select(GenerationJobORM)
        if state is not None:
            statement = statement.where(
                GenerationJobORM.state == _state_value(state, "state")
            )
        if cursor is not None:
            statement = statement.where(
                tuple_(GenerationJobORM.created_at_utc, GenerationJobORM.job_id)
                > _decode_cursor(cursor)
            )
        statement = statement.order_by(
            GenerationJobORM.created_at_utc.asc(), GenerationJobORM.job_id.asc()
        ).limit(page_size + 1)

        if rls is None:
            _LOGGER.debug("generation_job_listing_unscoped")
        rows = self._session.execute(statement).unique().scalars().all()
        jobs = [job for job in (self._to_domain(row) for row in rows) if _authorized(job, rls)]
        return Page.from_rows(jobs, page_size, _cursor_key, freshness="fresh")

    # -- mapping -------------------------------------------------------------

    def _read(self, job_uuid: uuid.UUID) -> GenerationJob | None:
        """Point-read one job, closing a read transaction this method opened.

        The session may be the caller's transaction-bound unit of work: rolling
        that back would discard their work, so only a transaction begun by this
        read is closed — which is what keeps the long-poll sleep off a pooled
        connection without disturbing a writer.
        """
        began_transaction = not self._session.in_transaction()
        row = (
            self._session.execute(
                select(GenerationJobORM).where(GenerationJobORM.job_id == job_uuid)
            )
            .unique()
            .scalars()
            .first()
        )
        job = None if row is None else self._to_domain(row)
        if began_transaction:
            self._session.rollback()
        return job

    @staticmethod
    def _to_domain(row: GenerationJobORM) -> GenerationJob:
        """Rebuild the aggregate from columns plus the payload envelope.

        Unknown envelope keys are ignored, never mapped onto attributes: stored
        JSON is data, not an object description.
        """
        payload = row.payload if isinstance(row.payload, Mapping) else {}
        aggregate = payload.get(_AGGREGATE_KEY)
        if not isinstance(aggregate, Mapping):
            aggregate = {}
        unknown = sorted(
            str(key) for key in aggregate if str(key) not in _KNOWN_AGGREGATE_KEYS
        )
        if unknown:
            _LOGGER.warning(
                "job_payload_unknown_keys",
                extra={"job_id": str(row.job_id), "keys": unknown[:20]},
            )

        def text_of(name: str) -> str | None:
            value = aggregate.get(name)
            return None if value is None else str(value)

        required = {name: text_of(name) for name in _REQUIRED_AGGREGATE_KEYS}
        if any(not value for value in required.values()):
            raise ValueError("stored generation job row is missing aggregate identity fields")

        max_attempts = _bounded_int(aggregate.get("max_attempts"), low=1, high=10, default=3)
        attempt = _bounded_int(aggregate.get("attempt"), low=0, high=max_attempts, default=0)

        try:
            state = JobState(row.state)
        except ValueError:
            raise ValueError("stored generation job row carries an unknown state") from None

        progress = row.progress_pct
        return GenerationJob(
            job_id=str(row.job_id),
            report_type=required["report_type"],
            entity_id=required["entity_id"],
            parameter_hash=required["parameter_hash"],
            requested_by=required["requested_by"],
            state=state,
            progress_pct=int(progress) if progress is not None else 0,
            data_snapshot_id=row.data_snapshot_id,
            result_report_id=None if row.result_report_id is None else str(row.result_report_id),
            eta_seconds=row.eta_seconds,
            failure_reason=row.failure_reason,
            idempotency_key=text_of("idempotency_key"),
            template_id=text_of("template_id"),
            webhook_url=text_of("webhook_url"),
            attempt=attempt,
            max_attempts=max_attempts,
            enqueued_at_utc=_utc(row.created_at_utc) or datetime.now(timezone.utc),
            started_at_utc=_utc(_parse_moment(aggregate.get("started_at_utc"))),
            finished_at_utc=_utc(_parse_moment(aggregate.get("finished_at_utc"))),
            failure_detail=text_of("failure_detail"),
            progress_detail=text_of("progress_detail"),
            snapshot_drift=bool(aggregate.get("snapshot_drift", False)),
        )

def _bounded_int(value: Any, *, low: int, high: int, default: int) -> int:
    """Read one persisted counter, clamped into the range the aggregate accepts."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return min(max(parsed, low), high)
