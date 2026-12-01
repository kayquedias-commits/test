"""Async generation consumer for the 202-accepted generation path (§1.2, §7.2).

Frameworks/Drivers layer (outermost driver): wires the application use case,
the Module A engine and the infrastructure ports together; the dependency
arrow stays inward (worker -> application -> domain). No HTTP framework symbol
appears here and no ORM object crosses the unit-of-work boundary.

The worker executes the *parameter snapshot captured at enqueue time* — the
``JobEnvelope`` written by ``GenerateReportUseCase._envelope_for`` — against
the frozen ``data_snapshot_id``. Delivery is at-least-once; duplicate
deliveries are made harmless by two guards executed in order: the
``Queued -> Running`` compare-and-set on the persisted job row (the database
row, not the payload, is the authoritative state and the sole identity of the
actor — the envelope carries no claims), and the idempotency key handled
inside ``GenerateReportUseCase.execute``, which persists at most one artifact
per key. All artifact persistence — rows, sections, audit-outbox event —
lives in the use case's single transaction; this module never writes an
artifact, so a cancelled or failed job can never leave a partial artifact.

Bulkhead: a bounded ``ThreadPoolExecutor`` (capacity 10, §3.4) isolates heavy
generation from API traffic; the pool count is published as the
``ACTIVE_JOBS`` gauge and the ``QUEUE_DEPTH`` gauge read from the port each
iteration doubles as the §11 autoscaling key. Backpressure is structural:
no new claims while the pool is saturated. Graceful shutdown drains in-flight
jobs for ``GRACEFUL_DRAIN_SECONDS`` (§11's 30 s window), then marks
stragglers terminal so polling clients observe a final state.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any

from app.application.ports.external_data_source_port import ExternalDataSourcePort
from app.application.ports.notification_port import NotificationPort
from app.application.ports.queue_port import JobEnvelope, QueuePort
from app.application.services.permissions import PermissionService
from app.application.use_cases.generate_report import (
    GenerateReportUseCase,
    GenerateRequest,
)
from app.config import Settings
from app.domain.entities.generation_job import GenerationJob, JobFailure, JobState
from app.domain.errors import (
    CancellationRequestedError,
    DomainError,
    ExternalServiceTimeoutError,
    IllegalStateTransitionError,
    InfrastructureError,
    PrecisionOverflowError,
    SourceUnavailableError,
)
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.filter_criteria import FilterCriteria, FilterCriterion
from app.generation.engine import GenerationCancelled, ReportGenerationEngine
from app.infrastructure.data_sources.registry import SourceRegistry
from app.infrastructure.db.unit_of_work import SqlUnitOfWork
from app.infrastructure.observability.logging import get_logger
from app.infrastructure.observability.metrics import (
    observe_generation,
    set_active_jobs,
    set_queue_depth,
)

__all__ = ["GenerationWorker"]

_LOGGER = get_logger(__name__)

_UTC = timezone.utc

# §11 graceful drain window: in-flight jobs get 30 s to reach a terminal
# state before the process exits; stragglers are marked Failed with the
# "worker_shutdown" reason so polling clients never wait on a phantom.
GRACEFUL_DRAIN_SECONDS = 30

# Elapsed-time progress bands (25/50/75 % checkpoints, §Implementation step 4):
# best-effort single-row UPDATEs in their own short transactions; a lost
# checkpoint only delays what a poller sees, it never corrupts the job.
PROGRESS_BAND_SECONDS: tuple[tuple[int, int], ...] = ((10, 25), (20, 50), (40, 75))

# Monitor cadence for the cancellation probe and progress checkpoints.
MONITOR_INTERVAL_SECONDS = 1.0

# Serialized-payload ceiling enforced before any state mutation: a crafted
# queue message must not become a memory-exhaustion vector (CWE-400).
MAX_PAYLOAD_BYTES = 64 * 1024

# Hard retry ceiling enforced in code, not just the payload field (I-5).
# JobEnvelope.attempt counts deliveries 1-based; GenerationJob.attempt counts
# executions 0-based, so the row's attempt stays one behind the envelope's.
MAX_JOB_ATTEMPTS = 3

# Redelivery deadline for a re-enqueued job, mirroring the enqueue-side
# _ENQUEUE_DEADLINE_SECONDS in the use case.
REQUEUE_DEADLINE_SECONDS = 900

# Outcome tags returned by handle(). "requeued" is the transient-error branch:
# the row went back to Queued with attempts+1 and the envelope is being
# re-dispatched; every other tag is a terminal per-delivery outcome.
OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_FAILED = "failed"
OUTCOME_CANCELLED = "cancelled"
OUTCOME_DUPLICATE = "duplicate"
OUTCOME_REQUEUED = "requeued"

# Allowlist of client-safe failure details. Only these fixed strings (or None)
# reach ``job.fail(detail=...)`` — never str(exc), never a stack trace, never a
# SQL fragment (CWE-209). ``status_payload()`` omits failure_detail entirely;
# the JobFailure enum code is the machine-readable client-facing field.
REASON_INVALID_PAYLOAD = "invalid_payload"
REASON_INVALID_PARAMETERS = "invalid_parameters"
REASON_PERMISSION_DENIED = "permission_denied"
REASON_SOURCE_UNAVAILABLE = "source_unavailable"
REASON_WORKER_SHUTDOWN = "worker_shutdown"
REASON_INTERNAL_ERROR = "internal_error"

# Engine/template vocabulary; free-text types fail before the use case sees them.
_REPORT_TYPES = frozenset(
    {
        "income_statement",
        "balance_sheet",
        "cash_flow",
        "trial_balance",
        "consolidated",
        "general_ledger",
    }
)

# Strict payload boundary: unknown keys are rejected, not tolerated (I-8). The
# set mirrors GenerateReportUseCase._envelope_for's command keys plus the
# worker-side metadata added at consume time. actor_id is deliberately NOT
# required: the minimal envelope carries no claims and the persisted job row's
# requested_by is the subject; when a richer enqueue path does embed one, it
# must match the row.
_REQUIRED_PAYLOAD_KEYS = frozenset(
    {
        "report_type",
        "period_start",
        "period_end",
        "entity_id",
        "idempotency_key",
        "data_snapshot_id",
    }
)
_ALLOWED_PAYLOAD_KEYS = _REQUIRED_PAYLOAD_KEYS | frozenset(
    {
        "job_id",
        "template_id",
        "filters",
        "formatting_options",
        "actor_id",
        "roles",
        "jurisdiction",
        "data_restrictions",
        "source_name",
        "correlation_id",
        "attempts",
        "deadline_utc",
        "enqueued_at_utc",
        "actor_claims_digest",
    }
)

# Identifier classes mirrored from the domain gates (report.py, generation_job.py).
_ID_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")
_CORRELATION_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_SOURCE_NAME_RE = re.compile(r"[a-z0-9._-]{1,64}")

# Row-level scope codes carried by a richer payload are opaque identifiers; the
# set is capped to bound memory. RLS is nonetheless re-derived by the use case
# from the persisted user row — payload restrictions are hints, never grants.
_MAX_RESTRICTION_ITEMS = 500

# Routing bypass: the job *is* the async decision, so the per-worker copy of
# Settings used inside handle() always takes the synchronous execution branch
# of GenerateReportUseCase. Values sit above every real estimate ceiling
# (engine MAX_RECORDS_PER_GENERATION = 100k; DateRange leap-safe 366 d/year
# against MAX_DATE_RANGE_YEARS), and Settings is frozen so the copy is safe.
_ROUTING_BYPASS_ROWS = 10**9

def _utcnow() -> datetime:
    """Current UTC instant."""
    return datetime.now(_UTC)

@dataclass(frozen=True, slots=True)
class _StoredPrincipal:
    """Actor identity reconstructed from persisted job data, never a live session.

    Satisfies the use case's structural ``Principal`` protocol. The use case
    re-loads the authoritative ``User`` aggregate from the database by
    ``user_id``, so the roles/restrictions carried here are informational;
    the permission and RLS answers always come from the persisted row, never
    from the message. ``mfa_verified`` is False because no interactive session
    backs a background job — the worker never impersonates a step-up-complete
    user.
    """

    user_id: str
    roles: tuple[str, ...] = ()
    jurisdiction: str | None = None
    data_restrictions: tuple[str, ...] = ()
    mfa_verified: bool = False

class _JobCancellationToken:
    """Cooperative cancellation token owned by the worker's job lifecycle.

    Satisfies the engine's and the ACL port's ``CancellationToken`` protocol.
    Expired when an external cancel/lease-loss is observed or when the
    envelope ``deadline_utc`` passes — the expiry arm makes an abandoned
    generation self-terminating even if the broker never redelivers.
    """

    def __init__(self, deadline_utc: datetime | None = None) -> None:
        self._event = threading.Event()
        self._deadline_utc = deadline_utc

    def cancelled(self) -> bool:
        """True once externally cancelled, lease-lost, or past the deadline."""
        if self._event.is_set():
            return True
        if self._deadline_utc is not None and _utcnow() >= self._deadline_utc:
            self._event.set()
            return True
        return False

    def raise_if_cancelled(self) -> None:
        """Raise the worker's cancellation signal when cancellation was requested."""
        if self.cancelled():
            raise CancellationRequestedError(
                "Job cancellation requested; no artifact will be persisted."
            )

    def cancel_now(self) -> None:
        """Expiry arm called by the monitor thread's cancellation probe."""
        self._event.set()

class _NullCache:
    """No-op cache carrier for worker-constructed use cases.

    The worker deliberately does not repopulate the API-side caches: the
    completion is announced through the notification path and the API tier's
    own key space stays authoritative. The use case already contains cache
    faults; this adapter simply never participates.
    """

    def get(self, key: str) -> Any:
        """Always a miss."""
        return None

    def set(self, key: str, value: Any, ttl_seconds: float | None = None) -> None:
        """Discard."""

    def evict(self, key: str) -> None:
        """Discard."""

    def delete(self, key: str) -> None:
        """Discard."""

    @property
    def degraded(self) -> bool:
        """Reports healthy so the use case never treats it as an outage signal."""
        return False

class _JobStore:
    """Adapter over ``uow.jobs`` for the CAS transitions this worker needs.

    The SQL repository module referenced by ``SqlUnitOfWork`` is not on disk
    yet; the calls below are the interface its CAS contract must satisfy
    (repository-level ``UPDATE ... WHERE state = :expected`` semantics):
    ``get(job_id) -> GenerationJob | None``, ``save(job) -> bool|None``
    (affected-rows truthiness; ``None`` tolerated) and the optional
    ``requeue(job) -> bool`` that reopens the Running row to Queued with
    ``attempts = attempts + 1, claimed_by = NULL`` — the one write the domain
    state machine (``RUNNING -> {SUCCEEDED, FAILED, CANCELLED}``) deliberately
    cannot express at the entity level.
    """

    def __init__(self, uow: SqlUnitOfWork) -> None:
        self._repo = uow.jobs

    def get(self, job_id: str) -> GenerationJob | None:
        """Load the authoritative job row (the payload is only a trigger hint)."""
        getter = getattr(self._repo, "get", None)
        if not callable(getter):
            raise AttributeError("job repository exposes no get(job_id)")
        return getter(job_id)

    def save(self, job: GenerationJob) -> bool:
        """Persist one entity-level transition; False means the CAS lost a race."""
        save = getattr(self._repo, "save", None)
        if not callable(save):
            save = getattr(self._repo, "update", None)
        if not callable(save):
            raise AttributeError("job repository exposes no save/update(job)")
        result = save(job)
        return True if result is None else bool(result)

    def requeue(self, job: GenerationJob) -> bool:
        """CAS Running -> Queued with attempts+1; False when unsupported."""
        requeue = getattr(self._repo, "requeue", None)
        if not callable(requeue):
            return False
        return bool(requeue(job))

class GenerationWorker:
    """Bounded-pool consumer executing enqueued generation jobs off the request path.

    Each delivery is handled by ``handle`` — synchronous and testable without a
    broker or threads: validate the payload before any mutation, CAS the job
    row into Running (the duplicate-delivery gate), reconstruct the command
    and stored actor, then delegate everything that touches the artifact
    tables to ``GenerateReportUseCase.execute`` so the artifact + audit-outbox
    commit is atomic and a cancelled run persists no partial artifact.
    """

    def __init__(
        self,
        uow_factory: Callable[[], SqlUnitOfWork],
        engine: ReportGenerationEngine,
        source_port: ExternalDataSourcePort,
        queue: QueuePort,
        notifier: NotificationPort,
        settings: Settings,
        pool_size: int = 10,
        *,
        registry: SourceRegistry | None = None,
    ) -> None:
        """Bind the driver ports; source adapters may be resolved per job by name.

        ``registry`` is optional: with no payload ``source_name`` (the minimal
        enqueue envelope) the single injected ``source_port`` serves every job;
        when a payload names a source, a registry is mandatory — silently
        ignoring a named source would run generation against the wrong system.
        """
        if isinstance(pool_size, bool) or not isinstance(pool_size, int) or pool_size < 1:
            raise ValueError("pool_size must be a positive integer")
        self._uow_factory = uow_factory
        self._engine = engine
        self._source_port = source_port
        self._queue = queue
        self._notifier = notifier
        self._settings = settings
        self._registry = registry
        self._pool_size = pool_size
        # Routing bypass for the job path: the enqueue decision was already
        # made, so execute() must never re-route a job back onto the async
        # branch. model_copy keeps a per-worker immutable copy instead of
        # mutating shared deployment config.
        self._exec_settings = settings.model_copy(
            update={
                "ASYNC_ROW_THRESHOLD": _ROUTING_BYPASS_ROWS,
                "ASYNC_RANGE_THRESHOLD_YEARS": max(
                    settings.MAX_DATE_RANGE_YEARS * 2,
                    settings.ASYNC_RANGE_THRESHOLD_YEARS,
                ),
            }
        )

        self._lock = threading.Lock()
        self._in_flight = 0
        self._active: dict[Future, str] = {}
        self._executor: ThreadPoolExecutor | None = None

    # -- lifecycle ----------------------------------------------------------

    def run_forever(self, stop_event: threading.Event) -> None:
        """Claim and execute jobs until ``stop_event``, then drain within 30 s.

        Backpressure: at most ``pool_size - in_flight`` claims per consume
        round, and no claim call at all while saturated. Both depth gauges are
        refreshed every iteration (``QUEUE_DEPTH`` is the §11 autoscale key).
        """
        _LOGGER.info("generation_worker_started", pool_size=self._pool_size)
        executor = ThreadPoolExecutor(
            max_workers=self._pool_size, thread_name_prefix="frg-generation"
        )
        self._executor = executor
        try:
            while not stop_event.is_set():
                self._publish_gauges()
                with self._lock:
                    available = self._pool_size - self._in_flight
                if available <= 0:
                    # Backpressure: idle without claiming while the bulkhead is
                    # full, but stay wakeable by the operator's stop signal.
                    if stop_event.wait(MONITOR_INTERVAL_SECONDS):
                        break
                    continue
                try:
                    self._queue.consume(
                        self._on_message,
                        max_messages=available,
                        block_ms=int(MONITOR_INTERVAL_SECONDS * 1000),
                    )
                except Exception as exc:
                    # Adapter faults must not kill the loop: an unreachable
                    # broker is exactly when the worker should keep polling.
                    _LOGGER.error(
                        "generation_worker_consume_failed",
                        error_type=type(exc).__name__,
                    )
                    if stop_event.wait(MONITOR_INTERVAL_SECONDS):
                        break
        finally:
            self._graceful_shutdown()
            _LOGGER.info("generation_worker_stopped")

    def _publish_gauges(self) -> None:
        """Refresh QUEUE_DEPTH and ACTIVE_JOBS from authoritative sources."""
        try:
            set_queue_depth(self._queue.queue_depth())
        except Exception:
            # A failed depth probe keeps the last gauge value; a spurious 0
            # would silence the queue-stall alert this gauge feeds.
            _LOGGER.debug("generation_worker_depth_probe_failed")
        with self._lock:
            set_active_jobs(self._in_flight)

    def _on_message(self, envelope: JobEnvelope) -> None:
        """Queue-port consume handler: admit one delivery into the bounded pool."""
        if self._executor is None:
            # A consume callback outside run_forever means the composition is
            # wrong; dropping is safe (at-least-once redelivers) and loud.
            _LOGGER.error("generation_worker_no_executor", job_id=envelope.job_id)
            return
        work: Callable[[], str] = lambda: self._dispatch(envelope)
        self._submit(envelope.job_id, work)

    def _submit(self, job_id: str, work: Callable[[], str]) -> None:
        """Submit one job to the pool with in-flight bookkeeping around it."""
        executor = self._executor
        assert executor is not None  # guarded by _on_message
        with self._lock:
            self._in_flight += 1
            set_active_jobs(self._in_flight)
        try:
            future = executor.submit(self._guarded, work)
        except RuntimeError:
            # Executor already shut down: release the slot; the broker will
            # redeliver the message to a successor process.
            with self._lock:
                self._in_flight = max(0, self._in_flight - 1)
                set_active_jobs(self._in_flight)
            return
        with self._lock:
            self._active[future] = job_id
        future.add_done_callback(self._release)

    def _guarded(self, work: Callable[[], str]) -> str:
        """Run one job never raising into the future pool internals."""
        try:
            return work()
        except Exception:
            _LOGGER.error("generation_worker_dispatch_crashed", exc_info=True)
            return OUTCOME_FAILED

    def _release(self, completed: Future) -> None:
        """Free one bulkhead slot when a job's future settles."""
        with self._lock:
            self._active.pop(completed, None)
            self._in_flight = max(0, self._in_flight - 1)
            set_active_jobs(self._in_flight)

    def _graceful_shutdown(self) -> None:
        """Drain in-flight jobs within the 30 s window, then fail the stragglers."""
        executor = self._executor
        with self._lock:
            tracked = list(self._active.items())
        pending = [future for future, _ in tracked if not future.done()]
        _, still_running = wait(pending, timeout=GRACEFUL_DRAIN_SECONDS)
        for future in still_running:
            job_id = self._active.get(future)
            if job_id is not None:
                # 408-style terminal state so polling clients stop waiting; if
                # the thread later finishes, its idempotency guard prevents a
                # second artifact from a successor worker.
                self._terminal_fail(job_id, JobFailure.TIMEOUT, REASON_WORKER_SHUTDOWN)
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=False)
        self._executor = None
        try:
            self._queue.aclose()
        except Exception:
            _LOGGER.warning("generation_worker_queue_close_failed", exc_info=True)
        with self._lock:
            self._in_flight = 0
            set_active_jobs(0)

    def _dispatch(self, envelope: JobEnvelope) -> str:
        """Translate one envelope into ``handle`` and service the requeue branch."""
        payload: dict[str, Any] = dict(envelope.command)
        payload.update(
            {
                "job_id": envelope.job_id,
                "attempts": envelope.attempt,
                "idempotency_key": envelope.idempotency_key,
                "actor_claims_digest": envelope.actor_claims_digest,
                "deadline_utc": envelope.deadline_utc.isoformat(),
                "enqueued_at_utc": envelope.enqueued_at_utc.isoformat(),
            }
        )
        outcome = self.handle(envelope.job_id, payload)
        if outcome == OUTCOME_REQUEUED:
            self._requeue(envelope)
        return outcome

    def _requeue(self, envelope: JobEnvelope) -> None:
        """Re-dispatch a retryable job while the code-level attempt cap allows.

        The job row was already CAS-reopened to Queued with attempts+1 by
        ``handle``; a broker-side rejection (``queued=False``) leaves the row
        Queued, where the adapter's stalled-message reclaim picks it up — the
        row, not the message, holds the work, so no attempt is lost.
        """
        if envelope.attempt >= MAX_JOB_ATTEMPTS:
            _LOGGER.warning(
                "generation_worker_requeue_abandoned",
                job_id=envelope.job_id,
                attempt=envelope.attempt,
                max_attempts=MAX_JOB_ATTEMPTS,
            )
            return
        now = _utcnow()
        try:
            retry = JobEnvelope(
                job_id=envelope.job_id,
                command=dict(envelope.command),
                idempotency_key=envelope.idempotency_key,
                actor_claims_digest=envelope.actor_claims_digest,
                enqueued_at_utc=now,
                attempt=envelope.attempt + 1,
                deadline_utc=now + timedelta(seconds=REQUEUE_DEADLINE_SECONDS),
            )
            with self._uow_factory() as uow:
                job = _JobStore(uow).get(envelope.job_id)
            if job is None:
                return
            result = self._queue.enqueue_job(job, retry)
            if not result.queued:
                _LOGGER.warning(
                    "generation_worker_requeue_fallback",
                    job_id=envelope.job_id,
                    fallback_reason=str(result.fallback_reason),
                )
        except Exception:
            _LOGGER.error("generation_worker_requeue_failed", exc_info=True)

    # -- per-job execution (synchronous, testable) ---------------------------

    def handle(self, job_id: str, payload: dict) -> str:
        """Execute one delivery against the authoritative job row.

        Returns one of the ``OUTCOME_*`` tags. Every DB write except the use
        case's own artifact transaction is a short single-purpose transaction;
        illegal state transitions surface as ``"duplicate"`` (someone else
        owns the lease) rather than being retried into corruption.
        """
        started = time.monotonic()
        correlation_id = payload.get("correlation_id")
        correlation_id = (
            correlation_id
            if isinstance(correlation_id, str)
            and _CORRELATION_RE.fullmatch(correlation_id)
            else None
        )

        invalid = self._validate_payload(payload)
        if invalid is not None:
            # Poison message: terminal, never requeued — a malformed payload
            # is non-retryable by definition.
            _LOGGER.error(
                "generation_worker_payload_rejected",
                job_id=job_id,
                correlation_id=correlation_id,
                reason=invalid,
            )
            self._terminal_fail(job_id, JobFailure.VALIDATION, REASON_INVALID_PAYLOAD)
            return OUTCOME_FAILED

        deadline = self._parse_datetime(payload.get("deadline_utc"))

        # Guard + lease acquisition in one short transaction.
        try:
            with self._uow_factory() as uow:
                store = _JobStore(uow)
                job = store.get(job_id)
                if job is None:
                    # Payload alone never authorizes work (API1 BOLA guard):
                    # the DB row is the object, and it is absent.
                    _LOGGER.warning("generation_worker_job_missing", job_id=job_id)
                    return OUTCOME_DUPLICATE
                if job.is_terminal or job.state is not JobState.QUEUED:
                    # Terminal, or Running under another lease.
                    return OUTCOME_DUPLICATE
                embedded_actor = payload.get("actor_id")
                if embedded_actor is not None and embedded_actor != job.requested_by:
                    # Object-level authorization: any subject carried by the
                    # message must be the subject the job row was created for.
                    _LOGGER.error(
                        "generation_worker_actor_mismatch",
                        job_id=job_id,
                        correlation_id=correlation_id,
                    )
                    self._terminal_fail(
                        job_id, JobFailure.VALIDATION, REASON_PERMISSION_DENIED
                    )
                    return OUTCOME_FAILED

                delivery = int(payload.get("attempts", 1) or 1)
                # Envelope.attempt is the delivery index (1-based); the row's
                # attempt counts executions (0-based at enqueue) and is bounded
                # by the aggregate's max_attempts invariant.
                job.attempt = min(max(delivery - 1, 0), job.max_attempts)
                try:
                    job.mark_running(
                        at_utc=_utcnow(), snapshot_id=payload["data_snapshot_id"]
                    )
                except IllegalStateTransitionError:
                    return OUTCOME_DUPLICATE
                if job.snapshot_drift:
                    # The enqueue-time snapshot is gone; generating against a
                    # live dataset would break the determinism provenance
                    # invariant, so this is a terminal source failure.
                    _LOGGER.error(
                        "generation_worker_snapshot_drift",
                        job_id=job_id,
                        correlation_id=correlation_id,
                    )
                    job.fail(
                        JobFailure.SOURCE_UNAVAILABLE,
                        detail=REASON_SOURCE_UNAVAILABLE,
                    )
                    if store.save(job):
                        uow.commit()
                    return OUTCOME_FAILED
                if not store.save(job):
                    # CAS lost: another consumer claimed the row first.
                    return OUTCOME_DUPLICATE
                uow.commit()
                actor_id = job.requested_by
        except Exception:
            _LOGGER.error(
                "generation_worker_claim_failed",
                job_id=job_id,
                correlation_id=correlation_id,
                exc_info=True,
            )
            return OUTCOME_FAILED

        token = _JobCancellationToken(deadline_utc=deadline)
        monitor_stop = threading.Event()
        monitor = threading.Thread(
            target=self._monitor_job,
            args=(job_id, token, monitor_stop),
            name=f"frg-job-monitor-{job_id[:12]}",
            daemon=True,
        )
        monitor.start()
        try:
            return self._execute(
                job_id, payload, actor_id, token, correlation_id, started
            )
        finally:
            monitor_stop.set()

    def _execute(
        self,
        job_id: str,
        payload: dict,
        actor_id: str,
        token: _JobCancellationToken,
        correlation_id: str | None,
        started: float,
    ) -> str:
        """Run the leased job through the use case and record its terminal state."""
        try:
            cmd = self._reconstruct_command(payload)
            source = self._resolve_source(payload)
        except DomainError:
            # A payload that survived shape validation but fails domain
            # reconstruction (dimension allowlist, span cap, unregistered
            # source) is a terminal validation fault, not a retry candidate.
            _LOGGER.warning(
                "generation_worker_command_rejected",
                job_id=job_id,
                correlation_id=correlation_id,
                source_name=payload.get("source_name"),
            )
            self._terminal_fail(job_id, JobFailure.VALIDATION, REASON_INVALID_PARAMETERS)
            return OUTCOME_FAILED

        principal = _StoredPrincipal(
            user_id=actor_id,
            roles=tuple(payload.get("roles") or ()),
            jurisdiction=payload.get("jurisdiction"),
            data_restrictions=tuple(payload.get("data_restrictions") or ()),
        )
        use_case = GenerateReportUseCase(
            self._uow_factory,
            self._engine,
            source,
            self._queue,
            _NullCache(),
            self._notifier,
            PermissionService(self._load_permission_matrix),
            self._exec_settings,
        )

        try:
            with observe_generation(str(payload["report_type"]), "async"):
                outcome = use_case.execute(
                    cmd,
                    principal,
                    payload["idempotency_key"],
                    token,
                    correlation_id,
                )
            if outcome.report is None:
                # Routing is bypassed here; an accepted-job answer from the
                # worker path is a composition fault, never a success.
                _LOGGER.error(
                    "generation_worker_rerouted",
                    job_id=job_id,
                    correlation_id=correlation_id,
                )
                self._terminal_fail(job_id, JobFailure.INTERNAL, REASON_INTERNAL_ERROR)
                return OUTCOME_FAILED
            self._finalize_succeeded(job_id, outcome.report.report_id)
            _LOGGER.info(
                "generation_worker_job_finished",
                job_id=job_id,
                report_id=outcome.report.report_id,
                correlation_id=correlation_id,
                attempts=payload.get("attempts"),
                duration_ms=round((time.monotonic() - started) * 1000.0, 3),
            )
            # The ReportGenerated notification is emitted post-commit inside
            # the use case; emitting a second one here would double the badge.
            return OUTCOME_SUCCEEDED
        except (GenerationCancelled, CancellationRequestedError):
            # Cooperative cancel caught between engine phases or by the ACL
            # read: the use case rolled back, so zero artifact rows exist.
            _LOGGER.info(
                "generation_worker_job_cancelled",
                job_id=job_id,
                correlation_id=correlation_id,
                duration_ms=round((time.monotonic() - started) * 1000.0, 3),
            )
            self._finalize_cancelled(job_id)
            return OUTCOME_CANCELLED
        except (SourceUnavailableError, ExternalServiceTimeoutError) as exc:
            return self._retryable_failure(job_id, payload, correlation_id, exc)
        except InfrastructureError as exc:
            if exc.retryable:
                return self._retryable_failure(job_id, payload, correlation_id, exc)
            # PartialDataIncompleteError etc.: honest terminal, never retried.
            _LOGGER.error(
                "generation_worker_infrastructure_fault",
                job_id=job_id,
                correlation_id=correlation_id,
                error_type=type(exc).__name__,
            )
            self._terminal_fail(job_id, JobFailure.INTERNAL, REASON_INTERNAL_ERROR)
            return OUTCOME_FAILED
        except IllegalStateTransitionError:
            _LOGGER.warning(
                "generation_worker_illegal_transition",
                job_id=job_id,
                correlation_id=correlation_id,
            )
            return OUTCOME_DUPLICATE
        except DomainError as exc:
            # Validation / permission / conflict: deterministic failure, no
            # retry, and only the safe reason string is stored (CWE-209).
            _LOGGER.warning(
                "generation_worker_job_denied",
                job_id=job_id,
                correlation_id=correlation_id,
                error_code=getattr(exc, "code", "DOMAIN_ERROR"),
            )
            failure = (
                JobFailure.PRECISION_OVERFLOW
                if isinstance(exc, PrecisionOverflowError)
                else JobFailure.VALIDATION
            )
            self._terminal_fail(job_id, failure, REASON_INVALID_PARAMETERS)
            return OUTCOME_FAILED
        except Exception:
            # Full trace to the log sink keyed by correlation_id; the client
            # row carries only the internal_error taxonomy (I-4).
            _LOGGER.error(
                "generation_worker_internal_error",
                job_id=job_id,
                correlation_id=correlation_id,
                exc_info=True,
            )
            self._terminal_fail(job_id, JobFailure.INTERNAL, REASON_INTERNAL_ERROR)
            return OUTCOME_FAILED

    def _retryable_failure(
        self,
        job_id: str,
        payload: dict,
        correlation_id: str | None,
        exc: Exception,
    ) -> str:
        """Requeue within the attempt cap, else terminal-fail with the safe reason."""
        attempt = int(payload.get("attempts", 1) or 1)
        # Exception type name only: an upstream message can carry a host or
        # connection fragment (CWE-200); source errors never log the payload.
        _LOGGER.warning(
            "generation_worker_source_error",
            job_id=job_id,
            correlation_id=correlation_id,
            attempt=attempt,
            error_type=type(exc).__name__,
        )
        if attempt < MAX_JOB_ATTEMPTS:
            try:
                with self._uow_factory() as uow:
                    store = _JobStore(uow)
                    job = store.get(job_id)
                    if job is not None and store.requeue(job):
                        uow.commit()
                        return OUTCOME_REQUEUED
            except Exception:
                _LOGGER.error(
                    "generation_worker_requeue_state_failed",
                    job_id=job_id,
                    correlation_id=correlation_id,
                    exc_info=True,
                )
            # No repository-level requeue CAS available: degrade honestly to
            # terminal rather than silently strand a Running lease.
            _LOGGER.warning("generation_worker_requeue_unsupported", job_id=job_id)
        self._terminal_fail(
            job_id, JobFailure.SOURCE_UNAVAILABLE, REASON_SOURCE_UNAVAILABLE
        )
        return OUTCOME_FAILED

    # -- payload boundary ----------------------------------------------------

    def _validate_payload(self, payload: dict) -> str | None:
        """Strict schema gate run before any state mutation; reason or None (I-8)."""
        if not isinstance(payload, dict):
            return REASON_INVALID_PAYLOAD
        try:
            serialized_size = len(
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
            )
        except (TypeError, ValueError):
            return REASON_INVALID_PAYLOAD
        if serialized_size > MAX_PAYLOAD_BYTES:
            return REASON_INVALID_PAYLOAD

        if not all(isinstance(key, str) for key in payload):
            return REASON_INVALID_PAYLOAD
        keys = set(payload)
        if not keys <= _ALLOWED_PAYLOAD_KEYS:
            return REASON_INVALID_PAYLOAD
        if not _REQUIRED_PAYLOAD_KEYS <= keys:
            return REASON_INVALID_PAYLOAD

        if payload["report_type"] not in _REPORT_TYPES:
            return REASON_INVALID_PAYLOAD
        for name in ("entity_id", "idempotency_key", "data_snapshot_id"):
            value = payload[name]
            if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
                return REASON_INVALID_PAYLOAD
        embedded_actor = payload.get("actor_id")
        if embedded_actor is not None and (
            not isinstance(embedded_actor, str)
            or _ID_RE.fullmatch(embedded_actor) is None
        ):
            return REASON_INVALID_PAYLOAD

        start = self._parse_date(payload["period_start"])
        end = self._parse_date(payload["period_end"])
        if start is None or end is None or start > end:
            return REASON_INVALID_PAYLOAD
        if (end - start).days > self._settings.MAX_DATE_RANGE_YEARS * 366:
            return REASON_INVALID_PAYLOAD

        attempts = payload.get("attempts", 0)
        if (
            isinstance(attempts, bool)
            or not isinstance(attempts, int)
            or not 0 <= attempts <= MAX_JOB_ATTEMPTS
        ):
            return REASON_INVALID_PAYLOAD

        template_id = payload.get("template_id")
        if template_id is not None and (
            not isinstance(template_id, str) or _ID_RE.fullmatch(template_id) is None
        ):
            return REASON_INVALID_PAYLOAD
        source_name = payload.get("source_name")
        if source_name is not None and (
            not isinstance(source_name, str)
            or _SOURCE_NAME_RE.fullmatch(source_name) is None
        ):
            return REASON_INVALID_PAYLOAD

        restrictions = payload.get("data_restrictions")
        if restrictions is not None:
            if (
                not isinstance(restrictions, (list, tuple))
                or len(restrictions) > _MAX_RESTRICTION_ITEMS
            ):
                return REASON_INVALID_PAYLOAD
            if not all(
                isinstance(item, str) and _ID_RE.fullmatch(item) for item in restrictions
            ):
                return REASON_INVALID_PAYLOAD
        roles = payload.get("roles")
        if roles is not None:
            if not isinstance(roles, (list, tuple)) or not all(
                isinstance(role, str)
                and 0 < len(role) <= 64
                and role.strip() == role
                and role.isprintable()
                for role in roles
            ):
                return REASON_INVALID_PAYLOAD
        if payload.get("jurisdiction") is not None and not isinstance(
            payload["jurisdiction"], str
        ):
            return REASON_INVALID_PAYLOAD

        formatting = payload.get("formatting_options")
        if formatting is not None and not isinstance(formatting, dict):
            return REASON_INVALID_PAYLOAD
        filters = payload.get("filters")
        if filters is not None:
            if not isinstance(filters, (list, tuple)) or len(filters) > 20:
                return REASON_INVALID_PAYLOAD
            for item in filters:
                if (
                    not isinstance(item, dict)
                    or not isinstance(item.get("dimension"), str)
                    or item.get("op") not in ("eq", "in", "range")
                    or not isinstance(item.get("values"), (list, tuple))
                ):
                    return REASON_INVALID_PAYLOAD
        return None

    @staticmethod
    def _parse_date(value: object) -> date | None:
        """Parse an ISO-8601 calendar date; anything else is a boundary reject."""
        if not isinstance(value, str):
            return None
        try:
            return date.fromisoformat(value)
        except ValueError:
            return None

    @staticmethod
    def _parse_datetime(value: object) -> datetime | None:
        """Parse an ISO-8601 aware timestamp (naive assumed UTC); else None."""
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=_UTC)
        return parsed.astimezone(_UTC)

    # -- reconstruction ------------------------------------------------------

    def _reconstruct_command(self, payload: dict) -> GenerateRequest:
        """Rebuild the generation command from the enqueue-time snapshot.

        The period is re-validated against the deployment's date bounds here;
        filters, when serialized by a richer enqueue path, are rebuilt through
        the value object's own allowlist validators, so a forged dimension can
        never reach the ACL read.
        """
        period = DateRange(
            start=date.fromisoformat(payload["period_start"]),
            end=date.fromisoformat(payload["period_end"]),
        )
        period.validate(
            max_years=self._settings.MAX_DATE_RANGE_YEARS,
            future_window_days=self._settings.FUTURE_DATE_WINDOW_DAYS,
        )

        raw_filters = payload.get("filters") or ()
        criteria = tuple(
            FilterCriterion(
                dimension=str(item["dimension"]),
                op=item["op"],
                values=tuple(item.get("values", ())),
            )
            for item in raw_filters
        )
        filters = FilterCriteria(criteria) if criteria else FilterCriteria.EMPTY

        return GenerateRequest(
            report_type=str(payload["report_type"]),
            period=period,
            entity_id=str(payload["entity_id"]),
            filters=filters,
            formatting=dict(payload.get("formatting_options") or {}),
            template_id=payload.get("template_id"),
        )

    def _resolve_source(self, payload: dict) -> ExternalDataSourcePort:
        """Resolve the named adapter from the registry — never a dynamic import.

        ``source_name`` is a registry key validated against the allowlisted
        identifier class; with no name in the payload, the composed
        ``source_port`` serves (single-source deployments). An unknown key
        raises the registry's typed ``SourceNotRegisteredError`` (a DomainError)
        and is terminal at the call site.
        """
        source_name = payload.get("source_name")
        if source_name is None:
            return self._source_port
        if self._registry is None:
            raise DomainError(
                "payload names a source but the worker was composed without a registry",
                "WORKER_MISCONFIGURATION",
                {"field": "source_name"},
            )
        return self._registry.resolve(source_name)

    def _load_permission_matrix(self) -> Mapping[str, Any]:
        """Read the config-as-data role matrix in a short read transaction.

        A provider fault is absorbed by ``PermissionService``, which then serves
        the domain floor — degraded to the *minimum* safe grant set, never a
        widened one, and never a superuser bypass for the worker process.
        """
        with self._uow_factory() as uow:
            configuration = getattr(uow, "configuration", None)
            loader = getattr(configuration, "permission_matrix", None)
            if not callable(loader):
                loader = getattr(configuration, "load", None)
            if not callable(loader):
                raise LookupError("configuration repository exposes no permission matrix")
            return loader()

    # -- job-state bookkeeping -------------------------------------------------

    def _cancellation_probe(self, job: GenerationJob | None) -> bool:
        """Whether the job row says this run has been abandoned externally.

        The job state machine has no ``Cancelling`` marker, so any departure
        from ``Running`` — an external cancel, a lease-expiry reclaim, a
        terminal write by another actor — is treated as abandonment.
        """
        return job is None or job.state is not JobState.RUNNING

    def _monitor_job(
        self, job_id: str, token: _JobCancellationToken, stop: threading.Event
    ) -> None:
        """Cancellation probe + progress checkpoints, each in its own short transaction.

        The probe arms the token when the row leaves ``Running`` — the
        session-timeout abandonment path — and the token's own deadline arm
        covers ``expires_at`` overrun without a DB read. Checkpoints fire at
        the elapsed bands; the loop keeps probing until ``stop`` is set. A
        lost checkpoint only shows a poller slightly stale progress; it never
        corrupts the job.
        """
        started = time.monotonic()
        band = 0
        while not stop.wait(MONITOR_INTERVAL_SECONDS):
            deadline_passed = token.cancelled()
            checkpoint: int | None = None
            if (
                not deadline_passed
                and band < len(PROGRESS_BAND_SECONDS)
                and (time.monotonic() - started) >= PROGRESS_BAND_SECONDS[band][0]
            ):
                checkpoint = PROGRESS_BAND_SECONDS[band][1]
                band += 1
            try:
                with self._uow_factory() as uow:
                    store = _JobStore(uow)
                    job = store.get(job_id)
                    if self._cancellation_probe(job):
                        token.cancel_now()
                        return
                    if checkpoint is not None and job.progress_pct < checkpoint:
                        job.advance(checkpoint)
                        store.save(job)
                        uow.commit()
            except Exception:
                _LOGGER.debug("generation_worker_checkpoint_failed", exc_info=True)
        return

    def _finalize_succeeded(self, job_id: str, report_id: str) -> bool:
        """CAS Running -> Succeeded after the artifact transaction has committed."""
        return self._transition(job_id, target="succeeded", report_id=report_id)

    def _finalize_cancelled(self, job_id: str) -> bool:
        """CAS Running -> Cancelled; zero artifact rows exist by construction."""
        return self._transition(
            job_id, target="cancelled", reason=JobFailure.CANCELLED_SESSION_TIMEOUT
        )

    def _terminal_fail(
        self,
        job_id: str,
        reason: JobFailure,
        detail: str,
    ) -> bool:
        """CAS -> Failed with a taxonomy code plus an allowlisted safe detail."""
        return self._transition(job_id, target="failed", reason=reason, detail=detail)

    def _transition(
        self,
        job_id: str,
        *,
        target: str,
        reason: JobFailure | None = None,
        detail: str | None = None,
        report_id: str | None = None,
    ) -> bool:
        """Apply one aggregate-root transition in a short transaction via CAS."""
        try:
            with self._uow_factory() as uow:
                store = _JobStore(uow)
                job = store.get(job_id)
                if job is None or job.is_terminal:
                    return False
                try:
                    if target == "succeeded" and report_id is not None:
                        job.succeed(report_id)
                    elif target == "cancelled":
                        job.cancel(reason=reason or JobFailure.CANCELLED_USER)
                    elif target == "failed" and reason is not None:
                        job.fail(reason, detail=detail)
                    else:
                        return False
                except DomainError:
                    # State drifted under us (another consumer won the race);
                    # our write is dropped, theirs stands.
                    return False
                if not store.save(job):
                    return False
                uow.commit()
                return True
        except Exception:
            # A failed terminal-state write leaves the lease to expire; the
            # broker's stalled-message sweep redelivers and the idempotency
            # layer keeps any replay free of side effects.
            _LOGGER.error(
                "generation_worker_state_write_failed",
                job_id=job_id,
                target=target,
                exc_info=True,
            )
            return False
