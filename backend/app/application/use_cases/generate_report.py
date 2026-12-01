"""Generate a report: the transactional boundary of the system's primary action (§4.1).

Application layer (Dependency Rule, §3.1): depends only on ports (``UnitOfWork``,
``ExternalDataSourcePort``, ``QueuePort``, ``CachePort``, ``NotificationPort``), the
``PermissionService``, the Module A engine plus its routing helpers, and domain types.
No HTTP framework, ORM or auth-middleware type crosses inward — the actor arrives as the
structural :class:`Principal` protocol, satisfied by the middleware's concrete principal.

Transaction scope is exactly this use case. One ``with uow:`` block covers the idempotency
reservation, the artifact-or-job row and the audit-outbox event, so every failure path
(RBAC denial, idempotency conflict, unavailable source, cancellation, commit fault) rolls
all three back atomically and the caller may safely retry with the same key. The ACL read
rides the source's own pool, and the queue/cache/notification hops sit strictly
post-commit; the one deliberate exception is the async path, where §2.5's "snapshot taken
at enqueue time" requires the job payload to be built from the read that already
completed before the commit.

A broker outage degrades instead of losing work (``EnqueueResult.fallback_required``):
the generation is re-run inline in its own transaction, the committed job is linked to the
artifact, and the outcome carries the ``async_degraded_to_sync`` reason.
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from app.application.ports.cache_port import CacheKeys, CachePort
from app.application.ports.external_data_source_port import (
    CancellationToken,
    ExternalDataSourcePort,
    MAX_ACCOUNT_CODES_PER_READ,
    SourceSnapshot,
)
from app.application.ports.notification_port import NotificationPort
from app.application.ports.queue_port import JobEnvelope, QueuePort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.config import Settings
from app.domain.entities.fiscal_calendar import FiscalCalendar
from app.domain.entities.generation_job import GenerationJob
from app.domain.entities.report import Report
from app.domain.errors import (
    CancellationRequestedError,
    DomainError,
    EmptyResultError,
    IdempotencyConflictError,
    InsufficientPermissionError,
    NotFoundError,
    PartialDataIncompleteError,
    SourceUnavailableError,
)
from app.domain.events import DomainEvent, ReportGenerated
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.filter_criteria import FilterCriteria
from app.domain.value_objects.precision_config import PrecisionConfig
from app.generation import determinism, row_estimator, snapshot as snapshot_module
from app.generation.engine import (
    GenerationCancelled,
    GenerationCommand,
    ReportGenerationEngine,
)

__all__ = [
    "GENERATE_ACTION",
    "EffectiveScope",
    "GenerateOutcome",
    "GenerateReportUseCase",
    "GenerateRequest",
    "Principal",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action string (the same vocabulary EVENT_AUDIT_ACTION maps ReportGenerated
# to); a free-form label would not resolve against the permission matrix.
GENERATE_ACTION = "report.generate"
REPORT_RESOURCE = "report"

# Correlation ids must survive events.py's [A-Za-z0-9_-]{1,64} gate; a malformed
# caller-supplied id is replaced rather than propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Outcome reason labels. Static strings only — never an interpolated filter value,
# account code or figure (CWE-532).
REASON_REPLAY = "idempotent_replay"
REASON_DEGRADED = "async_degraded_to_sync"

# Bound on the in-process fiscal-calendar LRU (§7.1): jurisdictions are few, but the
# table must not become an unbounded cache (CWE-400).
_MAX_CACHED_CALENDARS = 64
_CALENDAR_TTL_SECONDS = 300.0

# Redelivery deadline for an enqueued job: well beyond the longest legitimate
# generation so a slow worker is not redelivered while it is still running.
_ENQUEUE_DEADLINE_SECONDS = 900

# Row count on a queued event is the enqueue-time estimate, not an artifact's row count;
# capped at the estimator's own ceiling so an adapter fault cannot reach the payload.
_MAX_OUTBOX_ROW_COUNT = 10_000_000

class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool

@dataclass(frozen=True, slots=True)
class GenerateRequest:
    """Validated generation parameter set handed over by the interface layer's DTO.

    The DTO owns wire-shape validation; this carrier is what the use case re-validates
    and hashes. ``filters`` is the domain value object (allowlisted dimensions only),
    ``formatting`` is the cosmetic mapping folded into the parameter hash, and
    ``template_id`` is the lineage hint for scheduler-triggered generations.
    """

    report_type: str
    period: DateRange
    entity_id: str
    filters: FilterCriteria = FilterCriteria.EMPTY
    formatting: Mapping[str, Any] = field(default_factory=dict)
    precision_options: PrecisionConfig | None = None
    template_id: str | None = None

@dataclass(frozen=True, slots=True)
class GenerateOutcome:
    """Either an artifact or an accepted job, plus the concurrency flag and reasons.

    Controllers map ``report`` to 200-with-``_links`` and ``job`` to 202
    ``{job_id, status_url, reasons}``; they must never string-match ``reasons``.
    """

    report: Report | None = None
    job: GenerationJob | None = None
    concurrent_request: bool = False
    reasons: tuple[str, ...] = ()

    @property
    def is_async(self) -> bool:
        """True when the request was accepted for asynchronous processing."""
        return self.job is not None and self.report is None

@dataclass(frozen=True, slots=True)
class EffectiveScope:
    """Server-derived row-level scope handed to the ACL read.

    Mirrors the tri-state dimension semantics of the user aggregate's restriction
    object: ``None`` means "no narrowing on this dimension within the role scope", a
    populated set is an allowlist, and ``frozenset()`` is deny-all (already rejected
    upstream, before this object is ever built). That entity module sits outside this
    file's import contract, so the ACL adapter consumes this carrier structurally and
    binds every dimension as a query parameter — never as SQL text (CWE-89).

    It always describes the *intersection* of the caller's request and the RLS
    predicate: a client filter can narrow the readable row set, never widen it
    (API1:2023 BOLA).
    """

    account_ids: frozenset[str] | None
    entity_ids: frozenset[str] | None
    jurisdiction: str | None
    department_ids: frozenset[str] | None = None

    @property
    def narrows_rows(self) -> bool:
        """Whether at least one dimension narrows visibility."""
        return (
            self.account_ids is not None
            or self.entity_ids is not None
            or self.jurisdiction is not None
            or self.department_ids is not None
        )

@dataclass(frozen=True, slots=True)
class _Execution:
    """One committed execution plus the post-commit side effects it authorizes."""

    outcome: GenerateOutcome
    notify_event: DomainEvent | None = None
    report_id: str | None = None
    version_no: int = 0

class _NeverCancelledToken:
    """Cancellation token for the broker-degraded synchronous retry (§3.4).

    The request whose token this was has already been answered with a 202; cancelling
    the fallback run would lose exactly the work the broker could not accept, which the
    queue port's contract forbids.
    """

    def cancelled(self) -> bool:
        return False

    def raise_if_cancelled(self) -> None:
        return None

class GenerateReportUseCase:
    """Turn a validated parameter set into a versioned artifact or a queued job."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        engine: ReportGenerationEngine,
        source_port: ExternalDataSourcePort,
        queue: QueuePort,
        cache: CachePort,
        notifier: NotificationPort,
        perms: PermissionService,
        settings: Settings,
    ) -> None:
        self._uow_factory = uow_factory
        self._engine = engine
        self._source_port = source_port
        self._queue = queue
        self._cache = cache
        self._notifier = notifier
        self._perms = perms
        self._settings = settings
        # In-process fiscal-calendar LRU (§7.1), keyed by jurisdiction only, so no
        # request can observe another principal's data and no user id enters a key.
        self._calendar_cache: dict[str, tuple[FiscalCalendar, float]] = {}

    def execute(
        self,
        cmd: GenerateRequest,
        actor: Principal,
        idempotency_key: str,
        cancellation_token: CancellationToken,
        correlation_id: str | None = None,
    ) -> GenerateOutcome:
        """Generate ``cmd`` as ``actor``, idempotently and atomically.

        Args:
            cmd: Validated parameter set (period, entity, type, filters, formatting).
            actor: Authenticated principal; the DB-loaded ``User`` is the authority.
            idempotency_key: Client- or scheduler-supplied retry key.
            cancellation_token: Session-timeout / job-cancel token honoured by the ACL
                read and by the engine.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            A :class:`GenerateOutcome` carrying the artifact, the accepted job, or the
            replayed prior outcome.

        Raises:
            InvalidDateRangeError: The period violates ordering, span or future bounds.
            InsufficientPermissionError: Unresolvable actor, missing generate scope, or a
                row-level scope that denies every account.
            NotFoundError: The entity is outside the actor's row-level scope.
            IdempotencyConflictError: The key exists with a different parameter hash.
            EmptyResultError: The requested accounts and the RLS scope do not intersect.
            SourceUnavailableError: The upstream read failed, a prior attempt is still in
                flight under this key, or the broker refused the job without authorizing a
                synchronous fallback.
            CancellationRequestedError: Cancelled mid-generation; nothing was persisted.
        """
        correlation = self._correlation_id(correlation_id)

        # Re-validated rather than trusted from the DTO: the template scheduler enters
        # this use case directly, bypassing the API schema (§4.5).
        cmd.period.validate(
            max_years=self._settings.MAX_DATE_RANGE_YEARS,
            future_window_days=self._settings.FUTURE_DATE_WINDOW_DAYS,
        )

        with self._uow_factory() as uow:
            user = self._load_actor(uow, actor)
            # RBAC before any lock, cache touch, port call or transactional write: an
            # unauthorized caller must not provoke a single upstream read (OWASP A01).
            self._perms.require(user, GENERATE_ACTION, REPORT_RESOURCE)

            parameter_hash = determinism.parameter_hash(
                cmd.report_type,
                cmd.period,
                cmd.entity_id,
                cmd.filters,
                dict(cmd.formatting),
            )

            replay = self._replay(uow, idempotency_key, parameter_hash)
            if replay is not None:
                self._log_outcome(cmd, actor, correlation, "replay", False, replay)
                return replay

            # Reservation is transactional with the artifact: a crash between
            # "generated" and "committed" rolls both back, so a retry re-executes.
            uow.idempotency.reserve(
                key=idempotency_key,
                parameter_hash=parameter_hash,
                expires_at=datetime.now(_UTC)
                + timedelta(hours=self._settings.IDEMPOTENCY_KEY_TTL_HOURS),
            )

            calendar = self._resolve_calendar(uow, self._jurisdiction_of(user, actor))
            source = self._read_source(cmd, calendar, user, cancellation_token)
            data_snapshot = snapshot_module.DataSnapshot(
                snapshot_id=source.snapshot_id,
                taken_at_utc=source.taken_at_utc,
                record_count=source.row_count,
            )
            estimate = snapshot_module.estimate(data_snapshot, cmd.period)
            decision = row_estimator.route_decision(
                cmd.period,
                estimate,
                async_range_years=self._settings.ASYNC_RANGE_THRESHOLD_YEARS,
                async_row_threshold=self._settings.ASYNC_ROW_THRESHOLD,
            )

            if decision.mode == "async":
                execution = self._run_async(
                    uow, cmd, actor, user, idempotency_key, parameter_hash, source,
                    data_snapshot, correlation, decision.reasons, calendar,
                )
            else:
                execution = self._run_sync(
                    uow, cmd, user, idempotency_key, parameter_hash, source,
                    correlation, decision.reasons, calendar, cancellation_token,
                )

        # Outside the transaction: a failed side effect can never roll back or fail a
        # committed artifact (§3.4), and neither may consume the 10 s SLA budget.
        self._post_commit(execution)
        self._log_outcome(
            cmd,
            actor,
            correlation,
            "async" if execution.outcome.is_async else "sync",
            execution.outcome.concurrent_request,
            execution.outcome,
        )
        return execution.outcome

    # -- guards and lookups ---------------------------------------------------

    @staticmethod
    def _load_actor(uow: UnitOfWork, actor: Principal) -> Any:
        """Load the DB ``User`` aggregate that is the single source of permission truth."""
        user = uow.users.get(actor.user_id)
        if user is None or not getattr(user, "active", True):
            raise InsufficientPermissionError(
                "Not authorized to generate reports.",
                {"action": GENERATE_ACTION, "resource": REPORT_RESOURCE},
            )
        return user

    @staticmethod
    def _jurisdiction_of(user: Any, actor: Principal) -> str | None:
        """Prefer the persisted user's jurisdiction over the token claim."""
        from_user = getattr(user, "jurisdiction", None)
        if isinstance(from_user, str) and from_user.strip():
            return from_user.strip()
        if isinstance(actor.jurisdiction, str) and actor.jurisdiction.strip():
            return actor.jurisdiction.strip()
        return None

    def _replay(
        self, uow: UnitOfWork, idempotency_key: str, parameter_hash: str
    ) -> GenerateOutcome | None:
        """Return the stored outcome for a key reuse, or raise on a parameter conflict."""
        reservation = uow.idempotency.get(idempotency_key)
        if reservation is None:
            return None

        if getattr(reservation, "parameter_hash", None) != parameter_hash:
            # Context carries the key only: hash material is server-side and must never
            # reach an RFC 7807 body (errors.py convention).
            raise IdempotencyConflictError(
                "Idempotency key already used with a different parameter set.",
                {"key": idempotency_key},
            )

        result_ref = getattr(reservation, "result_ref", None)
        result_type = getattr(reservation, "result_type", None)
        if result_ref is None:
            # The first attempt is still in flight (or was swept as stale): re-running
            # now would produce a second artifact, so this is a retry-later condition.
            raise SourceUnavailableError(
                "A generation for this idempotency key is still in progress.",
                {"key": idempotency_key, "retry_after_seconds": 2},
                external_service="idempotency",
            )

        if result_type == "report":
            report = uow.reports.get(str(result_ref))
            if report is None:
                raise NotFoundError(
                    "Report not found.",
                    {"resource_type": "report", "resource_id": str(result_ref)},
                )
            return GenerateOutcome(
                report=report, concurrent_request=False, reasons=(REASON_REPLAY,)
            )

        job = uow.jobs.get(str(result_ref))
        if job is None:
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "generation_job", "resource_id": str(result_ref)},
            )
        return GenerateOutcome(
            job=job, concurrent_request=False, reasons=(REASON_REPLAY,)
        )

    def _resolve_calendar(
        self, uow: UnitOfWork, jurisdiction: str | None
    ) -> FiscalCalendar:
        """Load the governing fiscal calendar, cached in-process per jurisdiction."""
        cache_key = jurisdiction or "__default__"
        now = datetime.now(_UTC).timestamp()
        cached = self._calendar_cache.get(cache_key)
        if cached is not None and cached[1] > now:
            return cached[0]

        calendar = uow.fiscal_calendars.get_for_jurisdiction(jurisdiction)
        if calendar is None:
            raise DomainError(
                "No fiscal calendar is configured for this request.",
                "FISCAL_CALENDAR_NOT_CONFIGURED",
                {"jurisdiction": cache_key},
            )

        if len(self._calendar_cache) >= _MAX_CACHED_CALENDARS:
            self._calendar_cache.clear()
        self._calendar_cache[cache_key] = (calendar, now + _CALENDAR_TTL_SECONDS)
        return calendar

    def _effective_scope(
        self, cmd: GenerateRequest, user: Any
    ) -> tuple[list[str] | None, EffectiveScope]:
        """Intersect the requested accounts with the server-derived RLS predicate.

        Returns ``(accounts_for_read, scope)``. ``accounts_for_read`` of ``None`` tells
        the adapter "everything the restriction set allows" — never "everything in the
        ledger". An empty intersection is a domain error rather than a widened read.
        """
        predicate = self._perms.row_level_predicate(user)
        authorized = getattr(predicate, "authorized_account_ids", None)

        if authorized is not None and len(authorized) == 0:
            # Deny-all is never read as "no predicate" and never as an empty snapshot.
            raise InsufficientPermissionError(
                "Not authorized to generate reports.",
                {"action": GENERATE_ACTION, "resource": REPORT_RESOURCE},
            )

        predicate_entities = getattr(predicate, "entity_ids", None)
        if predicate_entities is not None and cmd.entity_id not in predicate_entities:
            # Absent rather than forbidden: no existence oracle for foreign entities.
            raise NotFoundError(
                "Report not found.",
                {"resource_type": "entity", "resource_id": cmd.entity_id},
            )

        jurisdiction = getattr(predicate, "jurisdiction", None)
        requested = self._requested_accounts(cmd.filters)
        ranges = self._requested_account_ranges(cmd.filters)

        if authorized is None:
            # No restriction row for this dimension: the role check is the only gate, so
            # the requested codes (re-validated by the adapter's code allowlist) pass
            # through unchanged as the read request.
            return requested, EffectiveScope(
                account_ids=frozenset(requested) if requested is not None else None,
                entity_ids=predicate_entities,
                jurisdiction=jurisdiction,
            )

        effective = {str(code) for code in authorized}
        if requested is not None:
            effective.intersection_update(requested)
        for low, high in ranges:
            # Lexicographic BETWEEN on canonical account codes, matching the adapter's
            # own range semantics; endpoints inclusive on both sides.
            effective = {code for code in effective if low <= code <= high}

        if not effective:
            raise EmptyResultError(
                "No accounts in scope for this request.",
                {"entity_id": cmd.entity_id},
            )

        if requested is None and not ranges and len(effective) > MAX_ACCOUNT_CODES_PER_READ:
            # Above the adapter's per-read bind cap: let the restriction dimension do
            # the filtering instead of an oversized bound list (CWE-400).
            return None, EffectiveScope(
                account_ids=None,
                entity_ids=predicate_entities,
                jurisdiction=jurisdiction,
            )

        return sorted(effective), EffectiveScope(
            account_ids=frozenset(effective),
            entity_ids=predicate_entities,
            jurisdiction=jurisdiction,
        )

    @staticmethod
    def _requested_accounts(filters: FilterCriteria) -> list[str] | None:
        """Explicitly requested account codes, or ``None`` when none were requested."""
        collected: list[str] = []
        for criterion in filters.items:
            if criterion.dimension != "account_code":
                continue
            for value in criterion.values:
                if isinstance(value, str):
                    collected.append(value)
        return collected or None

    @staticmethod
    def _requested_account_ranges(filters: FilterCriteria) -> tuple[tuple[str, str], ...]:
        """Inclusive account-code ranges requested by the caller."""
        ranges: list[tuple[str, str]] = []
        for criterion in filters.items:
            if criterion.dimension != "account_range" or len(criterion.values) != 2:
                continue
            low, high = criterion.values
            if isinstance(low, str) and isinstance(high, str):
                ranges.append((low, high))
        return tuple(ranges)

    def _read_source(
        self,
        cmd: GenerateRequest,
        calendar: FiscalCalendar,
        user: Any,
        cancellation_token: CancellationToken,
    ) -> SourceSnapshot:
        """Run the breaker-wrapped ACL read; an unavailable source persists nothing.

        ``SourceUnavailableError``, ``ExternalServiceTimeoutError``,
        ``PartialDataIncompleteError``, ``InsufficientPermissionError`` and
        ``CancellationRequestedError`` propagate untouched — each already carries the
        right retryability, and the surrounding transaction never commits.
        """
        boundary = calendar.resolve_period(cmd.period)
        accounts, scope = self._effective_scope(cmd, user)
        snapshot = self._source_port.read_balances(
            boundary, accounts, scope, cancellation_token
        )
        if snapshot.is_partial:
            # Re-checked so a source that answered incompletely can never be rendered as
            # a legitimate zero-value report; truncated to the envelope's 20-item cap.
            raise PartialDataIncompleteError(
                "Source data incomplete; report was not generated.",
                {"missing_dimensions": list(snapshot.missing_account_codes)[:20]},
            )
        return snapshot

    # -- execution paths ------------------------------------------------------

    def _run_sync(
        self,
        uow: UnitOfWork,
        cmd: GenerateRequest,
        user: Any,
        idempotency_key: str,
        parameter_hash: str,
        source: SourceSnapshot,
        correlation: str,
        reasons: tuple[str, ...],
        calendar: FiscalCalendar,
        cancellation_token: CancellationToken,
        job: GenerationJob | None = None,
        record_reservation: bool = True,
        degraded: bool = False,
    ) -> _Execution:
        """Generate inline; artifact + reservation + outbox commit as one unit."""
        # Advisory lock on (entity, period): the holder serializes generation, and a
        # loser continues on the snapshot it already captured and flags its response —
        # concurrent generations never merge, interleave or overwrite (§7, CWE-362).
        concurrent = not uow.reports.acquire_lock_for_update(
            cmd.entity_id, cmd.period.start, cmd.period.end
        )

        command = self._command_for(
            cmd, user, source, parameter_hash, correlation, calendar, job,
            cancellation_token,
        )
        try:
            report = self._engine.generate(command)
        except (GenerationCancelled, CancellationRequestedError) as exc:
            # Leaving the transaction without committing discards the reservation and
            # every pending row; the client sees 408 semantics (§3.4, CWE-770).
            logger.warning(
                "generation cancelled; no artifact persisted report_type=%s entity_id=%s",
                cmd.report_type,
                cmd.entity_id,
            )
            raise CancellationRequestedError(
                "Request timed out; no artifact was persisted.",
                {"reason": getattr(exc, "code", "session_timeout")},
            ) from None

        generated = self._persist_events(uow, report, correlation)
        uow.reports.add(report)
        if record_reservation:
            uow.idempotency.complete(
                key=idempotency_key,
                parameter_hash=parameter_hash,
                result_ref=report.report_id,
                result_type="report",
            )
        if job is not None:
            # Broker-degraded fallback: the committed job row records the artifact it
            # stands for, and its own reservation keeps pointing at the job id.
            job.mark_running(at_utc=datetime.now(_UTC), snapshot_id=source.snapshot_id)
            job.succeed(report.report_id)
            uow.jobs.update(job)
        uow.commit()

        outcome_reasons = list(reasons)
        if degraded:
            outcome_reasons.append(REASON_DEGRADED)
        return _Execution(
            outcome=GenerateOutcome(
                report=report,
                job=job,
                concurrent_request=concurrent,
                reasons=tuple(outcome_reasons),
            ),
            notify_event=generated,
            report_id=report.report_id,
            version_no=report.version_no,
        )

    def _run_async(
        self,
        uow: UnitOfWork,
        cmd: GenerateRequest,
        actor: Principal,
        user: Any,
        idempotency_key: str,
        parameter_hash: str,
        source: SourceSnapshot,
        data_snapshot: snapshot_module.DataSnapshot,
        correlation: str,
        reasons: tuple[str, ...],
        calendar: FiscalCalendar,
    ) -> _Execution:
        """Persist the queued job and its outbox event, then dispatch post-commit."""
        job = GenerationJob(
            job_id=str(uuid.uuid4()),
            report_type=cmd.report_type,
            entity_id=cmd.entity_id,
            parameter_hash=parameter_hash,
            requested_by=user.user_id,
            data_snapshot_id=source.snapshot_id,
            idempotency_key=idempotency_key,
            template_id=cmd.template_id,
        )

        uow.jobs.add(job)
        uow.idempotency.complete(
            key=idempotency_key,
            parameter_hash=parameter_hash,
            result_ref=job.job_id,
            result_type="job",
        )
        queued = self._queued_event(
            job, cmd, user, source, data_snapshot, correlation, calendar
        )
        uow.write_audit_outbox(queued)
        uow.commit()

        result = self._queue.enqueue_job(job, self._envelope_for(job, cmd, actor))

        if result.queued:
            return _Execution(
                outcome=GenerateOutcome(
                    job=job, concurrent_request=False, reasons=tuple(reasons)
                ),
                notify_event=queued,
            )

        if result.fallback_required:
            # §3.4 degradation: a broker outage must not silently lose the job. The job
            # row is already committed, so the synchronous run gets its own transaction
            # and links that job to the artifact it produces.
            with self._uow_factory() as fallback_uow:
                return self._run_sync(
                    fallback_uow,
                    cmd,
                    user,
                    idempotency_key,
                    parameter_hash,
                    source,
                    correlation,
                    reasons,
                    calendar,
                    _NeverCancelledToken(),
                    job=job,
                    record_reservation=False,
                    degraded=True,
                )

        raise SourceUnavailableError(
            "Generation queue could not accept the job; nothing was lost.",
            {"job_id": job.job_id, "retry_after_seconds": 1},
            external_service="generation_queue",
        )

    # -- construction helpers -------------------------------------------------

    def _command_for(
        self,
        cmd: GenerateRequest,
        user: Any,
        source: SourceSnapshot,
        parameter_hash: str,
        correlation: str,
        calendar: FiscalCalendar,
        job: GenerationJob | None,
        cancellation_token: CancellationToken,
    ) -> GenerationCommand:
        """Assemble the engine's immutable input key from validated, server-derived data.

        The cancellation token travels with the command so the engine can abandon between
        stages; it is a control channel, not a parameter, and is therefore excluded from
        ``parameter_hash`` — a cancelled retry stays hash-identical to the original.
        """
        return GenerationCommand(
            report_type=cmd.report_type,
            entity_id=cmd.entity_id,
            period=cmd.period,
            filters=cmd.filters,
            formatting=dict(cmd.formatting),
            precision=cmd.precision_options,
            records=source.records,
            entity_account_tree=source.account_tree,
            snapshot=snapshot_module.DataSnapshot(
                snapshot_id=source.snapshot_id,
                taken_at_utc=source.taken_at_utc,
                record_count=source.row_count,
            ),
            calendar=calendar,
            generated_by=user.user_id,
            parameter_hash=parameter_hash,
            correlation_id=correlation,
            jurisdiction=getattr(user, "jurisdiction", None),
            execution_mode="sync",
            job_id=None if job is None else job.job_id,
            cancellation_token=cancellation_token,
        )

    @staticmethod
    def _envelope_for(
        job: GenerationJob, cmd: GenerateRequest, actor: Principal
    ) -> JobEnvelope:
        """Build the enqueue-time envelope: identifiers and the snapshot reference only.

        No token material, no PII beyond ``actor_id``, and no filter values beyond the
        canonical account codes already summarized by the parameter hash.
        """
        enqueued = datetime.now(_UTC)
        return JobEnvelope(
            job_id=job.job_id,
            command={
                "report_type": cmd.report_type,
                "period_start": cmd.period.start.isoformat(),
                "period_end": cmd.period.end.isoformat(),
                "entity_id": cmd.entity_id,
                "template_id": cmd.template_id,
                "idempotency_key": job.idempotency_key or "",
                "data_snapshot_id": job.data_snapshot_id or "",
            },
            idempotency_key=job.idempotency_key or job.job_id,
            actor_claims_digest=GenerateReportUseCase._claims_digest(actor),
            enqueued_at_utc=enqueued,
            attempt=1,
            deadline_utc=enqueued + timedelta(seconds=_ENQUEUE_DEADLINE_SECONDS),
        )

    @staticmethod
    def _claims_digest(actor: Principal) -> str:
        """SHA-256 over the canonicalized claims — tamper evidence, not an access grant.

        The worker re-derives row-level security from the persisted job row; this digest
        only lets it detect a forged or replayed message. The keyed HMAC layer lives in
        the adapter (secrets manager), so no bearer material is hashed here.
        """
        payload = {
            "sub": actor.user_id,
            "roles": sorted(actor.roles or ()),
            "jurisdiction": actor.jurisdiction,
            "data_restrictions": sorted(actor.data_restrictions or ()),
        }
        return hashlib.sha256(determinism.canonical_json(payload)).hexdigest()

    @staticmethod
    def _queued_event(
        job: GenerationJob,
        cmd: GenerateRequest,
        user: Any,
        source: SourceSnapshot,
        data_snapshot: snapshot_module.DataSnapshot,
        correlation: str,
        calendar: FiscalCalendar,
    ) -> ReportGenerated:
        """Audit event for a queued generation.

        The event vocabulary has no ``ReportGenerationQueued`` member, and an unmapped
        event type is dropped from the audit trail by ``events.py``'s completeness
        guard, so the queued path reuses ``ReportGenerated`` with
        ``execution_mode='async'``: until the worker lands the artifact, the job id *is*
        the resource an auditor follows.
        """
        return ReportGenerated(
            correlation_id=correlation,
            actor_id=user.user_id,
            occurred_at_utc=datetime.now(_UTC),
            report_id=job.job_id,
            version_no=1,
            lineage_root_id=job.job_id,
            report_type=cmd.report_type,
            entity_id=cmd.entity_id,
            parameter_hash=job.parameter_hash,
            data_snapshot_id=source.snapshot_id,
            execution_mode="async",
            job_id=job.job_id,
            row_count=min(data_snapshot.record_count, _MAX_OUTBOX_ROW_COUNT),
            jurisdiction=getattr(calendar, "jurisdiction", None),
        )

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

    @staticmethod
    def _persist_events(uow: UnitOfWork, report: Report, correlation: str) -> DomainEvent:
        """Drain the artifact's events into the outbox and return the generated one.

        The aggregate queues its own ``ReportGenerated`` under a freshly minted
        correlation id; rebinding it to the request's id is what lets an auditor pivot
        from the HTTP request chain to the audit row (§8.1). Every drained event gets an
        outbox row inside this same transaction.
        """
        events = report.pull_domain_events()
        generated_index = next(
            (
                index
                for index, event in enumerate(events)
                if isinstance(event, ReportGenerated)
            ),
            None,
        )
        if generated_index is None:
            # An artifact with no audit row is a compliance defect, not a warning.
            raise DomainError(
                "Generation produced no audit event.",
                "GENERATION_EVENT_MISSING",
                {"report_type": report.report_type},
            )

        rebound: list[DomainEvent] = []
        for event in events:
            if event.correlation_id == correlation:
                rebound.append(event)
                continue
            try:
                rebound.append(replace(event, correlation_id=correlation))
            except ValueError:
                # The audit row is mandatory; the request link is not.
                logger.warning(
                    "could not rebind generation correlation id",
                    extra={"event_id": event.event_id},
                    exc_info=True,
                )
                rebound.append(event)

        for event in rebound:
            uow.write_audit_outbox(event)
        return rebound[generated_index]

    # -- side effects ---------------------------------------------------------

    def _post_commit(self, execution: _Execution) -> None:
        """Best-effort cache invalidation and notification after a successful commit."""
        if execution.report_id is not None:
            # Only this artifact's own (mutable, pre-approval) version is evicted: an
            # approved entry lives under its own key space, and a re-generation issues a
            # new version id — which *is* the invalidation mechanism (§7.1).
            try:
                self._cache.evict(
                    CacheKeys.report(execution.report_id, execution.version_no)
                )
            except Exception:
                logger.warning("cache eviction failed", exc_info=True)

        if execution.notify_event is not None:
            # Recipients stay unresolved here: the port resolves the event's recipient
            # policy server-side, so this layer computes and persists no fan-out list.
            self._notifier.emit(execution.notify_event, None)

    def _log_outcome(
        self,
        cmd: GenerateRequest,
        actor: Principal,
        correlation: str,
        mode: str,
        concurrent: bool,
        outcome: GenerateOutcome,
    ) -> None:
        """Emit one structured line per outcome: identifiers only, never values (§8.1)."""
        logger.info(
            "report generation completed",
            extra={
                "correlation_id": correlation,
                "user_id": actor.user_id,
                "report_type": cmd.report_type,
                "entity_id": cmd.entity_id,
                "period_start": cmd.period.start.isoformat(),
                "period_end": cmd.period.end.isoformat(),
                "mode": mode,
                "concurrent_request": concurrent,
                "reasons": list(outcome.reasons),
            },
        )
