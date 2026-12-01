"""Template-level recurring generation: the rules behind the cron-equivalent trigger.

Resolved scope (open conflict #3): one schedule per report *template*, firing the same
execution path a human uses — not a job-orchestration platform. Timer mechanics, leases
and polling live in ``infrastructure/scheduling/template_scheduler.py``; this file owns
what a schedule *means*: who may attach one, how a due window becomes a generation
request, and what a missed window costs.

Application layer (Dependency Rule, §3.1): depends only on ports (``UnitOfWork``,
``NotificationPort``), the ``PermissionService``, the peer ``GenerateReportUseCase`` and
domain types. No HTTP, ORM or scheduler-library type crosses inward, and the cron grammar
is the aggregate's own parser, so the configuration gate and the timer can never disagree
about when a template fires.

Two invariants are load-bearing here. SoD (§5.2): a scheduled run executes as the
synthetic ``scheduler`` principal, which holds generate scope only — never approval, audit
or user scope — and whose row-level scope is re-derived server-side from the persisted
scheduler user, never from the template owner. Failure visibility (§4.5): an unavailable
source marks the window failed and notifies, but never disables the schedule, so the next
window still fires and a silent gap becomes an observable one.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from app.application.ports.notification_port import NotificationPort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.application.use_cases.generate_report import (
    GenerateOutcome,
    GenerateReportUseCase,
    GenerateRequest,
    Principal,
)
from app.domain.entities.report_template import CronField, ReportTemplate, ScheduleConfig
from app.domain.errors import (
    ConcurrentGenerationConflictError,
    DomainError,
    ExternalServiceTimeoutError,
    InsufficientPermissionError,
    InvalidDateRangeError,
    PartialDataIncompleteError,
    SourceUnavailableError,
)
from app.domain.events import ConfigurationChanged, TemplateScheduleMissedRun
from app.domain.value_objects.date_range import DateRange
from app.domain.value_objects.filter_criteria import FilterCriteria

__all__ = ["ScheduleReportUseCase", "template_schedule_key"]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action/resource strings from the Permission enum; a free-form label such as
# "schedule" would not resolve against the role-permission matrix.
SCHEDULE_MANAGE_ACTION = "template.manage"
TEMPLATE_RESOURCE = "template"

# Mirrors user.SCHEDULER_USER_ID: a synthetic principal existing only as the audit and
# notification FK target for scheduler-driven runs. user.py sits outside this file's
# import contract, so the literal is repeated deliberately rather than imported.
SCHEDULER_PRINCIPAL_ID = "scheduler"

# Same shape DomainEvent requires; a malformed caller-supplied id is replaced, never
# propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Bounded failure vocabulary reaching notifications and logs. The upstream exception text
# (which can carry endpoint URLs and driver detail) reaches neither; it stays in the ERROR
# log line behind the correlation id (CWE-209).
REASON_LEASE_GAP = "lease_gap"
REASON_SOURCE_UNAVAILABLE = "source_unavailable"
REASON_EXTERNAL_TIMEOUT = "external_timeout"
REASON_PARTIAL_DATA = "partial_data"
REASON_CONCURRENT = "concurrent_conflict"
_MISS_REASONS: frozenset[str] = frozenset(
    {
        REASON_LEASE_GAP,
        REASON_SOURCE_UNAVAILABLE,
        REASON_EXTERNAL_TIMEOUT,
        REASON_PARTIAL_DATA,
    }
)
_FAILURE_REASONS: dict[type[BaseException], str] = {
    SourceUnavailableError: REASON_SOURCE_UNAVAILABLE,
    ExternalServiceTimeoutError: REASON_EXTERNAL_TIMEOUT,
    PartialDataIncompleteError: REASON_PARTIAL_DATA,
}

# Forward-search horizon for the next firing: covers a yearly cron with slack. Past it an
# expression is treated as never-firing rather than searched forever (CWE-400).
_MAX_LOOKAHEAD_DAYS = 366

# A report template firing more than hourly is misconfiguration or an attack on the
# generation worker pool (capacity 10), not a reporting cadence: close cycles are
# monthly/quarterly (§6.3). Enforced in attach, the only write path for a cron (CWE-770).
_MIN_INTERVAL_SECONDS = 3600.0
_INTERVAL_SAMPLE = 8

_FORBIDDEN_SCHEDULER_SCOPES: frozenset[str] = frozenset(
    {"report.approve", "audit.mutate", "user.manage"}
)

@dataclass(frozen=True, slots=True)
class _SchedulerPrincipal:
    """Scope-minimal identity a scheduled run executes as — generate only (§5.2).

    Carries no bearer material and is built only here, so no HTTP path can produce it.
    ``data_restrictions`` is empty on purpose: row-level scope is re-derived by
    ``GenerateReportUseCase`` from the *persisted* scheduler user, which means a scheduled
    run can only ever narrow the readable row set, never widen or bypass it.
    """

    jurisdiction: str | None = None
    user_id: str = SCHEDULER_PRINCIPAL_ID
    roles: tuple[str, ...] = ("scheduler",)
    data_restrictions: tuple[str, ...] = ()
    mfa_verified: bool = False

@dataclass(frozen=True, slots=True)
class _NeverCancelledToken:
    """Cancellation token for a timer-fired run, which no user session owns.

    There is no client to answer and no session to expire, so nothing may abandon the run
    between stages and leave a partial artifact; the structural shape mirrors the token the
    generation use case defines for its own uncancelable paths.
    """

    def cancelled(self) -> bool:
        return False

    def raise_if_cancelled(self) -> None:
        return None

@dataclass(frozen=True, slots=True)
class _RunPlan:
    """One due window resolved against a template, frozen before generation starts."""

    template_id: str
    report_type: str
    entity_id: str
    period: DateRange
    filters: FilterCriteria
    formatting: dict[str, Any]
    idempotency_key: str
    owner_id: str | None
    jurisdiction: str | None

class _NoUsers:
    """Null user repository for unit-of-work bindings that expose no users scope."""

    def get(self, user_id: str) -> None:
        """Always unresolved, which every caller here treats as a denial."""
        return None

class ScheduleReportUseCase:
    """Attach, execute and reconcile the recurring schedule on a report template."""

    def __init__(
        self,
        uow: UnitOfWork | Callable[[], UnitOfWork],
        perms: PermissionService,
        generate: GenerateReportUseCase,
        notifier: NotificationPort,
    ) -> None:
        """Accept a unit-of-work instance or a factory producing one.

        The factory form is what production wiring must supply (and what
        ``GenerateReportUseCase`` itself takes): schedule bookkeeping runs in its own short
        transactions *around* the generation run, never inside it, so a multi-second
        generation cannot hold the template row lock (§3.3). An injected instance joins the
        caller's transaction instead, as it does for every other use case.
        """
        self._uow: Any = uow
        self._uow_factory: Callable[[], UnitOfWork] | None = (
            uow if callable(uow) else None
        )
        self._perms = perms
        self._generate = generate
        self._notifier = notifier

    # -- configuration (human actor) ------------------------------------------

    def attach(
        self,
        template_id: str,
        cron: str | None,
        enabled: bool,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> ReportTemplate:
        """Arm or disarm a template's recurring schedule as an admin or approver.

        Args:
            template_id: Opaque identifier of the template whose trigger changes.
            cron: 5-field cron expression; required when enabling, ignored when disabling.
            enabled: ``True`` to arm the trigger, ``False`` to disarm it.
            actor: Authenticated human principal holding template-management scope.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The template's persisted schedule state after the write.

        Raises:
            InsufficientPermissionError: Missing template scope, unresolvable actor, or a
                template outside the actor's jurisdiction — all three indistinguishable.
            DomainError: Non-boolean toggle, or a cron the grammar, the horizon or the
                minimum-interval floor rejects. Code is ``INVALID_CRON_EXPRESSION`` (the
                aggregate's own code for a malformed expression).
        """
        if enabled is not True and enabled is not False:
            raise DomainError(
                "Schedule enablement must be a boolean.",
                "INVALID_FIELD_FORMAT",
                {"field": "enabled", "reason": "must be a boolean"},
            )

        correlation = self._correlation_id(correlation_id)
        with self._tx() as uow:
            # Authorization resolves from the DB-loaded User before any template state is
            # read, so a Viewer denial never touches configuration and a cross-jurisdiction
            # Admin answers exactly like a missing scope (API1:2023 BOLA).
            actor_id = getattr(actor, "user_id", None)
            actor_user = self._uow_users(uow).get(actor_id) if actor_id else None
            if actor_user is None or self._perms.can(
                actor_user, SCHEDULE_MANAGE_ACTION, TEMPLATE_RESOURCE
            ) is not True:
                raise self._denied()

            template = uow.templates.get(template_id)
            self._assert_template_in_scope(actor_user, template)

            canonical = self._canonical_cron(cron, enabled)
            if enabled:
                template.enable_schedule(cron=canonical, timezone="UTC")
            else:
                template.disable_schedule()

            fields = template.cron_fields()
            next_run = None
            if enabled:
                self._assert_frequency(fields)
                next_run = self._next_run(datetime.now(_UTC), fields)
                if next_run is None:
                    # Too-frequent and never-firing are both refused before any write, so
                    # a rejected request leaves the previous schedule byte-identical.
                    raise DomainError(
                        "Cron expression never fires within the scheduling horizon.",
                        "INVALID_CRON_EXPRESSION",
                        {"field": "cron", "reason": "no_upcoming_firing"},
                    )

            # What is stored — and therefore audited and re-parsed by the timer — is the
            # parser-accepted canonical string, never the raw request value (CWE-117).
            updated = uow.templates.set_schedule(
                template_id,
                canonical if enabled else None,
                enabled,
                next_run_at=next_run,
            )

            # events.py carries no schedule-specific configuration event, so the generic
            # configuration-change entry owns the audit row (§2.5); the cron and next-run
            # detail belongs to the structured log line below, not the 7-year payload.
            uow.write_audit_outbox(
                ConfigurationChanged(
                    key=template_schedule_key(template_id),
                    version=template.version,
                    changed_by=str(actor_id),
                    correlation_id=correlation,
                    actor_id=str(actor_id),
                )
            )
            uow.commit()

        logger.info(
            "template schedule updated",
            extra={
                "correlation_id": correlation,
                "user_id": actor_id,
                "template_id": str(template_id),
                "cron": canonical,
                "enabled": enabled,
                "next_run_at": None if next_run is None else next_run.isoformat(),
            },
        )
        return updated

    # -- execution (infrastructure scheduler only) -----------------------------

    def run_due(
        self,
        template_id: str,
        execution_window: datetime,
        period: DateRange | None = None,
        entity_id: str | None = None,
        correlation_id: str | None = None,
    ) -> GenerateOutcome:
        """Generate the template's preset for ``execution_window``, idempotently.

        Called only by ``infrastructure/scheduling/template_scheduler.py``, never by a
        controller: a manual "run now" must be a human-authenticated generation call, so
        the scheduler principal cannot reach an HTTP-routable path (§5.2, CWE-862).

        The window is truncated to its cron minute slot before the key is derived, so a
        crash-retry inside one slot hashes to the same idempotency key and resolves to one
        artifact — and a replay returns the stored outcome, because ``execute`` replays on
        key hit before this method stamps anything.

        Args:
            template_id: Opaque identifier of the scheduled template.
            execution_window: Scheduled firing instant; must be timezone-aware.
            period: Fiscal-period resolution supplied by the scheduler adapter; omitted,
                the default period logic applies (the preceding calendar month). Period
                resolution sits outward on purpose — this layer reads no calendar rows.
            entity_id: Entity to generate for; omitted, the scheduler user's single-entity
                row-level scope is used.
            correlation_id: Scheduler tick id, reused when well-formed.

        Returns:
            The artifact, the accepted job, or the stored outcome of a replayed slot; a
            contended run returns the concurrency flag instead of failing.

        Raises:
            InvalidDateRangeError: Window naive or not a datetime.
            DomainError: No enabled schedule, no resolvable entity, or the scheduler
                principal has acquired a human-only scope.
            SourceUnavailableError: Upstream read failed. The window is marked failed and
                notified and the error is re-raised, so the scheduler observes the failure
                without an in-process retry loop; enablement is untouched.
        """
        window = self._as_utc_window(execution_window)
        correlation = self._correlation_id(correlation_id)
        plan = self._plan_for(template_id, window, period, entity_id)

        command = GenerateRequest(
            report_type=plan.report_type,
            period=plan.period,
            entity_id=plan.entity_id,
            filters=plan.filters,
            formatting=plan.formatting,
            template_id=plan.template_id,
        )

        try:
            # One execution path for humans and timers alike; the deterministic key is
            # what turns a redelivered window into a replay rather than a second artifact.
            outcome = self._generate.execute(
                command,
                _SchedulerPrincipal(jurisdiction=plan.jurisdiction),
                plan.idempotency_key,
                _NeverCancelledToken(),
                correlation_id=correlation,
            )
        except (
            SourceUnavailableError,
            ExternalServiceTimeoutError,
            PartialDataIncompleteError,
        ) as exc:
            reason = _FAILURE_REASONS.get(type(exc), REASON_SOURCE_UNAVAILABLE)
            # Recorded as failed and alerted, enablement untouched: retry semantics here
            # are per-window idempotency plus notification, not a retry DAG (scope
            # resolution). The exception propagates so the scheduler sees
            # completed-with-failure and the next window still fires.
            self._advance(plan, window, "failed", correlation, record_last_run=False)
            self._notify(
                TemplateScheduleMissedRun(
                    correlation_id=correlation,
                    actor_id=SCHEDULER_PRINCIPAL_ID,
                    template_id=plan.template_id,
                    execution_window=window.isoformat(),
                    expected_at_utc=window,
                    last_outcome="failed",
                    reason=reason,
                ),
                plan.owner_id,
            )
            logger.error(
                "scheduled generation failed",
                extra={
                    "correlation_id": correlation,
                    "template_id": plan.template_id,
                    "execution_window": window.isoformat(),
                    "reason": reason,
                    "error_code": getattr(exc, "code", None),
                },
                exc_info=True,
            )
            raise
        except ConcurrentGenerationConflictError:
            # Another worker holds this entity/period: the run is in flight, not lost, so
            # it must not be stamped failed or reported as a missed window.
            logger.warning(
                "scheduled generation contended",
                extra={
                    "correlation_id": correlation,
                    "template_id": plan.template_id,
                    "execution_window": window.isoformat(),
                    "reason": REASON_CONCURRENT,
                },
            )
            return GenerateOutcome(concurrent_request=True, reasons=(REASON_CONCURRENT,))

        self._advance(plan, window, "succeeded", correlation, record_last_run=True)
        logger.info(
            "scheduled generation completed",
            extra={
                "correlation_id": correlation,
                "template_id": plan.template_id,
                "entity_id": plan.entity_id,
                "execution_window": window.isoformat(),
                "period_start": plan.period.start.isoformat(),
                "period_end": plan.period.end.isoformat(),
                "is_async": outcome.is_async,
            },
        )
        return outcome

    def record_miss(
        self,
        template_id: str,
        window: datetime,
        reason: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        """Record a window that elapsed with no completed run behind it.

        The scheduler calls this on a lease gap or a restart skip. Exactly one audit row
        and one notification per call: the audit row is staged inside the same short
        transaction as the schedule advance (never left to the async batch window, §7.3),
        and delivery is best-effort afterwards, so a broken mail path cannot lose the miss.

        Args:
            template_id: Opaque identifier of the scheduled template.
            window: The execution window that went unexecuted; must be timezone-aware.
            reason: Failure label, restricted to the bounded miss vocabulary; anything
                else becomes the lease-gap label, so free text never reaches an
                admin-visible inbox (CWE-117).
            correlation_id: Scheduler tick id, reused when well-formed.
        """
        moment = self._as_utc_window(window)
        correlation = self._correlation_id(correlation_id)
        bounded_reason = reason if reason in _MISS_REASONS else REASON_LEASE_GAP

        with self._tx() as uow:
            template = uow.templates.get(template_id)
            if template is None:
                raise DomainError(
                    "Template was not found.",
                    "TEMPLATE_NOT_FOUND",
                    {"template_id": str(template_id)},
                )
            schedule = getattr(template, "schedule", None)
            if schedule is None or not getattr(schedule, "enabled", False):
                # An unarmed template has no window to miss: the scheduler is misfiring,
                # which is an operational warning to fix, not a compliance event.
                logger.warning(
                    "missed run reported for an unarmed template",
                    extra={"correlation_id": correlation, "template_id": str(template_id)},
                )
                return

            owner_id = getattr(template, "created_by", None)
            last_outcome = str(getattr(schedule, "last_outcome", None) or "idle")
            next_run = self._next_run(datetime.now(_UTC), template.cron_fields())
            template.record_run("missed", moment, next_run_at_utc=next_run)
            event = TemplateScheduleMissedRun(
                correlation_id=correlation,
                actor_id=SCHEDULER_PRINCIPAL_ID,
                template_id=template.template_id,
                execution_window=moment.isoformat(),
                expected_at_utc=moment,
                last_outcome=last_outcome,
                reason=bounded_reason,
            )
            uow.write_audit_outbox(event)
            # last_run_at stays untouched — nothing ran. Advancing next_run_at is what
            # stops this same window being reported as missed on every following poll.
            uow.templates.set_schedule(
                template_id, None, bool(schedule.enabled), next_run_at=next_run
            )
            uow.commit()

        logger.warning(
            "scheduled template missed a run",
            extra={
                "correlation_id": correlation,
                "template_id": str(template_id),
                "execution_window": moment.isoformat(),
                "reason": bounded_reason,
            },
        )
        self._notify(event, owner_id if isinstance(owner_id, str) else None)

    # -- planning -------------------------------------------------------------

    def _plan_for(
        self,
        template_id: str,
        window: datetime,
        period: DateRange | None,
        entity_id: str | None,
    ) -> _RunPlan:
        """Resolve the template preset into a frozen generation plan.

        Read-only transaction: load, derive the key, materialize the preset, release — the
        generation transaction stays the engine's own (§3.3).
        """
        if period is not None and not isinstance(period, DateRange):
            raise InvalidDateRangeError(
                "Scheduled period must be a DateRange.",
                {"field": "period", "reason": "wrong_type"},
            )

        with self._tx() as uow:
            template = uow.templates.get(template_id)
            if template is None:
                raise DomainError(
                    "Template was not found.",
                    "TEMPLATE_NOT_FOUND",
                    {"template_id": str(template_id)},
                )
            schedule = getattr(template, "schedule", None)
            if schedule is None or not getattr(schedule, "enabled", False):
                raise DomainError(
                    "Template has no enabled schedule.",
                    "TEMPLATE_NOT_SCHEDULED",
                    {"template_id": str(template_id)},
                )
            # Pure function of (template_id, version, window): a replayed slot hashes
            # identically across processes, which is the §4.5 retry-safety guarantee.
            key = template.derive_idempotency_key(window.isoformat())
            filters = getattr(
                getattr(template, "filter_schema", None), "default_criteria", None
            )
            if not isinstance(filters, FilterCriteria):
                filters = FilterCriteria.EMPTY
            to_seed = getattr(getattr(template, "formatting", None), "to_seed", None)
            owner_id = getattr(template, "created_by", None)
            jurisdiction = getattr(schedule, "jurisdiction", None)
            scheduler_user = self._uow_users(uow).get(SCHEDULER_PRINCIPAL_ID)
            report_type = template.report_type

        self._assert_scheduler_scope(scheduler_user, template_id)
        resolved_entity = self._entity_id_for(template_id, scheduler_user, entity_id)
        return _RunPlan(
            template_id=str(template_id),
            report_type=report_type,
            entity_id=resolved_entity,
            period=period if period is not None else _prior_period(window),
            filters=filters,
            formatting=dict(to_seed()) if callable(to_seed) else {},
            idempotency_key=key,
            owner_id=owner_id if isinstance(owner_id, str) and owner_id else None,
            jurisdiction=jurisdiction if isinstance(jurisdiction, str) else None,
        )

    def _assert_scheduler_scope(self, scheduler_user: Any, template_id: str) -> None:
        """Refuse to run when the scheduler principal could approve or mutate audit (§5.2).

        Asserted rather than assumed: an operator widening the ``scheduler`` role's matrix
        row must fail the run loudly instead of quietly escalating it. With no persisted
        scheduler user there is nothing to assert against, and generation itself fails on
        identity resolution — the narrow-scope principal is then its own guard.
        """
        if scheduler_user is None:
            return
        for scope in _FORBIDDEN_SCHEDULER_SCOPES:
            if self._perms.can(scheduler_user, scope, scope.split(".", 1)[0]) is True:
                raise DomainError(
                    "Scheduler principal holds a scope reserved for human roles.",
                    "SOD_VIOLATION",
                    {
                        "reason": "scheduler_scope_escalation",
                        "template_id": str(template_id),
                    },
                )

    def _entity_id_for(
        self, template_id: str, scheduler_user: Any, entity_id: str | None
    ) -> str:
        """Resolve which entity the scheduled run generates for.

        The template preset cannot pin one: the filter vocabulary allowlists
        department/cost-center/account/jurisdiction dimensions and has no entity
        dimension, so the entity comes from the scheduler adapter or, failing that, from
        the persisted scheduler user's own row-level scope. A supplied entity outside that
        scope is refused rather than trusted (CWE-862).
        """
        allowed: frozenset[str] | None = None
        if scheduler_user is not None:
            allowed = getattr(
                self._perms.row_level_predicate(scheduler_user), "entity_ids", None
            )

        if isinstance(entity_id, str) and entity_id.strip():
            candidate = entity_id.strip()
            if allowed is not None and candidate not in allowed:
                raise InsufficientPermissionError(
                    "Not authorized to generate this template for that entity.",
                    {"action": SCHEDULE_MANAGE_ACTION, "resource": TEMPLATE_RESOURCE},
                )
            return candidate

        if allowed is not None and len(allowed) == 1:
            return str(next(iter(allowed)))

        raise DomainError(
            "Scheduled generation cannot resolve a unique entity.",
            "TEMPLATE_SCHEDULE_ENTITY_UNRESOLVED",
            {"template_id": str(template_id)},
        )

    # -- bookkeeping ----------------------------------------------------------

    def _advance(
        self,
        plan: _RunPlan,
        window: datetime,
        outcome: str,
        correlation: str,
        record_last_run: bool,
    ) -> None:
        """Stamp one execution onto the schedule in its own short transaction.

        Failures are logged, never raised: once the artifact committed, a lost bookkeeping
        write must not surface as a failed run. The next poll re-derives the same
        idempotency key, replays the stored outcome and re-applies the stamp, which is what
        makes the gap self-healing rather than corrupting.
        """
        try:
            with self._tx() as uow:
                template = uow.templates.get(plan.template_id)
                if template is None:
                    return
                enabled = bool(getattr(getattr(template, "schedule", None), "enabled", False))
                next_run = self._next_run(datetime.now(_UTC), template.cron_fields())
                template.record_run(outcome, window, next_run_at_utc=next_run)
                # No cron here: operational bookkeeping never rewrites configuration.
                uow.templates.set_schedule(
                    plan.template_id,
                    None,
                    enabled,
                    last_run_at=window if record_last_run else None,
                    next_run_at=next_run,
                )
                uow.commit()
        except Exception:
            logger.error(
                "schedule bookkeeping failed",
                extra={
                    "correlation_id": correlation,
                    "template_id": plan.template_id,
                    "execution_window": window.isoformat(),
                    "outcome": outcome,
                },
                exc_info=True,
            )

    # -- guards ---------------------------------------------------------------

    def _assert_template_in_scope(self, actor_user: Any, template: ReportTemplate) -> None:
        """Deny an out-of-jurisdiction template exactly as a missing scope would."""
        user_jurisdiction = getattr(actor_user, "jurisdiction", None)
        template_jurisdiction = getattr(template, "jurisdiction", None) or getattr(
            getattr(template, "schedule", None), "jurisdiction", None
        )
        if (
            isinstance(user_jurisdiction, str)
            and user_jurisdiction.strip()
            and isinstance(template_jurisdiction, str)
            and template_jurisdiction.strip()
            and user_jurisdiction.strip().casefold()
            != template_jurisdiction.strip().casefold()
        ):
            raise self._denied()

    @staticmethod
    def _denied() -> InsufficientPermissionError:
        """One indistinguishable denial for missing scope, unknown actor, foreign template."""
        return InsufficientPermissionError(
            "Not authorized to modify template schedules.",
            {"action": SCHEDULE_MANAGE_ACTION, "resource": TEMPLATE_RESOURCE},
        )

    @staticmethod
    def _canonical_cron(cron: str | None, enabled: bool) -> str | None:
        """Return the canonical 5-field expression, refusing anything the timer misfires on.

        Parsing goes through the aggregate's own grammar — the parser the scheduler also
        consumes via ``matches_window`` — so configuration and timer cannot disagree about
        when a template fires. Aliases, seconds fields, shell metacharacters and non-ASCII
        text are refused there; only whitespace canonicalization is added here, so the
        stored and audited form is exact.
        """
        if not enabled:
            return None
        if type(cron) is not str or not cron.strip():
            raise DomainError(
                "A cron expression is required to enable a schedule.",
                "INVALID_CRON_EXPRESSION",
                {"field": "cron", "reason": "missing"},
            )
        canonical = " ".join(cron.strip().split())
        ScheduleConfig(
            cron=canonical,
            enabled=True,
            jurisdiction=None,
            timezone="UTC",
            last_run_at_utc=None,
            next_run_at_utc=None,
            last_outcome="idle",
        )
        return canonical

    def _next_run(self, moment: datetime, fields: tuple[CronField, ...]) -> datetime | None:
        """Next firing strictly after ``moment``, or ``None`` within the horizon.

        Searched analytically against the parsed fields rather than by walking minutes: a
        monthly expression sits ~525 960 minutes ahead, which a per-minute scan would not
        survive in a request path (CWE-400).
        """
        return _next_run_after(moment, fields)

    @staticmethod
    def _assert_frequency(fields: tuple[CronField, ...]) -> None:
        """Refuse a cadence that would starve the generation worker pool (CWE-770)."""
        interval = _minimum_interval(fields)
        if interval is not None and interval < _MIN_INTERVAL_SECONDS:
            raise DomainError(
                "Cron expression fires too frequently for a report template.",
                "INVALID_CRON_EXPRESSION",
                {
                    "field": "cron",
                    "reason": "interval_too_frequent",
                    "min_interval_seconds": int(_MIN_INTERVAL_SECONDS),
                },
            )

    # -- helpers --------------------------------------------------------------

    def _tx(self) -> AbstractContextManager[Any]:
        """One short transaction: a fresh unit of work from a factory, else the injected one."""
        return self._uow_factory() if self._uow_factory is not None else self._uow

    @staticmethod
    def _uow_users(uow: Any) -> Any:
        """The user repository, or a null object when the bound unit of work has none."""
        return getattr(uow, "users", None) or _NoUsers()

    @staticmethod
    def _as_utc_window(value: datetime) -> datetime:
        """Normalize a scheduled instant to UTC at cron-minute resolution.

        Slot truncation is what keeps a crash-retry inside one window on a single
        idempotency key; a second-resolution key would produce a second artifact.
        """
        if (
            type(value) is not datetime
            or value.tzinfo is None
            or value.tzinfo.utcoffset(value) is None
        ):
            raise InvalidDateRangeError(
                "Execution window must be a timezone-aware datetime.",
                {"field": "execution_window", "reason": "naive_datetime"},
            )
        return value.astimezone(_UTC).replace(second=0, microsecond=0)

    def _notify(self, event: TemplateScheduleMissedRun, owner_id: str | None) -> None:
        """Announce a failed or missed window post-commit; delivery is best-effort."""
        recipients = (owner_id,) if owner_id else ()
        try:
            self._notifier.emit(event, recipients)
        except Exception:
            # The audit row is committed and durable; a broken transport must not turn an
            # observable miss into an exception inside the scheduler loop.
            logger.warning(
                "schedule notification delivery failed",
                extra={
                    "template_id": event.template_id,
                    "event_id": event.event_id,
                    "correlation_id": event.correlation_id,
                },
                exc_info=True,
            )

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

def template_schedule_key(template_id: str) -> str:
    """Configuration-record key carrying one template's schedule audit entry."""
    return f"template.schedule:{str(template_id)[:110]}"

def _matching_values(field: CronField | None, low: int, high: int) -> list[int]:
    """Sorted in-range values a cron field admits, or every value when the field is absent."""
    if field is None:
        return list(range(low, high + 1))
    return [value for value in range(low, high + 1) if field.matches(value)]

def _next_run_after(moment: datetime, fields: tuple[CronField, ...]) -> datetime | None:
    """First instant matching ``fields`` strictly after ``moment``, as UTC.

    Day-of-week uses Mon=0, the aggregate's own convention rather than the cron/Sun=0
    dialect, so this agrees with ``ReportTemplate.matches_window``.
    """
    if not fields:
        return None
    padded = tuple(fields) + (None,) * max(0, 5 - len(fields))
    minute_field, hour_field, dom_field, month_field, dow_field = padded[:5]
    anchor = moment.astimezone(_UTC)
    for offset in range(_MAX_LOOKAHEAD_DAYS):
        day = (anchor + timedelta(days=offset)).date()
        if dom_field is not None and not dom_field.matches(day.day):
            continue
        if month_field is not None and not month_field.matches(day.month):
            continue
        if dow_field is not None and not dow_field.matches(day.weekday()):
            continue
        for hour in _matching_values(hour_field, 0, 23):
            for minute in _matching_values(minute_field, 0, 59):
                candidate = datetime.combine(day, time(hour, minute), tzinfo=_UTC)
                if candidate > anchor:
                    return candidate
    return None

def _minimum_interval(fields: tuple[CronField, ...]) -> float | None:
    """Smallest gap among the first firings, or ``None`` when the pattern never fires."""
    previous = _next_run_after(datetime.now(_UTC), fields)
    if previous is None:
        return None
    smallest: float | None = None
    for _ in range(_INTERVAL_SAMPLE):
        following = _next_run_after(previous, fields)
        if following is None:
            break
        gap = (following - previous).total_seconds()
        smallest = gap if smallest is None else min(smallest, gap)
        previous = following
    return smallest

def _prior_period(window: datetime) -> DateRange:
    """Default period logic: the calendar month immediately preceding the window.

    Inclusive day bounds, matching ``DateRange`` semantics; a window dated the 1st still
    reports the month before it, never a zero-length period.
    """
    end: date = window.date().replace(day=1) - timedelta(days=1)
    return DateRange(start=end.replace(day=1), end=end)
