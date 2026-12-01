"""APScheduler-backed per-template trigger — the timer, not the scheduler's policy.

Frameworks/Drivers layer, running only inside the worker/scheduler deployable
(``app.workers.runner``; §11 keeps it out of the horizontally-scaled API tier, where a
per-window trigger would fire once per replica). This module owns *when* a template is
invoked and *how often* it may be invoked concurrently. Every business decision —
parameter derivation, idempotency-key derivation, artifact persistence, audit, the
``TemplateScheduleMissedRun`` notification and the authorization of the synthetic scheduler
principal — lives in ``ScheduleReportUseCase`` (``run_due`` / ``record_miss``), which keeps
the domain free of timers and makes scheduling testable without a clock.

Source of truth is the database, not this process: ``last_run_at``/``next_run_at`` live on
the ``ReportTemplate.ScheduleConfig`` aggregate and are written only through the use case.
The in-memory APScheduler job list is a disposable projection — ``sync_jobs`` re-derives it
from the declared template state, so the process can be killed and restarted at any moment
without losing schedule state, and the runner can re-invoke the reconcile after every
template edit (templates change by supersession, so a job id can point at a version that is
no longer runnable).

Three independent layers guard the same window, and only the last one is authoritative: the
lease avoids *wasted* work, ``max_instances=1`` plus the aggregate's ``last_run_at`` avoid
*overlapping* work, and the derived idempotency key (template id, version, window) is what
makes a duplicated fire harmless. Nothing here reads or writes a uniqueness table: a double
delivery is answered by the same ``run_due`` call, which is the point of deriving the window
from the *schedule* rather than from ``clock()`` at execution time — a retry or a
split-brain replay then recomputes the identical key instead of a second one.

Two limitations are deliberate, given the resolved minimal scope (open conflict #3):

* Leader loss is detected by narrowing the check-to-use window to a single lease probe
  immediately before dispatch, not by a fencing token on the write path. Making the race
  linearizable needs a monotonic token carried into the persistence layer, which is outside
  this change; the derived key remains the control.
* APScheduler is asked for the *cadence* only. Windows come from the aggregate's own parsed
  cron fields, so the trigger is built from those fields rather than from
  ``CronTrigger.from_crontab(raw_string)``: the aggregate's day-of-week is Mon=0 (matching
  ``datetime.weekday()``) while crontab's dialect is Sun=0, and a Sunday/Monday mismatch
  between the timer and the configuration gate would produce a window the template's own
  ``matches_window`` predicate rejects. Cron strings are still allowlist-checked here, as
  defence in depth behind the authoritative gate in ``ScheduleReportUseCase.attach``.
"""

from __future__ import annotations

import os
import random
import re
import socket
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, time as datetime_time, timedelta, timezone
from inspect import signature
from typing import Any, Final, Protocol, runtime_checkable

from apscheduler.jobstores.base import JobLookupError
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from app.application.ports.unit_of_work import UnitOfWork
from app.application.use_cases.schedule_report import ScheduleReportUseCase
from app.config import Settings
from app.infrastructure.observability.logging import get_logger, log_duration

__all__ = ["DistributedLease", "TemplateScheduler", "execution_window_moment", "window_token"]

_UTC: Final[timezone] = timezone.utc

SCHEDULER_LEASE_KEY: Final[str] = "scheduler:lease"
SCHEDULER_JOB_PREFIX: Final[str] = "tpl:"

# Lease lifetime and probe cadence. The TTL is what a dead holder's standby waits on, so it
# bounds delayed generation — never correctness, which the idempotency key owns.
_LEASE_TTL_SECONDS: Final[int] = 30
_LEASE_RENEW_SECONDS: Final[int] = 10
_RELOAD_SECONDS: Final[int] = 60

# Settings declares no SCHEDULER_* fields yet, so every knob below is read defensively (the
# precedent set by ``logging._resolve_logging_config``): an absent attribute resolves to the
# safe default instead of raising at worker boot.
_MAX_WORKERS_ATTR: Final[str] = "SCHEDULER_MAX_WORKERS"
_MISFIRE_GRACE_ATTR: Final[str] = "SCHEDULER_MISFIRE_GRACE_S"
_CLOCK_SKEW_ATTR: Final[str] = "SCHEDULER_MAX_CLOCK_SKEW_S"
_ACTIVE_JOBS_ATTR: Final[str] = "SCHEDULER_MAX_ACTIVE_JOBS"
_ENABLED_ATTR: Final[str] = "SCHEDULER_ENABLED"
_DEFAULT_MAX_WORKERS: Final[int] = 4
_DEFAULT_MISFIRE_GRACE_S: Final[int] = 300
_DEFAULT_CLOCK_SKEW_S: Final[int] = 300
_DEFAULT_MAX_ACTIVE_JOBS: Final[int] = 100
_CAPACITY_SLACK: Final[int] = 2

# Dispatch-level retries only (delivery attempts of one fire). Source-level retry and the
# circuit breaker belong to the data-access port, deeper in the stack (§3.4).
_DISPATCH_MAX_RETRIES: Final[int] = 3
_RETRY_BASE_SECONDS: Final[float] = 1.0
_RETRY_MAX_SECONDS: Final[float] = 8.0
_RETRY_JITTER_RATIO: Final[float] = 0.2

# Escalation is a log-level signal, never an auto-disable: §4.5 requires a failure to be
# visible without silently disarming an admin-owned schedule.
_FAILURE_ESCALATION: Final[int] = 5

# Same horizon the aggregate's parser uses: past it an expression is never-firing rather
# than searched forever (CWE-400).
_MAX_LOOKAHEAD_DAYS: Final[int] = 366
_MISS_HISTORY: Final[int] = 8
_TEMPLATE_PAGE_LIMIT: Final[int] = 200
_WINDOW_FORMAT: Final[str] = "%Y%m%d%H"
_WINDOW_LENGTH: Final[int] = 10
_WEEKDAY_NAMES: Final[tuple[str, ...]] = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

# Defence in depth (§5.3 allowlist-not-blocklist): the raw cron string is never a shell
# argument, never SQL and never format-string material — it is only an opaque identifier kept
# for logging. Anything outside the cron alphabet is refused here even though the aggregate's
# grammar is the authoritative gate.
_CRON_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[0-9*,\-/ ]+")
_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_CRON_FIELD_COUNT: Final[int] = 5
_CRON_MAX_LEN: Final[int] = 512

_DISPATCH_FAILED_CODE: Final[str] = "SCHEDULE_DISPATCH_FAILED"

# Exception classification is duck-typed because ``app.domain.errors`` sits outside this
# module's import contract: the layer marker is read from the MRO (infrastructure faults are
# retried, domain ones never are — §3.4), with an explicit boolean ``retryable`` attribute
# taking precedence whenever the raised exception carries one.
_INFRASTRUCTURE_MARKER: Final[str] = "InfrastructureError"
_DOMAIN_MARKERS: Final[frozenset[str]] = frozenset({"DomainError", "DomainException"})
_RETRIABLE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "SourceUnavailableError",
        "DatabaseConnectionError",
        "ExternalServiceTimeoutError",
        "PDFServiceUnavailableError",
    }
)
_NON_RETRIABLE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "InvalidDateRangeError",
        "InsufficientPermissionError",
        "ConcurrentGenerationConflictError",
        "EmptyResultError",
        "PrecisionOverflowError",
        "TemplateValidationError",
    }
)


@runtime_checkable
class DistributedLease(Protocol):
    """Single-instance guard port: acquire/renew/release one holder-named lease.

    Adapters (Redis ``SET NX PX``, or a ``scheduler_leases`` row plus an advisory lock) must
    make ``release`` compare-and-delete on ``holder_id``, so a stopped holder can never drop
    the lease a promoted standby already owns. Correctness never depends on this port: it
    exists to avoid wasted generation work and duplicated audit noise.
    """

    def acquire(self, key: str, holder_id: str, ttl_seconds: int) -> bool: ...

    def renew(self, key: str, holder_id: str, ttl_seconds: int) -> bool: ...

    def release(self, key: str, holder_id: str) -> None: ...


@dataclass(slots=True)
class _ScheduleEntry:
    """One scheduled template as the timer projects it: identifiers and windows only.

    No parameter values, no entity names and no financial figures — this projection sits next
    to the job store, which is log- and core-dump-adjacent state (CWE-532).
    """

    template_id: str
    fields: tuple[Any, ...]
    tracked_from: datetime
    next_window: datetime | None = None
    last_run_at: datetime | None = None
    consecutive_failures: int = 0
    firing: bool = False
    handled_windows: list[datetime] = field(default_factory=list)


class TemplateScheduler:
    """Cron-equivalent trigger per template, firing the human generation path."""

    def __init__(
        self,
        schedule_use_case: ScheduleReportUseCase,
        uow_factory: Callable[[], UnitOfWork],
        settings: Settings,
        *,
        scheduler: Any | None = None,
        lease: DistributedLease | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(_UTC),
        sleeper: Callable[[float], None] = time.sleep,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Wire the trigger to its use case, configuration and optional lease and clock.

        ``scheduler`` accepts a test double so no test imports APScheduler or advances a real
        clock; ``lease=None`` means single-process operation, which is the default the worker
        runner wires for a single scheduler replica. ``clock`` and ``sleeper`` exist so
        leadership, clock skew and backoff can be driven deterministically without sleeps.
        """
        self._use_case = schedule_use_case
        self._uow_factory = uow_factory
        self._settings = settings
        self._lease = lease
        self._clock = clock
        self._sleep = sleeper
        self._stop = stop_event or threading.Event()
        self._log = get_logger(__name__)

        self._max_workers = self._knob(_MAX_WORKERS_ATTR, _DEFAULT_MAX_WORKERS, minimum=1)
        self._misfire_grace_s = self._knob(_MISFIRE_GRACE_ATTR, _DEFAULT_MISFIRE_GRACE_S, minimum=0)
        self._max_clock_skew_s = self._knob(_CLOCK_SKEW_ATTR, _DEFAULT_CLOCK_SKEW_S, minimum=0)
        self._max_active_jobs = self._knob(_ACTIVE_JOBS_ATTR, _DEFAULT_MAX_ACTIVE_JOBS, minimum=1)
        self._drain_seconds = int(getattr(settings, "GRACEFUL_SHUTDOWN_SECONDS", 30) or 30)

        # Month-end templates all landing on one minute (§6.3 peak) must queue inside this
        # process rather than fan out into the connection pool, which the API tier shares —
        # starving it would breach the synchronous SLA (CWE-400/770).
        self._capacity = threading.BoundedSemaphore(self._max_workers + _CAPACITY_SLACK)

        self._scheduler = scheduler if scheduler is not None else BackgroundScheduler(
            job_defaults={
                # coalesce + max_instances=1 is what makes a backed-up host fire once per
                # window instead of once per missed tick — the classic cron herd.
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": self._misfire_grace_s,
            },
            daemon=True,
        )

        self._entries: dict[str, _ScheduleEntry] = {}
        self._known_job_ids: set[str] = set()
        self._lock = threading.RLock()
        self._leader = False
        self._activated = False
        self._holder_id = self._new_holder_id()
        self._next_reload_at = 0.0

    # -- lifecycle ------------------------------------------------------------

    def start(self) -> None:
        """Take the lease and arm the trigger; a non-leader stays in standby."""
        if not bool(getattr(self._settings, _ENABLED_ATTR, True)):
            self._log.info("scheduler_disabled")
            return
        if self._leader and self._activated:
            return
        if not self._acquire_lease():
            self._log.info("scheduler.standby", holder_id=self._holder_id)
            return
        self._activate()

    def stop(self, wait: bool = True) -> None:
        """Drain in-flight fires, then release the lease.

        ``wait=True`` lets an uncommitted generation finish rather than be cut off
        mid-transaction; ``wait=False`` is the shutdown-timeout path and returns at once.
        """
        if self._activated:
            try:
                self._scheduler.shutdown(wait=wait)
            except Exception:  # noqa: BLE001 - teardown must still reach the lease release
                self._log.warning("scheduler_shutdown_failed")
            self._activated = False
        if self._leader and self._lease is not None:
            # Renew immediately before releasing: the lease must never expire in the gap
            # between "I am stopping" and "the lease is free".
            self._renew_lease()
            try:
                self._lease.release(SCHEDULER_LEASE_KEY, self._holder_id)
            except Exception:  # noqa: BLE001 - TTL expiry is the fallback path
                self._log.warning("scheduler_lease_release_failed")
        self._leader = False
        self._log.info("scheduler_stopped", waited=wait, drain_seconds=self._drain_seconds)

    def run_forever(self) -> None:
        """Worker-facing loop: hold or contest the lease, reconcile, sweep.

        Contract of ``app.workers.runner``: every loop lives inside the component that
        started it, and returns once ``stop_event`` is set.
        """
        self.start()
        while not self._stop.wait(_LEASE_RENEW_SECONDS):
            if self._leader:
                self._guard_leadership()
            else:
                self._promote_if_free()
            self._reload_if_due()
        self.stop(wait=True)

    @property
    def is_leader(self) -> bool:
        """Whether this process may fire; a process with no lease port is always leader."""
        return self._lease is None or self._leader

    # -- declared-state reconciliation ----------------------------------------

    def sync_jobs(self, templates: list) -> int:
        """Converge the job list on the enabled, runnable templates and return their count.

        Declarative and idempotent: repeated calls over the same input produce the same
        job-id set, and a template that is inactive, superseded or disabled loses its job.
        Reads nothing and writes nothing — schedule state is persisted by the use case.
        """
        now = self._clock()
        desired: dict[str, _ScheduleEntry] = {}
        skipped = 0

        for template in templates or []:
            template_id = self._template_id(template)
            if template_id is None or self._is_disabled(template):
                continue
            if len(desired) >= self._max_active_jobs:
                skipped += 1
                self._log.warning("scheduler.job_cap_exceeded", template_id=template_id)
                continue
            if not self._cron_allowed(self._cron_of(template)):
                # Never fired, never written: an unparseable expression is refused at the
                # write gate too, so this is the read-side second line (§5.3).
                self._log.error(
                    "scheduler.job_rejected",
                    template_id=template_id,
                    error_code="INVALID_CRON_EXPRESSION",
                )
                continue
            try:
                fields = tuple(template.cron_fields())
                if not fields:
                    raise ValueError("template exposes no cron fields")
                trigger = self._build_trigger(fields)
            except Exception:  # noqa: BLE001 - cron dialect detail stays in the log line
                self._log.error(
                    "scheduler.job_rejected",
                    template_id=template_id,
                    error_code="INVALID_CRON_EXPRESSION",
                )
                continue

            with self._lock:
                # The entry survives a reconcile so its handled-window history and failure
                # count are not reset by a template edit; only a first sighting is new.
                entry = self._entries.get(template_id) or _ScheduleEntry(
                    template_id=template_id, fields=fields, tracked_from=now
                )
                entry.fields = fields
                entry.last_run_at = self._last_run_of(template)
                if entry.next_window is None or entry.next_window <= now:
                    entry.next_window = _next_matching(now, fields)
                desired[template_id] = entry
                self._entries[template_id] = entry

            try:
                self._scheduler.add_job(
                    func=self._job_entry,
                    args=(template_id,),
                    trigger=trigger,
                    id=f"{SCHEDULER_JOB_PREFIX}{template_id}",
                    replace_existing=True,
                    coalesce=True,
                    max_instances=1,
                    misfire_grace_time=self._misfire_grace_s,
                )
            except Exception:  # noqa: BLE001 - a rejected job must not abort the reconcile
                self._log.error(
                    "scheduler.job_rejected",
                    template_id=template_id,
                    error_code="SCHEDULER_JOB_ADD_FAILED",
                )
                desired.pop(template_id, None)
                continue

            self._log.info(
                "scheduler.job_added",
                template_id=template_id,
                next_run_at=None
                if entry.next_window is None
                else entry.next_window.isoformat(),
            )

        self._remove_stale_jobs(set(desired))
        with self._lock:
            self._entries = desired
        if skipped:
            self._log.warning("scheduler.job_cap_reached", max_active_jobs=self._max_active_jobs)
        return len(desired)

    def reload(self) -> int:
        """Read the declared schedule state through one unit of work and reconcile."""
        with self._uow_factory() as uow:
            templates = self._load_templates(uow)
        return self.sync_jobs(templates)

    def tick(self) -> None:
        """Synchronous due sweep — the deterministic test seam over ``_fire``.

        Runs the same missed-run sweep and the same window resolution the timer uses, then
        dispatches through ``_fire``; it holds no scheduling logic of its own, so a green
        ``tick()`` drives exactly the production code path.
        """
        now = self._clock()
        self._sweep_missed_runs(now)
        for template_id, entry in self._snapshot():
            moment = self._resolve_window(entry, now)
            if moment is not None:
                self._fire(template_id, window_token(moment))

    # -- firing ---------------------------------------------------------------

    def _job_entry(self, template_id: str) -> None:
        """APScheduler entry point: resolve the schedule-derived window, then fire."""
        with self._lock:
            entry = self._entries.get(template_id)
        if entry is None:
            return
        moment = self._resolve_window(entry, self._clock())
        if moment is None:
            # No schedule-derived instant for this fire: firing would have to invent a
            # window, which is exactly how a retry ends up with a second idempotency key.
            self._log.warning("scheduler.window_unresolved", template_id=template_id)
            return
        self._fire(template_id, window_token(moment))

    def _fire(self, template_id: str, execution_window: str) -> None:
        """Dispatch one window through ``run_due`` with bounded, classified retries."""
        with self._lock:
            entry = self._entries.get(template_id)
        if entry is None:
            return

        moment = execution_window_moment(execution_window)
        if moment is None:
            self._log.error(
                "scheduler.fire_rejected",
                template_id=template_id,
                execution_window=str(execution_window)[:16],
                error_code="TEMPLATE_WINDOW_INVALID",
            )
            return

        if self._is_handled(entry, moment):
            # One outcome per window: coalesce/max_instances bound the APScheduler path, and
            # this bounds the sweep path, so a repeat tick cannot queue a second generation.
            self._log.info(
                "scheduler.window_already_handled",
                template_id=template_id,
                execution_window=execution_window,
            )
            return

        # Non-blocking by design: an unavailable slot defers this window to the next sweep
        # rather than parking a scheduler thread (CWE-400).
        if not self._capacity.acquire(blocking=False):
            self._log.warning(
                "scheduler.backpressure_drop",
                template_id=template_id,
                execution_window=execution_window,
            )
            return

        try:
            with self._lock:
                if entry.firing:
                    self._log.info(
                        "scheduler.overlap_skipped",
                        template_id=template_id,
                        execution_window=execution_window,
                    )
                    return
                entry.firing = True
            try:
                if not self._holds_lease():
                    self._log.warning(
                        "scheduler.dispatch_skipped_not_leader", template_id=template_id
                    )
                    return
                # A drifted clock would key a different window than the one scheduled;
                # declaring a miss is safer than generating the wrong period (CWE-682).
                skew_seconds = abs((self._clock() - moment).total_seconds())
                if skew_seconds > self._max_clock_skew_s:
                    self._log.error(
                        "scheduler.clock_skew_detected",
                        template_id=template_id,
                        execution_window=execution_window,
                        skew_seconds=int(skew_seconds),
                        error_code="SCHEDULER_CLOCK_SKEW",
                    )
                    self._record_miss(entry, moment)
                    return
                self._attempt_dispatch(entry, moment, execution_window)
            finally:
                with self._lock:
                    entry.firing = False
        finally:
            self._capacity.release()

    def _attempt_dispatch(
        self, entry: _ScheduleEntry, moment: datetime, execution_window: str
    ) -> None:
        """One fire, retried with exponential backoff for transient infrastructure only."""
        correlation_id = uuid.uuid4().hex
        attempt = 0
        failure: BaseException | None = None

        while True:
            failure = None
            try:
                with log_duration(
                    self._log,
                    "scheduler.fire",
                    template_id=entry.template_id,
                    execution_window=execution_window,
                    correlation_id=correlation_id,
                ):
                    self._dispatch("run_due", correlation_id, entry.template_id, moment)
                break
            except BaseException as exc:  # noqa: BLE001 - a failed fire must stay observable
                failure = exc
                if not self._retryable(exc) or attempt >= _DISPATCH_MAX_RETRIES:
                    break
                attempt += 1
                self._log.warning(
                    "scheduler.fire_retry",
                    template_id=entry.template_id,
                    execution_window=execution_window,
                    attempt=attempt,
                    error_code=self._error_code(exc),
                    error_type=type(exc).__name__,
                    correlation_id=correlation_id,
                )
                self._sleep(self._backoff_seconds(attempt))
                # The last check before the retry dispatch (CWE-367): nothing sleeps or
                # yields between here and ``run_due``.
                if not self._holds_lease():
                    break

        if failure is None:
            entry.consecutive_failures = 0
            self._mark_handled(entry, moment)
            return

        entry.consecutive_failures += 1
        # Exception class and error code only, never a repr or traceback: an upstream driver
        # message can carry endpoint URLs and captured headers (CWE-532/209).
        self._log.error(
            "scheduler.fire_failed",
            template_id=entry.template_id,
            execution_window=execution_window,
            error_code=self._error_code(failure),
            error_type=type(failure).__name__,
            retries=attempt,
            correlation_id=correlation_id,
        )
        if entry.consecutive_failures >= _FAILURE_ESCALATION:
            self._log.error(
                "scheduler.repeated_failures",
                template_id=entry.template_id,
                consecutive_failures=entry.consecutive_failures,
                error_code="SCHEDULER_REPEATED_FAILURES",
            )
        self._record_miss(entry, moment)

    def _record_miss(self, entry: _ScheduleEntry, moment: datetime) -> None:
        """Report one window as missed — at most once per window, via the use case."""
        if self._is_handled(entry, moment):
            return
        self._mark_handled(entry, moment)
        self._log.warning(
            "scheduler.missed_run",
            template_id=entry.template_id,
            execution_window=window_token(moment),
        )
        try:
            self._dispatch(
                "record_miss", uuid.uuid4().hex, entry.template_id, self._minute(moment)
            )
        except Exception:  # noqa: BLE001 - visibility must not raise inside the loop
            self._log.error(
                "scheduler.missed_run_record_failed",
                template_id=entry.template_id,
                execution_window=window_token(moment),
                error_code=_DISPATCH_FAILED_CODE,
            )

    # -- missed-run sweep -----------------------------------------------------

    def _sweep_missed_runs(self, now: datetime) -> None:
        """Declare windows older than the misfire grace as missed.

        A window inside the grace period is merely *late* — the trigger will still fire it,
        and reporting it here would double-count one run. Beyond the grace the trigger drops
        it, so this sweep is what turns a silent gap into a notification. Only the most
        recent overdue window is reported per sweep: an outage that swallowed five windows
        pages once, not five times.
        """
        boundary = now - timedelta(seconds=self._misfire_grace_s)
        for _template_id, entry in self._snapshot():
            overdue = _previous_matching(boundary, entry.fields)
            if overdue is None:
                continue
            with self._lock:
                last_run = entry.last_run_at
                tracked_from = entry.tracked_from
            # A template armed yesterday has no missed history from last month; the
            # scheduler's own start time is the earliest window it may blame itself for.
            if overdue < tracked_from:
                continue
            if last_run is not None and last_run >= overdue:
                continue
            self._record_miss(entry, overdue)

    # -- window resolution ----------------------------------------------------

    def _resolve_window(self, entry: _ScheduleEntry, now: datetime) -> datetime | None:
        """The window to fire for ``now``, advancing the projection for the following one.

        The value is always an instant the *schedule* admits (a minute matching the
        template's own cron fields), never ``now`` itself: two deliveries of one logical run
        therefore recompute the same idempotency key.
        """
        with self._lock:
            candidate = entry.next_window
            if candidate is None or candidate > now:
                candidate = _previous_matching(now, entry.fields)
            if candidate is None:
                return None
            entry.next_window = _next_matching(candidate, entry.fields)
            return candidate

    def _snapshot(self) -> list[tuple[str, _ScheduleEntry]]:
        """Copy of the current projection, so iteration never holds the lock."""
        with self._lock:
            return list(self._entries.items())

    @staticmethod
    def _minute(moment: datetime) -> datetime:
        """Minute-truncated aware UTC instant — the resolution the key is derived at."""
        return moment.astimezone(_UTC).replace(second=0, microsecond=0)

    def _is_handled(self, entry: _ScheduleEntry, moment: datetime) -> bool:
        target = self._minute(moment)
        with self._lock:
            return any(handled == target for handled in entry.handled_windows)

    def _mark_handled(self, entry: _ScheduleEntry, moment: datetime) -> None:
        # One entry per window is what keeps a miss (or a success) from being reported twice
        # when the sweep, the retry loop and the next reconcile all see the same window.
        target = self._minute(moment)
        with self._lock:
            if any(handled == target for handled in entry.handled_windows):
                return
            entry.handled_windows.append(target)
            del entry.handled_windows[:-_MISS_HISTORY]

    # -- reconciliation helpers ---------------------------------------------

    def _remove_stale_jobs(self, desired_ids: set[str]) -> None:
        """Drop jobs for templates that were disabled, deleted or superseded."""
        wanted = {f"{SCHEDULER_JOB_PREFIX}{template_id}" for template_id in desired_ids}
        stale = self._known_job_ids | {
            job_id
            for job_id in self._live_job_ids()
            if job_id.startswith(SCHEDULER_JOB_PREFIX)
        }
        for job_id in sorted(stale - wanted):
            try:
                self._scheduler.remove_job(job_id)
            except JobLookupError:
                pass
            except Exception:  # noqa: BLE001 - a still-executing job defers its removal
                # APScheduler warns and removes on completion; the next reconcile converges.
                self._log.warning("scheduler.job_remove_deferred", job_id=job_id)
                continue
            self._log.info("scheduler.job_removed", job_id=job_id)
        with self._lock:
            self._known_job_ids = wanted

    def _live_job_ids(self) -> set[str]:
        try:
            return {str(job.id) for job in self._scheduler.get_jobs()}
        except Exception:  # noqa: BLE001 - a stopped scheduler exposes no job store yet
            return set()

    def _load_templates(self, uow: UnitOfWork) -> list:
        """Fetch candidate templates in one read — never one query per template.

        The port's exact listing method is not fixed by this module's contract, so the first
        available one is used; every result is filtered to the runnable set by ``sync_jobs``.
        """
        repository = uow.templates
        for name in ("list_enabled_with_schedule", "list_scheduled", "list_active", "list_all"):
            method = getattr(repository, name, None)
            if callable(method):
                return list(method() or [])
        listing = getattr(repository, "list_page", None)
        if callable(listing):
            page = listing(cursor=None, limit=_TEMPLATE_PAGE_LIMIT)
            return list(getattr(page, "items", None) or [])
        self._log.error(
            "scheduler_template_source_missing", error_code="SCHEDULER_TEMPLATE_SOURCE_MISSING"
        )
        return []

    @staticmethod
    def _template_id(template: Any) -> str | None:
        raw = getattr(template, "template_id", None)
        if type(raw) is not str or not raw.strip():
            return None
        return raw.strip()

    @staticmethod
    def _is_disabled(template: Any) -> bool:
        """A superseded or inactive version must never hold a job (§9 change control)."""
        if not bool(getattr(template, "active", False)):
            return True
        if getattr(template, "superseded_by", None) is not None:
            return True
        return not bool(getattr(getattr(template, "schedule", None), "enabled", False))

    @staticmethod
    def _cron_of(template: Any) -> Any:
        return getattr(getattr(template, "schedule", None), "cron", None)

    @staticmethod
    def _last_run_of(template: Any) -> datetime | None:
        value = getattr(getattr(template, "schedule", None), "last_run_at_utc", None)
        if type(value) is datetime and value.tzinfo is not None:
            return value.astimezone(_UTC)
        return None

    @staticmethod
    def _cron_allowed(cron: Any) -> bool:
        """Accept only the cron alphabet, exactly five fields, bounded length."""
        if type(cron) is not str or not cron.strip() or len(cron) > _CRON_MAX_LEN:
            return False
        if _CONTROL_CHARS_RE.search(cron) is not None:
            return False
        tokens = cron.split()
        if len(tokens) != _CRON_FIELD_COUNT:
            return False
        return all(_CRON_TOKEN_RE.fullmatch(token) is not None for token in tokens)

    @staticmethod
    def _build_trigger(fields: tuple[Any, ...]) -> CronTrigger:
        """Build the cadence trigger from the aggregate's own parsed fields.

        Day-of-week is rendered as weekday *names* because the aggregate counts Mon=0 while
        crontab counts Sun=0; passing those numbers through would silently shift the fire day.
        """
        minute, hour, day_of_month, month, day_of_week = _pad_fields(fields)
        return CronTrigger(
            minute=_field_expression(minute),
            hour=_field_expression(hour),
            day=_field_expression(day_of_month),
            month=_field_expression(month),
            day_of_week=_weekday_expression(day_of_week),
            timezone=_UTC,
        )

    # -- leadership -----------------------------------------------------------

    def _acquire_lease(self) -> bool:
        if self._lease is None:
            self._leader = True
            # A horizontally-scaled scheduler service without a lease would fire N times per
            # window; harmless for artifacts, wasteful and noisy for audit, so it is loud.
            self._log.warning(
                "scheduler.standby_guard",
                holder_id=self._holder_id,
                detail="no lease port: single scheduler replica assumed",
            )
            return True
        if self._leader:
            return True
        try:
            self._leader = bool(
                self._lease.acquire(SCHEDULER_LEASE_KEY, self._holder_id, _LEASE_TTL_SECONDS)
            )
        except Exception:  # noqa: BLE001 - lease store down: stay standby, never double-fire
            self._log.error("scheduler_lease_acquire_failed", holder_id=self._holder_id)
            self._leader = False
        return self._leader

    def _renew_lease(self) -> bool:
        if self._lease is None:
            return True
        try:
            return bool(
                self._lease.renew(SCHEDULER_LEASE_KEY, self._holder_id, _LEASE_TTL_SECONDS)
            )
        except Exception:  # noqa: BLE001 - treated as a lost lease
            return False

    def _guard_leadership(self) -> None:
        if self._lease is None:
            return
        if self._renew_lease():
            return
        self._log.error(
            "scheduler.lease_lost",
            holder_id=self._holder_id,
            in_flight=self._in_flight_count(),
            error_code="SCHEDULER_LEASE_LOST",
        )
        # In-flight fires are left alone: they either commit or are re-detected as a miss by
        # the promoted leader, and the derived key makes the overlap harmless.
        self._leader = False

    def _promote_if_free(self) -> None:
        if self._lease is None or self._leader:
            return
        if not self._acquire_lease():
            return
        self._log.info("scheduler.standby_promoted", holder_id=self._holder_id)
        self._activate()

    def _holds_lease(self) -> bool:
        if self._lease is None:
            return True
        holds = getattr(self._lease, "holds", None)
        if callable(holds):
            # A port that can answer "still mine?" without extending the TTL narrows the
            # check-to-use window further than the cached flag alone.
            try:
                return bool(holds(SCHEDULER_LEASE_KEY, self._holder_id))
            except Exception:  # noqa: BLE001 - an unreadable lease means not holding it
                return False
        return self._leader

    def _activate(self) -> None:
        self._log.info("scheduler.leader_acquired", holder_id=self._holder_id)
        try:
            self.reload()
        except Exception:  # noqa: BLE001 - retried by the periodic reconcile below
            self._log.error("scheduler_reload_failed", error_code="SCHEDULER_RELOAD_FAILED")
        if self._activated:
            return
        try:
            self._scheduler.start()
        except Exception:  # noqa: BLE001 - jobs stay pending and the reconcile re-arms them
            self._log.error("scheduler_start_failed", error_code="SCHEDULER_START_FAILED")
            return
        self._activated = True

    def _reload_if_due(self) -> None:
        now = time.monotonic()
        if now < self._next_reload_at:
            return
        self._next_reload_at = now + _RELOAD_SECONDS
        if not self._holds_lease():
            return
        try:
            self.reload()
        except Exception:  # noqa: BLE001 - a transient read failure retries next cycle
            self._log.warning("scheduler_reload_failed")
            return
        self._sweep_missed_runs(self._clock())

    def _in_flight_count(self) -> int:
        with self._lock:
            return sum(1 for entry in self._entries.values() if entry.firing)

    # -- dispatch helpers -----------------------------------------------------

    def _dispatch(self, name: str, correlation_id: str, *positional: Any) -> Any:
        """Call a use-case method positionally, binding correlation only if it accepts it."""
        method = getattr(self._use_case, name)
        try:
            parameters = signature(method).parameters
        except (TypeError, ValueError):
            parameters = {}
        # The correlation parameter belongs to the use case's own signature; binding it only
        # when present keeps this adapter to a two-argument call it can actually see.
        kwargs: dict[str, Any] = {}
        if "correlation_id" in parameters:
            kwargs["correlation_id"] = correlation_id
        return method(*positional, **kwargs)

    def _backoff_seconds(self, attempt: int) -> float:
        """Exponential backoff with jitter, capped: base 1 s, factor 2 (§3.4)."""
        raw = min(_RETRY_BASE_SECONDS * (2 ** (attempt - 1)), _RETRY_MAX_SECONDS)
        return raw + random.uniform(0.0, _RETRY_JITTER_RATIO * raw)

    @staticmethod
    def _retryable(exc: BaseException) -> bool:
        """Transient infrastructure faults only; validation/permission faults never (§3.4)."""
        flag = getattr(exc, "retryable", None)
        if isinstance(flag, bool):
            return flag
        names = {klass.__name__ for klass in type(exc).__mro__}
        if names & _NON_RETRIABLE_NAMES or names & _DOMAIN_MARKERS:
            return False
        if _INFRASTRUCTURE_MARKER in names or type(exc).__name__ in _RETRIABLE_NAMES:
            return True
        return isinstance(exc, (ConnectionError, TimeoutError))

    @staticmethod
    def _error_code(exc: BaseException) -> str:
        code = getattr(exc, "code", None)
        if type(code) is str and code.strip() and len(code) <= 64:
            return code.strip().upper()
        return _DISPATCH_FAILED_CODE

    def _knob(self, name: str, default: int, *, minimum: int) -> int:
        value = getattr(self._settings, name, None)
        if type(value) is not int or value < minimum:
            return default
        return value

    @staticmethod
    def _new_holder_id() -> str:
        """Opaque per-process identity: host, pid and a random suffix, never a user id."""
        try:
            host = socket.gethostname()[:40]
        except OSError:
            host = "unknown"
        return f"{host}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def window_token(moment: datetime) -> str:
    """Fixed-width UTC window bucket (``YYYYMMDDHH``) for a scheduled instant.

    Fixed-width and lexicographically sortable, and carrying no caller-supplied characters,
    which keeps it safe both as an idempotency-key component and as a log field.
    """
    if type(moment) is not datetime:
        return ""
    return moment.astimezone(_UTC).strftime(_WINDOW_FORMAT)


def execution_window_moment(execution_window: str) -> datetime | None:
    """Parse a window token back to the aware UTC instant it names, or ``None``."""
    if type(execution_window) is not str or len(execution_window) != _WINDOW_LENGTH:
        return None
    try:
        parsed = datetime.strptime(execution_window, _WINDOW_FORMAT)
    except ValueError:
        return None
    return parsed.replace(tzinfo=_UTC)


def _pad_fields(fields: tuple[Any, ...]) -> tuple[Any, ...]:
    return tuple(fields) + (None,) * max(0, _CRON_FIELD_COUNT - len(fields))


def _field_expression(cron_field: Any) -> str:
    """Render a parsed field as an explicit value list, or ``*`` when it matches all."""
    if cron_field is None:
        return "*"
    values = sorted(int(value) for value in cron_field.values)
    low, high = int(cron_field.min_value), int(cron_field.max_value)
    if len(values) >= high - low + 1:
        return "*"
    return ",".join(str(value) for value in values)


def _weekday_expression(cron_field: Any) -> str:
    """Day-of-week as names, so the aggregate's Mon=0 indices reach the right weekday."""
    if cron_field is None:
        return "*"
    names = [_WEEKDAY_NAMES[value] for value in sorted(int(value) for value in cron_field.values)]
    return "*" if len(names) >= 7 else ",".join(names)


def _matching_values(cron_field: Any, low: int, high: int) -> list[int]:
    if cron_field is None:
        return list(range(low, high + 1))
    return [value for value in range(low, high + 1) if cron_field.matches(value)]


def _day_matches(day: Any, day_of_month: Any, month: Any, day_of_week: Any) -> bool:
    if day_of_month is not None and not day_of_month.matches(day.day):
        return False
    if month is not None and not month.matches(day.month):
        return False
    if day_of_week is not None and not day_of_week.matches(day.weekday()):
        return False
    return True


def _next_matching(moment: datetime, fields: tuple[Any, ...]) -> datetime | None:
    """First scheduled instant strictly after ``moment``, Mon=0, bounded horizon.

    Mirrors the aggregate's own search rather than APScheduler's crontab evaluation, so the
    window the use case keys on is one the template's ``matches_window`` accepts.
    """
    if not fields:
        return None
    minute_f, hour_f, dom_f, month_f, dow_f = _pad_fields(fields)
    anchor = moment.astimezone(_UTC)
    for offset in range(_MAX_LOOKAHEAD_DAYS):
        day = (anchor + timedelta(days=offset)).date()
        if not _day_matches(day, dom_f, month_f, dow_f):
            continue
        for hour in _matching_values(hour_f, 0, 23):
            for minute in _matching_values(minute_f, 0, 59):
                candidate = datetime.combine(day, datetime_time(hour, minute), tzinfo=_UTC)
                if candidate > anchor:
                    return candidate
    return None


def _previous_matching(moment: datetime, fields: tuple[Any, ...]) -> datetime | None:
    """Latest scheduled instant at or before ``moment``, Mon=0, bounded horizon."""
    if not fields:
        return None
    minute_f, hour_f, dom_f, month_f, dow_f = _pad_fields(fields)
    anchor = moment.astimezone(_UTC)
    for offset in range(_MAX_LOOKAHEAD_DAYS):
        day = (anchor - timedelta(days=offset)).date()
        if not _day_matches(day, dom_f, month_f, dow_f):
            continue
        for hour in reversed(_matching_values(hour_f, 0, 23)):
            for minute in reversed(_matching_values(minute_f, 0, 59)):
                candidate = datetime.combine(day, datetime_time(hour, minute), tzinfo=_UTC)
                if candidate <= anchor:
                    return candidate
    return None
