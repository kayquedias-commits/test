"""Aggregate root for asynchronous report-generation jobs (202 + polling path).

Requests breaching the 10 s synchronous SLA (date range > 1 year or > 100k
estimated rows) are queued and replayed by a worker from the command context
captured here. Terminal states are sealed exactly like approved reports, and
all timestamps are UTC; ``_utcnow`` is the clock seam patched by the
deterministic-clock fixture.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.domain.errors import DomainError, IllegalStateTransitionError

__all__ = ["JobState", "JobFailure", "GenerationJob"]


def _utcnow() -> datetime:
    """Wall-clock seam: patched by the deterministic_clock fixture."""
    return datetime.now(timezone.utc)


class JobState(str, Enum):
    """Job lifecycle states; the lowercase values are the API wire format."""

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobFailure(str, Enum):
    """Machine-readable failure taxonomy mirroring the error taxonomy (§3.4)."""

    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    PARTIAL_DATA_INCOMPLETE = "PARTIAL_DATA_INCOMPLETE"
    CANCELLED_SESSION_TIMEOUT = "CANCELLED_SESSION_TIMEOUT"
    CANCELLED_USER = "CANCELLED_USER"
    PRECISION_OVERFLOW = "PRECISION_OVERFLOW"
    VALIDATION = "VALIDATION"
    INTERNAL = "INTERNAL"
    TIMEOUT = "TIMEOUT"
    PDF_UNAVAILABLE = "PDF_UNAVAILABLE"


_ALLOWED: dict[JobState, frozenset[JobState]] = {
    JobState.QUEUED: frozenset({JobState.RUNNING, JobState.CANCELLED, JobState.FAILED}),
    JobState.RUNNING: frozenset({JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED}),
    JobState.SUCCEEDED: frozenset(),
    JobState.FAILED: frozenset(),
    JobState.CANCELLED: frozenset(),
}

_TERMINAL_STATES = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED}
)
_ACTIVE_STATES = frozenset({JobState.QUEUED, JobState.RUNNING})
_RETRYABLE_FAILURES = frozenset(
    {JobFailure.SOURCE_UNAVAILABLE, JobFailure.TIMEOUT, JobFailure.INTERNAL}
)

_MAX_IDENTIFIER_LENGTH = 64
_MAX_IDEMPOTENCY_KEY_LENGTH = 128
_MAX_PROGRESS_DETAIL = 256
_MAX_FAILURE_DETAIL = 512
_MAX_LONG_POLL_HOLD = 30


def _as_utc(name: str, value: datetime) -> datetime:
    """Coerce an aware timestamp to UTC; reject naive input outright."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise DomainError(
            f"{name} must be timezone-aware (UTC)",
            "INVALID_TIMESTAMP",
            {"field": name},
        )
    return value.astimezone(timezone.utc)


def _resolve_time(at_utc: datetime | None) -> datetime:
    return _utcnow() if at_utc is None else _as_utc("at_utc", at_utc)


def _clean_identifier(name: str, value: str, max_length: int) -> str:
    """Reject identifiers that could forge log lines or blow out URL paths."""
    if (
        not value
        or value != value.strip()
        or len(value) > max_length
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise DomainError(
            f"{name} must be a non-empty identifier without control characters",
            "INVALID_IDENTIFIER",
            {"field": name, "max_length": max_length},
        )
    return value


def _bounded_detail(name: str, value: str, max_length: int) -> str:
    """Bound detail strings and strip control-char injection surface."""
    if len(value) > max_length or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value
    ):
        raise DomainError(
            f"{name} exceeds {max_length} characters or contains control characters",
            "DETAIL_TOO_LONG",
            {"field": name, "max_length": max_length},
        )
    return value


def _normalize_failure(
    reason: JobFailure | str | None,
) -> JobFailure | str | None:
    """Map a known wire value back to the enum; pass unknown codes through."""
    if isinstance(reason, str) and not isinstance(reason, JobFailure):
        try:
            return JobFailure(reason)
        except ValueError:
            return reason
    return reason


@dataclass(slots=True)
class GenerationJob:
    """Aggregate root for an async report-generation job.

    All mutation goes through the root methods below, which validate
    transition legality *before* the repository's compare-and-set write.
    ``failure_detail`` is operator-facing and never appears in
    ``status_payload()``; ``snapshot_drift`` flags a worker replay that lost
    the enqueue-time data snapshot.
    """

    job_id: str
    report_type: str
    entity_id: str
    parameter_hash: str
    requested_by: str
    state: JobState = JobState.QUEUED
    progress_pct: int = 0
    data_snapshot_id: str | None = None
    result_report_id: str | None = None
    eta_seconds: int | None = None
    failure_reason: JobFailure | str | None = None
    idempotency_key: str | None = None
    template_id: str | None = None
    webhook_url: str | None = None
    attempt: int = 0
    max_attempts: int = 3
    enqueued_at_utc: datetime = field(default_factory=_utcnow)
    started_at_utc: datetime | None = None
    finished_at_utc: datetime | None = None
    failure_detail: str | None = None
    progress_detail: str | None = None
    snapshot_drift: bool = False
    # Poll bookkeeping for long_poll_satisfied(); not persisted, not on the wire.
    observed_state: JobState | None = None

    def __post_init__(self) -> None:
        for name in (
            "job_id",
            "report_type",
            "entity_id",
            "parameter_hash",
            "requested_by",
        ):
            setattr(self, name, _clean_identifier(name, getattr(self, name), _MAX_IDENTIFIER_LENGTH))
        if isinstance(self.idempotency_key, str):
            self.idempotency_key = _clean_identifier(
                "idempotency_key", self.idempotency_key, _MAX_IDEMPOTENCY_KEY_LENGTH
            )
        if (
            isinstance(self.progress_pct, bool)
            or not isinstance(self.progress_pct, int)
            or not 0 <= self.progress_pct <= 100
        ):
            raise DomainError(
                "progress_pct must be an integer in [0, 100]",
                "INVALID_PROGRESS",
                {"job_id": self.job_id, "progress_pct": self.progress_pct},
            )
        if (
            isinstance(self.max_attempts, bool)
            or not isinstance(self.max_attempts, int)
            or not 1 <= self.max_attempts <= 10
        ):
            raise DomainError(
                "max_attempts must be an integer in [1, 10]",
                "INVALID_ATTEMPTS",
                {"job_id": self.job_id, "max_attempts": self.max_attempts},
            )
        if (
            isinstance(self.attempt, bool)
            or not isinstance(self.attempt, int)
            or not 0 <= self.attempt <= self.max_attempts
        ):
            raise DomainError(
                "attempt must satisfy 0 <= attempt <= max_attempts",
                "INVALID_ATTEMPTS",
                {"job_id": self.job_id, "attempt": self.attempt},
            )
        if self.webhook_url is not None and not self.webhook_url.startswith("https://"):
            # Last domain gate; the API boundary owns scheme+IP allowlisting (SSRF).
            raise DomainError(
                "webhook_url must be absent or an https URL",
                "INVALID_WEBHOOK_URL",
                {"job_id": self.job_id},
            )
        if self.state in (JobState.QUEUED, JobState.RUNNING) and self.result_report_id is not None:
            raise IllegalStateTransitionError(
                f"job {self.job_id} in state {self.state.value} cannot carry a result_report_id",
                {"job_id": self.job_id, "from": self.state.value, "to": self.state.value},
            )
        if self.state is JobState.SUCCEEDED and not self.result_report_id:
            raise IllegalStateTransitionError(
                f"job {self.job_id} cannot be SUCCEEDED without a result_report_id",
                {"job_id": self.job_id, "from": self.state.value, "to": self.state.value},
            )
        if self.state is JobState.FAILED and self.failure_reason is None:
            raise IllegalStateTransitionError(
                f"job {self.job_id} cannot be FAILED without a failure_reason",
                {"job_id": self.job_id, "from": self.state.value, "to": self.state.value},
            )
        if self.progress_detail is not None:
            self.progress_detail = _bounded_detail(
                "progress_detail", self.progress_detail, _MAX_PROGRESS_DETAIL
            )
        if self.failure_detail is not None:
            self.failure_detail = _bounded_detail(
                "failure_detail", self.failure_detail, _MAX_FAILURE_DETAIL
            )
        self.failure_reason = _normalize_failure(self.failure_reason)
        self.enqueued_at_utc = _as_utc("enqueued_at_utc", self.enqueued_at_utc)
        if self.started_at_utc is not None:
            self.started_at_utc = _as_utc("started_at_utc", self.started_at_utc)
        if self.finished_at_utc is not None:
            self.finished_at_utc = _as_utc("finished_at_utc", self.finished_at_utc)

    def _transition_to(self, new_state: JobState) -> None:
        """Validate legality against the state machine, then move the state."""
        if new_state not in _ALLOWED[self.state]:
            raise IllegalStateTransitionError(
                f"job {self.job_id}: {self.state.value} -> {new_state.value} is not allowed",
                {"job_id": self.job_id, "from": self.state.value, "to": new_state.value},
            )
        self.state = new_state

    def mark_running(
        self, at_utc: datetime | None = None, snapshot_id: str | None = None
    ) -> None:
        """QUEUED -> RUNNING; the data snapshot is captured exactly once.

        A replay that arrives without either a stored or a supplied snapshot
        re-estimates and raises the ``snapshot_drift`` flag for the
        application layer to branch on.
        """
        at = _resolve_time(at_utc)
        self._transition_to(JobState.RUNNING)
        if self.started_at_utc is None:
            self.started_at_utc = at
        if self.data_snapshot_id is None:
            if snapshot_id:
                self.data_snapshot_id = snapshot_id
            else:
                self.snapshot_drift = True

    def advance(
        self,
        progress: int,
        detail: str | None = None,
        at_utc: datetime | None = None,
    ) -> None:
        """RUNNING-only progress tick; monotonic and capped at 99 until succeed()."""
        if self.state is not JobState.RUNNING:
            raise IllegalStateTransitionError(
                f"job {self.job_id}: cannot advance from state {self.state.value}",
                {"job_id": self.job_id, "from": self.state.value, "to": JobState.RUNNING.value},
            )
        if (
            isinstance(progress, bool)
            or not isinstance(progress, int)
            or not 0 <= progress <= 100
        ):
            raise DomainError(
                "progress must be an integer in [0, 100]",
                "INVALID_PROGRESS",
                {"job_id": self.job_id, "to": progress},
            )
        if progress < self.progress_pct:
            raise DomainError(
                f"job {self.job_id}: progress may not regress",
                "JOB_PROGRESS_REGRESSION",
                {"job_id": self.job_id, "from": self.progress_pct, "to": progress},
            )
        if detail is not None:
            self.progress_detail = _bounded_detail(
                "progress_detail", detail, _MAX_PROGRESS_DETAIL
            )
        self.progress_pct = min(progress, 99)

    def succeed(self, report_id: str, at_utc: datetime | None = None) -> None:
        """RUNNING -> SUCCEEDED: seals the job at 100% with its result artifact."""
        if not report_id or report_id != report_id.strip():
            raise DomainError(
                "result report_id must be a non-empty identifier",
                "INVALID_REPORT_ID",
                {"job_id": self.job_id},
            )
        at = _resolve_time(at_utc)
        self._transition_to(JobState.SUCCEEDED)
        self.progress_pct = 100
        self.result_report_id = report_id
        self.finished_at_utc = at

    def fail(
        self,
        reason: JobFailure | str,
        detail: str | None = None,
        at_utc: datetime | None = None,
    ) -> None:
        """Terminate as FAILED with a taxonomy code and operator-facing detail."""
        at = _resolve_time(at_utc)
        self._transition_to(JobState.FAILED)
        self.failure_reason = _normalize_failure(reason)
        if detail is not None:
            self.failure_detail = _bounded_detail(
                "failure_detail", detail, _MAX_FAILURE_DETAIL
            )
        self.finished_at_utc = at

    def cancel(
        self,
        at_utc: datetime | None = None,
        reason: JobFailure = JobFailure.CANCELLED_USER,
    ) -> None:
        """Move to CANCELLED; idempotent (safe retry), illegal after success."""
        if self.state is JobState.CANCELLED:
            return
        at = _resolve_time(at_utc)
        self._transition_to(JobState.CANCELLED)
        self.failure_reason = _normalize_failure(reason)
        self.finished_at_utc = at

    @property
    def is_terminal(self) -> bool:
        """True once the job reached an immutable terminal state."""
        return self.state in _TERMINAL_STATES

    @property
    def is_active(self) -> bool:
        """True while the job is queued or running (counts toward queue gauges)."""
        return self.state in _ACTIVE_STATES

    @property
    def retryable(self) -> bool:
        """True only for transient failure codes (never validation/cancel/overflow)."""
        return self.failure_reason in _RETRYABLE_FAILURES

    def elapsed_seconds(self, now: datetime) -> int:
        """Seconds since enqueue; floored at zero against clock skew."""
        now = _as_utc("now", now)
        return max(0, int((now - self.enqueued_at_utc).total_seconds()))

    def remaining_seconds(self, now: datetime) -> int | None:
        """Worker ETA passthrough: 0 once terminal, else the last ETA (or None)."""
        if self.is_terminal:
            return 0
        return self.eta_seconds

    def next_attempt_allowed(self, now: datetime) -> bool:
        """Domain retry gate: FAILED + transient reason + attempts remaining.

        Backoff timing and scheduling are the worker's concern, so ``now`` is
        accepted for signature symmetry with the other time-based helpers.
        """
        if self.state is not JobState.FAILED or not self.retryable:
            return False
        return self.attempt < self.max_attempts

    def status_payload(self, now: datetime) -> dict[str, Any]:
        """JobStatusDTO-shaped dict — single serialization point for polling
        responses and webhook bodies (contracts must stay identical).

        ``failure_detail`` is deliberately absent: it is operator-facing only
        and must never reach the client-facing polling endpoint.
        """
        reason = self.failure_reason
        return {
            "state": self.state.value,
            "progress_pct": self.progress_pct,
            "eta_seconds": self.eta_seconds,
            "result_report_id": self.result_report_id,
            "progress_detail": self.progress_detail,
            "failure_reason": reason.value if isinstance(reason, JobFailure) else reason,
            "status_url": f"/api/v1/reports/jobs/{self.job_id}",
        }

    def long_poll_satisfied(self, waited_seconds: float) -> bool:
        """True when a long-polling handler should return: terminal state, a
        state change since the last check, or an exhausted hold budget.
        """
        changed = self.observed_state is not None and self.state is not self.observed_state
        self.observed_state = self.state
        return self.is_terminal or changed or waited_seconds >= _MAX_LONG_POLL_HOLD
