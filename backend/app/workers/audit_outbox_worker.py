"""Transactional-outbox drain worker for the immutable audit store.

Frameworks/Drivers layer. Business transactions (generation, approval, export)
stage audit events in ``audit_outbox`` inside their *own* transaction via
``SqlUnitOfWork.write_audit_outbox``; this module is the publisher that carries
those rows into the hash-chained ``audit_logs`` store within
``Settings.AUDIT_OUTBOX_FLUSH_SECONDS``. The append runs in a separate short
transaction on the capacity-5 audit bulkhead, so an audit-store outage can never
roll back committed business state -- the rows simply remain ``pending``.

The mechanical drain (``FOR UPDATE SKIP LOCKED`` claim, payload deserialization,
per-row dead-lettering, chain-hash append under the repository's advisory lock)
is owned by ``OutboxFlusher`` and ``SqlAuditLogRepository``; this module owns
cadence only: the poll loop, exponential backoff, the ``OUTBOX_DEPTH`` gauge,
alerting and graceful shutdown. Two owners of that drain would be two writers of
the chain, which is the one thing the append-only invariant forbids.

Nothing here updates or deletes ``audit_logs``; the only mutable target is
``audit_outbox.status``, an operational queue and not the immutable store.

``AUDIT_SYNC_FLUSH_MODE=synchronous`` disables this worker entirely for a
jurisdiction that mandates same-transaction audit writes: the API tier appends
inline, and the outbox table receives no rows to drain.
"""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable
from typing import Final

from sqlalchemy import text

from app.config import Settings
from app.infrastructure.db.repositories.audit_log_repository import OutboxFlusher
from app.infrastructure.db.unit_of_work import SqlUnitOfWork
from app.infrastructure.observability.logging import get_logger
from app.infrastructure.observability.metrics import set_outbox_depth

__all__ = ["AuditOutboxWorker"]

_LOGGER = get_logger(__name__)

_SYNC_FLUSH_MODE: Final[str] = "synchronous"
_PENDING_STATUS: Final[str] = "pending"

# §3.4 retry policy: base 1 s, factor 2, cap 30 s, ±20 % jitter. Integer
# milliseconds throughout -- entry payloads carry Decimal figures and this module
# must never be where the two number systems get mixed.
_BACKOFF_BASE_MS: Final[int] = 1_000
_BACKOFF_FACTOR: Final[int] = 2
_BACKOFF_EXPONENT_CEILING: Final[int] = 4
_BACKOFF_CAP_MS: Final[int] = 30_000
_JITTER_LOW_PERCENT: Final[int] = 80
_JITTER_HIGH_PERCENT: Final[int] = 120

# Persistent failure, not a transient blip, is what the page-on-call pipeline
# (§8.3) is for: ~7 s of cumulative backoff with nothing flushed.
_ALERT_AFTER_FAILURES: Final[int] = 3

def _elapsed_ms(started: float) -> float:
    """Monotonic milliseconds since ``started``, same 3 dp rounding as log_duration."""
    return round((time.monotonic() - started) * 1000.0, 3)

class AuditOutboxWorker:
    """Poll-and-drain loop moving ``audit_outbox`` rows into the audit store.

    Safe to run as a thread inside the API lifespan or as the standalone
    ``worker`` deployable: all state is either per-instance or in the database,
    and concurrent replicas are kept disjoint by the flusher's ``SKIP LOCKED``
    claim rather than by an in-process lock.
    """

    def __init__(
        self,
        *,
        flusher: OutboxFlusher,
        uow_factory: Callable[[], SqlUnitOfWork],
        settings: Settings,
        stop_event: threading.Event,
    ) -> None:
        """Bind the drain transport, a unit-of-work factory and the stop signal.

        ``flusher`` is injected rather than built here because it needs the
        ``Database`` (and therefore the audit-pool DSN); capturing that DSN in
        this module would widen the worker's secret surface for no benefit.
        """
        self._flusher = flusher
        self._uow_factory = uow_factory
        self._settings = settings
        self._stop_event = stop_event
        self._consecutive_failures = 0
        # A failed depth probe must report the last known count, not 0: a
        # spurious 0 silences the queue-stall alert this gauge exists to raise.
        self._last_depth = 0

    def run_forever(self) -> None:
        """Drain every ``AUDIT_OUTBOX_FLUSH_SECONDS`` until ``stop_event`` is set.

        Returns immediately when the deployment selects synchronous audit writes.
        The final drain-on-shutdown pass runs on every other exit path, so
        stopping the worker cannot strand events already committed to the outbox.
        """
        if self._settings.AUDIT_SYNC_FLUSH_MODE == _SYNC_FLUSH_MODE:
            _LOGGER.info("audit_outbox_worker_disabled", flush_mode=_SYNC_FLUSH_MODE)
            return

        poll_seconds = self._settings.AUDIT_OUTBOX_FLUSH_SECONDS
        _LOGGER.info("audit_outbox_worker_started", poll_seconds=poll_seconds)

        while not self._stop_event.is_set():
            started = time.monotonic()
            try:
                self.flush_once()
            except Exception as exc:
                self._consecutive_failures += 1
                backoff_ms = self._next_backoff_ms()
                self._alert_if_failing(exc, backoff_ms)
                # Waiting on the event rather than sleeping: a 30 s backoff must
                # not delay a shutdown the operator already requested.
                if self._stop_event.wait(backoff_ms / 1000):
                    break
                continue

            self._consecutive_failures = 0
            remaining_seconds = poll_seconds - (time.monotonic() - started)
            if remaining_seconds > 0 and self._stop_event.wait(remaining_seconds):
                break

        self._drain_on_shutdown()
        _LOGGER.info("audit_outbox_worker_stopped")

    def flush_once(self) -> int:
        """Flush a single batch and return the number of entries appended.

        Public and side-effect-bounded so a test can drive one cycle without a
        thread. The depth gauge is published on both paths: a worker that is
        alive but failing is exactly the case the depth alert must catch.
        """
        started = time.monotonic()
        try:
            flushed = self._claim_and_flush()
        except Exception as exc:
            depth = self._pending_depth()
            set_outbox_depth(depth)
            # Exception type name only: a driver message can embed the DSN, and
            # outbox payloads are never logged under any path.
            _LOGGER.warning(
                "audit_outbox_flush_failed",
                error_type=type(exc).__name__,
                flushed_count=0,
                outbox_depth=depth,
                duration_ms=_elapsed_ms(started),
            )
            raise

        depth = self._pending_depth()
        set_outbox_depth(depth)
        _LOGGER.info(
            "audit_outbox_flushed",
            flushed_count=flushed,
            outbox_depth=depth,
            duration_ms=_elapsed_ms(started),
        )
        return flushed

    def _claim_and_flush(self) -> int:
        """Claim and append one bounded batch (the ``claim_pending`` step)."""
        # Deliberately a delegation: OutboxFlusher serializes the claim with
        # FOR UPDATE SKIP LOCKED, dead-letters unparseable rows without deleting
        # them, and appends under the chain advisory lock so two replicas cannot
        # fork the prev_hash chain. Its max_batch governs the batch size.
        return self._flusher.flush_batch()

    def _pending_depth(self) -> int:
        """Count pending outbox rows; the last known count if the probe fails."""
        try:
            # Primary, not replica: a lagging count under-reports depth and
            # delays the alert this gauge exists to raise.
            with self._uow_factory() as unit_of_work:
                depth = unit_of_work.session.execute(
                    text("SELECT COUNT(*) FROM audit_outbox WHERE status = :status"),
                    {"status": _PENDING_STATUS},
                ).scalar_one()
        except Exception:
            _LOGGER.debug("audit_outbox_depth_probe_failed")
            return self._last_depth

        self._last_depth = int(depth)
        return self._last_depth

    def _next_backoff_ms(self) -> int:
        """Return the next retry delay: exponential, ±20 % jittered, capped at 30 s."""
        exponent = min(max(self._consecutive_failures - 1, 0), _BACKOFF_EXPONENT_CEILING)
        delay_ms = _BACKOFF_BASE_MS * (_BACKOFF_FACTOR ** exponent)
        # Integer jitter keeps the ±20 % band without float drift compounding
        # across a long outage. Ceiling bounds growth so 2 ** n stays trivial.
        delay_ms = delay_ms * random.randint(_JITTER_LOW_PERCENT, _JITTER_HIGH_PERCENT) // 100
        return min(delay_ms, _BACKOFF_CAP_MS)

    def _alert_if_failing(self, exc: Exception, backoff_ms: int) -> None:
        """Emit the page-worthy signal once transient errors become a stall."""
        if self._consecutive_failures <= _ALERT_AFTER_FAILURES:
            _LOGGER.warning(
                "audit_outbox_flush_retry_scheduled",
                consecutive_failures=self._consecutive_failures,
                backoff_ms=backoff_ms,
                error_type=type(exc).__name__,
            )
            return

        _LOGGER.error(
            "audit_outbox_flush_failing",
            consecutive_failures=self._consecutive_failures,
            backoff_ms=backoff_ms,
            error_type=type(exc).__name__,
        )

    def _drain_on_shutdown(self) -> None:
        """Best-effort final flush so in-flight audit events are not stranded."""
        try:
            self._claim_and_flush()
        except Exception:
            # Rows stay pending and a later process claims them; a failed final
            # flush must not mask the shutdown the operator asked for.
            _LOGGER.warning("audit_outbox_drain_on_shutdown_failed", exc_info=True)
