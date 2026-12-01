"""Circuit breaker and retry-with-backoff for every outbound adapter.

Frameworks & Drivers layer primitive (§3.1): adapters compose it internally and
business code above the adapter boundary never imports it. Its only inward
dependency is the exception taxonomy, which lets the breaker tell an upstream
fault from a caller's bad request without knowing what it wraps.

Policy constants come from §3.4 and are not per-request tunables: five
consecutive infrastructure failures inside a 30 s window open the circuit, one
probe is admitted every 60 s, and three consecutive probe successes close it.

The load-bearing blast-radius rule: only operational faults count toward a
breaker. A :class:`~app.domain.errors.DomainError` (bad date range, permission
denial, idempotency conflict) propagates untouched — otherwise one caller's
malformed request would deny service to every concurrent generation worker.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal, ParamSpec, TypeVar

from app.domain.errors import (
    DatabaseConnectionError,
    ExternalServiceTimeoutError,
    InfrastructureError,
    PartialDataIncompleteError,
    PDFServiceUnavailableError,
    SourceUnavailableError,
)
from app.infrastructure.observability.metrics import set_breaker_state

__all__ = [
    "BreakerConfig",
    "BreakerOpenError",
    "CircuitBreaker",
    "build_gl_breaker",
    "build_pdf_breaker",
    "db_retry",
    "is_retriable",
    "retry_with_backoff",
]

logger = logging.getLogger(__name__)

P = ParamSpec("P")
R = TypeVar("R")

BreakerState = Literal["closed", "open", "half_open"]

_CLOSED: BreakerState = "closed"
_OPEN: BreakerState = "open"
_HALF_OPEN: BreakerState = "half_open"

# Prometheus gauge encoding documented in observability/metrics.py.
_STATE_GAUGE_VALUES: dict[BreakerState, int] = {_CLOSED: 0, _HALF_OPEN: 1, _OPEN: 2}

# Exact-type allowlist, deliberately not an ``isinstance`` check against
# ``InfrastructureError``: a transitive trust chain would let a misclassified
# adapter wrapper or a third-party subclass accumulate failures here, turning a
# single bad request into an outage for every other caller (CWE-400/770).
_RETRIABLE_EXCEPTIONS: frozenset[type[BaseException]] = frozenset(
    {
        ExternalServiceTimeoutError,
        SourceUnavailableError,
        PDFServiceUnavailableError,
        DatabaseConnectionError,
        PartialDataIncompleteError,
    }
)

# Breaker names become Prometheus label values and structured-log fields, so
# they are validated before either emission (CWE-117 log injection, CWE-770
# gauge cardinality). Arbitrary strings are rejected outright.
_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{1,63}")
_ALLOWED_BREAKER_NAMES = frozenset(
    {
        "gl_source",
        "erp_gl",
        "pdf_service",
        "smtp_notification",
        "audit_flush",
        "db_primary",
    }
)

@dataclass(frozen=True, slots=True)
class BreakerConfig:
    """Immutable hysteresis constants for one breaker (§3.4 defaults)."""

    threshold: int = 5
    window_s: float = 30.0
    probe_s: float = 60.0
    successes_to_close: int = 3

    def __post_init__(self) -> None:
        # Fail fast at adapter-construction time rather than per request.
        if (
            not isinstance(self.threshold, int)
            or isinstance(self.threshold, bool)
            or self.threshold < 1
        ):
            raise ValueError("threshold must be an integer >= 1")
        if (
            not isinstance(self.successes_to_close, int)
            or isinstance(self.successes_to_close, bool)
            or self.successes_to_close < 1
        ):
            raise ValueError("successes_to_close must be an integer >= 1")
        if self.window_s <= 0:
            raise ValueError("window_s must be > 0")
        if self.probe_s <= 0:
            raise ValueError("probe_s must be > 0")

_DEFAULT_CONFIG = BreakerConfig()

class BreakerOpenError(InfrastructureError):
    """Circuit is open; the wrapped call was never attempted.

    Carries no breaker name, state, counter or window in its message or context:
    the API layer serialises this class to clients, and both the upstream
    topology and the exact failure threshold are server-side only (CWE-209).
    ``retry_after`` is the static probe interval rather than a live remaining
    probe timer, so the payload is not a breaker-state oracle either.
    """

    code = "BREAKER_OPEN"

    def __init__(self, message: str = "Service temporarily unavailable.") -> None:
        super().__init__(
            message,
            self.code,
            {"retry_after": int(_DEFAULT_CONFIG.probe_s)},
            retryable=False,
        )

# Never counted as an upstream fault and never re-executed. Cancellation is the
# session-timeout path (§7); retrying it would redo generation work the request
# has already abandoned, and counting it would let a client that drops
# connections trip a shared breaker (CWE-770).
_NEVER_RETRIABLE: frozenset[type[BaseException]] = frozenset(
    {
        BreakerOpenError,
        InfrastructureError,
        asyncio.CancelledError,
        KeyboardInterrupt,
        SystemExit,
    }
)

def is_retriable(exc: BaseException) -> bool:
    """Return whether ``exc`` represents a transient upstream fault."""
    if type(exc) in _NEVER_RETRIABLE:
        return False
    return type(exc) in _RETRIABLE_EXCEPTIONS

class CircuitBreaker:
    """Consecutive-failure circuit breaker guarding one external dependency.

    One instance per dependency (§3.4 bulkhead), so a failing PDF service cannot
    open the GL circuit. The ``RLock`` is held only for counter arithmetic: no
    wrapped call, metric emission or log flush happens inside the critical
    section, which would serialise the ten-worker generation pool behind I/O
    (CWE-413). ``clock`` is injectable so transitions are assertable in tests
    without real sleeps.
    """

    def __init__(
        self,
        name: str,
        *,
        threshold: int = 5,
        window_s: float = 30.0,
        probe_s: float = 60.0,
        successes_to_close: int = 3,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(name, str) or not _NAME_PATTERN.fullmatch(name):
            raise ValueError(
                "breaker name must match [a-z][a-z0-9_]{1,63} "
                "(log-injection and metric-cardinality guard)"
            )
        if name not in _ALLOWED_BREAKER_NAMES:
            raise ValueError(
                f"unregistered breaker name {name!r}; register it before use "
                "(bounded Prometheus label set)"
            )

        self.name = name
        self._config = BreakerConfig(
            threshold=threshold,
            window_s=window_s,
            probe_s=probe_s,
            successes_to_close=successes_to_close,
        )
        self._clock = clock

        self._lock = threading.RLock()
        self._state: BreakerState = _CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._window_start_ts = 0.0
        self._opened_ts = 0.0
        self._probe_in_flight = False

        self._publish_state()

    @property
    def state(self) -> BreakerState:
        """Current state, read under the lock so it is never a torn value."""
        with self._lock:
            return self._state

    @property
    def failure_count(self) -> int:
        """Consecutive infrastructure failures counted inside the window."""
        with self._lock:
            return self._failure_count

    @property
    def config(self) -> BreakerConfig:
        """The immutable configuration in force for this breaker."""
        return self._config

    def call(self, fn: Callable[P, R], *args: P.args, **kwargs: P.kwargs) -> R:
        """Run ``fn`` through the breaker, raising :class:`BreakerOpenError`."""
        self._admit()
        try:
            result = fn(*args, **kwargs)
        except (KeyboardInterrupt, SystemExit, asyncio.CancelledError):
            self._release_probe_slot()
            raise
        except BaseException as exc:  # noqa: BLE001 - classified, then re-raised
            self._apply_failure(exc)
            raise
        self._apply_success()
        return result

    async def call_async(
        self, fn: Callable[P, Any], *args: P.args, **kwargs: P.kwargs
    ) -> R:
        """Await ``fn`` (coroutine or plain callable) with no sync bridging."""
        self._admit()
        try:
            result = fn(*args, **kwargs)
            if asyncio.iscoroutine(result) or isinstance(result, asyncio.Future):
                result = await result
        except (KeyboardInterrupt, SystemExit, asyncio.CancelledError):
            # Propagated without being counted: one user's session timeout must
            # not degrade the availability signal for unrelated users.
            self._release_probe_slot()
            raise
        except BaseException as exc:  # noqa: BLE001 - classified, then re-raised
            self._apply_failure(exc)
            raise
        self._apply_success()
        return result

    def record_success(self) -> None:
        """Record a successful upstream interaction without invoking anything."""
        self._apply_success()

    def record_failure(self) -> None:
        """Record an already-classified infrastructure failure.

        Counted unconditionally: a caller using this entry point has done the
        classification itself, and silently ignoring it would keep a failing
        upstream in the closed state.
        """
        self._mutate(succeeded=False, exc=None)

    def _admit(self) -> None:
        """Decide whether this call may reach the upstream.

        The OPEN→HALF_OPEN transition and the probe-slot claim happen in a
        single critical section, so of N callers arriving the instant the probe
        window opens exactly one proceeds and the rest are rejected without
        waiting on it (TOCTOU guard, CWE-362). The slot covers one call at a
        time and is released when that call finishes, which is what lets the
        ``successes_to_close`` probe calls run in sequence.
        """
        opened_for_probe = False
        with self._lock:
            if self._state == _OPEN:
                if (self._clock() - self._opened_ts) < self._config.probe_s:
                    raise BreakerOpenError()
                if self._probe_in_flight:
                    raise BreakerOpenError()
                self._probe_in_flight = True
                self._state = _HALF_OPEN
                self._success_count = 0
                opened_for_probe = True
            elif self._state == _HALF_OPEN:
                if self._probe_in_flight:
                    raise BreakerOpenError()
                self._probe_in_flight = True
            publish = self._state == _HALF_OPEN

        if publish:
            self._publish_state()
        if opened_for_probe:
            logger.info(
                "circuit breaker admitting half-open probe",
                extra={
                    "event": "breaker_half_open",
                    "breaker": self.name,
                    "probe_s": self._config.probe_s,
                },
            )

    def _release_probe_slot(self) -> None:
        """Free the probe slot on cancellation so a later probe is still possible."""
        with self._lock:
            if self._state == _HALF_OPEN:
                self._probe_in_flight = False

    def _apply_success(self) -> None:
        self._mutate(succeeded=True, exc=None)

    def _apply_failure(self, exc: BaseException) -> None:
        """Count ``exc`` only if it is an upstream fault worth counting.

        Domain and unclassified exceptions must not open the circuit, but a
        half-open probe still has to be abandoned and its slot handed back —
        otherwise the breaker parks half-open and never probes again.
        """
        if is_retriable(exc):
            self._mutate(succeeded=False, exc=exc)
            return
        with self._lock:
            abandoned_probe = self._state == _HALF_OPEN
            if abandoned_probe:
                self._state = _OPEN
                self._opened_ts = self._clock()
                self._probe_in_flight = False
                self._success_count = 0
        if abandoned_probe:
            self._publish_state()

    def _mutate(self, *, succeeded: bool, exc: BaseException | None) -> None:
        """Apply one call outcome to the state machine; side effects run unlocked."""
        transition: tuple[BreakerState, BreakerState] | None = None
        failure_count = 0
        with self._lock:
            was_probe = self._state == _HALF_OPEN
            if succeeded:
                if was_probe:
                    self._success_count += 1
                    # Slot released even when the circuit stays half-open, so the
                    # remaining probe calls can run.
                    self._probe_in_flight = False
                    if self._success_count >= self._config.successes_to_close:
                        transition = (_HALF_OPEN, _CLOSED)
                        self._state = _CLOSED
                        self._failure_count = 0
                        self._success_count = 0
                        self._window_start_ts = 0.0
                else:
                    # Any success while closed ends the consecutive run.
                    self._failure_count = 0
                    self._window_start_ts = 0.0
            elif was_probe:
                transition = (_HALF_OPEN, _OPEN)
                self._state = _OPEN
                self._probe_in_flight = False
                self._opened_ts = self._clock()
                self._success_count = 0
                self._failure_count = self._config.threshold
            else:
                now = self._clock()
                if self._failure_count == 0:
                    self._window_start_ts = now
                elif (now - self._window_start_ts) > self._config.window_s:
                    # Earlier failures aged out; start a fresh consecutive run.
                    self._window_start_ts = now
                    self._failure_count = 0
                self._failure_count += 1
                if self._failure_count >= self._config.threshold:
                    transition = (_CLOSED, _OPEN)
                    self._state = _OPEN
                    self._opened_ts = now
                    self._probe_in_flight = False
                    self._success_count = 0
            failure_count = self._failure_count
            publish = transition is not None or was_probe

        if publish:
            self._publish_state()
        if transition is not None:
            self._log_transition(transition, failure_count, exc)

    def _publish_state(self) -> None:
        """Export the current state to the ``frg_circuit_breaker_state`` gauge."""
        set_breaker_state(self.name, _STATE_GAUGE_VALUES[self._state])

    def _log_transition(
        self,
        transition: tuple[BreakerState, BreakerState],
        failure_count: int,
        exc: BaseException | None,
    ) -> None:
        """Log a state change with counters only — never payloads or endpoints."""
        from_state, to_state = transition
        if to_state == _OPEN:
            logger.warning(
                "circuit breaker opened",
                extra={
                    "event": "breaker_opened",
                    "breaker": self.name,
                    "from_state": from_state,
                    "failure_count": failure_count,
                    "window_s": self._config.window_s,
                    "threshold": self._config.threshold,
                    "exc_type": type(exc).__name__ if exc is not None else None,
                },
            )
            if from_state == _HALF_OPEN:
                logger.error(
                    "circuit breaker probe failed",
                    extra={
                        "event": "breaker_probe_failed",
                        "breaker": self.name,
                        "exc_type": type(exc).__name__ if exc is not None else None,
                    },
                )
        elif to_state == _CLOSED:
            logger.info(
                "circuit breaker recovered",
                extra={
                    "event": "breaker_closed",
                    "breaker": self.name,
                    "from_state": from_state,
                    "successes_to_close": self._config.successes_to_close,
                },
            )

def retry_with_backoff(
    fn: Callable[[], Any],
    *,
    base: float = 1.0,
    factor: float = 2.0,
    max_retries: int = 5,
    total_cap_s: float = 30.0,
    jitter: float = 0.20,
    retriable: Callable[[BaseException], bool] = is_retriable,
    sleep: Callable[[float], None] = time.sleep,
    rng: random.Random | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Any:
    """Call ``fn``, retrying transient faults with jittered exponential backoff.

    The un-jittered sequence 1+2+4+8+16 = 31 s overshoots the cap, so the loop
    refuses any sleep that would push cumulative delay past ``total_cap_s`` and
    re-raises the last fault. ``deadline`` is an absolute monotonic timestamp
    handed down from the request handler's own timeout budget; it composes with
    the cap so a retry loop cannot consume the whole 10 s p95 SLA (§3.4, §6.3).
    """
    if base < 0 or factor < 1:
        raise ValueError("base must be >= 0 and factor must be >= 1")
    if max_retries < 0:
        raise ValueError("max_retries must be >= 0")
    if total_cap_s < 0:
        raise ValueError("total_cap_s must be >= 0")
    if not 0 <= jitter <= 1:
        raise ValueError("jitter must be within [0, 1]")

    generator: random.Random | type(random) = rng if rng is not None else random
    elapsed = 0.0
    attempt = 0

    while True:
        try:
            return fn()
        except BaseException as exc:
            # A breaker short-circuit is never retried (that would amplify the
            # outage it exists to cap), and neither is a cancellation.
            if type(exc) in _NEVER_RETRIABLE or not retriable(exc):
                raise
            if attempt >= max_retries:
                raise

            delay = base * (factor**attempt)
            if jitter:
                delay *= 1.0 + generator.uniform(-jitter, jitter)
            delay = max(delay, 0.0)

            if elapsed + delay > total_cap_s:
                raise
            if deadline is not None and clock() + delay > deadline:
                raise

            sleep(delay)
            elapsed += delay
            attempt += 1

def db_retry(fn: Callable[[], Any], **kwargs: Any) -> Any:
    """Retry database connection faults: 3 attempts on a 200 ms base (§3.4)."""
    kwargs.setdefault("base", 0.2)
    kwargs.setdefault("factor", 2.0)
    kwargs.setdefault("max_retries", 3)
    kwargs.setdefault("total_cap_s", 30.0)
    return retry_with_backoff(fn, **kwargs)

@functools.lru_cache(maxsize=len(_ALLOWED_BREAKER_NAMES))
def _build_breaker(name: str) -> CircuitBreaker:
    """Cache one breaker instance per registered name.

    Per-request construction would mint a lock, a state block and a gauge label
    on every call — unbounded memory and Prometheus cardinality growth under the
    GET rate limit (CWE-770).
    """
    return CircuitBreaker(name)

def build_gl_breaker(name: str = "gl_source") -> CircuitBreaker:
    """Return the shared breaker guarding ERP/GL reads."""
    return _build_breaker(name)

def build_pdf_breaker(name: str = "pdf_service") -> CircuitBreaker:
    """Return the shared breaker guarding the external PDF/signature service."""
    return _build_breaker(name)
