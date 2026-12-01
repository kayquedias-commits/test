"""Worker container composition root — ``python -m app.workers.runner``.

Frameworks/Drivers layer, and the outermost module of the ``worker`` deployable
(§11: the compute-bound generation tier scales independently of the I/O-bound
API tier, so it is a separate container running this entrypoint from the same
image the API runs ``uvicorn app.main:app`` from). It contains zero business
logic: it resolves feature flags, builds the concrete object graph, hands each
component to a named daemon thread, and supervises lifecycle only. Every loop
lives inside the component it started; every driver is constructed here and
nowhere else in the worker.

Ownership boundaries this module deliberately does *not* cross:

* The scheduler's single-instance lease belongs to ``TemplateScheduler``; the
  ``WORKER_ENABLE_SCHEDULER`` default of ``false`` is a deployment-topology
  double guard so a mis-scaled scheduler service cannot mint duplicate
  idempotency keys, not the primary mechanism.
* ``AUDIT_SYNC_FLUSH_MODE=synchronous`` (the outbox-bypass resolution) is
  honoured at assembly: no ``AuditOutboxWorker`` is constructed, so exactly one
  writer of the audit store is configured per deployment.
* Partial-artifact prevention is the generation worker's commit-atomicity
  contract; the runner's contribution is only ordering — join every thread
  before disposing the pools, so no in-flight transaction is cut off.

Concrete adapters, the unit of work, the engine and the use cases are supplied
through :class:`WorkerDependencies` rather than imported: they sit outside this
module's dependency contract, and injection is what lets the assembly tests run
with fakes while production binds the real drivers.

Logging is configured before any thread starts so no component can emit a line
that bypasses the redaction processor. Nothing here logs a DSN, a Redis URL or
any ``Settings`` value — boot diagnostics carry resolved *knob names* and
booleans only.
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Final, Protocol

from app.config import Settings, get_settings
from app.infrastructure.db.session import Database
from app.infrastructure.observability.logging import configure_logging, get_logger
from app.infrastructure.observability.metrics import (
    set_db_pool_utilization,
    set_queue_depth,
    start_metrics_server,
    stop_metrics_server,
)
from app.infrastructure.queue.redis_queue import RedisQueue
from app.infrastructure.scheduling.template_scheduler import TemplateScheduler
from app.workers.audit_outbox_worker import AuditOutboxWorker
from app.workers.generation_worker import GenerationWorker

__all__ = [
    "Component",
    "WorkerCompositionError",
    "WorkerDependencies",
    "build_components",
    "main",
    "resolve_worker_flags",
]

_LOGGER = get_logger(__name__)

_SYNC_FLUSH_MODE: Final[str] = "synchronous"

# The autoscale trigger surface (§11): depth is sampled on its own thread so a
# slow or circuit-broken broker can never delay a component's own loop.
_QUEUE_PROBE_MIN_INTERVAL_SECONDS: Final[int] = 1
_QUEUE_PROBE_DEFAULT_INTERVAL_SECONDS: Final[int] = 5
_QUEUE_PROBE_MAX_INTERVAL_SECONDS: Final[int] = 60

# Sampling covers only the pools whose labels the utilization gauge declares.
_UTILIZED_POOLS: Final[frozenset[str]] = frozenset({"primary", "audit"})

_READY_FILE_ENV: Final[str] = "WORKER_READY_FILE"
_DEFAULT_READY_FILE: Final[str] = "/tmp/worker_ready"
_READY_FILE_MODE: Final[int] = 0o660

_METRICS_BIND_ADDRESS: Final[str] = "127.0.0.1"

# Boot failure before GRACEFUL_SHUTDOWN_SECONDS is resolved must still bound the
# teardown join rather than wait on a possibly-hung loop.
_BOOT_FAILURE_DRAIN_SECONDS: Final[int] = 0

_TRUE_VALUES: Final[frozenset[str]] = frozenset({"true", "1", "yes", "on"})
_FALSE_VALUES: Final[frozenset[str]] = frozenset({"false", "0", "no", "off"})

class Component(Protocol):
    """A supervised worker loop: ``run_forever`` returns when ``stop_event`` clears it."""

    def run_forever(self) -> None: ...

@dataclass(frozen=True, slots=True)
class WorkerDependencies:
    """Provider callables for the collaborators the runner wires but must not own.

    Every provider defaults to ``None``; an enabled component whose provider is
    missing raises :class:`WorkerCompositionError` naming the provider, so a
    mis-assembled image fails at boot with exit 1 instead of running a half
    graph. Signatures follow the worker assembly contract:

    * ``uow_factory`` — ``() -> UnitOfWork`` over the primary pool.
    * ``flusher_factory`` — ``(database) -> OutboxFlusher`` over the audit pool.
    * ``engine_factory`` — ``() -> ReportGenerationEngine``.
    * ``source_port_factory`` — ``(settings) -> ExternalDataSourcePort`` (the ACL).
    * ``notifier_factory`` — ``(settings) -> NotificationPort``.
    * ``generate_use_case_factory`` — ``(uow_factory, notifier) -> GenerateReportUseCase``.
    * ``scheduler_use_case_factory`` — ``(uow_factory, generate_use_case, notifier) -> ScheduleReportUseCase``.
    """

    uow_factory: Callable[[], Any] | None = None
    flusher_factory: Callable[[Database], Any] | None = None
    engine_factory: Callable[[], Any] | None = None
    source_port_factory: Callable[[Settings], Any] | None = None
    notifier_factory: Callable[[Settings], Any] | None = None
    generate_use_case_factory: Callable[[Callable[[], Any], Any], Any] | None = None
    scheduler_use_case_factory: Callable[[Callable[[], Any], Any, Any], Any] | None = None

class WorkerCompositionError(RuntimeError):
    """A required collaborator provider is absent, or an assembly step failed."""

def _env_flag(name: str, default: bool) -> bool:
    """Read a strict boolean worker flag; unparseable values keep the default.

    Truthiness of the raw string is never used: ``"0"`` and ``"false"`` are both
    truthy in Python, so an operator writing ``WORKER_ENABLE_SCHEDULER=0`` would
    otherwise get a second scheduler on every replica.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    text = raw.strip().lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    _LOGGER.warning(
        "worker_flag_unrecognized_using_default",
        flag_name=name,
        default_value=default,
    )
    return default

def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read an integer worker knob, falling back to ``default`` when out of range."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        _LOGGER.warning("worker_knob_invalid_using_default", knob_name=name, default_value=default)
        return default
    if value < minimum or value > maximum:
        _LOGGER.warning("worker_knob_out_of_range_using_default", knob_name=name, default_value=default)
        return default
    return value

def resolve_worker_flags(settings: Settings) -> dict[str, bool]:
    """Resolve the three component toggles, applying the synchronous-bypass rule.

    ``AUDIT_SYNC_FLUSH_MODE=synchronous`` forces the outbox worker off: the API
    tier appends inline in that mode, and a flusher alongside it would be a
    second writer of the append-only chain.
    """
    generation = _env_flag("WORKER_ENABLE_GENERATION", True)
    audit_outbox = _env_flag("WORKER_ENABLE_AUDIT_OUTBOX", True)
    scheduler = _env_flag("WORKER_ENABLE_SCHEDULER", False)

    if audit_outbox and settings.AUDIT_SYNC_FLUSH_MODE == _SYNC_FLUSH_MODE:
        _LOGGER.warning(
            "audit_outbox_disabled_by_sync_flush_mode",
            flush_mode=_SYNC_FLUSH_MODE,
            flag_name="WORKER_ENABLE_AUDIT_OUTBOX",
        )
        audit_outbox = False

    if settings.AUDIT_SYNC_FLUSH_MODE == _SYNC_FLUSH_MODE:
        # Availability consequence of the bypass, surfaced on every boot.
        _LOGGER.warning("audit_sync_mode_active", flush_mode=_SYNC_FLUSH_MODE)

    return {
        "generation": generation,
        "audit_outbox": audit_outbox,
        "scheduler": scheduler,
    }

def _required(provider: object, provider_name: str, component_name: str) -> Callable[..., Any]:
    """Return ``provider`` or fail the assembly naming what production must bind."""
    if provider is None:
        raise WorkerCompositionError(
            f"{component_name} requires the '{provider_name}' provider"
        )
    return provider  # type: ignore[return-value]

def build_components(
    settings: Settings,
    *,
    stop_event: threading.Event,
    database: Database,
    queue: Any,
    deps: WorkerDependencies = WorkerDependencies(),
) -> list[tuple[str, Component]]:
    """Assemble the enabled worker components; pure construction, no threads started.

    Returns ``(name, component)`` pairs in start order: generation, outbox,
    scheduler. Raises :class:`WorkerCompositionError` when an enabled component
    is missing its provider, before anything has been started.
    """
    flags = resolve_worker_flags(settings)
    components: list[tuple[str, Component]] = []

    if flags["generation"]:
        components.append(
            (
                "generation",
                GenerationWorker(
                    _required(deps.uow_factory, "uow_factory", "GenerationWorker"),
                    engine=_required(
                        deps.engine_factory, "engine_factory", "GenerationWorker"
                    )(),
                    source_port=_required(
                        deps.source_port_factory, "source_port_factory", "GenerationWorker"
                    )(settings),
                    queue=queue,
                    notifier=_required(
                        deps.notifier_factory, "notifier_factory", "GenerationWorker"
                    )(settings),
                    stop_event=stop_event,
                ),
            )
        )

    if flags["audit_outbox"]:
        components.append(
            (
                "audit_outbox",
                AuditOutboxWorker(
                    flusher=_required(
                        deps.flusher_factory, "flusher_factory", "AuditOutboxWorker"
                    )(database),
                    uow_factory=_required(
                        deps.uow_factory, "uow_factory", "AuditOutboxWorker"
                    ),
                    settings=settings,
                    stop_event=stop_event,
                ),
            )
        )

    if flags["scheduler"]:
        # Defense-in-depth for the lease invariant: at most one scheduler is ever
        # constructed per process, and only when the topology asks for it.
        uow_factory = _required(deps.uow_factory, "uow_factory", "TemplateScheduler")
        notifier = _required(deps.notifier_factory, "notifier_factory", "TemplateScheduler")(
            settings
        )
        generate_use_case = _required(
            deps.generate_use_case_factory, "generate_use_case_factory", "TemplateScheduler"
        )(uow_factory, notifier)
        schedule_use_case = _required(
            deps.scheduler_use_case_factory, "scheduler_use_case_factory", "TemplateScheduler"
        )(uow_factory, generate_use_case, notifier)
        components.append(
            ("scheduler", TemplateScheduler(schedule_use_case, stop_event=stop_event))
        )

    return components

def _block_signals_in_this_thread() -> None:
    """Keep SIGTERM/SIGINT on the main thread so a loop is never interrupted mid-cycle."""
    if threading.current_thread() is threading.main_thread():
        return
    masking = getattr(signal, "pthread_sigmask", None)
    if masking is None:
        return
    try:
        masking(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    except (ValueError, OSError):
        # A refusal only means the inherited disposition applies; the main
        # thread's handler still owns shutdown.
        pass

def _start_component_thread(component: Component, name: str) -> threading.Thread:
    """Run ``component.run_forever`` in a named daemon thread that reports its own exit."""

    def _target() -> None:
        _block_signals_in_this_thread()
        _LOGGER.info("worker_component_started", component=name)
        try:
            component.run_forever()
        except BaseException as exc:  # noqa: BLE001 - a dead loop must be visible, not silent
            _LOGGER.error(
                "worker_component_crashed",
                component=name,
                error_type=type(exc).__name__,
            )
        else:
            _LOGGER.info("worker_component_stopped", component=name)

    thread = threading.Thread(target=_target, name=f"frg-worker-{name}", daemon=True)
    thread.start()
    return thread

def _start_probe_thread(
    queue: Any, database: Database, stop_event: threading.Event, interval_seconds: int
) -> threading.Thread:
    """Start the sampler that publishes the queue-depth autoscale metric."""

    def _target() -> None:
        _queue_depth_probe(queue, database, stop_event, interval_seconds)

    thread = threading.Thread(target=_target, name="frg-worker-probe", daemon=True)
    thread.start()
    return thread

def _queue_depth_probe(
    queue: Any, database: Database, stop_event: threading.Event, interval_seconds: int
) -> None:
    """Sample queue depth and DB pool utilization until shutdown is requested.

    The event replaces ``sleep`` so a requested shutdown takes effect between
    samples; a sample is a broker ``XLEN`` plus in-memory counters and opens no
    transaction.
    """
    while not stop_event.wait(interval_seconds):
        try:
            depth = int(queue.queue_depth())
        except BaseException:
            _LOGGER.debug("queue_depth_probe_failed")
        else:
            set_queue_depth(depth)
            _LOGGER.info("queue_depth_sample", queue_depth=depth)
        _sample_db_pool_utilization(database)

def _sample_db_pool_utilization(database: Database) -> None:
    """Publish ``checked_out/size`` for the business and audit bulkheads."""
    try:
        stats = database.pool_stats()
    except BaseException:
        _LOGGER.debug("db_pool_stats_probe_failed")
        return
    for pool, counters in stats.items():
        if pool not in _UTILIZED_POOLS:
            continue
        size = counters.get("size") or 0
        if size <= 0:
            continue
        set_db_pool_utilization(pool, counters.get("checked_out", 0) / size)

def _install_signal_handlers(stop_event: threading.Event) -> None:
    """Turn SIGTERM/SIGINT into one ``stop_event``; a second signal only logs."""
    signal_count = 0

    def _handler(signum: int, _frame: Any) -> None:
        nonlocal signal_count
        signal_count += 1
        if signal_count == 1:
            _LOGGER.info("worker_shutdown_requested", signal_name=_signal_name(signum))
            stop_event.set()
            return
        # The drain ceiling is the hard guarantee and the orchestrator's
        # stop_grace_period sends SIGKILL past it; exiting here would abandon an
        # in-flight transaction, so the second signal is observation only.
        _LOGGER.warning(
            "worker_forced_drain",
            signal_name=_signal_name(signum),
            signal_count=signal_count,
        )

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, _handler)

def _signal_name(signum: int) -> str:
    """Signal name for log context; falls back to the number when unmapped."""
    try:
        return signal.Signals(signum).name
    except ValueError:
        return str(signum)

def _write_ready_file() -> str | None:
    """Create the readiness marker so the healthcheck can tell "alive" from "ready"."""
    path = os.environ.get(_READY_FILE_ENV, _DEFAULT_READY_FILE)
    try:
        # O_TRUNC rather than O_EXCL: a marker left by a killed predecessor must
        # be overwritten rather than block the new process from becoming ready.
        fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, _READY_FILE_MODE)
    except OSError as exc:
        _LOGGER.warning("worker_ready_file_unavailable", error_type=type(exc).__name__)
        return None
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.chmod(path, _READY_FILE_MODE)
    except OSError as exc:
        _LOGGER.warning("worker_ready_file_write_failed", error_type=type(exc).__name__)
        return None
    finally:
        os.close(fd)
    return path

def _remove_ready_file(path: str | None) -> None:
    """Drop the readiness marker during teardown so a restart never reads a stale one."""
    if path is None:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _LOGGER.warning("worker_ready_file_remove_failed", error_type=type(exc).__name__)

def _drain(threads: list[threading.Thread], drain_seconds: int) -> None:
    """Join every thread within one shared ceiling, naming any that outlive it."""
    deadline = time.monotonic() + drain_seconds
    for thread in threads:
        thread.join(timeout=max(deadline - time.monotonic(), 0.0))
        if thread.is_alive():
            _LOGGER.warning(
                "worker_component_join_timeout",
                thread_name=thread.name,
                drain_seconds=drain_seconds,
            )

def main() -> None:
    """Run the worker deployable: exit 0 after a clean drain, exit 1 on boot failure.

    Ordering is contractual: configuration → logging → database → queue →
    metrics → components → signals → wait → drain → teardown. A dependency that
    cannot be reached at boot fails the process *before* any thread exists, so
    the orchestrator's ``depends_on``/healthcheck gate observes exit 1 rather
    than a half-started container.
    """
    stage: str = "config"
    ready_file: str | None = None
    database: Database | None = None
    queue: Any = None
    threads: list[threading.Thread] = []
    drain_seconds = _BOOT_FAILURE_DRAIN_SECONDS
    stop_event = threading.Event()

    try:
        settings = get_settings()
        stage = "logging"
        configure_logging(settings)
        flags = resolve_worker_flags(settings)
        drain_seconds = settings.GRACEFUL_SHUTDOWN_SECONDS

        stage = "database"
        database = Database(settings)
        if not database.check_health():
            raise ConnectionError("primary database did not answer the health probe")

        stage = "queue"
        queue = RedisQueue(settings)
        if not queue.ping():
            raise ConnectionError("queue broker did not answer the health probe")

        stage = "metrics"
        start_metrics_server(settings.METRICS_PORT, _METRICS_BIND_ADDRESS)

        stage = "components"
        components = build_components(
            settings,
            stop_event=stop_event,
            database=database,
            queue=queue,
        )

        stage = "start"
        for name, component in components:
            threads.append(_start_component_thread(component, name))
        probe_interval = _env_int(
            "WORKER_QUEUE_PROBE_SECONDS",
            _QUEUE_PROBE_DEFAULT_INTERVAL_SECONDS,
            _QUEUE_PROBE_MIN_INTERVAL_SECONDS,
            _QUEUE_PROBE_MAX_INTERVAL_SECONDS,
        )
        threads.append(_start_probe_thread(queue, database, stop_event, probe_interval))

        ready_file = _write_ready_file()
        _install_signal_handlers(stop_event)

        _LOGGER.info(
            "worker_ready",
            pid=os.getpid(),
            generation_enabled=flags["generation"],
            audit_outbox_enabled=flags["audit_outbox"],
            scheduler_enabled=flags["scheduler"],
            component_count=len(components),
            drain_seconds=drain_seconds,
            metrics_addr=f"{_METRICS_BIND_ADDRESS}:{settings.METRICS_PORT}",
            ready_file=ready_file,
        )

        stop_event.wait()
        _LOGGER.info("worker_draining", drain_seconds=drain_seconds)
    except Exception as exc:
        # Stage and exception class only: driver messages interpolate the DSN,
        # and a rendered traceback discloses deployment paths (CWE-209).
        _LOGGER.error(
            "worker_boot_failed",
            stage=stage,
            error_type=type(exc).__name__,
            threads_started=len(threads),
        )
        _teardown(threads, ready_file, queue, database, drain_seconds=drain_seconds)
        sys.exit(1)

    _LOGGER.info("worker_stopped", components_joined=len(threads))
    _teardown(threads, ready_file, queue, database, drain_seconds=drain_seconds)

def _teardown(
    threads: list[threading.Thread],
    ready_file: str | None,
    queue: Any,
    database: Database | None,
    *,
    drain_seconds: int,
) -> None:
    """Drain every loop, then release the broker and the pools in that order."""
    _drain(threads, drain_seconds)
    _remove_ready_file(ready_file)
    stop_metrics_server()
    if queue is not None:
        try:
            queue.aclose()
        except BaseException as exc:
            _LOGGER.warning("queue_close_failed", error_type=type(exc).__name__)
    if database is not None:
        # Exactly one dispose, and only after every join: disposing earlier
        # would roll back a transaction still in flight and strand outbox rows.
        database.dispose()

if __name__ == "__main__":
    main()
