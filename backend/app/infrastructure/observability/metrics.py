"""Prometheus metric registry and the non-public ``/metrics`` listener.

Single source of truth for every metric name, label set and histogram bucket in
the Financial Report Generation backend. Instrumented peers
(``circuit_breaker``, ``redis_queue``, ``generation_worker``,
``audit_outbox_worker``, ``db/session``, ``runner``) import these definitions and
mutate them only through the helpers below; they never construct metrics
themselves. Nothing in ``app.domain`` or ``app.application`` imports this module.

Alert rules (§8.3) — the authoritative copy lives in the Alertmanager rule YAML;
``ALERT_THRESHOLDS`` below is documentation so code and operator config agree:

* p95 generation duration > 10 s for 5 m -> WARN. The PromQL must exclude
  ``outcome="empty"`` — legitimate empty periods are not errors::

      histogram_quantile(0.95, sum(rate(frg_generation_duration_seconds_bucket
          {outcome!="empty"}[5m])) by (le)) > 10

* async queue depth > 100 -> page on-call.
* autoscaling (§11): scale up above 50, scale down below 10 (minimum 2 workers).
* circuit breaker: ``frg_circuit_breaker_state > 1`` means open
  (0=closed, 1=half_open, 2=open).

Label invariants — a violation is a CWE-359 / CWE-400 defect, not a style note:

* No user identifier, report id, entity name, account code or monetary value may
  ever be used as a label value. Labels are copied verbatim into a long-lived,
  lower-trust TSDB.
* ``route`` labels must be the *matched route template*
  (``/api/v1/reports/{report_id}``), never ``request.url.path``. A raw path
  creates unbounded series and exhausts Prometheus memory within hours.
* Every label value is drawn from the finite enumerations below; unknown values
  are coerced to ``"other"`` rather than emitted verbatim.

Process model: the API, worker and scheduler are separate deployables, each with
its own in-process registry served from its own port. The ``service`` label
(from ``SERVICE_NAME``) disambiguates them at query time; there is no shared
registry and no IPC. ``/metrics`` is never mounted on the public ASGI app — the
exposition body enumerates internal routes and error ratios (§5.4/§5.6), so
network isolation plus the unpublished ``METRICS_PORT`` is the control.

Tests mutating these metrics mutate the process-global registry; scope
assertions to a private ``prometheus_client.CollectorRegistry`` or reset
``REGISTRY._names_to_collectors`` between cases.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
import types
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Iterator

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

from app.config import get_settings

logger = logging.getLogger(__name__)

# The public API listener. /metrics must never share it (see the port guard).
_PUBLIC_API_PORT = 8000

_METRICS_PATH = "/metrics"
_UNMATCHED_ROUTE = "__unmatched__"
_MAX_ROUTE_LABEL_LENGTH = 200

_REPORT_TYPES = frozenset(
    {
        "income_statement",
        "balance_sheet",
        "cash_flow",
        "trial_balance",
        "general_ledger",
        "custom",
        "other",
    }
)
_MODES = frozenset({"sync", "async"})
_OUTCOMES = frozenset({"success", "empty", "error", "cancelled"})
_EVENTS = frozenset({"generated", "approved", "rejected", "exported", "archived", "other"})
_EVENT_OUTCOMES = frozenset({"success", "error", "denied"})
_EXPORT_FORMATS = frozenset({"pdf", "csv", "xlsx", "other"})
_EXPORT_OUTCOMES = frozenset({"success", "error"})
_IDEMPOTENCY_OUTCOMES = frozenset({"replay", "conflict"})
_POOLS = frozenset({"primary", "audit", "other"})
_BREAKER_STATES = frozenset({0, 1, 2})

GENERATION_DURATION = Histogram(
    "frg_generation_duration_seconds",
    "Report generation wall-clock duration",
    ["report_type", "mode", "outcome"],
    # §8.3 contract: the p95 alert's histogram_quantile() depends on these exact
    # boundaries; a silent change breaks alerting semantics.
    buckets=(0.5, 1, 2, 5, 10, 30, 60),
)

REPORT_EVENTS = Counter(
    "frg_report_events_total", "Report lifecycle events", ["event", "outcome"]
)
EXPORTS_TOTAL = Counter("frg_exports_total", "Export outcomes", ["format", "outcome"])
AUTH_EVENTS = Counter("frg_auth_events_total", "Auth outcomes", ["outcome"])
HTTP_REQUESTS = Counter(
    "frg_http_requests_total", "HTTP responses", ["method", "route", "status"]
)
HTTP_LATENCY = Histogram(
    "frg_http_request_duration_seconds",
    "HTTP latency",
    ["method", "route"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10),
)
RATE_LIMITED = Counter("frg_rate_limited_total", "429 responses", ["route"])
IDEMPOTENCY_REPLAYS = Counter(
    "frg_idempotency_replays_total", "replay|conflict", ["outcome"]
)

ACTIVE_JOBS = Gauge("frg_active_generation_jobs", "Jobs currently executing")
QUEUE_DEPTH = Gauge("frg_async_queue_depth", "Pending async jobs")
DB_POOL_UTILIZATION = Gauge("frg_db_pool_utilization_ratio", "checked_out/size", ["pool"])
BREAKER_STATE = Gauge("frg_circuit_breaker_state", "0=closed 1=half_open 2=open", ["name"])
OUTBOX_DEPTH = Gauge("frg_audit_outbox_depth", "Unflushed audit outbox rows")

METRIC_ERRORS = Counter(
    "frg_metric_collection_errors_total",
    "Swallowed metric emission failures",
    ["metric"],
)

# Informational only — Alertmanager rule YAML is the enforcement authority.
# Frozen so a stray write fails loudly instead of silently retuning alerting.
ALERT_THRESHOLDS = types.MappingProxyType(
    {
        "generation_p95_seconds": 10.0,
        "generation_p95_window": "5m",
        "queue_depth_page": 100,
        "queue_scale_up": 50,
        "queue_scale_down": 10,
    }
)

_METRICS_SERVER: ThreadingHTTPServer | None = None
_METRICS_SERVER_LOCK = threading.Lock()

def _coerce(value: str, allowed: frozenset[str], fallback: str, label: str) -> str:
    """Map a caller-supplied label value onto the bounded enumeration."""
    if value in allowed:
        return value
    logger.warning("unexpected metric label value for %s; coerced to %r", label, fallback)
    return fallback

def _safe(metric_name: str, emit: Callable[[], None]) -> None:
    """Run one metric emission, swallowing failure so observability never 500s."""
    try:
        emit()
    except Exception as exc:
        logger.warning(
            "metric emission failed",
            extra={"metric": metric_name, "exc_type": type(exc).__name__, "exc": str(exc)},
        )
        try:
            METRIC_ERRORS.labels(metric=metric_name).inc()
        except Exception:  # pragma: no cover - the registry itself is unusable
            logger.warning("metric error counter could not be incremented")

def metrics_response() -> tuple[bytes, str]:
    """Return the Prometheus exposition body and its content type."""
    return generate_latest(REGISTRY), CONTENT_TYPE_LATEST

class _MetricsRequestHandler(BaseHTTPRequestHandler):
    """Minimal GET/HEAD handler for the exposition endpoint; serves nothing else."""

    server_version = "frg-metrics"

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler naming
        if self.path.split("?", 1)[0] != _METRICS_PATH:
            self.send_response(404)
            self.end_headers()
            return
        try:
            body, content_type = metrics_response()
        except Exception as exc:
            logger.warning("metrics scrape failed: %s", exc)
            self.send_response(500)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler naming
        self.do_GET()

    def log_message(self, format: str, *args: object) -> None:
        """Keep scrape traffic out of application logs; no request data echoed."""
        logger.debug("metrics server: " + format, *args)

def start_metrics_server(port: int | None = None, bind_address: str = "127.0.0.1") -> None:
    """Start the non-public ``/metrics`` listener on a daemon thread.

    Never called at import time; the deployable's startup hook calls it inside a
    try/except so a bind failure cannot abort the process lifespan.
    """
    global _METRICS_SERVER

    if port is None:
        port = get_settings().METRICS_PORT

    if not 1024 <= port <= 65535:
        raise ValueError(f"metrics port {port} is outside the usable range [1024, 65535]")
    if port == _PUBLIC_API_PORT:
        raise ValueError(
            "metrics port must not equal the public API port; /metrics would leak "
            "route inventory and error rates onto the public listener"
        )

    with _METRICS_SERVER_LOCK:
        if _METRICS_SERVER is not None:
            logger.warning(
                "metrics server already running on port %s", _METRICS_SERVER.server_port
            )
            return
        try:
            server = ThreadingHTTPServer((bind_address, port), _MetricsRequestHandler)
        except OSError as exc:
            logger.warning(
                "metrics server could not bind %s:%s (%s); /metrics unavailable until restart",
                bind_address,
                port,
                exc,
            )
            return
        server.daemon_threads = True
        _METRICS_SERVER = server

    threading.Thread(target=server.serve_forever, name="frg-metrics", daemon=True).start()

    if get_settings().is_production:
        logger.info("metrics server listening on %s:%s%s", bind_address, port, _METRICS_PATH)
    else:
        logger.warning(
            "Metrics server bound to %s:%s — verify this interface is not externally reachable",
            bind_address,
            port,
        )

def stop_metrics_server() -> None:
    """Stop the metrics listener if one is running; safe to call repeatedly."""
    global _METRICS_SERVER

    with _METRICS_SERVER_LOCK:
        server, _METRICS_SERVER = _METRICS_SERVER, None

    if server is None:
        return
    try:
        server.shutdown()
        server.server_close()
    except Exception as exc:
        logger.warning("metrics server shutdown failed: %s", exc)

class _GenerationOutcome:
    """Handle yielded by :func:`observe_generation` so callers refine the outcome."""

    __slots__ = ("outcome",)

    def __init__(self) -> None:
        self.outcome = "success"

    def mark_empty(self) -> None:
        """Record the §7 empty-result path: counted as ``empty``, never ``error``."""
        self.outcome = "empty"

    def mark_cancelled(self) -> None:
        """Record a server-side cancellation (session timeout, aborted job)."""
        self.outcome = "cancelled"

@contextmanager
def observe_generation(report_type: str, mode: str) -> Iterator[_GenerationOutcome]:
    """Time a generation run and emit its duration histogram plus event counter.

    Yields a :class:`_GenerationOutcome` handle: call ``mark_empty()`` or
    ``mark_cancelled()`` inside the block to refine the recorded outcome. An
    exception records ``error`` (``asyncio.CancelledError`` records
    ``cancelled``) and re-raises — the caller's exception mapping is untouched.
    """
    bounded_type = _coerce(report_type, _REPORT_TYPES, "other", "report_type")
    bounded_mode = _coerce(mode, _MODES, "sync", "mode")
    outcome = _GenerationOutcome()
    started = time.perf_counter()

    _safe("frg_active_generation_jobs", ACTIVE_JOBS.inc)
    try:
        yield outcome
    except asyncio.CancelledError:
        outcome.outcome = "cancelled"
        raise
    except Exception:
        outcome.outcome = "error"
        raise
    finally:
        elapsed = time.perf_counter() - started
        result = outcome.outcome if outcome.outcome in _OUTCOMES else "error"
        _safe(
            "frg_generation_duration_seconds",
            lambda: GENERATION_DURATION.labels(
                report_type=bounded_type, mode=bounded_mode, outcome=result
            ).observe(elapsed),
        )
        _safe("frg_active_generation_jobs", ACTIVE_JOBS.dec)
        event_outcome = "success" if result in ("success", "empty") else "error"
        _safe(
            "frg_report_events_total",
            lambda: REPORT_EVENTS.labels(event="generated", outcome=event_outcome).inc(),
        )

def record_report_event(event: str, outcome: str = "success") -> None:
    """Count a report lifecycle event (generated/approved/rejected/...)."""
    bounded_event = _coerce(event, _EVENTS, "other", "event")
    bounded_outcome = _coerce(outcome, _EVENT_OUTCOMES, "error", "outcome")
    _safe(
        "frg_report_events_total",
        lambda: REPORT_EVENTS.labels(event=bounded_event, outcome=bounded_outcome).inc(),
    )

def record_export(fmt: str, outcome: str) -> None:
    """Count an export both per format and as an ``exported`` lifecycle event."""
    bounded_format = _coerce(fmt, _EXPORT_FORMATS, "other", "format")
    bounded_outcome = _coerce(outcome, _EXPORT_OUTCOMES, "error", "outcome")
    _safe(
        "frg_exports_total",
        lambda: EXPORTS_TOTAL.labels(format=bounded_format, outcome=bounded_outcome).inc(),
    )
    _safe(
        "frg_report_events_total",
        lambda: REPORT_EVENTS.labels(event="exported", outcome=bounded_outcome).inc(),
    )

def record_auth_event(outcome: str) -> None:
    """Count an authentication outcome (``success``, ``error`` or ``denied``)."""
    bounded_outcome = _coerce(outcome, _EVENT_OUTCOMES, "error", "outcome")
    _safe(
        "frg_auth_events_total",
        lambda: AUTH_EVENTS.labels(outcome=bounded_outcome).inc(),
    )

def _bounded_route(route: str) -> str:
    """Keep the ``route`` label bounded; reject anything that is not a template.

    Resolved URLs (``/api/v1/reports/8f3c2a``) are indistinguishable from real
    templates here, so callers must pass the matched route pattern; anything
    malformed, over-long or non-absolute collapses to ``__unmatched__`` so no
    unbounded series is minted.
    """
    if not route.startswith("/") or len(route) > _MAX_ROUTE_LABEL_LENGTH:
        return _UNMATCHED_ROUTE
    return route

def record_http(method: str, route: str, status: int, duration_seconds: float) -> None:
    """Record one HTTP response's count and latency.

    ``route`` MUST be the matched route template (e.g.
    ``/api/v1/reports/{report_id}``), never ``request.url.path``; pass
    ``"__unmatched__"`` when no route matched (404).
    """
    bounded_route = _bounded_route(route)
    status_label = str(int(status))
    verb = method.upper()
    _safe(
        "frg_http_requests_total",
        lambda: HTTP_REQUESTS.labels(
            method=verb, route=bounded_route, status=status_label
        ).inc(),
    )
    _safe(
        "frg_http_request_duration_seconds",
        lambda: HTTP_LATENCY.labels(method=verb, route=bounded_route).observe(
            max(duration_seconds, 0.0)
        ),
    )

def record_rate_limited(route: str) -> None:
    """Count a 429 response for a route (drives rate-limit alerting)."""
    bounded_route = _bounded_route(route)
    _safe(
        "frg_rate_limited_total",
        lambda: RATE_LIMITED.labels(route=bounded_route).inc(),
    )

def note_idempotency(outcome: str) -> None:
    """Count an idempotency-key replay or conflict."""
    bounded_outcome = _coerce(outcome, _IDEMPOTENCY_OUTCOMES, "conflict", "outcome")
    _safe(
        "frg_idempotency_replays_total",
        lambda: IDEMPOTENCY_REPLAYS.labels(outcome=bounded_outcome).inc(),
    )

def set_active_jobs(value: int) -> None:
    """Set active generation jobs from the authoritative worker-pool count."""
    _safe("frg_active_generation_jobs", lambda: ACTIVE_JOBS.set(float(value)))

def set_queue_depth(value: int) -> None:
    """Set async queue depth from ``redis_queue.queue_depth()`` (never inc)."""
    _safe("frg_async_queue_depth", lambda: QUEUE_DEPTH.set(float(value)))

def set_outbox_depth(value: int) -> None:
    """Set unflushed audit-outbox rows from the worker's ``COUNT`` (never inc)."""
    _safe("frg_audit_outbox_depth", lambda: OUTBOX_DEPTH.set(float(value)))

def set_db_pool_utilization(pool: str, ratio: float) -> None:
    """Set ``checked_out/size`` for a named pool (`primary` or `audit` bulkhead)."""
    bounded_pool = _coerce(pool, _POOLS, "other", "pool")
    bounded_ratio = min(max(float(ratio), 0.0), 1.0)
    _safe(
        "frg_db_pool_utilization_ratio",
        lambda: DB_POOL_UTILIZATION.labels(pool=bounded_pool).set(bounded_ratio),
    )

def set_breaker_state(name: str, state: int) -> None:
    """Set breaker state (0=closed, 1=half_open, 2=open) keyed by breaker name.

    ``name`` is a registered breaker identifier (`erp_gl`, `pdf_service`, ...),
    never a URL or resource identifier. An unknown state value reports as open so
    a broken producer cannot mask an outage (`> 1` still alerts).
    """
    breaker = name.replace(" ", "_").lower() or "unknown"
    bounded_state = state if state in _BREAKER_STATES else 2
    _safe(
        "frg_circuit_breaker_state",
        lambda: BREAKER_STATE.labels(name=breaker).set(float(bounded_state)),
    )
