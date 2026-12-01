"""Liveness/readiness surface: ``GET /health`` (§8.4, capability #15).

Interface-adapter module. It owns no business logic: it fans out five read-only
probes (primary database, cache, queue broker, upstream source registry, audit
outbox), folds the results into one status document, and picks the HTTP code the
load balancer acts on. It never opens a business transaction, never reads
financial data, and never writes.

Status-code contract — the whole point of the endpoint:

===========================  =========  =========================================
``status``                   code       Load-balancer behaviour
===========================  =========  =========================================
``ok``                       200        serve traffic
``degraded``                 200        serve traffic; cache/broker are bypassed
``unavailable``              503        drain this instance
``starting``                 503        do not route yet (lifespan incomplete)
===========================  =========  =========================================

A wedged process is not this endpoint's problem: if the handler never answers,
the probe times out and the LB evicts the instance. 503 means "alive, but not
safe to serve", and it is reserved for a *critical* dependency being ``down`` —
the primary database, or the upstream-source registry (§6.4: an unavailable
required GL/ERP adapter makes generation impossible). Redis and the queue
broker are non-critical by design, because the system degrades gracefully
without them (bypass cache; synchronous generation with a timeout warning) and
must not be pulled out of the pool for a dependency it can serve around.

Security posture (unauthenticated by necessity, so deliberately information-
poor):

* The body carries enum statuses, integers, and detail strings drawn from a
  fixed allowlist. Exception text is *classified*, never echoed: ``str(exc)``
  from a driver can carry a DSN, a credential segment, or an internal host
  (CWE-200, CWE-209). A scrubbing pass runs over every free-text field as a
  second line of defense.
* Adapter names are re-checked against the registry's own ``[a-z0-9._-]``
  allowlist before serialization; anything else is dropped, not echoed.
* ``version`` is a static semver constant — no build metadata, interpreter
  version, or environment interpolation (CWE-540).
* Responses are uncacheable: a cached "healthy" served during an outage is a
  safety-critical misconfiguration.
* The full metric set stays on the non-public ``:8001/metrics`` listener.

Amplification control: probes are memoized per process for
``CACHE_TTL_SECONDS`` behind a lock, and the cache is consulted *before* any
probe I/O, so an aggressive probe cadence costs one connection checkout per
window rather than one per request (CWE-400, CWE-770). Each probe additionally
runs under its own ``asyncio.wait_for`` budget so a hung dependency surfaces as
``unknown``/``degraded`` instead of consuming the request. The 503 carries
``Retry-After`` to keep probing LBs from hammering a struggling instance.

The database probe uses the **primary** pool exclusively — never the audit
bulkhead — so health checking can neither starve audit flushes nor be falsely
failed by audit-pool saturation.

Wiring: the composition root calls :func:`configure_health` during lifespan
startup with the already-constructed adapters and flips the gate with
:func:`mark_ready` once every subsystem is up. The router is included twice
(``/health`` for the LB convention, ``/api/v1/health`` for the Admin
``SystemHealthPage``) and serves the identical handler both times. Both mounts
must be listed verbatim — not as a prefix — in the auth and rate-limit
middleware exemption tables.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import structlog
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import text

from app.application.ports.cache_port import CachePort
from app.application.ports.queue_port import QueuePort
from app.infrastructure.data_sources.registry import SourceRegistry
from app.infrastructure.db.session import Database

__all__ = [
    "APP_VERSION",
    "CACHE_TTL_SECONDS",
    "DEPENDENCY_KEYS",
    "DepStatus",
    "HealthResponse",
    "clear_health_cache",
    "configure_health",
    "health",
    "mark_ready",
    "mark_starting",
    "router",
]

_LOG = structlog.get_logger(__name__)

# Public build identity only: no VCS hash, no build timestamp, no interpreter.
APP_VERSION: Final[str] = "1.0.0"

# Top of the documented 1-2 s window, so any two probes inside 2 s share one
# probe set; still short enough that an outage is reported on the next interval.
CACHE_TTL_SECONDS: Final[float] = 2.0

_PROBE_TIMEOUT_SECONDS: Final[dict[str, float]] = {
    "database": 0.200,
    "redis": 0.100,
    "queue": 0.150,
    "data_sources": 0.200,
    "audit_outbox": 0.150,
}

_OUTBOX_AGE_DEGRADED_SECONDS: Final[int] = 30
# Beyond this many dead-lettered rows the flusher is not merely slow, it is
# losing events — the WARN line is the alerting hook (§8.3).
_OUTBOX_DEAD_LETTER_WARN_DEPTH: Final[int] = 100

_MAX_DETAIL_CHARS: Final[int] = 128

# Never interpolated into the response: DSNs, IPv4/IPv6 literals, host:port
# pairs, and credential assignments. Applied as a final scrub even though the
# allowlist below should already have removed any of it.
_SCRUB_RE: Final[re.Pattern[str]] = re.compile(
    r"[a-z][a-z0-9+.-]*://\S*"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"
    r"|\[[0-9a-f:]+\](?::\d+)?"
    r"|\b[\w.-]*\.(?:internal|local|intra|corp|lan)(?::\d+)?\b"
    r"|\b[\w.-]+(?:host|server|node)[\w.-]*(?::\d+)?\b"
    r"|(?:"
    r"password|passwd|pwd|secret|token|api[_-]?key|dsn|user|username|authorization"
    r")\s*[=:]\s*\S+",
    re.IGNORECASE,
)

# Classification table: first match wins, and the *value* is what reaches the
# wire. Keys are matched against the lower-cased exception text; the matched
# text itself is discarded.
_DETAIL_TOKENS: Final[tuple[tuple[tuple[str, ...], str], ...]] = (
    (("refused", "econnrefused"), "connection refused"),
    (("timed out", "timeout", "deadline"), "timeout"),
    (
        ("authentication", "password", "permission denied", "authorization", "28p0"),
        "authentication failed",
    ),
    (
        (
            "unreachable",
            "no route",
            "not known",
            "name resolution",
            "network is down",
            "eof occurred",
            "connection reset",
            "closed",
        ),
        "unreachable",
    ),
    (
        ("pool timeout", "queue limit", "maximum connections"),
        "connection pool exhausted",
    ),
    (("not configured", "not initialized", "unavailable"), "dependency not configured"),
)
_DETAIL_FALLBACK: Final[str] = "unavailable"
_DETAIL_TIMEOUT: Final[str] = "timeout"

# The registry's own name allowlist, re-asserted here so a registry regression
# cannot widen what the unauthenticated body leaks.
_ADAPTER_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9._-]{1,64}")

# Single monitoring read, three aggregates, no per-row iteration. MIN gives the
# oldest pending row, i.e. the flush-lag that breaches the 30 s criterion.
# Constants only — nothing caller-supplied reaches this statement.
_OUTBOX_QUERY: Final = text(
    """
    SELECT
        COUNT(*) FILTER (WHERE status = 'pending') AS pending_depth,
        COALESCE(
            EXTRACT(EPOCH FROM now() - MIN(created_at_utc))
            FILTER (WHERE status = 'pending'), 0
        ) AS oldest_pending_seconds,
        COUNT(*) FILTER (WHERE status IN ('dead_letter', 'failed')) AS dead_letter_depth
    FROM audit_outbox
    """
)

DEPENDENCY_KEYS: Final[tuple[str, ...]] = (
    "database",
    "redis",
    "queue",
    "data_sources",
    "audit_outbox",
)

# Dependencies whose being "down" removes the instance from the pool.
_CRITICAL_KEYS: Final[frozenset[str]] = frozenset({"database", "data_sources"})

_NO_STORE: Final[str] = "no-store, no-cache, must-revalidate"


def _scrub(value: str) -> str:
    """Redact infrastructure identifying material and clamp to the detail budget."""
    cleaned = _SCRUB_RE.sub("[redacted]", value).strip()
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned[:_MAX_DETAIL_CHARS] or None


def _safe_detail(exc: BaseException | None) -> str:
    """Map an exception onto the static detail allowlist, echoing nothing of its own."""
    if exc is None:
        return _DETAIL_FALLBACK
    probe = f"{type(exc).__name__} {exc}".lower()
    for needles, token in _DETAIL_TOKENS:
        if any(needle in probe for needle in needles):
            return token
    return _DETAIL_FALLBACK


def _elapsed_ms(started: float) -> int:
    """Integer milliseconds since a ``time.monotonic()`` reading."""
    return max(0, int((time.monotonic() - started) * 1000))


def _as_int(value: Any) -> int:
    """Numeric readout for the health body, coerced from Decimal/int/None."""
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _as_latency(value: Any) -> int | None:
    """Coerce a probe latency to int milliseconds, or None when unreported."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(0, int(value))


class DepStatus(BaseModel):
    """One dependency's slice of the health document."""

    status: Literal["up", "degraded", "down", "unknown"]
    latency_ms: int | None = None
    detail: str | None = None
    # Populated for data_sources only: the Admin triage table renders both the
    # registered adapter names and each adapter's own status.
    registered_adapters: list[str] | None = None
    adapters: dict[str, DepStatus] | None = None

    @field_validator("detail", mode="before")
    @classmethod
    def _sanitize_detail(cls, value: Any) -> Any:
        """Force every detail string through the scrubber and the length clamp."""
        if value is None or isinstance(value, str):
            return None if value is None else _scrub(value)
        raise ValueError("detail must be a string or None")


class HealthResponse(BaseModel):
    """Body of ``GET /health``."""

    status: Literal["ok", "degraded", "unavailable", "starting"]
    dependencies: dict[str, DepStatus] = Field(default_factory=dict)
    version: str
    uptime_seconds: int = Field(ge=0)

    @model_validator(mode="after")
    def _enforce_contract(self) -> "HealthResponse":
        """Keep the document internally consistent so no LB can mis-read it."""
        if self.status == "starting":
            if self.dependencies:
                raise ValueError("starting response must not report dependencies")
            return self
        if set(self.dependencies) != set(DEPENDENCY_KEYS):
            raise ValueError("dependencies must report exactly the known key set")
        if self.status == "unavailable" and not any(
            dep.status == "down" for dep in self.dependencies.values()
        ):
            raise ValueError("unavailable requires a dependency reporting down")
        return self


def _not_wired() -> DepStatus:
    """Report a dependency the composition root never supplied as undetermined."""
    return DepStatus(status="unknown", detail="dependency not configured")


@dataclass(slots=True)
class _Wiring:
    """Adapter instances injected by the composition root."""

    database: Database | None = None
    cache: CachePort | None = None
    queue: QueuePort | None = None
    sources: SourceRegistry | None = None


@dataclass(slots=True)
class _HealthState:
    """Mutable module state: wiring, readiness gate, and the probe memo."""

    wiring: _Wiring = field(default_factory=_Wiring)
    ready: bool = False
    started_at: float = field(default_factory=time.monotonic)
    cache: tuple[float, int, dict[str, Any]] | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


_state = _HealthState()


def configure_health(
    *,
    database: Database | None = None,
    cache: CachePort | None = None,
    queue: QueuePort | None = None,
    sources: SourceRegistry | None = None,
) -> None:
    """Bind the probes to live adapters; callable again to re-point them."""
    _state.wiring = _Wiring(
        database=database, cache=cache, queue=queue, sources=sources
    )
    clear_health_cache()


def mark_ready() -> None:
    """Open the readiness gate once lifespan startup has completed."""
    _state.ready = True
    clear_health_cache()


def mark_starting() -> None:
    """Close the readiness gate again (shutdown drain, or before startup)."""
    _state.ready = False
    clear_health_cache()


def clear_health_cache() -> None:
    """Drop the memoized probe result so the next request re-probes."""
    _state.cache = None


async def _guarded(name: str, awaitable: Any) -> DepStatus:
    """Await one probe inside its budget, turning a breach into ``unknown``."""
    try:
        return await asyncio.wait_for(awaitable, timeout=_PROBE_TIMEOUT_SECONDS[name])
    except asyncio.TimeoutError:
        return DepStatus(status="unknown", detail=_DETAIL_TIMEOUT)


async def _probe_database(wiring: _Wiring) -> DepStatus:
    """``SELECT 1`` on the primary pool plus a sanitized utilization readout."""
    database = wiring.database
    if database is None:
        return _not_wired()

    def run() -> DepStatus:
        started = time.monotonic()
        try:
            healthy = database.check_health()
        except Exception as exc:  # noqa: BLE001 — a failing dependency is data, not a 500
            return DepStatus(status="down", detail=_safe_detail(exc))
        latency = _elapsed_ms(started)
        if not healthy:
            return DepStatus(
                status="down", latency_ms=latency, detail="health query failed"
            )
        return DepStatus(
            status="up", latency_ms=latency, detail=_pool_detail(database.pool_stats())
        )

    return await asyncio.to_thread(run)


def _pool_detail(stats: dict[str, dict[str, int]]) -> str | None:
    """Summarize primary-pool occupancy as ``pool 3/20`` — counters only, no sockets."""
    primary = stats.get("primary")
    if not isinstance(primary, dict):
        return None
    size = primary.get("size")
    checked_out = primary.get("checked_out")
    if not isinstance(size, int) or not isinstance(checked_out, int) or size <= 0:
        return None
    detail = f"pool {checked_out}/{size}"
    if primary.get("waits"):
        detail += " waiting"
    return detail


async def _probe_redis(wiring: _Wiring) -> DepStatus:
    """Cache ping; every failure mode is ``degraded`` — callers fall back to the DB."""
    cache = wiring.cache
    if cache is None:
        return _not_wired()

    def run() -> DepStatus:
        started = time.monotonic()
        try:
            if cache.degraded or not cache.ping():
                raise RuntimeError("cache backend unavailable")
            return DepStatus(status="up", latency_ms=_elapsed_ms(started))
        except Exception:  # noqa: BLE001 — non-critical by the §3.4 degradation rule
            return DepStatus(
                status="degraded",
                latency_ms=_elapsed_ms(started),
                detail="cache unavailable, reads bypass cache",
            )

    return await asyncio.to_thread(run)


async def _probe_queue(wiring: _Wiring) -> DepStatus:
    """Broker ping and depth; ``degraded`` because generation runs synchronously."""
    queue = wiring.queue
    if queue is None:
        return _not_wired()

    def run() -> DepStatus:
        started = time.monotonic()
        try:
            if not queue.ping():
                raise RuntimeError("broker unavailable")
            depth = _as_int(queue.queue_depth())
            return DepStatus(
                status="up",
                latency_ms=_elapsed_ms(started),
                detail=f"queue depth {depth}",
            )
        except Exception:  # noqa: BLE001 — a broker that cannot answer is not "down"
            return DepStatus(
                status="degraded",
                latency_ms=_elapsed_ms(started),
                detail="broker unavailable, generation runs synchronously",
            )

    return await asyncio.to_thread(run)


async def _probe_data_sources(wiring: _Wiring) -> DepStatus:
    """Adapter registration and per-adapter health — the generation readiness gate."""
    registry = wiring.sources
    if registry is None:
        return _not_wired()

    def run() -> DepStatus:
        started = time.monotonic()
        try:
            snapshot = registry.overall_health()
        except Exception as exc:  # noqa: BLE001 — registry faults must not 500 the probe
            return DepStatus(status="down", detail=_safe_detail(exc))

        latency = _elapsed_ms(started)
        adapters: dict[str, DepStatus] = {}
        registered: list[str] = []
        required_down = False
        optional_unhealthy = False
        required_unhealthy = False
        for name in sorted(snapshot):
            if _ADAPTER_NAME_RE.fullmatch(name) is None:
                continue
            record = snapshot[name] if isinstance(snapshot[name], dict) else {}
            adapter_status = (
                "up" if record.get("healthy") is True else _adapter_state(record)
            )
            required = record.get("required") is True
            if adapter_status != "up":
                if not required:
                    optional_unhealthy = True
                elif adapter_status == "down":
                    required_down = True
                else:
                    required_unhealthy = True
            registered.append(name)
            adapters[name] = DepStatus(
                status=adapter_status, latency_ms=_as_latency(record.get("latency_ms"))
            )

        if not registered:
            # Registry.readiness() calls an empty set ready; for this endpoint an
            # empty registry means nothing can be generated, which is a failure.
            return DepStatus(
                status="down",
                latency_ms=latency,
                detail="no upstream data source adapter registered",
                registered_adapters=[],
            )
        if required_down:
            return DepStatus(
                status="down",
                latency_ms=latency,
                detail="required data source adapter unavailable",
                registered_adapters=registered,
                adapters=adapters,
            )
        if optional_unhealthy or required_unhealthy:
            return DepStatus(
                status="degraded",
                latency_ms=latency,
                detail="data source adapter health reduced",
                registered_adapters=registered,
                adapters=adapters,
            )
        return DepStatus(
            status="up",
            latency_ms=latency,
            registered_adapters=registered,
            adapters=adapters,
        )

    return await asyncio.to_thread(run)


def _adapter_state(record: dict[str, Any]) -> str:
    """Translate a registry state token onto the health vocabulary."""
    if record.get("state") in (None, "unknown"):
        return "unknown"
    if record.get("stale") is True:
        return "degraded"
    return "down"


async def _probe_audit_outbox(wiring: _Wiring) -> DepStatus:
    """Outbox depth, oldest-pending age, and dead-letter count — primary pool only."""
    database = wiring.database
    if database is None:
        return _not_wired()

    def run() -> DepStatus:
        started = time.monotonic()
        try:
            # primary(), never audit(): the bulkhead must stay untouched (§3.4).
            with database.primary() as session:
                row = session.execute(_OUTBOX_QUERY).mappings().first()
        except Exception as exc:  # noqa: BLE001 — telemetry read, never a 500
            return DepStatus(status="unknown", detail=_safe_detail(exc))
        latency = _elapsed_ms(started)
        if row is None:
            return DepStatus(status="unknown", latency_ms=latency)

        depth = _as_int(row.get("pending_depth"))
        oldest = _as_int(row.get("oldest_pending_seconds"))
        dead_letters = _as_int(row.get("dead_letter_depth"))
        if dead_letters > _OUTBOX_DEAD_LETTER_WARN_DEPTH:
            # Depth alone would look like backlog; dead letters mean loss.
            _LOG.warning(
                "audit_outbox_dead_letters",
                depth=depth,
                dead_letter_depth=dead_letters,
                oldest_pending_seconds=oldest,
            )
        if oldest > _OUTBOX_AGE_DEGRADED_SECONDS:
            return DepStatus(
                status="degraded",
                latency_ms=latency,
                detail="audit outbox flush lagging",
            )
        return DepStatus(
            status="up", latency_ms=latency, detail=f"outbox depth {depth}"
        )

    return await asyncio.to_thread(run)


def _aggregate(dependencies: dict[str, DepStatus]) -> tuple[str, int]:
    """Apply the documented rule: critical-down ⇒ 503, else degraded/unknown ⇒ 200."""
    if any(
        key in _CRITICAL_KEYS and dependencies[key].status == "down"
        for key in dependencies
    ):
        return "unavailable", 503
    if any(dep.status in ("degraded", "unknown") for dep in dependencies.values()):
        return "degraded", 200
    return "ok", 200


async def _run_checks(wiring: _Wiring) -> dict[str, DepStatus]:
    """Fan out all five probes at once so the total budget is the slowest probe."""
    probes = {
        "database": _probe_database(wiring),
        "redis": _probe_redis(wiring),
        "queue": _probe_queue(wiring),
        "data_sources": _probe_data_sources(wiring),
        "audit_outbox": _probe_audit_outbox(wiring),
    }
    results = await asyncio.gather(
        *(_guarded(key, probes[key]) for key in DEPENDENCY_KEYS),
        return_exceptions=True,
    )
    dependencies: dict[str, DepStatus] = {}
    for key, result in zip(DEPENDENCY_KEYS, results):
        if isinstance(result, BaseException):
            # Last-resort containment: a broken probe object must not 500 health.
            dependencies[key] = DepStatus(status="unknown", detail=_safe_detail(result))
        else:
            dependencies[key] = result
    return dependencies


def _uptime_seconds() -> int:
    """Seconds since process start, from the monotonic clock — immune to NTP steps."""
    return max(0, int(time.monotonic() - _state.started_at))


def _status_of(payload: dict[str, Any]) -> str:
    """Read the cached status token without re-validating the model."""
    status = payload.get("status")
    return status if isinstance(status, str) else "unavailable"


def _build_response(status: str, code: int, payload: dict[str, Any]) -> JSONResponse:
    """Serialize with the operational headers every health answer must carry."""
    headers = {
        "Cache-Control": _NO_STORE,
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-Health-Version": APP_VERSION,
    }
    if code == 503:
        # Keeps a struggling instance from being probed past its recovery capacity.
        headers["Retry-After"] = "2"
    return JSONResponse(status_code=code, content=payload, headers=headers)


router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health(request: Request) -> JSONResponse:
    """Answer a readiness probe from the memoized result where one is fresh."""
    cached = _state.cache
    now = time.monotonic()
    if cached is not None and (now - cached[0]) < CACHE_TTL_SECONDS:
        _LOG.debug(
            "health_probe_cached",
            age_ms=int((now - cached[0]) * 1000),
            correlation_id=request.headers.get("X-Request-ID"),
        )
        return _build_response(_status_of(cached[2]), cached[1], cached[2])

    async with _state.lock:
        # Re-read inside the lock: concurrent arrivals at the expiry boundary must
        # produce one probe set, not one per waiting request.
        cached = _state.cache
        now = time.monotonic()
        if cached is not None and (now - cached[0]) < CACHE_TTL_SECONDS:
            return _build_response(_status_of(cached[2]), cached[1], cached[2])

        if not _state.ready:
            payload = HealthResponse(
                status="starting",
                version=APP_VERSION,
                uptime_seconds=_uptime_seconds(),
            ).model_dump()
            _state.cache = (time.monotonic(), 503, payload)
            return _build_response("starting", 503, payload)

        dependencies = await _run_checks(_state.wiring)
        status, code = _aggregate(dependencies)
        payload = HealthResponse(
            status=status,
            dependencies=dependencies,
            version=APP_VERSION,
            uptime_seconds=_uptime_seconds(),
        ).model_dump()
        # uptime_seconds is monotonic-derived and cached with the rest: honest to
        # within the TTL window, and it is a liveness hint rather than a figure.
        _state.cache = (time.monotonic(), code, payload)

    _log_result(status, dependencies, request)
    return _build_response(status, code, payload)


def _log_result(
    status: str, dependencies: dict[str, DepStatus], request: Request
) -> None:
    """Log routine probes at DEBUG; only incidents climb above it (§8.1)."""
    correlation_id = request.headers.get("X-Request-ID")
    if status == "unavailable":
        _LOG.error(
            "health_probe_unavailable",
            failed_critical=[
                key for key, dep in dependencies.items() if dep.status == "down"
            ],
            correlation_id=correlation_id,
        )
    elif status == "degraded":
        _LOG.warning(
            "health_probe_degraded",
            degraded_deps=[
                key
                for key, dep in dependencies.items()
                if dep.status in ("degraded", "unknown")
            ],
            correlation_id=correlation_id,
        )
    else:
        _LOG.debug("health_probe", status=status, correlation_id=correlation_id)
