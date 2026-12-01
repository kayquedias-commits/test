"""Registered upstream data-source adapters: readiness and freshness lookup.

Drivers ring (section 3.1). Constructed explicitly at the composition root during
lifespan startup and injected into the health surface only -- there is no module
singleton and no decorator autoloading, so import order cannot decide which
adapters exist. That explicitness is the interchangeability half of
ports-and-adapters: swapping ``MockGlSource`` for a real GL adapter is a change to
this file's *caller*, never to a use case or controller.

Read by exactly two consumers (section 8.4): the health endpoint, which turns
``readiness()`` into 200-vs-503 plus the per-dependency body, and the response
middleware that copies ``freshness_header_value()`` into ``X-Data-Freshness``
(section 3.4: stale data may never reach a finance user unlabelled). A use case
MUST NOT import this module -- it already holds the single port instance it was
constructed with, and "which sources exist?" is a question only the health
surface has a right to ask.

No financial logic, no persistence, no circuit-breaker state machine: the breaker
lives inside each adapter, and this registry is a passive observer of what
``port.health()`` reports about it. Secret material never passes through here
either -- ``DataSourceConfig`` carries a secret-manager *reference*, and neither
the log payloads nor the health projection serialize it (section 5.5,
CWE-200, CWE-532).
"""

from __future__ import annotations

import math
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import structlog

from app.application.ports.external_data_source_port import (
    FRESHNESS_STALE_WINDOW_MINUTES,
    HEADER_FRESH,
    HEADER_STALE,
    MAX_DETAIL_CODE_CHARS,
    DomainError,
    ExternalDataSourcePort,
)
from app.domain.entities.data_source_config import DataSourceConfig

__all__ = [
    "MAX_REGISTERED_SOURCES",
    "InvalidSourceNameError",
    "RegisteredSource",
    "SourceAlreadyRegisteredError",
    "SourceNotRegisteredError",
    "SourceRegistry",
    "utc_now",
]

# Hard cap on registrations: an unbounded collection inflates the health payload
# and the log volume proportionally to a composition-root bug (CWE-770).
MAX_REGISTERED_SOURCES: int = 32

# Allowlist, not a blocklist: names reach the unauthenticated health body and the
# log stream, so the class excludes uppercase, whitespace and control characters.
# Evaluated via fullmatch, which anchors it -- a substring match would accept
# "gl\x00../../etc/passwd" because it contains a valid prefix (CWE-20, CWE-117).
_SOURCE_NAME_RE = re.compile(r"[a-z0-9._-]{1,64}")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

# Vocabulary from ExternalDataSourcePort.HealthStatus.state; anything else --
# including an adapter that ignores its own contract -- counts as not ready.
_HEALTHY_STATE: str = "ok"
_UNKNOWN_STATE: str = "unknown"

# Only these static fields cross the wire. Deliberately excludes endpoint, host,
# port and credential_reference: a probe body is a status document, not a map of
# the internal network (section 5.4).
_HEALTH_DESCRIPTOR_KEYS: tuple[str, ...] = (
    "schema_contract_id",
    "timeout_seconds",
    "breaker_threshold",
    "freshness_minutes",
)

# Methods a registered object must expose to be usable here. Structural check
# rather than strict isinstance so a test double that does not subclass the ABC
# still registers; read_balances is included because a port without a read method
# is not a port, whatever else it can answer.
_REQUIRED_PORT_METHODS: tuple[str, ...] = ("read_balances", "health", "freshness")

_LOG = structlog.get_logger(__name__)

def utc_now() -> datetime:
    """Return the current timezone-aware UTC instant."""
    return datetime.now(timezone.utc)

class InvalidSourceNameError(DomainError):
    """Registration name is not a string or violates the bounded identifier class."""

    code = "INVALID_SOURCE_NAME"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)

class SourceAlreadyRegisteredError(DomainError):
    """Two adapters claimed the same registry key (composition misconfiguration)."""

    code = "SOURCE_ALREADY_REGISTERED"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)

class SourceNotRegisteredError(DomainError):
    """No adapter is registered under the requested key."""

    code = "SOURCE_NOT_REGISTERED"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)

@dataclass(frozen=True, slots=True)
class RegisteredSource:
    """One wired upstream integration: its port, optional config, readiness gate.

    Lookup entry, not an aggregate root -- ``name`` is a registry key, not a domain
    identity, and the referenced ``DataSourceConfig`` is never mutated here.
    """

    name: str
    port: ExternalDataSourcePort
    config: DataSourceConfig | None
    required_for_readiness: bool

    def __repr__(self) -> str:
        """Redacting repr: config is reported as present-or-absent only (CWE-532).

        The generated dataclass repr would walk into ``DataSourceConfig``, so any
        traceback or DEBUG line naming a registry entry could carry the credential
        reference.
        """
        return (
            f"RegisteredSource(name={self.name!r}, "
            f"port={type(self.port).__name__!r}, "
            f"config={'set' if self.config is not None else None}, "
            f"required={self.required_for_readiness!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

class SourceRegistry:
    """Service locator for registered upstream adapters (health/readiness only).

    Registration runs single-threaded during lifespan startup; every read path is
    reachable concurrently from request threads, so an ``RLock`` guards the mapping
    and the memoized probe snapshot. The lock is never held across a ``port.*()``
    call, which would let one slow upstream starve every concurrent probe.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = utc_now,
        health_cache_s: float = 5.0,
    ) -> None:
        """Build an empty registry with an injectable clock and probe memo TTL."""
        if not callable(clock):
            raise TypeError("clock must be callable")
        # A zero or negative TTL silently disables memoization, turning a 1 s load-
        # balancer scrape into 1 upstream probe per dependency per second -- this
        # endpoint is exactly the one that must not become an amplification vector.
        if isinstance(health_cache_s, bool) or not isinstance(
            health_cache_s, (int, float)
        ):
            raise TypeError("health_cache_s must be a number")
        if not math.isfinite(health_cache_s) or health_cache_s <= 0:
            raise ValueError("health_cache_s must be a finite number greater than 0")

        self._clock = clock
        self._health_cache_s = float(health_cache_s)
        self._sources: dict[str, RegisteredSource] = {}
        self._probe_cache: tuple[float, dict[str, dict[str, Any]]] | None = None
        self._lock = threading.RLock()

    def register(
        self,
        name: str,
        port: ExternalDataSourcePort,
        *,
        config: DataSourceConfig | None = None,
        required_for_readiness: bool = True,
    ) -> None:
        """Add one adapter under ``name``; invalid or duplicate claims fail loudly.

        Raises:
            InvalidSourceNameError: the name is not a bounded ``[a-z0-9._-]`` token.
            SourceAlreadyRegisteredError: the name is taken -- a silently
                overwritten adapter means reports assembled from a source no
                operator chose, with nothing in the health payload to say so.
            DomainError: ``TOO_MANY_SOURCES`` when the registration cap is reached.
            TypeError: a non-string name, a port shape that cannot answer
                health/freshness, or a config that is neither ``None`` nor a
                ``DataSourceConfig``.
        """
        if not isinstance(name, str):
            raise TypeError("name must be a string")
        if _SOURCE_NAME_RE.fullmatch(name) is None:
            # The offending value is never echoed: it is attacker-influenced text
            # and would otherwise be reflected into logs and the error envelope.
            raise InvalidSourceNameError(
                "data-source name must match [a-z0-9._-]{1,64}", {"field": "name"}
            )
        if not isinstance(port, ExternalDataSourcePort) and not all(
            callable(getattr(port, method, None)) for method in _REQUIRED_PORT_METHODS
        ):
            raise TypeError("port must implement read_balances, health and freshness")
        if config is not None and not isinstance(config, DataSourceConfig):
            raise TypeError("config must be a DataSourceConfig or None")

        with self._lock:
            if name in self._sources:
                raise SourceAlreadyRegisteredError(
                    "a data source is already registered under this name",
                    {"field": "name"},
                )
            if len(self._sources) >= MAX_REGISTERED_SOURCES:
                raise DomainError(
                    "the maximum number of registered data sources was reached",
                    "TOO_MANY_SOURCES",
                    {"max_sources": MAX_REGISTERED_SOURCES},
                )
            self._sources[name] = RegisteredSource(
                name=name,
                port=port,
                config=config,
                required_for_readiness=bool(required_for_readiness),
            )
            # Configuration changed, so any memoized probe no longer describes the
            # set the health endpoint must report.
            self._probe_cache = None

        # Only the key and the gate are logged -- never the config object, whose
        # fields include a credential reference and an endpoint (CWE-532).
        _LOG.info("data_source_registered", source=name, required=required_for_readiness)

    def resolve(self, name: str) -> ExternalDataSourcePort:
        """Return the port registered under exactly ``name``; never a fuzzy match."""
        with self._lock:
            entry = self._sources.get(name) if isinstance(name, str) else None
        if entry is None:
            # Typed rather than None: a mis-wired composition must crash loudly, or
            # a generation run silently proceeds against an unintended source.
            raise SourceNotRegisteredError(
                "data source is not registered", {"field": "name"}
            )
        return entry.port

    def registered(self) -> list[str]:
        """Return every registry key, sorted for a deterministic health payload."""
        with self._lock:
            return sorted(self._sources)

    def overall_health(self) -> dict[str, dict[str, Any]]:
        """Probe every source and return the per-dependency health map.

        Probe results are memoized for ``health_cache_s``; freshness is always read
        live, because "how stale is this?" must answer for now and not for five
        seconds ago. No exception from any adapter escapes this method -- a broken
        dependency is data in the payload, never a 500 from the health endpoint.
        """
        with self._lock:
            entries = list(self._sources.values())
            cached = self._probe_cache
            if cached is not None and (time.monotonic() - cached[0]) < self._health_cache_s:
                probes = cached[1]
            else:
                probes = None

        if probes is None:
            probes = {entry.name: self._probe(entry) for entry in entries}
            with self._lock:
                self._probe_cache = (time.monotonic(), probes)

        payload: dict[str, dict[str, Any]] = {}
        for entry in entries:
            record = probes.get(entry.name)
            if record is None:
                record = {
                    "healthy": False,
                    "state": _UNKNOWN_STATE,
                    "latency_ms": 0.0,
                    "required": entry.required_for_readiness,
                }
            # Fresh dicts every call: handing the memoized mapping to callers would
            # let one consumer's mutation corrupt the next probe's baseline.
            merged = dict(self._static_fields(entry))
            merged.update(record)
            header_value, stale = self._freshness(entry)
            merged["freshness"] = header_value
            merged["stale"] = stale
            if not merged["healthy"]:
                _LOG.warning("data_source_unhealthy", source=entry.name)
            if stale:
                _LOG.warning("data_source_stale", source=entry.name)
            payload[entry.name] = merged
        return payload

    def readiness(self) -> tuple[bool, dict[str, dict[str, Any]]]:
        """Return ``(all_required_sources_healthy, per_dependency_map)``.

        Only ``required_for_readiness`` sources gate the 200-vs-503 decision, so an
        optional payroll feed cannot block core GL reporting readiness. An empty
        registry is ready: nothing required is failing.
        """
        payload = self.overall_health()
        ready = all(
            bool(record["healthy"])
            for record in payload.values()
            if record["required"]
        )
        return ready, payload

    def freshness_header_value(self, name: str | None = None) -> str:
        """Return the ``X-Data-Freshness`` wire token for one source or all of them.

        With ``name`` omitted the worst case across every registered source wins --
        one stale contributor is enough to mark a generated report stale -- and an
        empty registry reports ``fresh`` rather than inventing a third token.
        """
        with self._lock:
            if name is None:
                entries = list(self._sources.values())
            else:
                entry = self._sources.get(name) if isinstance(name, str) else None
                if entry is None:
                    raise SourceNotRegisteredError(
                        "data source is not registered", {"field": "name"}
                    )
                entries = [entry]

        for entry in entries:
            header_value, stale = self._freshness(entry)
            if stale:
                return header_value
        return HEADER_FRESH

    def _probe(self, entry: RegisteredSource) -> dict[str, Any]:
        """Call ``port.health()`` once, timed, with every adapter fault contained."""
        started = time.monotonic()
        try:
            status = entry.port.health()
            latency_ms = self._elapsed_ms(started)
            state = getattr(status, "state", None)
            if not isinstance(state, str) or _CONTROL_CHARS_RE.search(state):
                state = _UNKNOWN_STATE
            reported = getattr(status, "is_healthy", None)
            healthy = (
                reported if isinstance(reported, bool) else state == _HEALTHY_STATE
            )
            record: dict[str, Any] = {
                "healthy": healthy,
                "state": state,
                "latency_ms": latency_ms,
                "required": entry.required_for_readiness,
            }
            detail_code = getattr(status, "detail_code", None)
            if (
                isinstance(detail_code, str)
                and detail_code
                and not _CONTROL_CHARS_RE.search(detail_code)
            ):
                record["detail_code"] = detail_code[:MAX_DETAIL_CODE_CHARS]
            return record
        except Exception as exc:  # noqa: BLE001 -- containment is the contract here
            # The port says health() must never raise; when one does, this shield is
            # what stops a single failing dependency from taking the readiness probe
            # down with it. Class name only -- an upstream message can carry a
            # connection string or an internal host (CWE-200).
            error_type = type(exc).__name__
            latency_ms = self._elapsed_ms(started)
            _LOG.error(
                "data_source_health_probe_failed",
                source=entry.name,
                error_type=error_type,
                duration_ms=latency_ms,
            )
            return {
                "healthy": False,
                "state": _UNKNOWN_STATE,
                "latency_ms": latency_ms,
                "required": entry.required_for_readiness,
                "error_type": error_type,
            }

    def _freshness(self, entry: RegisteredSource) -> tuple[str, bool]:
        """Read live staleness, failing closed when the adapter cannot answer."""
        window = (
            entry.config.freshness_minutes
            if entry.config is not None
            else FRESHNESS_STALE_WINDOW_MINUTES
        )
        if not isinstance(window, int) or isinstance(window, bool) or window <= 0:
            window = FRESHNESS_STALE_WINDOW_MINUTES
        # The port owns this wording; it is reused verbatim at the default window and
        # only widened in shape when a source configures a different one.
        stale_token = (
            HEADER_STALE
            if window == FRESHNESS_STALE_WINDOW_MINUTES
            else f"stale (< {window}min)"
        )

        try:
            info = entry.port.freshness()
        except Exception as exc:  # noqa: BLE001 -- same containment contract
            _LOG.error(
                "data_source_freshness_probe_failed",
                source=entry.name,
                error_type=type(exc).__name__,
            )
            return stale_token, True

        timestamp = getattr(info, "last_snapshot_at_utc", None)
        stale = True
        if isinstance(timestamp, datetime) and timestamp.tzinfo is not None:
            elapsed = self._clock() - timestamp.astimezone(timezone.utc)
            # A future-dated stamp is not freshness evidence; it is a mis-clocked or
            # tampered adapter, so it stays stale rather than clearing forever.
            stale = elapsed < timedelta(0) or elapsed > timedelta(minutes=window)
        if getattr(info, "is_stale", None) is True:
            stale = True

        if not stale:
            return HEADER_FRESH, False

        reported = getattr(info, "header_value", None)
        if isinstance(reported, str) and reported and not _CONTROL_CHARS_RE.search(
            reported
        ):
            return reported, True
        return stale_token, True

    def _static_fields(self, entry: RegisteredSource) -> dict[str, Any]:
        """Project the allowlisted subset of ``config.health_descriptor()``."""
        if entry.config is None:
            return {}
        try:
            descriptor = entry.config.health_descriptor()
        except Exception as exc:  # noqa: BLE001 -- static metadata is non-critical
            _LOG.warning(
                "data_source_descriptor_failed",
                source=entry.name,
                error_type=type(exc).__name__,
            )
            return {}
        if not isinstance(descriptor, Mapping):
            return {}
        return {key: descriptor[key] for key in _HEALTH_DESCRIPTOR_KEYS if key in descriptor}

    @staticmethod
    def _elapsed_ms(started_monotonic: float) -> float:
        """Milliseconds elapsed since the ``time.monotonic()`` reading given."""
        return round((time.monotonic() - started_monotonic) * 1000.0, 2)
