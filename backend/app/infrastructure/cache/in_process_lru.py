"""Tier-1 in-process LRU+TTL cache adapter and Redis-down rate-limit fallback.

This module provides two framework-free drivers for the Application ``CachePort``
contracts:

``InProcessLru``
    A bounded LRU cache with lazy TTL expiry, used for the extremely hot
    configuration lookups named in the caching strategy (§7.1): fiscal-calendar
    period boundaries and the role→permission map. A Redis round trip on these
    keys costs more than the DB query it protects, so they stay in-process.
    It doubles as the no-network ``CachePort`` test double (application tests
    must run with zero network I/O).

    Containment invariant: this tier holds **configuration only**. Report
    artifacts, financial row data, and any value outside
    ``ALLOWED_KEY_PREFIXES`` are rejected at the write boundary, because a
    per-process copy of financial data risks serving divergent values across
    horizontally-scaled replicas and lingers in heap dumps.

    Invalidation contract: for authorization data (``role:``/``perm:``),
    domain-event-driven invalidation (``RoleChanged``/``PermissionChanged``) is
    the *primary* mechanism — a stale role map is an authorization bug, not a
    cache miss. The default 5-minute TTL exists only as a safety net for events
    that are never delivered.

``FallbackRateLimiter``
    The degraded-mode limiter used by the rate-limit middleware while the
    distributed cache reports ``degraded is True`` — enforcing an approximate
    budget instead of silently allowing unlimited traffic ("no silent
    pass-through"). Approximate by construction: each process replica holds its
    own counter, so under N replicas the effective aggregate limit is up to
    N × the configured limit, and the fixed-window algorithm is deliberately
    weaker than the Redis token bucket. This is the accepted degraded mode.

Malformed or foreign-namespace keys raise ``CacheKeyNotAllowedError`` (a
``ValueError`` subclass carrying ``code="CACHE_KEY_NOT_ALLOWED"``). The domain
error taxonomy module is not imported here (infrastructure keeps its inward
dependencies to the port and the domain event descriptors); the API error
mapper can match the ``code`` attribute or the ``ValueError`` base.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any, Sequence

from app.application.ports.cache_port import MAX_KEY_LENGTH, CachePort
from app.domain.events import CalendarUpdated, DomainEvent, PermissionChanged, RoleChanged

logger = logging.getLogger(__name__)

__all__ = [
    "ALLOWED_KEY_PREFIXES",
    "CacheKeyNotAllowedError",
    "FallbackRateLimiter",
    "InProcessLru",
]

# Configuration-only namespaces for this tier. No entry is a prefix of another
# (e.g. "rl:" vs "role:" diverge at character 2), so startswith matching cannot
# be spoofed by a longer namespace.
ALLOWED_KEY_PREFIXES: tuple[str, ...] = ("role:", "perm:", "calendar:", "fiscal:", "rl:")

_TTL_MIN_S = 1
_TTL_MAX_S = 86_400
_MAX_VALUE_BYTES = 1_048_576
_MAX_MGET_KEYS = 200
_RETRY_AFTER_FLOOR_S = 0.001
_KEY_DIGEST_LEN = 12

_FORBIDDEN_KEY_CHARS = ("/", "\\", "..", "\x00", " ", "\t", "\n")

_EVENT_INVALIDATION_PREFIXES: dict[type[DomainEvent], tuple[str, ...]] = {
    RoleChanged: ("role:", "perm:"),
    PermissionChanged: ("role:", "perm:"),
    CalendarUpdated: ("calendar:", "fiscal:"),
}


def _key_digest(key: str) -> str:
    """Return a short SHA-256 digest used in place of the raw key in logs."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:_KEY_DIGEST_LEN]


class CacheKeyNotAllowedError(ValueError):
    """A cache key violated this tier's namespace allowlist or key-shape rules.

    Subclasses ``ValueError`` so existing port-boundary handlers keep working.
    The public message is generic and must never echo the rejected key: keys
    encode user and organization identifiers, so echoing them into an error
    response is an enumeration surface. The raw key goes to server-side logs
    only (as a digest).
    """

    code = "CACHE_KEY_NOT_ALLOWED"

    def __init__(self, message: str = "Cache key does not match any allowed prefix.") -> None:
        super().__init__(message)
        self.code = self.__class__.code


class InProcessLru(CachePort):
    """In-process bounded LRU with lazy TTL expiry (tier-1 config cache).

    Mechanics:
      * ``OrderedDict`` with ``move_to_end`` on read and ``popitem(last=False)``
        beyond ``max_size`` — bounded memory, since an unbounded in-process
        cache is a DoS vector in a long-lived API process.
      * Expiry is checked lazily on read plus an opportunistic sweep on write;
        no background sweeper thread exists. The injected ``clock`` makes TTL
        behavior testable without sleeping; ``time.monotonic`` is the default
        because wall-clock adjustments (NTP/DST) must not corrupt expiry.
      * ``max_size`` is fixed at construction (no resize API) so a compromised
        configuration path cannot inflate the cache toward OOM.
      * All mutations run under one ``threading.RLock`` (shared with event
        invalidation) and the lock is held only for nanosecond-scale dict
        operations — never for I/O — because sync request handlers run in a
        threadpool and share these maps.

    Values are ``str`` per the ``CachePort`` contract; ``get_json``/``set_json``
    spare calendar/permission consumers repeated (de)serialization while keeping
    the transport contract Redis-portable.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = 300.0,
        max_size: int = 256,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Configure the cache; all knobs are constructor-time only.

        Args:
            ttl_seconds: Default safety-net TTL (300 s per the caching strategy).
            max_size: Hard LRU bound; must be >= 1.
            clock: Monotonic time source, injectable for tests.
        """
        if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a positive number")
        if not isinstance(max_size, int) or isinstance(max_size, bool) or max_size < 1:
            raise ValueError("max_size must be an integer >= 1")
        self._ttl_seconds = float(ttl_seconds)
        self._max_size = max_size
        self._clock = clock
        self._store: OrderedDict[str, tuple[str, float]] = OrderedDict()
        # RLock: get_json re-enters get, and handle_event must share this exact
        # lock with get/set so invalidation cannot miss a concurrent insert.
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._subscribed_events: set[type[DomainEvent]] = set()

    # -- key validation ----------------------------------------------------

    def _validate_key(self, key: str) -> None:
        """Enforce the shape and allowlist rules every cache key must satisfy."""
        if not isinstance(key, str) or not key:
            raise ValueError("cache key must be a non-empty string")
        if len(key) > MAX_KEY_LENGTH:
            raise ValueError(f"cache key exceeds {MAX_KEY_LENGTH} characters")
        if any(token in key for token in _FORBIDDEN_KEY_CHARS):
            raise ValueError("cache key contains forbidden characters")
        if not key.startswith(ALLOWED_KEY_PREFIXES):
            # Raw key to logs only (as a digest); the raised message stays generic.
            logger.warning(
                "cache.key_not_allowed",
                extra={"event": "cache.key_not_allowed", "key_digest": _key_digest(key)},
            )
            raise CacheKeyNotAllowedError()
        if any(key == prefix for prefix in ALLOWED_KEY_PREFIXES):
            raise ValueError("cache key must have a non-empty remainder after its namespace prefix")

    # -- CachePort string contract ------------------------------------------

    def get(self, key: str) -> str | None:
        """Return the cached value, or ``None`` on miss or expiry (lazily reaped)."""
        self._validate_key(key)
        now = self._clock()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            value, expires_at = entry
            if now >= expires_at:
                self._store.pop(key, None)
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return value

    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Insert a configuration value under an allowlisted key.

        ``ttl_seconds=None`` uses the instance default rather than "no expiry":
        this tier never stores permanent approved artifacts, so every entry
        carries a safety-net TTL. An explicit TTL must be within the shared port
        bounds (1..86400 seconds).
        """
        self._validate_key(key)
        if not isinstance(value, str):
            raise ValueError("cached value must be a str (use set_json for structured data)")
        if len(value.encode("utf-8")) > _MAX_VALUE_BYTES:
            raise ValueError("cached value exceeds 1 MB — configuration entries are KB-scale")
        if ttl_seconds is None:
            ttl = self._ttl_seconds
        else:
            if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
                raise ValueError("ttl_seconds must be an int or None")
            if not _TTL_MIN_S <= ttl_seconds <= _TTL_MAX_S:
                raise ValueError(f"ttl_seconds must be between {_TTL_MIN_S} and {_TTL_MAX_S}")
            ttl = float(ttl_seconds)
        now = self._clock()
        expires_at = now + ttl
        with self._lock:
            self._sweep_expired(now, limit=self._max_size // 4)
            self._store[key] = (value, expires_at)
            self._store.move_to_end(key)
            # Insert-then-evict keeps len(_store) never observed above max_size.
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)
                self._evictions += 1

    def evict(self, key: str) -> None:
        """Remove a key; idempotent no-op when the key is absent."""
        self._validate_key(key)
        with self._lock:
            self._store.pop(key, None)

    def mget(self, keys: Sequence[str]) -> dict[str, str | None]:
        """Bulk-read with atomic validation: every key is checked before any lookup.

        A mixed batch such as ``["role:ok", "report:bad"]`` raises before the
        store is touched, so no partial result can leak alongside the rejection.
        Every requested key is present in the result; misses map to ``None``.
        """
        keys = list(keys)
        if len(keys) > _MAX_MGET_KEYS:
            raise ValueError(f"mget accepts at most {_MAX_MGET_KEYS} keys")
        for key in keys:
            self._validate_key(key)
        with self._lock:
            return {key: self.get(key) for key in keys}

    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        """Atomically increment a counter, anchoring the window at first increment.

        Mirrors the Redis ``INCR``+``EXPIRE`` pipeline semantics (only the first
        increment of a window sets the expiry); the mutex is held across both
        steps as the port requires. The hot rate-limit path uses
        ``FallbackRateLimiter`` directly; this satisfies the port so
        counter-style callers behave identically under the in-process wiring.
        """
        self._validate_key(key)
        if not isinstance(window_seconds, int) or isinstance(window_seconds, bool):
            raise ValueError("window_seconds must be an int")
        if not _TTL_MIN_S <= window_seconds <= _TTL_MAX_S:
            raise ValueError(f"window_seconds must be between {_TTL_MIN_S} and {_TTL_MAX_S}")
        now = self._clock()
        with self._lock:
            entry = self._store.get(key)
            if entry is not None and now < entry[1]:
                try:
                    count = int(entry[0]) + 1
                except ValueError:
                    count = 1
                    entry = None
                if entry is not None:
                    self._store[key] = (str(count), entry[1])
                    self._store.move_to_end(key)
                    return count
            self._store[key] = ("1", now + float(window_seconds))
            self._store.move_to_end(key)
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)
                self._evictions += 1
            return 1

    def evict_prefix(self, prefix: str) -> None:
        """Remove every entry whose key starts with ``prefix`` (port default is a no-op)."""
        self._validate_key(prefix)
        with self._lock:
            doomed = [key for key in self._store if key.startswith(prefix)]
            for key in doomed:
                self._store.pop(key, None)
                self._evictions += 1

    @property
    def degraded(self) -> bool:
        """Always ``False`` — an in-process cache has no dependency that can fail."""
        return False

    def ping(self) -> bool:
        """Connectivity probe — always up, which implies ``degraded`` is False."""
        return True

    # -- domain-event-driven invalidation ------------------------------------

    def invalidate_on(self, event_type: type) -> None:
        """Subscribe this cache to a domain-event class for prefix invalidation.

        Registration must happen in the composition root during startup, before
        the ASGI lifespan yields, so no early ``RoleChanged`` can fire before a
        subscriber exists.
        """
        if not (isinstance(event_type, type) and issubclass(event_type, DomainEvent)):
            raise ValueError("invalidate_on requires a DomainEvent subclass")
        if event_type not in _EVENT_INVALIDATION_PREFIXES:
            raise ValueError(f"{event_type.__name__} has no defined cache invalidation mapping")
        self._subscribed_events.add(event_type)

    def handle_event(self, event: DomainEvent) -> None:
        """Clear the key prefixes mapped to ``event``'s type (subscriber callback).

        Exceptions propagate deliberately: a swallowed error here silently
        extends the stale-authorization window. Matching keys are collected
        first and deleted afterwards — deleting during iteration over the
        ``OrderedDict`` would raise ``RuntimeError`` and could skip keys.
        """
        if type(event) not in self._subscribed_events:
            return
        prefixes = _EVENT_INVALIDATION_PREFIXES[type(event)]
        with self._lock:
            doomed = [key for key in self._store if key.startswith(prefixes)]
            for key in doomed:
                self._store.pop(key, None)
                self._evictions += 1
        logger.info(
            "cache.invalidated",
            extra={
                "event": "cache.invalidated",
                "event_type": type(event).__name__,
                "correlation_id": event.correlation_id,
                "keys_cleared": len(doomed),
            },
        )

    # -- typed JSON helpers ---------------------------------------------------

    def get_json(self, key: str) -> Any | None:
        """Deserialize a cached JSON document; corrupt payloads decode to ``None``.

        The payload itself is never logged — cached maps can contain user and
        organizational identifiers.
        """
        raw = self.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            logger.warning(
                "cache.corrupt_payload",
                extra={"event": "cache.corrupt_payload", "key_digest": _key_digest(key)},
            )
            return None

    def set_json(self, key: str, value: Any, ttl_seconds: int | None = None) -> None:
        """Serialize ``value`` to JSON and store it (Redis-portable round trip)."""
        self.set(key, json.dumps(value), ttl_seconds)

    # -- observability ---------------------------------------------------------

    def stats(self) -> dict[str, float]:
        """Aggregate counters for triage — never raw keys, values, or key-space.

        Metrics *definitions* live in ``metrics.py``; this is only the raw read.
        """
        with self._lock:
            total = self._hits + self._misses
            return {
                "hits": float(self._hits),
                "misses": float(self._misses),
                "hit_ratio": float(self._hits) / float(total) if total else 0.0,
                "size": float(len(self._store)),
                "evictions": float(self._evictions),
            }

    def aclose(self) -> None:
        """Graceful-shutdown hook: drop all entries (no pools to release)."""
        with self._lock:
            self._store.clear()

    def _sweep_expired(self, now: float, limit: int) -> None:
        """Opportunistically reap expired entries (caller holds the lock)."""
        removed = 0
        for key, (_, expires_at) in list(self._store.items()):
            if removed >= limit:
                break
            if now >= expires_at:
                self._store.pop(key, None)
                removed += 1


class FallbackRateLimiter:
    """Bounded in-process fixed-window limiter used while Redis is degraded.

    Degraded accuracy is part of the contract: counters live per process, so
    with N replicas each enforces its own budget and the effective aggregate
    limit is up to N × configured. The fixed window is also weaker than the
    Redis token bucket at smoothing bursts within a boundary. Both are accepted
    trade-offs against the alternative the spec forbids — silently allowing
    unlimited traffic when the distributed cache is down.

    A single ``threading.Lock`` covers the entire read-reset-increment sequence
    so the window-boundary reset cannot race with an increment (allowing
    ``limit + 1`` requests in one window).
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        """Configure the limiter; ``max_keys`` bounds the per-process key space.

        Args:
            clock: Monotonic time source, injectable for tests.
            max_keys: Hard bound on tracked keys; must be >= 1.
        """
        if not isinstance(max_keys, int) or isinstance(max_keys, bool) or max_keys < 1:
            raise ValueError("max_keys must be an integer >= 1")
        self._clock = clock
        self._max_keys = max_keys
        self._windows: OrderedDict[str, tuple[int, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, float]:
        """Decide one request for ``key``; return ``(allowed, retry_after_seconds)``.

        ``limit == 0`` means deny-all and is honored (fail-closed). Negative
        limits or out-of-bounds windows are programming errors and raise. The
        returned ``retry_after`` is always in ``(0, window_seconds]`` so the
        middleware can emit a truthful ``Retry-After`` header.
        """
        if not isinstance(key, str) or not key:
            raise ValueError("rate limit key must be a non-empty string")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise ValueError("limit must be an integer >= 0")
        if not isinstance(window_seconds, int) or isinstance(window_seconds, bool):
            raise ValueError("window_seconds must be an int")
        if not _TTL_MIN_S <= window_seconds <= _TTL_MAX_S:
            raise ValueError(f"window_seconds must be between {_TTL_MIN_S} and {_TTL_MAX_S}")
        if limit == 0:
            # Deny-all window: the caller asked for zero permitted requests.
            return (False, float(window_seconds))

        now = self._clock()
        with self._lock:
            entry = self._windows.get(key)
            if entry is None or now - entry[1] >= window_seconds:
                self._windows[key] = (1, now)
                self._evict_overflow()
                return (True, 0.0)
            count, window_start = entry
            if count >= limit:
                retry_after = window_start + window_seconds - now
                retry_after = max(_RETRY_AFTER_FLOOR_S, min(retry_after, float(window_seconds)))
                return (False, retry_after)
            self._windows[key] = (count + 1, window_start)
            self._windows.move_to_end(key)
            return (True, 0.0)

    def _evict_overflow(self) -> None:
        """Reap LRU keys past ``max_keys``; warn so key-cycling pressure is visible."""
        while len(self._windows) > self._max_keys:
            evicted_key, _ = self._windows.popitem(last=False)
            logger.warning(
                "rate_limiter.key_space_exhausted",
                extra={
                    "event": "rate_limiter.key_space_exhausted",
                    "evicted_key_digest": _key_digest(evicted_key),
                    "max_keys": self._max_keys,
                },
            )
