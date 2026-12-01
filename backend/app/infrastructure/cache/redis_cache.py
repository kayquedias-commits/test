"""Redis driver for the ``CachePort`` — distributed cache and rate-limit counters.

The cache is an accelerator, never a storage tier: every value here is reconstructible
from Postgres, so key loss costs latency and nothing else. Values are opaque JSON
strings; (de)serialization is the caller's concern and this adapter never inspects them.

Keys must be built by ``CacheKeys`` and are always server-generated. Nothing in this
module reads, transforms, or derives a key from request data, and the cache is never
consulted for an authorization decision — a cached entry only ever holds content the
writing user was already allowed to read.

Rate limiting does not fail open: when Redis is unavailable ``incr_with_ttl`` returns
the port's negative deny sentinel with ``degraded`` set, so the middleware switches to
its bounded in-process limiter instead of passing traffic through unthrottled. Loss of
an ``rl:`` counter under ``allkeys-lru`` likewise re-arms the window from scratch (see
``_INCR_WITH_TTL_LUA``) rather than leaving a key without expiry.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
import threading
import time
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qs

import redis
import redis.asyncio

from app.application.ports.cache_port import MAX_KEY_LENGTH, CacheKeys, CachePort
from app.config import Settings

# The driver logs full commands (including cached values) at DEBUG.
logging.getLogger("redis").setLevel(logging.WARNING)
logging.getLogger("redis.asyncio").setLevel(logging.WARNING)

logger = logging.getLogger(__name__)

__all__ = ["RedisCache", "TTL_APPROVED", "TTL_TEMPLATE"]

TTL_APPROVED: int = 3600
TTL_TEMPLATE: int = 3600

_DEFAULT_MAX_VALUE_BYTES = 65536
_DEFAULT_MAX_CONNECTIONS = 20
_DEFAULT_DEGRADE_COOLDOWN_S = 10.0

# A cache must never be the reason a request misses the 10 s generation SLA.
_SOCKET_TIMEOUT_S = 1.0
_HEALTH_CHECK_INTERVAL_S = 30

_TTL_MIN_S = 1
_TTL_MAX_S = 86400
_WINDOW_MIN_S = 1
_WINDOW_MAX_S = 86400
_MAX_MGET_KEYS = 200
_SCAN_COUNT = 100

_KEY_RE = re.compile(r"^[a-z]+:[A-Za-z0-9_.:\-]+$")
_ALLOWED_PREFIXES = tuple(
    f"{prefix}:"
    for prefix in (
        CacheKeys.REPORT,
        CacheKeys.TEMPLATE,
        CacheKeys.CONFIG,
        CacheKeys.CALENDAR,
        CacheKeys.RATE_LIMIT,
        CacheKeys.IDEMPOTENCY,
    )
)

_BACKEND_ERRORS = (redis.RedisError, TimeoutError, ConnectionError, OSError)

# INCR + EXPIRE must not interleave with other clients' commands: two replicas racing a
# non-atomic pair would either both set EXPIRE or leave the counter with no expiry. The
# window therefore starts on the first increment of a window, not on the last.
# The TTL<0 branch re-arms a counter key lost to allkeys-lru eviction, so a missing key
# can never yield a permanent, never-expiring bucket. Script text is a constant: callers
# supply key and window only as KEYS/ARGV, never as part of the body.
_INCR_WITH_TTL_LUA = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
  ttl = redis.call('TTL', KEYS[1])
end
return {count, ttl}
"""


def _is_tls_url(url: str) -> bool:
    """True when the connection string requests TLS (``rediss://`` or ``?ssl=true``)."""
    scheme, _, rest = url.partition("://")
    if scheme.lower() in {"rediss", "redis+sslv", "rediss+cluster"}:
        return True
    return "ssl" in {k.lower() for k in parse_qs(rest.partition("?")[2], keep_blank_values=True)}


def _setting(settings: Settings, name: str, default: int) -> int:
    """Read an optional tuning knob from ``Settings``, which declares no cache fields."""
    value = getattr(settings, name, None)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return default


async def _swallow(awaitable: Any) -> None:
    """Drive a client-teardown coroutine, ignoring the same backend errors as elsewhere."""
    try:
        await awaitable
    except _BACKEND_ERRORS:
        pass


class RedisCache(CachePort):
    """Redis-backed cache adapter; owns one pooled client and its degradation state.

    Built once by the composition root and shared by every worker — never per request.
    ``client`` may be injected (``fakeredis`` or testcontainers) to replace the driver
    without changing the connection policy above.
    """

    def __init__(self, settings: Settings, *, client: Any | None = None) -> None:
        self._url = settings.REDIS_URL
        self._owns_client = client is None
        self._max_value_bytes = _setting(settings, "CACHE_MAX_VALUE_BYTES", _DEFAULT_MAX_VALUE_BYTES)
        self._max_connections = _setting(settings, "CACHE_MAX_CONNECTIONS", _DEFAULT_MAX_CONNECTIONS)
        cooldown = getattr(settings, "CACHE_DEGRADE_COOLDOWN_S", None)
        self._cooldown_s = float(cooldown) if isinstance(cooldown, (int, float)) else _DEFAULT_DEGRADE_COOLDOWN_S

        self._client_kwargs: dict[str, Any] = {
            "decode_responses": True,
            "socket_connect_timeout": _SOCKET_TIMEOUT_S,
            "socket_timeout": _SOCKET_TIMEOUT_S,
            "health_check_interval": _HEALTH_CHECK_INTERVAL_S,
            "max_connections": self._max_connections,
        }
        if self._owns_client:
            if settings.is_production and not _is_tls_url(self._url):
                # Settings already rejects this at boot; kept so the adapter cannot be
                # handed a hand-built Settings that skipped validation.
                raise RuntimeError("Production requires a TLS-encrypted Redis URL (rediss://)")
            if _is_tls_url(self._url):
                # Never "none": an unverified cert makes the auth token sniffable.
                self._client_kwargs["ssl_cert_reqs"] = "required"
                ca_bundle = getattr(settings, "REDIS_CA_BUNDLE", None)
                if ca_bundle:
                    self._client_kwargs["ssl_ca_certs"] = str(ca_bundle)
            self._client: Any = redis.Redis.from_url(self._url, **self._client_kwargs)
        else:
            self._client = client

        self._script = self._client.register_script(_INCR_WITH_TTL_LUA)

        self._async_client: Any | None = None
        self._async_lock = threading.Lock()

        self._lock = threading.Lock()
        self._degraded = False
        # Monotonic clock: an NTP step or a host clock change must not shorten the
        # cooldown and let a hammered Redis be probed once per request again.
        self._degraded_until = 0.0
        self._degraded_since: float | None = None
        self._cooldown_logged = False
        self._closed = False
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    @property
    def degraded(self) -> bool:
        """True while inside the failure cooldown; callers must read from the database."""
        return self._within_cooldown()

    def get(self, key: str) -> str | None:
        """Return the cached value, or ``None`` on miss and on swallowed backend failure."""
        self._validate_key(key)
        if self._within_cooldown():
            self._count(miss=True)
            return None
        try:
            value = self._client.get(key)
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            self._count(miss=True)
            return None
        self._mark_healthy()
        self._count(miss=value is None)
        return value

    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Store a value with an optional TTL; oversized or failed writes are skipped."""
        self._validate_key(key)
        ttl = self._validate_ttl(ttl_seconds)
        if self._oversized(key, value):
            return
        if self._within_cooldown():
            return
        try:
            self._client.set(key, value, ex=ttl)
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return
        self._mark_healthy()

    def evict(self, key: str) -> None:
        """Delete one key; missing keys are a no-op, never an error."""
        self._validate_key(key)
        if self._within_cooldown():
            return
        try:
            removed = int(self._client.delete(key))
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return
        self._mark_healthy()
        with self._lock:
            self._evictions += removed
        # Key name only — cached values carry financial figures (§8.1 redaction).
        logger.info(
            "cache.evicted",
            extra={"event": "cache.evicted", "key": key, "removed": removed},
        )

    def mget(self, keys: Sequence[str]) -> Mapping[str, str | None]:
        """Batch read in one round trip; every requested key appears in the result."""
        if len(keys) > _MAX_MGET_KEYS:
            raise ValueError(f"mget accepts at most {_MAX_MGET_KEYS} keys per call")
        for key in keys:
            self._validate_key(key)
        if self._within_cooldown():
            return dict.fromkeys(keys)
        try:
            values = self._client.mget(list(keys))
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return dict.fromkeys(keys)
        self._mark_healthy()
        result = dict(zip(keys, values))
        if result:
            misses = sum(1 for value in result.values() if value is None)
            self._count(hits=len(result) - misses, misses=misses)
        return result

    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        """Atomically increment a rate-limit counter; ``-1`` means the caller must deny.

        ``-1`` is returned rather than raising whenever Redis is unavailable, and never a
        count that could be read as "under the limit" — degraded traffic is handed to the
        middleware's in-process limiter, not passed through.
        """
        self._validate_key(key)
        try:
            window = int(window_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("window_seconds must be an integer") from exc
        if not _WINDOW_MIN_S <= window <= _WINDOW_MAX_S:
            raise ValueError(f"window_seconds must be between {_WINDOW_MIN_S} and {_WINDOW_MAX_S}")
        if self._within_cooldown():
            return -1
        try:
            result = self._script(keys=[key], args=[window])
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return -1
        self._mark_healthy()
        return int(result[0])

    def evict_prefix(self, prefix: str) -> None:
        """Remove a validated single-namespace prefix via SCAN + batched DELETE."""
        self._validate_key(prefix)
        if self._within_cooldown():
            return
        try:
            cursor = 0
            while True:
                cursor, batch = self._client.scan(cursor=cursor, match=f"{prefix}*", count=_SCAN_COUNT)
                if batch:
                    removed = int(self._client.delete(*batch))
                    with self._lock:
                        self._evictions += removed
                if cursor == 0:
                    break
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return
        self._mark_healthy()
        logger.info("cache.evicted", extra={"event": "cache.evicted", "prefix": prefix})

    def ping(self) -> bool:
        """Probe connectivity for ``GET /health``; never mutates ``degraded``."""
        # A readiness scrape must not be able to open the cache circuit for real traffic.
        try:
            return bool(self._client.ping())
        except _BACKEND_ERRORS:
            return False

    def stats(self) -> Mapping[str, Any]:
        """Return hit/miss/eviction counters and how long the circuit has been open."""
        with self._lock:
            since = self._degraded_since if self._degraded else None
            return {
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "degraded": self._degraded,
                "degraded_since": None if since is None else round(time.monotonic() - since, 3),
            }

    async def aget(self, key: str) -> str | None:
        """Async ``get`` for event-loop callers; identical failure policy."""
        self._validate_key(key)
        if self._within_cooldown():
            self._count(miss=True)
            return None
        try:
            value = await self._async().get(key)
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            self._count(miss=True)
            return None
        self._mark_healthy()
        self._count(miss=value is None)
        return value

    async def aset(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Async ``set`` for event-loop callers; identical failure policy."""
        self._validate_key(key)
        ttl = self._validate_ttl(ttl_seconds)
        if self._oversized(key, value) or self._within_cooldown():
            return
        try:
            await self._async().set(key, value, ex=ttl)
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return
        self._mark_healthy()

    async def aevict(self, key: str) -> None:
        """Async ``evict`` for event-loop callers; identical failure policy."""
        self._validate_key(key)
        if self._within_cooldown():
            return
        try:
            removed = int(await self._async().delete(key))
        except _BACKEND_ERRORS as exc:
            self._mark_degraded(type(exc).__name__)
            return
        self._mark_healthy()
        with self._lock:
            self._evictions += removed
        logger.info(
            "cache.evicted",
            extra={"event": "cache.evicted", "key": key, "removed": removed},
        )

    def aclose(self) -> None:
        """Release the connection pools during graceful shutdown; idempotent, never raises."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._close_sync()
        self._close_async()

    def _close_sync(self) -> None:
        if not self._owns_client:
            return
        try:
            self._client.close()
        except _BACKEND_ERRORS:
            pass

    def _close_async(self) -> None:
        client, self._async_client = self._async_client, None
        if client is None:
            return
        # The port's shutdown hook is synchronous, so an async client can only be
        # awaited directly when no loop is running, or scheduled otherwise.
        close = getattr(client, "aclose", None) or getattr(client, "close", None)
        if close is None:
            return
        try:
            result = close()
        except _BACKEND_ERRORS:
            return
        if not inspect.isawaitable(result):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        try:
            if loop is None:
                asyncio.run(_swallow(result))
            else:
                loop.create_task(_swallow(result))
        except _BACKEND_ERRORS:
            pass

    def _async(self) -> Any:
        """Return the event-loop client, built lazily and shared across coroutines."""
        client = self._async_client
        if client is not None:
            return client
        with self._async_lock:
            if self._async_client is None:
                if inspect.iscoroutinefunction(getattr(self._client, "get", None)):
                    # An injected async fake is reused verbatim; no real socket is opened.
                    self._async_client = self._client
                else:
                    self._async_client = redis.asyncio.Redis.from_url(self._url, **self._client_kwargs)
            return self._async_client

    def _within_cooldown(self) -> bool:
        """True while failures are being short-circuited; expiry arms the next probe."""
        with self._lock:
            if not self._degraded:
                return False
            if time.monotonic() >= self._degraded_until:
                self._degraded = False
                self._cooldown_logged = False
                return False
            return True

    def _mark_degraded(self, reason: str) -> None:
        """Open the circuit for one cooldown window and log at most once per window."""
        with self._lock:
            self._degraded = True
            # Refreshed, never extended cumulatively: repeated failures cannot widen the
            # outage window beyond a single cooldown, so Redis cannot be kept cold by
            # induced failures, and one WARN per window cannot become a log storm.
            self._degraded_until = time.monotonic() + self._cooldown_s
            if self._degraded_since is None:
                self._degraded_since = time.monotonic()
            log = not self._cooldown_logged
            self._cooldown_logged = True
        if log:
            # Exception class name only: connection errors embed the URL and its token.
            logger.warning(
                "cache.degraded",
                extra={
                    "event": "cache.degraded",
                    "reason": reason,
                    "cooldown_s": self._cooldown_s,
                },
            )

    def _mark_healthy(self) -> None:
        """Close the circuit after a successful operation (the half-open probe passing)."""
        if not self._degraded:
            return
        with self._lock:
            self._degraded = False
            self._degraded_since = None
            self._cooldown_logged = False

    def _count(self, *, miss: bool = False, hits: int = 0, misses: int = 0) -> None:
        with self._lock:
            if hits or misses:
                self._hits += hits
                self._misses += misses
            elif miss:
                self._misses += 1
            else:
                self._hits += 1

    def _oversized(self, key: str, value: str) -> bool:
        if len(value.encode("utf-8")) <= self._max_value_bytes:
            return False
        # Full artifacts belong in Postgres; only paginated/summary views are cached.
        logger.debug(
            "cache.value_too_large",
            extra={
                "event": "cache.value_too_large",
                "key": key,
                "max_value_bytes": self._max_value_bytes,
            },
        )
        return True

    @staticmethod
    def _validate_ttl(ttl_seconds: int | None) -> int | None:
        if ttl_seconds is None:
            return None
        try:
            ttl = int(ttl_seconds)
        except (TypeError, ValueError) as exc:
            raise ValueError("ttl_seconds must be an integer") from exc
        if not _TTL_MIN_S <= ttl <= _TTL_MAX_S:
            raise ValueError(f"ttl_seconds must be between {_TTL_MIN_S} and {_TTL_MAX_S}")
        return ttl

    @staticmethod
    def _validate_key(key: str) -> None:
        """Reject malformed or cross-namespace keys instead of silently truncating them."""
        if not isinstance(key, str) or not key:
            raise ValueError("cache key must be a non-empty string")
        if len(key) > MAX_KEY_LENGTH:
            raise ValueError(f"cache key exceeds {MAX_KEY_LENGTH} characters")
        if not _KEY_RE.match(key):
            raise ValueError("cache key contains characters outside the allowed keyspace grammar")
        if not key.startswith(_ALLOWED_PREFIXES):
            raise ValueError("cache key must use one of the CacheKeys namespace prefixes")
