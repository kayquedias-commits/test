"""Application-layer port for the multi-tier cache (distributed Redis + in-process LRU).

Values crossing this boundary are opaque JSON strings — never Python objects — so the
Redis and in-process adapters are genuinely interchangeable; (de)serialization is the
adapter's concern via an internal ``json_codec``. Adapters MUST use ``json`` only —
never ``pickle``, ``marshal``, unsafe ``yaml.load`` or ``eval`` — and a malformed
payload must fail closed (``json.JSONDecodeError``) rather than execute.

Failure policy: cache errors are availability-affecting, never correctness-affecting.
``get``/``set``/``evict``/``evict_prefix`` swallow backend failures and flip
``degraded`` instead of raising. Correctness-critical reads (idempotency outcomes,
permission decisions) always have a persistent fallback (``idempotency_keys`` table,
DB role matrix) and must not rely on cache hits alone.

Key namespace (single owner of cache-key spelling — see ``CacheKeys``):

    report:{report_id}:v{n}          serialized report artifact for a given version
    report:{report_id}:approved      sealed, immutable approved artifact
    template:{template_id}:v{n}      template definition
    config:{key}:current             precision rules / role->permission matrix / config
    calendar:{calendar_id}:v{n}      fiscal-calendar period boundaries
    rl:{sub}:{route_class}:{window}  rate-limit token bucket
    idem:{sub}:{key}                 idempotency outcome envelope

TTL policy: approved artifacts 3600 s safety-net (never evicted except on
re-generation); templates 3600 s; config + role->permission maps 300 s (in-process,
event-invalidated); rate buckets = window length; idempotency entries 3600 s.

Invalidation rules: ``ReportGenerated``/re-generation evicts ``report:{id}:*``;
``RoleChanged``/``PermissionChanged`` invalidate the 5-minute in-process maps;
``CalendarUpdated``/``ConfigurationChanged`` trigger targeted evictions. Approved
entries are never overwritten in place — issuing a new version id IS the invalidation
mechanism (matches the frontend's ``Cache-Control: public, max-age=3600``).

Security contract (caller obligations — the port cannot enforce them):

* Keys are built via ``CacheKeys`` only; raw string concatenation risks aliasing
  another tenant/user's entry.
* ``CacheKeys.rate(sub, ...)``'s ``sub`` MUST be the JWT subject claim verified by the
  auth middleware — a client-supplied value creates cross-user rate-limit evasion.
* When ``degraded`` is true a rate limiter MUST NOT pass traffic through: return 429
  with ``Retry-After``. Degraded cache availability is an operational event, not a
  rate-limit removal event.
* Writing is authorization-sensitive: only content the requesting user may already
  read may be cached, and pre-approval artifacts must not use a key a Viewer can
  resolve.
* Credential material (connection strings, API keys, OAuth secrets) never traverses
  the cache — only opaque credential references stored in ``data_source_configs``.
* Cached idempotency values are the response envelope (status + body) only — never
  token claims, role assignments or PII.
* ``evict_prefix`` is restricted to admin-path callers; a broad prefix eviction is a
  cache-miss-storm DoS vector.

Implementation-layer input bounds (adapters enforce; this port is stdlib-only):
``ttl_seconds`` is ``None`` (no expiry, approved artifacts only) or ``1 <= ttl <=
86400``; serialized ``value`` <= 1 MB; ``mget`` input <= 200 keys; key length <= 512
chars; an empty or ``None`` key raises ``ValueError`` at the adapter boundary.

Circuit-breaker alignment (adapter-internal, exposed here only as ``degraded``):
five consecutive failures within 30 s trip the flag; recovery requires consecutive
successful probes, and ``ping()`` returning true implies ``degraded`` is false.
"""

from __future__ import annotations

import abc
from typing import Any, Mapping, Sequence

__all__ = ["CachePort", "CacheKeys"]

MAX_KEY_LENGTH = 512


class CachePort(abc.ABC):
    """Contract every cache adapter satisfies; the sole dependency-inversion point for caching.

    Consumers depend on this port only, never on a driver type. ``aclose()`` is the
    graceful-shutdown hook and must be invoked by the wiring layer during drain.
    """

    @abc.abstractmethod
    def get(self, key: str) -> str | None:
        """Return the cached JSON string, or ``None`` on miss *and* on backend failure.

        Never raises: a backend failure sets ``degraded`` and returns ``None``. Callers
        must consult ``degraded`` to tell "not cached" from "unknown".
        """

    @abc.abstractmethod
    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Store ``value`` under ``key``; ``ttl_seconds=None`` means no expiry.

        No-expiry entries are reserved for approved artifacts: approved is effectively
        permanent, with a 3600 s TTL as a safety-net. Write failures are swallowed and
        set ``degraded``; they must never fail the surrounding transaction.
        """

    @abc.abstractmethod
    def evict(self, key: str) -> None:
        """Remove one key. Idempotent: evicting a missing key is a no-op, not an error."""

    @abc.abstractmethod
    def mget(self, keys: Sequence[str]) -> Mapping[str, str | None]:
        """Batch read, collapsing N round trips into one.

        Every requested key is present in the result; uncached or failed keys map to
        ``None``. Adapters must never drop keys — absence would be indistinguishable
        from an adapter bug.
        """

    @property
    @abc.abstractmethod
    def degraded(self) -> bool:
        """True while the backing store is unavailable or failing inside the circuit window.

        Contract: callers MUST treat this as "read from DB", the health endpoint MUST
        surface it, and a rate limiter MUST deny rather than fail open.
        """

    @abc.abstractmethod
    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        """Atomically increment a counter and align its expiry to ``window_seconds``.

        Returns the post-increment value (first increment returns 1); the TTL is the
        window reset mechanism. Redis implements this as ``INCR`` + ``EXPIRE NX`` in a
        single script/pipeline; the in-process adapter must hold a mutex across both.
        Abstract without a default because the in-process degradation fallback needs it
        too. On backend failure an adapter returns a negative sentinel (``-1``) and
        sets ``degraded``; callers must treat any value ``< 1`` as deny, never pass.
        """

    def evict_prefix(self, prefix: str) -> None:
        """Remove every key starting with ``prefix``; optional so SCAN-less adapters may no-op.

        Implementations must use SCAN + batched DELETE, never ``KEYS``. Callers must be
        authorized admin-path use cases and pass a single-namespace prefix.
        """
        return None

    def ping(self) -> bool:
        """Probe backend connectivity for ``GET /health``; true implies ``degraded`` is false."""
        return False

    def stats(self) -> Mapping[str, Any]:
        """Return ``hits``, ``misses``, ``evictions`` and ``degraded_since`` for metrics scrape."""
        return {}

    def aclose(self) -> None:
        """Release connection pools during graceful shutdown; no-op for adapters holding nothing."""
        return None


class CacheKeys:
    """Single owner of cache-key spelling, so producers and invalidators cannot drift.

    Every key must come from one of these builders; the fixed namespace prefixes also
    stop request-supplied identifiers from forging a ``config:*``, ``rl:*`` or
    ``idem:*`` entry.
    """

    REPORT = "report"
    TEMPLATE = "template"
    CONFIG = "config"
    CALENDAR = "calendar"
    RATE_LIMIT = "rl"
    IDEMPOTENCY = "idem"

    @staticmethod
    def _build(*parts: str) -> str:
        key = ":".join(parts)
        if any(not part for part in parts):
            raise ValueError(f"cache key part must be non-empty: {parts!r}")
        if len(key) > MAX_KEY_LENGTH:
            raise ValueError(f"cache key exceeds {MAX_KEY_LENGTH} characters")
        return key

    @classmethod
    def report(cls, report_id: str, version: int) -> str:
        return cls._build(cls.REPORT, str(report_id), f"v{version}")

    @classmethod
    def approved_report(cls, report_id: str) -> str:
        return cls._build(cls.REPORT, str(report_id), "approved")

    @classmethod
    def template(cls, template_id: str, version: int) -> str:
        return cls._build(cls.TEMPLATE, str(template_id), f"v{version}")

    @classmethod
    def config(cls, key: str) -> str:
        return cls._build(cls.CONFIG, str(key), "current")

    @classmethod
    def calendar(cls, calendar_id: str, version: int) -> str:
        return cls._build(cls.CALENDAR, str(calendar_id), f"v{version}")

    @classmethod
    def rate(cls, sub: str, route_class: str, window: str) -> str:
        """Build a token-bucket key; ``sub`` must be the verified JWT subject claim."""
        return cls._build(cls.RATE_LIMIT, str(sub), str(route_class), str(window))

    @classmethod
    def idempotency(cls, sub: str, key: str) -> str:
        """Build an idempotency key namespaced by subject, so two users never share a bucket."""
        return cls._build(cls.IDEMPOTENCY, str(sub), str(key))
