"""Per-client token-bucket rate limiting (Interface Adapters layer).

Implements section 5.6 of the technical specification: stricter budgets on
``POST /api/v1/auth/token`` and ``POST /api/v1/reports/generate``, looser
budgets on reads, ``X-RateLimit-*`` headers on every response and a ``429``
``application/problem+json`` body plus ``Retry-After`` on exhaustion.

Distributed counters go through ``CachePort`` only — no driver import here. If
the cache is degraded or the counter call fails, governance continues on the
injected ``RateLimiterBackend`` (per-process, bounded) instead of passing
traffic through unthrottled; on non-read tiers a missing fallback denies.

# REQUIRES: the auth middleware is registered before this middleware in the
# ASGI stack, so ``scope["state"]["principal"]`` already holds verified claims.
# Identity is never re-parsed from the Authorization header here.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping, MutableMapping, Protocol, Sequence, runtime_checkable

from app.application.ports.cache_port import CacheKeys, CachePort
from app.config import Settings
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    PROBLEM_JSON_MEDIA_TYPE,
    RATE_LIMIT_HEADERS,
    ProblemDetails,
)

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1/"
EXEMPT_PREFIXES = ("/api/v1/health", "/metrics")
DEFAULT_WINDOW_S = 60
# Assumed: Settings exposes no mutation-tier knob, so the mutation catch-all
# uses this module default (add RATE_LIMIT_MUTATION_PER_MINUTE to override).
DEFAULT_MUTATION_PER_MINUTE = 60
_MIN_429_LATENCY_S = 0.005
_UNKNOWN_IP = "unknown"

_HDR_LIMIT, _HDR_REMAINING, _HDR_RESET = RATE_LIMIT_HEADERS

_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9\-]{1,128}$")
# ":" is the key-namespace separator, so it stays out of the allowlist: a
# hostile sub such as "ip:other" cannot forge another identity's bucket. Values
# that fail (including IPv6 peers) are reduced to a digest instead.
_KEY_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-.]{0,255}$")
_INSTANCE_PATH_RE = re.compile(r"^/[\w\-./%]{1,255}$")

_MUTATION_METHODS = frozenset({"POST", "PATCH", "PUT", "DELETE"})
_READ_METHODS = frozenset({"GET", "HEAD"})

class BucketError(RuntimeError):
    """Raised when the distributed counter cannot produce a trustworthy decision."""

@dataclass(frozen=True)
class RouteLimit:
    """A route class and its budget; ``id``/``name`` partition the counter key."""

    id: int
    name: str
    methods: frozenset[str] = field(default_factory=frozenset)
    prefix: str = API_PREFIX
    limit: int = DEFAULT_MUTATION_PER_MINUTE
    window_s: int = DEFAULT_WINDOW_S
    burst: int = 1

    def __post_init__(self) -> None:
        if self.limit < 1:
            raise ValueError(f"route class {self.name}: limit must be > 0")
        if not 1 <= self.window_s <= 3600:
            raise ValueError(f"route class {self.name}: window_s must be within 1..3600")
        if self.burst < 1:
            raise ValueError(f"route class {self.name}: burst must be >= 1")
        if self.burst > self.limit:
            raise ValueError(f"route class {self.name}: burst must not exceed limit")

    def matches(self, path: str, method: str) -> bool:
        """True when ``method``/``path`` fall inside this route class."""
        if self.methods and method not in self.methods:
            return False
        return path.startswith(self.prefix)

# Default table, mirroring the Settings defaults; the middleware builds its own
# table from injected Settings via ``build_limits``.
LIMITS: tuple[RouteLimit, ...] = (
    RouteLimit(1, "auth", frozenset({"POST"}), f"{API_PREFIX}auth", 5, DEFAULT_WINDOW_S, 5),
    RouteLimit(2, "gen", frozenset({"POST"}), f"{API_PREFIX}reports/generate", 30, DEFAULT_WINDOW_S, 10),
    RouteLimit(3, "mutate", _MUTATION_METHODS, API_PREFIX, DEFAULT_MUTATION_PER_MINUTE, DEFAULT_WINDOW_S, 20),
    RouteLimit(4, "read", _READ_METHODS, API_PREFIX, 200, DEFAULT_WINDOW_S, 60),
    RouteLimit(5, "default", frozenset(), "/", 100, DEFAULT_WINDOW_S, 20),
)

@runtime_checkable
class RateLimiterBackend(Protocol):
    """Local fallback counter injected by ``app.main`` (infrastructure stays outside)."""

    def allow(
        self, key: str, limit: int, window_s: int, burst: int
    ) -> tuple[bool, float, int]:
        """Return ``(allowed, remaining_tokens, reset_epoch_seconds)`` for ``key``."""
        ...

def build_limits(settings: Settings) -> tuple[RouteLimit, ...]:
    """Build the ordered route-class table from validated settings; first match wins."""
    return (
        RouteLimit(
            id=1,
            name="auth",
            methods=frozenset({"POST"}),
            prefix=f"{API_PREFIX}auth",
            limit=settings.RATE_LIMIT_AUTH_PER_MINUTE,
            window_s=DEFAULT_WINDOW_S,
            burst=min(5, settings.RATE_LIMIT_AUTH_PER_MINUTE),
        ),
        RouteLimit(
            id=2,
            name="gen",
            methods=frozenset({"POST"}),
            prefix=f"{API_PREFIX}reports/generate",
            limit=settings.RATE_LIMIT_GENERATE_PER_MINUTE,
            window_s=DEFAULT_WINDOW_S,
            burst=min(10, settings.RATE_LIMIT_GENERATE_PER_MINUTE),
        ),
        RouteLimit(
            id=3,
            name="mutate",
            methods=_MUTATION_METHODS,
            prefix=API_PREFIX,
            limit=DEFAULT_MUTATION_PER_MINUTE,
            window_s=DEFAULT_WINDOW_S,
            burst=min(20, DEFAULT_MUTATION_PER_MINUTE),
        ),
        RouteLimit(
            id=4,
            name="read",
            methods=_READ_METHODS,
            prefix=API_PREFIX,
            limit=settings.RATE_LIMIT_GET_PER_MINUTE,
            window_s=DEFAULT_WINDOW_S,
            burst=min(60, settings.RATE_LIMIT_GET_PER_MINUTE),
        ),
        RouteLimit(
            id=5,
            name="default",
            methods=frozenset(),
            prefix="/",
            limit=settings.RATE_LIMIT_DEFAULT_PER_MINUTE,
            window_s=DEFAULT_WINDOW_S,
            burst=min(20, settings.RATE_LIMIT_DEFAULT_PER_MINUTE),
        ),
    )

def resolve_limit(
    path: str, method: str, limits: Sequence[RouteLimit] | None = None
) -> RouteLimit | None:
    """Pure route-class resolution: first match wins, ``None`` when nothing matches."""
    table = LIMITS if limits is None else limits
    normalized = method.upper()
    for route_limit in table:
        if route_limit.matches(path, normalized):
            return route_limit
    return None

def is_exempt(path: str, method: str) -> bool:
    """Health/metrics probes and CORS preflight are never throttled.

    The exemption is a strict prefix allowlist evaluated on the raw scope path;
    a path carrying traversal or percent-encoded-dot segments is never exempt,
    so ``/api/v1/health/../reports/generate`` still spends its real budget.
    """
    if method.upper() == "OPTIONS":
        return True
    lowered = path.lower()
    if ".." in lowered or "%2e" in lowered:
        return False
    return lowered.startswith(EXEMPT_PREFIXES)

def _identity_of(scope: Mapping[str, Any]) -> tuple[str, str]:
    """Return ``(identity_type, identity_value)`` — verified ``sub``, else peer IP.

    The principal is read from ASGI state populated by the auth middleware, so a
    client cannot influence it, and IPs come only from the ASGI ``client`` tuple,
    never from a forgeable ``X-Forwarded-For`` header. Values outside the key
    allowlist become a short SHA-256 digest, which keeps hostile material out of
    both the key namespace and the logs.
    """
    state = scope.get("state") or {}
    principal = state.get("principal")
    sub: Any = None
    if isinstance(principal, Mapping):
        sub = principal.get("sub")
    elif principal is not None:
        sub = getattr(principal, "sub", None)
    if isinstance(sub, str) and sub.strip():
        return "sub", _safe_key_part(sub.strip())

    client = scope.get("client")
    peer_ip = client[0] if isinstance(client, (tuple, list)) and client else None
    if isinstance(peer_ip, str) and peer_ip.strip():
        return "ip", _safe_key_part(peer_ip.strip())

    _log(logging.WARNING, "rate_limit_identity_unknown")
    return "ip", _UNKNOWN_IP

def _safe_key_part(value: str) -> str:
    """Allowlist-sanitize identity material before it enters a cache key."""
    if _KEY_SAFE_RE.match(value):
        return value
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

def _identity_ref(identity_type: str, identity_value: str) -> str:
    """Correlation-safe identity for logs: type plus digest, never the raw value."""
    return f"{identity_type}:{hashlib.sha256(identity_value.encode('utf-8')).hexdigest()[:16]}"

def _as_bytes(value: Any) -> bytes:
    return value if isinstance(value, bytes) else str(value).encode("latin-1")

def _correlation_id(scope: Mapping[str, Any]) -> str:
    """Reuse a well-formed ``X-Request-ID``; otherwise mint a fresh id (CWE-117)."""
    wanted = HEADER_CORRELATION_ID.lower()
    for raw in scope.get("headers") or ():
        try:
            name, value = raw[0], raw[1]
        except (TypeError, IndexError):
            continue
        name = _as_bytes(name).decode("latin-1").lower()
        if name == wanted:
            candidate = _as_bytes(value).decode("latin-1")
            if _CORRELATION_ID_RE.match(candidate):
                return candidate
    return uuid.uuid4().hex

def _evaluate_cache(
    cache: CachePort, key: str, route_limit: RouteLimit
) -> tuple[bool, float, int]:
    """Decide via the distributed counter; raises ``BucketError`` when undecidable.

    The port's only counter primitive is an atomic increment aligned to the
    window, so the enforced ceiling is ``limit`` and the reset bound is the
    window rollover at ``now + window_s``; sub-window refill cannot be computed
    without a server-side eval primitive. ``burst`` is carried through to the
    fallback, which does model refill.
    """
    count = cache.incr_with_ttl(key, route_limit.window_s)
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise BucketError("cache returned a non-positive counter sentinel")
    if cache.degraded:
        raise BucketError("cache reported degraded after counter operation")
    remaining = max(0, route_limit.limit - count)
    return count <= route_limit.limit, float(remaining), math.ceil(time.time()) + route_limit.window_s

def _log(level: int, event: str, **fields: Any) -> None:
    """Structured JSON log line; no user-controlled value is interpolated raw."""
    payload = {"event": event, "level": logging.getLevelName(level), **fields}
    logger.log(level, json.dumps(payload, ensure_ascii=False, default=str))

class RateLimitMiddleware:
    """Pure ASGI token-bucket limiter keyed on JWT ``sub`` (peer IP when anonymous)."""

    def __init__(
        self,
        app: Any,
        settings: Settings,
        cache: CachePort,
        fallback: RateLimiterBackend | None = None,
    ) -> None:
        self.app = app
        self.cache = cache
        self.fallback = fallback
        self.limits = build_limits(settings)
        _log(
            logging.INFO,
            "rate_limit_configured",
            fallback_present=fallback is not None,
            limits={r.name: f"{r.limit}/{r.window_s}s burst {r.burst}" for r in self.limits},
        )
        if fallback is None:
            # Read tiers would go unenforced during a cache outage; wiring a
            # fallback keeps governance there too (mutation tiers deny instead).
            _log(logging.WARNING, "rate_limit_fallback_missing")

    async def __call__(self, scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        method = (scope.get("method") or "GET").upper()
        if is_exempt(path, method):
            await self.app(scope, receive, send)
            return

        route_limit = resolve_limit(path, method, self.limits)
        if route_limit is None:
            await self.app(scope, receive, send)
            return

        identity_type, identity_value = _identity_of(scope)
        key = CacheKeys.rate(
            f"{identity_type}:{identity_value}", route_limit.name, str(route_limit.window_s)
        )
        correlation_id = _correlation_id(scope)

        allowed, remaining, reset, degraded = await self._decide(route_limit, key, correlation_id)

        if not allowed:
            await self._reject(
                send,
                path=path,
                route_limit=route_limit,
                reset=reset,
                correlation_id=correlation_id,
                identity_type=identity_type,
                identity_value=identity_value,
                degraded=degraded,
            )
            return

        headers = {
            _HDR_LIMIT: str(route_limit.limit),
            _HDR_REMAINING: str(max(0, int(remaining))),
            _HDR_RESET: str(int(reset)),
        }
        if degraded:
            headers["X-RateLimit-Status"] = "degraded"
        await self.app(scope, receive, self._injecting_send(send, headers))

    async def _decide(
        self, route_limit: RouteLimit, key: str, correlation_id: str
    ) -> tuple[bool, float, int, bool]:
        """Counter decision with degraded routing; never raises into the request path."""
        if not self.cache.degraded:
            try:
                return (*_evaluate_cache(self.cache, key, route_limit), False)
            except Exception as exc:  # a limiter failure must not fail the request
                reason = type(exc).__name__
        else:
            reason = "cache_degraded"
        _log(
            logging.WARNING,
            "rate_limiter_degraded",
            correlation_id=correlation_id,
            route_class=route_limit.name,
            reason=reason,
        )

        if self.fallback is not None:
            allowed, remaining, reset = self.fallback.allow(
                key, route_limit.limit, route_limit.window_s, route_limit.burst
            )
            return allowed, remaining, reset, True

        # No fallback and no distributed counter: deny the security-critical
        # tiers outright rather than drop throttling during an outage.
        reset = math.ceil(time.time()) + route_limit.window_s
        if route_limit.name in {"auth", "gen", "mutate"}:
            return False, 0.0, reset, True
        _log(
            logging.WARNING,
            "rate_limit_unenforced",
            correlation_id=correlation_id,
            route_class=route_limit.name,
        )
        return True, float(route_limit.limit), reset, True

    def _injecting_send(self, send: Any, extra: Mapping[str, str]) -> Any:
        """Wrap ``send`` so the rate-limit headers accompany every real response."""
        added = [(_as_bytes(name), _as_bytes(value)) for name, value in extra.items()]
        names = {name.lower() for name, _ in added}

        async def sending(message: MutableMapping[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                kept = [
                    (_as_bytes(raw_name), _as_bytes(raw_value))
                    for raw_name, raw_value in (message.get("headers") or [])
                    if _as_bytes(raw_name).lower() not in names
                ]
                message["headers"] = kept + added
            await send(message)

        return sending

    async def _reject(
        self,
        send: Any,
        *,
        path: str,
        route_limit: RouteLimit,
        reset: int,
        correlation_id: str,
        identity_type: str,
        identity_value: str,
        degraded: bool,
    ) -> None:
        """Emit the 429 problem body with ``Retry-After`` and the limit headers."""
        retry_after = max(1, int(math.ceil(reset - time.time())))
        problem = ProblemDetails(
            title="Rate Limit Exceeded",
            status=429,
            detail=f"System processing peak load; retry after {retry_after}s",
            error_code="RATE_LIMITED",
            instance=path if _INSTANCE_PATH_RE.match(path) else None,
            correlation_id=correlation_id[:64],
            retry_after=retry_after,
        )
        body = problem.model_dump_json(exclude_none=True).encode("utf-8")

        _log(
            logging.WARNING,
            "rate_limit_exhausted",
            correlation_id=correlation_id,
            route_class=route_limit.name,
            identity=_identity_ref(identity_type, identity_value),
            limit=route_limit.limit,
            degraded=degraded,
        )

        # Rejections are otherwise far cheaper than a served request, which
        # leaks bucket state to a client that only measures latency.
        await asyncio.sleep(_MIN_429_LATENCY_S)

        headers = [
            (b"content-type", _as_bytes(PROBLEM_JSON_MEDIA_TYPE)),
            (b"content-length", _as_bytes(len(body))),
            (b"retry-after", _as_bytes(retry_after)),
            (_as_bytes(HEADER_CORRELATION_ID).lower(), _as_bytes(correlation_id)),
            (_as_bytes(_HDR_LIMIT), _as_bytes(route_limit.limit)),
            (_as_bytes(_HDR_REMAINING), b"0"),
            (_as_bytes(_HDR_RESET), _as_bytes(int(reset))),
        ]
        if degraded:
            headers.append((b"x-ratelimit-status", b"degraded"))

        await send({"type": "http.response.start", "status": 429, "headers": headers})
        await send({"type": "http.response.body", "body": body})

__all__ = [
    "LIMITS",
    "RateLimitMiddleware",
    "RateLimiterBackend",
    "RouteLimit",
    "build_limits",
    "is_exempt",
    "resolve_limit",
]
