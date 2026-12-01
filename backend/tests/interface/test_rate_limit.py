"""Executable contract for the §5.6 rate-limit middleware.

The counter store is reached only through ``CachePort``, so the whole suite runs
with zero network I/O, zero Redis and no sleeping: time comes from the
``deterministic_clock`` seam. The hard gate is §3.4 — a degraded counter store
must degrade enforcement quality, never disable it ("no silent pass-through").

Accepted degradations documented here rather than tested: ``FallbackRateLimiter``
is per-process, so under N replicas the aggregate ceiling is N x the configured
limit; distributed fairness during a Redis outage is an infrastructure-tier
concern. Bucket-key *format* is deliberately never asserted — only behaviour —
so a key-namespace refactor cannot break this contract suite.
"""

from __future__ import annotations

import inspect
import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest

from app.application.ports.cache_port import CachePort
from app.config import Settings
from app.infrastructure.cache.in_process_lru import FallbackRateLimiter
from app.interface.middleware.rate_limit import (
    RateLimitMiddleware,
    RateLimiterBackend,
    build_limits,
    is_exempt,
    resolve_limit,
)
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    PROBLEM_JSON_MEDIA_TYPE,
    RATE_LIMIT_HEADERS,
)

# §5.6 values pinned as literals (not read from Settings) so a silent retune
# breaks the suite; the companion test below checks the drift in the other
# direction by asserting the Settings defaults equal these numbers.
AUTH_LIMIT = 5
GENERATE_LIMIT = 30
GET_LIMIT = 200
DEFAULT_LIMIT = 100
MUTATE_LIMIT = 60
WINDOW_S = 60

AUTH_PATH = "/api/v1/auth/token"
GENERATE_PATH = "/api/v1/reports/generate"
HEALTH_PATH = "/api/v1/health"

TEST_PEER = ("203.0.113.7", 51234)
OTHER_PEER = ("203.0.113.8", 51234)
FORGED_FORWARDED_FOR = ("X-Forwarded-For", "198.51.100.9")

_ENVELOPE_KEYS = frozenset(
    {
        "type",
        "title",
        "status",
        "detail",
        "error_code",
        "instance",
        "correlation_id",
        "retry_after",
        "field_errors",
    }
)

# "rl:" is the CacheKeys.rate namespace separator — bucket-key spelling must
# never surface in a client-facing body (CWE-209).
_FORBIDDEN_BODY_PATTERNS = (
    r"redis://",
    r"rediss://",
    r"6379",
    r"REDIS_",
    r"\brl:",
    r"FallbackRateLimiter",
    r"RateLimitMiddleware",
    r"Traceback",
    r"File \"",
    r"\.py:\d+",
    r"app\.(interface|infrastructure|application)",
)

def _resolved_settings() -> SimpleNamespace:
    """Settings' rate-limit defaults read from the model, without deployment env."""
    fields = Settings.model_fields
    return SimpleNamespace(
        **{
            name: fields[name].default
            for name in (
                "RATE_LIMIT_AUTH_PER_MINUTE",
                "RATE_LIMIT_GENERATE_PER_MINUTE",
                "RATE_LIMIT_GET_PER_MINUTE",
                "RATE_LIMIT_DEFAULT_PER_MINUTE",
            )
        }
    )

class FakeCachePort(CachePort):
    """In-memory ``CachePort`` double whose call counters prove which store is live.

    Subclassing the real ABC means an unimplemented port method fails at
    instantiation instead of surfacing as a confusing middleware error. When
    ``degraded`` is set it behaves like a Redis adapter under the port's failure
    policy: a negative sentinel, never a counted value.
    """

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._counters: dict[str, tuple[int, float]] = {}
        self._values: dict[str, str] = {}
        self._degraded = False
        self.get_calls = 0
        self.set_calls = 0
        self.evict_calls = 0
        self.mget_calls = 0
        self.incr_calls = 0

    def set_degraded(self, value: bool) -> None:
        """Flip the circuit-breaker signal the middleware consults before counting."""
        self._degraded = bool(value)

    @property
    def degraded(self) -> bool:
        """Circuit-breaker signal reported to the middleware."""
        return self._degraded

    def bucket_writes(self) -> int:
        """Total writes to either API — zero proves the store was never touched."""
        return self.set_calls + self.incr_calls

    def get(self, key: str) -> str | None:
        """Read a value entry (never used for buckets by the middleware)."""
        self.get_calls += 1
        return self._values.get(key)

    def set(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Store a value entry (never used for buckets by the middleware)."""
        self.set_calls += 1
        self._values[key] = value

    def evict(self, key: str) -> None:
        """Drop one value entry."""
        self.evict_calls += 1
        self._values.pop(key, None)

    def mget(self, keys: Sequence[str]) -> Mapping[str, str | None]:
        """Batch read, always answering every requested key."""
        self.mget_calls += 1
        return {key: self._values.get(key) for key in keys}

    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        """Fixed-window counter aligned to ``window_seconds``; the middleware's path."""
        self.incr_calls += 1
        if self._degraded:
            return -1
        now = self._clock()
        count, expires_at = self._counters.get(key, (0, now))
        if now >= expires_at:
            self._counters[key] = (1, now + window_seconds)
            return 1
        self._counters[key] = (count + 1, expires_at)
        return count + 1

class _FallbackBridge:
    """Adapt ``FallbackRateLimiter`` onto the middleware's ``RateLimiterBackend`` port.

    The middleware calls ``allow(key, limit, window_s, burst)`` and unpacks
    ``(allowed, remaining, reset)``; the production limiter takes no ``burst`` and
    returns ``(allowed, retry_after)``. ``app/main.py`` supplies no fallback today,
    so this bridge is the adapter the composition root would own — the mismatch is
    a production wiring gap, not a test convenience.
    """

    def __init__(self, limiter: FallbackRateLimiter) -> None:
        self.limiter = limiter
        self._counts: dict[str, int] = {}

    @property
    def charged(self) -> int:
        """Requests attributed to the fallback store across all keys."""
        return sum(self._counts.values())

    def allow(self, key: str, limit: int, window_s: int, burst: int) -> tuple[bool, float, int]:
        """Return ``(allowed, remaining, reset)`` in the middleware's shape."""
        allowed, retry_after = self.limiter.allow(key, limit, window_s)
        self._counts[key] = self._counts.get(key, 0) + 1
        horizon = retry_after if not allowed else float(window_s)
        return allowed, float(max(0, limit - self._counts[key])), math.ceil(time.time() + horizon)

@dataclass(frozen=True)
class _Response:
    """Minimal ASGI response captured from the middleware's ``send`` callable."""

    status: int
    headers: dict[str, str]
    body: str

    def json(self) -> dict[str, Any]:
        """Decode the response body as JSON."""
        return json.loads(self.body)

def _downstream_app(status: int = 200, body: bytes = b'{"ok":true}') -> Any:
    """Build the upstream ASGI app the middleware fronts."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    return app

def _scope(
    method: str,
    path: str,
    *,
    sub: str | None = None,
    client: tuple[str, int] = TEST_PEER,
    headers: Sequence[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Build an HTTP ASGI scope.

    ``state["principal"]`` is what the auth middleware writes from *verified* JWT
    claims — the rate limiter never re-parses the Authorization header, and peer
    IPs come only from the ASGI ``client`` tuple, never from ``X-Forwarded-For``.
    Bucket keys therefore carry an opaque ``sub``, never email or username
    (data-minimisation per §6.1).
    """
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "root_path": "",
        "headers": [(name.lower().encode(), value.encode()) for name, value in headers],
        "client": client,
        "server": ("testserver", 80),
        "state": {} if sub is None else {"principal": {"sub": sub}},
    }

async def _drive(
    middleware: RateLimitMiddleware,
    *,
    method: str = "GET",
    path: str = "/api/v1/reports",
    sub: str | None = None,
    client: tuple[str, int] = TEST_PEER,
    headers: Sequence[tuple[str, str]] = (),
) -> _Response:
    """Run one request through the middleware and capture what it emitted."""
    messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    await middleware(_scope(method, path, sub=sub, client=client, headers=headers), receive, send)

    status = 0
    captured: dict[str, str] = {}
    chunks: list[bytes] = []
    for message in messages:
        if message["type"] == "http.response.start":
            status = int(message["status"])
            captured = {
                name.decode("latin-1").lower(): value.decode("latin-1")
                for name, value in (message.get("headers") or [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body") or b"")
    return _Response(status=status, headers=captured, body=b"".join(chunks).decode("utf-8"))

async def _drive_n(
    middleware: RateLimitMiddleware,
    count: int,
    **kwargs: Any,
) -> list[_Response]:
    """Issue ``count`` sequential requests and return every response."""
    return [await _drive(middleware, **kwargs) for _ in range(count)]

def _make_middleware(
    cache: FakeCachePort,
    *,
    fallback: RateLimiterBackend | None = None,
    status: int = 200,
) -> RateLimitMiddleware:
    """Wire the middleware standalone over a canned upstream app."""
    return RateLimitMiddleware(_downstream_app(status), _resolved_settings(), cache, fallback)

def _bucket_state(response: _Response) -> tuple[int, int]:
    """Parse ``(limit, remaining)`` after asserting all three §5.6 headers exist."""
    for header in RATE_LIMIT_HEADERS:
        assert header.lower() in response.headers, f"{header} missing"
    return (
        int(response.headers["x-ratelimit-limit"]),
        int(response.headers["x-ratelimit-remaining"]),
    )

@pytest.fixture
def fake_cache(deterministic_clock: Any) -> FakeCachePort:
    """Per-test store double (function scope: buckets must never bleed across tests)."""
    return FakeCachePort(clock=deterministic_clock.now_epoch)

@pytest.fixture
def limiter(fake_cache: FakeCachePort) -> RateLimitMiddleware:
    """Middleware with the distributed store healthy and no fallback injected."""
    return _make_middleware(fake_cache)

def test_configured_defaults_match_the_spec_envelope() -> None:
    """Given the deployment config model, When reading its defaults, Then §5.6 holds."""
    fields = Settings.model_fields
    assert fields["RATE_LIMIT_AUTH_PER_MINUTE"].default == AUTH_LIMIT
    assert fields["RATE_LIMIT_GENERATE_PER_MINUTE"].default == GENERATE_LIMIT
    assert fields["RATE_LIMIT_GET_PER_MINUTE"].default == GET_LIMIT
    assert fields["RATE_LIMIT_DEFAULT_PER_MINUTE"].default == DEFAULT_LIMIT

async def test_within_limit_passes_and_headers_emitted(
    limiter: RateLimitMiddleware,
    fake_cache: FakeCachePort,
    deterministic_clock: Any,
) -> None:
    """Given budget remains, When a GET is served, Then headers carry the real state."""
    assert isinstance(fake_cache, CachePort)
    window_end = int(deterministic_clock.now_epoch()) + WINDOW_S

    first = await _drive(limiter, sub="analyst-1")
    second = await _drive(limiter, sub="analyst-1")
    third = await _drive(limiter, sub="analyst-1")

    for response in (first, second, third):
        assert response.status == 200
        assert response.body == '{"ok":true}'
    # Exactly one unit of decrement per request — no off-by-one, no double-charge.
    assert _bucket_state(first) == (GET_LIMIT, GET_LIMIT - 1)
    assert _bucket_state(second) == (GET_LIMIT, GET_LIMIT - 2)
    assert _bucket_state(third) == (GET_LIMIT, GET_LIMIT - 3)
    assert int(first.headers["x-ratelimit-reset"]) == window_end
    assert fake_cache.incr_calls == 3

async def test_bucket_exhaustion_returns_429_with_retry_after(
    limiter: RateLimitMiddleware, deterministic_clock: Any
) -> None:
    """Given a full generate bucket, When it is spent, Then 429 with a bounded Retry-After."""
    allowed = await _drive_n(
        limiter, GENERATE_LIMIT, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )
    assert all(response.status == 200 for response in allowed)
    assert _bucket_state(allowed[-1]) == (GENERATE_LIMIT, 0)

    rejected = await _drive(
        limiter,
        method="POST",
        path=GENERATE_PATH,
        sub="analyst-1",
        headers=(("X-Request-ID", "rl-exhaust-check"),),
    )

    assert rejected.status == 429
    assert rejected.headers["content-type"].startswith(PROBLEM_JSON_MEDIA_TYPE)
    body = rejected.json()
    assert set(body) <= _ENVELOPE_KEYS
    assert body["status"] == 429
    # The closed ErrorCode Literal in schemas/common.py names this code;
    # "RATE_LIMIT_EXCEEDED" is not a servable value.
    assert body["error_code"] == "RATE_LIMITED"
    assert body["correlation_id"] == "rl-exhaust-check"
    assert rejected.headers[HEADER_CORRELATION_ID.lower()] == "rl-exhaust-check"
    assert body["instance"] == GENERATE_PATH

    retry_after = int(rejected.headers["retry-after"])
    assert body["retry_after"] == retry_after
    # Bounded to the window: the frontend's 1s..30s backoff loop (§4.4) depends
    # on a truthful value — 0 means "retry now", >60 means a fabricated reset.
    assert 1 <= retry_after <= WINDOW_S
    assert int(rejected.headers["x-ratelimit-remaining"]) == 0
    reset = int(rejected.headers["x-ratelimit-reset"])
    assert abs((reset - int(deterministic_clock.now_epoch())) - retry_after) <= 1

async def test_buckets_are_scoped_per_sub(limiter: RateLimitMiddleware) -> None:
    """Given one principal is throttled, When another asks, Then its allowance is intact."""
    await _drive_n(
        limiter, GENERATE_LIMIT, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )
    exhausted = await _drive(limiter, method="POST", path=GENERATE_PATH, sub="analyst-1")
    assert exhausted.status == 429

    other = await _drive(limiter, method="POST", path=GENERATE_PATH, sub="cfo-1")
    assert other.status == 200
    assert _bucket_state(other) == (GENERATE_LIMIT, GENERATE_LIMIT - 1)

async def test_same_sub_distinct_routes_distinct_buckets(
    limiter: RateLimitMiddleware,
) -> None:
    """Given a route class is spent, When the same sub uses another, Then it is unaffected."""
    await _drive_n(
        limiter, GENERATE_LIMIT, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )

    auth = await _drive(limiter, method="POST", path=AUTH_PATH, sub="analyst-1")
    read = await _drive(limiter, method="GET", path="/api/v1/reports", sub="analyst-1")

    assert auth.status == 200
    assert _bucket_state(auth) == (AUTH_LIMIT, AUTH_LIMIT - 1)
    assert read.status == 200
    assert _bucket_state(read) == (GET_LIMIT, GET_LIMIT - 1)

async def test_auth_token_stricter_limit(limiter: RateLimitMiddleware) -> None:
    """Given the credential-stuffing surface, When hammered anonymously, Then 5/min by IP.

    No principal exists pre-authentication, so the bucket is keyed on the ASGI
    peer tuple; a rotating ``X-Forwarded-For`` must not buy a fresh budget.
    """
    allowed = await _drive_n(limiter, AUTH_LIMIT, method="POST", path=AUTH_PATH, sub=None)
    assert all(response.status == 200 for response in allowed)
    assert _bucket_state(allowed[0]) == (AUTH_LIMIT, AUTH_LIMIT - 1)

    rejected = await _drive(limiter, method="POST", path=AUTH_PATH, sub=None)
    assert rejected.status == 429
    assert rejected.headers["x-ratelimit-limit"] == str(AUTH_LIMIT)

    spoofed = await _drive(
        limiter, method="POST", path=AUTH_PATH, sub=None, headers=(FORGED_FORWARDED_FOR,)
    )
    assert spoofed.status == 429

    neighbour = await _drive(
        limiter, method="POST", path=AUTH_PATH, sub=None, client=OTHER_PEER
    )
    assert neighbour.status == 200
    assert _bucket_state(neighbour) == (AUTH_LIMIT, AUTH_LIMIT - 1)

@pytest.mark.parametrize(
    ("method", "path", "class_name", "expected"),
    [
        pytest.param("POST", AUTH_PATH, "auth", AUTH_LIMIT, id="auth-token-5"),
        pytest.param("POST", GENERATE_PATH, "gen", GENERATE_LIMIT, id="generate-30"),
        pytest.param(
            "POST", "/api/v1/reports/rpt-1/approve", "mutate", MUTATE_LIMIT, id="mutation-60"
        ),
        pytest.param("GET", "/api/v1/reports", "read", GET_LIMIT, id="reports-get-200"),
        pytest.param("GET", "/api/v1/audit-logs", "read", GET_LIMIT, id="audit-logs-get-200"),
        pytest.param("GET", "/api/v1/reports/jobs/job-1", "read", GET_LIMIT, id="job-status-200"),
        pytest.param("PATCH", "/health", "default", DEFAULT_LIMIT, id="fallback-class-100"),
    ],
)
def test_route_table_resolves_every_spec_class(
    method: str, path: str, class_name: str, expected: int
) -> None:
    """Given the route-class table, When resolving a path, Then first match wins by class."""
    limits = build_limits(_resolved_settings())

    resolved = resolve_limit(path, method, limits)

    assert resolved is not None
    assert (resolved.name, resolved.limit, resolved.window_s) == (class_name, expected, WINDOW_S)

def test_route_table_precedence_and_config_source() -> None:
    """Given the table, When inspected, Then mutation classes precede reads and come from config."""
    limits = build_limits(_resolved_settings())

    assert tuple(route.name for route in limits) == ("auth", "gen", "mutate", "read", "default")
    assert tuple(route.limit for route in limits) == (
        AUTH_LIMIT,
        GENERATE_LIMIT,
        MUTATE_LIMIT,
        GET_LIMIT,
        DEFAULT_LIMIT,
    )
    # The table is derived from injected Settings, not copied from the module literal.
    assert {route.limit for route in build_limits(_resolved_settings())} == {
        AUTH_LIMIT,
        GENERATE_LIMIT,
        MUTATE_LIMIT,
        GET_LIMIT,
        DEFAULT_LIMIT,
    }
    generate_class = resolve_limit(GENERATE_PATH, "POST", limits)
    auth_class = resolve_limit(AUTH_PATH, "POST", limits)
    assert (generate_class.name, auth_class.name) == ("gen", "auth")

async def test_window_refill_after_expiry(
    limiter: RateLimitMiddleware,
    fake_cache: FakeCachePort,
    deterministic_clock: Any,
) -> None:
    """Given a spent window, When it rolls over, Then the budget is whole again (no sleep)."""
    await _drive_n(
        limiter, GENERATE_LIMIT, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )
    denied = await _drive(limiter, method="POST", path=GENERATE_PATH, sub="analyst-1")
    assert denied.status == 429

    deterministic_clock.advance(WINDOW_S)
    refilled = await _drive(limiter, method="POST", path=GENERATE_PATH, sub="analyst-1")

    assert refilled.status == 200
    assert _bucket_state(refilled) == (GENERATE_LIMIT, GENERATE_LIMIT - 1)
    assert int(refilled.headers["x-ratelimit-reset"]) == (
        int(deterministic_clock.now_epoch()) + WINDOW_S
    )
    assert fake_cache.set_calls == 0

async def test_health_endpoint_exempt(
    limiter: RateLimitMiddleware, fake_cache: FakeCachePort
) -> None:
    """Given load, When /health is hammered, Then it never throttles and never counts.

    A rate-limited liveness probe makes a load balancer declare the instance dead
    — a self-inflicted cascading outage worse than no health endpoint at all.
    """
    responses = await _drive_n(limiter, 25, method="GET", path=HEALTH_PATH)

    assert all(response.status == 200 for response in responses)
    assert all(response.body == '{"ok":true}' for response in responses)
    assert fake_cache.incr_calls == 0
    assert fake_cache.bucket_writes() == 0
    assert all("x-ratelimit-limit" not in response.headers for response in responses)

    limits = build_limits(_resolved_settings())
    assert is_exempt(HEALTH_PATH, "GET") is True
    assert is_exempt("/metrics", "GET") is True
    assert is_exempt("/api/v1/reports", "OPTIONS") is True
    # The exemption is a strict prefix allowlist: bare "/health" is not one of the
    # exempt prefixes, and traversal/encoded-dot tricks cannot borrow one.
    assert is_exempt("/health", "GET") is False
    assert resolve_limit("/health", "GET", limits).name == "default"
    assert is_exempt("/api/v1/health/../reports/generate", "POST") is False
    assert is_exempt("/api/v1/health%2e%2e/reports/generate", "POST") is False

async def test_redis_degraded_uses_in_process_fallback_and_still_enforces(
    deterministic_clock: Any, fake_cache: FakeCachePort
) -> None:
    """Given the counter store is degraded, When generate is hammered, Then enforcement holds.

    The suite's hard gate: ``allowed_count`` is compared to the limit by exact
    equality, so a refactor that lets the degraded branch fall through to
    ``call_next`` turns this red instead of quietly unthrottling the most
    expensive endpoint while the platform is already impaired.
    """
    fake_cache.set_degraded(True)
    limiter = FallbackRateLimiter(clock=deterministic_clock.now_epoch, max_keys=10_000)
    bridge = _FallbackBridge(limiter)
    assert isinstance(bridge, RateLimiterBackend)
    middleware = _make_middleware(fake_cache, fallback=bridge)

    responses = await _drive_n(
        middleware, GENERATE_LIMIT + 1, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )

    allowed_count = sum(1 for response in responses if response.status == 200)
    rejected = [response for response in responses if response.status == 429]
    assert allowed_count == GENERATE_LIMIT
    assert len(rejected) == 1

    # Pinned to the production concretion, not a test-only stub.
    assert isinstance(bridge.limiter, FallbackRateLimiter)
    assert bridge.charged == GENERATE_LIMIT + 1
    # The degraded store is never written: no swallowed exception masking a broken fallback.
    assert fake_cache.incr_calls == 0
    assert fake_cache.set_calls == 0
    assert fake_cache.bucket_writes() == 0

    served = responses[0]
    assert _bucket_state(served) == (GENERATE_LIMIT, GENERATE_LIMIT - 1)
    assert served.headers["x-ratelimit-status"] == "degraded"
    assert rejected[0].headers["x-ratelimit-status"] == "degraded"
    retry_after = int(rejected[0].headers["retry-after"])
    assert 1 <= retry_after <= WINDOW_S
    assert rejected[0].json()["retry_after"] == retry_after
    # Degraded accuracy is per-process: with N replicas the aggregate ceiling is
    # N x limit. Accepted trade-off against the alternative the spec forbids.

async def test_recovery_to_redis_clears_fallback(
    deterministic_clock: Any, fake_cache: FakeCachePort
) -> None:
    """Given fallback counters, When the store recovers, Then no request is charged twice.

    Combined-consumption accounting is the invariant: every request is attributed
    to exactly one store. Chosen semantic, asserted rather than implied: on
    recovery the distributed counter starts a fresh window and the fallback's
    window state is discarded, so a client may briefly see a more generous
    ``Remaining`` than its fallback-time view. No request pays twice.
    """
    fake_cache.set_degraded(True)
    bridge = _FallbackBridge(FallbackRateLimiter(clock=deterministic_clock.now_epoch))
    middleware = _make_middleware(fake_cache, fallback=bridge)

    degraded_phase = await _drive_n(
        middleware, 20, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )
    assert all(response.status == 200 for response in degraded_phase)
    assert all(
        response.headers["x-ratelimit-status"] == "degraded" for response in degraded_phase
    )
    assert fake_cache.incr_calls == 0

    fake_cache.set_degraded(False)
    recovered_phase = await _drive_n(
        middleware, GENERATE_LIMIT + 1, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )

    total_requests = 20 + GENERATE_LIMIT + 1
    allowed_total = sum(
        1 for response in degraded_phase + recovered_phase if response.status == 200
    )
    assert allowed_total == 20 + GENERATE_LIMIT
    assert [response.status for response in recovered_phase].count(429) == 1
    # Enforcement resumed through the distributed store...
    assert fake_cache.incr_calls > 0
    # ...and no request was charged to both stores.
    assert fake_cache.incr_calls + bridge.charged == total_requests
    assert "x-ratelimit-status" not in recovered_phase[0].headers
    assert _bucket_state(recovered_phase[0]) == (GENERATE_LIMIT, GENERATE_LIMIT - 1)

async def test_429_body_no_leak(limiter: RateLimitMiddleware) -> None:
    """Given an exhausted bucket, When the 429 is served, Then only envelope fields leak."""
    await _drive_n(
        limiter, GENERATE_LIMIT, method="POST", path=GENERATE_PATH, sub="analyst-1"
    )

    rejected = await _drive(
        limiter,
        method="POST",
        path=GENERATE_PATH,
        sub="analyst-1",
        headers=(("X-Request-ID", "ratelimit-no-leak-check"),),
    )

    assert rejected.status == 429
    body = rejected.json()
    assert set(body) <= _ENVELOPE_KEYS
    assert "peak load" in body["detail"].lower()
    assert not any(
        re.search(pattern, rejected.body, re.IGNORECASE) for pattern in _FORBIDDEN_BODY_PATTERNS
    )

async def test_idempotent_replay_still_consumes_one_unit(
    limiter: RateLimitMiddleware, fake_cache: FakeCachePort
) -> None:
    """Given an idempotent POST, When it is replayed, Then the replay still costs one unit.

    Rate limiting is transport-level governance: the replayed request still paid
    for parsing and validation even though the idempotency store skipped the
    expensive work. Consumption is attributed to ``sub``, never to the
    idempotency key, so replaying someone else's key cannot drain their bucket.
    """
    replay_key = ("Idempotency-Key", "9f1c6c1a-0000-4b3a-9e77-000000000001")

    first = await _drive(
        limiter, method="POST", path=GENERATE_PATH, sub="analyst-1", headers=(replay_key,)
    )
    replay = await _drive(
        limiter, method="POST", path=GENERATE_PATH, sub="analyst-1", headers=(replay_key,)
    )

    assert first.status == replay.status == 200
    assert _bucket_state(first) == (GENERATE_LIMIT, GENERATE_LIMIT - 1)
    assert _bucket_state(replay) == (GENERATE_LIMIT, GENERATE_LIMIT - 2)
    assert fake_cache.incr_calls == 2

async def test_non_http_scope_passes_through_without_counting(
    limiter: RateLimitMiddleware, fake_cache: FakeCachePort
) -> None:
    """Given a lifespan scope, When the middleware runs, Then it delegates and stays silent."""
    reached: list[str] = []

    async def spy(scope: Any, receive: Any, send: Any) -> None:
        reached.append(scope["type"])

    async def must_not_send(message: dict[str, Any]) -> None:
        raise AssertionError(f"lifespan scope must not emit HTTP messages: {message}")

    limiter.app = spy

    async def receive() -> dict[str, Any]:
        return {"type": "lifespan.startup"}

    await limiter({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, must_not_send)

    assert reached == ["lifespan"]
    assert fake_cache.incr_calls == 0

async def test_counter_sentinel_denies_rather_than_passes(fake_cache: FakeCachePort) -> None:
    """Given a counter returning the failure sentinel, When deciding, Then mutation denies.

    The port's failure policy is "any value < 1 means deny" — treating ``-1`` as a
    miss would open the gate exactly as wide as a pass-through.
    """

    class _SentinelCache(FakeCachePort):
        def incr_with_ttl(self, key: str, window_seconds: int) -> int:
            """Always report the adapter's failure sentinel."""
            self.incr_calls += 1
            return -1

    sentinel = _SentinelCache(clock=lambda: 1719705600.0)
    middleware = _make_middleware(sentinel)

    rejected = await _drive(middleware, method="POST", path=GENERATE_PATH, sub="analyst-1")

    assert rejected.status == 429
    assert rejected.headers["x-ratelimit-status"] == "degraded"
    assert 1 <= int(rejected.headers["retry-after"]) <= WINDOW_S

async def test_read_tier_without_fallback_reports_unenforced(fake_cache: FakeCachePort) -> None:
    """Given a degraded store and no fallback, When a GET is served, Then it is flagged.

    Reads pass (denying every read during a cache outage is a worse availability
    trade than losing read throttling), but the response must say so instead of
    pretending governance is active — and the security-critical tiers must deny.
    """
    fake_cache.set_degraded(True)
    middleware = _make_middleware(fake_cache)

    read = await _drive(middleware, method="GET", path="/api/v1/reports", sub="analyst-1")
    mutation = await _drive(middleware, method="POST", path=GENERATE_PATH, sub="analyst-1")

    assert read.status == 200
    assert read.headers["x-ratelimit-status"] == "degraded"
    assert mutation.status == 429
    assert fake_cache.incr_calls == 0

async def test_composition_root_uses_the_same_route_table(
    request: pytest.FixtureRequest,
) -> None:
    """Given the composition root, When built, Then identity resolution precedes bucketing.

    Static proof only: ``create_app`` defers container construction to the ASGI
    lifespan, so a request-level pass through the real app would need
    testcontainers (``@pytest.mark.integration``) and is out of scope here. The
    middleware's own contract requires auth to be registered *before* it — an
    unauthenticated stack would bucket every request by IP and void §5.6's
    per-``sub`` enforcement — so the ordering asserted here is auth outermost.
    """
    try:
        from app.main import create_app

        settings = request.getfixturevalue("settings")
        app = (
            create_app(settings)
            if "settings" in inspect.signature(create_app).parameters
            else create_app()
        )
    except Exception:  # depends on optional composition-root deps
        pytest.skip("application composition root unavailable in this environment")

    stack = list(app.user_middleware)
    names = [entry.cls.__name__ for entry in stack]
    assert "RateLimitMiddleware" in names

    if "AuthMiddleware" in names:
        # Identity must be resolved before bucketing; shedding load ahead of
        # identity would throttle on IP instead of on the verified subject.
        assert names.index("AuthMiddleware") < names.index("RateLimitMiddleware")

    entry = stack[names.index("RateLimitMiddleware")]
    kwargs: Mapping[str, Any] = dict(getattr(entry, "kwargs", {}) or {})
    limits = build_limits(kwargs.get("settings") or _resolved_settings())
    assert resolve_limit(AUTH_PATH, "POST", limits).limit == AUTH_LIMIT
    assert resolve_limit(GENERATE_PATH, "POST", limits).limit == GENERATE_LIMIT
    assert resolve_limit("/api/v1/reports", "GET", limits).limit == GET_LIMIT
    if "cache" in kwargs:
        assert kwargs["cache"] is not None
