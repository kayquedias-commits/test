"""API composition root: application factory, middleware stack, process lifecycle.

Outermost Frameworks & Drivers module — the only place all layers are visible at
once (the dependency-inversion point). It wires; it does not orchestrate: zero
domain or use-case imports, no ORM models, no migrations, no business logic.

Middleware execution contract (outermost -> innermost), asserted at boot:

    SecurityHeaders -> CORS -> CorrelationId -> RateLimit -> Auth -> Idempotency -> router

* CorrelationId wraps RateLimit so throttled responses still carry X-Request-ID (§8.1).
* RateLimit precedes Auth: shed load at an O(1) counter before paying JWT crypto
  cost (DoS mitigation, §5.6).
* Auth precedes Idempotency: a reservation is only ever attributable to a verified
  ``sub``, so unauthenticated traffic can never fill the idempotency table.

``/metrics`` is never a route on this app (§8.3): the Prometheus exposition is a
separate listener on the non-public ``METRICS_PORT``. ``/health`` exemptions are
exact-path lists owned by Auth/RateLimit middlewares; this file only guarantees
the ordering that makes those exemptions effective. TLS terminates at the
ingress — no ssl_certfile/ssl_keyfile belongs on this process.
"""

from __future__ import annotations

import inspect
import json
import re
import uuid
from contextlib import asynccontextmanager, suppress
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware

from app.config import Settings, get_settings
from app.dependencies import AppContainer
from app.infrastructure.observability.logging import configure_logging, get_logger
from app.infrastructure.observability.metrics import start_metrics_server, stop_metrics_server
from app.infrastructure.observability.tracing import configure_tracing
from app.interface.api.v1.router import api_router
from app.interface.errors import register_exception_handlers
from app.interface.middleware.auth import AuthMiddleware
from app.interface.middleware.correlation_id import CorrelationIdMiddleware
from app.interface.middleware.idempotency import IdempotencyMiddleware
from app.interface.middleware.rate_limit import RateLimitMiddleware

try:
    from app.interface.api.v1.router import health_router
except ImportError:
    # Orchestrator-compat mount is optional: main defines a minimal fallback
    # /health if router.py ships only the aggregated api_router.
    health_router = None  # type: ignore[assignment]

__all__ = ["app", "create_app", "main"]

_API_PORT = 8000

# 1 MB request-body cap (CWE-770): oversized filters[]/formatting_options JSON
# is rejected on Content-Length before the body is read. Enforced here because
# the deployed uvicorn exposes no request-size knob.
_MAX_REQUEST_BODY_BYTES = 1_048_576

_HSTS_VALUE = "max-age=31536000; includeSubDomains; preload"
_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)

# Execution order, outermost first; asserted against app.user_middleware so a
# contributor reordering the stack fails at boot instead of silently weakening
# the rate-limit-before-auth and auth-before-idempotency controls.
_EXPECTED_MIDDLEWARE_ORDER = (
    "_SecurityHeadersMiddleware",
    "CORSMiddleware",
    "CorrelationIdMiddleware",
    "RateLimitMiddleware",
    "AuthMiddleware",
    "IdempotencyMiddleware",
)

# Mirrors CorrelationIdMiddleware's allowlist so a forged X-Request-ID can
# never split the 413 response (CWE-113).
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9._:\-]{1,64}")

def _clean_correlation_id(scope: Any) -> str:
    """Return a well-formed X-Request-ID from the scope, or mint a fresh one."""
    candidate = None
    for name, value in scope.get("headers") or ():
        if name == b"x-request-id":
            candidate = value.decode("latin-1")
    if candidate is not None and _CORRELATION_ID_RE.fullmatch(candidate):
        return candidate
    return uuid.uuid4().hex

class _SecurityHeadersMiddleware:
    """Outermost pure-ASGI headers + body-size guard, independent of app logic.

    Runs before every other concern, so HSTS/nosniff/Referrer-Policy appear on
    every response — including unhandled 500s and CORS preflight rejections.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        too_large, length = self._over_body_cap(scope)
        if too_large:
            await self._reject_too_large(scope, send, length)
            return

        method = str(scope.get("method", "GET")).upper()
        scheme = scope.get("scheme", "http")
        forwarded_proto = None
        for name, value in scope.get("headers") or ():
            if name == b"x-forwarded-proto":
                forwarded_proto = value.decode("latin-1").split(",")[0].strip().lower()

        async def sending(message: Any) -> None:
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 0))
                headers = list(message.get("headers") or [])
                added = list(_SECURITY_HEADERS)
                # HSTS only on the client-facing HTTPS scheme: emitting it over
                # plain HTTP would pin clients onto a channel that never
                # presents TLS (CWE-319).
                if scheme == "https" or forwarded_proto == "https":
                    added.append(("Strict-Transport-Security", _HSTS_VALUE))
                if method not in ("GET", "HEAD") or status >= 400:
                    added.append(("Cache-Control", "no-store"))
                headers.extend((name.lower().encode("latin-1"), value.encode("latin-1"))
                               for name, value in added)
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, sending)

    @staticmethod
    def _over_body_cap(scope: Any) -> tuple[bool, int | None]:
        content_length = None
        for name, value in scope.get("headers") or ():
            if name == b"content-length":
                try:
                    content_length = int(value.decode("latin-1"))
                except ValueError:
                    return True, None
        if content_length is not None and content_length > _MAX_REQUEST_BODY_BYTES:
            return True, content_length
        return False, content_length

    @staticmethod
    async def _reject_too_large(scope: Any, send: Any, length: int | None) -> None:
        correlation = _clean_correlation_id(scope)
        detail = f"Request body exceeds the {_MAX_REQUEST_BODY_BYTES} byte limit."
        if length is not None:
            detail = f"Request body of {length} bytes exceeds the {_MAX_REQUEST_BODY_BYTES} byte limit."
        body = json.dumps(
            {
                "type": "/errors/payload-too-large",
                "title": "Payload Too Large",
                "status": 413,
                "detail": detail,
                "error_code": "VALIDATION_FAILED",
                "correlation_id": correlation,
            }
        ).encode("utf-8")
        headers = [
            (b"content-type", b"application/problem+json"),
            (b"content-length", str(len(body)).encode("latin-1")),
            (b"x-request-id", correlation.encode("latin-1")),
            (b"x-correlation-id", correlation.encode("latin-1")),
            (b"cache-control", b"no-store"),
        ]
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})

class _LazyCachePort:
    """CachePort façade that resolves the container-built cache at request time.

    Starlette instantiates middleware in ``create_app``, but the container (and
    its Redis client) is deliberately not built until the lifespan — the proxy
    defers the lookup so the middleware stack can be assembled without I/O at
    import/creation time.
    """

    def __init__(self, app: FastAPI) -> None:
        self._app = app

    def _target(self) -> Any:
        container = getattr(self._app.state, "container", None)
        cache = getattr(container, "cache", None)
        if cache is None:
            raise RuntimeError("cache port unavailable: application container not built")
        return cache

    @property
    def degraded(self) -> bool:
        return bool(self._target().degraded)

    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        return int(self._target().incr_with_ttl(key, window_seconds))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target(), name)

def _lazy_uow_factory(app: FastAPI) -> Any:
    """Resolve the container's unit-of-work factory at call time, not wiring time."""

    def factory() -> Any:
        container = getattr(app.state, "container", None)
        uow_factory = getattr(container, "uow_factory", None)
        if uow_factory is None:
            raise RuntimeError("unit-of-work factory unavailable: container not built")
        return uow_factory()

    return factory

def _assert_boot_safety(settings: Settings) -> None:
    """Fail-fast invariants checked before any request can be served."""
    if settings.METRICS_PORT == _API_PORT:
        raise RuntimeError(
            "METRICS_PORT must differ from the public API port; /metrics would be "
            "reachable on the public listener"
        )
    # Settings already rejects wildcard/null origins in production; this is the
    # defense-in-depth net for hand-built Settings objects (CWE-942).
    for origin in settings.CORS_ALLOWED_ORIGINS:
        if not origin or origin in {"*", "null"}:
            raise RuntimeError("CORS_ALLOWED_ORIGINS contains an unsafe entry")
    # Settings' ge=1 validators make a zero rate-limit unrepresentable; the
    # effective budget table itself is logged by RateLimitMiddleware's init (S-11).

def _assert_middleware_order(app: FastAPI) -> None:
    """Compare the assembled stack against the mandated execution order.

    ``add_middleware`` prepends, so ``user_middleware[0]`` is the outermost
    layer and the list order *is* the execution order.
    """
    actual = tuple(m.cls.__name__ for m in app.user_middleware)
    if actual != _EXPECTED_MIDDLEWARE_ORDER:
        raise RuntimeError(
            f"middleware order violated: expected {_EXPECTED_MIDDLEWARE_ORDER}, got {actual}"
        )

def _stop_outbox_worker(worker: Any, drain_seconds: int) -> None:
    """Signal the in-process audit-outbox thread and join inside the drain window."""
    if worker is None:
        return
    timeout = max(min(drain_seconds - 2, 28), 1)
    stop = getattr(worker, "stop", None)
    if callable(stop):
        try:
            stop(timeout=timeout)
            return
        except TypeError:
            with suppress(Exception):
                stop()
    else:
        stop_event = getattr(worker, "stop_event", None)
        if stop_event is not None:
            with suppress(Exception):
                stop_event.set()
    thread = getattr(worker, "thread", None)
    if thread is not None:
        with suppress(Exception):
            thread.join(timeout=timeout)

def create_app(settings: Settings | None = None) -> FastAPI:
    """Build a fully wired FastAPI application; safe for fresh per-test instances."""
    settings = settings or get_settings()
    _assert_boot_safety(settings)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        logger = get_logger(__name__)
        configure_logging(settings)

        built = AppContainer.build(settings)
        if inspect.isawaitable(built):
            built = await built
        application.state.container = built

        outbox_worker = None
        if settings.AUDIT_SYNC_FLUSH_MODE == "outbox":
            # In-process thread is the <=5 s freshness path for API-side outbox
            # rows; the standalone worker covers the same table cluster-wide via
            # FOR UPDATE SKIP LOCKED, so both may run concurrently.
            outbox_worker = getattr(built, "audit_outbox_worker", None)
            start = getattr(outbox_worker, "start", None)
            if callable(start):
                start()
            elif outbox_worker is None and settings.is_production:
                logger.warning("audit_outbox_worker_missing", mode=settings.AUDIT_SYNC_FLUSH_MODE)

        warm_auth = getattr(built, "warm_up_auth", None)
        if callable(warm_auth):
            # JWKS warm-up is best-effort: an unreachable IdP must not become a
            # boot-time DoS amplifier — the auth middleware refreshes lazily.
            try:
                maybe_awaitable = warm_auth()
                if inspect.isawaitable(maybe_awaitable):
                    await maybe_awaitable
            except Exception as exc:  # noqa: BLE001
                logger.warning("auth_warmup_failed", error_type=type(exc).__name__)

        try:
            start_metrics_server(settings.METRICS_PORT)
        except Exception as exc:  # noqa: BLE001 - bind failure must not abort serving
            logger.warning("metrics_server_failed", error_type=type(exc).__name__)

        configure_tracing(application)
        logger.info(
            "application_started",
            service=settings.SERVICE_NAME,
            environment=settings.ENVIRONMENT,
        )

        try:
            yield
        finally:
            _stop_outbox_worker(outbox_worker, settings.GRACEFUL_SHUTDOWN_SECONDS)
            closed = built.aclose()
            if inspect.isawaitable(closed):
                await closed
            stop_metrics_server()
            logger.info("application_stopped")

    app = FastAPI(
        title="Financial Report Generation API",
        version="1.0",
        lifespan=lifespan,
        # Never derived from settings: a production trace-rendering debug page
        # is an information-disclosure vector (CWE-209).
        debug=False,
        docs_url=None,
        redoc_url=None,
        # OpenAPI inventory stays off the public surface in production (CWE-200).
        openapi_url=None if settings.is_production else "/api/v1/openapi.json",
    )

    # Handlers register before routers mount (errors.py contract).
    register_exception_handlers(app)

    app.include_router(api_router, prefix="/api/v1")
    if health_router is not None:
        app.include_router(health_router)
    else:
        _mount_fallback_health(app)

    # Starlette treats the LAST-added middleware as outermost (add prepends to
    # user_middleware), so the calls below are in reverse of the execution
    # contract documented at the top: Idempotency (innermost, post-auth
    # reservation) -> Auth -> RateLimit -> CorrelationId -> CORS ->
    # SecurityHeaders (outermost).
    app.add_middleware(IdempotencyMiddleware, uow_factory=_lazy_uow_factory(app))
    app.add_middleware(AuthMiddleware)
    app.add_middleware(
        RateLimitMiddleware,
        settings=settings,
        cache=_LazyCachePort(app),
    )
    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.CORS_ALLOWED_ORIGINS),
        allow_credentials=True,
        # Explicit allowlist; "*" here would let a hostile origin replay bearer
        # tokens cross-origin (CWE-942).
        allow_headers=["Authorization", "Idempotency-Key", "X-Request-ID", "Content-Type"],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        expose_headers=[
            "X-Request-ID",
            "X-Correlation-ID",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "X-Redirect-Context",
            "Retry-After",
        ],
    )
    app.add_middleware(_SecurityHeadersMiddleware)

    _assert_middleware_order(app)
    return app

def _mount_fallback_health(app: FastAPI) -> None:
    """Top-level /health when router.py ships no standalone health router."""

    async def health(request: Request) -> JSONResponse:
        snapshot: Any = None
        probe = getattr(getattr(request.app.state, "container", None), "health_status", None)
        if callable(probe):
            try:
                snapshot = probe()
                if inspect.isawaitable(snapshot):
                    snapshot = await snapshot
            except Exception:  # noqa: BLE001 - readiness must not raise
                snapshot = None
        if not isinstance(snapshot, dict):
            snapshot = {"status": "unhealthy", "dependencies": {}}
        status = 503 if snapshot.get("status") not in ("ok", "degraded") else 200
        return JSONResponse(status_code=status, content=snapshot)

    app.add_route("/health", health, methods=["GET"], include_in_schema=False)

# Module-level ASGI object for `uvicorn app.main:app`; the container is built
# lazily in the lifespan, so importing this module performs no I/O.
app = create_app()

def main() -> None:
    """Container CMD entrypoint (also serves `uvicorn app.main:create_app --factory`)."""
    drain_seconds = get_settings().GRACEFUL_SHUTDOWN_SECONDS
    # proxy_headers makes request.url.scheme reflect the LB-facing protocol so
    # the HSTS gate decides correctly behind TLS termination. Keep
    # terminationGracePeriodSeconds >= 35 so the drain completes pre-SIGKILL.
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host="0.0.0.0",
        port=_API_PORT,
        timeout_graceful_shutdown=drain_seconds,
        proxy_headers=True,
        forwarded_allow_ips="*",
    )

if __name__ == "__main__":
    main()
