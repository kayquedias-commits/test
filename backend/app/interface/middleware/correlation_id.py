"""Correlation-id middleware: the traceability spine of every request.

Interface-adapter layer, implemented as pure ASGI so it cannot be bypassed by
exception-handling order. Installed *first* in the stack
(correlation -> rate-limit -> auth -> idempotency) so that throttled,
unauthenticated and failed requests are traceable too. The id is either the
sanitized ``X-Request-ID`` supplied by the client or a generated
``uuid4().hex``; it is echoed back as both ``X-Request-ID`` and
``X-Correlation-ID``, bound into the structlog context (§8.1) and readable
from any layer through :func:`get_correlation_id`.

W3C ``traceparent`` is parsed by
``app.infrastructure.observability.tracing.configure_tracing``; this module
neither reads nor rewrites it, it only guarantees the correlation id is
ambient before that instrumentation runs.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from contextlib import suppress
from contextvars import ContextVar, Token
from typing import Any

from starlette.datastructures import MutableHeaders

from app.infrastructure.observability.logging import (
    bind_context,
    clear_context,
    get_logger,
)

__all__ = [
    "CorrelationIdMiddleware",
    "bind_log_context",
    "get_correlation_id",
    "reset_log_context",
]

Scope = MutableMapping[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

# Anchored + ASCII-only so CRLF, control characters, spaces and Unicode
# digit/separator look-alikes are all rejected (CWE-113, CWE-117). The hyphen
# is escaped to keep the character class a set rather than an ambiguous range.
# Compiled once at module level: this runs before any security control, so the
# per-request cost must stay at one linear match.
_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$", re.ASCII)

_REQUEST_ID_HEADER = b"x-request-id"
_RESPONSE_HEADER_REQUEST_ID = "X-Request-ID"
_RESPONSE_HEADER_CORRELATION_ID = "X-Correlation-ID"

# Sentinel (never ``None``) so background workers, the scheduler and tests
# outside a request scope can format the id without a NoneType crash.
_FALLBACK_ID = "-"

# SLA thresholds: 10 s is the p95 generation budget, 5 s is the early-warning
# band. Logging these makes SLA breaches visible without metrics-only tooling.
_WARN_DURATION_MS = 5000
_ERROR_DURATION_MS = 10000

# 404 and unrouted requests fall back to the raw path; cap it so an
# enumeration flood cannot inflate the log pipeline.
_MAX_LOGGED_PATH = 256

_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
)

_correlation_id: ContextVar[str] = ContextVar("correlation_id", default=_FALLBACK_ID)

_logger = get_logger(__name__)


def get_correlation_id() -> str:
    """Return the ambient correlation id, or ``"-"`` outside a request."""
    return _correlation_id.get()


def bind_log_context(**kwargs: Any) -> None:
    """Bind request-scoped identifiers (``report_id``, ``job_id``, ``user_id``).

    Keys must come from the ``LOG_KEYS`` contract enforced by
    ``logging.bind_context``; anything outside it warns at the call site rather
    than being silently spread onto every later line of this task.
    """
    bind_context(**kwargs)


def reset_log_context() -> None:
    """Drop every context-bound key for the current task/thread."""
    clear_context()


class CorrelationIdMiddleware:
    """Resolve, propagate and log the correlation id for an ASGI scope."""

    def __init__(self, app: ASGIApp, *, info_sample_every: int = 1) -> None:
        """Wrap ``app``; ``info_sample_every`` thins the INFO line under load.

        ``info_sample_every=1`` (default) keeps the §8.1 one-request-one-log
        invariant. Raising it drops only *successful, sub-SLA* INFO lines —
        errors and SLA breaches are always logged — so a request flood cannot
        turn the log pipeline itself into the resource-exhaustion vector.
        """
        self.app = app
        self._info_sample_every = max(1, int(info_sample_every))
        self._request_count = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Bind the id for the duration of ``scope`` and echo it on the response."""
        # Sanitize-then-generate: an invalid client value is discarded outright,
        # never truncated or partially echoed.
        correlation_id = _sanitize(_read_request_id(scope)) or uuid.uuid4().hex
        token: Token[str] = _correlation_id.set(correlation_id)
        try:
            bind_context(correlation_id=correlation_id)

            if scope.get("type") != "http":
                # Websocket/lifespan scopes still get log binding, but there is
                # no ``http.response.start`` message to inject headers into.
                with suppress(Exception):
                    _logger.debug("non_http_scope", scope_type=str(scope.get("type", "")))
                await self.app(scope, receive, send)
                return

            started = time.perf_counter()
            status_sink: list[int] = []
            try:
                await self.app(
                    scope,
                    receive,
                    _send_wrapper(send, correlation_id, status_sink),
                )
            except BaseException:
                self._log_completion(scope, status_sink, started, failed=True)
                raise
            self._log_completion(scope, status_sink, started, failed=False)
        finally:
            # Both resets run on every exit path, including CancelledError from
            # a mid-generation session timeout, so a recycled task can never
            # serve the next request under someone else's id. ``clear_context``
            # is not called on *entry*: the process-level ``service``/
            # ``environment`` bindings made by ``configure_logging`` are
            # inherited into each task's context copy, and clearing at entry
            # would strip them from every request line.
            _correlation_id.reset(token)
            clear_context()

    def _log_completion(
        self,
        scope: Scope,
        status_sink: list[int],
        started: float,
        *,
        failed: bool,
    ) -> None:
        """Emit the single completion line for this request, if it is due."""
        duration_ms = round((time.perf_counter() - started) * 1000)
        status = status_sink[-1] if status_sink else 500
        self._request_count += 1

        if failed or duration_ms >= _ERROR_DURATION_MS:
            level = "error"
        elif duration_ms >= _WARN_DURATION_MS or status >= 400:
            level = "warning"
        else:
            level = "info"

        if level == "info" and self._request_count % self._info_sample_every != 0:
            return

        # Emitted while the correlation id is still bound, i.e. before the
        # ``finally`` block clears it.
        _emit_request_log(
            scope,
            status=status,
            duration_ms=duration_ms,
            level=level,
            exc_info=failed,
        )


def _send_wrapper(send: Send, correlation_id: str, status_sink: list[int]) -> Send:
    """Return a ``send`` that tags the response start message and passes the rest through."""

    async def wrapped_send(message: Message) -> None:
        if message.get("type") == "http.response.start":
            status_sink.append(int(message.get("status", 0)))
            headers = MutableHeaders(scope=message)
            # Header names are fixed literals — never derived from client text.
            # Assignment (not append) keeps a duplicated start message from
            # emitting two copies of the same header.
            headers[_RESPONSE_HEADER_REQUEST_ID] = correlation_id
            headers[_RESPONSE_HEADER_CORRELATION_ID] = correlation_id
        await send(message)

    return wrapped_send


def _emit_request_log(
    scope: Scope,
    *,
    status: int,
    duration_ms: int,
    level: str,
    exc_info: bool,
) -> None:
    """Write the ``http_request`` line; a logging failure never fails the request."""
    fields = {
        "method": _log_method(scope),
        "path": _log_path(scope),
        "status": int(status),
        "duration_ms": int(duration_ms),
    }
    with suppress(Exception):
        if level == "error":
            _logger.error("http_request", exc_info=exc_info, **fields)
        elif level == "warning":
            _logger.warning("http_request", exc_info=exc_info, **fields)
        else:
            _logger.info("http_request", **fields)


def _log_method(scope: Scope) -> str:
    """Return the request method, or ``UNKNOWN`` for anything non-standard."""
    method = str(scope.get("method", ""))
    return method if method in _HTTP_METHODS else "UNKNOWN"


def _log_path(scope: Scope) -> str:
    """Return the matched route template, never the raw query string.

    Query strings can carry entity ids and report filters, so they stay out of
    the log pipeline; the route template identifies the endpoint instead.
    """
    route = scope.get("route")
    template = getattr(route, "path_format", None) or getattr(route, "path", None)
    if isinstance(template, str) and template:
        return template[:_MAX_LOGGED_PATH]

    # ASGI puts the query in ``scope["query_string"]``, but a mounting layer may
    # leak it into ``path`` — split defensively, then cap.
    path = str(scope.get("path", "")).split("?", 1)[0]
    return path[:_MAX_LOGGED_PATH]


def _read_request_id(scope: Scope) -> str | None:
    """Return the last ``x-request-id`` header value, or ``None`` when absent.

    ASGI normalizes header names to lowercase; latin-1 decoding never raises,
    so any embedded CRLF survives decoding only to be rejected by the allowlist
    — the raw value is never logged.
    """
    found: str | None = None
    for name, value in scope.get("headers") or []:
        if name == _REQUEST_ID_HEADER:
            found = value.decode("latin-1")
    return found


def _sanitize(candidate: str | None) -> str | None:
    """Return ``candidate`` only if it fully matches the allowlist, else ``None``."""
    if candidate is None or _CORRELATION_ID_RE.fullmatch(candidate) is None:
        return None
    # Defense in depth for CWE-113: the anchored ASCII class already excludes
    # these, so this check only guards a future relaxation of the pattern.
    if "\r" in candidate or "\n" in candidate or "\x00" in candidate:
        return None
    return candidate
