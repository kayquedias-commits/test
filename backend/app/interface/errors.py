"""Sole exception -> HTTP translation boundary for the whole application.

Every failure leaving Module C is reshaped here into an RFC 7807
``application/problem+json`` body (sections 3.4, 4.4). Inner layers raise
``DomainError``/``InfrastructureError`` and know nothing about HTTP; this
module is the only place that learns statuses, media types and headers exist,
which keeps the Dependency Rule intact (section 3.1).

Registration is done once by ``app.main.create_app`` via
``register_exception_handlers`` *before* routers mount.

Assumed (spec silence): ``ProblemDetails.error_code`` ships a narrower
``Literal`` than ``domain.errors.CODES``. Codes outside it are emitted through
``model_construct`` after the same scrubbing the model's own validators apply
-- widening the Literal (and mirroring it in the frontend union) is a
follow-up task outside this file's scope.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from typing import Any, get_args

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse

from app.domain.errors import DomainError, InfrastructureError
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    HEADER_FRESHNESS,
    PROBLEM_JSON_MEDIA_TYPE,
    RATE_LIMIT_HEADERS,
    ErrorCode,
    FieldError,
    ProblemDetails,
)

logger = logging.getLogger("interface.errors")

_TYPE_PREFIX = "/errors/"
# ProblemDetails caps detail at 512 chars and correlation_id at 64.
_MAX_DETAIL_CHARS = 512
_MAX_TITLE_CHARS = 256
_MAX_FIELD_ERRORS = 10
_MAX_BODY_BYTES = 4096
_RETRY_AFTER_CEILING = 300
_REDACTED = "[REDACTED]"
# Exact contract string: clients and tests key off this sentence (section 3.4
# "Session timeout mid-generation"), so it is never built from the exception.
_TIMEOUT_DETAIL = "Request timed out; no artifact was persisted."
_GENERIC_DETAIL = (
    "An unexpected error occurred. Please contact support with the correlation reference."
)
_UNAVAILABLE_DETAIL = "The service is temporarily unavailable. Please retry shortly."
_SOURCE_DETAIL = "An upstream data source is unavailable. No partial artifact was persisted."
_PARTIAL_DETAIL = "Source data is incomplete for the requested dimensions."
_PDF_FALLBACK_DETAIL = (
    "PDF export is unavailable. You can still view the report and download CSV or Excel."
)
_FORBIDDEN_DETAIL = "The requested action is not permitted for this principal."
_NOT_FOUND_DETAIL = "The requested resource does not exist."
_GONE_DETAIL = "The requested resource is no longer available."
_METHOD_DETAIL = "This method is not allowed for the requested resource."
_SOD_DETAIL = "The requested action violates segregation-of-duties rules."
_SEALED_DETAIL = "This report is sealed and can no longer be modified."
_CONCURRENT_DETAIL = (
    "A report generation for the same entity and period is already in progress."
)
_IDEMPOTENCY_DETAIL = "This idempotency key was already used for a different request."
_EMPTY_DETAIL = "No records matched the requested filters."
_RATE_LIMIT_DETAIL = "Too many requests. Please retry after the indicated delay."
_VALIDATION_DETAIL = "One or more fields failed validation."

# Domain code -> HTTP status. A miss resolves to 400: an unmapped domain code
# means client-supplied data is suspect, whereas 5xx asserts a server fault
# (open/closed: new domain codes need no handler registration).
_CODE_STATUS: dict[str, int] = {
    "INVALID_DATE_RANGE": 400,
    "FORBIDDEN": 403,
    "SOD_VIOLATION": 422,
    "CONCURRENT_CONFLICT": 409,
    "IDEMPOTENCY_CONFLICT": 409,
    "REPORT_SEALED": 409,
    "ILLEGAL_STATE_TRANSITION": 409,
    "NOT_FOUND": 404,
    "EMPTY_RESULT": 422,
    "PRECISION_OVERFLOW": 422,
    "CANCELLATION_REQUESTED": 408,
    "EXTERNAL_SERVICE_TIMEOUT": 502,
    "PARTIAL_DATA_INCOMPLETE": 502,
    "PDF_SERVICE_UNAVAILABLE": 503,
    "SOURCE_UNAVAILABLE": 503,
    "DATABASE_CONNECTION": 503,
}

# Domain code -> public wire code the frontend decodes. Codes not listed pass
# through unchanged so the domain's code identity survives the translation.
_WIRE_CODE: dict[str, str] = {
    "FORBIDDEN": "INSUFFICIENT_PERMISSION",
    "CONCURRENT_CONFLICT": "CONCURRENT_GENERATION_CONFLICT",
    "SOD_VIOLATION": "SEGREGATION_OF_DUTIES",
    "CANCELLATION_REQUESTED": "TIMEOUT",
    "EXTERNAL_SERVICE_TIMEOUT": "SOURCE_UNAVAILABLE",
}

# Retry windows: circuit-breaker probe intervals, not arbitrary backoff.
_RETRY_AFTER: dict[str, int] = {
    "DATABASE_CONNECTION": 2,
    "PDF_SERVICE_UNAVAILABLE": 60,
    "SOURCE_UNAVAILABLE": 60,
    "EXTERNAL_SERVICE_TIMEOUT": 30,
    "PARTIAL_DATA_INCOMPLETE": 30,
    "CANCELLATION_REQUESTED": 30,
}

_FIXED_DETAIL: dict[str, str] = {
    "TIMEOUT": _TIMEOUT_DETAIL,
    "INSUFFICIENT_PERMISSION": _FORBIDDEN_DETAIL,
    "NOT_FOUND": _NOT_FOUND_DETAIL,
    "GONE": _GONE_DETAIL,
    "METHOD_NOT_ALLOWED": _METHOD_DETAIL,
    "SEGREGATION_OF_DUTIES": _SOD_DETAIL,
    "REPORT_SEALED": _SEALED_DETAIL,
    "CONCURRENT_GENERATION_CONFLICT": _CONCURRENT_DETAIL,
    "IDEMPOTENCY_CONFLICT": _IDEMPOTENCY_DETAIL,
    "EMPTY_RESULT": _EMPTY_DETAIL,
    "RATE_LIMITED": _RATE_LIMIT_DETAIL,
    "VALIDATION_FAILED": _VALIDATION_DETAIL,
    "DATABASE_CONNECTION": _UNAVAILABLE_DETAIL,
    "DEPENDENCY_UNAVAILABLE": _UNAVAILABLE_DETAIL,
    "SOURCE_UNAVAILABLE": _SOURCE_DETAIL,
    "PARTIAL_DATA_INCOMPLETE": _PARTIAL_DETAIL,
    "PDF_SERVICE_UNAVAILABLE": _PDF_FALLBACK_DETAIL,
    "UNKNOWN": _GENERIC_DETAIL,
    "INTERNAL_ERROR": _GENERIC_DETAIL,
}

_TITLES: dict[str, str] = {
    "INVALID_DATE_RANGE": "Invalid Date Range",
    "INSUFFICIENT_PERMISSION": "Permission Denied",
    "SEGREGATION_OF_DUTIES": "Segregation Of Duties Violation",
    "CONCURRENT_GENERATION_CONFLICT": "Generation Already In Progress",
    "IDEMPOTENCY_CONFLICT": "Idempotency Key Reused",
    "REPORT_SEALED": "Report Sealed",
    "ILLEGAL_STATE_TRANSITION": "Illegal State Transition",
    "NOT_FOUND": "Resource Not Found",
    "GONE": "Resource Gone",
    "METHOD_NOT_ALLOWED": "Method Not Allowed",
    "EMPTY_RESULT": "Empty Result Set",
    "PRECISION_OVERFLOW": "Precision Overflow",
    "VALIDATION_FAILED": "Validation Failed",
    "RATE_LIMITED": "Too Many Requests",
    "TIMEOUT": "Request Timed Out",
    "SOURCE_UNAVAILABLE": "Data Source Unavailable",
    "PARTIAL_DATA_INCOMPLETE": "Incomplete Source Data",
    "PDF_SERVICE_UNAVAILABLE": "PDF Service Unavailable",
    "DATABASE_CONNECTION": "Dependency Unavailable",
    "DEPENDENCY_UNAVAILABLE": "Dependency Unavailable",
    "MFA_REQUIRED": "Additional Verification Required",
    "TOKEN_EXPIRED": "Session Expired",
    "UNKNOWN": "Internal Error",
    "INTERNAL_ERROR": "Internal Error",
}
_DEFAULT_TITLE = "Request Failed"

# Starlette/FastAPI status -> public code for passthrough shaping.
_HTTP_STATUS_CODE: dict[int, str] = {
    400: "VALIDATION_FAILED",
    401: "TOKEN_EXPIRED",
    403: "INSUFFICIENT_PERMISSION",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    408: "TIMEOUT",
    409: "CONCURRENT_GENERATION_CONFLICT",
    410: "GONE",
    422: "VALIDATION_FAILED",
    429: "RATE_LIMITED",
    502: "SOURCE_UNAVAILABLE",
    503: "DEPENDENCY_UNAVAILABLE",
    504: "TIMEOUT",
}

# Headers this module may copy off an exception. X-Redirect-Context is copied
# only because the auth middleware already built and validated it; this module
# never fabricates it.
_PASSTHROUGH_HEADERS = (
    *RATE_LIMIT_HEADERS,
    HEADER_FRESHNESS,
    HEADER_CORRELATION_ID,
    "Retry-After",
    "Allow",
    "X-Redirect-Context",
)
# X-Data-Freshness values are allowlisted upstream; echoing an arbitrary value
# off an exception would leak breaker internals.
_FRESHNESS_VALUES = frozenset(
    {"fresh", "stale (< 5min)", "stale (< 15min)", "unknown"}
)

_AMOUNT_RE = re.compile(r"\b\d{1,3}(?:,\d{3})+\.\d+\b|\b\d+\.\d{2,}\b")
_INTERNAL_RE = re.compile(
    r"Traceback|File \"|at line |\bSQL\b|SELECT |INSERT |UPDATE |psycopg|SQLAlchemy|"
    r"asyncpg|app\.(domain|interface|application|infrastructure)\b",
    re.IGNORECASE,
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Mirrors common.py's X-Request-ID contract, tightened to the model's 64-char
# ceiling so an echoed value can never fail ProblemDetails validation.
_CORRELATION_HEADER_RE = re.compile(r"^[A-Za-z0-9\-]{1,64}$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SHIPPED_CODES = frozenset(get_args(ErrorCode))

# Context keys of InvalidDateRangeError mapped to request-field names so the
# 400 carries actionable field-level errors.
_DATE_RANGE_FIELDS = {
    "start": ("period_start", "Period start is invalid."),
    "end": ("period_end", "Period end is invalid."),
    "max_years": ("max_period_years", "Period span exceeds the configured maximum."),
    "reason": ("reason", "The date range was rejected."),
}


def _correlation_id(request: Request) -> str:
    """Resolve the request's correlation id, guaranteeing a non-empty value."""
    value = getattr(request.state, "correlation_id", None)
    if not value:
        value = request.headers.get(HEADER_CORRELATION_ID, "")
    if isinstance(value, str) and _CORRELATION_HEADER_RE.match(value):
        return value
    # Raised before the correlation middleware ran (or a forged header): mint
    # an ephemeral id so body and header always agree.
    return uuid.uuid4().hex


def _type_for(code: str) -> str:
    """Derive the RFC 7807 ``type`` reference for a public error code."""
    return f"{_TYPE_PREFIX}{code.lower().replace('_', '-')}"


def _sanitize_detail(text: Any, fallback: str) -> str:
    """Scrub an operator-authored message down to a client-safe sentence."""
    if not isinstance(text, str) or not text:
        return fallback
    value = _CONTROL_RE.sub(" ", text).strip()
    if _INTERNAL_RE.search(value):
        # SQL fragments, tracebacks, module paths: discard the whole string.
        return fallback
    value = _AMOUNT_RE.sub(_REDACTED, value)
    if len(value) > _MAX_DETAIL_CHARS:
        value = value[: _MAX_DETAIL_CHARS - 1].rstrip() + "…"
    return value or fallback


def _title_for(code: str) -> str:
    return _TITLES.get(code, _DEFAULT_TITLE)[:_MAX_TITLE_CHARS]


def _field_errors_from_validation(exc: RequestValidationError) -> list[FieldError]:
    """Reshape Pydantic errors into {field, message} pairs, dropping inputs.

    The raw ``input`` value is never read: reflecting it back would let a
    caller probe which financial figures, account codes or entity names the
    server treats as valid (CWE-200).
    """
    errors: list[FieldError] = []
    for item in exc.errors(include_url=False, include_input=False):
        if len(errors) >= _MAX_FIELD_ERRORS:
            break
        loc = item.get("loc") or ()
        field = _CONTROL_RE.sub("", str(loc[-1] if loc else "body"))
        field = re.sub(r"[^A-Za-z0-9_]", "_", field).strip("_")[:128]
        if not field:
            field = "body"
        if not _FIELD_NAME_RE.match(field):
            field = f"f_{field}"
        message = _sanitize_detail(item.get("msg"), "invalid value")
        try:
            errors.append(FieldError(field=field, message=message))
        except Exception:
            continue
    return errors


def _field_errors_from_context(exc: DomainError) -> list[FieldError]:
    """Map InvalidDateRangeError context onto request-field errors."""
    return [
        FieldError(field=field, message=message)
        for key, (field, message) in _DATE_RANGE_FIELDS.items()
        if key in exc.context
    ]


def _retry_after_for(code: str, explicit: int | None = None) -> int | None:
    """Clamp a retry window into [0, 300] seconds, or None when absent."""
    value = explicit if explicit is not None else _RETRY_AFTER.get(code)
    if value is None:
        return None
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return None
    if seconds < 0:
        return None
    # Ceiling: an unbounded Retry-After lets a client lock itself out.
    return min(seconds, _RETRY_AFTER_CEILING)


def _headers_from_exception(exc: BaseException, retry_after: int | None) -> dict[str, str]:
    """Copy allowlisted response headers already validated upstream."""
    headers: dict[str, str] = {}
    carried = getattr(exc, "headers", None)
    if carried:
        try:
            items = dict(carried).items()
        except (TypeError, ValueError):
            items = ()
        for name, value in items:
            if name not in _PASSTHROUGH_HEADERS:
                continue
            if name == HEADER_FRESHNESS and value not in _FRESHNESS_VALUES:
                continue
            headers[name] = str(value)
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return headers


def _log(
    level: int,
    message: str,
    correlation: str,
    code: str,
    status: int,
    request: Request,
    exc: BaseException | None,
    exc_info: bool,
) -> None:
    """Emit one structured record; a logging failure must not break the error path."""
    try:
        logger.log(
            level,
            message,
            extra={
                "correlation_id": correlation,
                "error_code": code,
                "status": status,
                "path": request.url.path,
                "method": request.method,
                "domain_code": getattr(exc, "code", None),
            },
            exc_info=exc_info,
        )
    except Exception:
        pass


def _problem_body(
    *,
    status: int,
    code: str,
    detail: str,
    correlation: str,
    retry_after: int | None,
    field_errors: list[FieldError] | None,
) -> dict[str, Any]:
    """Build the serialized problem+json body, bounded in size."""
    payload: dict[str, Any] = {
        "type": _type_for(code),
        "title": _title_for(code),
        "status": status,
        "detail": detail,
        "error_code": code,
        "correlation_id": correlation,
    }
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if field_errors:
        payload["field_errors"] = field_errors

    if code in _SHIPPED_CODES:
        problem: Any = ProblemDetails(**payload)
    else:
        # Skips validation, so every field must already satisfy the model's
        # own constraints -- guaranteed by the scrubbing done before this call.
        problem = ProblemDetails.model_construct(**payload)

    body = problem.model_dump(mode="json", exclude_none=True)
    if len(json.dumps(body).encode("utf-8")) > _MAX_BODY_BYTES:
        body.pop("field_errors", None)
    if len(json.dumps(body).encode("utf-8")) > _MAX_BODY_BYTES:
        body["detail"] = body["detail"][:256]
    return body


def _respond(
    request: Request,
    exc: BaseException | None,
    *,
    status: int,
    code: str,
    detail: str,
    retry_after: int | None = None,
    field_errors: list[FieldError] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Single funnel for every error response: log, shape, serialize, send."""
    if status < 400 or status > 599:
        status = 500
    correlation = _correlation_id(request)
    _log(
        logging.ERROR if status >= 500 else logging.WARNING,
        "error_unexpected" if status >= 500 else "error_handled",
        correlation,
        code,
        status,
        request,
        exc,
        status >= 500,
    )

    response_headers = dict(headers or {})
    response_headers[HEADER_CORRELATION_ID] = correlation
    try:
        body = _problem_body(
            status=status,
            code=code,
            detail=detail[:_MAX_DETAIL_CHARS],
            correlation=correlation,
            retry_after=retry_after,
            field_errors=field_errors,
        )
    except Exception:
        body = {
            "type": _type_for("UNKNOWN"),
            "title": _title_for("UNKNOWN"),
            "status": 500,
            "detail": _GENERIC_DETAIL,
            "error_code": "UNKNOWN",
            "correlation_id": correlation,
        }
        status = 500

    return JSONResponse(
        status_code=status,
        content=body,
        media_type=PROBLEM_JSON_MEDIA_TYPE,
        headers=response_headers,
    )


def _taxonomy_detail(exc: DomainError | InfrastructureError, code: str) -> str:
    fixed = _FIXED_DETAIL.get(code)
    if fixed is not None:
        return fixed
    return _sanitize_detail(getattr(exc, "message", None), _title_for(code))


async def handle_taxonomy_error(request: Request, exc: Any) -> JSONResponse:
    """Map any DomainError/InfrastructureError subclass onto problem+json."""
    domain_code = getattr(exc, "code", None) or "UNKNOWN"
    status = _CODE_STATUS.get(domain_code, 400)
    code = _WIRE_CODE.get(domain_code, domain_code)
    if domain_code == "NOT_FOUND":
        # Existence-agnostic copy: identical shape for absent and hidden
        # resources so 404s cannot enumerate ids (CWE-204).
        detail = _NOT_FOUND_DETAIL
    elif domain_code == "INVALID_DATE_RANGE":
        detail = _sanitize_detail(exc.message, _VALIDATION_DETAIL)
    else:
        detail = _taxonomy_detail(exc, code)
    if domain_code == "CANCELLATION_REQUESTED":
        detail = _TIMEOUT_DETAIL
    field_errors = (
        _field_errors_from_context(exc)
        if domain_code == "INVALID_DATE_RANGE"
        else None
    )
    # InfrastructureError.external_service is deliberately not serialized: it
    # identifies internal topology and belongs in breaker metrics only.
    return _respond(
        request,
        exc,
        status=status,
        code=code,
        detail=detail,
        retry_after=_retry_after_for(domain_code),
        field_errors=field_errors,
    )


async def handle_timeout(request: Request, exc: BaseException) -> JSONResponse:
    """408 for asyncio timeouts/cancellation: fixed copy, nothing was persisted."""
    return _respond(
        request,
        exc,
        status=408,
        code="TIMEOUT",
        detail=_TIMEOUT_DETAIL,
        retry_after=_RETRY_AFTER["CANCELLATION_REQUESTED"],
    )


async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Reshape router/framework HTTPException into the same envelope."""
    status = exc.status_code if 400 <= exc.status_code <= 599 else 500
    code = _HTTP_STATUS_CODE.get(status, "UNKNOWN" if status >= 500 else "VALIDATION_FAILED")
    retry_after: int | None = None
    header_value = (exc.headers or {}).get("Retry-After")
    if header_value is not None:
        try:
            retry_after = _retry_after_for(code, int(str(header_value)))
        except (TypeError, ValueError):
            retry_after = None
    fixed = _FIXED_DETAIL.get(code)
    detail = fixed if fixed is not None else _sanitize_detail(exc.detail, _title_for(code))
    return _respond(
        request,
        exc,
        status=status,
        code=code,
        detail=detail,
        retry_after=retry_after,
        headers=_headers_from_exception(exc, retry_after),
    )


async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 for request-body/schema failures: field names only, no input echo."""
    return _respond(
        request,
        exc,
        status=422,
        code="VALIDATION_FAILED",
        detail=_VALIDATION_DETAIL,
        field_errors=_field_errors_from_validation(exc),
    )


async def handle_unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
    """500 last resort. ``exc.message``/``args``/``repr`` are never read (CWE-209)."""
    return _respond(
        request,
        exc,
        status=500,
        code="UNKNOWN",
        detail=_GENERIC_DETAIL,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Install every exception handler; call before routers are mounted.

    Concrete subclasses resolve through the ``DomainError``/
    ``InfrastructureError`` handlers via MRO, so new domain codes inherit the
    ``_CODE_STATUS`` lookup (default 400) without a registration change.
    """
    app.add_exception_handler(DomainError, handle_taxonomy_error)
    app.add_exception_handler(InfrastructureError, handle_taxonomy_error)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, handle_http_exception)
    app.add_exception_handler(asyncio.TimeoutError, handle_timeout)
    # CancelledError is a BaseException: Starlette's ServerErrorMiddleware only
    # catches Exception, so the generation path raises
    # CancellationRequestedError to reach the 408 contract. This registration
    # is the defensive net for runners that propagate the raw cancellation.
    app.add_exception_handler(asyncio.CancelledError, handle_timeout)
    app.add_exception_handler(Exception, handle_unhandled_exception)
