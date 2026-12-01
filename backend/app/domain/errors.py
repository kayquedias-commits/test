"""Framework-free exception taxonomy for the domain and infrastructure layers.

Only the API layer (``app/interface/errors.py``) maps these exceptions to HTTP
statuses and RFC 7807 envelopes; this module imports nothing outside the
standard library (Dependency Rule, section 3.1).

Binding convention for ``context``: values are limited to opaque identifiers,
configuration scalars, action/resource descriptors, reason codes, and short
lists of strings -- never financial figures or PII (sections 5.3, 8.1).
Construction fails closed on violations.
"""

from __future__ import annotations

import datetime
import decimal
from typing import Any

__all__ = [
    "CODES",
    "CancellationRequestedError",
    "ConcurrentGenerationConflictError",
    "DatabaseConnectionError",
    "DomainError",
    "EmptyResultError",
    "ExternalServiceTimeoutError",
    "IdempotencyConflictError",
    "IllegalStateTransitionError",
    "InfrastructureError",
    "InsufficientPermissionError",
    "InvalidDateRangeError",
    "NotFoundError",
    "PDFServiceUnavailableError",
    "PartialDataIncompleteError",
    "PrecisionOverflowError",
    "ReportSealedError",
    "SegregationOfDutiesError",
    "SourceUnavailableError",
]

_MAX_CONTEXT_ITEMS = 20
_MAX_CONTEXT_SEQUENCE_ITEMS = 20
_ALLOWED_SCALARS = (str, int, bool, datetime.date)


def _validate_context(context: dict[str, Any], max_items: int) -> None:
    """Fail closed on context values that could carry monetary data or bloat."""
    if len(context) > max_items:
        raise ValueError(f"context exceeds {max_items} keys")
    for key, value in context.items():
        if isinstance(value, (float, decimal.Decimal)):
            raise ValueError(
                f"context key {key!r}: float/Decimal values are forbidden "
                "(possible financial figures)"
            )
        if value is None or isinstance(value, _ALLOWED_SCALARS):
            continue
        if isinstance(value, (list, tuple)):
            if len(value) > _MAX_CONTEXT_SEQUENCE_ITEMS:
                raise ValueError(
                    f"context key {key!r}: sequence exceeds "
                    f"{_MAX_CONTEXT_SEQUENCE_ITEMS} items"
                )
            if not all(isinstance(item, str) for item in value):
                raise ValueError(
                    f"context key {key!r}: sequences must contain only strings"
                )
            continue
        raise ValueError(
            f"context key {key!r}: unsupported value type "
            f"{type(value).__name__}"
        )


def _require_code(cls: type) -> None:
    """Reject concrete exception classes that do not fix a non-empty code."""
    code = cls.__dict__.get("code")
    if not isinstance(code, str) or not code:
        raise TypeError(f"{cls.__name__} must define a non-empty class-level 'code'")


class DomainError(Exception):
    """Base for business-rule violations; non-retriable by construction."""

    MAX_CONTEXT_ITEMS: int = _MAX_CONTEXT_ITEMS

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        _require_code(cls)

    def __init__(
        self,
        message: str,
        code: str,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        _validate_context(ctx, self.MAX_CONTEXT_ITEMS)
        self.message = message
        self.code = code
        # No `retryable` attribute here by design: only the
        # InfrastructureError hierarchy may be retriable (section 3.4).
        self.context = ctx

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        # Omits code and context so tracebacks never carry payload data.
        return f"{type(self).__name__}({self.message!r})"


class InvalidDateRangeError(DomainError):
    """Inverted range, span over max years, or future-window breach.

    Context keys: ``start``, ``end``, ``max_years``, ``reason``.
    """

    code = "INVALID_DATE_RANGE"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class InsufficientPermissionError(DomainError):
    """RBAC/RLS denial. Context: ``action``, ``resource`` (opaque type+id only)."""

    code = "FORBIDDEN"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class ConcurrentGenerationConflictError(DomainError):
    """Lock contention for generation on the same entity/period."""

    code = "CONCURRENT_CONFLICT"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class EmptyResultError(DomainError):
    """No records matched; use cases may emit a zero-value artifact instead."""

    code = "EMPTY_RESULT"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class PrecisionOverflowError(DomainError):
    """Value dp exceeds the configured standard or dp/rounding config invalid."""

    code = "PRECISION_OVERFLOW"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class ReportSealedError(DomainError):
    """Mutation attempted on an approved/archived (sealed) artifact."""

    code = "REPORT_SEALED"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class IdempotencyConflictError(DomainError):
    """Same idempotency key with a different body hash.

    Hash material is server-side/log-only and must never reach clients.
    """

    code = "IDEMPOTENCY_CONFLICT"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class SegregationOfDutiesError(DomainError):
    """Role grant or action violates generate/approve/audit-mutate separation."""

    code = "SOD_VIOLATION"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class IllegalStateTransitionError(DomainError):
    """Report/job aggregate state-machine violation."""

    code = "ILLEGAL_STATE_TRANSITION"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class NotFoundError(DomainError):
    """Resource absent. Context carries opaque ids only: ``resource_type``, ``resource_id``."""

    code = "NOT_FOUND"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class InfrastructureError(Exception):
    """Base for operational failures; carries retry semantics."""

    MAX_CONTEXT_ITEMS: int = _MAX_CONTEXT_ITEMS

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        _require_code(cls)

    def __init__(
        self,
        message: str,
        code: str,
        context: dict[str, Any] | None = None,
        *,
        retryable: bool = False,
        external_service: str | None = None,
    ) -> None:
        ctx = dict(context) if context else {}
        _validate_context(ctx, self.MAX_CONTEXT_ITEMS)
        self.message = message
        self.code = code
        self.context = ctx
        self.retryable = retryable
        # Opaque internal identifier for circuit-breaker metrics and structured
        # logging only; the API adapter must never serialize it to clients.
        self.external_service = external_service

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        # external_service is excluded so tracebacks do not leak topology.
        return f"{type(self).__name__}({self.message!r})"


class DatabaseConnectionError(InfrastructureError):
    """Database connectivity failure; retriable: 3 attempts, 200 ms base."""

    code = "DATABASE_CONNECTION"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context, retryable=True)


class ExternalServiceTimeoutError(InfrastructureError):
    """Upstream call timed out; ``external_service`` routes retries to its breaker.

    Context keys: ``service_name``, ``elapsed_ms``.
    """

    code = "EXTERNAL_SERVICE_TIMEOUT"

    def __init__(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        *,
        external_service: str,
    ) -> None:
        super().__init__(
            message, self.code, context, retryable=True, external_service=external_service
        )


class PDFServiceUnavailableError(InfrastructureError):
    """External PDF/signature service down; in-app report viewing unaffected."""

    code = "PDF_SERVICE_UNAVAILABLE"

    def __init__(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        *,
        external_service: str = "pdf",
    ) -> None:
        super().__init__(
            message, self.code, context, retryable=True, external_service=external_service
        )


class SourceUnavailableError(InfrastructureError):
    """Upstream ERP/GL source unreachable; no partial artifact is persisted."""

    code = "SOURCE_UNAVAILABLE"

    def __init__(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        *,
        external_service: str | None = None,
    ) -> None:
        super().__init__(
            message, self.code, context, retryable=True, external_service=external_service
        )


class PartialDataIncompleteError(InfrastructureError):
    """Source returned incomplete dimensions; user must widen filters.

    Context key ``missing_dimensions`` holds a list of strings (max 20).
    """

    code = "PARTIAL_DATA_INCOMPLETE"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context, retryable=False)


class CancellationRequestedError(InfrastructureError):
    """Session-timeout cancellation mid-generation (408 path).

    Non-retriable: retrying would re-execute generation, violating the
    no-partial-artifact invariant. Nothing was persisted.
    """

    code = "CANCELLATION_REQUESTED"

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context, retryable=False)


# Contract registry for metrics labels and the API error-envelope contract test:
# every code here must appear exactly once in the interface-layer mapping.
CODES: frozenset[str] = frozenset(
    {
        "INVALID_DATE_RANGE",
        "FORBIDDEN",
        "CONCURRENT_CONFLICT",
        "EMPTY_RESULT",
        "PRECISION_OVERFLOW",
        "REPORT_SEALED",
        "IDEMPOTENCY_CONFLICT",
        "SOD_VIOLATION",
        "ILLEGAL_STATE_TRANSITION",
        "NOT_FOUND",
        "DATABASE_CONNECTION",
        "EXTERNAL_SERVICE_TIMEOUT",
        "PDF_SERVICE_UNAVAILABLE",
        "SOURCE_UNAVAILABLE",
        "PARTIAL_DATA_INCOMPLETE",
        "CANCELLATION_REQUESTED",
    }
)
