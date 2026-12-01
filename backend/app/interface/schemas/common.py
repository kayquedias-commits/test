"""Shared wire-contract primitives for the interface layer (Pydantic v2 only).

Leaf module: imports nothing from domain/application/infrastructure and no web
framework. Consumed by every DTO module, ``interface/errors.py``,
``interface/pagination.py``, all v1 routers, and ``middleware/rate_limit.py``.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

HEADER_CORRELATION_ID = "X-Request-ID"
# Consumers MUST validate incoming X-Request-ID values against
# ^[A-Za-z0-9\-]{1,128}$ and generate a fresh UUID on mismatch (log-forgery
# prevention, CWE-117).
HEADER_FRESHNESS = "X-Data-Freshness"
# Emit only allowlisted values ("fresh", "stale (< 5min)", "stale (< 15min)",
# "unknown") — never interpolate internal service names or durations.
PROBLEM_JSON_MEDIA_TYPE = "application/problem+json"
RATE_LIMIT_HEADERS = (
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
)

ErrorCode = Literal[
    "IDEMPOTENCY_CONFLICT",
    "SOURCE_UNAVAILABLE",
    "PARTIAL_DATA_INCOMPLETE",
    "RATE_LIMITED",
    "INVALID_DATE_RANGE",
    "INSUFFICIENT_PERMISSION",
    "EMPTY_RESULT",
    "PRECISION_OVERFLOW",
    "CONCURRENT_GENERATION_CONFLICT",
    "PDF_SERVICE_UNAVAILABLE",
    "MFA_REQUIRED",
    "TOKEN_EXPIRED",
]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_STACK_TRACE_RE = re.compile(r"Traceback|File \"|at line |\bSQL\b", re.IGNORECASE)
# Absolute same-origin path only: "//" prefixes and scheme-prefixed values
# ("javascript:", "data:") cannot match; unicode \w keeps non-ASCII paths
# round-trippable.
_SAFE_PATH_RE = re.compile(r"^/[\w\-./%]*$")
_BODY_REF_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNSAFE_HREF_SUBSTRINGS = ("javascript:", "data:", "<", ">", '"', "'", " ")
_MAX_HEADER_BYTES = 2048


def _reject_control_chars(value: str) -> str:
    if _CONTROL_CHARS_RE.search(value):
        raise ValueError("control characters are not allowed")
    return value


class FieldError(BaseModel):
    """A single field-level validation failure for 422 shaping."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    field: str = Field(min_length=1, max_length=128, pattern=_FIELD_NAME_RE.pattern)
    message: str = Field(min_length=1, max_length=512)

    @field_validator("field", "message")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return _reject_control_chars(v)


class ProblemDetails(BaseModel):
    """RFC 7807 problem body with Module C error-taxonomy extensions.

    Handlers in ``interface/errors.py`` must serve this with
    ``PROBLEM_JSON_MEDIA_TYPE`` and populate ``detail`` only from a curated
    operator-safe mapping — never from ``str(exception)`` or a traceback.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    type: str = Field(default="about:blank", max_length=256)
    title: str = Field(min_length=1, max_length=256)
    status: int = Field(ge=400, le=599)
    detail: str | None = Field(default=None, max_length=512)
    error_code: ErrorCode
    instance: str | None = Field(default=None, max_length=256)
    correlation_id: str = Field(min_length=1, max_length=64)
    retry_after: int | None = Field(default=None, ge=0)
    field_errors: list[FieldError] | None = None

    @field_validator("type")
    @classmethod
    def _safe_type(cls, v: str) -> str:
        # Server-set allowlist only: prevents open-redirect/phishing via type.
        _reject_control_chars(v)
        if v != "about:blank" and not v.startswith("/errors/"):
            raise ValueError("type must be 'about:blank' or a /errors/ path")
        return v

    @field_validator("detail")
    @classmethod
    def _no_internals(cls, v: str | None) -> str | None:
        if v is None:
            return v
        _reject_control_chars(v)
        if _STACK_TRACE_RE.search(v):
            raise ValueError("detail must not contain internal error text")
        return v

    @field_validator("instance")
    @classmethod
    def _safe_instance(cls, v: str | None) -> str | None:
        if v is None:
            return v
        _reject_control_chars(v)
        if v.startswith(("javascript:", "data:", "//")):
            raise ValueError("instance must be a same-origin reference")
        return v

    @field_validator("title", "correlation_id")
    @classmethod
    def _no_control(cls, v: str) -> str:
        return _reject_control_chars(v)


T = TypeVar("T")


class PageEnvelope(BaseModel, Generic[T]):
    """Canonical cursor-pagination response (frontend ``Page<T>`` contract).

    ``next_cursor`` must be an opaque server-encoded token; cursor
    encoding/decoding lives in ``interface/pagination.py``, not here.
    """

    model_config = ConfigDict(extra="forbid")

    items: list[T]
    next_cursor: str | None = Field(default=None, max_length=512)
    has_more: bool = False

    @classmethod
    def from_page(cls, page: Any) -> "PageEnvelope[T]":
        """Bridge an ``interface/pagination.Page`` into the wire envelope."""
        return cls(
            items=list(page.items),
            next_cursor=getattr(page, "next_cursor", None),
            has_more=bool(getattr(page, "has_more", False)),
        )


class RedirectContext(BaseModel):
    """401 resume pointer serialized base64url-JSON into X-Redirect-Context.

    ``body_ref`` is an opaque short-TTL server-side cache key, never the
    request body itself; its TTL (<= 300 s) is enforced by the cache, not by
    ``from_header`` — consuming handlers must reject expired references.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    method: Literal["GET", "POST", "PATCH", "PUT", "DELETE"]
    path: str = Field(min_length=1, max_length=512, pattern=_SAFE_PATH_RE.pattern)
    body_ref: str | None = Field(default=None, pattern=_BODY_REF_RE.pattern)

    @field_validator("path")
    @classmethod
    def _resume_within_api_surface(cls, v: str) -> str:
        _reject_control_chars(v)
        if not v.startswith("/api/v1/"):
            raise ValueError("path must be within /api/v1/")
        return v

    def to_header(self) -> str:
        """Encode as base64url-JSON (UTF-8 preserved, unpadded) for the header."""
        raw = json.dumps(self.model_dump(), ensure_ascii=False).encode("utf-8")
        encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        if len(encoded) > _MAX_HEADER_BYTES:
            raise ValueError("redirect context exceeds header size limit")
        return encoded

    @classmethod
    def from_header(cls, value: str) -> "RedirectContext":
        """Decode a base64url-JSON X-Redirect-Context header value."""
        padded = value + "=" * (-len(value) % 4)
        return cls.model_validate(json.loads(base64.urlsafe_b64decode(padded)))


class Links(Dict[str, str]):
    """HATEOAS ``_links`` map (relation name -> same-origin href).

    Callers MUST filter relations by the requesting user's permissions before
    attaching to a response — omitting privileged relations (approve, reject,
    annotations, audit_trail) for unauthorized roles prevents endpoint
    disclosure. Construct-and-forget: do not mutate after attaching.
    """

    self_link = "self"
    export = "export"
    approve = "approve"
    reject = "reject"
    annotations = "annotations"
    audit_trail = "audit_trail"
    job_status = "job_status"
    next = "next"
    prev = "prev"

    _KEY_REMAP = {"self_link": "self"}

    @staticmethod
    def build(**relations: str) -> "Links":
        """Build a validated links map from Python-safe relation kwargs."""
        out: dict[str, str] = {}
        for name, href in relations.items():
            key = Links._KEY_REMAP.get(name, name)
            if not isinstance(href, str):
                raise ValueError(f"href for '{key}' must be a string")
            if len(href) > 1024 or not href.startswith("/api/"):
                raise ValueError(f"href for '{key}' must be a same-origin /api/ path")
            if any(token in href for token in _UNSAFE_HREF_SUBSTRINGS):
                raise ValueError(f"href for '{key}' contains unsafe characters")
            out[key] = href
        return Links(out)
