"""Canonical pagination contract for the interface layer (stdlib only).

Single source of truth for the §4.1 pagination surface: opaque integrity-signed
cursors, limit/offset clamping, and the generic ``Page[T]`` transport envelope
whose shape matches ``interface.schemas.common.PageEnvelope``.

Framework-agnostic by design: no web framework, ORM, or domain import, so
routers, repository adapters and unit tests can all import it. Failures are
raised as ``ValueError("invalid_cursor")`` — mapping to HTTP 400 is the router's
job, not this module's.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
from dataclasses import dataclass
from typing import Any, Callable, Generic, Mapping, Sequence, TypeVar

T = TypeVar("T")

# §4.1 architectural ceiling: never raisable by a caller-supplied `max`.
_HARD_MAX_LIMIT = 200
_DEFAULT_LIMIT = 50
_MIN_LIMIT = 1
_HARD_MAX_OFFSET = 10_000
_DEFAULT_OFFSET = 0

_INTEGRITY_TAG_LEN = 12
_MAX_CURSOR_CHARS = 1024
# Separator must sit outside the base64url alphabet [A-Za-z0-9_-].
_CURSOR_TAG_SEPARATOR = "."
_INVALID_CURSOR = "invalid_cursor"

# Greppable on purpose so secret scanners flag it; never valid outside dev.
_FALLBACK_CURSOR_SECRET = "dev-cursor-secret-not-for-production"
_SECRET_ENV_VAR = "CURSOR_SECRET"
_ENVIRONMENT_ENV_VAR = "ENVIRONMENT"

_cursor_secret_cache: str | None = None

def _get_cursor_secret() -> str:
    """Resolve the cursor signing key once per process (cached, never logged)."""
    global _cursor_secret_cache
    if _cursor_secret_cache is None:
        secret = os.environ.get(_SECRET_ENV_VAR, "").strip()
        if not secret:
            if os.environ.get(_ENVIRONMENT_ENV_VAR, "").strip().lower() == "production":
                # Unconditional raise: message names neither secret nor fallback.
                raise RuntimeError(f"{_SECRET_ENV_VAR} must be configured in production")
            secret = _FALLBACK_CURSOR_SECRET
        _cursor_secret_cache = secret
    return _cursor_secret_cache

def _integrity_tag(canonical_json: str) -> str:
    """Compute the 12-char HMAC-SHA256 integrity tag for canonical cursor JSON."""
    return hmac.new(
        _get_cursor_secret().encode("utf-8"),
        canonical_json.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:_INTEGRITY_TAG_LEN]

def _canonical_json(payload: Mapping[str, Any]) -> str:
    """Serialize a cursor payload to the byte-stable JSON the tag covers."""
    return json.dumps(dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _validate_key_payload(payload: Mapping[str, Any]) -> None:
    """Reject anything that is not a flat mapping of JSON-safe scalars.

    Structurally prevents smuggling nested objects (or non-round-trippable
    floats) into a cursor: only ``str``/``int``/``float``/``bool``/``None`` pass.
    """
    if not isinstance(payload, Mapping):
        raise ValueError("cursor payload must be a mapping")
    for key, value in payload.items():
        if not isinstance(key, str):
            raise ValueError(_INVALID_CURSOR)
        if isinstance(value, bool) or isinstance(value, (str, int)):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(_INVALID_CURSOR)
            continue
        raise ValueError(_INVALID_CURSOR)

def encode_cursor(payload: Mapping[str, Any]) -> str:
    """Encode a composite ordering key as an opaque, integrity-tagged cursor.

    The payload must be exactly the ordering columns the repository uses in its
    keyset predicate (``WHERE (a, b) < (:a, :b) ORDER BY a, b``) — never row
    data, PII, or financial values. Values must be total-ordered and
    JSON-round-trippable (ISO-8601 strings, UUID strings, ints).
    """
    _validate_key_payload(payload)
    canonical = _canonical_json(payload)
    body = base64.urlsafe_b64encode(canonical.encode("utf-8")).decode("ascii").rstrip("=")
    return f"{body}{_CURSOR_TAG_SEPARATOR}{_integrity_tag(canonical)}"

def decode_cursor(cursor: str | None) -> dict[str, Any]:
    """Decode a cursor into its payload dict; ``None``/empty means first page.

    Raises ``ValueError("invalid_cursor")`` on any malformed, oversized, or
    tampered cursor — never a silent empty dict, which would page-loop a client.
    The returned dict is untrusted application data: callers must allowlist keys
    and re-apply their row-level-security scope alongside the keyset predicate.
    """
    if cursor is None:
        return {}
    cursor = cursor.strip()
    if not cursor:
        return {}
    if len(cursor) > _MAX_CURSOR_CHARS:
        raise ValueError(_INVALID_CURSOR)

    body, separator, tag = cursor.rpartition(_CURSOR_TAG_SEPARATOR)
    if not separator or not body or len(tag) != _INTEGRITY_TAG_LEN:
        raise ValueError(_INVALID_CURSOR)

    try:
        canonical = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(_INVALID_CURSOR) from exc

    # Constant-time compare: a byte-at-a-time oracle would shrink the 48-bit
    # tag to ~768 probes per forged cursor.
    if not hmac.compare_digest(_integrity_tag(canonical), tag):
        raise ValueError(_INVALID_CURSOR)

    try:
        payload = json.loads(canonical)
    except (RecursionError, ValueError) as exc:
        raise ValueError(_INVALID_CURSOR) from exc

    if not isinstance(payload, dict) or any(not isinstance(k, str) for k in payload):
        raise ValueError(_INVALID_CURSOR)
    return payload

def _coerce_int(value: Any, *, name: str) -> int:
    """Convert a boundary-supplied value to int, rejecting lossy or bogus input."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value) or value != int(value):
            raise ValueError(f"invalid_{name}")
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError as exc:
            raise ValueError(f"invalid_{name}") from exc
    raise ValueError(f"invalid_{name}")

def clamp_limit(
    limit: int | None,
    default: int = _DEFAULT_LIMIT,
    max: int = _HARD_MAX_LIMIT,
) -> int:
    """Clamp a requested page size into ``1..min(max, 200)`` — never rejects.

    An excessive limit is constrained, not refused, so a list route answers
    200 with 200 items instead of 422; only non-numeric input raises.
    """
    if limit is None:
        limit = default
    value = _coerce_int(limit, name="limit")
    ceiling = min(_coerce_int(max, name="limit"), _HARD_MAX_LIMIT)
    return max(min(_MIN_LIMIT, ceiling), min(value, ceiling))

def clamp_offset(offset: int | None, max: int = _HARD_MAX_OFFSET) -> int:
    """Clamp an offset into ``0..min(max, 10000)`` for bounded sets only.

    The ceiling is a DoS guard (deep ``OFFSET`` forces a scan of skipped rows),
    not a business rule; unbounded sets must use cursor pagination instead.
    """
    if offset is None:
        offset = _DEFAULT_OFFSET
    value = _coerce_int(offset, name="offset")
    ceiling = min(_coerce_int(max, name="offset"), _HARD_MAX_OFFSET)
    return max(0, min(value, ceiling))

@dataclass(slots=True)
class Page(Generic[T]):
    """One page of results plus the cursor state needed to fetch the next."""

    items: list[T]
    next_cursor: str | None = None
    has_more: bool = False

    @classmethod
    def from_rows(
        cls,
        rows: Sequence[T],
        limit: int,
        key_fn: Callable[[T], Mapping[str, Any]],
    ) -> "Page[T]":
        """Build a page from a ``limit + 1`` row fetch, consuming the sentinel.

        Callers must fetch exactly ``limit + 1`` rows in one round-trip and pass
        a ``key_fn`` reproducing the repository's composite ordering key, so the
        emitted cursor matches the SQL keyset predicate exactly.
        """
        page_size = clamp_limit(limit)
        fetched = list(rows)
        has_more = len(fetched) > page_size
        retained = fetched[:page_size]
        next_cursor = encode_cursor(key_fn(retained[-1])) if has_more and retained else None
        return cls(items=retained, next_cursor=next_cursor, has_more=has_more)

    def to_envelope(self) -> dict[str, Any]:
        """Return the wire shape defined by ``schemas.common.PageEnvelope``.

        Returned as a plain dict so this helper stays stdlib-only; routers
        needing typed validation use ``PageEnvelope.from_page(page)``.
        """
        return {
            "items": list(self.items),
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
        }
