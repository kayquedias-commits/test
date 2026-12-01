"""Idempotency-Key reservation middleware (Interface Adapters layer).

Postgres ``idempotency_keys`` — reached exclusively through the
``IdempotencyKeyRepository`` port — is the authoritative reservation store behind
the no-duplicate-artifact guarantee. Redis (``CachePort``) is a replay fast-path
only: every cache failure degrades to a database lookup and never to a 500, and a
cache entry is a replay *hint*, written with a TTL that never outlives the
authoritative row.

Transaction ownership follows the port: ``reserve``/``release``/``purge_expired``
commit in their own short transactions, while ``record_response`` runs on the
generation use case's transaction, handed down as ``request.state.uow``, so an
artifact and the response that replays it become visible atomically and a rolled
back generation leaves no replayable envelope. Without a request UoW the envelope
is written in a separate short transaction and logged WARN — availability is kept,
the atomicity invariant is not.

Failure posture: an unreachable authoritative store fails *closed* (503 with
``Retry-After``, handler never invoked) — proceeding without a reservation is the
unsafe default for a duplicate-prevention guarantee. TTL cleanup is owned here by
a bounded lazy purge (probability 1/64 per reserved request, own short
transaction, 1 s budget, WARN-only on failure); no cron or worker is introduced.

# REQUIRES: the Auth middleware runs before this one, so ``owner_scope`` is a
# verified subject and can never be filled or forged from request data; the rate
# limiter also runs first so a shed 429 never burns a reservation.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import logging
import random
import re
import unicodedata
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Awaitable, Callable, MutableMapping, Sequence

from starlette.requests import Request

from app.application.ports.cache_port import CacheKeys, CachePort
from app.application.ports.repositories import (
    IdempotencyKeyRepository,
    IdempotencyReservation,
    ReservationState,
    StoredResponse,
)
from app.config import Settings
from app.domain.errors import (
    DatabaseConnectionError,
    DomainError,
    IdempotencyConflictError,
    InsufficientPermissionError,
)
from app.generation.determinism import canonical_json
from app.interface.errors import handle_taxonomy_error

Scope = MutableMapping[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

logger = logging.getLogger(__name__)

HEADER_IDEMPOTENCY_KEY = "idempotency-key"
HEADER_IDEMPOTENCY_REPLAYED = "idempotency-replayed"
HEADER_CORRELATION_ID = "x-request-id"
PROBLEM_JSON_MEDIA_TYPE = "application/problem+json"

STATE_PRINCIPAL = "principal"
STATE_UOW = "uow"
STATE_CORRELATION_ID = "correlation_id"

# Key allowlist. The width window is the narrower of the model column and the
# migration's length CHECK, so an out-of-window key is a 400 here rather than a
# ValueError/500 from the adapter (CWE-20); UUIDs (36) and scheduler-derived
# digests (64) both fit. ":" stays out, so a key cannot forge another cache
# namespace through ``CacheKeys``.
_KEY_RE = re.compile(r"\A[A-Za-z0-9_-]{16,64}\Z")
_KEY_MIN_CHARS = 16
_KEY_MAX_CHARS = 64
_UUID_SHAPE_RE = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE
)
_OWNER_MAX_CHARS = 128
_CORRELATION_ID_RE = re.compile(r"\A[A-Za-z0-9\-]{1,64}\Z")

DEFAULT_TTL_SECONDS = 86_400
_MIN_TTL_SECONDS = 60
_MAX_TTL_SECONDS = 604_800
_MIN_CACHE_TTL_SECONDS = 60
DEFAULT_MAX_STORED_BODY_BYTES = 65_536
# Envelope ceiling the persistence tier accepts; a larger cap would only turn a
# clean truncation into an adapter ValueError.
_STORE_MAX_BODY_BYTES = 262_144

_PURGE_PROBABILITY = 1 / 64
_PURGE_LIMIT = 500
_PURGE_BUDGET_S = 1.0
_IN_PROGRESS_RETRY_AFTER_S = 2
# Same cap the outermost ASGI body guard applies; re-checked here because that
# guard reads Content-Length and a chunked body reaches this middleware unsigned.
_MAX_REQUEST_BODY_BYTES = 1_048_576
_MAX_PROBLEM_BODY_BYTES = 4_096

# Route table this contract guards. Matching is an exact ``fullmatch`` against
# the raw ASGI path, never a prefix or glob, so a traversal-encoded or
# case-varied path cannot borrow the contract of another route.
# Opt-in later (out of scope now): ("POST", r"/api/v1/reports/[^/]+/export").
_DEFAULT_APPLIES_TO: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"POST"}), r"/api/v1/reports/generate/?"),
)

# Fixed copy for the codes the shared RFC 7807 table does not carry; they are
# never built from exception text and never name a table, driver or column.
_LOCAL_PROBLEMS: Mapping[str, tuple[int, str, str]] = {
    "IDEMPOTENCY_KEY_REQUIRED": (
        400,
        "Idempotency Key Required",
        f"This request requires an Idempotency-Key header of {_KEY_MIN_CHARS} to "
        f"{_KEY_MAX_CHARS} characters from the allowed character set.",
    ),
    "IDEMPOTENCY_IN_PROGRESS": (
        409,
        "Request Already In Flight",
        "A request with this idempotency key is already being processed. Retry "
        "after the indicated delay.",
    ),
    "VALIDATION_FAILED": (
        400,
        "Validation Failed",
        "One or more fields failed validation.",
    ),
    "PAYLOAD_TOO_LARGE": (
        413,
        "Payload Too Large",
        f"Request body exceeds the {_MAX_REQUEST_BODY_BYTES} byte limit.",
    ),
}

# Container attribute spellings tried in order: the composition root owns naming.
_REPOSITORY_ATTRS = ("idempotency_store", "idempotency_keys", "idempotency_repository")
_CACHE_ATTRS = ("cache", "cache_port")
_SESSION_ATTRS = ("session", "db_session", "current_session", "_session")

# Keeps fire-and-forget purges referenced until completion (an unreferenced task
# can be garbage collected mid-run).
_PENDING_PURGES: set[asyncio.Task] = set()


def _as_bytes(value: Any) -> bytes:
    return value if isinstance(value, bytes) else str(value).encode("latin-1")


def _log(level: int, event: str, **fields: Any) -> None:
    """Structured JSON log line; no user-controlled value is interpolated raw."""
    payload = {"event": event, "level": logging.getLevelName(level), **fields}
    logger.log(level, json.dumps(payload, ensure_ascii=False, default=str))


def _digest_ref(value: str) -> str:
    """One-way reference to owner/key material for logs (never the raw value)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _masked_key(key: str) -> str:
    """Enough of a key to correlate a request, never enough to replay it."""
    return key[:8] + "..."


def _text_or_none(value: Any) -> str | None:
    return None if value is None else str(value)


def _first_present(container: Any, names: Sequence[str]) -> Any:
    """Return the first non-``None`` container attribute named in ``names``."""
    if container is None:
        return None
    for name in names:
        value = getattr(container, name, None)
        if value is not None:
            return value
    return None


def _session_of(uow: Any) -> Any:
    """Extract the in-transaction session a unit of work exposes, or ``None``."""
    if uow is None:
        return None
    for name in _SESSION_ATTRS:
        candidate = getattr(uow, name, None)
        if callable(getattr(candidate, "execute", None)):
            return candidate
    if callable(getattr(uow, "execute", None)):
        return uow
    return None


def _reject_duplicate_keys(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    """Reject a JSON object that repeats a key (CWE-20).

    Two bodies differing only in a shadowed field would otherwise collapse to one
    digest, silently disabling the key-reuse conflict guard.
    """
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise ValueError("duplicate JSON object keys")
    return dict(pairs)


class _MalformedBody(ValueError):
    """Request body cannot be canonically digested; shapes a 400, never a 500."""


def request_hash(body: bytes) -> str:
    """Return the SHA-256 hex digest of the body's canonical JSON form.

    Reuses the generation engine's canonical-JSON discipline (sorted keys, NFC,
    no ``repr(float)``) so two semantically identical resubmissions digest
    identically. ``parse_float=Decimal`` keeps numbers off the float path
    ``canonical_json`` rejects fail-closed; a non-object body digests as a
    wrapped value rather than failing.
    """
    text = body.decode("utf-8", errors="strict") if body else ""
    if not text.strip():
        payload: Any = {}
    else:
        try:
            payload = json.loads(
                text, parse_float=Decimal, object_pairs_hook=_reject_duplicate_keys
            )
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise _MalformedBody("request body is not canonicalizable JSON") from exc
    if not isinstance(payload, dict):
        payload = {"value": payload}
    try:
        return hashlib.sha256(canonical_json(payload)).hexdigest()
    except DomainError as exc:
        # Module-local determinism codes (e.g. FLOAT_IN_CANONICAL) are an input
        # defect at this boundary, not a server fault.
        _log(logging.WARNING, "idempotency_body_digest_rejected", code=getattr(exc, "code", None))
        raise _MalformedBody("request body is not canonicalizable JSON") from exc


def _settings_ttl(settings: Settings | None) -> int:
    """Resolve the replay window from settings, clamped to what the store accepts."""
    ttl = getattr(settings, "IDEMPOTENCY_TTL_SECONDS", None)
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        hours = getattr(settings, "IDEMPOTENCY_KEY_TTL_HOURS", None)
        if isinstance(hours, int) and not isinstance(hours, bool):
            ttl = int(hours) * 3600
        else:
            ttl = DEFAULT_TTL_SECONDS
    return max(_MIN_TTL_SECONDS, min(int(ttl), _MAX_TTL_SECONDS))


def _settings_max_body(settings: Settings | None) -> int:
    """Resolve the stored-envelope cap, clamped below the persistence ceiling."""
    cap = getattr(settings, "IDEMPOTENCY_MAX_STORED_BODY_BYTES", DEFAULT_MAX_STORED_BODY_BYTES)
    if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
        cap = DEFAULT_MAX_STORED_BODY_BYTES
    return min(int(cap), _STORE_MAX_BODY_BYTES)


def _build_applies_to(
    settings: Settings | None,
) -> tuple[tuple[frozenset[str], re.Pattern[str]], ...]:
    """Build the guarded-route table; deployment-supplied entries replace the defaults."""
    declared = getattr(settings, "IDEMPOTENCY_APPLIES_TO", None)
    entries: tuple[tuple[frozenset[str], str], ...] = _DEFAULT_APPLIES_TO
    if isinstance(declared, Sequence) and not isinstance(declared, (str, bytes)) and declared:
        parsed = []
        for item in declared:
            method, _, pattern = str(item).partition(" ")
            if pattern:
                parsed.append((frozenset({method.upper()}), pattern))
        if parsed:
            entries = tuple(parsed)
    built = []
    for methods, pattern in entries:
        try:
            built.append((methods, re.compile(pattern)))
        except re.error:
            # A malformed deployment pattern must not widen the guarded surface.
            _log(logging.ERROR, "idempotency_route_pattern_rejected")
    if built:
        return tuple(built)
    return tuple((methods, re.compile(pattern)) for methods, pattern in _DEFAULT_APPLIES_TO)


class IdempotencyStore:
    """Cache-then-database composite: Postgres decides, Redis only speeds up replay."""

    def __init__(
        self,
        repository: IdempotencyKeyRepository,
        cache: CachePort | None = None,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_STORED_BODY_BYTES,
        rng: random.Random | None = None,
    ) -> None:
        self._repository = repository
        self._cache = cache
        self._ttl_seconds = max(_MIN_TTL_SECONDS, min(int(ttl_seconds), _MAX_TTL_SECONDS))
        self._max_body_bytes = max(1, min(int(max_body_bytes), _STORE_MAX_BODY_BYTES))
        # Injectable instance: the purge-rate test seeds it. The module-level
        # global RNG is shared process-wide, which would couple purge timing to
        # unrelated consumers.
        self._rng = rng or random.Random()

    @property
    def ttl_seconds(self) -> int:
        """The replay/reservation window this store claims new keys with."""
        return self._ttl_seconds

    @property
    def max_body_bytes(self) -> int:
        """Largest response body that stays replayable from storage."""
        return self._max_body_bytes

    def should_purge(self) -> bool:
        """Decide the lazy-purge role for this request: at most one call per request."""
        return self._rng.random() < _PURGE_PROBABILITY

    def reserve(
        self,
        key: str,
        *,
        owner_scope: str,
        digest: str,
        ttl_seconds: int | None = None,
    ) -> IdempotencyReservation:
        """Claim ``key`` for ``owner_scope``; any store failure fails closed.

        A non-connectivity failure is remapped to ``DatabaseConnectionError`` so
        the caller has one fail-closed branch: treating a crash as "no reservation
        exists" would admit a duplicate artifact.
        """
        try:
            return self._repository.reserve(
                key,
                owner_scope=owner_scope,
                request_hash=digest,
                ttl_seconds=self._ttl_seconds if ttl_seconds is None else int(ttl_seconds),
            )
        except DatabaseConnectionError:
            raise
        except ValueError as exc:
            _log(logging.ERROR, "idempotency_reserve_rejected", reason=type(exc).__name__)
            raise DatabaseConnectionError(
                "idempotency store unavailable", {"reason": "reserve_rejected"}
            ) from exc
        except Exception as exc:
            _log(logging.ERROR, "idempotency_reserve_failed", reason=type(exc).__name__)
            raise DatabaseConnectionError(
                "idempotency store unavailable", {"reason": type(exc).__name__}
            ) from exc

    def replay_lookup(self, key: str, *, owner_scope: str) -> IdempotencyReservation | None:
        """Classify an existing claim without claiming it; ``None`` when absent."""
        return self._repository.find_for_replay(key, owner_scope=owner_scope)

    def record_response(
        self,
        key: str,
        *,
        session: Any,
        owner_scope: str,
        status_code: int,
        body_json: Mapping[str, Any],
        report_id: Any = None,
        job_id: Any = None,
        expires_at_utc: datetime | None = None,
    ) -> bool:
        """Attach the replayable envelope on the caller's transaction, then warm the cache.

        The size cap is applied here, before the adapter sees the payload: an
        oversized body is replaced by an ids-only envelope, so a client cannot
        bloat the table and no report content outlives the cap.
        """
        envelope = dict(body_json) if isinstance(body_json, Mapping) else {}
        truncated = len(json.dumps(envelope, default=str).encode("utf-8")) > self._max_body_bytes
        if truncated:
            envelope = {
                "report_id": _text_or_none(report_id),
                "job_id": _text_or_none(job_id),
                "truncated": True,
            }
        try:
            recorded = bool(
                self._repository.record_response(
                    key,
                    session=session,
                    owner_scope=owner_scope,
                    status_code=int(status_code),
                    body_json=envelope,
                    report_id=report_id,
                    job_id=job_id,
                )
            )
        except TypeError:
            # A port-conforming adapter whose signature omits ``session``.
            recorded = bool(
                self._repository.record_response(
                    key,
                    owner_scope=owner_scope,
                    status_code=int(status_code),
                    body_json=envelope,
                )
            )
        if recorded:
            self.write_cache_hint(
                key,
                owner_scope=owner_scope,
                status_code=int(status_code),
                body_json=envelope,
                report_id=report_id,
                job_id=job_id,
                truncated=truncated,
                expires_at_utc=expires_at_utc,
            )
        return recorded

    def release(self, key: str, *, owner_scope: str) -> bool:
        """Free this owner's claim; a failed release is logged, never raised onward."""
        try:
            return bool(self._repository.release(key, owner_scope=owner_scope))
        except DatabaseConnectionError as exc:
            _log(
                logging.ERROR,
                "idempotency_release_unavailable",
                reason=exc.context.get("reason"),
            )
            return False
        except Exception as exc:
            _log(logging.WARNING, "idempotency_release_failed", reason=type(exc).__name__)
            return False

    def purge_expired(
        self, now_utc: datetime | None = None, *, limit: int = _PURGE_LIMIT
    ) -> int:
        """Reclaim up to ``limit`` expired reservations; caller owns the exception scope."""
        return int(
            self._repository.purge_expired(
                now_utc if now_utc is not None else datetime.now(timezone.utc), limit=int(limit)
            )
        )

    def read_cache_hint(self, key: str, *, owner_scope: str) -> StoredResponse | None:
        """Return a fast-path replay envelope, or ``None`` for miss and for any failure.

        A metadata-only (truncated) envelope cannot answer a replay on its own and
        yields ``None``, forcing re-validation against the authoritative row.
        """
        if self._cache is None:
            return None
        try:
            raw = self._cache.get(CacheKeys.idempotency(owner_scope, key))
            if raw is None:
                return None
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                return None
            status_code = payload.get("status_code")
            body = payload.get("body")
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                return None
            if payload.get("truncated") or not isinstance(body, dict):
                return None
            return StoredResponse(status_code=status_code, body_json=body)
        except Exception as exc:
            self._swallow_cache_errors(exc, "read")
            return None

    def write_cache_hint(
        self,
        key: str,
        *,
        owner_scope: str,
        status_code: int,
        body_json: Mapping[str, Any],
        report_id: Any = None,
        job_id: Any = None,
        truncated: bool = False,
        expires_at_utc: datetime | None = None,
    ) -> None:
        """Best-effort replay hint whose TTL can never outlive the authoritative row."""
        if self._cache is None:
            return
        try:
            payload = {
                "status_code": int(status_code),
                "body": dict(body_json),
                "report_id": _text_or_none(report_id),
                "job_id": _text_or_none(job_id),
                "truncated": bool(truncated),
            }
            self._cache.set(
                CacheKeys.idempotency(owner_scope, key),
                json.dumps(payload, default=str),
                self._cache_ttl(expires_at_utc),
            )
        except Exception as exc:
            self._swallow_cache_errors(exc, "write")

    def _cache_ttl(self, expires_at_utc: datetime | None) -> int:
        """``min(ttl_seconds, remaining_idempotency_ttl)`` — no stale replay after purge."""
        remaining = self._ttl_seconds
        if isinstance(expires_at_utc, datetime):
            instant = expires_at_utc
            if instant.tzinfo is None:
                instant = instant.replace(tzinfo=timezone.utc)
            delta = instant.astimezone(timezone.utc) - datetime.now(timezone.utc)
            remaining = int(delta.total_seconds())
        return max(_MIN_CACHE_TTL_SECONDS, min(self._ttl_seconds, remaining))

    def _swallow_cache_errors(self, exc: BaseException, operation: str) -> None:
        """Log a degraded cache; the database carries the traffic regardless."""
        _log(
            logging.WARNING,
            "idempotency_cache_degraded",
            operation=operation,
            reason=type(exc).__name__,
        )


class _ResponseCapture:
    """Records response start plus body for persistence; forwards every byte verbatim."""

    def __init__(self, max_body_bytes: int) -> None:
        self._max_body_bytes = max(1, int(max_body_bytes))
        self.status = 0
        self.body = b""
        self.started = False
        self.completed = False

    def wrapping(self, send: Send) -> Send:
        """Return a ``send`` that observes and then forwards each ASGI message."""

        async def sending(message: Message) -> None:
            self.observe(message)
            await send(message)

        return sending

    def observe(self, message: Message) -> None:
        """Track one outgoing message; response headers are never stored."""
        if not isinstance(message, Mapping):
            return
        message_type = message.get("type")
        if message_type == "http.response.start":
            self.started = True
            try:
                self.status = int(message.get("status", 0))
            except (TypeError, ValueError):
                self.status = 0
        elif message_type == "http.response.body":
            if self.completed:
                return
            chunk = _as_bytes(message.get("body") or b"")
            room = self._max_body_bytes - len(self.body)
            if room > 0:
                self.body += chunk[:room]
            if not message.get("more_body"):
                self.completed = True


class IdempotencyMiddleware:
    """Pure ASGI Idempotency-Key guard for the generation route table."""

    def __init__(
        self,
        app: Any,
        *,
        uow_factory: Callable[[], Any] | None = None,
        store: IdempotencyStore | IdempotencyKeyRepository | None = None,
        settings: Settings | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.app = app
        self._uow_factory = uow_factory
        self._ttl_seconds = _settings_ttl(settings)
        self._max_body_bytes = _settings_max_body(settings)
        self._applies_to = _build_applies_to(settings)
        self._rng = rng or random.Random()
        self._store: IdempotencyStore | None = None
        if isinstance(store, IdempotencyStore):
            self._store = store
        elif isinstance(store, IdempotencyKeyRepository):
            self._store = IdempotencyStore(
                store,
                ttl_seconds=self._ttl_seconds,
                max_body_bytes=self._max_body_bytes,
                rng=self._rng,
            )
        _log(
            logging.INFO,
            "idempotency_configured",
            ttl_seconds=self._ttl_seconds,
            max_stored_body_bytes=self._max_body_bytes,
            routes=len(self._applies_to),
            fallback_transaction=uow_factory is not None,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        method = str(scope.get("method") or "GET").upper()
        if not self._applies(path, method):
            await self.app(scope, receive, send)
            return

        correlation_id = self._correlation_id(scope)

        owner_scope = self._owner_scope(scope)
        if owner_scope is None:
            # Without this guard a stack reordered to run idempotency before auth
            # would silently reserve under an unattributable owner; make it loud.
            await self._taxonomy_failure(
                scope,
                receive,
                send,
                InsufficientPermissionError("Authentication context is missing"),
            )
            return

        key = self._header_key(scope)
        if key is None:
            _log(
                logging.WARNING,
                "idempotency_key_rejected",
                correlation_id=correlation_id,
                owner=_digest_ref(owner_scope),
            )
            await self._problem(scope, receive, send, "IDEMPOTENCY_KEY_REQUIRED", correlation_id)
            return

        body, aborted = await self._read_body(receive)
        if aborted == _BODY_OVERFLOW:
            await self._problem(scope, receive, send, "PAYLOAD_TOO_LARGE", correlation_id)
            return
        if aborted == _BODY_GONE:
            # Client vanished before the body finished: nothing was reserved, so
            # the key is not burned and no response is owed.
            return
        replay_receive = self._replayable(body)

        try:
            digest = request_hash(body)
        except _MalformedBody:
            await self._problem(scope, replay_receive, send, "VALIDATION_FAILED", correlation_id)
            return

        try:
            store = self._resolve_store(scope)
        except DatabaseConnectionError as exc:
            await self._taxonomy_failure(scope, replay_receive, send, exc)
            return

        cached = store.read_cache_hint(key, owner_scope=owner_scope)
        if cached is not None:
            await self._replay(
                scope, send, cached.status_code, cached.body_json, correlation_id, key, owner_scope
            )
            return

        try:
            reservation = store.reserve(
                key, owner_scope=owner_scope, digest=digest, ttl_seconds=self._ttl_seconds
            )
        except IdempotencyConflictError as exc:
            _log(
                logging.WARNING,
                "idempotency_conflict",
                correlation_id=correlation_id,
                key=_masked_key(key),
                owner=_digest_ref(owner_scope),
            )
            await self._taxonomy_failure(scope, replay_receive, send, exc)
            return
        except DatabaseConnectionError as exc:
            # Fail closed: the handler is never invoked without a reservation.
            _log(
                logging.ERROR,
                "idempotency_store_unavailable",
                correlation_id=correlation_id,
                key=_masked_key(key),
                reason=exc.context.get("reason"),
            )
            await self._taxonomy_failure(scope, replay_receive, send, exc)
            return

        state = reservation.state
        if state is ReservationState.REPLAY:
            await self._replay_reservation(
                scope, store, send, reservation, correlation_id, key, owner_scope
            )
            return
        if state is ReservationState.CONFLICT:
            await self._taxonomy_failure(
                scope,
                replay_receive,
                send,
                IdempotencyConflictError(
                    "This idempotency key was already used for a different request"
                ),
            )
            return
        if state is ReservationState.IN_PROGRESS:
            _log(
                logging.INFO,
                "idempotency_in_progress",
                correlation_id=correlation_id,
                key=_masked_key(key),
                owner=_digest_ref(owner_scope),
            )
            await self._problem(
                scope,
                replay_receive,
                send,
                "IDEMPOTENCY_IN_PROGRESS",
                correlation_id,
                retry_after=_IN_PROGRESS_RETRY_AFTER_S,
            )
            return

        # Cleanup ownership is taken only by requests that actually reserve work.
        _log(
            logging.DEBUG,
            "idempotency_reserved",
            correlation_id=correlation_id,
            key=_masked_key(key),
            owner=_digest_ref(owner_scope),
            # UUID keys are the contract's preferred shape; any other shape is a
            # soft signal for triage only, never a rejection.
            uuid_shaped=bool(_UUID_SHAPE_RE.match(key)),
        )
        self._fire_purge(store, correlation_id)
        await self._execute(
            store, scope, replay_receive, send, key, owner_scope, reservation, correlation_id
        )

    def _applies(self, path: str, method: str) -> bool:
        """True when this route is under the idempotency contract."""
        lowered = path.lower()
        if ".." in lowered or "%2e" in lowered:
            return False
        return any(
            method in methods and pattern.fullmatch(path) for methods, pattern in self._applies_to
        )

    @staticmethod
    def _state(scope: Scope) -> MutableMapping[str, Any]:
        """Return a writable ``scope['state']``, materializing one if unwired."""
        state = scope.get("state")
        if isinstance(state, MutableMapping):
            return state
        state = dict(state) if isinstance(state, Mapping) else {}
        scope["state"] = state
        return state

    def _owner_scope(self, scope: Scope) -> str | None:
        """Return the authenticated subject as an owner scope, or ``None``.

        Read only from state the auth middleware populated — never from body,
        query or header — which is what makes cross-user key replay impossible
        (CWE-639). Over-wide subjects are digested so the store's width CHECK
        cannot turn a long ``sub`` into a 500.
        """
        principal = self._state(scope).get(STATE_PRINCIPAL)
        subject: Any = None
        if isinstance(principal, Mapping):
            subject = principal.get("subject") or principal.get("sub")
        elif principal is not None:
            subject = getattr(principal, "subject", None) or getattr(principal, "sub", None)
        if not isinstance(subject, str) or not subject.strip():
            return None
        subject = unicodedata.normalize("NFC", subject.strip())
        if len(subject) > _OWNER_MAX_CHARS:
            subject = f"sha256:{_digest_ref(subject)}"
        return subject

    @staticmethod
    def _header_key(scope: Scope) -> str | None:
        """Return a well-formed Idempotency-Key, or ``None`` when absent or malformed."""
        values: list[str] = []
        for raw in scope.get("headers") or ():
            try:
                name, value = raw[0], raw[1]
            except (TypeError, IndexError):
                continue
            if _as_bytes(name).decode("latin-1").lower() == HEADER_IDEMPOTENCY_KEY:
                values.append(_as_bytes(value).decode("latin-1").strip())
        if len(values) != 1:
            # Repeated headers are a request-smuggling vector, not a value to
            # reconcile — treat them as an absent key.
            return None
        key = unicodedata.normalize("NFKC", values[0])
        return key if _KEY_RE.match(key) else None

    @staticmethod
    def _correlation_id(scope: Scope) -> str:
        """Reuse the correlation middleware's id, else a well-formed X-Request-ID."""
        candidate = IdempotencyMiddleware._state(scope).get(STATE_CORRELATION_ID)
        if isinstance(candidate, str) and _CORRELATION_ID_RE.match(candidate):
            return candidate
        wanted = HEADER_CORRELATION_ID.encode("latin-1")
        for raw in scope.get("headers") or ():
            try:
                name, value = raw[0], raw[1]
            except (TypeError, IndexError):
                continue
            if _as_bytes(name).lower() == wanted:
                text = _as_bytes(value).decode("latin-1")
                if _CORRELATION_ID_RE.match(text):
                    return text
        return uuid.uuid4().hex

    @staticmethod
    async def _read_body(receive: Receive) -> tuple[bytes, str]:
        """Buffer the request body; returns ``(bytes, outcome)``.

        The digest must cover the whole body, so an unbounded streamed body is
        refused rather than hashed (CWE-400).
        """
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if not isinstance(message, Mapping):
                break
            message_type = message.get("type")
            if message_type == "http.disconnect":
                return b"", _BODY_GONE
            if message_type != "http.request":
                break
            chunk = _as_bytes(message.get("body") or b"")
            size += len(chunk)
            if size > _MAX_REQUEST_BODY_BYTES:
                return b"", _BODY_OVERFLOW
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        return b"".join(chunks), _BODY_OK

    @staticmethod
    def _replayable(body: bytes) -> Receive:
        """Build a ``receive`` handing the buffered body on once, then disconnecting."""
        delivered = False

        async def receiving() -> Message:
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        return receiving

    def _resolve_store(self, scope: Scope) -> IdempotencyStore:
        """Resolve the store composite, failing closed when the wiring is absent."""
        if self._store is not None:
            return self._store
        container = getattr(getattr(scope.get("app"), "state", None), "container", None)
        repository = _first_present(container, _REPOSITORY_ATTRS)
        if repository is None:
            raise DatabaseConnectionError(
                "idempotency store unavailable", {"reason": "not_configured"}
            )
        cache = _first_present(container, _CACHE_ATTRS)
        self._store = IdempotencyStore(
            repository,
            cache if isinstance(cache, CachePort) else None,
            ttl_seconds=self._ttl_seconds,
            max_body_bytes=self._max_body_bytes,
            rng=self._rng,
        )
        return self._store

    async def _execute(
        self,
        store: IdempotencyStore,
        scope: Scope,
        receive: Receive,
        send: Send,
        key: str,
        owner_scope: str,
        reservation: IdempotencyReservation,
        correlation_id: str,
    ) -> None:
        """Run the handler under this request's reservation and classify the outcome."""
        capture = _ResponseCapture(self._max_body_bytes)
        try:
            await self.app(scope, receive, capture.wrapping(send))
        except BaseException:
            # Any escape — including a mid-handler cancellation — must not wedge
            # the key: a genuine retry has to be able to proceed.
            self._release(store, key, owner_scope, correlation_id, reason="handler_raised")
            raise

        if not capture.completed:
            # No complete response was produced, so there is no envelope worth
            # replaying and no reason to keep the key claimed.
            self._release(store, key, owner_scope, correlation_id, reason="no_response")
            return

        status = capture.status
        if 200 <= status < 300:
            self._complete(
                store, scope, key, owner_scope, reservation, status, capture, correlation_id
            )
            return
        if status >= 500:
            self._release(store, key, owner_scope, correlation_id, reason="server_error")
            return

        # 3xx/4xx: retained until TTL/purge. Releasing would let an identical
        # resubmission bypass the very guard that just rejected it.
        _log(
            logging.INFO,
            "idempotency_reservation_retained",
            correlation_id=correlation_id,
            key=_masked_key(key),
            status=status,
        )

    def _complete(
        self,
        store: IdempotencyStore,
        scope: Scope,
        key: str,
        owner_scope: str,
        reservation: IdempotencyReservation,
        status: int,
        capture: _ResponseCapture,
        correlation_id: str,
    ) -> None:
        """Persist the replayable envelope on the generation transaction."""
        try:
            parsed = json.loads(capture.body.decode("utf-8")) if capture.body else None
        except (ValueError, UnicodeDecodeError):
            parsed = None
        body_json = parsed if isinstance(parsed, dict) else {}
        report_id = body_json.get("report_id")
        job_id = body_json.get("job_id")

        def record(session: Any) -> bool:
            return store.record_response(
                key,
                session=session,
                owner_scope=owner_scope,
                status_code=status,
                body_json=body_json,
                report_id=report_id,
                job_id=job_id,
                expires_at_utc=reservation.expires_at_utc,
            )

        session = _session_of(self._state(scope).get(STATE_UOW))
        if session is not None:
            recorded = False
            try:
                recorded = record(session)
                reason = None
            except DatabaseConnectionError as exc:
                reason = exc.context.get("reason")
            except Exception as exc:
                reason = type(exc).__name__
            if recorded:
                _log(
                    logging.INFO,
                    "idempotency_response_recorded",
                    correlation_id=correlation_id,
                    key=_masked_key(key),
                    status=status,
                )
                return
            _log(
                logging.WARNING if reason is None else logging.ERROR,
                "idempotency_response_not_recorded",
                correlation_id=correlation_id,
                key=_masked_key(key),
                reason=reason,
            )
            # A key whose envelope could not be stored must not block the retry
            # that would produce the real response.
            self._release(store, key, owner_scope, correlation_id, reason="record_failed")
            return

        # Without a request UoW the envelope and the artifact commit separately, so
        # a crash between them could leave a replayable id for an absent artifact.
        _log(
            logging.WARNING,
            "idempotency_uow_missing",
            correlation_id=correlation_id,
            key=_masked_key(key),
        )
        if not self._record_on_fallback(record, correlation_id, key):
            self._release(store, key, owner_scope, correlation_id, reason="record_unavailable")

    def _record_on_fallback(
        self, record: Callable[[Any], bool], correlation_id: str, key: str
    ) -> bool:
        """Write the envelope in its own short transaction; ``False`` when impossible."""
        if self._uow_factory is None:
            return False
        try:
            uow: Any = self._uow_factory()
        except Exception as exc:
            _log(
                logging.WARNING,
                "idempotency_fallback_unavailable",
                correlation_id=correlation_id,
                reason=type(exc).__name__,
            )
            return False

        session = uow
        entered = False
        try:
            if hasattr(uow, "__enter__"):
                session = uow.__enter__() or uow
                entered = True
            recorded = bool(record(session))
            commit = getattr(uow, "commit", None) or getattr(session, "commit", None)
            if callable(commit):
                commit()
            return recorded
        except Exception as exc:
            rollback = getattr(uow, "rollback", None) or getattr(session, "rollback", None)
            if callable(rollback):
                try:
                    rollback()
                except Exception:
                    pass
            _log(
                logging.WARNING,
                "idempotency_fallback_record_failed",
                correlation_id=correlation_id,
                key=_masked_key(key),
                reason=type(exc).__name__,
            )
            return False
        finally:
            if entered and hasattr(uow, "__exit__"):
                try:
                    uow.__exit__(None, None, None)
                except Exception:
                    pass

    def _release(
        self,
        store: IdempotencyStore,
        key: str,
        owner_scope: str,
        correlation_id: str,
        *,
        reason: str,
    ) -> None:
        """Free the claim so a genuine retry is not blocked."""
        released = store.release(key, owner_scope=owner_scope)
        _log(
            logging.WARNING if released else logging.ERROR,
            "idempotency_reservation_released" if released else "idempotency_release_unconfirmed",
            correlation_id=correlation_id,
            key=_masked_key(key),
            reason=reason,
        )

    def _fire_purge(self, store: IdempotencyStore, correlation_id: str) -> None:
        """Volunteer this request for TTL cleanup with probability 1/64, at most once."""
        if not store.should_purge():
            return
        try:
            task = asyncio.create_task(self._purge(store, correlation_id))
        except RuntimeError:
            # No running loop (synchronous harness): cleanup stays best-effort.
            return
        _PENDING_PURGES.add(task)
        task.add_done_callback(_PENDING_PURGES.discard)

    async def _purge(self, store: IdempotencyStore, correlation_id: str) -> None:
        """Delete expired reservations in a short, bounded transaction (WARN only)."""
        call = functools.partial(store.purge_expired, None, limit=_PURGE_LIMIT)
        try:
            removed = await asyncio.wait_for(
                asyncio.get_running_loop().run_in_executor(None, call), timeout=_PURGE_BUDGET_S
            )
            _log(
                logging.INFO,
                "idempotency_purge_completed",
                correlation_id=correlation_id,
                removed=int(removed),
            )
        except asyncio.TimeoutError:
            _log(
                logging.WARNING,
                "idempotency_purge_timeout",
                correlation_id=correlation_id,
                budget_s=_PURGE_BUDGET_S,
            )
        except Exception as exc:
            # Cleanup is a maintenance duty: it must never surface in the request
            # that happened to volunteer for it.
            _log(
                logging.WARNING,
                "idempotency_purge_failed",
                correlation_id=correlation_id,
                reason=type(exc).__name__,
            )

    async def _replay_reservation(
        self,
        scope: Scope,
        store: IdempotencyStore,
        send: Send,
        reservation: IdempotencyReservation,
        correlation_id: str,
        key: str,
        owner_scope: str,
    ) -> None:
        """Replay from the authoritative row and warm the fast-path hint."""
        body_json = reservation.stored_body_json
        if not isinstance(body_json, dict):
            body_json = {}
        status = int(reservation.stored_status_code or 200)
        store.write_cache_hint(
            key,
            owner_scope=owner_scope,
            status_code=status,
            body_json=body_json,
            report_id=reservation.report_id,
            job_id=reservation.job_id,
            expires_at_utc=reservation.expires_at_utc,
        )
        await self._replay(
            scope, send, status, body_json, correlation_id, key, owner_scope
        )

    async def _replay(
        self,
        scope: Scope,
        send: Send,
        status: int,
        body_json: Mapping[str, Any],
        correlation_id: str,
        key: str,
        owner_scope: str,
    ) -> None:
        """Send the stored envelope unchanged, flagged as a replay."""
        body = json.dumps(dict(body_json), default=str).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("latin-1")),
            (_as_bytes(HEADER_IDEMPOTENCY_REPLAYED), b"true"),
            (HEADER_CORRELATION_ID.encode("latin-1"), correlation_id.encode("latin-1")),
            (b"cache-control", b"no-store"),
        ]
        _log(
            logging.INFO,
            "idempotency_replayed",
            correlation_id=correlation_id,
            key=_masked_key(key),
            owner=_digest_ref(owner_scope),
            status=status,
        )
        await send({"type": "http.response.start", "status": int(status), "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _taxonomy_failure(
        self, scope: Scope, receive: Receive, send: Send, exc: BaseException
    ) -> None:
        """Delegate 409/503 shaping to the single RFC 7807 boundary."""
        response = await handle_taxonomy_error(Request(scope, receive), exc)
        await response(scope, receive, send)

    async def _problem(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        code: str,
        correlation_id: str,
        *,
        retry_after: int | None = None,
    ) -> None:
        """Emit the codes the shared mapping table lacks, in its envelope shape."""
        status, title, detail = _LOCAL_PROBLEMS.get(code, _LOCAL_PROBLEMS["VALIDATION_FAILED"])
        payload: dict[str, Any] = {
            "type": f"/errors/{code.lower().replace('_', '-')}",
            "title": title,
            "status": status,
            "detail": detail,
            "error_code": code,
            "correlation_id": correlation_id,
        }
        if retry_after is not None:
            payload["retry_after"] = int(retry_after)
        body = json.dumps(payload).encode("utf-8")
        if len(body) > _MAX_PROBLEM_BODY_BYTES:
            payload.pop("retry_after", None)
            body = json.dumps(payload).encode("utf-8")

        headers = [
            (b"content-type", PROBLEM_JSON_MEDIA_TYPE.encode("latin-1")),
            (b"content-length", str(len(body)).encode("latin-1")),
            (HEADER_CORRELATION_ID.encode("latin-1"), correlation_id.encode("latin-1")),
            (b"cache-control", b"no-store"),
        ]
        if retry_after is not None:
            headers.append((b"retry-after", str(max(1, int(retry_after))).encode("latin-1")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


_BODY_OK = "ok"
_BODY_GONE = "client_disconnected"
_BODY_OVERFLOW = "body_overflow"


__all__ = ["IdempotencyMiddleware", "IdempotencyStore", "request_hash"]
