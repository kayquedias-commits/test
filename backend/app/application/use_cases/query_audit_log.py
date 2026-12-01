"""QueryAuditLogUseCase: read and sealed export of the immutable audit trail.

Application-layer surface for workflow §4.4 (Compliance Officer / Internal
Auditor): filter the append-only trail by actor, date range, action or resource,
page it with opaque cursors, and produce a chain-verified bundle for external
regulatory review. Read-only by construction -- ``AuditLogRepository`` publishes
no mutation verb, so this file structurally cannot edit history.

Transaction/caching decisions (sections 3.3, 7.1, 7.3, 12):
* no unit of work: reads use the audit-dedicated pool (bulkhead capacity 5) and
  the export's self-registry write is the store's own short transaction; there is
  no business transaction here to join;
* no caching: the store is append-only, so any cached page can silently omit a
  row written a millisecond earlier -- a completeness gap, not a latency win;
* ``verify_chain`` gates ``export_sealed``, so a tampered window releases zero
  bytes; failure is logged ``ERROR`` with the correlation id as a tamper signal;
* the export is itself audited through the synchronous ``append`` path, and a
  failed self-registry write fails the export rather than leaving it unlogged.

Assumed: (1) the governance gate is the same ``audit.view`` scope the API layer
enforces -- the ``audit.export`` distinction is resolved by the permission
matrix/token-scope layer, not re-derived here; (2) ranges wider than the
synchronous budget are orchestrated above this port, so ``queued`` is always
``False`` and the export's date bounds are mandatory here as the DoS bound
(CWE-770); (3) jurisdiction/row-level predicates are injected by the audit
adapter from caller claims, as this port's ``query`` takes no scope argument.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any, Protocol

from app.application.ports.audit_log_repository import (
    AUDIT_CURSOR_INVALID_CODE,
    AUDIT_QUERY_INVALID_CODE,
    AUDIT_UNKNOWN_ACTION_CODE,
    DEFAULT_QUERY_LIMIT,
    AuditLogRepository,
    clamp_query_limit,
    normalize_to_utc,
)
from app.application.services.permissions import PermissionService
from app.domain.entities.audit_log_entry import (
    AuditAction,
    AuditEventType,
    AuditLogEntry,
    AuditOutcome,
)
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    InvalidDateRangeError,
)
from app.interface.pagination import Page

__all__ = [
    "AUDIT_CHAIN_INTEGRITY_CODE",
    "AUDIT_VIEW_ACTION",
    "AUDIT_VIEW_RESOURCE",
    "AuditQuery",
    "Principal",
    "QueryAuditLogUseCase",
    "SealedTrailBundle",
]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Same governance scope the audit router's ``require_permission`` gate asserts.
AUDIT_VIEW_ACTION = "audit.view"
AUDIT_VIEW_RESOURCE = "audit"

AUDIT_CHAIN_INTEGRITY_CODE = "AUDIT_CHAIN_VERIFICATION_FAILED"

# Target of the export self-registry row: the trail itself.
AUDIT_LOGS_RESOURCE_ID = "audit_logs"
_AUTOMATED_ACTOR_ID = "system"

# Mirrors §5.3 max queryable width (also asserted by the interface DTO): an
# unbounded window over a 7-year store is a resource-exhaustion vector (CWE-400).
_MAX_QUERY_RANGE = timedelta(days=1825)

_MAX_ACTOR_ID_CHARS = 128
_MAX_RESOURCE_ID_CHARS = 256
_MAX_CORRELATION_ID_CHARS = 128
_MAX_CURSOR_CHARS = 1024

# Identical character class to the domain entity's opaque identifiers: excludes
# control characters and whitespace so a filter cannot forge a log/SIEM record
# (CWE-117) and can never carry SQL text into a predicate (CWE-89).
_OPAQUE_ID_RE = re.compile(r"[A-Za-z0-9\-_.:]+")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_EVENT_TOKEN_RE = re.compile(r"[a-z][a-z0-9_.\-]{0,63}")
_UNSAFE_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f]")

_CONTENT_TYPE = "application/json; charset=utf-8"
_VERIFIED_CHAIN_STATUSES = frozenset({"VERIFIED", "OK", "TRUE"})

# Bundle keys the audit adapter's manifest may carry; read defensively because the
# manifest shape belongs to the adapter and must not be able to 500 the read path.
_MANIFEST_CONTAINERS = ("manifest", "meta", "metadata", "header")
_MANIFEST_HASH_KEYS = ("last_chain_hash", "terminal_hash", "chain_hash", "chain_end_hash")
_ENTRY_MARKER = b'"entry_id"'

# Interface-literal filter vocabulary (``audit_log_dto.AuditActionLiteral``)
# translated onto the canonical ``AuditAction`` values the store and
# ``AuditLogEntry.matches`` compare against. Translation is an enum-valued
# allowlist lookup -- an unmapped string is refused, never passed through to SQL.
_ACTION_ALIASES: Mapping[str, str] = {
    "report.generated": AuditAction.GENERATE.value,
    "report.approved": AuditAction.APPROVE.value,
    "report.rejected": AuditAction.REJECT.value,
    "report.exported": AuditAction.EXPORT.value,
    "report.annotated": AuditAction.ANNOTATE.value,
    "user.created": AuditAction.USER_CREATE.value,
    "user.updated": AuditAction.USER_UPDATE.value,
    "user.deactivated": AuditAction.USER_DEACTIVATE.value,
    "permission.changed": AuditAction.PERMISSION_CHANGE.value,
    "role.changed": AuditAction.ROLE_ASSIGN.value,
    "config.updated": AuditAction.CONFIG_CHANGE.value,
    "calendar.updated": AuditAction.CALENDAR_UPDATE.value,
    "template.created": AuditAction.TEMPLATE_CREATE.value,
    "template.updated": AuditAction.TEMPLATE_UPDATE.value,
    "template.schedule_updated": AuditAction.TEMPLATE_SCHEDULE.value,
    "template.schedule_missed": AuditAction.TEMPLATE_SCHEDULE.value,
    "audit.exported": AuditAction.EXPORT.value,
    "login": AuditAction.LOGIN.value,
}

class Principal(Protocol):
    """Structural identity surface required by the governance gate."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None

@dataclass(frozen=True, slots=True)
class AuditQuery:
    """Validated filter set for a trail read or export (specification value object).

    Constructed by ``AuditQueryParams.to_query()`` and the export mapper; the
    actor field is ``actor_id`` because the store's matching predicate reads
    ``actor_id``, while the wire parameter is ``user_id``.
    """

    actor_id: str | None = None
    from_utc: datetime | None = None
    to_utc: datetime | None = None
    action: str | None = None
    resource_id: str | None = None
    cursor: str | None = None
    limit: int = DEFAULT_QUERY_LIMIT

    def __post_init__(self) -> None:
        """Normalize and validate every filter; an absent filter stays ``None``."""
        object.__setattr__(
            self,
            "actor_id",
            _optional_identifier("actor_id", self.actor_id, _MAX_ACTOR_ID_CHARS),
        )
        object.__setattr__(
            self,
            "resource_id",
            _optional_identifier("resource_id", self.resource_id, _MAX_RESOURCE_ID_CHARS),
        )
        object.__setattr__(self, "from_utc", _as_aware_utc("from_utc", self.from_utc))
        object.__setattr__(self, "to_utc", _as_aware_utc("to_utc", self.to_utc))
        if self.from_utc is not None and self.to_utc is not None:
            if self.from_utc > self.to_utc:
                raise InvalidDateRangeError(
                    "'from' must be <= 'to'", {"reason": "inverted_range"}
                )
            if (self.to_utc - self.from_utc) > _MAX_QUERY_RANGE:
                raise InvalidDateRangeError(
                    f"date range must not exceed {_MAX_QUERY_RANGE.days} days",
                    {"reason": "range_too_wide", "max_days": _MAX_QUERY_RANGE.days},
                )
        # Inclusive end-of-second bound; idempotent, so re-validating an already
        # built query (the override path) cannot drift the window.
        if self.to_utc is not None:
            object.__setattr__(self, "to_utc", normalize_to_utc(self.to_utc))
        object.__setattr__(self, "action", _canonical_actions(self.action))
        object.__setattr__(self, "cursor", _optional_cursor(self.cursor))
        object.__setattr__(self, "limit", _coerce_limit(self.limit))

    def to_export_mapping(self) -> dict[str, Any]:
        """Export filter mapping; keys stay inside the port's export allowlist."""
        collected: dict[str, Any] = {}
        for key, value in (
            ("user_id", self.actor_id),
            ("from_utc", self.from_utc),
            ("to_utc", self.to_utc),
            ("action", self.action),
            ("resource_id", self.resource_id),
        ):
            if value is not None:
                collected[key] = value
        return collected

    def query_digest(self) -> str:
        """SHA-256 over the canonical filter set: the audit-safe query identifier."""
        canonical = json.dumps(
            {
                "actor_id": self.actor_id,
                "from_utc": self.from_utc.isoformat() if self.from_utc else None,
                "to_utc": self.to_utc.isoformat() if self.to_utc else None,
                "action": self.action,
                "resource_id": self.resource_id,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return sha256(canonical.encode("utf-8")).hexdigest()

@dataclass(frozen=True, slots=True)
class SealedTrailBundle:
    """A chain-verified, self-contained trail bundle released to a regulator."""

    body: bytes
    content_type: str
    filename: str
    entry_count: int
    chain_verified: bool
    terminal_hash: str
    query_digest: str
    # Async escape hatch read by the router's 202 branch; always inert here
    # because wide ranges are orchestrated as background jobs above this port.
    queued: bool = False
    status_url: str | None = None

class QueryAuditLogUseCase:
    """Queries and sealed exports of the append-only trail; never mutates it."""

    def __init__(
        self,
        audit_repo: AuditLogRepository,
        perms: PermissionService,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Inject the audit port, the authorization authority and a test clock."""
        self._repo = audit_repo
        self._perms = perms
        self._clock = clock if clock is not None else (lambda: datetime.now(_UTC))

    def query(
        self,
        filters: AuditQuery,
        actor: Principal | None = None,
        *,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> Page[AuditLogEntry]:
        """Return one cursor page of the trail, newest first.

        ``actor`` is optional because the HTTP surface enforces the ``audit.view``
        gate in its dependency; any other caller must pass a DB-loaded principal.
        """
        self._authorize(actor)
        effective = _with_overrides(filters, cursor=cursor, limit=limit)
        page = self._repo.query(
            user_id=effective.actor_id,
            from_utc=effective.from_utc,
            to_utc=effective.to_utc,
            action=effective.action,
            resource_id=effective.resource_id,
            cursor=effective.cursor,
            limit=effective.limit,
        )
        items = list(getattr(page, "items", None) or ())
        next_cursor = getattr(page, "next_cursor", None)
        result: Page[AuditLogEntry] = Page(
            items=items,
            next_cursor=next_cursor if isinstance(next_cursor, str) else None,
            has_more=bool(getattr(page, "has_more", False)),
        )
        logger.info(
            "audit trail queried",
            extra={
                "event": "audit.query",
                "entry_count": len(items),
                "has_more": result.has_more,
                "limit": effective.limit,
            },
        )
        return result

    def export(
        self,
        filters: AuditQuery,
        actor: Principal | None = None,
        *,
        correlation_id: str | None = None,
    ) -> SealedTrailBundle:
        """Verify the window's hash chain, then release a sealed bundle of it.

        An unverified window raises before ``export_sealed`` runs, so no partial
        or suspect trail can reach a regulator.
        """
        self._authorize(actor)
        if filters.from_utc is None or filters.to_utc is None:
            # The chain walk is unbounded without both bounds (CWE-770).
            raise InvalidDateRangeError(
                "audit export requires both 'from' and 'to' bounds",
                {"reason": "export_requires_bounded_window"},
            )

        correlation = _correlation_id(correlation_id)
        if not self._repo.verify_chain(filters.from_utc, filters.to_utc):
            logger.error(
                "audit chain integrity verification failed",
                extra={
                    "event": "audit.chain_integrity_failure",
                    "correlation_id": correlation,
                    "from_utc": filters.from_utc.isoformat(),
                    "to_utc": filters.to_utc.isoformat(),
                },
            )
            raise DomainError(
                "Audit trail integrity verification failed",
                AUDIT_CHAIN_INTEGRITY_CODE,
                {"correlation_id": correlation},
            )

        content = _as_bytes(self._repo.export_sealed(filters.to_export_mapping()))
        manifest = _manifest_view(content)
        if not _chain_reported_verified(manifest):
            # A bundle self-reporting an unverified chain contradicts the
            # verification above; fail closed rather than ship it (CWE-345).
            logger.error(
                "audit export bundle reported an unverified chain",
                extra={
                    "event": "audit.chain_integrity_failure",
                    "correlation_id": correlation,
                    "entry_count": _entry_count_of(manifest, content),
                },
            )
            raise DomainError(
                "Audit trail integrity verification failed",
                AUDIT_CHAIN_INTEGRITY_CODE,
                {"correlation_id": correlation},
            )

        entry_count = _entry_count_of(manifest, content)
        terminal_hash = _terminal_hash_of(manifest, content)
        digest = sha256(content).hexdigest()

        # Written before the bundle is handed over: an export that cannot log
        # itself is an export that must not succeed (§7.3 synchronous flush).
        self._record_export(
            filters,
            actor,
            correlation,
            entry_count=entry_count,
            bundle_hash=terminal_hash,
        )

        bundle = SealedTrailBundle(
            body=content,
            content_type=_CONTENT_TYPE,
            filename=_attachment_name(filters, digest),
            entry_count=entry_count,
            chain_verified=True,
            terminal_hash=terminal_hash,
            query_digest=filters.query_digest(),
        )
        logger.info(
            "audit trail exported",
            extra={
                "event": "audit.export",
                "correlation_id": correlation,
                "entry_count": entry_count,
                "query_digest": bundle.query_digest,
            },
        )
        return bundle

    def _authorize(self, actor: Principal | None) -> None:
        """Deny without touching storage when the principal lacks the audit scope."""
        if actor is None:
            # HTTP callers are already gated by ``require_permission(audit.view)``.
            return
        if not self._perms.can(actor, AUDIT_VIEW_ACTION, AUDIT_VIEW_RESOURCE):
            logger.info(
                "audit trail access denied",
                extra={
                    "event": "audit.access_denied",
                    "actor_id": getattr(actor, "user_id", None),
                    "action": AUDIT_VIEW_ACTION,
                },
            )
            raise InsufficientPermissionError(
                "Audit trail access requires the compliance/audit scope",
                {"action": AUDIT_VIEW_ACTION, "resource": AUDIT_VIEW_RESOURCE},
            )

    def _record_export(
        self,
        filters: AuditQuery,
        actor: Principal | None,
        correlation: str,
        *,
        entry_count: int,
        bundle_hash: str,
    ) -> None:
        """Append the ``audit.exported`` row synchronously (who watched the watchers).

        Payload carries identifiers and digests only -- never entry contents.
        ``prev_hash`` is left to the adapter, which binds the live chain tip with
        ``AuditLogEntry.with_prev_hash`` immediately before the insert.
        """
        entry = AuditLogEntry(
            event_type=AuditEventType.SECURITY_EVENT,
            actor_id=_actor_id(actor),
            resource_id=AUDIT_LOGS_RESOURCE_ID,
            action=AuditAction.EXPORT,
            timestamp_utc=self._clock(),
            correlation_id=correlation,
            outcome=AuditOutcome.SUCCESS,
            payload={
                "query_digest": filters.query_digest(),
                "entry_count": entry_count,
                "bundle_hash": bundle_hash,
            },
        )
        try:
            self._repo.append(entry)
        except Exception:
            logger.error(
                "audit export self-registry write failed",
                extra={
                    "event": "audit.export_unlogged",
                    "correlation_id": correlation,
                    "query_digest": filters.query_digest(),
                },
                exc_info=True,
            )
            raise


def _optional_identifier(name: str, value: Any, max_len: int) -> str | None:
    """Return an opaque filter id, or ``None`` when absent; malformed is refused."""
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not _OPAQUE_ID_RE.fullmatch(value)
        or len(value) > max_len
    ):
        raise DomainError(
            f"{name} must match [A-Za-z0-9-_.:]{{1,{max_len}}}",
            AUDIT_QUERY_INVALID_CODE,
            {"field": name},
        )
    return value


def _as_aware_utc(name: str, value: Any) -> datetime | None:
    """Return a tz-aware UTC bound; naive input is refused, never assumed (CWE-829)."""
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise InvalidDateRangeError(
            f"{name} must be a datetime", {"reason": f"{name}_type_invalid"}
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise InvalidDateRangeError(
            "audit range bounds must be timezone-aware UTC",
            {"reason": f"{name}_naive"},
        )
    return value.astimezone(_UTC)


def _canonical_actions(value: Any) -> str | None:
    """Return the canonical ``AuditAction`` literal(s) for one value or a list.

    Resolution is an allowlist/enum lookup, never ``getattr``, and stays exact
    match -- no ``LIKE``, no regex -- so the trail cannot be wildcard-probed.
    """
    if value is None:
        return None
    if isinstance(value, AuditAction):
        return value.value
    if not isinstance(value, str) or not value.strip():
        raise DomainError(
            "action must be a canonical audit action",
            AUDIT_UNKNOWN_ACTION_CODE,
            {"field": "action"},
        )
    parts = [item.strip() for item in value.split(",") if item.strip()]
    if not parts:
        raise DomainError(
            "action must be a canonical audit action",
            AUDIT_UNKNOWN_ACTION_CODE,
            {"field": "action"},
        )
    canonical: list[str] = []
    for part in parts:
        try:
            canonical.append(AuditAction(part).value)
            continue
        except ValueError:
            pass
        alias = _ACTION_ALIASES.get(part) if _EVENT_TOKEN_RE.fullmatch(part) else None
        if alias is None:
            raise DomainError(
                f"unknown audit action: {part!r}",
                AUDIT_UNKNOWN_ACTION_CODE,
                {"field": "action"},
            )
        canonical.append(alias)
    return ",".join(canonical)


def _optional_cursor(value: Any) -> str | None:
    """Shape-check the opaque cursor; its HMAC is verified where it is decoded."""
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _MAX_CURSOR_CHARS
        or _UNSAFE_CHARS_RE.search(value)
    ):
        raise DomainError("cursor is malformed", AUDIT_CURSOR_INVALID_CODE)
    return value


def _coerce_limit(value: Any) -> int:
    """Clamp a page size into ``[1, 200]``; a bogus value becomes the default."""
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(value)
        except (TypeError, ValueError):
            return DEFAULT_QUERY_LIMIT
    return clamp_query_limit(value)


def _with_overrides(
    filters: AuditQuery, *, cursor: str | None, limit: int | None
) -> AuditQuery:
    """Apply keyword overrides for callers that do not bake them into the query."""
    if cursor is None and limit is None:
        return filters
    return AuditQuery(
        actor_id=filters.actor_id,
        from_utc=filters.from_utc,
        to_utc=filters.to_utc,
        action=filters.action,
        resource_id=filters.resource_id,
        cursor=filters.cursor if cursor is None else cursor,
        limit=filters.limit if limit is None else limit,
    )


def _actor_id(actor: Principal | None) -> str:
    """Attributable actor for the export row; automated callers use the sentinel."""
    candidate = getattr(actor, "user_id", None)
    if (
        isinstance(candidate, str)
        and len(candidate) <= _MAX_ACTOR_ID_CHARS
        and _OPAQUE_ID_RE.fullmatch(candidate)
    ):
        return candidate
    return _AUTOMATED_ACTOR_ID


def _correlation_id(value: Any) -> str:
    """Return a log-safe correlation id, generating one when the caller has none."""
    if (
        isinstance(value, str)
        and value
        and len(value) <= _MAX_CORRELATION_ID_CHARS
        and _OPAQUE_ID_RE.fullmatch(value)
    ):
        return value
    return uuid.uuid4().hex


def _as_bytes(content: Any) -> bytes:
    """Coerce an adapter bundle payload to bytes."""
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8")
    if isinstance(content, (bytearray, memoryview)):
        return bytes(content)
    return b""


def _manifest_view(content: bytes) -> Mapping[str, Any]:
    """Parse a bundle's manifest view; unparsable content yields an empty view."""
    if not content:
        return {}
    try:
        parsed = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}
    if not isinstance(parsed, Mapping):
        return {}
    for container in _MANIFEST_CONTAINERS:
        nested = parsed.get(container)
        if isinstance(nested, Mapping):
            return nested
    return parsed


def _chain_reported_verified(manifest: Mapping[str, Any]) -> bool:
    """Whether the adapter's manifest asserts a verified chain; absent asserts nothing."""
    flag = manifest.get("chain_verified")
    if isinstance(flag, bool):
        return flag
    status = manifest.get("chain_status")
    if isinstance(status, str):
        return status.strip().upper() in _VERIFIED_CHAIN_STATUSES
    return True


def _entry_count_of(manifest: Mapping[str, Any], content: bytes) -> int:
    """Best-effort entry count: manifest value, then a structural entry marker count."""
    declared = manifest.get("entry_count")
    if isinstance(declared, int) and not isinstance(declared, bool) and declared >= 0:
        return declared
    entries = manifest.get("entries")
    if isinstance(entries, (list, tuple)):
        return len(entries)
    return max(content.count(_ENTRY_MARKER), 0)


def _terminal_hash_of(manifest: Mapping[str, Any], content: bytes) -> str:
    """Chain anchor of the exported subset; falls back to the bundle's own digest."""
    for name in _MANIFEST_HASH_KEYS:
        value = manifest.get(name)
        if isinstance(value, str) and _SHA256_HEX_RE.fullmatch(value):
            return value
    return sha256(content).hexdigest()


def _attachment_name(filters: AuditQuery, digest: str) -> str:
    """Server-generated download name matching the interface filename grammar."""
    stem = digest[:8]
    if filters.from_utc is not None and filters.to_utc is not None:
        return (
            f"audit-trail-{filters.from_utc:%Y%m%d}-"
            f"{filters.to_utc:%Y%m%d}-{stem}.json"
        )
    return f"audit-trail-{stem}.json"
