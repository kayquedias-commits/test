"""Immutable audit record for the Audit & Compliance bounded context.

This type is *construction-only*: it exposes no update or delete semantics, and
the append-only guarantee is enforced in three independent layers --

1. here, ``frozen=True`` makes any in-memory mutation raise
   ``dataclasses.FrozenInstanceError``;
2. ``app/application/ports/audit_log_repository.py`` publishes only ``append``
   and ``query`` -- there is no ``update``/``delete`` on the port at all;
3. migration ``0001`` issues ``REVOKE UPDATE, DELETE ON audit_logs``, so even a
   compromised service account cannot rewrite history.

Each entry digests its own payload and its predecessor's digest
(``payload_hash``/``chain_hash``), turning the append-only table into a
tamper-evident ledger for the sealed-trail export Compliance officers request
(SOX access logging, GDPR accountability, 7+ year retention). Tamper-*proofness*
still rests on the DB-level ``REVOKE`` and WORM storage, not on the unkeyed
SHA-256 chain alone.

This module is a leaf of the domain: it depends on the standard library and the
domain error taxonomy only, so the audit context stays decoupled from the
report, user and configuration contexts. ``AuditAction``/``AuditOutcome`` are
declared here and consumed outward as the ``GET /api/v1/audit-logs`` filter
vocabulary; ``AuditEventType`` mirrors the published-language names in
``app/domain/events.py`` without importing that module (no import cycle).

Payload contract: producers pass identifiers only (``report_id``, ``user_id``,
``template_id``, hash digests). Raw financial figures, PII and credential
material must never be placed in ``payload`` -- floats are rejected outright by
``_canonical`` so a monetary value cannot slip in unnoticed.
"""

from __future__ import annotations

import base64
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum
from hashlib import sha256
from types import MappingProxyType
from typing import Any

from app.domain.errors import DomainError

__all__ = [
    "AUDIT_PAYLOAD_MAX_BYTES",
    "AuditAction",
    "AuditEventType",
    "AuditLogEntry",
    "AuditOutcome",
    "GENESIS_HASH",
]

GENESIS_HASH = "0" * 64

# Bounds write amplification on a table written on every request, and mirrors the
# persistence-side CHECK on octet_length(payload::text).
AUDIT_PAYLOAD_MAX_BYTES = 8192

_MAX_ACTOR_ID_CHARS = 128
_MAX_RESOURCE_ID_CHARS = 256
_MAX_CORRELATION_ID_CHARS = 128
_MAX_REQUEST_ID_CHARS = 128
_MAX_JURISDICTION_CHARS = 10
_CANONICAL_MAX_DEPTH = 32

# correlation_id/request_id originate from the client-controllable X-Request-ID, so
# the character class excludes control characters and whitespace (log/SIEM record
# injection). Per-field length is bounded separately by max_len, which differs
# between columns.
_OPAQUE_ID_RE = re.compile(r"[A-Za-z0-9\-_.]+")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

class AuditAction(str, Enum):
    """Canonical action vocabulary; values are the ``?action=`` filter literals."""

    GENERATE = "GENERATE"
    VIEW = "VIEW"
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    ANNOTATE = "ANNOTATE"
    EXPORT = "EXPORT"
    ARCHIVE = "ARCHIVE"
    LOGIN = "LOGIN"
    LOGOUT = "LOGOUT"
    TOKEN_ISSUE = "TOKEN_ISSUE"
    MFA_STEP_UP = "MFA_STEP_UP"
    USER_CREATE = "USER_CREATE"
    USER_UPDATE = "USER_UPDATE"
    USER_DEACTIVATE = "USER_DEACTIVATE"
    ROLE_ASSIGN = "ROLE_ASSIGN"
    PERMISSION_CHANGE = "PERMISSION_CHANGE"
    DATA_RESTRICTION_CHANGE = "DATA_RESTRICTION_CHANGE"
    CONFIG_CHANGE = "CONFIG_CHANGE"
    TEMPLATE_CREATE = "TEMPLATE_CREATE"
    TEMPLATE_UPDATE = "TEMPLATE_UPDATE"
    TEMPLATE_SCHEDULE = "TEMPLATE_SCHEDULE"
    CALENDAR_UPDATE = "CALENDAR_UPDATE"
    DATA_SOURCE_UPDATE = "DATA_SOURCE_UPDATE"
    # An audit record failed to reach the immutable store: itself a compliance event.
    OUTBOX_DEAD_LETTER = "OUTBOX_DEAD_LETTER"

class AuditOutcome(str, Enum):
    """Terminal state of the audited attempt."""

    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    QUEUED = "QUEUED"

class AuditEventType(str, Enum):
    """Domain-event vocabulary consumed by the audit context (published language)."""

    REPORT_GENERATED = "ReportGenerated"
    REPORT_APPROVED = "ReportApproved"
    REPORT_REJECTED = "ReportRejected"
    REPORT_EXPORTED = "ReportExported"
    PERMISSION_CHANGED = "PermissionChanged"
    ROLE_CHANGED = "RoleChanged"
    CALENDAR_UPDATED = "CalendarUpdated"
    TEMPLATE_SCHEDULE_MISSED_RUN = "TemplateScheduleMissedRun"
    SECURITY_EVENT = "SecurityEvent"

# Drives the synchronous outbox flush mandated by section 7.3: these rows must be
# durable before the HTTP response returns, so a revoked role can never appear
# active during the batched-flush window.
_SECURITY_SENSITIVE_ACTIONS: frozenset[AuditAction] = frozenset(
    {
        AuditAction.LOGIN,
        AuditAction.LOGOUT,
        AuditAction.TOKEN_ISSUE,
        AuditAction.MFA_STEP_UP,
        AuditAction.ROLE_ASSIGN,
        AuditAction.PERMISSION_CHANGE,
        AuditAction.DATA_RESTRICTION_CHANGE,
        AuditAction.USER_DEACTIVATE,
        AuditAction.DATA_SOURCE_UPDATE,
    }
)

# Privileged operations that additionally require MFA step-up (section 5.2). Tests
# assert this set is a subset of the security-sensitive set above: a mismatch would
# let a privileged write skip either the step-up challenge or the synchronous flush.
_MFA_REQUIRED_ACTIONS: frozenset[AuditAction] = frozenset(
    {
        AuditAction.ROLE_ASSIGN,
        AuditAction.PERMISSION_CHANGE,
        AuditAction.DATA_RESTRICTION_CHANGE,
        AuditAction.USER_DEACTIVATE,
        AuditAction.DATA_SOURCE_UPDATE,
    }
)

def _canonical(value: Any, _depth: int = 0) -> Any:
    """Convert one value to its JSON-safe canonical form for hashing.

    ``Decimal`` becomes ``str`` so monetary text survives without ever being digested
    as a binary float, and ``float`` is refused outright: financial figures must not
    reach a 7-year audit payload. Anything unlisted raises.
    """
    if _depth > _CANONICAL_MAX_DEPTH:
        raise DomainError("audit payload nesting too deep", "AUDIT_PAYLOAD_INVALID")
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        return _as_utc(value).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return _canonical(value.value, _depth + 1)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise DomainError(
                    "audit payload keys must be strings", "AUDIT_PAYLOAD_INVALID"
                )
            out[key] = _canonical(item, _depth + 1)
        return out
    if isinstance(value, Sequence):
        return [_canonical(item, _depth + 1) for item in value]
    raise DomainError(
        f"unsupported audit payload type: {type(value).__name__}", "AUDIT_PAYLOAD_INVALID"
    )

def _canonical_json(value: Any) -> bytes:
    """Deterministic UTF-8 JSON for hashing/size checks (determinism module contract).

    Sorted keys, no whitespace and ``ensure_ascii=False`` are load-bearing: the audit
    chain digests these bytes, so they must agree byte-for-byte with
    ``app/generation/determinism.py``'s canonical serialization.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_canonical,
    ).encode("utf-8")

def _as_utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware; naive input is refused, never assumed or localized."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise DomainError(
            "audit timestamp must be timezone-aware", "AUDIT_TIMESTAMP_NAIVE"
        )
    return value.astimezone(timezone.utc)

def _required_text(value: Any, name: str, *, max_len: int, code: str) -> str:
    """Validate a mandatory opaque identifier: str, single-line, non-blank, capped."""
    if (
        not isinstance(value, str)
        or not _OPAQUE_ID_RE.fullmatch(value)
        or len(value) > max_len
    ):
        raise DomainError(
            f"{name} must match [A-Za-z0-9-_.]{{1,{max_len}}}", code
        )
    return value

def _optional_text(value: Any, name: str, *, max_len: int, code: str) -> str | None:
    """Validate an optional opaque identifier; absent stays ``None``."""
    if value is None:
        return None
    return _required_text(value, name, max_len=max_len, code=code)

def _coerce_enum(value: Any, enum_cls: type[Enum], *, member: str, code: str) -> Any:
    """Resolve a value to ``enum_cls`` by lookup, rejecting unknown vocabulary.

    A lookup (never ``getattr``) is what stops an unknown or attacker-supplied string
    from being accepted as a valid audit action.
    """
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except ValueError as exc:
        raise DomainError(f"unknown audit {member}: {value!r}", code) from exc

def _fit_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Cap the canonical payload at ``AUDIT_PAYLOAD_MAX_BYTES`` without raising.

    The limit is measured on the serialized bytes, never on ``len(payload)``, so the
    stored row always satisfies the DB size check. Keys are dropped in reverse sorted
    order -- the same sequence in every process -- and the two flags record that
    material was withheld. Auditing must never fail the business action (CWE-778).
    """
    size = len(_canonical_json(payload))
    if size <= AUDIT_PAYLOAD_MAX_BYTES:
        return payload

    flags: dict[str, Any] = {"payload_truncated": True, "original_byte_count": size}
    kept = dict(sorted(payload.items()))
    for key in sorted(kept, reverse=True):
        if key in flags:
            continue
        kept.pop(key)
        if len(_canonical_json({**kept, **flags})) <= AUDIT_PAYLOAD_MAX_BYTES:
            return {**kept, **flags}
    return dict(flags)

@dataclass(frozen=True, slots=True, kw_only=True)
class AuditLogEntry:
    """One append-only audit record; construction-only, never an aggregate root.

    Entries are produced by the outbox worker and the synchronous security-flush
    path, and are rehydrated from the database through this same constructor, so
    ``prev_hash``/``entry_id`` are the only externally-supplied integrity inputs.

    Invariants fixed by ``__post_init__``: UTC-aware timestamp, non-empty
    ``actor_id``/``resource_id``/``correlation_id``, enum members resolved by lookup,
    ``prev_hash`` either ``None`` (genesis only) or a SHA-256 hex digest, and a
    canonical payload wrapped in ``MappingProxyType`` so a producer's lingering dict
    reference cannot retroactively alter a recorded event.

    Producers must pass a mapping of JSON-safe primitives; the proxy freezes the top
    level only, and the repository port restates that producer contract.
    """

    event_type: AuditEventType | str
    actor_id: str
    resource_id: str
    action: AuditAction | str
    timestamp_utc: datetime
    correlation_id: str
    outcome: AuditOutcome | str
    payload: Mapping[str, Any] | None = None
    prev_hash: str | None = None
    entry_id: str | None = None
    jurisdiction: str | None = None
    request_id: str | None = None
    payload_hash: str = field(init=False, compare=False)
    chain_hash: str = field(init=False, compare=False)

    def __post_init__(self) -> None:
        """Normalize inputs, enforce invariants and compute the derived digests once."""
        # Derived/normalized writes stay confined to this method: there is no
        # __setattr__ escape hatch and no other object.__setattr__ call site.
        if self.entry_id is None:
            object.__setattr__(self, "entry_id", str(uuid.uuid4()))
        else:
            try:
                canonical_id = str(uuid.UUID(str(self.entry_id)))
            except ValueError as exc:
                raise DomainError(
                    "entry_id must be a valid UUID", "AUDIT_ENTRY_ID_INVALID"
                ) from exc
            object.__setattr__(self, "entry_id", canonical_id)

        object.__setattr__(
            self,
            "event_type",
            _coerce_enum(self.event_type, AuditEventType, member="event_type", code="AUDIT_UNKNOWN_EVENT_TYPE"),
        )
        object.__setattr__(
            self,
            "action",
            _coerce_enum(self.action, AuditAction, member="action", code="AUDIT_UNKNOWN_ACTION"),
        )
        object.__setattr__(
            self,
            "outcome",
            _coerce_enum(self.outcome, AuditOutcome, member="outcome", code="AUDIT_UNKNOWN_OUTCOME"),
        )

        object.__setattr__(self, "timestamp_utc", _as_utc(self.timestamp_utc))

        # 'system' and 'scheduler' are legitimate literal sentinels: every row must be
        # attributable, and automated actors use these exact identifiers.
        object.__setattr__(
            self,
            "actor_id",
            _required_text(
                self.actor_id, "actor_id", max_len=_MAX_ACTOR_ID_CHARS, code="AUDIT_ACTOR_INVALID"
            ),
        )
        object.__setattr__(
            self,
            "resource_id",
            _required_text(
                self.resource_id,
                "resource_id",
                max_len=_MAX_RESOURCE_ID_CHARS,
                code="AUDIT_RESOURCE_INVALID",
            ),
        )
        object.__setattr__(
            self,
            "correlation_id",
            _required_text(
                self.correlation_id,
                "correlation_id",
                max_len=_MAX_CORRELATION_ID_CHARS,
                code="AUDIT_CORRELATION_INVALID",
            ),
        )
        object.__setattr__(
            self,
            "request_id",
            _optional_text(
                self.request_id,
                "request_id",
                max_len=_MAX_REQUEST_ID_CHARS,
                code="AUDIT_REQUEST_ID_INVALID",
            ),
        )
        object.__setattr__(
            self,
            "jurisdiction",
            _optional_text(
                self.jurisdiction,
                "jurisdiction",
                max_len=_MAX_JURISDICTION_CHARS,
                code="AUDIT_JURISDICTION_INVALID",
            ),
        )

        # None is valid only for the very first row, where the chain anchors on GENESIS.
        # The repository MUST pass the real predecessor hash for every later entry,
        # otherwise an omitted value would silently anchor on GENESIS (CWE-1188).
        if self.prev_hash is not None and not _SHA256_HEX_RE.fullmatch(self.prev_hash):
            raise DomainError("prev_hash must be a SHA-256 hex digest", "AUDIT_PREV_HASH_MALFORMED")

        if self.payload is None:
            payload_dict: dict[str, Any] = {}
        elif isinstance(self.payload, Mapping):
            payload_dict = {
                key: _canonical(item)
                for key, item in sorted(
                    self.payload.items(), key=lambda pair: str(pair[0])
                )
            }
        else:
            raise DomainError("payload must be a mapping", "AUDIT_PAYLOAD_INVALID")
        object.__setattr__(
            self, "payload", MappingProxyType(_fit_payload(payload_dict))
        )

        payload_digest = sha256(_canonical_json(self.payload)).hexdigest()
        object.__setattr__(self, "payload_hash", payload_digest)

        # Microsecond ISO-8601 with a fixed +00:00 offset. The '|' delimiter is
        # collision-free because every component is fixed-width hex or ISO-8601,
        # never an arbitrary string.
        timestamp_iso = self.timestamp_utc.isoformat()
        object.__setattr__(
            self,
            "chain_hash",
            sha256(
                f"{self.prev_hash or GENESIS_HASH}|{payload_digest}|{timestamp_iso}".encode(
                    "utf-8"
                )
            ).hexdigest(),
        )

    def __hash__(self) -> int:
        return hash(self.entry_id)

    def __repr__(self) -> str:
        # Payload contents are replaced by their byte size: no key or value of a
        # possibly sensitive payload may reach a log line or traceback.
        return (
            f"AuditLogEntry(entry_id={self.entry_id!r}, "
            f"event_type={self.event_type.value!r}, action={self.action.value!r}, "
            f"actor_id={self.actor_id!r}, resource_id={self.resource_id!r}, "
            f"timestamp_utc={self.timestamp_utc.isoformat()!r}, "
            f"outcome={self.outcome.value!r}, "
            f"payload=<redacted: {len(_canonical_json(self.payload))} bytes>)"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def compute_payload_hash(self) -> str:
        """Recompute the SHA-256 digest over the canonical payload (equals stored hash)."""
        return sha256(_canonical_json(self.payload)).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Exact persistence row and sealed-export shape for this entry.

        JSON-safe: timestamps are ISO-8601 UTC with ``Z``, enums serialize by
        ``.value``, and the payload is a plain dict of canonical primitives. Output
        includes the payload and is for persistence/sealed-export only -- never pass
        it to a logger at INFO or DEBUG (CWE-200).
        """
        return {
            "entry_id": self.entry_id,
            "event_type": self.event_type.value,
            "actor_id": self.actor_id,
            "resource_id": self.resource_id,
            "action": self.action.value,
            "timestamp_utc": self.timestamp_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "correlation_id": self.correlation_id,
            "outcome": self.outcome.value,
            "payload": json.loads(_canonical_json(self.payload)),
            "jurisdiction": self.jurisdiction,
            "request_id": self.request_id,
            "payload_hash": self.payload_hash,
            "chain_hash": self.chain_hash,
            "prev_hash": self.prev_hash,
        }

    def is_security_sensitive(self) -> bool:
        """Whether the row must be flushed to the audit store synchronously (section 7.3)."""
        return self.action in _SECURITY_SENSITIVE_ACTIONS

    def with_prev_hash(self, prev_hash: str | None) -> "AuditLogEntry":
        """Return a new entry linked to ``prev_hash``; never mutates this one.

        The worker binds each row to its predecessor immediately before append.
        Identity is preserved via ``entry_id`` and ``chain_hash`` is recomputed from
        the new linkage by ``__post_init__``, so a buggy worker cannot corrupt the
        chain segment it is holding.
        """
        return AuditLogEntry(
            event_type=self.event_type,
            actor_id=self.actor_id,
            resource_id=self.resource_id,
            action=self.action,
            timestamp_utc=self.timestamp_utc,
            correlation_id=self.correlation_id,
            outcome=self.outcome,
            payload=self.payload,
            prev_hash=prev_hash,
            entry_id=self.entry_id,
            jurisdiction=self.jurisdiction,
            request_id=self.request_id,
        )

    def matches(self, query: Any) -> bool:
        """Whether this entry satisfies an ``AuditQuery``; DB-parity in-memory filter.

        Duck-typed so the domain never imports the application-layer query object.
        Absent (``None``) filters do not constrain. ``action``/``event_type`` accept a
        single value or a comma-separated list, mirroring the API filter parameter.
        This is a predicate only: authorization for audit-log reads is decided at the
        API/repository boundary and must never be inferred from here.
        """
        actor_id = getattr(query, "actor_id", None)
        if actor_id is not None and self.actor_id != str(actor_id):
            return False

        resource_id = getattr(query, "resource_id", None)
        if resource_id is not None and self.resource_id != str(resource_id):
            return False

        correlation_id = getattr(query, "correlation_id", None)
        if correlation_id is not None and self.correlation_id != str(correlation_id):
            return False

        jurisdiction = getattr(query, "jurisdiction", None)
        if jurisdiction is not None and self.jurisdiction != str(jurisdiction):
            return False

        for name, actual in (("action", self.action), ("event_type", self.event_type)):
            wanted = getattr(query, name, None)
            if wanted is None:
                continue
            wanted_values = {
                item.strip()
                for item in str(
                    wanted.value if isinstance(wanted, Enum) else wanted
                ).split(",")
                if item.strip()
            }
            if actual.value not in wanted_values:
                return False

        from_utc = getattr(query, "from_utc", None)
        if from_utc is not None and self.timestamp_utc < _as_utc(from_utc):
            return False

        to_utc = getattr(query, "to_utc", None)
        if to_utc is not None and self.timestamp_utc > _as_utc(to_utc):
            return False

        return True
