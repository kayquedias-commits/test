"""SQL adapter implementing the ``ReportArtifactRepository`` port for ``report_artifacts``.

Infrastructure layer only: ``ReportArtifactORM``/``ReportORM`` never cross a public
method signature, return type or error payload — every read is projected onto
explicit columns and rebuilt into the port's record dataclass by ``_to_record``, and
every write is an enumerated column mapping (no ``**vars()`` spread).

Immutability by construction: ``append`` is the only method that writes content
columns and there is deliberately no update/patch/overwrite counterpart — the one
removal path, ``delete_expired``, exists because regulation mandates disposal, is
re-validated inside the caller's transaction, and is audit-logged upstream.

Transaction discipline: the caller owns commit/rollback; this adapter only
``flush()``es. Query discipline: zero ``text()`` and zero string-built SQL, every
predicate binds a parameter, and the RLS predicate is mandatory and fail-closed on
every user-facing read. HTTP/token concerns are Module C/D's, not this module's.

``report_artifacts`` stores an object-store *reference* (``content_ref``), never
file bytes, so ``payload_for`` streams through an injected payload reader instead
of materialising a bytea column.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import inspect
import json
import logging
import re
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Generic, TypeVar

from sqlalchemy import delete, false, insert, select, tuple_
from sqlalchemy.orm import Session

from app.application.ports.repositories import (
    NewReportArtifact,
    ReportArtifactRecord,
    ReportArtifactRepository,
    RlsScope,
)
from app.infrastructure.db.models import ReportArtifactORM, ReportORM

__all__ = [
    "ArtifactPage",
    "MAX_ARTIFACT_BYTES",
    "PAYLOAD_CHUNK_BYTES",
    "SqlReportArtifactRepository",
]

T = TypeVar("T")

# Safe fallback for the storage-tier size cap; the configured value
# (config-as-data) is injected through the constructor so this literal is only
# what applies when a deployment supplies nothing.
MAX_ARTIFACT_BYTES: Final[int] = 67_108_864

# Chunk width for streamed payload reads: bounded so a single export stays well
# inside the §7.3 per-worker 512 MB memory cap.
PAYLOAD_CHUNK_BYTES: Final[int] = 1_048_576

# Same clamp the API boundary applies; re-applied here so a buggy caller cannot
# turn a listing into an unbounded scan.
MAX_PAGE_SIZE: Final[int] = 200

# Retention sweeps are batched by the job, not unbounded.
DEFAULT_RETENTION_SCAN_LIMIT: Final[int] = 500
_MAX_RETENTION_SCAN_LIMIT: Final[int] = 2_000

_INVALID_CURSOR: Final[str] = "invalid_cursor"
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{64}\Z")
_CORRELATION_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_.\-]{1,64}\Z")

# ORM CHECK-constraint allowlists — allowlists, never blocklists (§5.3).
_FORMATS: Final[frozenset[str]] = frozenset({"pdf", "csv", "xlsx"})
_MIME_TYPES: Final[frozenset[str]] = frozenset(
    {
        "application/pdf",
        "text/csv",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }
)

# §2.5: sealed lifecycle positions. A sealed report's artifact is the regulated
# record, so its horizon is a floor that no caller may shorten.
_SEALED_STATES: Final[frozenset[str]] = frozenset({"approved", "archived"})

# SoD: scopes permitted to trigger regulatory disposal (checked upstream too).
_DISPOSAL_SCOPES: Final[frozenset[str]] = frozenset({"admin", "compliance_audit"})

_FILENAME_MAX_BYTES: Final[int] = 255

_LOGGER = logging.getLogger(__name__)

# Attribute spellings tolerated on the port's dataclasses, which are authored in
# the application layer and may name a concept either way.
_ATTR_SOURCES: Final[Mapping[str, tuple[str, ...]]] = {
    "artifact_id": ("artifact_id", "id"),
    "report_id": ("report_id",),
    "version_no": ("version_no",),
    "format": ("format", "export_format"),
    "mime_type": ("mime_type",),
    "filename": ("filename",),
    "byte_size": ("byte_size", "size_bytes"),
    "integrity_sha256": ("integrity_sha256", "integrity_hash"),
    "content_ref": ("content_ref", "storage_uri", "payload_ref"),
    "payload": ("payload", "content", "bytes_"),
    "generated_by_user_id": ("generated_by_user_id", "generated_by"),
    "generated_at_utc": ("generated_at_utc", "generated_at", "created_at"),
    "retention_expires_at": ("retention_expires_at",),
    "correlation_id": ("correlation_id",),
    "entity_ids": (
        "authorized_entity_ids",
        "entity_ids",
        "authorized_account_ids",
        "account_ids",
    ),
    "jurisdiction": ("jurisdiction",),
}

class ArtifactDomainError(Exception):
    """Business-rule violation raised by this adapter, mapped to 4xx upstream.

    ``code`` is the RFC 7807 machine token and ``context`` is restricted to
    identifiers and field names — never payload bytes or financial figures.
    """

    code: Final[str] = "ARTIFACT_VIOLATION"

    def __init__(
        self,
        message: str,
        code: str | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.code
        self.context: dict[str, Any] = dict(context or {})

class ArtifactValidationError(ArtifactDomainError):
    """A stored-content invariant failed before or at insert time."""

    code: Final[str] = "ARTIFACT_INVALID"

class RetentionPolicyError(ArtifactDomainError):
    """Disposal was requested for an artifact whose retention still applies."""

    code: Final[str] = "ARTIFACT_RETENTION_GUARD"

class ArtifactScopeError(ArtifactDomainError):
    """A required authorization scope was absent, malformed or insufficient."""

    code: Final[str] = "ARTIFACT_SCOPE_REQUIRED"

class ArtifactPayloadError(ArtifactDomainError):
    """Payload bytes could not be produced, or failed their stored integrity hash."""

    code: Final[str] = "ARTIFACT_PAYLOAD_UNAVAILABLE"

@dataclass(frozen=True)
class ArtifactPage(Generic[T]):
    """One keyset page of records (mirrors the interface-layer page shape).

    Declared here rather than imported from ``app.interface.pagination`` so the
    persistence adapter never depends outward on the HTTP adapter layer.
    """

    items: Sequence[T]
    next_cursor: str | None = None
    has_more: bool = False

def _declared_kwargs(cls: type, values: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only constructor parameters ``cls`` declares, dropping unset optionals.

    The port owns its record invariants; the adapter supplies what it holds and
    lets each dataclass keep its own defaults instead of duplicating signatures.
    """
    params = inspect.signature(cls).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(values)
    return {
        name: value
        for name, value in values.items()
        if name in params and value is not None
    }

def _attr(source: Any, key: str, default: Any = None) -> Any:
    """Read one tolerated attribute spelling (or mapping key) from ``source``."""
    if source is None:
        return default
    names = _ATTR_SOURCES.get(key, (key,))
    for name in names:
        value = getattr(source, name, None)
        if value is not None:
            return value
    if isinstance(source, Mapping):
        for name in names:
            if source.get(name) is not None:
                return source[name]
    return default

def _utc(value: dt.datetime) -> dt.datetime:
    """Return ``value`` UTC-aware; naive DB reads are already UTC by storage rule."""
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)

def _parse_uuid(value: Any) -> uuid.UUID | None:
    """Parse an identifier, or None when it is not a UUID at all."""
    if isinstance(value, uuid.UUID):
        return value
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return None

def _as_int(value: Any) -> int | None:
    """Coerce a numeric token to int, or None when it is not one."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

def _as_datetime(value: Any) -> dt.datetime | None:
    """Coerce a token to a UTC-aware datetime, or None when it is not one."""
    if isinstance(value, dt.datetime):
        return _utc(value)
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return _utc(parsed)

def _encode_cursor(created_at_utc: dt.datetime, artifact_id: uuid.UUID) -> str:
    """Opaque keyset token over the exact ``(created_at_utc, artifact_id)`` pair."""
    raw = json.dumps([_utc(created_at_utc).isoformat(), str(artifact_id)])
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")

def _decode_cursor(cursor: str) -> tuple[dt.datetime, uuid.UUID]:
    """Decode a keyset token; every failure mode is one indistinguishable 400."""
    created_at: dt.datetime | None = None
    artifact_id: uuid.UUID | None = None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        pair = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        created_at = _as_datetime(pair[0])
        artifact_id = _parse_uuid(pair[1])
    except (ValueError, TypeError, IndexError, AttributeError):
        pass
    if created_at is None or artifact_id is None:
        raise ArtifactValidationError(
            "cursor is not valid.", _INVALID_CURSOR, {"field": "cursor"}
        ) from None
    return created_at, artifact_id

def _filename_is_safe(value: str) -> bool:
    """Display-metadata sanity only: no traversal, separators, NUL or control chars."""
    if not value or len(value.encode("utf-8")) > _FILENAME_MAX_BYTES:
        return False
    if "/" in value or "\\" in value or ".." in value:
        return False
    return not any(ord(char) < 32 or ord(char) == 127 for char in value)

class SqlReportArtifactRepository(ReportArtifactRepository):
    """Persistence adapter for exported report artifacts (append-only + retention).

    ``write_session`` is the primary and the only session any mutation uses;
    ``read_session`` is expected to come from ``Database.replica()``, which already
    falls back to the primary when the replica is unreachable or lags past
    ``REPLICA_LAG_THRESHOLD_MS`` — that routing is not re-implemented here.

    ``payload_reader`` is the object-store port (``key`` plus the hard size guard,
    yielding chunks) resolved by the composition root; the table holds only the
    ``content_ref`` key, so without a reader the metadata paths still work and
    ``payload_for`` fails closed rather than inventing bytes.
    """

    def __init__(
        self,
        write_session: Session,
        read_session: Session | None = None,
        payload_reader: Callable[[str, int], Iterable[bytes]] | None = None,
        max_artifact_bytes: int = MAX_ARTIFACT_BYTES,
    ) -> None:
        self._write = write_session
        self._read = read_session if read_session is not None else write_session
        self._payload_reader = payload_reader
        self._max_bytes = int(max_artifact_bytes) or MAX_ARTIFACT_BYTES

    # -- writes -------------------------------------------------------------

    def append(self, record: NewReportArtifact) -> ReportArtifactRecord:
        """Insert one export record and return it with its server-generated id.

        The content columns are write-once: re-exporting an immutable version
        appends a new row (``latest_for_version`` then short-circuits the rerun),
        it never rewrites an existing one. No commit is issued — the caller's
        transaction also carries the audit-outbox row.
        """
        values = self._validate_for_append(record)
        report_db_id = self._resolve_report_db_id(
            self._write, _attr(record, "report_id"), _attr(record, "version_no")
        )
        if report_db_id is None:
            raise ArtifactValidationError(
                "artifact references a report version that does not exist.",
                None,
                {"field": "report_id"},
            )

        artifact_id = _parse_uuid(_attr(record, "artifact_id")) or uuid.uuid4()
        self._write.execute(
            insert(ReportArtifactORM).values(
                artifact_id=artifact_id,
                report_db_id=report_db_id,
                format=values["format"],
                content_ref=values["content_ref"],
                integrity_hash=values["integrity_sha256"],
                size_bytes=values["byte_size"],
                retention_expires_at=values["retention_expires_at"],
            )
        )
        self._write.flush()

        statement = select(*self._readable_columns()).join(
            ReportArtifactORM, ReportArtifactORM.report_db_id == ReportORM.id
        ).where(ReportArtifactORM.artifact_id == artifact_id)
        row = self._write.execute(statement).first()
        if row is None:
            raise ArtifactDomainError(
                "artifact insert did not persist.",
                "ARTIFACT_NOT_PERSISTED",
                {"artifact_id": str(artifact_id)},
            )
        return self._to_record(row, extra=record)

    def delete_expired(
        self,
        artifact_ids: Sequence[str],
        actor_id: str | None = None,
        caller_scopes: frozenset[str] | None = None,
        now_utc: dt.datetime | None = None,
    ) -> int:
        """Delete exactly the given artifacts, but only if every one is disposable.

        Guards run on locked rows inside the caller's transaction, so a concurrent
        approval cannot slip between check and delete (TOCTOU): a named actor is
        mandatory; scopes, when supplied, must intersect the disposal scopes; and
        any artifact whose ``retention_expires_at`` is still in the future aborts
        the whole batch with ``RetentionPolicyError`` and zero rows deleted, so the
        caller's transaction rolls back with the audit outbox intact. Ids that no
        longer exist are skipped, which keeps a retried disposal idempotent. Audit
        logging stays with the caller; this adapter writes no audit rows.
        """
        if actor_id is None or not str(actor_id).strip():
            raise ArtifactScopeError(
                "a named actor is required to dispose of artifacts.",
                None,
                {"field": "actor_id"},
            )
        if caller_scopes is not None and not (frozenset(caller_scopes) & _DISPOSAL_SCOPES):
            raise ArtifactScopeError(
                "caller is not permitted to dispose of artifacts.",
                "ARTIFACT_DISPOSAL_FORBIDDEN",
                {"field": "caller_scopes"},
            )

        ids = list({parsed for parsed in (_parse_uuid(v) for v in artifact_ids) if parsed})
        if not ids:
            return 0

        now = _utc(now_utc) if now_utc is not None else dt.datetime.now(dt.timezone.utc)
        check = (
            select(
                ReportArtifactORM.artifact_id,
                ReportArtifactORM.retention_expires_at,
                ReportORM.lifecycle_state,
            )
            .join(ReportORM, ReportORM.id == ReportArtifactORM.report_db_id)
            .where(ReportArtifactORM.artifact_id.in_(ids))
            .with_for_update()
        )
        rows = list(self._write.execute(check))

        for row in rows:
            sealed = str(row.lifecycle_state).lower() in _SEALED_STATES
            # The horizon is frozen per row at write time (approved ⇒ sealed_at +
            # configured years, draft ⇒ the shorter draft window), so it is
            # enforced uniformly rather than re-derived from configuration.
            if _utc(row.retention_expires_at) > now:
                _LOGGER.error(
                    "report_artifact_delete_refused",
                    extra={
                        "artifact_id": str(row.artifact_id),
                        "actor_id": str(actor_id),
                        "lifecycle_state": str(row.lifecycle_state),
                        "sealed": sealed,
                        "reason": "retention_not_elapsed",
                    },
                )
                raise RetentionPolicyError(
                    "artifact retention has not elapsed.",
                    None,
                    {"artifact_id": str(row.artifact_id)},
                )

        expired_ids = [row.artifact_id for row in rows]
        result = self._write.execute(
            delete(ReportArtifactORM).where(ReportArtifactORM.artifact_id.in_(expired_ids))
        )
        self._write.flush()
        deleted = int(getattr(result, "rowcount", 0) or 0)
        # WARN trail of the mutation itself: ids and a count, never filenames.
        _LOGGER.warning(
            "report_artifacts_deleted",
            extra={
                "actor_id": str(actor_id),
                "count": deleted,
                "artifact_ids": sorted(str(i) for i in expired_ids),
            },
        )
        return deleted

    # -- reads (every path carries the RLS predicate) ------------------------

    def latest_for_version(
        self,
        report_id: str,
        version_no: int,
        export_format: str,
        rls: RlsScope | None = None,
    ) -> ReportArtifactRecord | None:
        """Newest artifact for a ``(report, version, format)`` key, or None.

        ``(created_at_utc, artifact_id) DESC`` breaks ties deterministically, so
        repeat calls return the same row; the projection resolves no payload,
        because the caller is only deciding whether to short-circuit a re-export.
        """
        fmt = str(export_format).strip().lower()
        if fmt not in _FORMATS:
            raise ArtifactValidationError(
                "export format is not supported.", None, {"field": "format"}
            )
        key = _parse_uuid(report_id)
        version = _as_int(version_no)
        if key is None or version is None:
            return None

        statement = self._apply_rls(
            select(*self._readable_columns()).join(
                ReportArtifactORM, ReportArtifactORM.report_db_id == ReportORM.id
            ),
            rls,
        ).where(
            ReportORM.report_id == key,
            ReportORM.version_no == version,
            ReportArtifactORM.format == fmt,
        )
        statement = statement.order_by(
            ReportArtifactORM.created_at_utc.desc(), ReportArtifactORM.artifact_id.desc()
        ).limit(1)
        row = self._execute(statement).first()
        return None if row is None else self._to_record(row)

    def list_for_report(
        self,
        report_id: str,
        cursor: str | None = None,
        limit: int = MAX_PAGE_SIZE,
        rls: RlsScope | None = None,
    ) -> ArtifactPage[ReportArtifactRecord]:
        """One keyset page of export metadata for a report, newest first.

        A single SELECT over metadata columns only — the listing never resolves a
        payload reference, so export history stays cheap however large the stored
        files are. An empty authorized-entity set yields an empty page, never all
        rows.
        """
        page_size = max(1, min(int(limit) if limit else MAX_PAGE_SIZE, MAX_PAGE_SIZE))
        key = _parse_uuid(report_id)
        if key is None:
            return ArtifactPage(items=(), next_cursor=None, has_more=False)

        statement = self._apply_rls(
            select(*self._readable_columns()).join(
                ReportArtifactORM, ReportArtifactORM.report_db_id == ReportORM.id
            ),
            rls,
        ).where(ReportORM.report_id == key)
        if cursor:
            created_at, artifact_id = _decode_cursor(cursor)
            statement = statement.where(
                tuple_(ReportArtifactORM.created_at_utc, ReportArtifactORM.artifact_id)
                < (created_at, artifact_id)
            )
        statement = statement.order_by(
            ReportArtifactORM.created_at_utc.desc(), ReportArtifactORM.artifact_id.desc()
        ).limit(page_size + 1)

        rows = list(self._execute(statement))
        has_more = len(rows) > page_size
        items = rows[:page_size]
        next_cursor = (
            _encode_cursor(items[-1].created_at_utc, items[-1].artifact_id)
            if has_more and items
            else None
        )
        return ArtifactPage(
            items=tuple(self._to_record(row) for row in items),
            next_cursor=next_cursor,
            has_more=has_more,
        )

    def payload_for(
        self, artifact_id: str, rls: RlsScope | None = None
    ) -> bytes | None:
        """Stream one artifact's bytes under the caller's RLS scope, or None.

        Authorization is not optional: a missing scope is refused rather than
        treated as unrestricted (BOLA posture). Bytes are read in bounded chunks
        against the declared size and the configured cap, and the recomputed
        SHA-256 must equal the stored ``integrity_hash`` before anything is
        returned — a mismatch is byte rot, not a value to hand back. The hash
        gives tamper-detection only; confidentiality is at-rest encryption.
        """
        key = _parse_uuid(artifact_id)
        if key is None:
            return None

        statement = self._apply_rls(
            select(
                ReportArtifactORM.artifact_id,
                ReportArtifactORM.content_ref,
                ReportArtifactORM.integrity_hash,
                ReportArtifactORM.size_bytes,
            ).join(ReportORM, ReportORM.id == ReportArtifactORM.report_db_id),
            rls,
        ).where(ReportArtifactORM.artifact_id == key).limit(1)
        row = self._execute(statement).first()
        if row is None:
            # Absent under this scope: indistinguishable from not existing.
            return None

        declared = _as_int(row.size_bytes) or 0
        if declared < 1 or declared > self._max_bytes:
            raise ArtifactValidationError(
                "artifact size is outside the permitted range.",
                None,
                {"artifact_id": str(row.artifact_id)},
            )
        if self._payload_reader is None:
            raise ArtifactPayloadError(
                "artifact payload store is not configured.",
                None,
                {"artifact_id": str(row.artifact_id)},
            )

        digest = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        for chunk in self._payload_reader(row.content_ref, PAYLOAD_CHUNK_BYTES):
            total += len(chunk)
            # Stops on the first chunk that breaches the declared size, so an
            # oversized object is never fully buffered.
            if total > declared:
                raise ArtifactValidationError(
                    "stored payload exceeds its declared size.",
                    None,
                    {"artifact_id": str(row.artifact_id)},
                )
            digest.update(chunk)
            chunks.append(chunk)

        if total != declared:
            raise ArtifactPayloadError(
                "stored payload size does not match its record.",
                None,
                {"artifact_id": str(row.artifact_id)},
            )
        if digest.hexdigest() != row.integrity_hash:
            _LOGGER.error(
                "report_artifact_integrity_mismatch",
                extra={"artifact_id": str(row.artifact_id), "byte_size": total},
            )
            raise ArtifactPayloadError(
                "payload integrity verification failed.",
                "ARTIFACT_INTEGRITY_MISMATCH",
                {"artifact_id": str(row.artifact_id)},
            )
        return b"".join(chunks)

    def find_retention_expired(
        self, now_utc: dt.datetime, limit: int = DEFAULT_RETENTION_SCAN_LIMIT
    ) -> list[ReportArtifactRecord]:
        """Index-assisted scan for artifacts past their horizon, oldest first.

        Read-only sweep run by the retention job under a service identity, so no
        user RLS predicate applies here; disposal is the separate, permission-
        checked ``delete_expired`` call. Served by the ``retention_expires_at``
        index with a bounded LIMIT, so cost does not grow with table size.
        """
        now = (
            _utc(now_utc)
            if isinstance(now_utc, dt.datetime)
            else dt.datetime.now(dt.timezone.utc)
        )
        page_size = max(
            1,
            min(
                int(limit) if limit else DEFAULT_RETENTION_SCAN_LIMIT,
                _MAX_RETENTION_SCAN_LIMIT,
            ),
        )
        statement = (
            select(*self._readable_columns())
            .join(ReportArtifactORM, ReportArtifactORM.report_db_id == ReportORM.id)
            .where(ReportArtifactORM.retention_expires_at <= now)
            .order_by(
                ReportArtifactORM.retention_expires_at.asc(),
                ReportArtifactORM.artifact_id.asc(),
            )
            .limit(page_size)
        )
        return [self._to_record(row) for row in self._write.execute(statement)]

    # -- internals ----------------------------------------------------------

    def _execute(self, statement: Any) -> Any:
        """Run a read on the replica-bound session (lag routing applied upstream)."""
        return self._read.execute(statement)

    def _apply_rls(self, statement: Any, rls: RlsScope | None) -> Any:
        """Attach the mandatory row-level-security predicate; fails closed.

        Authorized ids come only from the use case's scope (derived from validated
        token claims), never from a client filter, and an empty set selects nothing.
        """
        if rls is None:
            raise ArtifactScopeError(
                "a row-level security scope is required to read artifacts.",
                None,
                {"field": "rls"},
            )
        raw_ids = _attr(rls, "entity_ids", ()) or ()
        entity_ids = tuple(str(v) for v in raw_ids if v is not None)
        if not entity_ids:
            return statement.where(false())
        statement = statement.where(ReportORM.entity_id.in_(entity_ids))
        jurisdiction = _attr(rls, "jurisdiction")
        if jurisdiction:
            statement = statement.where(ReportORM.jurisdiction == str(jurisdiction))
        return statement

    @staticmethod
    def _readable_columns() -> tuple[Any, ...]:
        """Metadata projection shared by every read path.

        ``report_artifacts`` has no bytes column and this list resolves none, so no
        listing, lookup or retention scan can pull an artifact body.
        """
        return (
            ReportORM.report_id,
            ReportORM.version_no,
            ReportORM.generated_by,
            ReportArtifactORM.artifact_id,
            ReportArtifactORM.format,
            ReportArtifactORM.integrity_hash,
            ReportArtifactORM.content_ref,
            ReportArtifactORM.size_bytes,
            ReportArtifactORM.retention_expires_at,
            ReportArtifactORM.created_at_utc,
        )

    @staticmethod
    def _resolve_report_db_id(
        session: Session, report_id: Any, version_no: Any
    ) -> int | None:
        """Local surrogate key for the ``(report_id, version_no)`` version row."""
        key = _parse_uuid(report_id)
        version = _as_int(version_no)
        if key is None or version is None:
            return None
        statement = select(ReportORM.id).where(
            ReportORM.report_id == key, ReportORM.version_no == version
        )
        return session.execute(statement).scalars().first()

    def _to_record(self, row: Any, extra: Any = None) -> ReportArtifactRecord:
        """Rebuild the port's record; ORM instances never leave this module.

        Fields the table does not persist (mime type, filename, correlation id)
        are carried through only when the caller-supplied record supplies them.
        """
        created_at = getattr(row, "created_at_utc", None)
        generated_at = created_at if created_at is not None else _attr(
            extra, "generated_at_utc"
        )
        report_id = getattr(row, "report_id", None)
        content_ref = getattr(row, "content_ref", None)
        candidates: dict[str, Any] = {
            "artifact_id": getattr(row, "artifact_id", None),
            "report_id": str(report_id) if report_id is not None else None,
            "version_no": getattr(row, "version_no", None),
            "format": getattr(row, "format", None),
            "byte_size": getattr(row, "size_bytes", None),
            "integrity_sha256": getattr(row, "integrity_hash", None),
            "content_ref": content_ref,
            "storage_uri": content_ref,
            "payload_ref": content_ref,
            "retention_expires_at": getattr(row, "retention_expires_at", None),
            "generated_at_utc": generated_at,
            "created_at": created_at,
            "generated_by_user_id": getattr(row, "generated_by", None),
            "mime_type": _attr(extra, "mime_type"),
            "filename": _attr(extra, "filename"),
            "correlation_id": _attr(extra, "correlation_id"),
        }
        return ReportArtifactRecord(**_declared_kwargs(ReportArtifactRecord, candidates))

    def _validate_for_append(self, record: NewReportArtifact) -> dict[str, Any]:
        """Persistence-tier guards mirroring the boundary validation (§5.3)."""
        fmt = str(_attr(record, "format", "") or "").strip().lower()
        if fmt not in _FORMATS:
            self._reject("export format is not supported.", "format", record)

        mime_type = _attr(record, "mime_type")
        if mime_type is not None and str(mime_type).strip() not in _MIME_TYPES:
            self._reject("artifact mime type is not supported.", "mime_type", record)

        filename = _attr(record, "filename")
        if filename is not None and not _filename_is_safe(str(filename)):
            self._reject("artifact filename is not valid.", "filename", record)

        correlation_id = _attr(record, "correlation_id")
        if correlation_id is not None and not _CORRELATION_RE.fullmatch(str(correlation_id)):
            self._reject("correlation id is not valid.", "correlation_id", record)

        integrity = str(_attr(record, "integrity_sha256", "") or "")
        if not _SHA256_RE.fullmatch(integrity):
            self._reject(
                "integrity hash is not a sha256 hex digest.", "integrity_sha256", record
            )

        content_ref = str(_attr(record, "content_ref", "") or "").strip()
        if not content_ref:
            # No bytes column exists: the store key is the artifact's substance.
            self._reject("artifact payload reference is required.", "content_ref", record)

        payload = _attr(record, "payload")
        byte_size = _as_int(_attr(record, "byte_size"))
        if byte_size is None and isinstance(payload, (bytes, bytearray, memoryview)):
            byte_size = len(payload)
        if byte_size is None:
            self._reject("artifact byte size is required.", "byte_size", record)
        if byte_size < 1:
            self._reject("artifact byte size must be positive.", "byte_size", record)
        if byte_size > self._max_bytes:
            self._reject("artifact exceeds the payload size cap.", "byte_size", record)
        if isinstance(payload, (bytes, bytearray, memoryview)) and len(payload) != byte_size:
            self._reject("payload length does not match byte size.", "byte_size", record)

        retention = _as_datetime(_attr(record, "retention_expires_at"))
        if retention is None:
            self._reject("retention horizon is required.", "retention_expires_at", record)
        if retention <= dt.datetime.now(dt.timezone.utc):
            # An already-expired horizon would let a fresh artifact be disposed
            # immediately, defeating the retention floor.
            self._reject(
                "retention horizon must be in the future.", "retention_expires_at", record
            )

        return {
            "format": fmt,
            "content_ref": content_ref,
            "integrity_sha256": integrity,
            "byte_size": byte_size,
            "retention_expires_at": retention,
        }

    @staticmethod
    def _reject(reason: str, field: str, record: NewReportArtifact) -> Any:
        """Log a refused append (possible pipeline corruption) and raise it.

        Context carries the field name and trace id only — never payload bytes
        or financial figures.
        """
        correlation_id = _attr(record, "correlation_id")
        _LOGGER.warning(
            "report_artifact_append_rejected",
            extra={
                "field": field,
                "reason": reason,
                "correlation_id": str(correlation_id) if correlation_id else None,
            },
        )
        raise ArtifactValidationError(reason, None, {"field": field})
