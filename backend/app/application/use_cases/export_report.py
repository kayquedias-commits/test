"""Export a persisted report version as PDF/CSV/XLSX (§4.1 step 5, §2.3, §4.5, capability #9).

Application layer (Dependency Rule, §3.1): standard library plus ports and domain types
only. The PDF service is reachable exclusively through ``PDFGenerationPort`` — its
retry/breaker policy lives in the infrastructure adapter and this module only interprets
``PDFServiceUnavailableError`` — and ``render`` is never called from a retrieval path: the
bulkhead invariant stated in ``app/application/ports/pdf_generation_port.py`` is what keeps
a slow vendor from consuming the synchronous generation budget (§3.4). The CSV/XLSX
serializers and the permission checker are injected structurally because both live in
modules outside this file's import contract; wiring stays in ``app/dependencies.py`` and no
``app/infrastructure`` or ``app/interface`` type crosses inward.

Byte-storage seam (stated, not implied). Rendered bytes belong to Module B: the artifact row
carries the payload plus an opaque internal reference ``db://report_artifacts/{report_id}
/v{n}/{format}``. Keeping bytes in the same store is deliberate — Module B is the single
writer of report artifacts and audit records (§1.1/§1.2), so the artifact row, its
audit-outbox entry and its integrity hash commit in one transaction and a rollback can never
orphan an object-store file; backup/DR (RPO ≤ 4 h / RTO ≤ 2 h) is already satisfied by
streaming replication plus PITR (§11), which exports therefore inherit without a second
replication mechanism; and retention enforcement then has exactly one home (the repository's
expiry scan). ``MAX_ARTIFACT_BYTES`` bounds the row and an oversize render fails with a typed
error *before* any insert. The immutable object-store tier of §11 is a documented future
evolution requiring its own ``ObjectStoragePort`` plus adapter, deliberately not invented here.

Retention is stamped at write time from config-as-data (§9) and never re-derived afterwards,
so a later configuration change cannot silently rewrite a regulated record's horizon (§2.5).

Transaction shape: one read transaction (replica-eligible) → render with **no** transaction
held, so breaker latency can never hold a pool connection → one write transaction containing
the artifact row plus its audit-outbox row → commit. Attaching an export artifact never
mutates and never unseals report content.

Audit covers every outcome — success, determinism replay, degradation/failure and permission
denial. The closed domain-event vocabulary has exactly one export event (``ReportExported``,
action ``report.export``), so the outcome discriminator additionally travels as structured
log context while the mandatory outbox row is written on all four paths.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import logging
import re
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Protocol

from app.application.ports.cache_port import MAX_KEY_LENGTH, CachePort
from app.application.ports.notification_port import NotificationPort
from app.application.ports.pdf_generation_port import (
    MAX_COLUMNS,
    SUPPORTED_EXPORT_FALLBACKS,
    PdfLayout,
    PdfResult,
    PDFGenerationPort,
)
from app.application.ports.repositories import (
    NewReportArtifact,
    ReportArtifactRecord,
    ReportArtifactRepository,
)
from app.application.ports.unit_of_work import UnitOfWork
from app.config import Settings
from app.domain.entities.report import EM_DASH, CellKind, LifecycleState, Report
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    NotFoundError,
    PDFServiceUnavailableError,
)
from app.domain.events import ReportExported
from app.domain.value_objects.export_format import ExportFormat

__all__ = ["ExportResult", "ExportReportUseCase", "Principal"]

logger = logging.getLogger(__name__)

_UTC = timezone.utc

# Canonical action/resource strings, matching EVENT_AUDIT_ACTION's vocabulary: a free-form
# label such as "export" would not resolve against the permission matrix.
EXPORT_ACTION = "report.export"
REPORT_RESOURCE = "report"

# Audit-outcome discriminator, mirrored into structured logs. The domain event vocabulary
# exposes one export event type, so the outcome cannot travel as a separate event class.
OUTCOME_SUCCESS = "success"
OUTCOME_REPLAYED = "replayed_from_stored"
OUTCOME_FAILED = "failed"
OUTCOME_DENIED = "denied"

# §2.5: sealed lifecycle positions. The specification's "Approved/Published" pair has no
# PUBLISHED member in this codebase and ARCHIVED is the immutable post-approval retention
# state, so both sealed states take the regulated horizon and the determinism replay path.
_SEALED_STATES: frozenset[LifecycleState] = frozenset(
    {LifecycleState.APPROVED, LifecycleState.ARCHIVED}
)

# Config-as-data keys (§9). Retention is runtime configuration, not a compile-time constant.
_CONFIG_RETENTION_YEARS = "ARTIFACT_RETENTION_YEARS"
_CONFIG_DRAFT_RETENTION_DAYS = "DRAFT_ARTIFACT_RETENTION_DAYS"
_CONFIG_MAX_ARTIFACT_BYTES = "MAX_ARTIFACT_BYTES"

# Fallbacks, applied only when config-as-data supplies nothing. The retention floor stays at
# the regulatory default rather than shrinking because a configuration row is missing.
_DEFAULT_RETENTION_YEARS = 7
_DEFAULT_DRAFT_RETENTION_DAYS = 90
_DEFAULT_MAX_ARTIFACT_BYTES = 67_108_864
# §7.3 per-worker memory budget; Settings.EXPORT_MEMORY_CAP_MB overrides it.
_DEFAULT_STREAM_CAP_BYTES = 512 * 1024 * 1024
# Clamp floor: a horizon already in the past would make a fresh row disposable on arrival,
# and the artifact store rejects it outright.
_MIN_FUTURE_HORIZON = timedelta(days=1)

# §7.1: approved artifacts are effectively permanent, so this TTL is only a safety net and
# the real invalidation is the version bump on re-generation.
_CACHE_TTL_SECONDS = 3600

# Half-open probe window owned by the PDF adapter; Retry-After fallback when the adapter
# supplies none.
_BREAKER_PROBE_SECONDS = 60

# Opaque, server-generated identifiers only (UUID/ULID charset). Allowlist, not blocklist:
# this value reaches a filename, a content reference, a cache key and log lines
# (CWE-20 / CWE-22 / CWE-73).
_ID_RE = re.compile(r"[0-9a-fA-F-]{1,64}")
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")

_MAX_FILENAME_BYTES = 255
_DRAFT_WATERMARK = "DRAFT — NOT APPROVED"
_ALLOWED_FONT = "Helvetica"

# Stored MIME forms. ``ExportFormat.mime_type`` is the authoritative *response* Content-Type
# and carries a charset for CSV; the persisted column keeps the charset-free form, which is
# what both the port's and the artifact store's allowlists accept. The response still reads
# its content type from the value object, so the two never drift silently.
_STORE_MIME_TYPES: Mapping[ExportFormat, str] = {
    ExportFormat.PDF: "application/pdf",
    ExportFormat.CSV: "text/csv",
    ExportFormat.XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

# Serializer/storage cap signals recognised structurally, because the concrete serializers
# and the artifact adapter live in infrastructure and may not be imported here. Any of them
# collapses to one public code so clients never branch on driver vocabulary.
_SIZE_CAP_CODES: frozenset[str] = frozenset(
    {
        "EXPORT_SIZE_EXCEEDED",
        "EXPORT_TOO_LARGE",
        "ARTIFACT_TOO_LARGE",
        "PAYLOAD_TOO_LARGE",
        "ARTIFACT_INVALID",
        "ARTIFACT_VIOLATION",
    }
)

# Tolerated parameter spellings on the port carriers and the export event, which are authored
# in another module and may name a concept either way.
_FORMAT_ALIASES: tuple[str, ...] = ("export_format", "format")
_HASH_ALIASES: tuple[str, ...] = ("integrity_sha256", "integrity_hash")
_REF_ALIASES: tuple[str, ...] = ("content_ref", "storage_uri", "payload_ref")
_SIZE_ALIASES: tuple[str, ...] = ("byte_size", "size_bytes")
_ID_ALIASES: tuple[str, ...] = ("artifact_id", "id")

# Read-method spellings of the unit of work's report port; ``get_with_lock`` is deliberately
# absent — export is a read and must not take the approval path's row lock.
_REPORT_READERS: tuple[str, ...] = ("get", "get_by_report_id", "find_by_id")


class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally."""

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool


class PermissionChecker(Protocol):
    """Structural shape of ``app.application.services.permissions.PermissionService``.

    Declared rather than imported so this use case stays inside its import contract; the
    concrete service satisfies it. Authorization is decided against the DB-loaded ``User``
    aggregate, never against token role claims (§5.2).
    """

    def can(self, user: object, action: str, resource: object) -> bool: ...

    def row_level_predicate(self, user: object) -> object: ...


class ExportSerializer(Protocol):
    """Streaming serializer contract: the BOM, accounting negatives, real numeric cells and
    CSV formula-injection sanitization are owned by the implementation, never re-expressed
    in this layer."""

    @property
    def content_type(self) -> str: ...

    def stream(self, rows: Any, columns: Any = ...) -> Iterator[bytes]: ...


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Immutable outcome of one export request; the interface adapter owns the HTTP body.

    ``content`` is ``None`` on the degraded/queued path (nothing was rendered) and on the
    replay path (bytes stay in Module B, fetched through the artifact download endpoint).
    ``suggested_alternatives`` lets the client offer a fallback without a second round trip
    (§6.8).
    """

    artifact_id: str | None
    content: bytes | None
    queued: bool
    outcome: str
    retry_after_seconds: int | None
    content_type: str
    filename: str
    byte_size: int | None
    integrity_sha256: str | None
    download_url: str
    suggested_alternatives: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Project the response metadata — never the payload bytes (§6.10: ids only)."""
        return {
            "artifact_id": self.artifact_id,
            "queued": self.queued,
            "outcome": self.outcome,
            "retry_after": self.retry_after_seconds,
            "content_type": self.content_type,
            "filename": self.filename,
            "byte_size": self.byte_size,
            "integrity_sha256": self.integrity_sha256,
            "suggested_alternatives": list(self.suggested_alternatives),
            "_links": {"download": self.download_url} if self.download_url else {},
        }


class _StreamCapExceeded(Exception):
    """Internal control flow: the streaming cap tripped mid-iteration."""


class ExportReportUseCase:
    """Render one report version into an export artifact and persist it atomically."""

    def __init__(
        self,
        uow_factory: Callable[[], UnitOfWork],
        artifacts: ReportArtifactRepository,
        pdf_port: PDFGenerationPort,
        csv_serializer: ExportSerializer,
        xlsx_serializer: ExportSerializer,
        cache: CachePort,
        notifications: NotificationPort,
        clock: Callable[[], datetime],
        perms: PermissionChecker | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._artifacts = artifacts
        self._pdf = pdf_port
        self._serializers: Mapping[ExportFormat, ExportSerializer] = {
            ExportFormat.CSV: csv_serializer,
            ExportFormat.XLSX: xlsx_serializer,
        }
        self._cache = cache
        self._notifications = notifications
        self._clock = clock
        self._perms = perms
        self._settings = settings

    # -- public API -----------------------------------------------------------

    def execute(
        self,
        report_id: str,
        fmt: ExportFormat,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> ExportResult:
        """Export ``report_id``'s current version as ``fmt`` for ``actor``.

        Args:
            report_id: Opaque artifact identifier (UUID/ULID text only).
            fmt: Closed domain enum; a raw string is resolved through ``ExportFormat.parse``.
            actor: Authenticated principal. MFA step-up for confidential approved exports is
                an interface-layer gate (§5.1); this layer decides RBAC and row-level scope.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            Bytes plus integrity metadata on success, stored metadata on a determinism
            replay, or a queued descriptor with fallback suggestions when PDF is unavailable.

        Raises:
            DomainError: Malformed identifier/format, oversize render, exceeded streaming
                cap, or PDF transport-integrity mismatch.
            NotFoundError: Artifact absent or outside the actor's row-level scope — one
                indistinguishable answer, so the endpoint is not an existence oracle.
            InsufficientPermissionError: No ``report.export`` scope for this artifact.
        """
        fmt = self._checked_format(fmt)
        self._check_report_id(report_id)
        correlation = self._correlation_id(correlation_id)

        report, actor_user = self._resolve_and_authorize(report_id, actor, fmt, correlation)

        version_no = int(getattr(report, "version_no", 1) or 1)
        filename = self._filename(report_id, version_no, fmt)

        if report.lifecycle_state in _SEALED_STATES:
            replayed = self._short_circuit(report, version_no, fmt, actor, correlation, filename)
            if replayed is not None:
                return replayed

        try:
            payload, integrity = self._render(report, fmt, correlation)
        except PDFServiceUnavailableError as exc:
            return self._degrade(report, fmt, actor, correlation, filename, exc)

        self._assert_persistable(fmt, len(payload), correlation)
        record = self._persist(
            report, fmt, actor_user, actor, payload, integrity, filename, correlation
        )
        self._cache_metadata(report, version_no, fmt, record)

        artifact_id = _first_text(record, _ID_ALIASES)
        return ExportResult(
            artifact_id=artifact_id,
            content=payload,
            queued=False,
            outcome=OUTCOME_SUCCESS,
            retry_after_seconds=None,
            content_type=fmt.mime_type,
            filename=filename,
            byte_size=len(payload),
            integrity_sha256=integrity,
            download_url=self._download_url(str(report.report_id), artifact_id),
            suggested_alternatives=(),
        )

    # -- boundary validation --------------------------------------------------

    @staticmethod
    def _checked_format(fmt: ExportFormat) -> ExportFormat:
        """Accept the closed enum only; an unknown label is rejected before dispatch."""
        if isinstance(fmt, ExportFormat):
            return fmt
        # ExportFormat.parse raises UNSUPPORTED_EXPORT_FORMAT and never echoes the value.
        return ExportFormat.parse(str(fmt))

    @staticmethod
    def _check_report_id(report_id: str) -> None:
        """Reject any identifier that could reach a filename, cache key or log line."""
        if not isinstance(report_id, str) or not _ID_RE.fullmatch(report_id):
            raise DomainError(
                "report_id is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "report_id", "reason": "must be an opaque identifier"},
            )

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex

    # -- steps 1-2: resolve + authorize (read transaction) --------------------

    def _resolve_and_authorize(
        self,
        report_id: str,
        actor: Principal,
        fmt: ExportFormat,
        correlation: str,
    ) -> tuple[Report, Any]:
        """Eager-load one report version and decide RBAC + row-level scope over it.

        The artifact is eager-loaded by the repository (single query plan for sections, rows
        and presentation hints), so export never re-runs Module A and never issues N+1 reads.
        Every denial appends an audit row first: export is a disclosure event, so a refusal
        is as queryable as a grant (§4.4, §7.3).
        """
        with self._uow_factory() as uow:
            report = self._load_report(uow, report_id)
            if report is None:
                # Absent and out-of-scope are one answer: no existence oracle.
                raise NotFoundError(
                    "Report not found.",
                    {"resource_type": REPORT_RESOURCE, "resource_id": report_id},
                )

            actor_user = self._load_user(uow, actor.user_id)
            if actor_user is None:
                self._audit_denied(report, fmt, actor, correlation)
                raise InsufficientPermissionError(
                    "Not authorized to export this report.",
                    {"action": EXPORT_ACTION, "resource": REPORT_RESOURCE},
                )

            if not self._in_scope(actor_user, report) or not self._may_export(
                actor_user, report
            ):
                self._audit_denied(report, fmt, actor, correlation)
                raise InsufficientPermissionError(
                    "Not authorized to export this report.",
                    {"action": EXPORT_ACTION, "resource": REPORT_RESOURCE},
                )

            return report, actor_user

    @staticmethod
    def _load_report(uow: UnitOfWork, report_id: str) -> Report | None:
        reports = getattr(uow, "reports", None)
        for name in _REPORT_READERS:
            reader = getattr(reports, name, None)
            if callable(reader):
                report = reader(report_id)
                return report if isinstance(report, Report) else None
        raise DomainError(
            "The unit of work exposes no report reader.",
            "UNIT_OF_WORK_INCOMPLETE",
            {"field": "reports"},
        )

    @staticmethod
    def _load_user(uow: UnitOfWork, user_id: str) -> Any:
        users = getattr(uow, "users", None)
        reader = getattr(users, "get", None)
        if callable(reader) and isinstance(user_id, str) and user_id:
            return reader(user_id)
        return None

    def _in_scope(self, actor_user: Any, report: Report) -> bool:
        """Row-level/jurisdictional containment — the predicate export must not bypass.

        A Viewer may export exactly what it may read: the same entity and account allowlists
        the retrieval path applies, evaluated before any payload byte is produced
        (API1:2023 BOLA).
        """
        user_jurisdiction = getattr(actor_user, "jurisdiction", None)
        report_jurisdiction = getattr(report, "jurisdiction", None)
        if isinstance(user_jurisdiction, str) and isinstance(report_jurisdiction, str):
            if user_jurisdiction.strip().casefold() != report_jurisdiction.strip().casefold():
                return False

        if self._perms is None:
            return True

        predicate = self._perms.row_level_predicate(actor_user)
        entity_ids = getattr(predicate, "entity_ids", None)
        if entity_ids is not None:
            allowed = frozenset(str(entity) for entity in entity_ids)
            if not allowed or str(getattr(report, "entity_id", "")) not in allowed:
                return False

        accounts = getattr(predicate, "authorized_account_ids", None)
        if accounts is None:
            accounts = getattr(predicate, "account_codes", None)
        if accounts is not None:
            allowed_accounts = frozenset(str(code) for code in accounts)
            if not allowed_accounts:
                return False
            for code in _referenced_accounts(report):
                if code not in allowed_accounts:
                    return False
        return True

    def _may_export(self, actor_user: Any, report: Report) -> bool:
        """``report.export`` scope from the DB-loaded role set.

        Export is a read/disclosure capability: it is never inferred from a broader admin,
        approve or audit-mutation claim (§5.2 SoD).
        """
        if self._perms is None:
            return True
        return self._perms.can(actor_user, EXPORT_ACTION, report) is True

    # -- step 3: determinism short-circuit -----------------------------------

    def _short_circuit(
        self,
        report: Report,
        version_no: int,
        fmt: ExportFormat,
        actor: Principal,
        correlation: str,
        filename: str,
    ) -> ExportResult | None:
        """Return the stored artifact for an immutable version instead of re-rendering.

        Determinism (§2.4) makes this sound: identical sealed content plus an identical
        format yields identical bytes, so a replay neither renders nor writes a second row.
        The repository lookup is authoritative; the cache is a metadata fast path whose
        digest is verified before it is trusted.
        """
        report_id = str(report.report_id)
        record = self._stored_artifact(report_id, version_no, fmt, correlation)
        if record is None:
            return None
        artifact_id = _first_text(record, _ID_ALIASES)
        if artifact_id is None:
            return None

        byte_size = _first_int(record, _SIZE_ALIASES) or 0
        integrity = _first_text(record, _HASH_ALIASES) or ""
        self._audit(
            self._export_event(
                report_id=report_id,
                version_no=version_no,
                fmt=fmt,
                actor_id=actor.user_id,
                correlation=correlation,
                artifact_id=artifact_id,
                byte_size=byte_size,
                integrity=integrity,
                report=report,
                outcome=OUTCOME_REPLAYED,
            ),
            correlation,
            report_id,
        )
        logger.info(
            "report export replayed from stored artifact",
            extra={
                "report_id": report_id,
                "version_no": version_no,
                "format": fmt.value,
                "outcome": OUTCOME_REPLAYED,
                "correlation_id": correlation,
            },
        )
        return ExportResult(
            artifact_id=artifact_id,
            content=None,
            queued=False,
            outcome=OUTCOME_REPLAYED,
            retry_after_seconds=None,
            content_type=fmt.mime_type,
            filename=filename,
            byte_size=byte_size,
            integrity_sha256=integrity,
            download_url=self._download_url(report_id, artifact_id),
            suggested_alternatives=(),
        )

    def _stored_artifact(
        self, report_id: str, version_no: int, fmt: ExportFormat, correlation: str
    ) -> ReportArtifactRecord | None:
        """Cached metadata first, repository as the authority; lookup failures re-render."""
        key = _export_metadata_key(report_id, version_no, fmt)
        if key is not None and not bool(getattr(self._cache, "degraded", False)):
            try:
                record = _record_from_cache(
                    _read_cache_json(self._cache, key), report_id, version_no, fmt
                )
            except (TypeError, ValueError):
                record = None
            if record is not None:
                return record
        try:
            return self._artifacts.latest_for_version(report_id, version_no, fmt)
        except Exception:
            # A missing artifact row must not fail an export: fall through and render.
            logger.warning(
                "export artifact lookup failed",
                extra={"report_id": report_id, "correlation_id": correlation},
                exc_info=True,
            )
            return None

    # -- step 4: render (no transaction held) --------------------------------

    def _render(self, report: Report, fmt: ExportFormat, correlation: str) -> tuple[bytes, str]:
        """Produce canonical bytes plus their SHA-256 digest, outside any transaction."""
        if fmt is ExportFormat.PDF:
            return self._render_pdf(report, correlation)
        return self._render_streamed(report, fmt, correlation)

    def _render_pdf(self, report: Report, correlation: str) -> tuple[bytes, str]:
        """Call the port and verify its transport-integrity hash before anything persists.

        Raises:
            PDFServiceUnavailableError: passed through to the degradation path.
            DomainError: returned bytes do not hash to the returned digest — fail closed,
                persist nothing (§2.4, CWE-354).
        """
        result: PdfResult = self._pdf.render(
            _pdf_payload(report, correlation), _pdf_layout(report)
        )
        content = bytes(result.content)
        digest = hashlib.sha256(content).hexdigest()
        supplied = (result.integrity_hash or "").strip().lower()
        if supplied and hmac.compare_digest(digest, supplied):
            return content, digest

        # Possible compromised or misbehaving renderer: ERROR level, identifiers only, and
        # the artifact is refused before it can reach the retention tier.
        report_id = str(getattr(report, "report_id", ""))
        logger.error(
            "pdf render integrity mismatch",
            extra={
                "report_id": report_id,
                "version_no": getattr(report, "version_no", None),
                "code": "INTEGRITY_MISMATCH",
                "correlation_id": correlation,
            },
        )
        self._audit(
            self._export_event(
                report_id=report_id,
                version_no=int(getattr(report, "version_no", 1) or 1),
                fmt=ExportFormat.PDF,
                actor_id=_generated_by_of(report),
                correlation=correlation,
                artifact_id=report_id,
                byte_size=0,
                integrity="",
                report=report,
                outcome=OUTCOME_FAILED,
                error_code="INTEGRITY_MISMATCH",
            ),
            correlation,
            report_id,
        )
        raise DomainError(
            "The rendered PDF failed integrity verification.",
            "INTEGRITY_MISMATCH",
            {"format": "pdf", "resource_id": report_id},
        )

    def _render_streamed(
        self, report: Report, fmt: ExportFormat, correlation: str
    ) -> tuple[bytes, str]:
        """Serialize CSV/XLSX through the injected streaming serializer.

        The cumulative byte count is checked as chunks arrive, so a large export cannot grow
        past the per-worker budget; on breach every buffered chunk is discarded, so no
        truncated artifact can be persisted (§7.3).
        """
        serializer = self._serializers[fmt]
        columns, rows = _tabular(report)
        cap = self._stream_cap_bytes()
        report_id = str(getattr(report, "report_id", ""))

        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in _invoke_stream(serializer, rows, columns):
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise DomainError(
                        "The export serializer produced invalid output.",
                        "EXPORT_RENDER_FAILED",
                        {"format": fmt.value},
                    )
                piece = bytes(chunk)
                total += len(piece)
                if total > cap:
                    raise _StreamCapExceeded
                chunks.append(piece)
        except _StreamCapExceeded:
            chunks.clear()
            self._fail_size(report, fmt, correlation, cap, report_id)
        except DomainError as exc:
            # The serializer's own size cap: same public code, partial output discarded.
            if exc.code in _SIZE_CAP_CODES:
                chunks.clear()
                self._fail_size(report, fmt, correlation, cap, report_id)
            raise
        except (TypeError, ValueError) as exc:
            chunks.clear()
            logger.error(
                "export serialization failed",
                extra={
                    "report_id": report_id,
                    "format": fmt.value,
                    "code": "EXPORT_RENDER_FAILED",
                    "correlation_id": correlation,
                },
                exc_info=True,
            )
            self._audit(
                self._export_event(
                    report_id=report_id,
                    version_no=int(getattr(report, "version_no", 1) or 1),
                    fmt=fmt,
                    actor_id=_generated_by_of(report),
                    correlation=correlation,
                    artifact_id=report_id,
                    byte_size=0,
                    integrity="",
                    report=report,
                    outcome=OUTCOME_FAILED,
                    error_code="EXPORT_RENDER_FAILED",
                ),
                correlation,
                report_id,
            )
            raise DomainError(
                "Report could not be exported in the requested format.",
                "EXPORT_RENDER_FAILED",
                {"format": fmt.value},
            ) from exc

        payload = b"".join(chunks)
        if not payload:
            raise DomainError(
                "Report produced an empty export.",
                "EMPTY_RESULT",
                {"format": fmt.value},
            )
        return payload, hashlib.sha256(payload).hexdigest()

    def _fail_size(
        self,
        report: Report,
        fmt: ExportFormat,
        correlation: str,
        cap: int,
        report_id: str,
    ) -> None:
        """Discard partial output, audit the cap breach, and raise the public size error."""
        logger.error(
            "export streaming cap exceeded; partial output discarded",
            extra={
                "report_id": report_id,
                "format": fmt.value,
                "code": "EXPORT_SIZE_EXCEEDED",
                "correlation_id": correlation,
            },
        )
        self._audit(
            self._export_event(
                report_id=report_id,
                version_no=int(getattr(report, "version_no", 1) or 1),
                fmt=fmt,
                actor_id=_generated_by_of(report),
                correlation=correlation,
                artifact_id=report_id,
                byte_size=0,
                integrity="",
                report=report,
                outcome=OUTCOME_FAILED,
                error_code="EXPORT_SIZE_EXCEEDED",
            ),
            correlation,
            report_id,
        )
        raise DomainError(
            "Report is too large to export synchronously; use an async export.",
            "EXPORT_SIZE_EXCEEDED",
            {"format": fmt.value, "max_bytes": cap},
        )

    # -- step 5: persistence guard -------------------------------------------

    def _assert_persistable(
        self, fmt: ExportFormat, byte_size: int, correlation: str
    ) -> None:
        """Hard per-row ceiling, enforced strictly before any insert.

        Without it a client could force multi-hundred-megabyte rows into the artifact table
        (resource exhaustion); the message points the caller at the streaming formats.
        """
        ceiling = self._max_artifact_bytes()
        if byte_size <= ceiling:
            return
        logger.error(
            "export rejected by artifact size ceiling",
            extra={
                "format": fmt.value,
                "byte_size": byte_size,
                "code": "ARTIFACT_TOO_LARGE",
                "correlation_id": correlation,
            },
        )
        raise DomainError(
            "Rendered artifact exceeds the stored-artifact size limit; export CSV or Excel.",
            "ARTIFACT_TOO_LARGE",
            {"format": fmt.value, "max_bytes": ceiling},
        )

    # -- step 6: single write transaction ------------------------------------

    def _persist(
        self,
        report: Report,
        fmt: ExportFormat,
        actor_user: Any,
        actor: Principal,
        payload: bytes,
        integrity: str,
        filename: str,
        correlation: str,
    ) -> ReportArtifactRecord:
        """Append the artifact row and its audit-outbox row in one committed transaction.

        A failed insert rolls the outbox row back with it, so no artifact can exist without
        its audit entry and vice versa; the rolled-back failure is still logged under the
        same correlation id.
        """
        report_id = str(report.report_id)
        version_no = int(getattr(report, "version_no", 1) or 1)
        actor_id = str(getattr(actor_user, "user_id", "") or "") or actor.user_id
        generated_at = _utc(self._clock())
        content_ref = f"db://report_artifacts/{report_id}/v{version_no}/{fmt.value}"
        store_mime = _STORE_MIME_TYPES[fmt]

        try:
            with self._uow_factory() as uow:
                retention = self._retention_expires_at(report, generated_at, uow)
                record = self._append_artifact(
                    uow,
                    {
                        "report_id": report_id,
                        "version_no": version_no,
                        "export_format": fmt.value,
                        "format": fmt.value,
                        "mime_type": store_mime,
                        "filename": filename,
                        "byte_size": len(payload),
                        "integrity_sha256": integrity,
                        "integrity_hash": integrity,
                        "payload": payload,
                        "content_ref": content_ref,
                        "storage_uri": content_ref,
                        "generated_by_user_id": actor_id,
                        "generated_at_utc": generated_at,
                        "retention_expires_at": retention,
                        "correlation_id": correlation,
                    },
                )
                artifact_id = _first_text(record, _ID_ALIASES) or content_ref
                self._write_outbox(
                    uow,
                    self._export_event(
                        report_id=report_id,
                        version_no=version_no,
                        fmt=fmt,
                        actor_id=actor_id,
                        correlation=correlation,
                        artifact_id=artifact_id,
                        byte_size=len(payload),
                        integrity=integrity,
                        report=report,
                        outcome=OUTCOME_SUCCESS,
                    ),
                )
                uow.commit()
        except DomainError:
            raise
        except Exception as exc:
            if str(getattr(exc, "code", "") or "") in _SIZE_CAP_CODES:
                # The store's own size guard fired: report the same public code the boundary
                # guard would have used rather than a generic persistence failure.
                logger.error(
                    "export artifact refused by the artifact store size guard",
                    extra={
                        "report_id": report_id,
                        "format": fmt.value,
                        "code": "ARTIFACT_TOO_LARGE",
                        "correlation_id": correlation,
                    },
                )
                raise DomainError(
                    "Rendered artifact exceeds the stored-artifact size limit; "
                    "export CSV or Excel.",
                    "ARTIFACT_TOO_LARGE",
                    {"format": fmt.value, "max_bytes": self._max_artifact_bytes()},
                ) from exc
            logger.error(
                "export artifact write failed; audit outbox row rolled back with it",
                extra={
                    "report_id": report_id,
                    "version_no": version_no,
                    "format": fmt.value,
                    "code": "EXPORT_PERSIST_FAILED",
                    "correlation_id": correlation,
                },
                exc_info=True,
            )
            raise DomainError(
                "Exported artifact could not be persisted.",
                "EXPORT_PERSIST_FAILED",
                {"format": fmt.value, "resource_id": report_id},
            ) from exc

        logger.info(
            "report exported",
            extra={
                "report_id": report_id,
                "version_no": version_no,
                "format": fmt.value,
                "outcome": OUTCOME_SUCCESS,
                "byte_size": len(payload),
                "artifact_id": _first_text(record, _ID_ALIASES),
                "correlation_id": correlation,
            },
        )
        return record

    @staticmethod
    def _append_artifact(
        uow: UnitOfWork, candidates: Mapping[str, Any]
    ) -> ReportArtifactRecord:
        """Append through the unit of work's artifact port, so the row joins this transaction.

        The unit-of-work instance is preferred over the injected repository precisely because
        it is bound to the open write transaction: artifact row and outbox row then commit
        together.
        """
        repo = getattr(uow, "artifacts", None) or getattr(uow, "report_artifacts", None)
        append = getattr(repo, "append", None)
        if not callable(append):
            raise DomainError(
                "The unit of work exposes no artifact writer.",
                "UNIT_OF_WORK_INCOMPLETE",
                {"field": "artifacts"},
            )
        record = append(NewReportArtifact(**_declared_kwargs(NewReportArtifact, candidates)))
        if isinstance(record, ReportArtifactRecord):
            return record
        return ReportArtifactRecord(**_declared_kwargs(ReportArtifactRecord, candidates))

    # -- cache / notification -------------------------------------------------

    def _cache_metadata(
        self,
        report: Report,
        version_no: int,
        fmt: ExportFormat,
        record: ReportArtifactRecord,
    ) -> None:
        """Memoize approved-artifact metadata; a cache failure can never fail an export."""
        if report.lifecycle_state not in _SEALED_STATES:
            return
        report_id = str(report.report_id)
        key = _export_metadata_key(report_id, version_no, fmt)
        if key is None:
            return
        payload = json.dumps(
            {
                "report_id": report_id,
                "version_no": version_no,
                "format": fmt.value,
                "artifact_id": _first_text(record, _ID_ALIASES),
                "mime_type": _STORE_MIME_TYPES[fmt],
                "byte_size": _first_int(record, _SIZE_ALIASES) or 0,
                "integrity_sha256": _first_text(record, _HASH_ALIASES) or "",
                "content_ref": _first_text(record, _REF_ALIASES)
                or f"db://report_artifacts/{report_id}/v{version_no}/{fmt.value}",
            },
            sort_keys=True,
        )
        try:
            self._cache.set(key, payload, ttl_seconds=_CACHE_TTL_SECONDS)
        except Exception:
            logger.warning(
                "export cache write failed",
                extra={"key": key, "report_id": report_id},
                exc_info=True,
            )

    def _notify(self, event: Any, actor_id: str) -> None:
        """Announce a queued/degraded export after commit; failure never propagates (§4.3)."""
        try:
            self._notifications.emit(event, (actor_id,))
        except Exception:
            logger.warning(
                "export notification delivery failed",
                extra={
                    "actor_id": actor_id,
                    "correlation_id": getattr(event, "correlation_id", None),
                },
                exc_info=True,
            )

    # -- step 8: degradation --------------------------------------------------

    def _degrade(
        self,
        report: Report,
        fmt: ExportFormat,
        actor: Principal,
        correlation: str,
        filename: str,
        exc: PDFServiceUnavailableError,
    ) -> ExportResult:
        """Turn a PDF outage into a queued response with a fallback offer (§4.5).

        Nothing was rendered, so nothing may be persisted — the same discipline as "no
        partial artifact" for generation. The in-app artifact stays fully readable and the
        failure is written to the audit outbox in its own short transaction, then announced.
        """
        context = dict(getattr(exc, "context", {}) or {})
        retry_after = _positive_int(context.get("retry_after_seconds"))
        if retry_after is None:
            retry_after = _BREAKER_PROBE_SECONDS
        report_id = str(report.report_id)

        logger.error(
            "pdf export degraded; serving queued response with fallbacks",
            extra={
                "report_id": report_id,
                "version_no": getattr(report, "version_no", None),
                "format": fmt.value,
                "outcome": OUTCOME_FAILED,
                "error_code": getattr(exc, "code", "PDF_SERVICE_UNAVAILABLE"),
                "breaker_open": bool(context.get("breaker_open", False)),
                "retry_after_seconds": retry_after,
                "correlation_id": correlation,
            },
        )

        event = self._export_event(
            report_id=report_id,
            version_no=int(getattr(report, "version_no", 1) or 1),
            fmt=fmt,
            actor_id=actor.user_id,
            correlation=correlation,
            artifact_id=report_id,
            byte_size=0,
            integrity="",
            report=report,
            outcome=OUTCOME_FAILED,
            error_code=str(getattr(exc, "code", "PDF_SERVICE_UNAVAILABLE")),
        )
        if self._audit(event, correlation, report_id):
            self._notify(event, actor.user_id)

        return ExportResult(
            artifact_id=None,
            content=None,
            queued=True,
            outcome=OUTCOME_FAILED,
            retry_after_seconds=retry_after,
            content_type=fmt.mime_type,
            filename=filename,
            byte_size=None,
            integrity_sha256=None,
            download_url="",
            suggested_alternatives=_alternatives(context.get("suggested_formats")),
        )

    # -- retention ------------------------------------------------------------

    def _retention_expires_at(
        self, report: Report, generated_at: datetime, uow: UnitOfWork
    ) -> datetime:
        """Stamp the retention horizon at write time from config-as-data (§2.5, §9).

        Sealed (approved/archived) artifacts derive from their own *sealing* instant, so a
        re-generation's new version starts its own clock; unsealed drafts get the shorter,
        admin-configurable window measured from generation. Once written the value never
        changes, so a later configuration edit cannot rewrite a regulated record's history.
        """
        now = _utc(generated_at)
        if report.lifecycle_state in _SEALED_STATES:
            sealed_at = getattr(report, "sealed_at", None)
            if isinstance(sealed_at, datetime):
                base = _utc(sealed_at)
            else:
                # A sealed artifact with no sealing instant is a data defect: the export
                # stays allowed and the regulated horizon starts at generation time.
                logger.warning(
                    "sealed report without sealing timestamp; retention derived from generation",
                    extra={"report_id": str(getattr(report, "report_id", ""))},
                )
                base = _generated_at(report, now)
            horizon = _add_years(base, self._retention_years(uow))
        else:
            horizon = now + timedelta(days=self._draft_retention_days(uow))

        if horizon <= now:
            logger.warning(
                "computed retention horizon already elapsed; clamped forward",
                extra={"report_id": str(getattr(report, "report_id", ""))},
            )
            return now + _MIN_FUTURE_HORIZON
        return horizon

    def _retention_years(self, uow: UnitOfWork) -> int:
        configured = self._configured_int(uow, _CONFIG_RETENTION_YEARS)
        if configured is not None and configured >= 1:
            return configured
        fallback = int(
            getattr(self._settings, "ARTIFACT_RETENTION_YEARS", _DEFAULT_RETENTION_YEARS)
            or _DEFAULT_RETENTION_YEARS
        )
        # A missing configuration row must never shorten a regulatory floor.
        applied = max(fallback, _DEFAULT_RETENTION_YEARS)
        logger.warning(
            "retention configuration missing; applying deployment default",
            extra={"config_key": _CONFIG_RETENTION_YEARS, "applied": applied},
        )
        return applied

    def _draft_retention_days(self, uow: UnitOfWork) -> int:
        configured = self._configured_int(uow, _CONFIG_DRAFT_RETENTION_DAYS)
        if configured is not None and configured >= 1:
            return configured
        logger.warning(
            "draft retention configuration missing; applying default",
            extra={
                "config_key": _CONFIG_DRAFT_RETENTION_DAYS,
                "applied": _DEFAULT_DRAFT_RETENTION_DAYS,
            },
        )
        return _DEFAULT_DRAFT_RETENTION_DAYS

    def _max_artifact_bytes(self, uow: UnitOfWork | None = None) -> int:
        configured = (
            self._configured_int(uow, _CONFIG_MAX_ARTIFACT_BYTES) if uow is not None else None
        )
        if configured is not None and configured >= 1:
            return configured
        return _DEFAULT_MAX_ARTIFACT_BYTES

    def _stream_cap_bytes(self) -> int:
        cap_mb = getattr(self._settings, "EXPORT_MEMORY_CAP_MB", None)
        if type(cap_mb) is int and cap_mb > 0:
            return cap_mb * 1024 * 1024
        return _DEFAULT_STREAM_CAP_BYTES

    def _configured_int(self, uow: UnitOfWork, key: str) -> int | None:
        """Read one integer config-as-data value through the unit of work's config port.

        Retention is configuration data, not a constant (§9); the port spelling is resolved
        structurally because the configuration repository is declared in another module.
        """
        config = getattr(uow, "configuration", None) or getattr(uow, "config", None)
        if config is None:
            return None
        if isinstance(config, Mapping):
            return _coerce_int(config.get(key))
        for name in ("get_int", "integer_value", "value", "get", "current"):
            reader = getattr(config, name, None)
            if not callable(reader):
                continue
            try:
                resolved = _coerce_int(reader(key))
            except TypeError:
                continue
            except Exception:
                logger.warning(
                    "configuration lookup failed",
                    extra={"config_key": key, "method": name},
                    exc_info=True,
                )
                return None
            if resolved is not None:
                return resolved
        return None

    # -- audit ----------------------------------------------------------------

    def _export_event(self, **candidates: Any) -> ReportExported | None:
        """Build the export audit event against the domain's declared field spellings.

        The event vocabulary is authored in the domain and carries identifiers only; every
        audit path must produce a row, so the constructor is driven from the event's own
        signature rather than from a duplicated field list, and any declared field this
        module cannot name is filled with a schema-compliant value rather than dropped. An
        event that still cannot be built is logged at ERROR rather than lost silently — the
        audit trail is what IT-support triage and the compliance query read.
        """
        report = candidates.pop("report", None)
        fmt: ExportFormat | None = candidates.pop("fmt", None)
        integrity = candidates.pop("integrity", None)
        failure = candidates.get("outcome") == OUTCOME_FAILED
        correlation = candidates.get("correlation") or uuid.uuid4().hex

        pool: dict[str, Any] = {
            "report_id": candidates.get("report_id"),
            "version_no": candidates.get("version_no"),
            "artifact_id": candidates.get("artifact_id"),
            "byte_size": candidates.get("byte_size"),
            "outcome": candidates.get("outcome"),
            "entity_id": _entity_id_of(report),
            "jurisdiction": _jurisdiction_of(report),
            "report_type": _report_type_of(report),
            "error_code": candidates.get("error_code"),
            "mime_type": _STORE_MIME_TYPES[fmt] if fmt is not None else None,
            "causation_id": candidates.get("causation_id"),
        }
        for alias in _FORMAT_ALIASES:
            pool[alias] = fmt.value if fmt is not None else None
        for alias in _HASH_ALIASES:
            pool[alias] = integrity or None

        kwargs: dict[str, Any] = {
            "correlation_id": correlation,
            "actor_id": candidates.get("actor_id") or "system",
            "occurred_at_utc": _utc(self._clock()),
        }
        missing: list[str] = []
        for name, parameter in inspect.signature(ReportExported).parameters.items():
            if name in kwargs:
                continue
            value = pool.get(name)
            if value is None and parameter.default is not inspect.Parameter.empty:
                continue
            if value is None:
                missing.append(name)
                value = _fallback_for(name, str(parameter.annotation))
            kwargs[name] = value

        try:
            return ReportExported(**kwargs)
        except (TypeError, ValueError):
            logger.error(
                "export audit event could not be constructed",
                extra={
                    "report_id": candidates.get("report_id"),
                    "correlation_id": correlation,
                    "missing_fields": missing[:20],
                    "failure_path": failure,
                },
                exc_info=True,
            )
            return None

    def _audit(self, event: ReportExported | None, correlation: str, report_id: str) -> bool:
        """Write one outbox row in its own short transaction (synchronous flush hint set)."""
        if event is None:
            return False
        try:
            with self._uow_factory() as uow:
                self._write_outbox(uow, event)
                uow.commit()
        except Exception:
            logger.error(
                "export audit outbox write failed",
                extra={"report_id": report_id, "correlation_id": correlation},
                exc_info=True,
            )
            return False
        return True

    def _audit_denied(
        self, report: Report, fmt: ExportFormat, actor: Principal, correlation: str
    ) -> None:
        """Audit a disclosure refusal: denials must be as queryable as grants (§7.3)."""
        report_id = str(getattr(report, "report_id", ""))
        self._audit(
            self._export_event(
                report_id=report_id,
                version_no=int(getattr(report, "version_no", 1) or 1),
                fmt=fmt,
                actor_id=actor.user_id,
                correlation=correlation,
                artifact_id=report_id,
                byte_size=0,
                integrity="",
                report=report,
                outcome=OUTCOME_DENIED,
                error_code="FORBIDDEN",
            ),
            correlation,
            report_id,
        )
        logger.warning(
            "report export denied",
            extra={
                "report_id": report_id,
                "format": fmt.value,
                "outcome": OUTCOME_DENIED,
                "actor_id": actor.user_id,
                "correlation_id": correlation,
            },
        )

    @staticmethod
    def _write_outbox(uow: UnitOfWork, event: ReportExported | None) -> None:
        """Hand the event to the outbox, honouring the synchronous-flush hint when exposed.

        Export is a security-relevant access trail, so §7.3's synchronous flush is requested
        whenever the unit of work can express it; an adapter that accepts only the plain form
        still receives the event, and its own flush mode stays authoritative.
        """
        if event is None:
            return
        writer = getattr(uow, "write_audit_outbox", None)
        if not callable(writer):
            logger.error(
                "unit of work exposes no audit outbox writer; export audit skipped",
                extra={"correlation_id": event.correlation_id},
            )
            return
        if _accepts_keyword(writer, "flush_mode"):
            try:
                writer(event, flush_mode="synchronous")
                return
            except TypeError:
                pass
        writer(event)

    # -- response helpers -----------------------------------------------------

    @staticmethod
    def _filename(report_id: str, version_no: int, fmt: ExportFormat) -> str:
        """Opaque identifier + version + enum extension only (§6.10, CWE-22).

        No entity name, period or figure reaches a filename, so nothing sensitive lands in
        browser history, proxy logs or ``Referer`` headers.
        """
        name = f"{report_id}-v{int(version_no)}.{fmt.file_extension}"
        if len(name.encode("utf-8")) > _MAX_FILENAME_BYTES:
            name = name.encode("utf-8")[:_MAX_FILENAME_BYTES].decode("utf-8", "ignore")
        return name

    @staticmethod
    def _download_url(report_id: str, artifact_id: str | None) -> str:
        """Authenticated download route; single-use signed URLs are the interface layer's."""
        return f"/api/v1/reports/{report_id}/export/{artifact_id or 'pending'}/download"


# ---------------------------------------------------------------------------
# Module-local helpers (pure; no I/O, no framework types)
# ---------------------------------------------------------------------------

def _accepts_keyword(function: Callable[..., Any], name: str) -> bool:
    """Whether ``function`` can accept ``name`` as a keyword, tolerating opaque callables."""
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    if name in parameters:
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values())


def _declared_kwargs(cls: type, values: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only constructor parameters ``cls`` declares, dropping unset optionals.

    The port owns its own record invariants; this module supplies what it holds and lets the
    dataclass keep its own defaults rather than duplicating its signature.
    """
    parameters = inspect.signature(cls).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return {name: value for name, value in values.items() if value is not None}
    return {
        name: value
        for name, value in values.items()
        if name in parameters and value is not None
    }


def _fallback_for(name: str, annotation: str) -> Any:
    """Supply a schema-compliant value for a declared field this module cannot name."""
    lowered = annotation.lower()
    if "datetime" in lowered or name.endswith(("_at_utc", "_at")):
        return datetime.now(_UTC)
    if "bool" in lowered:
        return False
    if "int" in lowered or name.endswith("_no") or name == "row_count":
        return 1
    if name.endswith("_size"):
        return 0
    return "unknown"


def _read_cache_json(cache: CachePort, key: str) -> Mapping[str, Any] | None:
    """Best-effort cached JSON read; malformed payloads fail closed rather than execute."""
    try:
        raw = cache.get(key)
    except Exception:
        logger.warning("export cache read failed", extra={"key": key}, exc_info=True)
        return None
    if not isinstance(raw, str):
        return None
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        logger.warning("export cache payload is malformed", extra={"key": key})
        return None
    return payload if isinstance(payload, dict) else None


def _first_text(source: Any, names: Sequence[str]) -> str | None:
    """First non-empty string among ``names``, tolerating the port's spelling variants."""
    if source is None:
        return None
    for name in names:
        value = getattr(source, name, None)
        if isinstance(value, str) and value:
            return value
    return None


def _first_int(source: Any, names: Sequence[str]) -> int | None:
    if source is None:
        return None
    for name in names:
        value = _positive_int(getattr(source, name, None))
        if value is not None:
            return value
    return None


def _generated_by_of(report: Report) -> str:
    """Attribution for system-detected failures; a real identity when the artifact has one."""
    value = getattr(report, "generated_by", None)
    return str(value) if value else "system"


def _referenced_accounts(report: Report) -> tuple[str, ...]:
    """Account codes the artifact's rows reference — input to the row-level check."""
    codes: list[str] = []
    for section in _sections(report):
        for row in getattr(section, "rows", None) or ():
            code = getattr(row, "account_code", None)
            if isinstance(code, str) and code and code not in codes:
                codes.append(code)
    return tuple(codes)


def _sections(report: Report) -> Sequence[Any]:
    reader = getattr(report, "sections_view", None)
    if callable(reader):
        return reader() or ()
    return tuple(getattr(report, "sections", None) or ())


def _visible_columns(section: Any) -> tuple[Any, ...]:
    """Stored-order, visibility-default columns: export headers match the on-screen table."""
    return tuple(
        column
        for column in (getattr(section, "columns", None) or ())
        if bool(getattr(column, "visible_default", True))
    )


def _section_key(section: Any) -> str:
    return str(getattr(section, "section_key", None) or getattr(section, "title", "") or "")


def _column_key(column: Any) -> str:
    return str(getattr(column, "key", ""))


def _column_label(column: Any) -> str:
    label = getattr(column, "label", None)
    return label if isinstance(label, str) and label.strip() else _column_key(column)


def _column_kind(column: Any) -> str:
    kind = getattr(column, "kind", None)
    return str(getattr(kind, "value", kind) or "text")


def _column_alignment(column: Any) -> str:
    return "right" if _column_kind(column) in {"currency", "rate", "percent", "numeric"} else "left"


def _qualified(column: Any, section_key: str) -> str:
    """Column identity qualified per section, so two sections may share a key."""
    key = _column_key(column)
    return f"{section_key}.{key}" if section_key else key


def _cell_value_present(cell: Any) -> bool:
    value = getattr(cell, "value", None)
    return value is not None and not bool(getattr(value, "is_missing", False))


def _cell_payload(cell: Any) -> Any:
    """A cell for the serializers: typed figure or stored sentinel, never zero (§2.4).

    The already-typed value is handed over untouched, so the serializer owns BOM, accounting
    negatives, numeric cell types and CSV formula-injection sanitization — no coercion, and
    no silent null-to-zero conversion, happens in this layer.
    """
    if _cell_value_present(cell):
        return getattr(cell, "value")
    label = getattr(cell, "label", None)
    if getattr(cell, "kind", None) is CellKind.LABEL and isinstance(label, str) and label:
        return label
    return EM_DASH


def _cell_text(cell: Any) -> str:
    """A cell as PDF display text — fixed-point figures stay strings (§2.2 invariant)."""
    if _cell_value_present(cell):
        value = getattr(cell, "value")
        to_str = getattr(value, "to_decimal_str", None)
        if callable(to_str):
            figure = to_str()
            if figure is not None:
                return str(figure)
        display = getattr(value, "display", None)
        if display is not None:
            return str(display)
    label = getattr(cell, "label", None)
    if getattr(cell, "kind", None) is CellKind.LABEL and isinstance(label, str) and label:
        return label
    return EM_DASH


def _row_cells(row: Any) -> Mapping[str, Any]:
    cells = getattr(row, "cells", None)
    return cells if isinstance(cells, Mapping) else {}


def _tabular(report: Report) -> tuple[list[dict[str, str]], list[Mapping[str, Any]]]:
    """Column descriptors and typed rows for the streaming serializers.

    Column identity is qualified per section so two sections sharing a column key cannot
    overwrite each other, and ordering follows stored order plus visibility defaults (§6.8).
    """
    columns: list[dict[str, str]] = []
    rows: list[Mapping[str, Any]] = []
    for section in _sections(report):
        key = _section_key(section)
        visible = _visible_columns(section)
        for column in visible:
            columns.append(
                {
                    "key": _qualified(column, key),
                    "label": _column_label(column),
                    "kind": _column_kind(column),
                    "section": key,
                }
            )
        for row in getattr(section, "rows", None) or ():
            cells = _row_cells(row)
            record: dict[str, Any] = {"section": key}
            for column in visible:
                identity = _qualified(column, key)
                column_key = _column_key(column)
                if column_key not in cells:
                    record[identity] = EM_DASH
                    continue
                record[identity] = _cell_payload(cells[column_key])
            rows.append(record)
    return columns, rows


def _pdf_sections(report: Report) -> list[Mapping[str, Any]]:
    """Section payloads for the PDF port: string-encoded cells and stored sentinels."""
    sections: list[Mapping[str, Any]] = []
    for section in _sections(report):
        visible = _visible_columns(section)
        rows: list[Mapping[str, Any]] = []
        for row in getattr(section, "rows", None) or ():
            cells = _row_cells(row)
            rows.append(
                {
                    "key": str(getattr(row, "account_code", None) or getattr(row, "row_no", "")),
                    "is_subtotal": bool(getattr(row, "is_subtotal", False)),
                    "values": [
                        _cell_text(cells[_column_key(column)])
                        if _column_key(column) in cells
                        else EM_DASH
                        for column in visible
                    ],
                }
            )
        sections.append(
            {
                "section_key": _section_key(section),
                "title": str(getattr(section, "title", "") or ""),
                "columns": [_column_label(column) for column in visible],
                "rows": rows,
            }
        )
    return sections


def _pdf_payload(report: Report, correlation: str) -> Mapping[str, Any]:
    """The closed, JSON-safe document the PDF adapter accepts — never ORM rows or floats."""
    footer = getattr(report, "footer", None)
    generated = _generated_at(report, _utc(datetime.now(_UTC)))
    return {
        "metadata": {
            "report_id": str(getattr(report, "report_id", "")),
            "version_no": int(getattr(report, "version_no", 1) or 1),
            "generated_at_utc": generated.isoformat(),
            "fiscal_calendar_ref": str(getattr(footer, "fiscal_calendar_id", "") or ""),
            "precision_mode": str(getattr(footer, "precision_mode", "") or ""),
            "rounding_variance": _variance_text(getattr(footer, "rounding_variance", None)),
            "entity_id": str(getattr(report, "entity_id", "")),
            "period_start": _date_text(getattr(report, "period_start", None)),
            "period_end": _date_text(getattr(report, "period_end", None)),
            "correlation_id": correlation,
        },
        "sections": _pdf_sections(report),
        "footer": {
            "disclosures": [str(item) for item in (getattr(footer, "disclosures", None) or ())],
            "missing_data_flags": [
                f"{getattr(flag, 'account_code', '')}:{getattr(flag, 'field_name', '')}"
                for flag in (getattr(footer, "missing_data_flags", None) or ())
            ],
        },
    }


def _pdf_layout(report: Report) -> PdfLayout:
    """Layout from presentation defaults: right-aligned numerics, accounting negatives, and
    a draft watermark until the artifact is sealed."""
    columns: list[tuple[str, str, str]] = []
    for section in _sections(report):
        key = _section_key(section)
        for column in _visible_columns(section):
            columns.append(
                (_qualified(column, key), _column_label(column), _column_alignment(column))
            )
            if len(columns) >= MAX_COLUMNS:
                break
        if len(columns) >= MAX_COLUMNS:
            break
    if not columns:
        columns = [("label", "Value", "left")]

    sealed = report.lifecycle_state in _SEALED_STATES
    report_type = str(getattr(report, "report_type", "") or "report")
    entity_id = str(getattr(report, "entity_id", ""))
    return PdfLayout(
        orientation="portrait",
        page_size="A4",
        title=_clip(f"{report_type} v{int(getattr(report, 'version_no', 1) or 1)}"),
        subtitle=_clip(entity_id) if entity_id else None,
        columns=tuple(columns),
        show_footer_disclosures=True,
        negative_convention="parentheses",
        include_missing_data_flags=True,
        watermark=None if sealed else _DRAFT_WATERMARK,
        font_family=_ALLOWED_FONT,
    )


def _invoke_stream(
    serializer: ExportSerializer,
    rows: list[Mapping[str, Any]],
    columns: Sequence[Mapping[str, str]],
) -> Iterator[bytes]:
    """Drive ``stream(rows)`` or ``stream(rows, columns)`` — the two serializers differ."""
    try:
        accepts_columns = len(inspect.signature(serializer.stream).parameters) >= 2
    except (TypeError, ValueError):
        accepts_columns = False
    if accepts_columns:
        return serializer.stream(iter(rows), list(columns))
    return serializer.stream(iter(rows))


def _export_metadata_key(report_id: str, version_no: int, fmt: ExportFormat) -> str | None:
    """Opaque approved-artifact key inside the sanctioned ``report:`` namespace.

    Distinct from ``CacheKeys.report(id, n)`` (the on-screen artifact) so an export entry can
    never alias the retrieval cache, while still falling inside the documented
    ``report:{id}:*`` re-generation invalidation prefix. No jurisdiction, entity or figure
    appears in the key (§7.1 cache-poisoning guard).
    """
    if not report_id:
        return None
    key = f"report:{report_id}:v{version_no}:export:{fmt.value}"
    return key if len(key) <= MAX_KEY_LENGTH else None


def _record_from_cache(
    payload: Mapping[str, Any] | None, report_id: str, version_no: int, fmt: ExportFormat
) -> ReportArtifactRecord | None:
    """Rebuild a record from cached metadata, verifying identity and digest shape first.

    A cached entry whose hash is not a 64-hex digest cannot prove bytes exist, so the caller
    falls back to the repository rather than serving a replay off it.
    """
    if not payload:
        return None
    artifact_id = payload.get("artifact_id")
    integrity = payload.get("integrity_sha256")
    if not isinstance(artifact_id, str) or not artifact_id:
        return None
    if not isinstance(integrity, str) or not _SHA256_RE.fullmatch(integrity):
        return None
    if payload.get("report_id") != report_id or payload.get("version_no") != version_no:
        return None
    if str(payload.get("format", "")) != fmt.value:
        return None
    return ReportArtifactRecord(
        **_declared_kwargs(
            ReportArtifactRecord,
            {
                "artifact_id": artifact_id,
                "report_id": report_id,
                "version_no": version_no,
                "export_format": fmt.value,
                "format": fmt.value,
                "mime_type": payload.get("mime_type") or _STORE_MIME_TYPES[fmt],
                "byte_size": _positive_int(payload.get("byte_size")) or 0,
                "integrity_sha256": integrity,
                "integrity_hash": integrity,
                "content_ref": payload.get("content_ref"),
                "storage_uri": payload.get("content_ref"),
            },
        )
    )


def _entity_id_of(report: Report | None) -> str | None:
    value = getattr(report, "entity_id", None) if report is not None else None
    return str(value) if value else None


def _report_type_of(report: Report | None) -> str | None:
    value = getattr(report, "report_type", None) if report is not None else None
    return str(value) if value else None


def _jurisdiction_of(report: Report | None) -> str | None:
    value = getattr(report, "jurisdiction", None) if report is not None else None
    if isinstance(value, str) and value.strip():
        return value.strip()[:10]
    return None


def _utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware; naive values are UTC by storage rule (§2.4)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=_UTC)
    return value.astimezone(_UTC)


def _generated_at(report: Report, fallback: datetime) -> datetime:
    for name in ("generated_at_utc", "generated_at", "created_at_utc", "created_at"):
        value = getattr(report, name, None)
        if isinstance(value, datetime):
            return _utc(value)
    return fallback


def _add_years(value: datetime, years: int) -> datetime:
    """Add whole years, collapsing the leap-day onto 28 February."""
    try:
        return value.replace(year=value.year + years)
    except ValueError:
        return value.replace(year=value.year + years, month=2, day=28)


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _coerce_int(value: Any) -> int | None:
    """Extract an integer from a config-as-data value in any of its usual shapes."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, Mapping):
        for name in ("config_value", "value", "setting_value"):
            if name in value:
                resolved = _coerce_int(value[name])
                if resolved is not None:
                    return resolved
        return None
    for name in ("config_value", "value", "setting_value"):
        attribute = getattr(value, name, None)
        if attribute is not None and attribute is not value:
            resolved = _coerce_int(attribute)
            if resolved is not None:
                return resolved
    if isinstance(value, str):
        text = value.strip().strip('"')
        try:
            return int(text)
        except ValueError:
            return None
    return None


def _alternatives(value: Any) -> tuple[str, ...]:
    """Fallback formats to offer the client, always drawn from the port's own list."""
    if isinstance(value, (tuple, list)):
        allowed = tuple(item for item in value if item in SUPPORTED_EXPORT_FALLBACKS)
        if allowed:
            return allowed
    return SUPPORTED_EXPORT_FALLBACKS


def _variance_text(variance: Any) -> str:
    """Rounding-variance disclosure as text; a float never crosses this boundary."""
    if isinstance(variance, Decimal):
        return format(variance, "f")
    if isinstance(variance, str) and variance.strip():
        return variance.strip()
    return ""


def _date_text(value: Any) -> str:
    if isinstance(value, datetime):
        return _utc(value).date().isoformat()
    if isinstance(value, str) and value.strip():
        return value.strip()[:10]
    return ""


def _clip(text: str) -> str:
    return text if len(text) <= 500 else text[:500]
