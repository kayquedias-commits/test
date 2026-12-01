"""Concrete ``UnitOfWork`` binding every repository to one database transaction.

Infrastructure adapter of the application port: one ``SqlUnitOfWork`` == one
primary-pool session == one transaction == one use-case boundary. The session
lifetime is confined to ``__enter__``/``__exit__``, so no transaction can span an
HTTP request, and nested use-case composition receives the *same* instance
(join-the-transaction) to keep a single commit point per request.

Artifact rows, the idempotency reservation and the audit-outbox row commit
atomically; the immutable audit store is reached only by the flush worker through
``outbox_accessor()``, so an audit-store outage can never roll back committed
business state. Repositories are always handed ``database.primary()``: a
write-capable unit of work on a read replica is structurally impossible.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import time
from types import TracebackType
from typing import Any, Final, Literal

from sqlalchemy import Session, select

from app.application.ports.unit_of_work import UnitOfWork
from app.domain.entities.audit_log_entry import AuditLogEntry
from app.infrastructure.db.models import (
    AuditOutboxORM,
    IdempotencyKeyORM,
    NotificationORM,
)
from app.infrastructure.db.repositories.configuration_repository import (
    SqlConfigurationRepository,
)
from app.infrastructure.db.repositories.data_source_repository import (
    SqlDataSourceRepository,
)
from app.infrastructure.db.repositories.fiscal_calendar_repository import (
    SqlFiscalCalendarRepository,
)
from app.infrastructure.db.repositories.generation_job_repository import (
    SqlGenerationJobRepository,
)
from app.infrastructure.db.repositories.report_repository import SqlReportRepository
from app.infrastructure.db.repositories.template_repository import (
    SqlTemplateRepository,
)
from app.infrastructure.db.repositories.user_repository import SqlUserRepository
from app.infrastructure.db.session import Database

__all__ = ["SqlIdempotencyKeyRepository", "SqlNotificationRepository", "SqlUnitOfWork"]

_LOGGER = logging.getLogger(__name__)

# Runtime allowlist, not only the Literal annotation: the value is rendered into
# SET TRANSACTION ISOLATION LEVEL by the driver (CWE-89). The offending value is
# never echoed back, since it may be caller- or configuration-supplied text.
_ALLOWED_ISOLATIONS: Final[frozenset[str]] = frozenset(
    {"READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"}
)

# Hard ceiling on a single transaction's wall-clock duration. A stuck aggregation
# must not hold row locks past the generation SLA and starve approvals (CWE-400).
# The DB-tier cap is separately enforced by the pools' statement_timeout.
_MAX_TRANSACTION_SECONDS: Final[float] = 30.0

# Envelope cap for one outbox row; the per-entry payload cap is owned by the
# domain entity, this bound covers the envelope around it (CWE-400).
_MAX_OUTBOX_PAYLOAD_BYTES: Final[int] = 64_000

_OUTBOX_STATUS_PENDING: Final[str] = "pending"

# Envelope key names are the flush worker's deserialization contract.
_ENVELOPE_ENTRY: Final[str] = "entry"
_ENVELOPE_CORRELATION_ID: Final[str] = "correlation_id"
_ENVELOPE_ATTEMPTS: Final[str] = "attempts"

# Shape and non-emptiness are already enforced by AuditLogEntry.__post_init__
# ([A-Za-z0-9-_.], single line, capped); only presence is re-checked here.
_REQUIRED_ENTRY_FIELDS: Final[tuple[str, ...]] = (
    "actor_id",
    "action",
    "resource_id",
    "event_type",
    "correlation_id",
)

# Maps an audit action onto the resource vocabulary the outbox indexes on, so the
# flusher can route a row without re-reading the JSON payload.
_ACTION_RESOURCE_TYPES: Final[dict[str, str]] = {
    "GENERATE": "report",
    "VIEW": "report",
    "APPROVE": "report",
    "REJECT": "report",
    "ANNOTATE": "report",
    "EXPORT": "report",
    "ARCHIVE": "report",
    "TEMPLATE_CREATE": "report_template",
    "TEMPLATE_UPDATE": "report_template",
    "TEMPLATE_SCHEDULE": "report_template",
    "ROLE_ASSIGN": "user",
    "PERMISSION_CHANGE": "user",
    "USER_CREATE": "user",
    "USER_UPDATE": "user",
    "USER_DEACTIVATE": "user",
    "DATA_RESTRICTION_CHANGE": "user",
    "LOGIN": "session",
    "LOGOUT": "session",
    "TOKEN_ISSUE": "session",
    "MFA_STEP_UP": "session",
    "CONFIG_CHANGE": "configuration",
    "CALENDAR_UPDATE": "fiscal_calendar",
    "DATA_SOURCE_UPDATE": "data_source",
    "OUTBOX_DEAD_LETTER": "audit_outbox",
}
_DEFAULT_RESOURCE_TYPE: Final[str] = "report"

# Optional envelope-derived columns; absent ones are simply not set on the row.
_OPTIONAL_ENTRY_FIELDS: Final[tuple[str, ...]] = (
    "outcome",
    "jurisdiction",
    "request_id",
)

def _entry_field(entry_dict: dict[str, Any], name: str) -> str:
    """Return a non-blank string field of a serialized entry or reject the write."""
    value = entry_dict.get(name)
    if not isinstance(value, str) or not value.strip():
        # Generic text only: a rejected audit payload is never echoed outward.
        raise ValueError("audit outbox entry is missing a required identifier")
    return value

def _resource_type_for(action: str) -> str:
    """Resource vocabulary for an action; unmapped actions fall back to the default."""
    return _ACTION_RESOURCE_TYPES.get(action, _DEFAULT_RESOURCE_TYPE)

def _is_expired(expires_at: Any, now: dt.datetime) -> bool:
    """Whether a reservation's TTL has elapsed (naive values are treated as UTC)."""
    if expires_at is None:
        return False
    if expires_at.tzinfo is None:
        return expires_at <= now.replace(tzinfo=None)
    return expires_at <= now

class SqlIdempotencyKeyRepository:
    """Thin adapter over ``IdempotencyKeyORM`` (implementation-level extension).

    Not declared on the ``UnitOfWork`` port, so port-typed consumers never see it
    and the contract is not narrowed (LSP). The reservation is a plain
    session-level INSERT, so a failed generation rolls it back with the rest of
    the transaction and a client retry can re-reserve the same key; a key already
    committed by an earlier transaction is untouched by this one's rollback.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def reserve(
        self,
        key: str,
        actor_id: str,
        body_hash: str,
        expires_at: dt.datetime,
        *,
        report_id: Any = None,
        job_id: Any = None,
    ) -> IdempotencyKeyORM:
        """Insert the reservation row for a generation command in this transaction."""
        row = IdempotencyKeyORM(
            key=key,
            actor_id=actor_id,
            body_hash=body_hash,
            response=None,
            report_id=report_id,
            job_id=job_id,
            expires_at=expires_at,
        )
        self._session.add(row)
        return row

    def get(self, key: str) -> IdempotencyKeyORM | None:
        """Fetch a live reservation by key; an expired row reads as absent."""
        row = self._session.get(IdempotencyKeyORM, key)
        if row is None:
            return None
        if _is_expired(row.expires_at, dt.datetime.now(dt.timezone.utc)):
            return None
        return row

    def record_response(
        self,
        key: str,
        *,
        report_id: Any = None,
        job_id: Any = None,
        response: dict[str, Any] | None = None,
    ) -> IdempotencyKeyORM:
        """Attach the replay payload to a reservation held in this transaction."""
        row = self._session.get(IdempotencyKeyORM, key)
        if row is None:
            raise KeyError("idempotency key was not reserved in this transaction")
        if report_id is not None:
            row.report_id = report_id
        if job_id is not None:
            row.job_id = job_id
        if response is not None:
            row.response = response
        return row

class SqlNotificationRepository:
    """Thin adapter over ``NotificationORM`` (implementation-level extension).

    Reached only by the notifications router; the port does not declare it, so
    use cases typed against ``UnitOfWork`` cannot access it.
    """

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self,
        user_id: int,
        notification_type: str,
        message: str,
        *,
        read: bool = False,
    ) -> NotificationORM:
        """Queue a lifecycle notification for ``user_id`` inside this transaction."""
        row = NotificationORM(
            user_id=user_id,
            type=notification_type,
            message=message,
            read=read,
        )
        self._session.add(row)
        return row

    def list_unread(self, user_id: int, limit: int = 50) -> list[NotificationORM]:
        """Newest-first unread notifications for one recipient, capped at ``limit``."""
        statement = (
            select(NotificationORM)
            .where(NotificationORM.user_id == user_id)
            .where(NotificationORM.read.is_(False))
            .order_by(NotificationORM.created_at_utc.desc())
            .limit(limit)
        )
        return list(self._session.execute(statement).scalars().all())

    def mark_read(self, notification_id: int, read_at_utc: dt.datetime) -> bool:
        """Stamp one notification as read; False when the row is absent."""
        row = self._session.get(NotificationORM, notification_id)
        if row is None:
            return False
        row.read = True
        row.read_at_utc = read_at_utc
        return True

class SqlUnitOfWork(UnitOfWork):
    """Unit of work over a single primary-pool SQLAlchemy transaction.

    ``isolation`` is chosen by the caller and never inferred here: generation uses
    ``REPEATABLE READ`` for a deterministic snapshot, approve/reject uses
    ``READ COMMITTED`` with the report repository's ``SELECT ... FOR UPDATE``.
    Callers must not combine scopes their token does not hold in one transaction
    (e.g. report approval together with role assignment); authorization stays in
    the API layer and the repositories, which receive principal claims as explicit
    arguments and never read identity from this object.
    """

    def __init__(
        self,
        database: Database,
        isolation: Literal[
            "READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"
        ] = "REPEATABLE READ",
    ) -> None:
        if isolation not in _ALLOWED_ISOLATIONS:
            raise ValueError("isolation must be a supported PostgreSQL isolation level")
        self._database = database
        self._isolation = isolation
        # Primary only: no replica path exists, so a write can never land on a
        # read-only endpoint and be silently lost from the audit trail.
        self._session = database.primary()
        self._transaction: Any = None
        self._deadline: float | None = None

    @property
    def session(self) -> Session:
        """The transaction-bound session (infrastructure use only)."""
        return self._session

    def __enter__(self) -> "SqlUnitOfWork":
        """Open the transaction and wire every repository onto one session."""
        # Database.transaction owns the isolation level, rollback-on-exception,
        # connectivity-error mapping and DSN redaction; holding it open across the
        # use case rather than re-emitting SET TRANSACTION keeps one wrapper.
        self._transaction = self._database.transaction(self._session, self._isolation)
        self._transaction.__enter__()
        self._deadline = time.monotonic() + _MAX_TRANSACTION_SECONDS

        self.reports = SqlReportRepository(self._session)
        self.templates = SqlTemplateRepository(self._session)
        self.users = SqlUserRepository(self._session)
        self.calendars = SqlFiscalCalendarRepository(self._session)
        self.configuration = SqlConfigurationRepository(self._session)
        self.jobs = SqlGenerationJobRepository(self._session)
        self.data_sources = SqlDataSourceRepository(self._session)
        self.idempotency = SqlIdempotencyKeyRepository(self._session)
        self.notifications = SqlNotificationRepository(self._session)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> Literal[False]:
        """Commit on success, roll back on any exception, and never swallow it."""
        try:
            if self._transaction is not None:
                self._transaction.__exit__(exc_type, exc, tb)
        finally:
            self._transaction = None
            self._deadline = None
            try:
                self._session.close()
            except Exception:
                # A release failure must not mask the original exception, but an
                # unreturned connection would exhaust the pool over time (CWE-404).
                _LOGGER.warning("unit_of_work_session_release_failed", exc_info=True)
        return False

    def write_audit_outbox(self, entry: AuditLogEntry) -> None:
        """Stage ``entry`` in ``audit_outbox`` within *this* transaction.

        The row is a JSON envelope ``{entry, correlation_id, attempts}`` written on
        the same session as the business writes, so a rolled-back command leaves no
        orphan audit row and a committed one is durable before the response returns.
        No hash is computed here: the flush worker binds the chain hash when it
        appends to the immutable store.
        """
        if not isinstance(entry, AuditLogEntry):
            raise ValueError("audit outbox entry must be an AuditLogEntry")

        entry_dict = entry.to_dict()
        required = {
            name: _entry_field(entry_dict, name) for name in _REQUIRED_ENTRY_FIELDS
        }

        envelope = {
            _ENVELOPE_ENTRY: entry_dict,
            _ENVELOPE_CORRELATION_ID: required["correlation_id"],
            _ENVELOPE_ATTEMPTS: 0,
        }
        try:
            # Deterministic, ASCII-only, no custom encoder: the flush worker reads
            # this back with plain json.loads (CWE-502).
            serialized = json.dumps(
                envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
        except (TypeError, ValueError):
            raise ValueError("audit outbox payload is not JSON serializable") from None

        if len(serialized.encode("utf-8")) > _MAX_OUTBOX_PAYLOAD_BYTES:
            raise ValueError("audit outbox payload exceeds the size limit")

        row_values: dict[str, Any] = {
            "correlation_id": required["correlation_id"],
            "event_type": required["event_type"],
            "actor_id": required["actor_id"],
            "action": required["action"],
            "resource_id": required["resource_id"],
            "resource_type": _resource_type_for(required["action"]),
            "payload": envelope,
            "status": _OUTBOX_STATUS_PENDING,
            "attempts": 0,
        }
        for name in _OPTIONAL_ENTRY_FIELDS:
            value = entry_dict.get(name)
            if value is not None:
                row_values[name] = value

        # Bound only mapped columns: the outbox table carries a subset of the
        # envelope fields, and an unmapped keyword would fail ORM construction and
        # take the whole business transaction down with it.
        mapped = AuditOutboxORM.__table__.columns
        self._session.add(
            AuditOutboxORM(**{k: v for k, v in row_values.items() if k in mapped})
        )

    def commit(self) -> None:
        """Commit the transaction, refusing one that outlived the deadline cap."""
        if self._deadline is not None and time.monotonic() > self._deadline:
            self.rollback()
            _LOGGER.error(
                "unit_of_work_transaction_deadline_exceeded",
                extra={"max_duration_seconds": _MAX_TRANSACTION_SECONDS},
            )
            raise TimeoutError(
                "transaction exceeded the maximum duration and was rolled back"
            )
        self._session.commit()

    def rollback(self) -> None:
        """Abort the transaction, discarding every write including reservations."""
        self._session.rollback()

    @staticmethod
    def outbox_accessor(database: Database) -> Session:
        """Short-lived session on the dedicated audit pool, for the flush worker.

        Bulkhead: the returned session binds to the audit engine, never the
        business pool, so a stalled audit store cannot starve generation of
        connections. The caller owns the transaction, and no user principal is
        attached — the flusher runs as the INSERT-only ``audit_writer`` role.
        """
        return database.audit()
