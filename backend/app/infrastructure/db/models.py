"""SQLAlchemy 2.0 ORM mirror of the 0001_initial_schema migration.

Pure leaf module: imports nothing from ``app.*`` so migration tooling and
repository adapters can import it without cycles. ORM classes are data
carriers only; ORM types must never cross the repository-adapter boundary.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    MetaData,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
    validates,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JSONType = JSON().with_variant(JSONB, "postgresql")
UUIDType = Uuid(as_uuid=True)

_NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s",
    "pk": "pk_%(table_name)s",
}

# Authoritative transition guard is the migration's BEFORE UPDATE trigger on
# `reports`; this table is application-tier defense-in-depth only.
_LIFECYCLE_TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"pending_review", "archived"}),
    "pending_review": frozenset({"approved", "revision_required", "archived"}),
    "revision_required": frozenset({"pending_review", "archived"}),
    "approved": frozenset({"archived"}),
    "archived": frozenset(),
}

# Rows attach to a section through the denormalized (report_db_id, section_id)
# pair rather than a FK, so cursor pagination never joins back to sections.
_SECTION_ROWS_JOIN = (
    "and_(ReportSectionORM.report_db_id == remote(foreign(ReportRowORM.report_db_id)), "
    "ReportSectionORM.section_id == remote(foreign(ReportRowORM.section_id)))"
)
_ROW_SECTION_JOIN = (
    "and_(foreign(ReportRowORM.report_db_id) == remote(ReportSectionORM.report_db_id), "
    "foreign(ReportRowORM.section_id) == remote(ReportSectionORM.section_id))"
)


class Base(DeclarativeBase):
    """Declarative base carrying the deterministic schema naming convention."""

    metadata = MetaData(naming_convention=_NAMING_CONVENTION)


class ReportORM(Base):
    """Versioned report artifact (aggregate root at the persistence tier)."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    version_no: Mapped[int] = mapped_column(Integer, nullable=False)
    parent_report_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("reports.report_id"), nullable=True
    )
    lineage_root_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    parameter_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    data_snapshot_id: Mapped[str] = mapped_column(String(128), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    jurisdiction: Mapped[str] = mapped_column(String(16), nullable=False)
    period_start: Mapped[dt.date] = mapped_column(Date, nullable=False)
    period_end: Mapped[dt.date] = mapped_column(Date, nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(String(24), nullable=False)
    sealed_at: Mapped[Optional[dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    precision_config: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    footer: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONType, nullable=True)
    presentation_hints: Mapped[Optional[dict[str, Any]]] = mapped_column(
        JSONType, nullable=True
    )
    annotations: Mapped[list[Any]] = mapped_column(
        JSONType, nullable=False, server_default=text("'[]'")
    )
    generated_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        UniqueConstraint("report_id", "version_no"),
        CheckConstraint("version_no >= 1", name="version_no"),
        CheckConstraint("period_start <= period_end", name="period_order"),
        CheckConstraint(
            "lifecycle_state IN "
            "('draft','pending_review','approved','archived','revision_required')",
            name="lifecycle_state",
        ),
        Index(
            "ix_reports_entity_id_period_start_period_end_report_type",
            "entity_id",
            "period_start",
            "period_end",
            "report_type",
        ),
        Index("ix_reports_lineage_root_id", "lineage_root_id"),
    )

    sections: Mapped[list["ReportSectionORM"]] = relationship(
        back_populates="report",
        lazy="raise",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @validates("lifecycle_state")
    def _validate_lifecycle_state(self, key: str, value: str) -> str:
        """Reject regressions away from approved/archived on persisted rows."""
        previous = self.lifecycle_state
        if previous is not None and previous != value:
            if value not in _LIFECYCLE_TRANSITIONS.get(previous, frozenset()):
                raise ValueError(
                    f"illegal report lifecycle transition: {previous} -> {value}"
                )
        return value


class ReportSectionORM(Base):
    """Ordered section of a report artifact."""

    __tablename__ = "report_sections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_db_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    section_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    section_order: Mapped[int] = mapped_column(Integer, nullable=False)
    columns: Mapped[list[Any]] = mapped_column(JSONType, nullable=False)

    __table_args__ = (
        UniqueConstraint("report_db_id", "section_id"),
        Index("ix_report_sections_report_db_id_section_order", "report_db_id", "section_order"),
    )

    report: Mapped["ReportORM"] = relationship(back_populates="sections")

    rows: Mapped[list["ReportRowORM"]] = relationship(
        "ReportRowORM",
        back_populates="section",
        primaryjoin=_SECTION_ROWS_JOIN,
        viewonly=True,
        lazy="raise",
    )


class ReportRowORM(Base):
    """Single tabular row of a report section, in total-order position."""

    __tablename__ = "report_rows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_db_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    section_id: Mapped[str] = mapped_column(String(64), nullable=False)
    row_no: Mapped[int] = mapped_column(Integer, nullable=False)
    account_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    level: Mapped[Optional[int]] = mapped_column(SmallInteger, nullable=True)
    is_subtotal: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # A JSON null inside `cells` is the "no data" sentinel and must never be
    # serialized as zero; serialization is owned by the CurrencyAmount value object.
    cells: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)

    __table_args__ = (
        Index("ix_report_rows_report_db_id_section_id_row_no", "report_db_id", "section_id", "row_no"),
    )

    section: Mapped[Optional["ReportSectionORM"]] = relationship(
        "ReportSectionORM",
        back_populates="rows",
        primaryjoin=_ROW_SECTION_JOIN,
        viewonly=True,
        uselist=False,
        lazy="raise",
    )


class ReportTemplateORM(Base):
    """Versioned report template with optional recurring-generation schedule."""

    __tablename__ = "report_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    template_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    filter_schema: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    formatting: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    precision: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    superseded_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUIDType, ForeignKey("report_templates.template_id"), nullable=True
    )
    # Validated against a cron-grammar allowlist on the write path and parsed by the
    # in-process scheduler; never passed to a shell.
    schedule_cron: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    schedule_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    last_run_at: Mapped[Optional[dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_run_at: Mapped[Optional[dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint("name", "version"),
        Index(
            "ix_report_templates_name_version",
            "name",
            "version",
            postgresql_where=text("superseded_by IS NULL"),
        ),
    )


class AuditLogORM(Base):
    """Append-only, hash-chained audit event (immutable at the DB tier)."""

    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    timestamp_utc: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # Metadata only (report id, action, outcome): must never carry amounts or balances.
    payload: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONType, nullable=True)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_audit_logs_actor_id_timestamp_utc", "actor_id", "timestamp_utc"),
        Index("ix_audit_logs_action_timestamp_utc", "action", "timestamp_utc"),
        Index("ix_audit_logs_resource_id_timestamp_utc", "resource_id", "timestamp_utc"),
    )

    # Immutability is enforced by the migration's REVOKE UPDATE/DELETE plus a
    # BEFORE UPDATE OR DELETE trigger; this class only ever receives INSERTs.


class AuditOutboxORM(Base):
    """Transactional outbox row awaiting flush into the immutable audit log."""

    __tablename__ = "audit_outbox"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=0, server_default=text("0")
    )
    next_retry_at: Mapped[Optional[dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("status IN ('pending','flushed','dead')", name="status"),
        CheckConstraint("attempts >= 0", name="attempts"),
        Index(
            "ix_audit_outbox_status_next_retry_at",
            "status",
            "next_retry_at",
            postgresql_where=text("status = 'pending'"),
        ),
    )


class UserORM(Base):
    """Application user identity (minimal PII)."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    full_name: Mapped[str] = mapped_column(String(256), nullable=False)
    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    mfa_enforced: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class RoleORM(Base):
    """One of the four canonical additive roles seeded by the migration."""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


class PermissionORM(Base):
    """Single checkable permission token."""

    __tablename__ = "permissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


class UserRoleORM(Base):
    """User-to-role assignment (pair identity, no surrogate key)."""

    __tablename__ = "user_roles"

    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    assigned_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    assigned_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        PrimaryKeyConstraint("user_id", "role_id"),
        Index("ix_user_roles_role_id", "role_id"),
    )


class RolePermissionORM(Base):
    """Role-to-permission grant (pair identity, no surrogate key)."""

    __tablename__ = "role_permissions"

    role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    permission_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False
    )

    __table_args__ = (
        PrimaryKeyConstraint("role_id", "permission_id"),
        Index("ix_role_permissions_permission_id", "permission_id"),
    )


class DataRestrictionORM(Base):
    """Row-level scope (entities/accounts) a user may see in a jurisdiction."""

    __tablename__ = "data_restrictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    jurisdiction: Mapped[str] = mapped_column(String(16), nullable=False)
    entity_ids: Mapped[list[Any]] = mapped_column(
        JSONType, nullable=False, server_default=text("'[]'")
    )
    account_ids: Mapped[list[Any]] = mapped_column(
        JSONType, nullable=False, server_default=text("'[]'")
    )

    __table_args__ = (UniqueConstraint("user_id", "jurisdiction"),)


class FiscalCalendarORM(Base):
    """Per-jurisdiction fiscal period, holiday, and cutoff configuration."""

    __tablename__ = "fiscal_calendars"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    calendar_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    jurisdiction: Mapped[str] = mapped_column(String(16), nullable=False, unique=True)
    fy_start_month: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    periods: Mapped[list[Any]] = mapped_column(JSONType, nullable=False)
    holidays: Mapped[list[Any]] = mapped_column(
        JSONType, nullable=False, server_default=text("'[]'")
    )
    cutoff_tz: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint("fy_start_month BETWEEN 1 AND 12", name="fy_start_month"),
    )


class ReportArtifactORM(Base):
    """Exported file reference for a report version (bytes live in object storage)."""

    __tablename__ = "report_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    artifact_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    report_db_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("reports.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    # Object-store key resolved against the configured bucket prefix on the write
    # path; no scheme or traversal is accepted, and no file bytes are stored here.
    content_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # created_at + configured retention years, frozen at write time so retention
    # checks never join to configuration.
    retention_expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("format IN ('pdf','csv','xlsx')", name="format"),
        Index("ix_report_artifacts_report_db_id", "report_db_id"),
        Index("ix_report_artifacts_retention_expires_at", "retention_expires_at"),
    )


class GenerationJobORM(Base):
    """Async generation job state with its frozen command payload."""

    __tablename__ = "generation_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False, unique=True)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    progress_pct: Mapped[Optional[int]] = mapped_column(SmallInteger, nullable=True)
    data_snapshot_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    result_report_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)
    eta_seconds: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "state IN ('queued','running','succeeded','failed','cancelled')",
            name="state",
        ),
        CheckConstraint(
            "progress_pct IS NULL OR progress_pct BETWEEN 0 AND 100", name="progress_pct"
        ),
        Index("ix_generation_jobs_state", "state", postgresql_where=text("state = 'queued'")),
    )


class IdempotencyKeyORM(Base):
    """Generation idempotency record; caller-supplied key is the identity."""

    __tablename__ = "idempotency_keys"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    body_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # Replay payload is {report_id, job_id, status_code} only — never report rows.
    response: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONType, nullable=True)
    report_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)
    job_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUIDType, nullable=True)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("ix_idempotency_keys_expires_at", "expires_at"),)


class AppConfigurationORM(Base):
    """Config-as-data entry in a supersession version chain."""

    __tablename__ = "app_configuration"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column(String(128), nullable=False)
    value: Mapped[dict[str, Any]] = mapped_column(JSONType, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    superseded_by: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("app_configuration.id"), nullable=True
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint("key", "version"),
        Index(
            "ix_app_configuration_key",
            "key",
            postgresql_where=text("superseded_by IS NULL"),
        ),
    )


class NotificationORM(Base):
    """User-facing notification produced by report lifecycle transitions."""

    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(48), nullable=False)
    message: Mapped[str] = mapped_column(String(1024), nullable=False)
    read: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at_utc: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    read_at_utc: Mapped[Optional[dt.datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        Index("ix_notifications_user_id_read_created_at_utc", "user_id", "read", "created_at_utc"),
    )
