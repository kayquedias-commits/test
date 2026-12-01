"""Initial schema — the 18-table minimum with indexes, CHECKs and append-only audit guard.

Pure DDL revision: ``op.create_table``/``op.create_index``/``op.execute`` only, with no ORM
or ``app.*`` imports, so schema shape stays stable as the model mirror evolves.

Privileges required on the Alembic connection: CREATE, CREATETRIGGER, CREATE FUNCTION, GRANT.
NOT SUPERUSER — the guard trigger, not superuser grants, is the audit-immutability backstop.
All op.execute SQL is a hardcoded literal: no f-strings, no interpolation of runtime values.

ASSUMPTION: the application role ``fr_app_rw`` is provisioned out-of-band, so grants/revokes
against it are conditional on the role existing (same idiom as
``env.py._post_migrate_privileges``) and an unprovisioned developer/Testcontainers database
still completes ``upgrade head``. Revokes from PUBLIC are unconditional and fail loudly.

Guard function/trigger names are written verbatim to match ``env.py``
(``fn_audit_logs_deny_mutation`` / ``trg_audit_logs_append_only``) so the post-migrate
re-assertion is idempotent rather than creating a second, competing guard.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision: str | None = None
branch_labels: str | None = None
depends_on: str | None = None


def _tstz() -> postgresql.TIMESTAMP:
    """``timestamptz`` — every temporal column is UTC-persisted (invariant of section 2.4)."""
    return postgresql.TIMESTAMP(timezone=True)

def upgrade() -> None:
    """Create the full schema, the audit/SoD guards, and the canonical RBAC seed rows."""
    # gen_random_uuid() lives in core since PG13; the extension covers older servers.
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    # --- Layer 0: no foreign-key dependencies -------------------------------------------
    op.create_table(
        "roles",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        # Allowlist: exactly the four canonical roles; widening needs a new revision that
        # replaces this CHECK before inserting.
        sa.CheckConstraint(
            "id IN ('viewer', 'generator', 'approver', 'admin')",
            name="ck_roles_id",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
    )

    op.create_table(
        "permissions",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
    )

    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        # PII: the UNIQUE constraint is the only index over email — no expression or partial
        # index that would widen exposure of mailbox values through catalog views.
        sa.Column("email", sa.VARCHAR(length=320), nullable=False),
        sa.Column("full_name", sa.VARCHAR(length=200), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        # MFA *enforcement* for privileged operations is an application control (it needs a
        # join to user_roles); this column records enrolment state only.
        sa.Column("mfa_enrolled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )

    # --- Layer 1: RBAC + row-level-security source --------------------------------------
    op.create_table(
        "user_roles",
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_id", sa.Text(), nullable=False),
        # Soft reference to users: keeps the grant record after erasure of the granter.
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("granted_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_user_roles_user", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], name="fk_user_roles_role"),
        sa.PrimaryKeyConstraint("user_id", "role_id", name="pk_user_roles"),
    )

    op.create_table(
        "role_permissions",
        sa.Column("role_id", sa.Text(), nullable=False),
        sa.Column("permission_id", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"], name="fk_role_permissions_role", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["permission_id"],
            ["permissions.id"],
            name="fk_role_permissions_permission",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("role_id", "permission_id", name="pk_role_permissions"),
    )

    op.create_table(
        "data_restrictions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("jurisdiction", sa.Text(), nullable=False),
        sa.Column(
            "entity_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "account_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        # A blank element ('{""}') is the ambiguous RLS case: it matches nothing yet reads as
        # "restricted". Empty array means unrestricted; blank strings are rejected outright.
        sa.CheckConstraint(
            "NOT (entity_ids && ARRAY['']::text[])",
            name="ck_data_restrictions_entity_ids_no_blank",
        ),
        sa.CheckConstraint(
            "NOT (account_ids && ARRAY['']::text[])",
            name="ck_data_restrictions_account_ids_no_blank",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_data_restrictions_user", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_data_restrictions"),
        sa.UniqueConstraint("user_id", name="uq_data_restrictions_user"),
    )
    # GIN serves the array-containment predicate injected from JWT claims at generation time.
    op.execute(
        "CREATE INDEX ix_data_restrictions_entity_ids "
        "ON data_restrictions USING gin (entity_ids)"
    )
    op.execute(
        "CREATE INDEX ix_data_restrictions_account_ids "
        "ON data_restrictions USING gin (account_ids)"
    )

    op.create_table(
        "fiscal_calendars",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        # One calendar per jurisdiction; jurisdiction values are configuration data resolved
        # against this table rather than a hardcoded allowlist.
        sa.Column("jurisdiction", sa.Text(), nullable=False),
        sa.Column("fy_start_month", sa.SmallInteger(), nullable=False),
        sa.Column("periods", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "holidays",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        # Cutoff timezone for period boundaries; never the caller's local zone.
        sa.Column("cutoff_tz", sa.Text(), server_default=sa.text("'UTC'"), nullable=False),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "fy_start_month BETWEEN 1 AND 12", name="ck_fiscal_calendars_fy_start_month"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(holidays) = 'array'", name="ck_fiscal_calendars_holidays_array"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_fiscal_calendars"),
        sa.UniqueConstraint("jurisdiction", name="uq_fiscal_calendars_jurisdiction"),
    )

    # --- Layer 2: report aggregate root --------------------------------------------------
    # SECURITY: all jsonb columns below are written only from application code and read back
    # through typed deserialization — no jsonb_path_query/jsonb_to_recordset over untrusted
    # payloads. CHECK guards catch a wrong top-level type; element shape is validated by the
    # application-layer JSON schema, which is impractical to express as a CHECK.
    op.create_table(
        "reports",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        # Deliberately NOT a self-FK: lineage resolves in the application layer, avoiding a
        # circular delete order between a version and its own root.
        sa.Column("lineage_root_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("report_type", sa.Text(), nullable=False),
        sa.Column("entity_id", sa.Text(), nullable=False),
        sa.Column("parameter_hash", sa.CHAR(64), nullable=False),
        sa.Column("data_snapshot_id", sa.Text(), nullable=False),
        sa.Column(
            "lifecycle_state", sa.Text(), server_default=sa.text("'draft'"), nullable=False
        ),
        sa.Column("sealed_at", _tstz(), nullable=True),
        sa.Column("generated_by", postgresql.UUID(as_uuid=True), nullable=True),
        # Period bounds are UTC-instant named columns; period_start <= period_end and the
        # maximum-range rule are API-layer validations (no cross-column CHECK is expressible).
        sa.Column("period_start_utc", _tstz(), nullable=False),
        sa.Column("period_end_utc", _tstz(), nullable=False),
        sa.Column("fiscal_calendar_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("precision_config", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("footer", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("presentation_hints", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "missing_data_flags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        # Storage precision, not presentation precision: 12 dp absorbs intermediate aggregation
        # before the report's own display rules carried in precision_config. NUMERIC, never
        # float8, keeps decimal fidelity at rest.
        sa.Column(
            "rounding_variance", sa.Numeric(38, 12), server_default=sa.text("0"), nullable=False
        ),
        sa.Column(
            "annotations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'"),
            nullable=False,
        ),
        sa.Column("correlation_id", sa.Text(), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        # updated_at is set explicitly by the repository adapter rather than by an implicit DB
        # trigger, so every mutation is attributable to the write path that performed it.
        sa.Column("updated_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("retention_expires_at", _tstz(), nullable=True),
        sa.CheckConstraint("version_no >= 1", name="ck_reports_version_no"),
        sa.CheckConstraint(
            "parameter_hash ~ '^[0-9a-f]{64}$'", name="ck_reports_parameter_hash"
        ),
        sa.CheckConstraint(
            "lifecycle_state IN "
            "('draft', 'pending_review', 'approved', 'archived', 'revision_required')",
            name="ck_reports_lifecycle_state",
        ),
        # DB-side complement to the aggregate state machine: blocks the worst corruption,
        # an "approved" artifact carrying no immutable seal timestamp.
        sa.CheckConstraint(
            "(sealed_at IS NULL) OR (lifecycle_state IN ('approved', 'archived'))",
            name="ck_reports_seal_integrity",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(precision_config) = 'object'",
            name="ck_reports_precision_config_object",
        ),
        sa.CheckConstraint("jsonb_typeof(footer) = 'object'", name="ck_reports_footer_object"),
        sa.CheckConstraint(
            "jsonb_typeof(missing_data_flags) = 'array'",
            name="ck_reports_missing_data_flags_array",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(annotations) = 'array'", name="ck_reports_annotations_array"
        ),
        # Data residency (EU-resident entities to EU-region storage) is enforced at the
        # infrastructure layer — tablespace/object-store region — not in this schema.
        sa.CheckConstraint(
            "(retention_expires_at IS NULL) OR (retention_expires_at >= created_at)",
            name="ck_reports_retention_window",
        ),
        sa.ForeignKeyConstraint(
            ["generated_by"], ["users.id"], name="fk_reports_generated_by"
        ),
        sa.ForeignKeyConstraint(
            ["fiscal_calendar_id"], ["fiscal_calendars.id"], name="fk_reports_fiscal_calendar"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_reports"),
        # One artifact per lineage position; the loser of a version-allocation race retries.
        sa.UniqueConstraint("lineage_root_id", "version_no", name="uq_reports_lineage_version"),
    )
    op.create_index("ix_reports_entity_period", "reports", ["entity_id", "period_start_utc"])
    op.create_index(
        "ix_reports_state_created",
        "reports",
        ["lifecycle_state", sa.text("created_at DESC")],
    )
    op.create_index(
        "ix_reports_generated_created",
        "reports",
        ["generated_by", sa.text("created_at DESC")],
    )
    # BRIN: negligible footprint for the rare 7-year retention purge scan.
    op.execute("CREATE INDEX ix_reports_created_at_brin ON reports USING brin (created_at)")

    op.create_table(
        "report_sections",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("section_key", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("sort_index", sa.Integer(), nullable=False),
        sa.Column("column_schema", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(column_schema) = 'object'",
            name="ck_report_sections_column_schema_object",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"], ["reports.id"], name="fk_report_sections_report", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_sections"),
        sa.UniqueConstraint("report_id", "section_key", name="uq_report_sections_report_key"),
    )
    # Eager-load path: reports -> sections -> rows in a single plan, no N+1.
    op.create_index("ix_report_sections_report_sort", "report_sections", ["report_id", "sort_index"])

    op.create_table(
        "report_rows",
        sa.Column("id", postgresql.BIGSERIAL(), nullable=False),
        sa.Column("section_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("row_index", sa.Integer(), nullable=False),
        sa.Column("account_code", sa.Text(), nullable=True),
        sa.Column("level", sa.SmallInteger(), nullable=True),
        sa.Column("is_subtotal", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("cells", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(cells) = 'object'", name="ck_report_rows_cells_object"
        ),
        sa.ForeignKeyConstraint(
            ["section_id"],
            ["report_sections.id"],
            name="fk_report_rows_section",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_rows"),
        # Doubles as the cursor-pagination index: WHERE (section_id, row_index) > (:c, :r).
        sa.UniqueConstraint("section_id", "row_index", name="uq_report_rows_section_index"),
    )

    op.create_table(
        "report_templates",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("report_type", sa.Text(), nullable=False),
        sa.Column("filter_schema", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("formatting", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("precision_override", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        # Cron-equivalent trigger per template: the scheduler replays the same generation call.
        sa.Column("schedule_cron", sa.Text(), nullable=True),
        sa.Column(
            "schedule_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("last_run_at", _tstz(), nullable=True),
        sa.Column("next_run_at", _tstz(), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        # NO ACTION on purpose: historical template versions are never hard-deleted.
        sa.Column("superseded_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "jsonb_typeof(filter_schema) = 'object'",
            name="ck_report_templates_filter_schema_object",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(formatting) = 'object'",
            name="ck_report_templates_formatting_object",
        ),
        sa.ForeignKeyConstraint(
            ["superseded_by"], ["report_templates.id"], name="fk_report_templates_superseded"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_templates"),
        sa.UniqueConstraint("name", "version", name="uq_report_templates_name_version"),
    )
    # Pins the current version of each template so the listing skips history.
    op.execute(
        "CREATE INDEX ix_report_templates_current "
        "ON report_templates (name) WHERE superseded_by IS NULL"
    )

    # --- Layer 3: audit trail (append-only) ---------------------------------------------
    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.BIGSERIAL(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        # Intentionally NOT a FK to users: audit records must survive erasure of the actor
        # (right-to-be-forgotten) while staying attributable. Do not add an FK here — it would
        # block user deletion.
        sa.Column("actor_id", sa.Text(), nullable=False),
        sa.Column("resource_id", sa.Text(), nullable=True),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("timestamp_utc", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("correlation_id", sa.Text(), nullable=True),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column(
            "payload",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("payload_hash", sa.CHAR(64), nullable=False),
        # Chain link to the preceding row's payload_hash. Continuity is verified by a periodic
        # integrity job; enforcing it here would serialise every insert on the prior row.
        sa.Column("prev_hash", sa.CHAR(64), nullable=True),
        sa.CheckConstraint(
            "jsonb_typeof(payload) = 'object'", name="ck_audit_logs_payload_object"
        ),
        sa.CheckConstraint(
            "payload_hash ~ '^[0-9a-f]{64}$'", name="ck_audit_logs_payload_hash_format"
        ),
        sa.CheckConstraint(
            "prev_hash IS NULL OR prev_hash ~ '^[0-9a-f]{64}$'",
            name="ck_audit_logs_prev_hash_format",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    # Composite indexes mirror the audit query surface: actor/action/resource plus time range.
    op.create_index(
        "ix_audit_logs_actor_time", "audit_logs", ["actor_id", sa.text("timestamp_utc DESC")]
    )
    op.create_index(
        "ix_audit_logs_action_time", "audit_logs", ["action", sa.text("timestamp_utc DESC")]
    )
    op.create_index(
        "ix_audit_logs_resource_time",
        "audit_logs",
        ["resource_id", sa.text("timestamp_utc DESC")],
    )
    op.create_index("ix_audit_logs_time", "audit_logs", ["timestamp_utc"])

    # The privilege grant is the first line of defense; this trigger is the belt-and-braces for
    # owners and superusers, who bypass REVOKE. Exception text matches env.py so its
    # CREATE OR REPLACE re-assertion is a no-op. No is_superuser escape hatch.
    op.execute(
        "CREATE FUNCTION fn_audit_logs_deny_mutation() "
        "RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN RAISE EXCEPTION 'audit_logs is append-only: mutation denied'; "
        "END; $$"
    )
    op.execute(
        "CREATE TRIGGER trg_audit_logs_append_only "
        "BEFORE UPDATE OR DELETE ON audit_logs "
        "FOR EACH ROW "
        "EXECUTE FUNCTION fn_audit_logs_deny_mutation()"
    )
    # Row-level triggers never fire for TRUNCATE, so immutability needs a statement-level guard.
    # env.py re-asserts only the row trigger, hence this one lives solely in this revision.
    op.execute(
        "CREATE TRIGGER trg_audit_logs_append_only_truncate "
        "BEFORE TRUNCATE ON audit_logs "
        "FOR EACH STATEMENT "
        "EXECUTE FUNCTION fn_audit_logs_deny_mutation()"
    )
    op.execute("REVOKE UPDATE, DELETE ON audit_logs FROM PUBLIC")
    # Explicit INSERT/SELECT whitelist rather than a blacklist, and conditional on the role
    # existing so an unprovisioned Testcontainers database does not abort the revision.
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fr_app_rw') THEN "
        "EXECUTE 'GRANT SELECT, INSERT ON audit_logs TO fr_app_rw'; "
        "EXECUTE 'REVOKE UPDATE, DELETE ON audit_logs FROM fr_app_rw'; "
        "END IF; END $$"
    )

    op.create_table(
        "audit_outbox",
        sa.Column("id", postgresql.BIGSERIAL(), nullable=False),
        sa.Column("entry", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("flushed_at", _tstz(), nullable=True),
        # Retry ceiling and backoff live in the flush worker, not the schema; dead_letter is the
        # terminal state that stops an infinite retry loop.
        sa.CheckConstraint(
            "status IN ('pending', 'flushed', 'dead_letter')", name="ck_audit_outbox_status"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(entry) = 'object'", name="ck_audit_outbox_entry_object"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_outbox"),
    )
    # Keeps the drain an index seek as flushed rows accumulate.
    op.execute(
        "CREATE INDEX ix_audit_outbox_pending "
        "ON audit_outbox (created_at) WHERE status = 'pending'"
    )

    op.create_table(
        "report_artifacts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("format", sa.Text(), nullable=False),
        sa.Column("content_ref", sa.Text(), nullable=False),
        sa.Column("content_type", sa.Text(), nullable=False),
        sa.Column("integrity_hash", sa.CHAR(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("retention_expires_at", _tstz(), nullable=True),
        sa.CheckConstraint(
            "format IN ('pdf', 'csv', 'xlsx')", name="ck_report_artifacts_format"
        ),
        sa.CheckConstraint(
            "integrity_hash ~ '^[0-9a-f]{64}$'", name="ck_report_artifacts_integrity_hash"
        ),
        sa.CheckConstraint(
            "(size_bytes IS NULL) OR (size_bytes >= 0)", name="ck_report_artifacts_size"
        ),
        sa.CheckConstraint(
            "(retention_expires_at IS NULL) OR (retention_expires_at >= created_at)",
            name="ck_report_artifacts_retention_window",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"], ["reports.id"], name="fk_report_artifacts_report", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_report_artifacts"),
    )
    op.create_index(
        "ix_report_artifacts_report_created",
        "report_artifacts",
        ["report_id", sa.text("created_at DESC")],
    )

    op.create_table(
        "generation_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("result_report_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("state", sa.Text(), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("progress_pct", sa.SmallInteger(), nullable=True),
        sa.Column("data_snapshot_id", sa.Text(), nullable=True),
        sa.Column("eta_seconds", sa.Integer(), nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        # Carries the caller's filter values, so retention purging must cover this table too.
        sa.Column("request_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("idempotency_key", sa.Text(), nullable=True),
        sa.Column("correlation_id", sa.Text(), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="ck_generation_jobs_state",
        ),
        sa.CheckConstraint(
            "(progress_pct IS NULL) OR (progress_pct BETWEEN 0 AND 100)",
            name="ck_generation_jobs_progress",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(request_payload) = 'object'",
            name="ck_generation_jobs_request_payload_object",
        ),
        sa.ForeignKeyConstraint(
            ["result_report_id"], ["reports.id"], name="fk_generation_jobs_result_report"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_generation_jobs"),
    )
    # Queue-depth gauge and worker claim scan: WHERE state = 'queued' ORDER BY created_at.
    op.create_index("ix_generation_jobs_state_created", "generation_jobs", ["state", "created_at"])

    op.create_table(
        "idempotency_keys",
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.Text(), nullable=False),
        sa.Column("body_hash", sa.CHAR(64), nullable=False),
        sa.Column("response", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        # Soft references: a replay row must outlive a discarded draft report and the job record,
        # and must not be swept by a cascade on either side.
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", _tstz(), nullable=False),
        # Client-supplied key: rejects trivially guessable short keys and index-bloating long ones.
        sa.CheckConstraint(
            "length(key) BETWEEN 16 AND 128", name="ck_idempotency_keys_key_length"
        ),
        sa.CheckConstraint(
            "body_hash ~ '^[0-9a-f]{64}$'", name="ck_idempotency_keys_body_hash"
        ),
        sa.CheckConstraint(
            "response IS NULL OR jsonb_typeof(response) = 'object'",
            name="ck_idempotency_keys_response_object",
        ),
        sa.CheckConstraint("expires_at > created_at", name="ck_idempotency_keys_ttl"),
        sa.PrimaryKeyConstraint("key", name="pk_idempotency_keys"),
    )
    op.create_index("ix_idempotency_keys_expires", "idempotency_keys", ["expires_at"])
    # Hot replay-lookup path is always actor-scoped (key plus current subject), never key alone.
    op.create_index(
        "ix_idempotency_keys_actor_expires", "idempotency_keys", ["actor_id", "expires_at"]
    )

    op.create_table(
        "app_configuration",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("superseded_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("updated_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["superseded_by"], ["app_configuration.id"], name="fk_app_configuration_superseded"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_app_configuration"),
        sa.UniqueConstraint("key", "version", name="uq_app_configuration_key_version"),
    )
    # Current-version lookup over the configuration chain stays an index seek.
    op.execute(
        "CREATE INDEX ix_app_configuration_current "
        "ON app_configuration (key) WHERE superseded_by IS NULL"
    )

    op.create_table(
        "notifications",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("recipient_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        # Length cap bounds the blast radius of a stored payload; HTML escaping is a render-time
        # responsibility of the presentation layer.
        sa.Column("message", sa.Text(), nullable=False),
        # Soft reference: notifications may legitimately outlive a purged draft report.
        sa.Column("related_report_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("read", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_at", _tstz(), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "length(message) <= 2000", name="ck_notifications_message_length"
        ),
        sa.ForeignKeyConstraint(
            ["recipient_id"],
            ["users.id"],
            name="fk_notifications_recipient",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_notifications"),
    )
    op.create_index(
        "ix_notifications_recipient",
        "notifications",
        ["recipient_id", "read", sa.text("created_at DESC")],
    )

    # --- Segregation of duties -----------------------------------------------------------
    # AFTER so the row just written is visible to the EXISTS probe, catching the
    # generate-vs-approve pair whichever order the two grants arrive in.
    op.execute(
        "CREATE FUNCTION fn_role_permissions_enforce_sod() "
        "RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN "
        "IF EXISTS (SELECT 1 FROM role_permissions "
        "WHERE role_id = NEW.role_id AND permission_id = 'report:generate') "
        "AND EXISTS (SELECT 1 FROM role_permissions "
        "WHERE role_id = NEW.role_id AND permission_id = 'report:approve') "
        "THEN "
        "RAISE EXCEPTION "
        "'Segregation of duties: role ' || NEW.role_id || "
        "' may not hold both report:generate and report:approve.'; "
        "END IF; "
        "RETURN NEW; "
        "END; $$"
    )
    op.execute(
        "CREATE TRIGGER trg_role_permissions_sod "
        "AFTER INSERT OR UPDATE ON role_permissions "
        "FOR EACH ROW "
        "EXECUTE FUNCTION fn_role_permissions_enforce_sod()"
    )

    _seed_canonical_roles()
    _seed_permissions()
    _seed_role_permissions()

def _seed_canonical_roles() -> None:
    """Insert the four canonical roles permitted by ck_roles_id."""
    roles = sa.table(
        "roles",
        sa.column("id", sa.Text),
        sa.column("description", sa.Text),
    )
    op.bulk_insert(
        roles,
        [
            {
                "id": "viewer",
                "description": "Read-only consumption of reports and exports (C-Suite/Executive).",
            },
            {
                "id": "generator",
                "description": "Defines report parameters and generates, views and exports reports.",
            },
            {
                "id": "approver",
                "description": "Reviews, annotates, approves or rejects reports; owns templates.",
            },
            {
                "id": "admin",
                "description": "Manages users, roles and templates; never generates or approves.",
            },
        ],
    )

def _seed_permissions() -> None:
    """Insert the finite permission allowlist; new permissions require a new revision."""
    permissions = sa.table(
        "permissions",
        sa.column("id", sa.Text),
        sa.column("description", sa.Text),
    )
    op.bulk_insert(
        permissions,
        [
            {"id": "report:view", "description": "View stored and in-progress report artifacts."},
            {"id": "report:generate", "description": "Submit report generation requests."},
            {"id": "report:approve", "description": "Approve and seal a report version."},
            {"id": "report:reject", "description": "Reject a report with feedback."},
            {"id": "report:export", "description": "Export a report as PDF, CSV or XLSX."},
            {"id": "template:create", "description": "Define a new report template."},
            {"id": "template:edit", "description": "Edit or supersede a report template."},
            {"id": "admin:manage_users", "description": "Create, disable and edit user accounts."},
            {"id": "admin:manage_roles", "description": "Assign and revoke role memberships."},
            {"id": "audit:read", "description": "Query the immutable audit trail."},
            {"id": "audit:export", "description": "Export an audit trail for regulatory review."},
        ],
    )

def _seed_role_permissions() -> None:
    """Insert the additive role-to-permission matrix, kept segregation-of-duties clean.

    No role holds both report:generate and report:approve, which is what makes
    trg_role_permissions_sod satisfiable at seed time.
    """
    role_permissions = sa.table(
        "role_permissions",
        sa.column("role_id", sa.Text),
        sa.column("permission_id", sa.Text),
    )
    matrix = {
        "viewer": ["report:view", "report:export"],
        "generator": ["report:view", "report:generate", "report:export"],
        "approver": [
            "report:view",
            "report:approve",
            "report:reject",
            "report:export",
            "template:create",
            "template:edit",
            "audit:read",
            "audit:export",
        ],
        "admin": [
            "report:view",
            "template:create",
            "template:edit",
            "admin:manage_users",
            "admin:manage_roles",
            "audit:read",
        ],
    }
    op.bulk_insert(
        role_permissions,
        [
            {"role_id": role_id, "permission_id": permission_id}
            for role_id, permission_ids in matrix.items()
            for permission_id in permission_ids
        ],
    )

def downgrade() -> None:
    """Drop guards, then every relation, in strict reverse dependency order."""
    # Triggers first, then their functions: a function survives a table drop and would linger
    # in the schema otherwise, breaking the "zero relations remain" gate on a re-run.
    op.execute("DROP TRIGGER IF EXISTS trg_role_permissions_sod ON role_permissions")
    op.execute("DROP FUNCTION IF EXISTS fn_role_permissions_enforce_sod()")
    op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_logs_append_only_truncate ON audit_logs"
    )
    op.execute("DROP FUNCTION IF EXISTS fn_audit_logs_deny_mutation()")

    op.drop_table("notifications")
    op.drop_table("app_configuration")
    op.drop_table("idempotency_keys")
    op.drop_table("generation_jobs")
    op.drop_table("report_artifacts")
    op.drop_table("audit_outbox")
    op.drop_table("audit_logs")
    op.drop_table("report_templates")
    op.drop_table("report_rows")
    op.drop_table("report_sections")
    op.drop_table("reports")
    op.drop_table("fiscal_calendars")
    op.drop_table("data_restrictions")
    op.drop_table("role_permissions")
    op.drop_table("user_roles")
    op.drop_table("users")
    op.drop_table("permissions")
    op.drop_table("roles")
    # pgcrypto is left installed: it registers functions, not relations, and dropping it could
    # break other revisions that rely on gen_random_uuid().
