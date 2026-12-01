"""SQL adapter for the ``ReportTemplate`` aggregate (Template & Configuration).

Implements the ``ReportTemplateRepository`` port against the relational
supersession chain in ``report_templates``:

* A content change never mutates the prior row: :meth:`add_version` inserts
  the new version and stamps the previous row's ``superseded_by`` inside the
  caller's Unit-of-Work transaction (the adapter never commits). The
  migration's partial unique index on ``(name) WHERE superseded_by IS NULL``
  is the authoritative single-current gate; a losing concurrent writer is
  surfaced as a typed retryable error, never swallowed.
* :meth:`set_schedule` is operational bookkeeping only — it writes schedule
  columns on the current row and never touches ``version``/``superseded_by``,
  keeping the version chain a pure content-provenance record.
* JSONB value-object payloads are (de)serialized here — the ORM classes and
  raw JSON dicts never escape this module. A malformed persisted payload is a
  loud ``TemplateValidationError`` carrying ``template_id`` context; corrupt
  configuration is never silently defaulted (section 2.4 determinism).
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Any, Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.application.ports.repositories import Page, ReportTemplateRepository
from app.domain.entities.report_template import (
    FilterSchema,
    FormattingConfig,
    ReportTemplate,
    ScheduleConfig,
    TemplateValidationError,
)
from app.infrastructure.db.models import ReportTemplateORM

_MAX_PAGE_LIMIT = 200
_NAME_MAX = 256
# Mirrors the aggregate's identifier allowlist; the DB CHECK constraint is the
# backstop, not the first line of defense (fail-fast principle).
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-.:]{0,127}")


def _validation(message: str, code: str, **context: Any) -> TemplateValidationError:
    """Build a typed adapter error; payloads never ride in the message."""
    return TemplateValidationError(message, code, context)


def _encode(value: Any) -> Any:
    """Render a value object into JSON-stable primitives, deterministically."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, Decimal):
        # Plain fixed notation only: equal Decimals must render byte-identical,
        # which exponent forms do not guarantee.
        return format(value, "f")
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Enum):
        return _encode(value.value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _encode(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, Mapping):
        if any(type(key) is not str for key in value):
            raise _validation(
                "Template configuration is malformed.",
                "TEMPLATE_CONFIG_CORRUPT",
                field="config",
            )
        return {key: _encode(item) for key, item in value.items()}
    if isinstance(value, (frozenset, set)):
        # Unordered containers must not leak iteration order into the payload;
        # byte-stable round-trip feeds template-derived idempotency keys.
        return sorted((_encode(item) for item in value), key=repr)
    if isinstance(value, Sequence):
        return [_encode(item) for item in value]
    if isinstance(value, float):
        # IEEE-754 floats are banned from the fixed-point pipeline; a float in
        # a config VO means a programming error at the domain boundary.
        raise _validation(
            "Template configuration contains a float.",
            "TEMPLATE_CONFIG_CORRUPT",
            field="config",
        )
    raise _validation(
        "Template configuration contains an unsupported value.",
        "TEMPLATE_CONFIG_CORRUPT",
        field="config",
        type=type(value).__name__,
    )


def _decode_dataclass(cls: type, payload: Any, column: str, template_id: str) -> Any:
    """Rebuild a frozen VO from its persisted mapping with strict allowlisting.

    Unknown keys are refused outright (CWE-502: never hydrate untrusted
    structures); per-field legality is delegated to the VO's own validation.
    """
    if not isinstance(payload, Mapping) or not dataclasses.is_dataclass(cls):
        raise _validation(
            "Template configuration is malformed.",
            "TEMPLATE_CONFIG_CORRUPT",
            template_id=template_id,
            column=column,
        )
    field_names = {field.name for field in dataclasses.fields(cls)}
    if set(payload) - field_names:
        raise _validation(
            "Template configuration contains unknown fields.",
            "TEMPLATE_CONFIG_CORRUPT",
            template_id=template_id,
            column=column,
        )
    try:
        return cls(**payload)
    except Exception as exc:
        # Field names only in context; the persisted payload stays in the DB.
        raise _validation(
            "Template configuration failed to reconstruct.",
            "TEMPLATE_CONFIG_CORRUPT",
            template_id=template_id,
            column=column,
            reason=type(exc).__name__,
        ) from None


class SqlTemplateRepository(ReportTemplateRepository):
    """Persistence adapter owning the template supersession chain and mapping."""

    def __init__(self, session: Session) -> None:
        self._session = session

    # ------------------------------------------------------------------ reads

    def get(self, template_id: str, version: int | None = None) -> ReportTemplate:
        """Resolve a template by stable id — current version unless pinned."""
        key = self._as_uuid(template_id)
        stmt = select(ReportTemplateORM).where(ReportTemplateORM.template_id == key)
        if version is None:
            stmt = stmt.where(ReportTemplateORM.superseded_by.is_(None))
        else:
            if type(version) is not int or version < 1:
                raise _validation(
                    "Template version must be a positive integer.",
                    "TEMPLATE_VERSION_INVALID",
                    template_id=template_id,
                )
            stmt = stmt.where(ReportTemplateORM.version == version)
        row = (
            self._session.execute(
                stmt.order_by(ReportTemplateORM.version.desc()).limit(1)
            )
            .scalars()
            .one_or_none()
        )
        if row is None:
            raise _validation(
                "Template version was not found.",
                "TEMPLATE_NOT_FOUND",
                template_id=template_id,
                version=version,
            )
        return self._to_domain(row)

    def get_current(self, name: str) -> ReportTemplate:
        """Resolve the single current version of a template by name."""
        if type(name) is not str or not name or len(name) > _NAME_MAX:
            raise _validation(
                "Template name is not a valid identifier.",
                "TEMPLATE_NAME_INVALID",
                column="name",
            )
        row = (
            self._session.execute(
                select(ReportTemplateORM)
                .where(
                    ReportTemplateORM.name == name,
                    ReportTemplateORM.superseded_by.is_(None),
                )
                .order_by(ReportTemplateORM.version.desc())
                .limit(1)
            )
            .scalars()
            .one_or_none()
        )
        if row is None:
            raise _validation(
                "Template was not found.",
                "TEMPLATE_NOT_FOUND",
                name=name,
            )
        return self._to_domain(row)

    def list_page(self, cursor: str | None, limit: int) -> Page[ReportTemplate]:
        """Bounded-set listing of current versions with offset-style paging."""
        offset = self._decode_cursor(cursor)
        page_size = self._clamp_limit(limit)
        rows = (
            self._session.execute(
                select(ReportTemplateORM)
                .where(ReportTemplateORM.superseded_by.is_(None))
                .order_by(
                    ReportTemplateORM.name.asc(),
                    ReportTemplateORM.created_at_utc.desc(),
                    ReportTemplateORM.version.desc(),
                )
                .offset(offset)
                .limit(page_size + 1)
            )
            .scalars()
            .all()
        )
        has_more = len(rows) > page_size
        items = [self._to_domain(row) for row in rows[:page_size]]
        return Page(
            items=items,
            next_cursor=str(offset + len(items)) if has_more else None,
            has_more=has_more,
        )

    # ----------------------------------------------------------------- writes

    def add_version(self, template: ReportTemplate, actor_id: str) -> ReportTemplate:
        """Insert a new current version and close the previous row's chain link.

        Runs in the caller's UoW transaction: the two writes (INSERT new row,
        UPDATE prior row's ``superseded_by``) share one flush, and the commit
        boundary stays with the use case. A concurrent edit that collides with
        the partial unique index surfaces as a retryable typed error — the
        adapter never retries and never commits.
        """
        if (
            type(actor_id) is not str
            or not actor_id
            or _ID_RE.fullmatch(actor_id) is None
        ):
            # Audit attribution must never be defaulted on the write path.
            raise _validation(
                "Actor identifier is not a canonical identifier.",
                "TEMPLATE_ACTOR_INVALID",
            )
        if (
            type(template.name) is not str
            or not template.name
            or len(template.name) > _NAME_MAX
        ):
            raise _validation(
                "Template name is not a valid identifier.",
                "TEMPLATE_NAME_INVALID",
                column="name",
            )
        key = self._as_uuid(template.template_id)

        # Lock the current row of this name: serializes concurrent editors and
        # resolves the prior version this chain must continue from.
        previous = (
            self._session.execute(
                select(ReportTemplateORM)
                .where(
                    ReportTemplateORM.name == template.name,
                    ReportTemplateORM.superseded_by.is_(None),
                )
                .order_by(ReportTemplateORM.version.desc())
                .limit(1)
                .with_for_update()
            )
            .scalars()
            .one_or_none()
        )
        if previous is None:
            if template.version != 1:
                raise _validation(
                    "First version of a template must be version 1.",
                    "TEMPLATE_VERSION_DISCONTINUITY",
                    template_id=template.template_id,
                    version=template.version,
                )
        else:
            # The aggregate owns version arithmetic (supersede_with); the
            # adapter only refuses a chain discontinuity reaching the store.
            if template.version != previous.version + 1:
                raise _validation(
                    "Template version does not continue the chain.",
                    "TEMPLATE_VERSION_DISCONTINUITY",
                    template_id=template.template_id,
                    version=template.version,
                    expected=previous.version + 1,
                )
            # The stable external id aliases every version of the chain.
            key = previous.template_id

        row = ReportTemplateORM(
            template_id=key,
            name=template.name,
            report_type=template.report_type,
            filter_schema=_encode(template.filter_schema),
            formatting=_encode(template.formatting),
            precision=_encode(getattr(template, "precision", None) or {}),
            version=template.version,
            superseded_by=None,
            schedule_cron=None if template.schedule is None else template.schedule.cron,
            schedule_enabled=(
                False if template.schedule is None else bool(template.schedule.enabled)
            ),
            last_run_at=(
                None if template.schedule is None else template.schedule.last_run_at_utc
            ),
            next_run_at=(
                None if template.schedule is None else template.schedule.next_run_at_utc
            ),
            created_by=actor_id,
            created_at_utc=template.created_at_utc,
            updated_at_utc=template.updated_at_utc,
        )
        self._session.add(row)
        try:
            self._session.flush()
            if previous is not None:
                # Non-NULL marks the row historical; the aggregate rebuilds its
                # "<template_id>:v<version>" pointer from (template_id, version)
                # on load because the chain is contiguous by construction.
                previous.superseded_by = row.template_id
                previous.updated_at_utc = template.updated_at_utc
                self._session.flush()
        except IntegrityError as exc:
            # The partial unique index IS the concurrency gate: exactly one
            # current row per name survives. The loser gets a typed, retryable
            # error; the caller's transaction rolls back and retries cleanly.
            raise _validation(
                "Template was modified concurrently; retry the edit.",
                "TEMPLATE_CONCURRENT_EDIT",
                template_id=template.template_id,
                name=template.name,
                retryable=True,
            ) from exc
        return self._to_domain(row)

    def set_schedule(
        self,
        template_id: str,
        cron: str | None,
        enabled: bool,
        last_run_at: datetime | None = None,
        next_run_at: datetime | None = None,
    ) -> ReportTemplate:
        """Update schedule bookkeeping on the current row — never a new version.

        Operational state (run timestamps, enable toggle) lives outside the
        version chain; content edits to the cron expression itself reach this
        table through ``add_version``. A supplied cron is validated through the
        domain grammar before it is persisted, so nothing that could feed a
        scheduler shell ever lands in the column (CWE-78 defense-in-depth).
        """
        key = self._as_uuid(template_id)
        for value, field_name in (
            (last_run_at, "last_run_at"),
            (next_run_at, "next_run_at"),
        ):
            if value is not None and (
                type(value) is not datetime
                or value.tzinfo is None
                or value.tzinfo.utcoffset(value) is None
            ):
                raise _validation(
                    "Schedule timestamps must be timezone-aware.",
                    "TEMPLATE_TIMESTAMP_NAIVE",
                    field=field_name,
                )

        row = self._get_current_row(key)
        effective_cron = cron if cron is not None else row.schedule_cron
        if enabled and not effective_cron:
            raise _validation(
                "A cron expression is required to enable a schedule.",
                "INVALID_CRON_EXPRESSION",
                field="cron",
                template_id=template_id,
            )
        if cron is not None:
            # Construction is the validation: ScheduleConfig enforces the
            # five-field allowlist grammar and rejects shell metacharacters.
            ScheduleConfig(
                cron=cron,
                enabled=bool(enabled),
                jurisdiction=None,
                timezone="UTC",
                last_run_at_utc=None,
                next_run_at_utc=None,
                last_outcome="idle",
            )

        row.schedule_cron = effective_cron
        row.schedule_enabled = bool(enabled)
        if last_run_at is not None:
            row.last_run_at = last_run_at
        if next_run_at is not None:
            row.next_run_at = next_run_at
        self._session.flush()
        return self._to_domain(row)

    # --------------------------------------------------------------- internals

    def _get_current_row(self, key: uuid.UUID) -> ReportTemplateORM:
        """Fetch and row-lock the current version of a template id."""
        row = (
            self._session.execute(
                select(ReportTemplateORM)
                .where(
                    ReportTemplateORM.template_id == key,
                    ReportTemplateORM.superseded_by.is_(None),
                )
                .order_by(ReportTemplateORM.version.desc())
                .limit(1)
                .with_for_update()
            )
            .scalars()
            .one_or_none()
        )
        if row is None:
            raise _validation(
                "Template was not found.",
                "TEMPLATE_NOT_FOUND",
                template_id=str(key),
            )
        return row

    @staticmethod
    def _as_uuid(template_id: str) -> uuid.UUID:
        """Coerce the stable external id; garbage identifiers fail as validation."""
        if type(template_id) is not str or _ID_RE.fullmatch(template_id) is None:
            raise _validation(
                "Template identifier is not a canonical identifier.",
                "TEMPLATE_ID_INVALID",
            )
        try:
            return uuid.UUID(template_id)
        except ValueError:
            raise _validation(
                "Template identifier is not a canonical identifier.",
                "TEMPLATE_ID_INVALID",
                template_id=template_id,
            ) from None

    @staticmethod
    def _decode_cursor(cursor: str | None) -> int:
        """Coerce the bounded-set cursor to a typed integer offset (CWE-89)."""
        if cursor is None or cursor == "":
            return 0
        try:
            offset = int(cursor)
        except (TypeError, ValueError):
            raise _validation(
                "Listing cursor is not valid.",
                "TEMPLATE_CURSOR_INVALID",
            ) from None
        if offset < 0:
            raise _validation(
                "Listing cursor is not valid.",
                "TEMPLATE_CURSOR_INVALID",
            )
        return offset

    @staticmethod
    def _clamp_limit(limit: int) -> int:
        """Hard floor/ceiling on page size; the API layer is the first gate."""
        try:
            size = int(limit)
        except (TypeError, ValueError):
            raise _validation(
                "Listing limit is not valid.",
                "TEMPLATE_LIMIT_INVALID",
            ) from None
        return min(max(size, 1), _MAX_PAGE_LIMIT)

    def _to_domain(self, row: ReportTemplateORM) -> ReportTemplate:
        """Materialize the aggregate from one persisted row, loudly on corruption."""
        template_id = str(row.template_id)
        filter_schema = _decode_dataclass(
            FilterSchema, row.filter_schema, "filter_schema", template_id
        )
        formatting = _decode_dataclass(
            FormattingConfig, row.formatting, "formatting", template_id
        )
        if not isinstance(row.precision, Mapping):
            raise _validation(
                "Template configuration is malformed.",
                "TEMPLATE_CONFIG_CORRUPT",
                template_id=template_id,
                column="precision",
            )
        schedule = self._schedule_from_row(row)
        # Contiguous chain: a historical row is always superseded by the very
        # next version, matching the aggregate's pointer format.
        superseded_by = (
            None if row.superseded_by is None else f"{template_id}:v{row.version + 1}"
        )
        return ReportTemplate(
            template_id=template_id,
            name=row.name,
            description="",
            report_type=row.report_type,
            filter_schema=filter_schema,
            formatting=formatting,
            schedule=schedule,
            version=row.version,
            superseded_by=superseded_by,
            created_by=row.created_by,
            created_at_utc=row.created_at_utc,
            updated_at_utc=row.updated_at_utc,
            active=row.superseded_by is None,
        )

    @staticmethod
    def _schedule_from_row(row: ReportTemplateORM) -> ScheduleConfig | None:
        """Rebuild schedule config from its operational columns."""
        if row.schedule_cron is None:
            if row.schedule_enabled:
                raise _validation(
                    "Enabled schedule has no cron expression.",
                    "TEMPLATE_CONFIG_CORRUPT",
                    template_id=str(row.template_id),
                    column="schedule_cron",
                )
            return None
        # Timezone/jurisdiction/outcome are scheduler-side bookkeeping not
        # mirrored in this schema; canonical defaults preserve reconstructability.
        return ScheduleConfig(
            cron=row.schedule_cron,
            enabled=bool(row.schedule_enabled),
            jurisdiction=None,
            timezone="UTC",
            last_run_at_utc=row.last_run_at,
            next_run_at_utc=row.next_run_at,
            last_outcome="idle",
        )
