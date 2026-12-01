"""SQL adapter implementing the ``ReportRepository`` port for the ``Report`` aggregate.

Infrastructure layer only: ``ReportORM``/``ReportSectionORM``/``ReportRowORM`` never
cross a public method signature, return type or error payload — every read is
reconstructed into the domain aggregate by ``_to_domain`` and every write is an
explicitly enumerated column mapping built by ``_root_params``/``_section_params``/
``_row_params`` (no ``**vars()`` spread, so a stray attribute on a domain object
cannot reach a column).

Transaction discipline: the caller owns commit/rollback (``Database.transaction`` or
``SqlUnitOfWork``). This adapter only ``flush()``es, to obtain surrogate keys inside
the caller's transaction, and never emits ``UPDATE`` on ``reports`` — new versions
are INSERTed onto the lineage, which is what makes the DB seal trigger and the
application-level seal guard agree.

Query discipline: zero ``text()`` and zero string-built SQL; every predicate binds a
named parameter. Row-level security is mandatory on the list path and fail-closed.
"""

from __future__ import annotations

import datetime as dt
import inspect
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import fields, is_dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import false, insert, select, tuple_
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, selectinload

from app.application.ports.repositories import (
    ReportFilters,
    ReportRepository,
    ReportSummary,
    RlsPredicate,
)
# The value objects are re-imported through the aggregate module that already
# depends on them; the import contract for this adapter lists entities/report.py.
from app.domain.entities.report import (
    Annotation,
    CellKind,
    ColumnSpec,
    CurrencyAmount,
    DateRange,
    FilterCriteria,
    LifecycleState,
    PrecisionConfig,
    Report,
    ReportCell,
    ReportFooter,
    ReportRow,
    ReportSection,
)
from app.domain.errors import (
    ConcurrentGenerationConflictError,
    DomainError,
    InsufficientPermissionError,
    NotFoundError,
    PrecisionOverflowError,
    ReportSealedError,
)
from app.infrastructure.db.models import ReportORM, ReportRowORM, ReportSectionORM
from app.interface.pagination import Page, clamp_limit, decode_cursor

__all__ = ["SqlReportRepository"]

# §7.3 bulk-insert granularity: one executemany per chunk inside the caller's
# transaction, so a 25k-row artifact never becomes 25k round trips.
_ROW_CHUNK_SIZE = 1_000

# Same literal the cursor codec raises, so a bad cursor and a bad keyset payload
# are indistinguishable to clients (router maps it to 400 either way).
_INVALID_CURSOR = "invalid_cursor"

# The reports table carries no filters column: filters are folded into
# ``parameter_hash``, so a reconstructed aggregate re-reads as unfiltered.
_EMPTY_FILTERS = FilterCriteria.EMPTY

# ORM CHECK-constraint spellings vs the domain enum's values.
_STATE_TO_DB: Mapping[LifecycleState, str] = {
    LifecycleState.DRAFT: "draft",
    LifecycleState.PENDING_REVIEW: "pending_review",
    LifecycleState.APPROVED: "approved",
    LifecycleState.ARCHIVED: "archived",
    LifecycleState.REVISION_REQUIRED: "revision_required",
}
_STATE_FROM_DB: Mapping[str, LifecycleState] = {
    db: state for state, db in _STATE_TO_DB.items()
}

# §2.5: these lifecycle positions are the sealed ones; the DB trigger is the
# last-resort guard and this map drives the application-level complement.
_SEALED_STATES: frozenset[str] = frozenset({"approved", "archived"})

# Which precision dimension each cell kind decodes against (§2.2).
_NUMERIC_DP_ATTR: Mapping[CellKind, str] = {
    CellKind.CURRENCY: "currency_dp",
    CellKind.RATE: "rate_dp",
    CellKind.COUNT: "currency_dp",
}

# Filter attribute spellings tolerated on ReportFilters, in priority order.
_FILTER_SOURCES: Mapping[str, tuple[str, ...]] = {
    "entity_id": ("entity_id",),
    "report_type": ("report_type", "type"),
    "date_from": ("date_from", "from_date", "period_start", "start"),
    "date_to": ("date_to", "to_date", "period_end", "end"),
    "state": ("state", "lifecycle_state"),
}

# Assumed: the aggregate has no jurisdiction attribute (it travels on the
# generation event), so the NOT NULL partition column is resolved from the
# artifact's own jurisdiction filter dimension, then this default.
_DEFAULT_JURISDICTION = "US"

def _declared_kwargs(cls: type, values: Mapping[str, Any]) -> dict[str, Any]:
    """Keep only constructor parameters ``cls`` declares, dropping unset optionals.

    The domain classes own their construction invariants; the adapter supplies the
    persisted fields it holds and lets each class keep its own defaults, instead of
    duplicating every signature here.
    """
    params = inspect.signature(cls).parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(values)
    return {
        name: value
        for name, value in values.items()
        if name in params and value is not None
    }

def _construct(cls: type, values: Mapping[str, Any]) -> Any:
    """Rebuild one persisted value object through its own ``from_dict`` contract."""
    if values is None:
        return None
    if isinstance(values, cls):
        return values
    factory = getattr(cls, "from_dict", None)
    if callable(factory):
        return factory(values)
    return cls(**_declared_kwargs(cls, values))

def _to_json(value: Any) -> Any:
    """Project a domain value object onto a JSON column via its own serializer."""
    if value is None:
        return None
    serializer = getattr(value, "to_dict", None)
    if callable(serializer):
        return serializer()
    if is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _to_json(getattr(value, f.name))
            for f in fields(value)
            if f.init and getattr(value, f.name) is not None
        }
    if isinstance(value, Mapping):
        return {key: _to_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json(item) for item in value]
    if isinstance(value, Decimal):
        # Wire format for numerics is always a string: JSON numbers would drift.
        return format(value, "f")
    return value

def _decimal(token: object, reason: str = "stored figure is not a decimal literal") -> Decimal:
    """Parse a stored numeric token, rejecting anything the DB should not hold."""
    if isinstance(token, Decimal):
        parsed = token
    elif isinstance(token, str):
        try:
            parsed = Decimal(token)
        except InvalidOperation:
            raise PrecisionOverflowError(reason) from None
    else:
        raise PrecisionOverflowError(reason)
    if not parsed.is_finite():
        # NaN/Infinity in a figure column is corruption, not a value to carry (§7).
        raise PrecisionOverflowError(reason)
    return parsed

def _to_uuid(value: object, resource_id: str) -> uuid.UUID:
    """Parse a path/port-supplied identifier; an unparseable id is simply absent."""
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise NotFoundError(
            "report not found", {"resource_type": "report", "resource_id": resource_id}
        ) from None

def _utc(value: dt.datetime) -> dt.datetime:
    """Return ``value`` UTC-aware; naive DB reads are already UTC by storage rule."""
    if value.tzinfo is None:
        return value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc)

class SqlReportRepository(ReportRepository):
    """Persistence adapter for versioned report artifacts, sections and rows."""

    def __init__(self, session: Session) -> None:
        self._session = session

    # -- reads --------------------------------------------------------------

    def get(self, report_id: str, version: int | None = None) -> Report:
        """Reconstruct one artifact (latest version unless ``version`` is given)."""
        return self._to_domain(self._fetch(report_id, version, for_update=False))

    def get_with_lock(self, report_id: str, version: int | None = None) -> Report:
        """Reconstruct one artifact holding a row lock for the caller's transaction.

        Approval/rejection must apply its state transition inside this transaction:
        the lock is what makes double-approval impossible, and it is taken on the
        ``reports`` row only — child rows are immutable and never locked.
        """
        return self._to_domain(self._fetch(report_id, version, for_update=True))

    def find_versions(self, lineage_root_id: str) -> list[Report]:
        """Every version of a lineage, oldest first, for the Approver diff view."""
        root = _to_uuid(lineage_root_id, lineage_root_id)
        statement = (
            select(ReportORM)
            .options(*self._eager_options())
            .where(ReportORM.lineage_root_id == root)
            .order_by(ReportORM.version_no.asc())
        )
        return [self._to_domain(orm) for orm in self._execute(statement).unique().scalars()]

    def find_page(
        self,
        filters: ReportFilters,
        cursor: str | None,
        limit: int,
        rls: RlsPredicate,
    ) -> Page[ReportSummary]:
        """Keyset-paginated artifact summaries under a mandatory RLS predicate.

        ``rls`` is required and applied unconditionally: an empty authorized-entity
        set yields zero rows rather than all rows. Client filters only ever narrow
        the authorized set further; a forged entity id cannot widen it.
        """
        page_size = clamp_limit(limit)
        statement = select(ReportORM)

        entity_id = _filter_value(filters, "entity_id")
        if entity_id is not None:
            statement = statement.where(ReportORM.entity_id == str(entity_id))
        report_type = _filter_value(filters, "report_type")
        if report_type is not None:
            statement = statement.where(ReportORM.report_type == str(report_type))
        date_from = _as_date(_filter_value(filters, "date_from"))
        if date_from is not None:
            statement = statement.where(ReportORM.period_start >= date_from)
        date_to = _as_date(_filter_value(filters, "date_to"))
        if date_to is not None:
            statement = statement.where(ReportORM.period_end <= date_to)
        state = _filter_value(filters, "state")
        if state is not None:
            statement = statement.where(
                ReportORM.lifecycle_state == _filter_state_to_db(state)
            )

        statement = self._apply_rls(statement, rls)
        statement = self._apply_cursor(statement, cursor)

        statement = statement.order_by(
            ReportORM.created_at_utc.desc(),
            ReportORM.report_id.desc(),
        ).limit(page_size + 1)

        rows = list(self._execute(statement).unique().scalars())
        return Page.from_rows(
            [self._to_summary(orm) for orm in rows],
            page_size,
            _summary_cursor_key,
        )

    # -- writes -------------------------------------------------------------

    def add(self, report: Report) -> None:
        """Insert a new artifact version with its sections and batched rows.

        Version assignment (``lineage_root_id`` on first write, ``version_no =
        max + 1`` thereafter) is a repository invariant, not a caller convention.
        Runs inside the caller's transaction: only ``flush`` happens here, so a
        mid-chunk failure rolls the whole artifact back and persists no partial
        version.
        """
        report_id = _to_uuid(report.report_id, str(report.report_id))
        root_id = _to_uuid(
            getattr(report, "lineage_root_id", None) or report.report_id,
            str(report.report_id),
        )
        lineage = self._lineage(root_id)
        self._assert_unsealed(report_id, lineage)

        if lineage:
            current_max = max(row.version_no for row in lineage)
            version_no = current_max + 1
            parent_id = next(
                row.report_id for row in lineage if row.version_no == current_max
            )
            if any(row.report_id == report_id for row in lineage):
                # Same artifact id already on this lineage: two generations raced.
                raise ConcurrentGenerationConflictError(
                    "report version conflicts with a concurrent generation",
                    {"resource_type": "report", "resource_id": str(report_id)},
                )
        else:
            version_no = int(getattr(report, "version_no", 1) or 1)
            parent_id = None

        root_orm = ReportORM(
            **self._root_params(report, report_id, root_id, parent_id, version_no)
        )
        self._session.add(root_orm)
        # Flush to materialize the surrogate id the child rows reference.
        self._session.flush()

        sections = list(getattr(report, "sections", ()) or ())
        if sections:
            self._session.execute(
                insert(ReportSectionORM),
                [
                    self._section_params(root_orm.id, index, section)
                    for index, section in enumerate(sections)
                ],
            )

        row_params = [
            self._row_params(root_orm.id, section, position, row)
            for position, row in self._iter_rows(sections)
        ]
        for offset in range(0, len(row_params), _ROW_CHUNK_SIZE):
            self._session.execute(
                insert(ReportRowORM), row_params[offset:offset + _ROW_CHUNK_SIZE]
            )
        self._session.flush()

    # -- query helpers ------------------------------------------------------

    @staticmethod
    def _eager_options() -> tuple[Any, ...]:
        """Constant-statement eager load for the whole aggregate.

        ``selectinload`` at both levels (never ``joinedload`` on rows): the rows
        relationship is reached over a non-FK composite join and a section may hold
        thousands of rows, so a JOIN would both cartesian-explode and make
        ``FOR UPDATE`` illegal over the outer join. Three statements total — root,
        sections ``IN``, rows ``IN`` — regardless of section count.
        """
        return (selectinload(ReportORM.sections).selectinload(ReportSectionORM.rows),)

    def _execute(self, statement: Any, *, lock: bool = False) -> Any:
        """Run a read, translating lock contention into the domain's conflict error."""
        if lock:
            statement = statement.with_for_update(nowait=False)
        try:
            return self._session.execute(statement)
        except OperationalError as exc:
            # Lock timeout / deadlock / serialization failure. Never retried here: a
            # retry would re-open the double-approval window the lock exists to close.
            raise ConcurrentGenerationConflictError(
                "report row is locked by a concurrent transaction",
                {"resource_type": "report", "reason": "lock_contention"},
            ) from exc

    def _fetch(self, report_id: str, version: int | None, *, for_update: bool) -> ReportORM:
        """Load one artifact version eagerly, optionally locking the root row."""
        key = _to_uuid(report_id, str(report_id))
        statement = select(ReportORM).options(*self._eager_options()).where(
            ReportORM.report_id == key
        )
        if version is None:
            statement = statement.order_by(ReportORM.version_no.desc()).limit(1)
        else:
            statement = statement.where(ReportORM.version_no == int(version))
        orm = self._execute(statement, lock=for_update).unique().scalars().first()
        if orm is None:
            context = {"resource_type": "report", "resource_id": str(report_id)}
            if version is not None:
                context["version_no"] = int(version)
            raise NotFoundError("report not found", context)
        return orm

    def _lineage(self, root_id: uuid.UUID) -> list[ReportORM]:
        """Already-persisted versions of ``root_id``, newest first."""
        statement = (
            select(ReportORM)
            .where(ReportORM.lineage_root_id == root_id)
            .order_by(ReportORM.version_no.desc())
        )
        return list(self._execute(statement).unique().scalars())

    def _assert_unsealed(self, report_id: uuid.UUID, lineage: Sequence[ReportORM]) -> None:
        """Refuse any write touching a sealed artifact, before the first flush.

        Re-read from rows loaded in this transaction rather than trusting a cached
        aggregate attribute, so a seal committed by another session cannot be raced
        past (TOCTOU). The DB trigger stays as the last-resort guard, and a refusal
        here is the failed-authorization signal the use case audits.
        """
        touched = [row for row in lineage if row.report_id == report_id]
        sealed = [row for row in lineage if row.sealed_at is not None] + touched
        if any(row.sealed_at is not None for row in sealed):
            raise ReportSealedError(
                "report artifact is sealed and cannot be modified",
                {"resource_type": "report", "resource_id": str(report_id), "action": "write"},
            )

    def _apply_rls(self, statement: Any, rls: RlsPredicate) -> Any:
        """AND the mandatory row-level scope in as bind parameters (§5.2)."""
        if rls is None:
            # Fail closed: an omitted predicate is an authorization defect, not a
            # request for the unfiltered table.
            raise InsufficientPermissionError(
                "row-level security predicate is required",
                {"action": "report.view", "resource": "report"},
            )
        jurisdiction = getattr(rls, "jurisdiction", None)
        if jurisdiction is not None:
            statement = statement.where(ReportORM.jurisdiction == str(jurisdiction))
        entity_ids = getattr(rls, "entity_ids", None)
        if entity_ids is not None:
            allowed = tuple(sorted({str(entity_id) for entity_id in entity_ids}))
            if not allowed:
                # Explicit deny-all must not degrade into an omitted clause.
                return statement.where(false())
            # .in_() expands to one bind parameter per value: never interpolated.
            statement = statement.where(ReportORM.entity_id.in_(allowed))
        return statement

    def _apply_cursor(self, statement: Any, cursor: str | None) -> Any:
        """Turn an opaque cursor into a parameterized keyset predicate."""
        payload = decode_cursor(cursor)
        if not payload:
            return statement
        raw_created = payload.get("created_at_utc")
        raw_report_id = payload.get("report_id")
        created_at = _as_datetime(raw_created)
        if created_at is None or not isinstance(raw_report_id, str):
            # A decoded-but-mistyped payload is client-supplied: reject it before it
            # reaches the driver, where it would surface as a 500.
            raise ValueError(_INVALID_CURSOR)
        try:
            report_id = uuid.UUID(raw_report_id)
        except ValueError:
            raise ValueError(_INVALID_CURSOR) from None
        # Row-value comparison keeps the composite ordering index usable.
        return statement.where(
            tuple_(ReportORM.created_at_utc, ReportORM.report_id)
            < tuple_(created_at, report_id)
        )

    # -- mapping ------------------------------------------------------------

    def _to_summary(self, orm: ReportORM) -> ReportSummary:
        """List projection built from root columns only — no aggregate assembly."""
        return _construct(
            ReportSummary,
            {
                "report_id": str(orm.report_id),
                "version_no": orm.version_no,
                "lineage_root_id": str(orm.lineage_root_id),
                "report_type": orm.report_type,
                "entity_id": orm.entity_id,
                "jurisdiction": orm.jurisdiction,
                "lifecycle_state": _state_from_db(orm.lifecycle_state),
                "state": _state_from_db(orm.lifecycle_state),
                "period_start": orm.period_start,
                "period_end": orm.period_end,
                "created_at_utc": _utc(orm.created_at_utc),
                "sealed_at": _utc(orm.sealed_at) if orm.sealed_at is not None else None,
                "parameter_hash": orm.parameter_hash,
                "generated_by": orm.generated_by,
            },
        )

    def _to_domain(self, orm: ReportORM) -> Report:
        """Rebuild the aggregate: ordered sections/rows, typed cells, no ORM types."""
        precision = PrecisionConfig.from_dict(orm.precision_config)
        sections = [
            self._section_to_domain(section_orm, precision)
            for section_orm in sorted(orm.sections, key=lambda s: s.section_order)
        ]
        annotations = [
            _construct(Annotation, payload)
            for payload in (orm.annotations or [])
            if isinstance(payload, Mapping)
        ]
        return Report(
            report_id=str(orm.report_id),
            report_type=orm.report_type,
            entity_id=orm.entity_id,
            parameter_hash=orm.parameter_hash,
            data_snapshot_id=orm.data_snapshot_id,
            period=DateRange(start=orm.period_start, end=orm.period_end),
            # The reports table folds filters into parameter_hash, not into rows.
            filters=_EMPTY_FILTERS,
            precision=precision,
            version_no=orm.version_no,
            lifecycle_state=_state_from_db(orm.lifecycle_state),
            lineage_root_id=str(orm.lineage_root_id),
            sections=sections,
            footer=_construct(ReportFooter, orm.footer) if orm.footer else None,
            annotations=annotations,
            approval=None,
            export_artifacts=[],
            feedback_history=[],
            presentation_hints=dict(orm.presentation_hints or {}),
            generated_by=orm.generated_by,
            created_at_utc=_utc(orm.created_at_utc),
            updated_at_utc=_utc(orm.updated_at_utc),
        )

    def _section_to_domain(
        self, section_orm: ReportSectionORM, precision: PrecisionConfig
    ) -> ReportSection:
        """One section: columns decoded first, so each cell knows its own precision."""
        columns = tuple(
            _construct(ColumnSpec, payload)
            for payload in (section_orm.columns or [])
            if isinstance(payload, Mapping)
        )
        rows = [
            self._row_to_domain(row_orm, columns, precision)
            for row_orm in sorted(section_orm.rows, key=lambda r: r.row_no)
        ]
        return _construct(
            ReportSection,
            {
                "section_id": section_orm.section_id,
                "title": section_orm.title,
                "section_order": section_orm.section_order,
                "columns": columns,
                "rows": rows,
            },
        )

    def _row_to_domain(
        self,
        row_orm: ReportRowORM,
        columns: Sequence[ColumnSpec],
        precision: PrecisionConfig,
    ) -> ReportRow:
        """One row: JSON cells decoded to typed values, sign preserved verbatim."""
        cells = {
            column.key: self._decode_cell(row_orm.cells, column, precision)
            for column in columns
        }
        return _construct(
            ReportRow,
            {
                "row_no": row_orm.row_no,
                "account_code": row_orm.account_code,
                "level": row_orm.level,
                "is_subtotal": row_orm.is_subtotal,
                "cells": cells,
            },
        )

    @staticmethod
    def _decode_cell(
        stored: Mapping[str, Any], column: ColumnSpec, precision: PrecisionConfig
    ) -> ReportCell:
        """Decode one cell: JSON null restores MISSING, never zero (§2.4, §7)."""
        payload = stored.get(column.key) if isinstance(stored, Mapping) else None
        if column.kind is CellKind.LABEL:
            return ReportCell(kind=column.kind, value=None, label=_label_of(payload))
        if isinstance(payload, Mapping):
            if payload.get("missing") is True or payload.get("value") is None:
                return ReportCell(kind=column.kind, value=CurrencyAmount.MISSING)
            payload = payload.get("value")
        if payload is None:
            return ReportCell(kind=column.kind, value=CurrencyAmount.MISSING)
        dp = int(getattr(precision, _NUMERIC_DP_ATTR.get(column.kind, "currency_dp"), 2))
        token = _decimal(payload)
        try:
            amount = CurrencyAmount.from_decimal(token, dp)
        except PrecisionOverflowError:
            # Names the column, never the figure: error context forbids financial data.
            raise PrecisionOverflowError(
                "stored figure violates the document precision standard",
                {"field": column.key},
            ) from None
        return ReportCell(kind=column.kind, value=amount)

    # -- write projections (explicit column enumeration only) ---------------

    def _root_params(
        self,
        report: Report,
        report_id: uuid.UUID,
        root_id: uuid.UUID,
        parent_id: uuid.UUID | None,
        version_no: int,
    ) -> dict[str, Any]:
        state = _state_to_db(getattr(report, "lifecycle_state", LifecycleState.DRAFT))
        sealed_at = _seal_instant(report) if state in _SEALED_STATES else None
        return {
            "report_id": report_id,
            "version_no": version_no,
            "parent_report_id": parent_id,
            "lineage_root_id": root_id,
            "parameter_hash": report.parameter_hash,
            "data_snapshot_id": report.data_snapshot_id,
            "report_type": report.report_type,
            "entity_id": report.entity_id,
            "jurisdiction": _resolve_jurisdiction(report),
            "period_start": report.period.start,
            "period_end": report.period.end,
            "lifecycle_state": state,
            "sealed_at": sealed_at,
            "precision_config": report.precision.to_dict(),
            "footer": _to_json(getattr(report, "footer", None)),
            "presentation_hints": _to_json(
                dict(getattr(report, "presentation_hints", None) or {})
            ),
            "annotations": [
                _to_json(annotation)
                for annotation in (getattr(report, "annotations", None) or ())
            ],
            "generated_by": str(report.generated_by),
            "created_at_utc": _utc(_source_timestamp(report, "created_at_utc")),
            "updated_at_utc": _utc(_source_timestamp(report, "updated_at_utc")),
        }

    def _section_params(
        self, report_db_id: int, index: int, section: ReportSection
    ) -> dict[str, Any]:
        return {
            "report_db_id": report_db_id,
            "section_id": str(section.section_id),
            "title": str(section.title),
            "section_order": int(getattr(section, "section_order", index) or index),
            "columns": [
                _to_json(column) for column in (getattr(section, "columns", ()) or ())
            ],
        }

    def _row_params(
        self, report_db_id: int, section: ReportSection, position: int, row: ReportRow
    ) -> dict[str, Any]:
        cells = getattr(row, "cells", None) or {}
        row_no = getattr(row, "row_no", None)
        return {
            "report_db_id": report_db_id,
            "section_id": str(section.section_id),
            # Stored order is the authority; the walk position only backs up an absent one.
            "row_no": int(position if row_no is None else row_no),
            "account_code": getattr(row, "account_code", None),
            "level": getattr(row, "level", None),
            "is_subtotal": bool(getattr(row, "is_subtotal", False)),
            "cells": {str(key): _encode_cell(cell) for key, cell in sorted(cells.items())},
        }

    @staticmethod
    def _iter_rows(sections: Iterable[ReportSection]) -> Iterable[tuple[int, ReportRow]]:
        """Global (section, position) walk feeding the chunked executemany."""
        position = 0
        for section in sections:
            for row in (getattr(section, "rows", ()) or ()):
                yield position, row
                position += 1

def _filter_value(filters: ReportFilters | None, key: str) -> Any:
    """Read one optional filter dimension without assuming its attribute name."""
    if filters is None:
        return None
    for name in _FILTER_SOURCES[key]:
        value = getattr(filters, name, None)
        if value is not None:
            return value
    if isinstance(filters, Mapping):
        for name in _FILTER_SOURCES[key]:
            if filters.get(name) is not None:
                return filters[name]
    return None

def _as_date(value: Any) -> dt.date | None:
    """Coerce a filter bound to a calendar date; a malformed bound is a client error."""
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value.strip())
        except ValueError:
            raise DomainError(
                "filter bound is not an ISO date.", "INVALID_FILTER", {"field": "date"}
            ) from None
    return None

def _as_datetime(value: Any) -> dt.datetime | None:
    """Coerce a cursor bound to a UTC-aware datetime, or None when it is not one."""
    if isinstance(value, dt.datetime):
        return _utc(value)
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return _utc(parsed)

def _state_to_db(state: Any) -> str:
    """Domain lifecycle value -> the CHECK-constrained lowercase column value."""
    if isinstance(state, LifecycleState):
        return _STATE_TO_DB[state]
    text = str(state).strip().lower()
    if text not in _STATE_FROM_DB:
        raise DomainError(
            "report state is not recognised.", "INVALID_FILTER", {"field": "state"}
        )
    return text

def _filter_state_to_db(state: Any) -> str:
    """Same mapping for a client-supplied filter, which may arrive as a string."""
    return _state_to_db(state)

def _state_from_db(value: str) -> LifecycleState:
    """Column value -> domain lifecycle member; unknown is stored-data corruption."""
    state = _STATE_FROM_DB.get(str(value).strip().lower())
    if state is None:
        raise ValueError("stored report row carries an unknown lifecycle state")
    return state

def _label_of(payload: Any) -> str | None:
    """Label cell text, tolerating both bare-string and projected encodings."""
    if isinstance(payload, Mapping):
        label = payload.get("label")
        return str(label) if label is not None else None
    return None if payload is None else str(payload)

def _encode_cell(cell: Any) -> Any:
    """One cell -> JSON: MISSING becomes null, figures become decimal strings."""
    if cell is None:
        return None
    value = getattr(cell, "value", None)
    if value is None:
        return getattr(cell, "label", None)
    if getattr(value, "is_missing", False):
        # Absence is a JSON null; the column's cell kind supplies the display form.
        return None
    to_str = getattr(value, "to_decimal_str", None)
    if callable(to_str):
        return to_str()
    return _decimal(value)

def _source_timestamp(report: Report, name: str) -> dt.datetime:
    """The aggregate's own timestamp for a column, or now when it carries none."""
    value = getattr(report, name, None)
    if isinstance(value, dt.datetime):
        return value
    return dt.datetime.now(dt.timezone.utc)

def _seal_instant(report: Report) -> dt.datetime:
    """Explicit seal instant when the aggregate exposes one, else the update stamp."""
    sealed_at = getattr(report, "sealed_at", None)
    if isinstance(sealed_at, dt.datetime):
        return _utc(sealed_at)
    return _utc(_source_timestamp(report, "updated_at_utc"))

def _resolve_jurisdiction(report: Report) -> str:
    """Partition column for the artifact: attribute, filter dimension, then default."""
    explicit = getattr(report, "jurisdiction", None)
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for criterion in getattr(getattr(report, "filters", None), "items", ()) or ():
        if getattr(criterion, "dimension", None) == "jurisdiction" and criterion.values:
            return str(criterion.values[0])
    return _DEFAULT_JURISDICTION

def _summary_cursor_key(summary: ReportSummary) -> Mapping[str, Any]:
    """Ordering key exactly as the keyset predicate and the ORDER BY see it."""
    created = getattr(summary, "created_at_utc", None)
    return {
        "created_at_utc": (
            _utc(created).isoformat() if isinstance(created, dt.datetime) else ""
        ),
        "report_id": str(summary.report_id),
    }
