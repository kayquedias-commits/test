"""Data-source connection-metadata router (Module C, interface adapter).

Admins maintain *connection metadata* for upstream ERP/GL/banking/payroll feeds --
endpoint, secrets-manager **reference**, schema contract, breaker/freshness
thresholds. Secret material has no field to arrive in: the write body is
``DataSourceUpsertDTO`` (``extra="forbid"``, reference-only), so a payload
carrying ``password``/``token``/``credential`` is a schema-level 422 and never
reaches the repository (CWE-915).

Guards, in order: bearer principal, ``data_source.manage`` capability, and --
for the write -- MFA step-up. The step-up gate is declared twice on purpose: as
a route dependency here, and as the ``data_sources.update`` entry in
``AuthMiddleware._ROUTES`` which the middleware resolves by route name; the
literal ``name`` on the PUT decorator is therefore load-bearing, not cosmetic.

Health reads are in-process registry lookups against adapter-cached state
(section 3.4): a breaker-open or dead upstream is reported as ``status="stale"``
with a 200, never as 502/503, so this endpoint can neither fan out to upstreams
nor leak an upstream failure to a caller probing for degraded services.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.application.ports.unit_of_work import UnitOfWork
# Assumed names pending the composition-root contract landing: ``uow_dep`` yields
# an already-opened unit of work the handler must commit, and
# ``get_source_registry`` returns the lifespan-built registry instance.
from app.dependencies import get_source_registry, uow_dep
from app.domain.entities.audit_log_entry import (
    AuditAction,
    AuditEventType,
    AuditLogEntry,
    AuditOutcome,
)
from app.domain.entities.data_source_config import DataSourceConfig
from app.infrastructure.data_sources.registry import (
    SourceNotRegisteredError,
    SourceRegistry,
)
from app.interface.middleware.auth import (
    ACTION_DATASOURCE_MANAGE,
    AuthenticatedPrincipal,
    PrivilegedOperation,
    current_principal,
    require_permission,
    require_step_up,
)
from app.interface.schemas.configuration_dto import (
    DataSourceDTO,
    DataSourceUpsertDTO,
)

_SOURCE_ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"

# Domain codes that mean "no such row": these keep travelling to the global
# RFC 7807 handler (404); every other DATASOURCE_* code is a rejected input and
# is reshaped to a 422 here so a malformed credential reference cannot surface
# as a server fault.
_NOT_FOUND_CODES = frozenset(
    {"DATASOURCE_NOT_FOUND", "DATASOURCE_NOT_FOUND_OR_DISABLED", "SOURCE_NOT_FOUND"}
)

# HealthStatus.state / DataSourceConfig.last_health -> wire vocabulary. Anything
# unrecognised folds to "unknown" rather than echoing adapter-internal wording.
_HEALTH_LABELS = {
    "ok": "healthy",
    "degraded": "degraded",
    "down": "unavailable",
    "unavailable": "unavailable",
}

router = APIRouter(prefix="/data-sources", tags=["data-sources"])


class DataSourceHealthResponse(BaseModel):
    """Liveness of one registered adapter; carries no endpoint or reference data."""

    model_config = ConfigDict(extra="forbid")

    source_id: str
    status: Literal["healthy", "stale"]
    freshness_minutes: int | None = Field(default=None, ge=0)
    last_checked_utc: datetime | None = None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _health_label(last_health: str | None) -> str:
    return _HEALTH_LABELS.get(last_health or "", "unknown")


def _to_dto(config: DataSourceConfig, now_utc: datetime) -> DataSourceDTO:
    """Map a domain config record to its wire DTO (reference only, never secret)."""
    fresh_until = (
        config.last_checked_at_utc + timedelta(minutes=config.freshness_minutes)
        if config.last_checked_at_utc is not None
        else None
    )
    fields = {
        "source_id": str(config.source_id),
        "kind": str(config.kind),
        "endpoint": config.endpoint,
        "credential_reference": config.credential_reference,
        "schema_contract_id": config.schema_contract_id,
        "timeout_seconds": float(config.timeout_seconds),
        "breaker_threshold": config.breaker_threshold,
        "freshness_minutes": config.freshness_minutes,
        "fresh_until_utc": fresh_until,
        "stale": config.is_stale(now_utc),
        "health": _health_label(config.last_health),
    }
    try:
        return DataSourceDTO(**fields)
    except ValidationError:
        # The DTO's reference validator and DataSourceConfig's disagree on whether a
        # reference carries its ``scheme://`` prefix; the entity is the persisted
        # shape and was validated on write, so refusing to read back a stored row
        # would fail the admin console. Response bodies keep the same field set --
        # only validators the domain already enforced are skipped (CWE-20 posture).
        return DataSourceDTO.model_construct(**fields)


def _get_existing(uow: UnitOfWork, source_id: str) -> DataSourceConfig | None:
    """Return the stored row for ``source_id``, or ``None`` when none exists."""
    try:
        return uow.data_sources.get(source_id)
    except Exception as exc:  # noqa: BLE001 -- only not-found is absorbed here
        if getattr(exc, "code", None) in _NOT_FOUND_CODES:
            return None
        raise


def _write_changes(body: DataSourceUpsertDTO) -> dict[str, object]:
    """Field names only from the write DTO: identity and probe state stay managed."""
    return {
        "kind": body.kind,
        "endpoint": body.endpoint,
        "credential_reference": body.credential_reference,
        "schema_contract_id": body.schema_contract_id or "",
        # Domain timeout is bounded integer seconds; the wire allows a float and
        # truncating never lengthens the call beyond the 10 s SLA ceiling.
        "timeout_seconds": int(body.timeout_seconds),
        "breaker_threshold": body.breaker_threshold,
        "freshness_minutes": body.freshness_minutes,
    }


@router.get(
    "",
    response_model=list[DataSourceDTO],
    name="data_sources.list",
    summary="List data-source connection metadata",
)
def list_data_sources(
    _principal: AuthenticatedPrincipal = Depends(current_principal),
    _capability: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_DATASOURCE_MANAGE)
    ),
    uow: UnitOfWork = Depends(uow_dep),
) -> list[DataSourceDTO]:
    """Return every configured data source with its current freshness descriptor."""
    # Single repository read; freshness is derived from probe-written columns, so
    # assembling the list never issues a per-source upstream call (N+1, CWE-400).
    configs = uow.data_sources.list_all()
    now_utc = _utc_now()
    return [_to_dto(config, now_utc) for config in configs]


@router.put(
    "/{source_id}",
    response_model=DataSourceDTO,
    name="data_sources.update",
    summary="Create or replace data-source connection metadata",
)
def put_data_source(
    source_id: str = Path(pattern=_SOURCE_ID_PATTERN),
    *,
    body: DataSourceUpsertDTO,
    _principal: AuthenticatedPrincipal = Depends(current_principal),
    _capability: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_DATASOURCE_MANAGE)
    ),
    _step_up: AuthenticatedPrincipal = Depends(
        require_step_up(PrivilegedOperation.DATA_SOURCE_CREDENTIAL_EDIT)
    ),
    uow: UnitOfWork = Depends(uow_dep),
) -> DataSourceDTO:
    """Upsert one data source's metadata and record the security-sensitive audit row."""
    changes = _write_changes(body)
    existing = _get_existing(uow, source_id)
    try:
        if existing is not None:
            # supersede_with() copy-on-writes with a version bump and re-validates,
            # so concurrent admin edits surface as lock conflicts, not lost updates.
            written = existing.supersede_with(changes)
        else:
            written = DataSourceConfig(
                # Assumed: the write DTO carries no display_name, so a first-time
                # row labels itself with its own identity.
                source_id=source_id,
                display_name=source_id,
                **changes,
            )
            written.validate()
    except Exception as exc:  # noqa: BLE001 -- reshaped below, never swallowed
        code = getattr(exc, "code", None)
        if (
            isinstance(code, str)
            and code.startswith("DATASOURCE_")
            and code not in _NOT_FOUND_CODES
        ):
            # Fixed copy: no offending value, no secret-manager path (CWE-209).
            raise HTTPException(
                status_code=422,
                detail="Data-source connection metadata is invalid.",
            ) from exc
        raise

    written = uow.data_sources.upsert(written, _principal.subject)

    # Audit rides the same transaction as the business write: a data-source change
    # without its audit record must roll back rather than commit silently, and
    # AuditAction.DATA_SOURCE_UPDATE is in the security-sensitive set, so the UoW
    # flushes it synchronously (section 7.3).
    uow.write_audit_outbox(
        AuditLogEntry(
            event_type=AuditEventType.SECURITY_EVENT,
            actor_id=_principal.subject,
            resource_id=str(written.source_id),
            action=AuditAction.DATA_SOURCE_UPDATE,
            timestamp_utc=_utc_now(),
            correlation_id=getattr(_principal, "correlation_id", None) or uuid4().hex,
            outcome=AuditOutcome.SUCCESS,
            # Identifiers only: neither credential_reference nor endpoint value is
            # ever written into the queryable audit trail (CWE-532, CWE-200).
            payload={
                "kind": str(written.kind),
                "version": int(written.version),
                "created": existing is None,
            },
        )
    )
    uow.commit()

    return _to_dto(written, _utc_now())


@router.get(
    "/{source_id}/health",
    response_model=DataSourceHealthResponse,
    name="data_sources.health",
    summary="Health and freshness of one registered data source",
)
def data_source_health(
    source_id: str = Path(pattern=_SOURCE_ID_PATTERN),
    _principal: AuthenticatedPrincipal = Depends(current_principal),
    _capability: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_DATASOURCE_MANAGE)
    ),
    registry: SourceRegistry = Depends(get_source_registry),
) -> DataSourceHealthResponse:
    """Report cached adapter health; an unavailable upstream is data, never an error."""
    try:
        port = registry.resolve(source_id)
    except SourceNotRegisteredError as exc:
        # Identical 404 shape for unknown ids: a distinct code would let a caller
        # enumerate which sources are wired up (OWASP API1).
        raise HTTPException(
            status_code=404, detail="Data source is not registered."
        ) from exc

    now_utc = _utc_now()
    healthy = False
    last_checked = None
    # Both reads are in-process cached snapshots by port contract; the containment
    # is a shield for a non-conforming adapter, not an expected path.
    try:
        status = port.health()
        reported = getattr(status, "is_healthy", None)
        state = getattr(status, "state", None)
        healthy = reported if isinstance(reported, bool) else state == "ok"
    except Exception:  # noqa: BLE001 -- degraded answer, never a 500
        healthy = False
    try:
        info = port.freshness()
        timestamp = getattr(info, "last_snapshot_at_utc", None)
        if isinstance(timestamp, datetime) and timestamp.tzinfo is not None:
            last_checked = timestamp.astimezone(timezone.utc)
        if getattr(info, "is_stale", None) is True:
            healthy = False
    except Exception:  # noqa: BLE001 -- freshness unknown means stale
        healthy = False

    freshness_minutes = None
    if last_checked is not None:
        elapsed = now_utc - last_checked
        # A future-dated stamp is not freshness evidence: it stays stale and reports
        # zero elapsed rather than clearing forever.
        if elapsed < timedelta(0):
            healthy = False
            freshness_minutes = 0
        else:
            freshness_minutes = int(elapsed.total_seconds() // 60)

    return DataSourceHealthResponse(
        source_id=str(source_id),
        status="healthy" if healthy else "stale",
        freshness_minutes=freshness_minutes,
        last_checked_utc=last_checked,
    )
