"""Configuration-as-data router (sections 2, 9): the Admin console's governed-key surface.

Interface Adapter only. It validates at the boundary, enforces the declared
capability plus step-up, and delegates every other concern to
``ManageConfigurationUseCase``: the version chain (``superseded_by``), the
``configuration.changed`` audit write, ``RoleChanged``/``CalendarUpdated``
emission and the LRU/Redis evictions all live below this boundary, so no cache
client is imported here (inbound adapter unaware of outbound side effects).

Route order is a correctness invariant: the literal ``/role-permission-matrix``
route is declared first so first-match routing never hands that path to
``/{key}``, where the allowlist would answer 404 instead of the matrix.

Assumed (parallel implementation contract, pinned here so both sides agree):
``ManageConfigurationUseCase`` exposes coroutine methods
``get_configuration(key, version)``,
``put_configuration(key, value, expected_version, note, actor_id, correlation_id)``
returning the new (or unchanged) head record, and
``list_history(key, before_version, limit)`` returning newest-first records.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from app.application.ports.identity_provider_port import PrivilegedOperation
from app.dependencies import manage_configuration
from app.interface.middleware.auth import (
    ACTION_CONFIGURATION_MANAGE,
    AuthenticatedPrincipal,
    require_permission,
    require_step_up,
)
from app.interface.pagination import Page, clamp_limit, decode_cursor
from app.interface.schemas.common import HEADER_CORRELATION_ID, PageEnvelope
from app.interface.schemas.configuration_dto import ConfigurationDTO, ConfigurationPutDTO

# Canonical key allowlist: an unknown key is refused before the use case (and
# therefore the database) is touched, so arbitrary keys cannot be probed or
# stored under a governed namespace.
CONFIGURATION_KEYS = frozenset(
    {
        "precision.currency_dp",
        "precision.rate_dp",
        "precision.rounding_mode",
        "precision.negative_convention",
        "retention.approved_years",
        "retention.draft_days",
        "retention.audit_years",
        "jurisdiction.default",
        "jurisdiction.rules",
        "auth.role_permission_matrix",
        "generation.async_thresholds",
        "audit.sync_flush_mode",
    }
)

# Operationally sensitive keys: a change here alters generation routing or the
# audit pipeline itself, so both require a fresh second factor.
MFA_REQUIRED_KEYS = frozenset({"generation.async_thresholds", "audit.sync_flush_mode"})

# The matrix is a governance instrument: the middleware's own route table binds
# step-up to configuration permission writes, and the use case additionally
# enforces the segregation-of-duties guard against self-escalation (CWE-269).
MATRIX_KEY = "auth.role_permission_matrix"
_STEP_UP_KEYS = MFA_REQUIRED_KEYS | {MATRIX_KEY}
_STEP_UP_OPERATIONS = {
    MATRIX_KEY: PrivilegedOperation.ROLE_MATRIX_WRITE,
    "generation.async_thresholds": PrivilegedOperation.ROLE_MATRIX_WRITE,
    "audit.sync_flush_mode": PrivilegedOperation.ROLE_MATRIX_WRITE,
}

_READ_CACHE = "private, max-age=30, no-transform"
_IMMUTABLE_VERSION_CACHE = "private, max-age=600, no-transform"
_NO_STORE = "no-store, no-cache, must-revalidate"
_MATRIX_ROWS_CAP = 20
_PERMISSIONS_PER_ROW_CAP = 100

router = APIRouter(prefix="/configuration", tags=["configuration"])


class RolePermissionRow(BaseModel):
    """One governance row: a canonical role and the permissions it holds."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    role: str = Field(min_length=1, max_length=64)
    permissions: list[str] = Field(max_length=_PERMISSIONS_PER_ROW_CAP)


class RolePermissionMatrixDTO(BaseModel):
    """Read-only projection of the stored ``auth.role_permission_matrix`` record.

    Built from the stored value only: recomputing grants in this adapter would
    create a second, divergent permission truth (the equivalence with
    ``PermissionService.role_permission_matrix()`` is a contract-test assertion).
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    rows: list[RolePermissionRow] = Field(max_length=_MATRIX_ROWS_CAP)
    generated_at_utc: datetime
    source_version: int = Field(ge=1)

    @classmethod
    def from_record(cls, record: Any) -> "RolePermissionMatrixDTO":
        """Project a stored matrix record onto the compliance read shape."""
        roles = record.value.get("roles") or []
        return cls(
            rows=[
                RolePermissionRow(
                    role=row["role"],
                    permissions=list(row.get("permissions") or []),
                )
                for row in roles
            ],
            generated_at_utc=datetime.now(timezone.utc),
            source_version=int(record.version),
        )


def _to_dto(record: Any) -> ConfigurationDTO:
    """Map a version-chain record onto its wire DTO (field names are identical)."""
    return ConfigurationDTO.model_validate(record)


def _ensure_governed_key(key: str) -> None:
    """Refuse a non-governed key before the use case runs.

    ``interface.errors.handle_http_exception`` replaces the 404 copy with its
    fixed, existence-agnostic sentence, so known-but-forbidden and unknown keys
    are indistinguishable on the wire (CWE-204).
    """
    if key not in CONFIGURATION_KEYS:
        raise HTTPException(
            status_code=404,
            detail=f"Key '{key}' is not a governed configuration key.",
        )


def _correlation_id(request: Request) -> str:
    """Return the request's correlation id for the audit linkage."""
    value = getattr(request.state, "correlation_id", None) or request.headers.get(
        HEADER_CORRELATION_ID
    )
    return value if isinstance(value, str) else ""


def _apply_cache_policy(response: Response, value: str) -> None:
    """Stamp cache directives; ``private`` keeps Admin config out of shared caches."""
    response.headers["Cache-Control"] = value
    response.headers["Vary"] = "Authorization"


@router.get("/role-permission-matrix", response_model=RolePermissionMatrixDTO)
async def get_role_permission_matrix(
    response: Response,
    use_case=Depends(manage_configuration),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_CONFIGURATION_MANAGE)
    ),
) -> dict[str, Any]:
    """Serve the permission matrix the Compliance Officer reviews (section 2)."""
    record = await use_case.get_configuration(key=MATRIX_KEY, version=None)
    matrix = RolePermissionMatrixDTO.from_record(record)
    _apply_cache_policy(response, _READ_CACHE)
    # ETag off the source version lets the Compliance page revalidate without a
    # primary read; the value itself is never consulted for the decision.
    response.headers["ETag"] = f'W/"matrix-{matrix.source_version}"'
    return matrix.model_dump(mode="json")


@router.get("/{key}", response_model=ConfigurationDTO)
async def get_configuration(
    key: str,
    response: Response,
    version: int | None = Query(default=None, ge=1),
    use_case=Depends(manage_configuration),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_CONFIGURATION_MANAGE)
    ),
) -> dict[str, Any]:
    """Read the head (or one historical ``version``) of a governed key."""
    _ensure_governed_key(key)
    record = await use_case.get_configuration(key=key, version=version)
    _apply_cache_policy(
        # A historical row is immutable, so it may be held far longer than the head.
        response,
        _IMMUTABLE_VERSION_CACHE if version is not None else _READ_CACHE,
    )
    return _to_dto(record).model_dump(mode="json", by_alias=True)


@router.get("/{key}/history", response_model=PageEnvelope[ConfigurationDTO])
async def list_configuration_history(
    key: str,
    response: Response,
    cursor: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1),
    use_case=Depends(manage_configuration),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_CONFIGURATION_MANAGE)
    ),
) -> dict[str, Any]:
    """List a key's version chain newest-first — the change-control evidence trail."""
    _ensure_governed_key(key)
    page_size = clamp_limit(limit)
    try:
        payload = decode_cursor(cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid_cursor") from exc
    if payload.get("k", key) != key or not isinstance(payload.get("v", 0), int):
        # A cursor signed for another key must not page that key's history.
        raise HTTPException(status_code=400, detail="invalid_cursor")

    rows = await use_case.list_history(
        key=key,
        before_version=payload.get("v"),
        limit=page_size + 1,
    )
    page: Page[ConfigurationDTO] = Page.from_rows(
        [_to_dto(record) for record in rows],
        page_size,
        key_fn=lambda dto: {"k": key, "v": dto.version},
    )
    _apply_cache_policy(response, "private, no-cache")
    envelope: PageEnvelope[ConfigurationDTO] = PageEnvelope.from_page(page)
    return envelope.model_dump(mode="json")


@router.put("/{key}", response_model=ConfigurationDTO, status_code=200)
async def put_configuration(
    key: str,
    body: ConfigurationPutDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_configuration),
    principal: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_CONFIGURATION_MANAGE)
    ),
) -> dict[str, Any]:
    """Write a new version of a governed key (never in place; idempotent in effect).

    Re-submitting the identical ``value`` returns the existing head without
    minting a version — the content-hash short-circuit is this verb's
    idempotency mechanism, so no ``Idempotency-Key`` header is required here.
    """
    _ensure_governed_key(key)
    if key in _STEP_UP_KEYS:
        # Per-key step-up cannot be expressed as a static decorator, so the
        # middleware's own dependency is awaited before any write begins.
        await require_step_up(_STEP_UP_OPERATIONS[key])(request)

    # Concurrent-change and audit failures propagate untouched: the taxonomy
    # handler in interface/errors.py owns status and body shaping (3.1).
    record = await use_case.put_configuration(
        key=key,
        value=body.value,
        expected_version=body.expected_version,
        note=body.note,
        actor_id=principal.subject,
        correlation_id=_correlation_id(request),
    )
    _apply_cache_policy(response, _NO_STORE)
    return _to_dto(record).model_dump(mode="json", by_alias=True)
