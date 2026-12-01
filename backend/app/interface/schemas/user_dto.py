"""User-administration wire contracts: CRUD, role assignment, permissions, restrictions.

Distinct from ``auth_dto.py`` (authentication/token-exchange capability): these DTOs
serve the admin console's user-management surface only.

Leaf of the interface-adapter layer: imports stdlib, Pydantic, and the lateral
``schemas/common.py`` primitives only. It must never import ``app.domain.*`` or
``app.application.*`` — the ``RoleLiteral`` <-> ``domain.entities.user.Role``
translation happens in the v1 user router, so the wire vocabulary cannot couple
the inner layers to HTTP (Clean Architecture dependency rule).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal, get_args

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    field_serializer,
    field_validator,
)

from app.interface.schemas.common import PageEnvelope

# Allowlist, not a blocklist: only these characters may appear in a restriction
# id. Values reach the RLS predicate exclusively as elements of a bound array
# parameter (``WHERE account_id = ANY($n)::text[]``) — never interpolated into
# SQL text. The regex is defense-in-depth over that binding (CWE-89): it also
# stops malformed ids that would silently match zero rows, since an empty
# restriction must never be read as "unrestricted".
_RESTRICTION_ID_PATTERN = r"^[A-Za-z0-9_.:-]{1,64}$"

RestrictionId = Annotated[
    str,
    StringConstraints(pattern=_RESTRICTION_ID_PATTERN, min_length=1, max_length=64),
]

# Canonical wire role vocabulary. Mirrors the values of
# ``domain.entities.user.Role``; parity is a CI-enforced invariant
# (``set(role_literal_values()) == {r.value for r in Role}``), deliberately not
# a compile-time import of the domain enum. Any fifth role (auditor,
# compliance) requires a coordinated change to the domain enum, this literal,
# the permission matrix, and the route guards — anything else fails closed at
# 422 rather than reaching an unrecognised authorization branch (CWE-269).
RoleLiteral = Literal["viewer", "generator", "approver", "admin"]

_MAX_RESTRICTION_IDS = 500


class _RequestModel(BaseModel):
    """Base for user-admin request bodies: unknown fields fail closed (CWE-915)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class _ResponseModel(BaseModel):
    """Base for server-constructed response bodies; forward-compatible additions."""

    model_config = ConfigDict(from_attributes=True, str_strip_whitespace=True)


class _UniqueRolesMixin(BaseModel):
    """Shared uniqueness gate for the ``roles`` list on create/assign bodies.

    ``check_fields=False`` because ``roles`` is declared by the consuming model,
    not by this mixin.
    """

    @field_validator("roles", mode="after", check_fields=False)
    @classmethod
    def _no_duplicate_roles(cls, values: list[RoleLiteral]) -> list[RoleLiteral]:
        if len(values) != len(set(values)):
            raise ValueError("duplicate role grants are not allowed")
        return values


class UserCreateDTO(_RequestModel, _UniqueRolesMixin):
    """POST ``/api/v1/users`` request body.

    A new user may be created with zero role grants (no access until assigned);
    this DTO never implicitly grants ``viewer``. Granting roles is the separate
    ``POST /api/v1/users/{user_id}/roles`` verb (Admin scope + MFA step-up).
    """

    # repr=False keeps PII out of __repr__, tracebacks, and any serializer that
    # falls back to it (PII redaction convention, CWE-200).
    email: EmailStr = Field(repr=False)
    full_name: str = Field(min_length=1, max_length=120)
    roles: list[RoleLiteral] = Field(default_factory=list)


class UserPatchDTO(_RequestModel):
    """PATCH ``/api/v1/users/{user_id}`` request body; ``None`` means no change.

    ``active`` is intentionally absent: deactivation is the dedicated,
    audit-logged, MFA-protected ``DELETE /api/v1/users/{user_id}`` verb
    (``ManageUserUseCase.deactivate``), so a PATCH cannot bypass the step-up
    gate by sending ``{"active": false}`` (CWE-287).
    """

    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    email: EmailStr | None = Field(default=None, repr=False)


class RoleAssignDTO(_RequestModel, _UniqueRolesMixin):
    """POST ``/api/v1/users/{user_id}/roles`` request body.

    Full-set replacement semantics, not additive per-request deltas: the admin
    matrix's visible state is the server's resulting state, which makes the
    endpoint idempotent and safe to retry under concurrent admin edits.
    ``min_length=1`` prevents an empty array silently revoking every role.

    MFA step-up is mandatory (route-level ``require_mfa()``), not expressible
    here. Segregation of duties is enforced downstream: combinations that are
    shape-valid for this schema, e.g. ``["generator", "approver"]`` alongside an
    audit-mutation scope, are rejected by ``ManageUserUseCase.assign_roles``.
    """

    roles: list[RoleLiteral] = Field(min_length=1, max_length=4)


class DataRestrictionDTO(_RequestModel):
    """Row-level security scope (PUT ``/api/v1/users/{user_id}/data-restrictions``).

    PUT carries full-replacement semantics, so the endpoint is idempotent.
    ``jurisdiction`` of ``None`` means org-wide access within the role's scope.
    The 500-element caps keep ``= ANY(...)`` predicates within planner-friendly
    cardinality and bound the request payload (CWE-400); ``default_factory``
    avoids a shared mutable default across instances.
    """

    jurisdiction: str | None = Field(default=None, max_length=10)
    entity_ids: list[RestrictionId] = Field(
        default_factory=list, max_length=_MAX_RESTRICTION_IDS
    )
    account_ids: list[RestrictionId] = Field(
        default_factory=list, max_length=_MAX_RESTRICTION_IDS
    )


class UserDTO(_ResponseModel):
    """User representation on admin-scoped responses (create/patch/roles/restrictions).

    ``email`` is PII: exposed only on Admin-scoped responses, redacted from
    logs, and never echoed in 422 error detail. ``restrictions`` of ``None``
    means unrestricted. Timestamps serialize as ISO-8601 with a ``Z`` suffix.
    """

    user_id: str = Field(min_length=1, max_length=36)
    email: EmailStr = Field(repr=False)
    full_name: str
    roles: list[RoleLiteral]
    active: bool
    created_at_utc: AwareDatetime
    updated_at_utc: AwareDatetime
    restrictions: DataRestrictionDTO | None = None

    @field_serializer("created_at_utc", "updated_at_utc")
    def _serialize_utc(self, value: datetime) -> str:
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class PermissionsDTO(_ResponseModel):
    """GET ``/api/v1/users/{user_id}/permissions`` response body (server-resolved).

    ``permissions`` is computed by ``ManageUserUseCase.get_permissions`` /
    ``PermissionService.effective_permissions`` from the role->permission matrix
    plus restrictions; no request DTO carries this field, and client-supplied
    permission claims are never round-tripped (CWE-863). ``restrictions`` is
    non-optional so RLS predicate injection has a single access path — empty
    lists rather than ``None`` when unrestricted.
    """

    permissions: list[str]
    restrictions: DataRestrictionDTO


UserPage = PageEnvelope[UserDTO]
"""Cursor-paginated envelope for GET ``/api/v1/users?cursor=&limit=``."""


def role_literal_values() -> tuple[str, ...]:
    """Return the wire role vocabulary (consumed by the domain-parity CI test)."""
    return get_args(RoleLiteral)


__all__ = [
    "DataRestrictionDTO",
    "PermissionsDTO",
    "RestrictionId",
    "RoleAssignDTO",
    "RoleLiteral",
    "UserCreateDTO",
    "UserDTO",
    "UserPage",
    "UserPatchDTO",
    "role_literal_values",
]
