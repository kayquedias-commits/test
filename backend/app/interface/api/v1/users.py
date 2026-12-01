"""User/role administration router (section 4.3, capability 12): the governance surface.

Interface Adapter only. It answers "govern everyone else"; ``api/v1/auth.py`` answers
"who is calling", and the two capabilities share nothing but the ``User`` aggregate —
hence separate DTOs, separate scopes, and a separate MFA gate here.

Every route delegates to exactly one ``ManageUserUseCase`` method, passing the
verified actor so the use case can decide scope, write its synchronous audit row
(section 7.3 security-sensitive flush) and emit ``PermissionChanged``/``RoleChanged``.
Cache invalidation is therefore *not* performed here: the domain-event path owns it,
and a hand-eviction from an inbound adapter could advertise a privilege change whose
transaction later rolled back. Domain errors (``SegregationOfDutiesError``,
``InsufficientPermissionError``, ``NotFoundError``, validation) are never re-shaped
here either — ``interface/errors.py`` maps them to the taxonomy bodies. Emails are
never logged: identifiers and the correlation id only (PII redaction).

Identity comes only from verified JWT claims: no route accepts a role, permission or
actor id from the request body (CWE-807, CWE-863), and ``mfa_verified`` is asserted
true only on a path where ``require_step_up`` already passed (CWE-287).

Assumed (pinned so both sides agree): ``ManageUserUseCase`` exposes synchronous
methods ``create(data, actor, correlation_id)``,
``update(user_id, patch, actor, correlation_id)``,
``deactivate(user_id, actor, correlation_id)``,
``assign_roles(user_id, roles, actor, correlation_id)``,
``set_data_restrictions(user_id, restrictions, actor, correlation_id)`` and
``get_permissions(user_id, actor, correlation_id=None)``, each returning the persisted
``User`` aggregate; and ``list_users(email, role, active, after_user_id, limit, actor,
correlation_id)`` returning id-ordered aggregates for the keyset predicate.

Assumed: ``PrivilegedOperation`` defines no dedicated member for account deactivation
or row-level-restriction writes, so ``ROLE_ASSIGNMENT`` — the closest privilege-mutation
assertion — carries both, matching the middleware route table's treatment of role grants.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from app.application.use_cases.manage_user import (
    DATA_RESTRICTION_ACTION,
    MANAGE_USERS_ACTION,
    ROLE_ASSIGN_ACTION,
    DataRestriction,
    Role,
    UserData,
    UserDataPatch,
)
from app.dependencies import manage_user
from app.interface.middleware.auth import (
    AuthenticatedPrincipal,
    PrivilegedOperation,
    RlsScope,
    current_rls_scope,
    require_permission,
    require_step_up,
)
from app.interface.pagination import Page, clamp_limit, decode_cursor
from app.interface.schemas.user_dto import (
    DataRestrictionDTO,
    PermissionsDTO,
    RoleAssignDTO,
    RoleLiteral,
    UserCreateDTO,
    UserDTO,
    UserPage,
    UserPatchDTO,
)

_NO_STORE = "no-store, no-cache, must-revalidate"
_READ_CACHE = "private, no-cache"

# Claim-derived row-level scope members, probed rather than one name assumed: this
# tuple is informational audit context only, since authorization reads the DB-loaded
# aggregate and never this value.
_SCOPE_ID_FIELDS = ("account_ids", "entity_ids", "department_ids")

router = APIRouter(prefix="/users", tags=["users"])

@dataclass(frozen=True, slots=True)
class _Actor:
    """Caller identity as the use case's ``Principal`` protocol requires it.

    Structural adapter between the middleware's verified principal and the
    application-layer protocol, so no HTTP type crosses inward.
    """

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool

def _actor(
    principal: AuthenticatedPrincipal,
    rls_scope: RlsScope | None,
    *,
    mfa_verified: bool,
) -> _Actor:
    """Build the use-case actor from verified claims only."""
    identifiers: list[str] = []
    if rls_scope is not None:
        for field_name in _SCOPE_ID_FIELDS:
            value = getattr(rls_scope, field_name, None)
            if value:
                identifiers.extend(str(item) for item in value)
    return _Actor(
        user_id=principal.subject,
        roles=tuple(principal.roles),
        jurisdiction=principal.jurisdiction,
        data_restrictions=tuple(sorted(set(identifiers))),
        mfa_verified=mfa_verified,
    )

def _correlation_id(request: Request) -> str:
    """Return the request's correlation id for the audit linkage."""
    value = getattr(request.state, "correlation_id", None)
    return value if isinstance(value, str) else ""

def _no_store(response: Response) -> None:
    """Keep privilege-adjacent responses out of every cache tier."""
    response.headers["Cache-Control"] = _NO_STORE
    response.headers["Vary"] = "Authorization"

def _no_cache(response: Response) -> None:
    """Allow a private revalidating copy only; permission state is never fresh for long."""
    response.headers["Cache-Control"] = _READ_CACHE
    response.headers["Vary"] = "Authorization"

def _restriction_dto(restriction: DataRestriction | None) -> DataRestrictionDTO | None:
    """Project the merged row-level scope; ``None`` means unrestricted.

    The domain's tri-state (``None`` unrestricted vs. an empty deny-all set) cannot be
    carried per dimension by the wire contract, so the distinction is preserved at the
    field's own level: an absent restriction means unrestricted, a present one with
    empty lists means explicit deny-all (the DTO's documented convention).
    """
    if restriction is None or restriction.is_unrestricted():
        return None
    return DataRestrictionDTO(
        jurisdiction=restriction.jurisdiction,
        entity_ids=sorted(restriction.entity_ids or ()),
        account_ids=sorted(restriction.account_ids or ()),
    )

def _merged_restriction(user: Any) -> DataRestriction | None:
    """Collapse a user's restriction rows into one scope, or ``None`` when there are none."""
    rows = tuple(getattr(user, "restrictions", ()) or ())
    if not rows:
        return None
    merged = rows[0]
    for row in rows[1:]:
        merged = merged.merge(row)
    return merged

def _user_dto(user: Any) -> UserDTO:
    """Project the aggregate onto the admin wire shape; no credential field exists on it."""
    return UserDTO(
        user_id=user.user_id,
        email=user.email,
        full_name=user.full_name,
        roles=sorted(role.value for role in user.roles),
        active=user.active,
        created_at_utc=user.created_at_utc,
        updated_at_utc=user.updated_at_utc,
        restrictions=_restriction_dto(_merged_restriction(user)),
    )

def _permissions_dto(user: Any) -> PermissionsDTO:
    """Project the effective additive matrix plus the row-level scope."""
    return PermissionsDTO(
        permissions=sorted(user.effective_permissions()),
        restrictions=_restriction_dto(_merged_restriction(user))
        or DataRestrictionDTO(jurisdiction=None, entity_ids=[], account_ids=[]),
    )

@router.get("", response_model=UserPage)
def list_users(
    request: Request,
    response: Response,
    email: str | None = Query(default=None, max_length=254),
    role: RoleLiteral | None = Query(default=None),
    active: bool | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1),
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(MANAGE_USERS_ACTION)),
) -> dict[str, Any]:
    """List accounts with roles and a restriction summary (never token material)."""
    page_size = clamp_limit(limit)
    try:
        payload = decode_cursor(cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid_cursor") from exc
    after_user_id = payload.get("u")
    if after_user_id is not None and not isinstance(after_user_id, str):
        # A cursor signed for another ordering key cannot page this collection.
        raise HTTPException(status_code=400, detail="invalid_cursor")

    rows = use_case.list_users(
        email=email,
        role=role,
        active=active,
        after_user_id=after_user_id,
        limit=page_size + 1,
        actor=_actor(principal, current_rls_scope(request), mfa_verified=False),
        correlation_id=_correlation_id(request),
    )
    page: Page[UserDTO] = Page.from_rows(
        [_user_dto(user) for user in rows],
        page_size,
        key_fn=lambda dto: {"u": dto.user_id},
    )
    _no_cache(response)
    return UserPage.from_page(page).model_dump(mode="json")

@router.post("", response_model=UserDTO, status_code=201)
async def create_user(
    body: UserCreateDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(MANAGE_USERS_ACTION)),
) -> dict[str, Any]:
    """Create an account; role-bearing creates additionally require step-up.

    Step-up is conditional here, so it cannot be a static dependency: granting the
    initial role set is the same privileged act as granting it afterwards, while a
    role-less pre-provisioning stays a plain Admin-scoped write (CWE-287, CWE-269).
    """
    rls_scope = current_rls_scope(request)
    if body.roles:
        # Awaited before any write begins; failure raises the taxonomy's step-up error.
        await require_step_up(PrivilegedOperation.ROLE_ASSIGNMENT)(request)

    data = UserData(
        email=body.email,
        full_name=body.full_name,
        roles=frozenset(Role(value) for value in body.roles),
    )
    # The use case is synchronous and blocking, so it runs off the event loop.
    user = await run_in_threadpool(
        use_case.create,
        data,
        _actor(principal, rls_scope, mfa_verified=bool(body.roles)),
        _correlation_id(request),
    )
    _no_store(response)
    return _user_dto(user).model_dump(mode="json")

@router.patch("/{user_id}", response_model=UserDTO)
def update_user(
    user_id: str,
    body: UserPatchDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(MANAGE_USERS_ACTION)),
) -> dict[str, Any]:
    """Patch the descriptive profile only; ``active`` is not patchable here.

    Deactivation lives behind the dedicated, step-up-gated ``DELETE`` verb, so a profile
    edit can never carry a privilege change as a side effect (CWE-915).
    """
    patch = UserDataPatch(email=body.email, full_name=body.full_name)
    user = use_case.update(
        user_id,
        patch,
        actor=_actor(principal, current_rls_scope(request), mfa_verified=False),
        correlation_id=_correlation_id(request),
    )
    _no_store(response)
    return _user_dto(user).model_dump(mode="json")

@router.delete("/{user_id}", response_model=UserDTO, status_code=200)
def deactivate_user(
    user_id: str,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(MANAGE_USERS_ACTION)),
    _stepped_up: AuthenticatedPrincipal = Depends(
        require_step_up(PrivilegedOperation.ROLE_ASSIGNMENT)
    ),
) -> dict[str, Any]:
    """Logically deactivate an account — idempotent, and never a hard delete.

    Repeating the call answers 200 with the same deactivated state so a retried request
    is safe; hard deletion is out of scope because audit lineage and report provenance
    must keep resolving the actor identity for the full retention window.
    """
    user = use_case.deactivate(
        user_id,
        actor=_actor(principal, current_rls_scope(request), mfa_verified=True),
        correlation_id=_correlation_id(request),
    )
    _no_store(response)
    return _user_dto(user).model_dump(mode="json")

@router.post("/{user_id}/roles", response_model=UserDTO)
def assign_roles(
    user_id: str,
    body: RoleAssignDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(ROLE_ASSIGN_ACTION)),
    _stepped_up: AuthenticatedPrincipal = Depends(
        require_step_up(PrivilegedOperation.ROLE_ASSIGNMENT)
    ),
) -> dict[str, Any]:
    """Replace a user's role set (full-set semantics, therefore retry-safe).

    The verb is ``POST`` rather than ``PUT`` because the published endpoint surface is
    the contract; idempotency is the use case's responsibility, not the wire shape's.
    Segregation-of-duties rejection (``SOD_VIOLATION``, naming the conflicting pair) is
    raised by the aggregate and shaped centrally, with zero rows written.
    """
    user = use_case.assign_roles(
        user_id,
        frozenset(Role(value) for value in body.roles),
        actor=_actor(principal, current_rls_scope(request), mfa_verified=True),
        correlation_id=_correlation_id(request),
    )
    _no_store(response)
    return _user_dto(user).model_dump(mode="json")

@router.get("/{user_id}/permissions", response_model=PermissionsDTO)
def get_permissions(
    user_id: str,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(require_permission(MANAGE_USERS_ACTION)),
) -> dict[str, Any]:
    """Serve the effective additive matrix plus row-level scope (read-only).

    This is the access-review read path: it resolves permissions server-side from the
    role matrix and grants, and never round-trips a client permission claim (CWE-863).
    """
    user = use_case.get_permissions(
        user_id,
        actor=_actor(principal, current_rls_scope(request), mfa_verified=False),
        correlation_id=_correlation_id(request),
    )
    _no_cache(response)
    return _permissions_dto(user).model_dump(mode="json")

@router.put("/{user_id}/data-restrictions", response_model=PermissionsDTO)
def set_data_restrictions(
    user_id: str,
    body: DataRestrictionDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_user),
    principal: AuthenticatedPrincipal = Depends(
        require_permission(DATA_RESTRICTION_ACTION)
    ),
    _stepped_up: AuthenticatedPrincipal = Depends(
        require_step_up(PrivilegedOperation.ROLE_ASSIGNMENT)
    ),
) -> dict[str, Any]:
    """Replace a user's row-level scope; widening it is a privilege mutation.

    Full-replace PUT is idempotent, and an empty list stays an empty list: it means
    deny-all for that dimension, never "unset", which is what keeps a mistyped payload
    from silently widening an analyst's account scope (CWE-269).
    """
    restrictions = DataRestriction(
        jurisdiction=body.jurisdiction,
        entity_ids=frozenset(body.entity_ids),
        account_ids=frozenset(body.account_ids),
    )
    user = use_case.set_data_restrictions(
        user_id,
        restrictions,
        actor=_actor(principal, current_rls_scope(request), mfa_verified=True),
        correlation_id=_correlation_id(request),
    )
    _no_store(response)
    return _permissions_dto(user).model_dump(mode="json")
