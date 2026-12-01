"""Aggregate root for the User, Role & Access shared kernel.

Every other bounded context consumes this module for its answer to "may this
principal do X to resource Y". The aggregate is persistence-free and
framework-free: it *derives* row-level security predicates (``DataRestriction``)
but never builds them -- binding those predicates into SQL happens only at the
repository/adapter layer (``WHERE account_id = ANY(:bound_set)``).

Authorization semantics are fail-closed: an unknown action, an inactive user,
an empty role set, and the ``audit.mutate`` sentinel all deny. ``can()`` answers
the role-level and resource-type question only; the resource-row question is
resolved by ``PermissionService.row_level_predicate(user)``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from app.domain.errors import InsufficientPermissionError, SegregationOfDutiesError

__all__ = [
    "ADMIN_SYSTEM_USER_ID",
    "DEFAULT_ROLE_PERMISSIONS",
    "DataRestriction",
    "Permission",
    "PermissionGrant",
    "Role",
    "SCHEDULER_USER_ID",
    "User",
]

_MAX_USER_ID_CHARS = 64
_MAX_EMAIL_CHARS = 254
_MAX_FULL_NAME_CHARS = 128

ADMIN_SYSTEM_USER_ID = "system"
SCHEDULER_USER_ID = "scheduler"

# Synthetic principals exist only as FK targets for scheduler-driven audit rows
# and notifications. They cannot authenticate: the auth middleware must reject
# any token whose ``sub`` equals one of these values, and user-list endpoints
# must exclude them so they do not leak internal topology.


def _utc_now() -> datetime:
    """Current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Role(str, Enum):
    """Canonical role vocabulary; values match JWT ``roles[]`` claims verbatim."""

    VIEWER = "viewer"
    GENERATOR = "generator"
    APPROVER = "approver"
    ADMIN = "admin"


class Permission(str, Enum):
    """Canonical permission vocabulary.

    Shared by ``PermissionService``, the JWT ``permissions[]`` claim and the
    frontend ``permissions.ts`` mirror; member values are the wire format.
    """

    REPORT_VIEW = "report.view"
    REPORT_GENERATE = "report.generate"
    REPORT_ANNOTATE = "report.annotate"
    REPORT_APPROVE = "report.approve"
    REPORT_REJECT = "report.reject"
    REPORT_EXPORT = "report.export"
    REPORT_ARCHIVE = "report.archive"
    APPROVAL_QUEUE_VIEW = "approval.queue.view"
    DASHBOARD_VIEW = "dashboard.view"
    TEMPLATE_VIEW = "template.view"
    TEMPLATE_MANAGE = "template.manage"
    TEMPLATE_SCHEDULE = "template.schedule"
    USER_MANAGE = "user.manage"
    USER_ROLE_ASSIGN = "user.role_assign"
    DATA_RESTRICTION_MANAGE = "data_restriction.manage"
    CONFIGURATION_MANAGE = "configuration.manage"
    DATA_SOURCE_MANAGE = "data_source.manage"
    AUDIT_QUERY = "audit.query"
    AUDIT_EXPORT = "audit.export"
    AUDIT_MUTATE = "audit.mutate"
    HEALTH_VIEW = "health.view"
    NOTIFICATION_VIEW = "notification.view"
    JOB_VIEW = "job.view"


# AUDIT_MUTATE is a deny-by-default sentinel: it belongs to no canonical role and
# is never addable through the role-permission-matrix write path. Its presence in
# the enum is what makes segregation rule (c) a meaningful check rather than a
# vacuous one, and can() refuses it unconditionally on top of that, so a corrupted
# grant row still cannot be exercised.
_VIEWER_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.REPORT_VIEW,
        Permission.REPORT_EXPORT,
        Permission.DASHBOARD_VIEW,
        Permission.NOTIFICATION_VIEW,
        Permission.JOB_VIEW,
        Permission.TEMPLATE_VIEW,
    }
)

_GENERATOR_PERMISSIONS: frozenset[Permission] = _VIEWER_PERMISSIONS | frozenset(
    {
        Permission.REPORT_GENERATE,
        Permission.REPORT_ANNOTATE,
        Permission.REPORT_ARCHIVE,
        Permission.HEALTH_VIEW,
    }
)

_APPROVER_PERMISSIONS: frozenset[Permission] = _GENERATOR_PERMISSIONS | frozenset(
    {
        Permission.REPORT_APPROVE,
        Permission.REPORT_REJECT,
        Permission.APPROVAL_QUEUE_VIEW,
        Permission.TEMPLATE_MANAGE,
    }
)

# ADMIN omits REPORT_GENERATE and REPORT_APPROVE by construction: an Admin alone
# can neither generate nor approve, so self-approval is impossible at the data
# level and the runtime SoD guard is defense-in-depth for config-as-data
# mutations rather than the primary control.
_ADMIN_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.USER_MANAGE,
        Permission.USER_ROLE_ASSIGN,
        Permission.DATA_RESTRICTION_MANAGE,
        Permission.CONFIGURATION_MANAGE,
        Permission.DATA_SOURCE_MANAGE,
        Permission.AUDIT_QUERY,
        Permission.AUDIT_EXPORT,
        Permission.TEMPLATE_MANAGE,
        Permission.TEMPLATE_SCHEDULE,
        Permission.REPORT_VIEW,
        Permission.REPORT_EXPORT,
        Permission.REPORT_ARCHIVE,
        Permission.HEALTH_VIEW,
        Permission.NOTIFICATION_VIEW,
        Permission.JOB_VIEW,
    }
)

# Additive ladder: APPROVER >= GENERATOR >= VIEWER.
#
# This is the immutable default *floor*, not the whole policy. The runtime-editable
# ``app_configuration['role_permission_matrix']`` is merged over this constant by
# ``PermissionService`` (config-as-data); the domain must never read that matrix,
# and no runtime override may drop a role below the floor without an explicit
# migration. No set below grants AUDIT_MUTATE.
DEFAULT_ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType(
    {
        Role.VIEWER: _VIEWER_PERMISSIONS,
        Role.GENERATOR: _GENERATOR_PERMISSIONS,
        Role.APPROVER: _APPROVER_PERMISSIONS,
        Role.ADMIN: _ADMIN_PERMISSIONS,
    }
)

# Built once at import from the immutable Enum. A per-call mutable index would be
# shared mutable state under concurrent request handling.
_PERMISSION_INDEX: Mapping[str, Permission] = MappingProxyType(
    {permission.value: permission for permission in Permission}
)

# SoD rule (c) operands: anyone able to mutate audit records must not also be able
# to mutate the report lifecycle those records cover.
_SOD_LIFECYCLE_MUTATIONS: frozenset[str] = frozenset(
    {
        Permission.REPORT_GENERATE.value,
        Permission.REPORT_APPROVE.value,
        Permission.REPORT_REJECT.value,
    }
)


def _resolve_permission(action: str | Permission) -> Permission | None:
    """Resolve an action to its ``Permission``, or ``None`` when unknown.

    Never raises: an unrecognized action must fail closed into a denial rather
    than let a ``KeyError`` escape the authorization path.
    """
    if isinstance(action, Permission):
        return action
    if not isinstance(action, str):
        return None
    return _PERMISSION_INDEX.get(action)


def _intersect_ids(
    left: frozenset[str] | None, right: frozenset[str] | None
) -> frozenset[str] | None:
    """Narrow two id scopes: an unrestricted side defers, populated sides overlap."""
    if left is None:
        return right
    if right is None:
        return left
    return left & right


@dataclass(frozen=True, slots=True)
class DataRestriction:
    """Row-level access scope for one jurisdiction/entity dimension.

    Each dimension is tri-state and the distinction is load-bearing:

    * ``None`` -- unrestricted *within the role scope* (an Admin's usual value).
    * ``frozenset()`` -- an explicit deny-all; the row exists precisely to
      withhold access, which is not the same as being absent.
    * a populated set -- only the listed opaque ids.
    """

    jurisdiction: str | None = None
    entity_ids: frozenset[str] | None = None
    account_ids: frozenset[str] | None = None
    department_ids: frozenset[str] | None = None

    def allows_account(self, account_id: str) -> bool:
        """Whether ``account_id`` falls inside this restriction's account scope."""
        return self.account_ids is None or account_id in self.account_ids

    def allows_entity(self, entity_id: str) -> bool:
        """Whether ``entity_id`` falls inside this restriction's entity scope."""
        return self.entity_ids is None or entity_id in self.entity_ids

    def allows_jurisdiction(self, jurisdiction: str) -> bool:
        """Whether ``jurisdiction`` is covered; an unrestricted scope covers all."""
        if self.jurisdiction is None:
            return True
        return self.jurisdiction.strip().casefold() == (jurisdiction or "").strip().casefold()

    def is_unrestricted(self) -> bool:
        """Whether every dimension is unrestricted (no row-level narrowing)."""
        return (
            self.jurisdiction is None
            and self.entity_ids is None
            and self.account_ids is None
            and self.department_ids is None
        )

    def merge(self, other: DataRestriction) -> DataRestriction:
        """Combine two restriction rows for one user with intersection semantics.

        A user carrying several restriction rows must never gain the union of their
        scopes: populated sets narrow to their overlap and an unrestricted (``None``)
        side defers to the populated side. Two different non-``None`` jurisdictions
        cannot be reconciled into one row -- that is a misconfiguration and is
        refused rather than guessed at.
        """
        if not isinstance(other, DataRestriction):
            raise TypeError("other must be a DataRestriction")

        if self.jurisdiction is None:
            jurisdiction = other.jurisdiction
        elif other.jurisdiction is None:
            jurisdiction = self.jurisdiction
        elif self.allows_jurisdiction(other.jurisdiction):
            jurisdiction = self.jurisdiction
        else:
            raise InsufficientPermissionError(
                "Conflicting jurisdiction restrictions",
                {"jurisdictions": sorted({self.jurisdiction, other.jurisdiction})},
            )

        return DataRestriction(
            jurisdiction=jurisdiction,
            entity_ids=_intersect_ids(self.entity_ids, other.entity_ids),
            account_ids=_intersect_ids(self.account_ids, other.account_ids),
            department_ids=_intersect_ids(self.department_ids, other.department_ids),
        )

    def to_claims(self) -> dict[str, Any]:
        """Serialize to the JWT ``data_restrictions`` claim shape.

        The four key names are contractual -- the auth middleware,
        ``PermissionService`` and the repository adapter all read them, and a rename
        here would silently yield an unfiltered (unrestricted) query. Sets sort so
        claim bytes are reproducible.
        """
        return {
            "jurisdiction": self.jurisdiction,
            "entity_ids": None if self.entity_ids is None else sorted(self.entity_ids),
            "account_ids": None if self.account_ids is None else sorted(self.account_ids),
            "department_ids": (
                None if self.department_ids is None else sorted(self.department_ids)
            ),
        }


@dataclass(frozen=True, slots=True)
class PermissionGrant:
    """Evidence of one role-scoped permission grant, held inside the aggregate.

    This is the current-state snapshot a ``PermissionChanged`` event carries; the
    external immutable trail is written by ``AuditLogRepository``.
    """

    role: Role
    permission: Permission
    granted_by: str
    granted_at_utc: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "role", Role(self.role))
        object.__setattr__(self, "permission", Permission(self.permission))


@dataclass(slots=True, eq=False)
class User:
    """Aggregate root: identity, roles, row-level restrictions, and grant evidence.

    All writes go through the mutators below, which enforce the segregation-of-duties
    invariant and stamp ``updated_at_utc`` themselves so change-control evidence
    cannot be forged by a caller. The aggregate is built solely from DB state plus
    server-validated JWT claims; client-supplied role flags are never consulted.
    """

    user_id: str
    email: str
    full_name: str
    roles: frozenset[Role] = field(default_factory=frozenset)
    restrictions: tuple[DataRestriction, ...] = ()
    active: bool = True
    mfa_enrolled: bool = False
    created_at_utc: datetime = field(default_factory=_utc_now)
    updated_at_utc: datetime = field(default_factory=_utc_now)
    deactivated_at_utc: datetime | None = None
    # repr=False keeps PII out of tracebacks and debug logs (CWE-117 surface).
    grants: tuple[PermissionGrant, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        """Enforce structural invariants only; business rules live in mutators."""
        if not isinstance(self.user_id, str) or not self.user_id.strip():
            raise ValueError("user_id must be a non-empty string")
        if len(self.user_id) > _MAX_USER_ID_CHARS:
            raise ValueError(f"user_id exceeds {_MAX_USER_ID_CHARS} characters")

        if not isinstance(self.email, str) or "@" not in self.email:
            raise ValueError("email must contain '@'")
        if len(self.email) > _MAX_EMAIL_CHARS:
            raise ValueError(f"email exceeds {_MAX_EMAIL_CHARS} characters")
        # Lower-cased so the DB's UNIQUE(LOWER(email)) contract and JWT lookups
        # agree. Full RFC validation belongs at the DTO boundary; a regex here
        # would only add a ReDoS surface.
        self.email = self.email.strip().lower()

        if not isinstance(self.full_name, str) or not self.full_name.strip():
            raise ValueError("full_name must be a non-empty string")
        if len(self.full_name) > _MAX_FULL_NAME_CHARS:
            raise ValueError(f"full_name exceeds {_MAX_FULL_NAME_CHARS} characters")

        # Roles may arrive as raw JWT/DTO strings; an unrecognized one must reject
        # the principal rather than be silently dropped -- fail closed.
        self.roles = frozenset(
            role if isinstance(role, Role) else Role(role) for role in self.roles
        )

        self.restrictions = tuple(self.restrictions)
        for restriction in self.restrictions:
            if not isinstance(restriction, DataRestriction):
                raise TypeError("restrictions must contain DataRestriction instances")

        self.grants = tuple(self.grants)
        for grant in self.grants:
            if not isinstance(grant, PermissionGrant):
                raise TypeError("grants must contain PermissionGrant instances")

    def __repr__(self) -> str:
        return (
            f"User(user_id={self.user_id!r}, active={self.active}, "
            f"roles={sorted(role.value for role in self.roles)})"
        )

    def __eq__(self, other: object) -> bool:
        # Entity identity, not field value: two rows describing the same person
        # at different points in time are the same principal.
        if not isinstance(other, User):
            return NotImplemented
        return self.user_id == other.user_id

    def __hash__(self) -> int:
        return hash(self.user_id)

    def _effective_for(
        self, roles: frozenset[Role], grants: tuple[PermissionGrant, ...]
    ) -> frozenset[str]:
        """Effective string permissions for a given role/grant state.

        Grants count only while their role is still held, so a revoked role's grant
        records survive as evidence without continuing to widen access. Built from a
        sorted sequence so the resulting order is reproducible.
        """
        collected: set[Permission] = set()
        for role in roles:
            collected |= DEFAULT_ROLE_PERMISSIONS.get(role, frozenset())
        for grant in grants:
            if grant.role in roles:
                collected.add(grant.permission)
        return frozenset(sorted(permission.value for permission in collected))

    def effective_permissions(self) -> frozenset[str]:
        """Every permission effectively held, as string values, not enum members.

        Includes permissions layered on by the runtime role-permission matrix (they
        arrive as ``grants``) rather than only the static defaults -- which is what
        lets the SoD guard catch an override. Serialize with ``sorted()``: the set is
        built deterministically, but set iteration order is not a guarantee.
        """
        return self._effective_for(self.roles, self.grants)

    def can(self, action: str | Permission, resource: str | None = None) -> bool:
        """Whether role level and resource type permit ``action``. Never raises.

        Order is load-bearing: ``active`` short-circuits before any lookup, so an
        inactive principal is indistinguishable from an unauthorized one.
        ``audit.mutate`` is refused unconditionally even if a corrupted row or bad
        matrix write placed it in the effective set. Which *rows* of a permitted
        resource are reachable is derived separately by
        ``PermissionService.row_level_predicate`` and bound at the repository.
        """
        if not self.active:
            return False

        permission = _resolve_permission(action)
        if permission is None:
            return False

        if permission is Permission.AUDIT_MUTATE:
            return False

        if permission.value not in self.effective_permissions():
            return False

        # Resource-type gate. The resource is an opaque descriptor, never read as a
        # path or a query fragment.
        if resource is not None and permission.value.split(".", 1)[0] != str(resource):
            return False

        return True

    def _sod_conflicts(
        self, roles: frozenset[Role], effective: frozenset[str]
    ) -> dict[str, list[str]]:
        """Conflicting roles/permissions behind an SoD breach, for the admin UI.

        Payloads are sorted string lists because the exception taxonomy rejects
        non-string sequences and float values.
        """
        conflicting_roles: list[str] = []
        conflicting_permissions: list[str] = []

        # (a) dual-capability at the role-class level
        if Role.GENERATOR in roles and Role.APPROVER in roles:
            conflicting_roles.extend([Role.GENERATOR.value, Role.APPROVER.value])

        has_generate = Permission.REPORT_GENERATE.value in effective
        has_approve = Permission.REPORT_APPROVE.value in effective

        # (b) dual-capability at permission level -- also catches a config-as-data
        # override that granted approval to a Generator
        if has_generate and has_approve:
            conflicting_permissions.extend(
                [Permission.REPORT_GENERATE.value, Permission.REPORT_APPROVE.value]
            )

        # (c) audit mutation combined with report-lifecycle mutation
        if Permission.AUDIT_MUTATE.value in effective:
            lifecycle = sorted(_SOD_LIFECYCLE_MUTATIONS & effective)
            if lifecycle:
                conflicting_permissions.append(Permission.AUDIT_MUTATE.value)
                conflicting_permissions.extend(lifecycle)

        # (d) self-configured approver: could approve, then export a cleansed trail
        if (
            Permission.CONFIGURATION_MANAGE.value in effective
            and Permission.AUDIT_EXPORT.value in effective
            and has_approve
        ):
            conflicting_permissions.extend(
                [
                    Permission.CONFIGURATION_MANAGE.value,
                    Permission.AUDIT_EXPORT.value,
                    Permission.REPORT_APPROVE.value,
                ]
            )

        return {
            "conflicting_roles": sorted(set(conflicting_roles)),
            "conflicting_permissions": sorted(set(conflicting_permissions)),
        }

    def _current_sod_conflicts(self) -> dict[str, list[str]]:
        """SoD conflicts for the aggregate's present state."""
        return self._sod_conflicts(self.roles, self.effective_permissions())

    def violates_segregation_of_duties(self) -> bool:
        """Canonical SoD table -- evaluated on *effective*, not default, permissions.

        True when any of:
        (a) GENERATOR and APPROVER both held;
        (b) both ``report.generate`` and ``report.approve`` effectively held;
        (c) ``audit.mutate`` held together with any report-lifecycle mutation;
        (d) ``configuration.manage`` + ``audit.export`` + ``report.approve`` held.
        """
        conflicts = self._current_sod_conflicts()
        return bool(conflicts["conflicting_roles"] or conflicts["conflicting_permissions"])

    def assert_no_sod_violation(self) -> None:
        """Raise ``SegregationOfDutiesError`` carrying the conflicting state."""
        conflicts = self._current_sod_conflicts()
        if conflicts["conflicting_roles"] or conflicts["conflicting_permissions"]:
            raise SegregationOfDutiesError(
                "Role assignment violates segregation of duties", conflicts
            )

    def grant_role(self, role: Role | str, granted_by: str) -> None:
        """Add ``role``, refusing the change outright if it would breach SoD.

        The candidate state is validated before anything is assigned, so a raised
        error leaves ``roles`` byte-identical to its pre-call value -- a concurrent
        admin operation can never observe or persist a half-applied escalation.
        """
        role = role if isinstance(role, Role) else Role(role)
        if not isinstance(granted_by, str) or not granted_by.strip():
            raise ValueError("granted_by must be a non-empty string")

        candidate_roles = self.roles | {role}
        conflicts = self._sod_conflicts(
            candidate_roles, self._effective_for(candidate_roles, self.grants)
        )
        if conflicts["conflicting_roles"] or conflicts["conflicting_permissions"]:
            raise SegregationOfDutiesError(
                f"Cannot assign {role.value}: segregation of duties violation", conflicts
            )

        granted_at = _utc_now()
        self.grants = self.grants + tuple(
            PermissionGrant(
                role=role,
                permission=permission,
                granted_by=granted_by,
                granted_at_utc=granted_at,
            )
            for permission in sorted(
                DEFAULT_ROLE_PERMISSIONS.get(role, frozenset()), key=lambda item: item.value
            )
        )
        self.roles = candidate_roles
        self.updated_at_utc = granted_at

    def revoke_role(self, role: Role | str) -> None:
        """Drop ``role``; prior grant records stay as change-control evidence.

        Effective permissions shrink immediately because a grant counts only while
        its role is held. Revoking the last role leaves an empty effective set --
        deny-all, which is fail-closed rather than an error.
        """
        role = role if isinstance(role, Role) else Role(role)
        self.roles = frozenset(held for held in self.roles if held is not role)
        self.updated_at_utc = _utc_now()

    def set_restrictions(self, restrictions: Iterable[DataRestriction]) -> None:
        """Replace the row-level restriction rows (never widens beyond role scope)."""
        normalized = tuple(restrictions)
        for restriction in normalized:
            if not isinstance(restriction, DataRestriction):
                raise TypeError("restrictions must contain DataRestriction instances")
        self.restrictions = normalized
        self.updated_at_utc = _utc_now()

    def deactivate(self) -> None:
        """Deactivate the principal, keeping roles/restrictions as an audit snapshot."""
        self.active = False
        self.deactivated_at_utc = _utc_now()
        self.updated_at_utc = self.deactivated_at_utc

    def reactivate(self) -> None:
        """Reactivate a previously deactivated principal."""
        self.active = True
        self.deactivated_at_utc = None
        self.updated_at_utc = _utc_now()
