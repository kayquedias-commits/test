"""User administration: the governance surface for accounts, roles and row-level scope.

Capability #12 (§4.3). It shares the ``User`` aggregate with Module D authentication but
is emphatically *not* authentication: nothing here issues a token, validates a
credential or touches a session. It manages account lifecycle (create / patch /
soft-deactivate) and permission topology (role set, row-level restrictions), which is why
identity verification and account administration stay separate capabilities.

Application layer (Dependency Rule, §3.1): depends only on ports (``UnitOfWork``,
``CachePort``), the application ``PermissionService`` and domain types. No HTTP framework,
ORM or auth-middleware type crosses inward — the caller arrives as the structural
:class:`Principal` protocol, satisfied by the middleware's verified principal, and client
role/permission flags are never consulted (§5.2).

Guard order inside one short transaction is load-bearing: input validation, then the
admin-scope check decided from the DB-loaded ``User``, then MFA step-up, and only after
those is the target account even read — so an unauthorized caller never learns whether an
identifier exists. Target checks (self-modification lockout guard, inactive state,
segregation of duties) precede the write. Every mutation commits exactly one audit row in
the same transaction as the business change (§7.3 security-sensitive flush), so a
rolled-back grant leaves no orphan row and a committed grant is never without its record.
Permission-cache invalidation runs *after* commit: a failed eviction only costs the 5
minute LRU staleness window (§7.1), while invalidating before a rollback would wrongly
advertise a change that never happened.

Assumed: the published event vocabulary exposes no ``user.created``/``user.updated``/
``user.deactivated`` event, so :class:`PermissionChanged` is the single audit-bearing row
for every mutation here (its ``roles_before``/``roles_after``/``restrictions_changed``
fields are exactly the required actor/resource/diff triple, identifiers only) and
:class:`RoleChanged` is used solely as the post-commit cache-invalidation signal, never
written to the outbox.

Assumed: MFA step-up (§5.1) covers ``assign_roles`` and ``deactivate`` outright, and
``create`` whenever it carries initial roles — creating an already-privileged account is
the same privileged act as granting those roles afterwards.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass
from typing import Protocol

from app.application.ports.cache_port import CacheKeys, CachePort
from app.application.ports.unit_of_work import UnitOfWork
from app.application.services.permissions import PermissionService
from app.domain.entities.user import DataRestriction, Role, User
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    NotFoundError,
    SegregationOfDutiesError,
)
from app.domain.events import PermissionChanged, RoleChanged

__all__ = ["ManageUserUseCase", "Principal", "UserData", "UserDataPatch"]

logger = logging.getLogger(__name__)

# Canonical action strings, i.e. the vocabulary the permission matrix and
# EVENT_AUDIT_ACTION use. A free-form label such as "manage_users" resolves to nothing
# and would therefore deny every request.
MANAGE_USERS_ACTION = "user.manage"
ROLE_ASSIGN_ACTION = "user.role_assign"
DATA_RESTRICTION_ACTION = "data_restriction.manage"


def _resource_for(action: str) -> str:
    """Resource descriptor an action belongs to: its first dotted segment.

    Both the aggregate's resource-type gate and ``PermissionService``'s resource
    vocabulary are keyed this way, so hard-coding one spelling for every action would make
    ``data_restriction.manage`` deny unconditionally.
    """
    return action.split(".", 1)[0]


# Distributed cache entry holding the merged role -> permission matrix (§7.1). The literal
# is the key named by the caching design; ``CacheKeys.config`` is the port's namespaced
# spelling for the same logical entry, so both are evicted rather than guessing which one
# a given deployment writes.
_MATRIX_CACHE_KEY = "perms:matrix"
_MATRIX_CACHE_KEYS = (_MATRIX_CACHE_KEY, CacheKeys.config("role_permission_map"))

# RoleChanged names the edited matrix rather than one role: PermissionService purges the
# whole merged map on any role event, so an accurate label is informational only.
_MATRIX_ROLE_LABEL = "role_permission_map"

# Same shape DomainEvent requires; a malformed caller-supplied id is replaced, never
# propagated into the audit chain hash.
_CORRELATION_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

# Bounded to the audit ``resource_id`` grammar so an identifier that would later be
# rejected by the audit write is rejected here, before anything mutates. Opaque tokens and
# UUIDs both fit; SQL metacharacters, path traversal and over-long values do not. The
# value only ever reaches a repository bind parameter (CWE-89, CWE-36).
_USER_ID_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

# Lowercase-normalized form is what is stored and what is looked up, so
# ``Alice@Corp.com`` and ``alice@corp.com`` can never become two principals. The pattern is
# an allowlist: control characters, embedded whitespace and null bytes fail it.
_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}")
_MAX_EMAIL_CHARS = 254

# Matches the aggregate's own cap, so the use case never rejects what the root accepts.
_MAX_FULL_NAME_CHARS = 128
_MAX_JURISDICTION_CHARS = 10

# C0/C1 control characters and zero-width code points: these survive into admin grids and
# audit exports, where they spoof display names and forge log records (CWE-79, CWE-117).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f]")

# Row-level identifier lists are bounded (CWE-400) and shape-checked: they become bind
# parameters in ``WHERE account_id = ANY(:ids)`` predicates, and an unbounded list is an
# unbounded query.
_RESTRICTION_ID_RE = re.compile(r"[A-Za-z0-9_.:\-]{1,64}")
_MAX_RESTRICTION_IDS = 500

_RESTRICTION_ID_FIELDS = ("entity_ids", "account_ids", "department_ids")


class Principal(Protocol):
    """Minimal identity surface a caller must provide; satisfied structurally.

    The concrete implementation is produced by the auth middleware from a verified JWT,
    which is the only trusted source for ``mfa_verified`` — a value read from the request
    body would collapse the step-up control (CWE-287).
    """

    user_id: str
    roles: tuple[str, ...]
    jurisdiction: str | None
    data_restrictions: tuple[str, ...]
    mfa_verified: bool


@dataclass(frozen=True, slots=True)
class UserData:
    """Create-account intent: identity plus an optional initial additive role set."""

    email: str
    full_name: str
    roles: frozenset[Role] = frozenset()


@dataclass(frozen=True, slots=True)
class UserDataPatch:
    """Profile-patch intent, deliberately limited to the two descriptive fields.

    ``roles``, ``active`` and ``jurisdiction`` are absent by design: each is a separate
    privileged verb (``assign_roles``, ``deactivate``, ``set_data_restrictions``) with its
    own authorization and MFA gate, so a profile edit can never carry a privilege change as
    a side effect (CWE-915).
    """

    email: str | None = None
    full_name: str | None = None


class ManageUserUseCase:
    """Administer accounts, role assignments and row-level data restrictions.

    Every mutating method opens exactly one unit of work, writes exactly one audit row,
    and evicts the permission matrix after commit. Reads never audit: a permission lookup
    is a query, not a lifecycle event.
    """

    def __init__(
        self,
        uow: UnitOfWork,
        perms: PermissionService,
        cache: CachePort,
    ) -> None:
        self._uow = uow
        self._perms = perms
        self._cache = cache

    def create(
        self,
        data: UserData,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> User:
        """Create an account, optionally with an initial additive role set.

        Args:
            data: Email, display name and initial roles; the email is normalized to its
                lowercase trimmed form before uniqueness check and storage.
            actor: Authenticated principal; must hold ``user.manage`` scope, and
                ``mfa_verified`` when initial roles are non-empty.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The persisted ``User`` aggregate as it stands after commit.

        Raises:
            DomainError: Email or name malformed, or the email is already taken.
            InsufficientPermissionError: Actor is unresolvable, lacks admin scope, or
                assigned roles without MFA step-up.
            SegregationOfDutiesError: The initial role set breaches SoD (§5.2).
        """
        email = self._normalize_email(data.email)
        full_name = self._normalize_full_name(data.full_name)
        roles = self._normalize_roles(data.roles)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id, MANAGE_USERS_ACTION)
            self._assert_scope(actor_user, MANAGE_USERS_ACTION)
            if roles:
                self._assert_mfa(actor, ROLE_ASSIGN_ACTION)
            self._assert_email_available(email)

            new_user = User(
                user_id=str(uuid.uuid4()),
                email=email,
                full_name=full_name,
                roles=roles,
            )
            self._assert_segregation_of_duties(new_user)

            self._save_user(new_user)
            self._stage_audit(
                self._build_permission_changed(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    target_user_id=new_user.user_id,
                    roles_before=(),
                    roles_after=self._role_values(new_user.roles),
                    restrictions_changed=False,
                )
            )
            self._uow.commit()

        self._invalidate_permission_caches(actor_id)
        # The aggregate carries no secret material by construction (no password hash or
        # TOTP secret is a field of the domain entity); the response DTO stays explicit in
        # the interface adapter.
        return new_user

    def update(
        self,
        user_id: str,
        data: UserDataPatch,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> User:
        """Patch an account's descriptive fields (email and/or display name).

        Deactivation is *not* a patchable field: it is the dedicated ``deactivate`` verb,
        which carries the MFA gate (§5.1) and is the only path that soft-disables a
        principal.

        Args:
            user_id: Opaque identifier of the account to patch.
            data: Fields to replace; ``None`` means "leave unchanged".
            actor: Authenticated principal; must hold ``user.manage`` scope.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The patched ``User`` aggregate as it stands after commit.

        Raises:
            NotFoundError: Account absent or outside the actor's jurisdiction scope.
            DomainError: A supplied field is malformed, or the new email is taken.
            InsufficientPermissionError: Actor unresolvable or lacks admin scope.
        """
        email = None if data.email is None else self._normalize_email(data.email)
        full_name = (
            None if data.full_name is None else self._normalize_full_name(data.full_name)
        )
        validated_id = self._validate_user_id(user_id)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id, MANAGE_USERS_ACTION)
            self._assert_scope(actor_user, MANAGE_USERS_ACTION)
            target = self._load_target(validated_id, actor_user)

            if email is None and full_name is None:
                # An empty patch is a no-op: recording one would write an audit row with an
                # empty diff, diluting the trail rather than describing a change.
                return target

            if email is not None and email != target.email:
                self._assert_email_available(email)
                target.email = email
            if full_name is not None:
                target.full_name = full_name

            role_values = self._role_values(target.roles)
            self._save_user(target)
            self._stage_audit(
                self._build_permission_changed(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    target_user_id=target.user_id,
                    roles_before=role_values,
                    roles_after=role_values,
                    restrictions_changed=False,
                )
            )
            self._uow.commit()

        # No matrix eviction here: a name or email change cannot alter the role ->
        # permission map, and evicting on every profile edit would turn the 5-minute matrix
        # cache into a write-through of the role table.
        return target

    def deactivate(
        self, user_id: str, actor: Principal, correlation_id: str | None = None
    ) -> User:
        """Soft-disable an account; privileged, destructive, and idempotent.

        The row is never deleted: roles, restrictions and the account itself remain as the
        SOX chain-of-custody snapshot (§2.5 — no hard deletes anywhere in this capability).
        From this point ``User.can()`` denies unconditionally, which is what blocks future
        authentication as well as every authorization decision.

        Args:
            user_id: Opaque identifier of the account to disable.
            actor: Authenticated principal; must hold ``user.manage`` scope **and** have
                verified MFA, on parity with report deletion (§5.1).
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The (possibly already inactive) ``User`` aggregate.

        Raises:
            NotFoundError: Account absent or outside the actor's jurisdiction scope.
            InsufficientPermissionError: Missing admin scope or missing MFA verification.
            DomainError: The actor is attempting to deactivate their own account.
        """
        validated_id = self._validate_user_id(user_id)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id, MANAGE_USERS_ACTION)
            self._assert_scope(actor_user, MANAGE_USERS_ACTION)
            self._assert_mfa(actor, MANAGE_USERS_ACTION)
            target = self._load_target(validated_id, actor_user)

            if target.user_id == actor_user.user_id:
                raise self._self_modification_forbidden()

            if not target.active:
                # Idempotent and audit-silent: the state is already correct, and writing a
                # row per retry would let a retried call flood the immutable trail.
                return target

            role_values = self._role_values(target.roles)
            target.deactivate()
            self._save_user(target)
            self._stage_audit(
                self._build_permission_changed(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    target_user_id=target.user_id,
                    roles_before=role_values,
                    roles_after=role_values,
                    restrictions_changed=False,
                )
            )
            self._uow.commit()

        # Revocation must not wait for a TTL: the matrix is evicted even though the
        # target's role set is unchanged, because ``active`` is what now denies.
        self._invalidate_permission_caches(actor_id)
        return target

    def assign_roles(
        self,
        user_id: str,
        roles: frozenset[Role],
        actor: Principal,
        correlation_id: str | None = None,
    ) -> User:
        """Replace a principal's additive role set with ``roles``.

        Defense in depth: the route carries ``require_mfa()`` and the SoD invariant lives
        in the aggregate; this method repeats the MFA assertion and re-checks the merged
        effective permission set, so neither control can be bypassed by a misconfigured
        gateway or a config-as-data matrix edit (§5.1, §5.2).

        Args:
            user_id: Opaque identifier of the account whose roles change.
            roles: Complete desired set; members must be canonical :class:`Role` values. An
                empty set is a valid deny-all state (fail-closed), not an error.
            actor: Authenticated principal; must hold ``user.role_assign`` scope and have
                verified MFA.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The ``User`` aggregate carrying the new role set.

        Raises:
            NotFoundError: Account absent or outside the actor's jurisdiction scope.
            InsufficientPermissionError: Missing scope or missing MFA verification.
            SegregationOfDutiesError: The resulting set breaches SoD (§5.2).
            DomainError: Malformed role input, an inactive target, or an attempt to strip
                the actor's own Admin role.
        """
        validated_id = self._validate_user_id(user_id)
        candidate_roles = self._normalize_roles(roles)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id, ROLE_ASSIGN_ACTION)
            self._assert_scope(actor_user, ROLE_ASSIGN_ACTION)
            self._assert_mfa(actor, ROLE_ASSIGN_ACTION)
            target = self._load_target(validated_id, actor_user)

            if not target.active:
                # Granting roles to a disabled account would stage a latent escalation for
                # whoever re-enables it; a competing deactivate in the same window is
                # serialized by the row lock and surfaces here instead (CWE-362).
                raise DomainError(
                    "Target account is inactive.",
                    "TARGET_INACTIVE",
                    {"resource_type": "user", "resource_id": target.user_id},
                )

            if target.user_id == actor_user.user_id and Role.ADMIN not in candidate_roles:
                # Lockout guard: an Admin who can strip their own Admin role cannot
                # administer anything afterwards, including their own recovery.
                raise self._self_modification_forbidden()

            roles_before = self._role_values(target.roles)
            held = frozenset(target.roles)

            # Revocations first, so every grant-time SoD check inside the aggregate
            # evaluates against the final candidate state rather than a transient superset.
            for role in sorted(held - candidate_roles, key=lambda item: item.value):
                target.revoke_role(role)
            for role in sorted(candidate_roles - held, key=lambda item: item.value):
                # ``grant_role`` validates the candidate before assigning, so a raised error
                # leaves the aggregate's role set byte-identical and the enclosing
                # transaction rolls back with it.
                target.grant_role(role, granted_by=actor_id)

            self._assert_segregation_of_duties(target)

            self._save_user(target)
            self._stage_audit(
                self._build_permission_changed(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    target_user_id=target.user_id,
                    roles_before=roles_before,
                    roles_after=self._role_values(target.roles),
                    restrictions_changed=False,
                )
            )
            self._uow.commit()

        self._invalidate_permission_caches(actor_id)
        return target

    def set_data_restrictions(
        self,
        user_id: str,
        restrictions: DataRestriction,
        actor: Principal,
        correlation_id: str | None = None,
    ) -> User:
        """Replace one account's row-level/account/jurisdiction data scope.

        The tri-state semantics of :class:`DataRestriction` are preserved verbatim: ``None``
        narrows nothing, ``frozenset()`` is an explicit deny-all, and a populated set is an
        allowlist. Normalizing an empty collection to ``None`` would silently widen access,
        which is why no defaulting happens here.

        Args:
            user_id: Opaque identifier of the account to scope.
            restrictions: The single restriction row to install.
            actor: Authenticated principal; must hold ``data_restriction.manage`` scope.
            correlation_id: Request correlation id, reused when well-formed.

        Returns:
            The ``User`` aggregate carrying the new restriction row.

        Raises:
            NotFoundError: Account absent or outside the actor's jurisdiction scope.
            InsufficientPermissionError: Actor unresolvable or lacks scope.
            DomainError: Malformed restriction input, an over-long id list, or an inactive
                target.
            SegregationOfDutiesError: The resulting effective set breaches SoD.
        """
        validated_id = self._validate_user_id(user_id)
        self._validate_restriction(restrictions)
        actor_id = self._actor_id(actor)
        event_correlation = self._correlation_id(correlation_id)

        with self._uow:
            actor_user = self._load_actor(actor_id, DATA_RESTRICTION_ACTION)
            self._assert_scope(actor_user, DATA_RESTRICTION_ACTION)
            target = self._load_target(validated_id, actor_user)

            if not target.active:
                raise DomainError(
                    "Target account is inactive.",
                    "TARGET_INACTIVE",
                    {"resource_type": "user", "resource_id": target.user_id},
                )

            role_values = self._role_values(target.roles)
            target.set_restrictions([restrictions])
            self._assert_segregation_of_duties(target)

            self._save_user(target)
            self._stage_audit(
                self._build_permission_changed(
                    correlation_id=event_correlation,
                    actor_id=actor_id,
                    target_user_id=target.user_id,
                    roles_before=role_values,
                    roles_after=role_values,
                    restrictions_changed=True,
                )
            )
            self._uow.commit()

        self._invalidate_permission_caches(actor_id)
        return target

    def get_permissions(
        self, user_id: str, actor: Principal, correlation_id: str | None = None
    ) -> list[str]:
        """Effective additive permissions for one account, Admin-scoped.

        A query rather than a lifecycle event, so no audit row is written and no cache is
        evicted: the role matrix read is served from the 300 s in-process map (§7.1).

        Args:
            user_id: Opaque identifier of the account to inspect.
            actor: Authenticated principal; must hold ``user.manage`` scope.
            correlation_id: Accepted for signature parity with the mutating verbs; unused,
                because a read writes nothing.

        Returns:
            Sorted effective permission strings; empty for an inactive account, matching
            what ``User.can()`` will answer for it.

        Raises:
            NotFoundError: Account absent or outside the actor's jurisdiction scope.
            InsufficientPermissionError: Actor unresolvable or lacks admin scope.
        """
        del correlation_id
        validated_id = self._validate_user_id(user_id)
        actor_id = self._actor_id(actor)

        with self._uow:
            actor_user = self._load_actor(actor_id, MANAGE_USERS_ACTION)
            self._assert_scope(actor_user, MANAGE_USERS_ACTION)
            target = self._load_target(validated_id, actor_user)
            if not target.active:
                return []
            # The service's union adds the runtime matrix's grants, which the aggregate
            # alone cannot see; the answer must match what ``can`` will enforce.
            return sorted(self._perms.effective_permissions(target))

    # -- guards ---------------------------------------------------------------

    def _assert_scope(self, actor_user: User, action: str) -> None:
        """Require one admin-scope capability, decided from the DB-loaded role set."""
        if self._perms.can(actor_user, action, _resource_for(action)) is not True:
            raise self._denied(action)

    def _load_actor(self, actor_id: str, action: str) -> User:
        """Resolve the caller's aggregate, denying uniformly when it does not exist."""
        actor_user = self._get_user(actor_id)
        if actor_user is None:
            # Same answer as a missing capability: a token whose subject row was removed
            # must not be distinguishable from an unauthorized caller.
            raise self._denied(action)
        return actor_user

    @staticmethod
    def _assert_mfa(actor: Principal, action: str) -> None:
        """Require step-up for privileged and destructive acts (§5.1).

        Checked here as well as at the route, so a gateway that strips the MFA claim still
        cannot reach a role grant or a deactivation (CWE-287, defense in depth).
        """
        if actor.mfa_verified is not True:
            raise InsufficientPermissionError(
                "MFA verification is required for this operation.",
                {
                    "action": action,
                    "resource": _resource_for(action),
                    "reason": "mfa_step_up_required",
                },
            )

    def _assert_email_available(self, email: str) -> None:
        """Reject a duplicate on the normalized email, without disclosing the holder."""
        repository = getattr(self._uow, "users", None)
        lookup = getattr(repository, "get_by_email", None)
        if not callable(lookup):
            # The persistence layer keeps the unique lower(email) index, so uniqueness is
            # still enforced; this read only produces the friendlier conflict.
            return
        if lookup(email) is None:
            return
        # Uniform message, no user id and no active/inactive hint: an existence oracle over
        # a deactivated account would leak which addresses were previously provisioned.
        raise DomainError(
            "A user with this email already exists.",
            "EMAIL_EXISTS",
            {"field": "email"},
        )

    def _assert_segregation_of_duties(self, user: User) -> None:
        """Enforce the §5.2 invariant over the candidate state before it can persist.

        Two independent evaluations, because the two guards see different worlds: the
        aggregate's rule needs role identities (Generator + Approver, and the audit-mutation
        combinations), while the service's rule sees the runtime role-permission matrix's
        additional config-as-data grants that the domain must never read.
        """
        if user.violates_segregation_of_duties():
            # Details of *which* combination clashed stay in the log-side exception the
            # aggregate would build; the client sees the policy statement only.
            raise SegregationOfDutiesError(
                "Requested role combination violates segregation-of-duties policy.",
                {"resource_type": "user", "resource_id": user.user_id},
            )
        self._perms.assert_no_sod_violation(self._perms.effective_permissions(user))

    @staticmethod
    def _self_modification_forbidden() -> DomainError:
        """Build the lockout-prevention error shared by the two self-guards."""
        return DomainError(
            "An administrator cannot remove their own Admin role or deactivate their own account.",
            "SELF_MODIFICATION_FORBIDDEN",
            {"resource": _resource_for(MANAGE_USERS_ACTION), "reason": "lockout_prevention"},
        )

    @staticmethod
    def _denied(action: str) -> InsufficientPermissionError:
        """Build the one indistinguishable authorization denial for every admin verb."""
        return InsufficientPermissionError(
            "Not authorized to manage user accounts.",
            {"action": action, "resource": _resource_for(action)},
        )

    # -- repository helpers ---------------------------------------------------

    def _load_target(self, user_id: str, actor_user: User) -> User:
        """Fetch the target account, reporting out-of-scope as absent.

        A cross-jurisdiction identifier answers exactly like a missing one, so the admin
        surface is not a user-enumeration oracle (API1:2023 BOLA, CWE-639). Runs only after
        the caller has passed the scope and MFA gates, so a denial never carries a
        not-found signal at all.
        """
        target = self._get_user(user_id)
        if target is None:
            raise self._not_found(user_id)

        scope = self._perms.row_level_predicate(actor_user)
        target_jurisdiction = getattr(target, "jurisdiction", None)
        if (
            isinstance(scope.jurisdiction, str)
            and isinstance(target_jurisdiction, str)
            and scope.jurisdiction.strip().casefold() != target_jurisdiction.strip().casefold()
        ):
            # A jurisdiction-restricted administrator sees only their own partition; an
            # unrestricted one (null) is org-wide and is not narrowed here.
            raise self._not_found(user_id)
        return target

    @staticmethod
    def _not_found(user_id: str) -> NotFoundError:
        """Build the uniform absent-account error for real and malformed ids alike."""
        return NotFoundError(
            "User not found.",
            {"resource_type": "user", "resource_id": user_id},
        )

    def _get_user(self, user_id: str) -> User | None:
        """Look one account up through the repository, hiding the port's naming variant."""
        repository = getattr(self._uow, "users", None)
        fetch = getattr(repository, "get_by_id", None)
        if not callable(fetch):
            fetch = getattr(repository, "get", None)
        if not callable(fetch):
            raise DomainError(
                "User persistence is unavailable.",
                "USER_PERSIST_UNSUPPORTED",
                {"resource": _resource_for(MANAGE_USERS_ACTION)},
            )
        return fetch(user_id)

    def _save_user(self, user: User) -> None:
        """Persist the aggregate through whichever write verb the repository exposes."""
        repository = getattr(self._uow, "users", None)
        for verb in ("save", "add", "update"):
            method = getattr(repository, verb, None)
            if callable(method):
                method(user)
                return
        raise DomainError(
            "User persistence is unavailable.",
            "USER_PERSIST_UNSUPPORTED",
            {"resource": _resource_for(MANAGE_USERS_ACTION)},
        )

    # -- audit + cache side effects -------------------------------------------

    def _stage_audit(self, event: PermissionChanged) -> None:
        """Queue the single audit row for a mutation inside the caller's transaction.

        Every mutation here is security-sensitive, so it is staged with the synchronous
        flush request (§7.3): the outbox worker drains these ahead of its batching window
        rather than waiting for 500 ms or 50 entries.
        """
        try:
            self._uow.write_audit_outbox(event, sync_flush=True)
        except TypeError:
            # Older port shape without a flush hint: the row is still staged in the same
            # transaction, so atomicity holds and only flush timing differs — the worker
            # classifies the ``user.permission_change`` action as security-sensitive.
            self._uow.write_audit_outbox(event)

    @staticmethod
    def _build_permission_changed(
        *,
        correlation_id: str,
        actor_id: str,
        target_user_id: str,
        roles_before: tuple[str, ...],
        roles_after: tuple[str, ...],
        restrictions_changed: bool,
    ) -> PermissionChanged:
        """Build the audit-bearing event: identifiers and role values, never PII."""
        return PermissionChanged(
            correlation_id=correlation_id,
            actor_id=actor_id,
            target_user_id=target_user_id,
            changed_by=actor_id,
            roles_before=roles_before,
            roles_after=roles_after,
            restrictions_changed=restrictions_changed,
        )

    def _invalidate_permission_caches(self, actor_id: str) -> None:
        """Drop the matrix from both tiers after a committed privilege change (§7.1).

        Ordering matters: the distributed entry is evicted first because other instances
        read it, then this process's LRU through the service's event hook. Failures are
        logged and swallowed — a stale matrix costs at most its 300 s TTL, whereas raising
        here would report a committed privilege change as failed.
        """
        event = RoleChanged(
            correlation_id=uuid.uuid4().hex,
            actor_id=actor_id,
            role=_MATRIX_ROLE_LABEL,
            permission=None,
            change="matrix_updated",
            changed_by=actor_id,
        )
        for key in _MATRIX_CACHE_KEYS:
            try:
                self._cache.evict(key)
            except Exception:
                logger.warning(
                    "permission matrix cache eviction failed",
                    extra={"cache_key": key, "correlation_id": event.correlation_id},
                    exc_info=True,
                )
        try:
            self._perms.invalidate_permission_cache(event)
        except Exception:
            logger.warning(
                "in-process permission cache invalidation failed",
                extra={"correlation_id": event.correlation_id},
                exc_info=True,
            )

    # -- input normalization --------------------------------------------------

    @staticmethod
    def _actor_id(actor: Principal) -> str:
        """Return the caller's verified subject id or deny the request outright."""
        user_id = getattr(actor, "user_id", None)
        if not isinstance(user_id, str) or not _USER_ID_RE.fullmatch(user_id):
            raise InsufficientPermissionError(
                "Not authorized to manage user accounts.",
                {
                    "action": MANAGE_USERS_ACTION,
                    "resource": _resource_for(MANAGE_USERS_ACTION),
                },
            )
        return user_id

    @staticmethod
    def _validate_user_id(user_id: str) -> str:
        """Return ``user_id`` when it fits the opaque-token grammar, else report it absent.

        Rejects path traversal, SQL metacharacters and over-long values before they reach a
        repository bind parameter (CWE-89, CWE-36). The answer is the same one an unknown id
        receives, so input shape never becomes an oracle either.
        """
        if not isinstance(user_id, str) or not _USER_ID_RE.fullmatch(user_id):
            raise NotFoundError("User not found.", {"resource_type": "user", "resource_id": "invalid"})
        return user_id

    @staticmethod
    def _normalize_email(email: object) -> str:
        """Return the storable lowercase form of ``email`` or reject it (CWE-20)."""
        if type(email) is not str:
            raise DomainError(
                "email is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "email", "reason": "must be a string"},
            )
        candidate = email.strip().casefold()
        if not candidate:
            raise DomainError(
                "email is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "email", "reason": "must not be empty"},
            )
        if len(candidate) > _MAX_EMAIL_CHARS:
            raise DomainError(
                "email is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "email", "reason": f"exceeds {_MAX_EMAIL_CHARS} characters"},
            )
        if _CONTROL_CHARS_RE.search(candidate) or not _EMAIL_RE.fullmatch(candidate):
            # The offending value is deliberately not echoed: it may itself be the
            # attacker's payload and would land in the response body.
            raise DomainError(
                "email is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "email", "reason": "not a valid email address"},
            )
        return candidate

    @staticmethod
    def _normalize_full_name(full_name: object) -> str:
        """Return the storable display name or reject malformed content."""
        if type(full_name) is not str:
            raise DomainError(
                "full_name is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "full_name", "reason": "must be a string"},
            )
        if _CONTROL_CHARS_RE.search(full_name):
            raise DomainError(
                "full_name is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "full_name", "reason": "contains control characters"},
            )
        cleaned = full_name.strip()
        if not cleaned:
            raise DomainError(
                "full_name is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "full_name", "reason": "must not be empty"},
            )
        if len(cleaned) > _MAX_FULL_NAME_CHARS:
            raise DomainError(
                "full_name is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "full_name", "reason": f"exceeds {_MAX_FULL_NAME_CHARS} characters"},
            )
        return cleaned

    @staticmethod
    def _normalize_roles(roles: object) -> frozenset[Role]:
        """Coerce a role collection to canonical members, allowing only the enum (§5.3)."""
        if isinstance(roles, (str, bytes)) or roles is None:
            raise DomainError(
                "roles is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "roles", "reason": "must be a collection of roles"},
            )
        if isinstance(roles, frozenset) and all(isinstance(role, Role) for role in roles):
            return roles
        try:
            members = tuple(roles)  # type: ignore[arg-type]
        except TypeError:
            raise DomainError(
                "roles is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "roles", "reason": "must be a collection of roles"},
            ) from None
        normalized: set[Role] = set()
        for member in members:
            try:
                normalized.add(member if isinstance(member, Role) else Role(member))
            except ValueError:
                raise DomainError(
                    "roles is invalid.",
                    "INVALID_FIELD_FORMAT",
                    {"field": "roles", "reason": "contains an unknown role"},
                ) from None
        # An empty set is meaningful: it is deny-all, and revoking a principal's last role
        # is a legitimate hardening action rather than an error.
        return frozenset(normalized)

    @staticmethod
    def _validate_restriction(restrictions: DataRestriction) -> None:
        """Validate shape and size of one restriction row before it can be installed."""
        if not isinstance(restrictions, DataRestriction):
            raise DomainError(
                "restrictions is invalid.",
                "INVALID_FIELD_FORMAT",
                {"field": "restrictions", "reason": "must be a DataRestriction"},
            )

        jurisdiction = restrictions.jurisdiction
        if jurisdiction is not None:
            cleaned = jurisdiction.strip()
            if (
                _CONTROL_CHARS_RE.search(cleaned)
                or not cleaned
                or len(cleaned) > _MAX_JURISDICTION_CHARS
            ):
                raise DomainError(
                    "jurisdiction is invalid.",
                    "INVALID_FIELD_FORMAT",
                    {"field": "jurisdiction", "reason": "must be a short jurisdiction code"},
                )

        for field_name in _RESTRICTION_ID_FIELDS:
            identifiers = getattr(restrictions, field_name, None)
            if identifiers is None:
                # Unrestricted on this dimension; distinct from an empty deny-all set, and
                # neither one is defaulted into the other.
                continue
            if len(identifiers) > _MAX_RESTRICTION_IDS:
                raise DomainError(
                    f"{field_name} exceeds {_MAX_RESTRICTION_IDS} identifiers.",
                    "RESTRICTION_LIST_OVERFLOW",
                    {"field": field_name, "max": _MAX_RESTRICTION_IDS},
                )
            for identifier in identifiers:
                if not isinstance(identifier, str) or not _RESTRICTION_ID_RE.fullmatch(
                    identifier
                ):
                    raise DomainError(
                        f"{field_name} is invalid.",
                        "INVALID_FIELD_FORMAT",
                        {"field": field_name, "reason": "contains a malformed identifier"},
                    )

    @staticmethod
    def _role_values(roles: object) -> tuple[str, ...]:
        """Sorted role strings for the audit diff; enum members or raw values alike."""
        return tuple(sorted(getattr(role, "value", str(role)) for role in roles or ()))

    @staticmethod
    def _correlation_id(correlation_id: str | None) -> str:
        """Return a usable correlation id, generating one when the caller's is unusable."""
        if isinstance(correlation_id, str) and _CORRELATION_ID_RE.fullmatch(correlation_id):
            return correlation_id
        return uuid.uuid4().hex
