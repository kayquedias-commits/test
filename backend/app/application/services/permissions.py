"""Server-side authority for ``can(user, action, resource)`` and RLS predicates.

Single authorization authority for the whole platform: the auth middleware's
``require_permission`` dependency and every privileged use case resolve through
``PermissionService``, so role resolution, row-level scoping and segregation-of-duties
semantics cannot drift between controllers, use cases and repositories. The ``User``
aggregate owns the invariants and supplies the primitives (``effective_permissions``,
``can``, ``DataRestriction.merge``); this service *composes* them and adds the two things
the aggregate deliberately does not know about: the runtime role-permission matrix
(config-as-data, merged additively over the domain floor) and its in-process cache. The
role-class segregation rule stays in the aggregate, where role identities are visible.

Fail-closed rules that are load-bearing here:
* an action or resource outside the closed vocabulary denies, never allows;
* ``audit.mutate`` is refused on both the matrix-load path and the check path, so a
  corrupted grant row still cannot be exercised (the audit store is write-once);
* an inactive principal or an empty role set denies;
* the role -> permission cache is keyed by nothing user-specific, so no request can
  observe another principal's authorization state.

Framework-free by construction (Dependency Rule, section 3.1): standard library plus
``app.domain.*`` only. ``can`` is total and never raises; ``require`` is the sole
raising path. MFA step-up is *not* decided here -- that is the auth middleware's
``require_mfa()`` gate.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from app.domain.entities.user import (
    DEFAULT_ROLE_PERMISSIONS,
    Permission,
    User,
)
from app.domain.errors import InsufficientPermissionError, SegregationOfDutiesError
from app.domain.events import RoleChanged

__all__ = [
    "ACTION_VOCABULARY",
    "AUDIT_MUTATION_ACTIONS",
    "RESOURCE_VOCABULARY",
    "InProcessLruLike",
    "PermissionMatrixPort",
    "PermissionService",
    "RlsPredicate",
]

_MAX_TOKEN_CHARS = 64

# One global cache entry: the value is the merged role -> permission map, never a
# per-user answer, which is what keeps cross-user permission leakage impossible.
_MATRIX_CACHE_KEY = "role_permission_map"
_MATRIX_TTL_SECONDS = 300.0
_MAX_MATRIX_ROLES = 64

# The canonical action vocabulary is the domain enum, never a copy of it, so a new
# permission cannot exist in one layer and be invisible to the other.
ACTION_VOCABULARY: frozenset[str] = frozenset(
    permission.value for permission in Permission
)

# Resources are the first dotted segment of an action, mirroring the resource-type gate
# in ``User.can``. ``approval.queue.view`` yields ``approval``, ``user.role_assign`` yields
# ``user``, and so on.
RESOURCE_VOCABULARY: frozenset[str] = frozenset(
    value.split(".", 1)[0] for value in ACTION_VOCABULARY
)

# Singular resource spellings accepted by callers for resources whose action names carry
# a compound prefix. Anything else, including ``fiscal_calendar`` (which has no action of
# its own), stays outside the vocabulary and therefore denies.
_RESOURCE_ALIASES: Mapping[str, str] = {
    "audit_log": "audit",
    "datasource": "data_source",
}

# ``audit.delete``/``audit.update`` need no entry: they are absent from
# ACTION_VOCABULARY, so the allowlist already denies them. This set covers the one
# mutation verb that *is* enumerated -- it exists in the enum so the audit-mutation
# SoD rule is a meaningful check rather than a vacuous one, and it stays unreachable.
AUDIT_MUTATION_ACTIONS: frozenset[str] = frozenset({Permission.AUDIT_MUTATE.value})

# Permission-level mirror of the domain's SoD table (rules b/c/d), kept identical so the
# two guards can never disagree: (b) generate+approve, (c) audit mutation combined with
# any report-lifecycle mutation, (d) a self-configured approver who can also export a
# cleansed trail. Rule (a), GENERATOR+APPROVER role classes, is enforced by the aggregate
# because it needs role identities rather than permission strings. A violation exists
# when any set below is a *subset* of the evaluated permission set.
_SOD_CONFLICT_SETS: frozenset[frozenset[str]] = frozenset(
    {
        frozenset({Permission.REPORT_GENERATE.value, Permission.REPORT_APPROVE.value}),
        frozenset({Permission.AUDIT_MUTATE.value, Permission.REPORT_GENERATE.value}),
        frozenset({Permission.AUDIT_MUTATE.value, Permission.REPORT_APPROVE.value}),
        frozenset({Permission.AUDIT_MUTATE.value, Permission.REPORT_REJECT.value}),
        frozenset(
            {
                Permission.CONFIGURATION_MANAGE.value,
                Permission.AUDIT_EXPORT.value,
                Permission.REPORT_APPROVE.value,
            }
        ),
    }
)

logger = logging.getLogger(__name__)


def _default_matrix_snapshot() -> dict[str, frozenset[str]]:
    """Fresh ``role -> permission values`` copy of the immutable domain floor."""
    return {
        role.value: frozenset(permission.value for permission in permissions)
        for role, permissions in DEFAULT_ROLE_PERMISSIONS.items()
    }


def _normalize_token(value: object, max_len: int = _MAX_TOKEN_CHARS) -> str | None:
    """Return ``value`` as a bare ASCII token, or ``None`` when it is not one.

    Rejecting non-ASCII outright is what stops a homoglyph action such as
    ``report.a pprove`` (Cyrillic ``а``) from reaching a membership test.
    """
    if isinstance(value, Enum):
        value = value.value
    if not isinstance(value, str):
        return None
    token = value.strip()
    if not token or len(token) > max_len:
        return None
    try:
        token.encode("ascii")
    except UnicodeEncodeError:
        return None
    return token


def _normalize_role_key(value: object) -> str | None:
    """Casefold a role identifier so config-authored keys match canonical role values."""
    token = _normalize_token(value)
    return None if token is None else token.casefold()


class InProcessLruLike(Protocol):
    """Contract for the injected role-matrix cache.

    Implementations must be pure in-process Python and thread-safe -- an authorization
    check may never become a network call (bulkhead, section 3.4). ``get``/``set`` are
    required; ``invalidate_permission_cache`` additionally uses ``delete``/``evict``/
    ``pop`` or ``clear`` when present, and tolerates their absence.
    """

    def get(self, key: str) -> Any: ...

    def set(self, key: str, value: Any, ttl_seconds: float) -> None: ...


class PermissionMatrixPort(Protocol):
    """Single-method port over the config-as-data ``role -> permissions`` matrix.

    Infrastructure configuration repositories satisfy this structurally, so the concrete
    ``AppConfigurationRepository.permission_matrix()`` stays an adapter detail.
    """

    def load(self) -> Mapping[str, Sequence[str]]: ...


@dataclass(frozen=True, slots=True)
class RlsPredicate:
    """Row-level visibility scope derived from a principal's restriction rows.

    Every dimension is tri-state and the distinction is load-bearing:

    * ``None`` -- no narrowing on this dimension *within the caller's role scope*. This
      is emphatically **not** "all accounts": it means the principal carries no
      restriction row constraining it, so the role-level check remains the only gate.
    * ``frozenset()`` -- an explicit deny-all. A repository must emit a zero-row
      predicate (``WHERE 1 = 0`` / an empty ``IN`` list), never omit the clause.
    * a populated set -- only the listed opaque ids.

    Immutable and identity-free (a value object): it is produced from the authenticated
    ``User`` aggregate only and consumed inside repository adapters, where it becomes a
    *parameterized* ``WHERE account_id = ANY(:authorized_account_ids)`` clause. It never
    crosses the use-case boundary as an ORM filter and never carries SQL text.

    ``department_ids`` narrowing is not representable in this value object; repositories
    must apply it from the same ``DataRestriction`` rows so that dimension is not dropped.
    """

    authorized_account_ids: frozenset[str] | None
    jurisdiction: str | None
    entity_ids: frozenset[str] | None

    def __post_init__(self) -> None:
        # Type confusion here would reach a bind parameter, so it is refused rather than
        # discovered later by a database driver.
        if self.authorized_account_ids is not None and not all(
            isinstance(account_id, str) for account_id in self.authorized_account_ids
        ):
            raise ValueError("authorized_account_ids must contain only strings")
        if self.entity_ids is not None and not all(
            isinstance(entity_id, str) for entity_id in self.entity_ids
        ):
            raise ValueError("entity_ids must contain only strings")

    @property
    def narrows_rows(self) -> bool:
        """Whether at least one dimension narrows visibility."""
        return (
            self.authorized_account_ids is not None
            or self.jurisdiction is not None
            or self.entity_ids is not None
        )


class PermissionService:
    """Answers every permission question and derives the row-level-security predicate.

    Enforces four distinct controls that must not be conflated: the role-level
    ``can``/``require`` check, the row-level ``row_level_predicate``, the
    role-assignment segregation guard ``assert_no_sod_violation``, and the
    operation-level ``can_approve`` self-approval guard.
    """

    def __init__(
        self,
        matrix_provider: Callable[[], Mapping[str, Sequence[str]]] | PermissionMatrixPort,
        cache: InProcessLruLike | None = None,
    ) -> None:
        """Accept either a bare callable or a :class:`PermissionMatrixPort` adapter."""
        provider = getattr(matrix_provider, "load", matrix_provider)
        if not callable(provider):
            raise TypeError("matrix_provider must be callable or expose load()")
        self._load_matrix: Callable[[], Mapping[str, Sequence[str]]] = provider
        self._cache = cache
        self._lock = threading.Lock()
        self._snapshot: dict[str, frozenset[str]] | None = None
        self._expires_at: float = 0.0

    def can(self, user: User, action: str, resource: str) -> bool:
        """Whether ``user`` may perform ``action`` on ``resource``. Total: never raises.

        Deny-by-default at every step: a non-principal, a non-ASCII/unknown token, an
        inactive account, an empty effective set, any audit mutation, or a resource whose
        type does not match the action all return ``False``. Nothing is raised from this
        path so a denial cannot become an information-disclosure oracle.
        """
        if not isinstance(user, User):
            return self._deny(user, action, resource)

        action_token = _normalize_token(action)
        resource_token = _normalize_token(resource)
        if resource_token is not None:
            resource_token = _RESOURCE_ALIASES.get(resource_token, resource_token)

        if action_token not in ACTION_VOCABULARY or resource_token not in RESOURCE_VOCABULARY:
            return self._deny(user, action, resource)

        try:
            active = bool(user.active)
            effective = self.effective_permissions(user)
        except (AttributeError, TypeError):
            # A partially-built principal denies instead of leaking a traceback.
            return self._deny(user, action, resource)

        if not active or not effective:
            return self._deny(user, action, resource)

        if action_token in AUDIT_MUTATION_ACTIONS:
            return self._deny(user, action, resource)

        if action_token not in effective:
            return self._deny(user, action, resource)

        if action_token.split(".", 1)[0] != resource_token:
            return self._deny(user, action, resource)

        return True

    def require(self, user: User, action: str, resource: str) -> None:
        """Raise :class:`InsufficientPermissionError` unless ``can`` holds.

        The only raising path in this service. Context carries normalized action and
        resource codes and nothing else -- no identities, role names, permission sets or
        account ids -- so the 403 body cannot enumerate anyone's access.
        """
        if self.can(user, action, resource):
            return
        raise InsufficientPermissionError(
            "Insufficient permission for requested action",
            {
                "action": _normalize_token(action) or "unrecognized",
                "resource": _normalize_token(resource) or "unrecognized",
            },
        )

    def can_approve(self, user: User, report_actor_id: str | None) -> bool:
        """Operation-level SoD: may ``user`` approve a report generated by ``report_actor_id``.

        True only when the principal holds ``report.approve`` on ``report`` **and** is not
        the report's generator. An unknown generator identity (not a string) denies. All
        conditions are evaluated without short-circuiting between the identity terms, so
        response timing cannot distinguish "not authorized" from "self-approval blocked";
        callers must surface every ``False`` as one identical
        ``InsufficientPermissionError``.

        The role-level segregation guard is *not* re-evaluated here: the additive role
        ladder legitimately gives ``Approver`` both ``report.generate`` and
        ``report.approve``, so that combination is checked at assignment time by
        :meth:`assert_no_sod_violation` and by the aggregate's ``grant_role``.
        """
        if not isinstance(user, User):
            return False

        has_permission = self.can(user, Permission.REPORT_APPROVE.value, "report")
        actor_id = getattr(user, "user_id", None)
        known_generator = isinstance(report_actor_id, str)
        is_self = isinstance(actor_id, str) and report_actor_id == actor_id

        return has_permission and known_generator and not is_self

    def row_level_predicate(self, user: User) -> RlsPredicate:
        """Derive the RLS predicate for ``user`` -- from the aggregate, and nothing else.

        The signature takes only the authenticated principal by design: this must never
        be called with externally-sourced account lists, or a request body could widen its
        own ``IN`` list. Multiple restriction rows narrow through the domain's
        ``DataRestriction.merge`` (intersection of populated sets, an unrestricted side
        deferring to the populated side, an explicit deny-all preserved). Merging rather
        than unioning is deliberate: unioning restriction rows would escalate privileges,
        and two irreconcilable jurisdictions surface the aggregate's
        ``InsufficientPermissionError`` rather than being guessed at.
        """
        restrictions = getattr(user, "restrictions", None)
        if not isinstance(user, User) or not isinstance(restrictions, (tuple, list)):
            # No trustworthy scope to derive from: withhold rows rather than guess.
            return RlsPredicate(frozenset(), None, None)

        if not restrictions:
            return RlsPredicate(None, None, None)

        merged = restrictions[0]
        for restriction in restrictions[1:]:
            merged = merged.merge(restriction)

        return RlsPredicate(
            authorized_account_ids=merged.account_ids,
            jurisdiction=merged.jurisdiction,
            entity_ids=merged.entity_ids,
        )

    def role_permission_map(self) -> dict[str, frozenset[str]]:
        """Cached ``role -> frozenset(permissions)`` view, TTL 300 s, at most 64 roles.

        Returns a new dict on every call so cached frozensets cannot be mutated by a
        consumer. If the matrix provider fails, the domain floor is served uncached (the
        next call retries) -- degraded to the minimum safe grant rather than widened or
        failed open.
        """
        snapshot = self._read_cache()
        if snapshot is None:
            snapshot = self._refresh()
        return dict(snapshot)

    def effective_permissions(self, user: User) -> frozenset[str]:
        """Union of the aggregate's permissions and every assigned role's matrix grants.

        Computed as a full union with no per-role short-circuit, so the work performed
        does not vary with role order or count. The aggregate's ``effective_permissions``
        covers the domain floor plus materialized grants; the runtime matrix's additional
        grants land here, which is the config-as-data merge the domain must not perform.
        """
        collected: set[str] = set(user.effective_permissions())
        matrix = self.role_permission_map()
        for role in user.roles:
            grants = matrix.get(_normalize_role_key(role) or "", frozenset())
            collected |= set(grants)
        return frozenset(collected)

    def invalidate_permission_cache(self, event: RoleChanged | None = None) -> None:
        """Purge the cached role matrix; the next check re-reads the provider.

        Both branches are a *full* purge: the cached value is one merged map, so
        per-role eviction is not meaningful and an event naming one role must still drop
        every other role's cached grants. ``None`` covers a configuration write to the
        matrix key that did not emit ``RoleChanged`` (e.g. a raw admin edit) and is the
        sole invalidation entry point for that path. Removing a role *from a user* needs
        no invalidation at all -- user-to-role state lives in the aggregate, not here.
        """
        with self._lock:
            self._snapshot = None
            self._expires_at = 0.0
            self._purge_injected_cache()
        logger.info(
            "permission matrix cache invalidated scope=%s",
            "role_event" if event is not None else "matrix_write",
        )

    def assert_no_sod_violation(self, permissions: Iterable[str]) -> None:
        """Raise :class:`SegregationOfDutiesError` if ``permissions`` breaks an SoD rule.

        Evaluate the **merged effective** set, never one role at a time: granting
        Generator and Approver in two separate requests still produces a violating union.
        Callers (``ManageUserUseCase.assign_roles``, and the matrix write path in
        ``ManageConfigurationUseCase``) must invoke this before the change persists, and
        a controller that catches the error must still refuse the request.
        """
        granted = frozenset(
            permission for permission in permissions if isinstance(permission, str)
        )
        conflicting: set[str] = set()
        for conflict in _SOD_CONFLICT_SETS:
            if conflict <= granted:
                conflicting |= conflict

        if conflicting:
            # String lists only: the exception taxonomy rejects non-string sequences, and
            # the payload names the conflicting capabilities, not who holds them.
            raise SegregationOfDutiesError(
                "Effective permission set violates segregation of duties",
                {
                    "conflicting_permissions": sorted(conflicting),
                    "conflicting_roles": [],
                },
            )

    def _deny(self, user: object, action: object, resource: object) -> bool:
        """Log one denial with opaque identifiers only and yield ``False``.

        Never logs the principal's permission set, role names or account ids -- a
        denial log must not become a permission-enumeration oracle. Correlation ids are
        attached by the request-scoped logger in the interface layer.
        """
        logger.info(
            "authorization denied user_id=%s action=%s resource=%s",
            getattr(user, "user_id", None),
            _normalize_token(action) or "unrecognized",
            _normalize_token(resource) or "unrecognized",
        )
        return False

    def _read_cache(self) -> dict[str, frozenset[str]] | None:
        """Return a valid cached snapshot, or ``None`` when absent, stale or malformed."""
        with self._lock:
            if self._cache is not None:
                getter = getattr(self._cache, "get", None)
                if callable(getter):
                    snapshot = self._as_snapshot(getter(_MATRIX_CACHE_KEY))
                    if snapshot is not None:
                        return snapshot
            if self._snapshot is not None and time.monotonic() < self._expires_at:
                return self._snapshot
            return None

    def _refresh(self) -> dict[str, frozenset[str]]:
        """Rebuild the snapshot from the provider and publish it to both cache tiers."""
        try:
            snapshot = self._build_snapshot()
        except Exception:
            # Availability of authorization must not depend on the configuration store:
            # serve the domain floor uncached, and log nothing about the matrix itself.
            logger.exception("role permission matrix unavailable; serving default floor")
            return _default_matrix_snapshot()

        with self._lock:
            self._snapshot = snapshot
            self._expires_at = time.monotonic() + _MATRIX_TTL_SECONDS
            if self._cache is not None:
                setter = getattr(self._cache, "set", None)
                if callable(setter):
                    try:
                        setter(_MATRIX_CACHE_KEY, snapshot, _MATRIX_TTL_SECONDS)
                    except TypeError:
                        setter(_MATRIX_CACHE_KEY, snapshot)
        return snapshot

    def _build_snapshot(self) -> dict[str, frozenset[str]]:
        """Merge the provider's matrix additively over the domain floor."""
        collected = _default_matrix_snapshot()
        provided = self._load_matrix()
        if not isinstance(provided, Mapping):
            raise TypeError("permission matrix provider must return a mapping")

        for raw_role, raw_permissions in provided.items():
            role_key = _normalize_role_key(raw_role)
            if role_key is None:
                continue
            bucket = set(collected.get(role_key, frozenset()))
            for raw_permission in self._as_grant_sequence(raw_permissions):
                bucket |= self._expand_grant(raw_permission)
            bucket.discard(Permission.AUDIT_MUTATE.value)
            collected[role_key] = frozenset(bucket)

        if len(collected) > _MAX_MATRIX_ROLES:
            # Bounded size is a resource-exhaustion guard; the write path owns validation.
            raise ValueError(f"permission matrix exceeds {_MAX_MATRIX_ROLES} roles")

        # Values are frozensets and the dict is rebuilt per call, so provider data is
        # deep-copied at cache-write time: mutating the mapping returned by the provider
        # afterwards cannot poison what the next request reads.
        return collected

    @staticmethod
    def _as_grant_sequence(raw_permissions: object) -> Iterable[object]:
        """Yield grant entries, tolerating a single bare string as one grant."""
        if isinstance(raw_permissions, str):
            return (raw_permissions,)
        if isinstance(raw_permissions, Iterable):
            return raw_permissions
        logger.warning("ignoring malformed permission grant entry for a role")
        return ()

    @staticmethod
    def _expand_grant(raw_permission: object) -> frozenset[str]:
        """Resolve one matrix grant, denying anything outside the vocabulary.

        Unknown strings (typos, homoglyphs, stale names) are dropped, not trusted: the
        vocabulary is an allowlist. ``*`` expands to every action except audit mutation,
        which no role can hold, so an admin wildcard can never reach the write-once store.
        """
        token = _normalize_token(raw_permission)
        if token is None:
            return frozenset()
        if token == "*":
            return ACTION_VOCABULARY - AUDIT_MUTATION_ACTIONS
        if token in ACTION_VOCABULARY:
            return frozenset({token})
        return frozenset()

    @staticmethod
    def _as_snapshot(value: Any) -> dict[str, frozenset[str]] | None:
        """Validate a cache read before handing it to an authorization decision."""
        if not isinstance(value, Mapping):
            return None
        snapshot: dict[str, frozenset[str]] = {}
        for role_key, permissions in value.items():
            if not isinstance(role_key, str) or not isinstance(permissions, frozenset):
                return None
            if not all(isinstance(permission, str) for permission in permissions):
                return None
            snapshot[role_key] = permissions
        return snapshot

    def _purge_injected_cache(self) -> None:
        """Best-effort eviction of the shared cache entry; the inline copy is already gone."""
        if self._cache is None:
            return
        for name in ("delete", "evict", "pop"):
            method = getattr(self._cache, name, None)
            if not callable(method):
                continue
            try:
                if name == "pop":
                    method(_MATRIX_CACHE_KEY, None)
                else:
                    method(_MATRIX_CACHE_KEY)
            except KeyError:
                pass
            return
        clear = getattr(self._cache, "clear", None)
        if callable(clear):
            clear()
