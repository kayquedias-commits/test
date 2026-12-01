"""Application-layer RBAC regression suite for ``PermissionService`` (§2, §5.2).

The service is the single server-side authority every controller dependency and every
repository row-level-security injection consults, so its three surfaces are pinned
here exhaustively: the closed role × action resolution table, the RLS predicate shape
repositories bind into ``WHERE account_id = ANY(:authorized_account_ids)``, and the
segregation-of-duties guard. Denials are asserted as domain errors, never HTTP: status
mapping is an interface-adapter concern (``tests/interface/``).

The matrix parametrization is a closed table: every (role, action) cell carries an
explicit expected ruling and the expected sets are restated here independently of the
domain constants, so an action added to the vocabulary without a ruling, or a permissive
drift in any cell, fails CI rather than widening production authorization.

Fixture data is synthetic only: numeric account ids and reserved ``.test`` identities —
never production account patterns (GDPR Art. 32).

NOTE: JWT-claim → ``User`` mapping is validated in ``tests/interface/
test_auth_middleware.py``, not here; this file only pins that the service itself can
never consume anything but an authenticated aggregate.
"""

from __future__ import annotations

import inspect
import itertools
import time
from typing import Any

import pytest

from app.application.services import permissions as permissions_module
from app.application.services.permissions import (
    ACTION_VOCABULARY,
    AUDIT_MUTATION_ACTIONS,
    RESOURCE_VOCABULARY,
    PermissionService,
    RlsPredicate,
)
from app.domain.entities.user import DataRestriction, Permission, Role, User
from app.domain.errors import InsufficientPermissionError, SegregationOfDutiesError

# ---------------------------------------------------------------- shared contract

ROLES: tuple[str, ...] = tuple(role.value for role in Role)

# The repository binding contract this predicate shape must keep satisfying:
#   WHERE account_id = ANY(:authorized_account_ids)   <- parameterized, never literal
#     AND jurisdiction = :jurisdiction
# frozenset() = deny-all (repository emits WHERE 1 = 0, never an omitted clause);
# None = no narrowing within role scope; the object itself is never a SQL string.
RLS_PREDICATE_SHAPE = (
    "authorized_account_ids: frozenset[str] | None",
    "jurisdiction: str | None",
    "entity_ids: frozenset[str] | None",
)

# Closed table: the expected grant closure per canonical role, restated explicitly
# rather than read from DEFAULT_ROLE_PERMISSIONS, so the test is an independent
# authority. Membership = allow; absence = deny. No set contains ``audit.mutate``,
# and Admin deliberately omits generate/approve (self-approval is impossible by
# construction; the runtime SoD guard is defense-in-depth for matrix writes).
EXPECTED_GRANTS: dict[str, frozenset[str]] = {
    Role.VIEWER.value: frozenset(
        {
            Permission.REPORT_VIEW.value,
            Permission.REPORT_EXPORT.value,
            Permission.DASHBOARD_VIEW.value,
            Permission.NOTIFICATION_VIEW.value,
            Permission.JOB_VIEW.value,
            Permission.TEMPLATE_VIEW.value,
        }
    ),
    Role.GENERATOR.value: frozenset(
        {
            Permission.REPORT_VIEW.value,
            Permission.REPORT_EXPORT.value,
            Permission.DASHBOARD_VIEW.value,
            Permission.NOTIFICATION_VIEW.value,
            Permission.JOB_VIEW.value,
            Permission.TEMPLATE_VIEW.value,
            Permission.REPORT_GENERATE.value,
            Permission.REPORT_ANNOTATE.value,
            Permission.REPORT_ARCHIVE.value,
            Permission.HEALTH_VIEW.value,
        }
    ),
    Role.APPROVER.value: frozenset(
        {
            Permission.REPORT_VIEW.value,
            Permission.REPORT_EXPORT.value,
            Permission.DASHBOARD_VIEW.value,
            Permission.NOTIFICATION_VIEW.value,
            Permission.JOB_VIEW.value,
            Permission.TEMPLATE_VIEW.value,
            Permission.REPORT_GENERATE.value,
            Permission.REPORT_ANNOTATE.value,
            Permission.REPORT_ARCHIVE.value,
            Permission.HEALTH_VIEW.value,
            Permission.REPORT_APPROVE.value,
            Permission.REPORT_REJECT.value,
            Permission.APPROVAL_QUEUE_VIEW.value,
            Permission.TEMPLATE_MANAGE.value,
        }
    ),
    Role.ADMIN.value: frozenset(
        {
            Permission.USER_MANAGE.value,
            Permission.USER_ROLE_ASSIGN.value,
            Permission.DATA_RESTRICTION_MANAGE.value,
            Permission.CONFIGURATION_MANAGE.value,
            Permission.DATA_SOURCE_MANAGE.value,
            Permission.AUDIT_QUERY.value,
            Permission.AUDIT_EXPORT.value,
            Permission.TEMPLATE_MANAGE.value,
            Permission.TEMPLATE_SCHEDULE.value,
            Permission.REPORT_VIEW.value,
            Permission.REPORT_EXPORT.value,
            Permission.REPORT_ARCHIVE.value,
            Permission.HEALTH_VIEW.value,
            Permission.NOTIFICATION_VIEW.value,
            Permission.JOB_VIEW.value,
        }
    ),
}

_CELLS = list(itertools.product(ROLES, sorted(ACTION_VOCABULARY)))
_MATRIX_CELLS = [pytest.param(role, action, id=f"{role}:{action}") for role, action in _CELLS]

_TTL_SECONDS = 300

# Candidate payload shapes for the RoleChanged event; the invalidation contract only
# observes that *an* event purges the map — the event's own field set is pinned by the
# domain event tests.
_EVENT_ARG_SHAPES: tuple[dict[str, Any], ...] = (
    {"role_id": "approver"},
    {"role": "approver"},
    {"role_name": "approver"},
    {},
)

class _MutableMatrix:
    """Config-as-data matrix stub satisfying ``PermissionMatrixPort.load()``."""

    def __init__(self, initial: dict[str, list[str]] | None = None) -> None:
        self.data: dict[str, list[str]] = dict(initial or {})

    def load(self) -> dict[str, list[str]]:
        """Snapshot the provider's current mapping."""
        return dict(self.data)

def _service(matrix: _MutableMatrix) -> PermissionService:
    """Service over the mutable matrix with the default in-process TTL cache."""
    return PermissionService(matrix, None)

def _role_changed_event() -> Any:
    """Construct a ``RoleChanged`` instance through its public constructor."""
    event_cls = permissions_module.RoleChanged
    for kwargs in _EVENT_ARG_SHAPES:
        try:
            return event_cls(**kwargs)
        except TypeError:
            continue
    # Field names are owned by the domain event module; the cache contract treats the
    # event purely as a purge signal, so an instance without ctor state still tests it.
    return event_cls.__new__(event_cls)

def _require(service: PermissionService, user: User, action: str, resource: str) -> Any:
    """Invoke the sole raising check path, normalizing the call shape."""
    with pytest.raises(InsufficientPermissionError) as exc:
        try:
            service.require(user, action, resource)
        except TypeError:
            service.require(user=user, action=action, resource=resource)
    return exc.value

def _resource_for(action: str) -> str:
    """Resource token for an action: its first dotted segment (§ service vocabulary)."""
    return action.split(".", 1)[0]

# ------------------------------------------------------------------ closed matrix

@pytest.mark.parametrize("role,action", _MATRIX_CELLS)
def test_additive_role_resolution(role, action, user_factory):
    """Every (role, action) cell has one explicit ruling — the CI gate for drift.

    Given: a principal holding exactly one canonical role. When: can() answers for a
    catalogued action. Then: the answer equals the closed table, cell by cell.
    """
    service = _service(_MutableMatrix())
    user = user_factory.with_role(role).build()

    expected = action in EXPECTED_GRANTS[role]
    assert service.can(user, action, _resource_for(action)) is expected


def test_matrix_covers_whole_vocabulary():
    """No action may exist in the vocabulary without a ruling for every role.

    Guards the closed table against an enum member added without a matrix entry
    (CWE-862 by omission): the expected sets must be pure subsets of the vocabulary
    and the parametrized grid must be the full role × action product.
    """
    assert set(EXPECTED_GRANTS) == set(ROLES)
    for role, grants in EXPECTED_GRANTS.items():
        assert grants <= ACTION_VOCABULARY, f"{role} expects unknown action(s)"
    assert len(_MATRIX_CELLS) == len(ROLES) * len(ACTION_VOCABULARY)
    assert frozenset(action for _, action in _CELLS) == ACTION_VOCABULARY


def test_additive_superset_chain():
    """Viewer ⊂ Generator ⊂ Approver behaviorally; Admin is parallel, not above (§2).

    The additive ladder never removes a capability moving up the read/generate/approve
    chain; Admin's divergence (no generate/approve) is intentional and asserted too.
    """
    viewer = EXPECTED_GRANTS[Role.VIEWER.value]
    generator = EXPECTED_GRANTS[Role.GENERATOR.value]
    approver = EXPECTED_GRANTS[Role.APPROVER.value]
    admin = EXPECTED_GRANTS[Role.ADMIN.value]

    assert viewer < generator < approver
    assert Permission.REPORT_GENERATE.value not in admin
    assert Permission.REPORT_APPROVE.value not in admin
    assert Permission.USER_MANAGE.value in admin
    assert Permission.CONFIGURATION_MANAGE.value in admin

    resolved = _service(_MutableMatrix()).role_permission_map()
    assert (
        frozenset(resolved[Role.VIEWER.value])
        <= frozenset(resolved[Role.GENERATOR.value])
        <= frozenset(resolved[Role.APPROVER.value])
    )


def test_audit_mutation_is_reachable_by_no_role(user_factory):
    """``audit.mutate`` denies for every role even when a corrupted matrix grants it.

    The audit store is write-once: the sentinel is refused on both the load path and
    the check path, so a bad grant row still cannot be exercised.
    """
    corrupt = _MutableMatrix(
        {role: sorted(ACTION_VOCABULARY | AUDIT_MUTATION_ACTIONS) for role in ROLES}
    )
    service = _service(corrupt)
    resolved = service.role_permission_map()

    for role in ROLES:
        assert not AUDIT_MUTATION_ACTIONS & frozenset(resolved[role])
        user = user_factory.with_role(role).build()
        for mutation in sorted(AUDIT_MUTATION_ACTIONS):
            assert service.can(user, mutation, "audit") is False

# ------------------------------------------------------------------ union semantics

def test_effective_permissions_union(user_factory):
    """Multi-role effective set is a strict union — never intersection, never override.

    Given: a Viewer elevated to also hold Admin. When: effective_permissions resolves.
    Then: it equals viewer ∪ admin exactly, and differs from each role's own set
    (guards the privilege-reduction and override-reduce failure modes, CWE-863).
    """
    service = _service(_MutableMatrix())
    user = user_factory.with_role(Role.VIEWER).build()
    user.grant_role(Role.ADMIN, granted_by="test-fixture")

    effective = service.effective_permissions(user)
    viewer = EXPECTED_GRANTS[Role.VIEWER.value]
    admin = EXPECTED_GRANTS[Role.ADMIN.value]

    assert effective == viewer | admin
    assert effective != viewer
    assert effective != admin
    assert Permission.USER_MANAGE.value in effective
    assert Permission.TEMPLATE_VIEW.value in effective


def test_effective_permissions_include_matrix_grants(user_factory):
    """Config-as-data grants merge additively over the domain floor (§9).

    A matrix entry absent from the domain floor must widen the effective set; matrix
    entries can never subtract from the floor (no override-reduce path).
    """
    matrix = _MutableMatrix({Role.VIEWER.value: [Permission.CONFIGURATION_MANAGE.value]})
    service = _service(matrix)
    user = user_factory.with_role(Role.VIEWER).build()

    effective = service.effective_permissions(user)
    assert Permission.CONFIGURATION_MANAGE.value in effective
    assert EXPECTED_GRANTS[Role.VIEWER.value] <= effective


def test_unknown_role_grants_nothing(user_factory):
    """A stray matrix role key (bad migration) cannot leak permissions to canonical users.

    ``superadmin`` resolves only for a principal that actually carries it; the four
    canonical answers are untouched, so the fail-closed default survives.
    """
    matrix = _MutableMatrix({"superadmin": ["*"]})
    service = _service(matrix)
    user = user_factory.with_role(Role.VIEWER).build()

    assert service.can(user, Permission.USER_MANAGE.value, "user") is False
    assert service.role_permission_map()["superadmin"] == (
        ACTION_VOCABULARY - AUDIT_MUTATION_ACTIONS
    )

# -------------------------------------------------------------------------- SoD

@pytest.mark.parametrize(
    "permissions,expected_violation",
    [
        pytest.param(
            [Permission.REPORT_GENERATE.value, Permission.REPORT_APPROVE.value],
            True, id="generate+approve",
        ),
        pytest.param(
            [Permission.AUDIT_MUTATE.value, Permission.REPORT_GENERATE.value],
            True, id="audit-mutate+generate",
        ),
        pytest.param(
            [Permission.AUDIT_MUTATE.value, Permission.REPORT_APPROVE.value],
            True, id="audit-mutate+approve",
        ),
        pytest.param(
            [Permission.AUDIT_MUTATE.value, Permission.REPORT_REJECT.value],
            True, id="audit-mutate+reject",
        ),
        pytest.param(
            [
                Permission.CONFIGURATION_MANAGE.value,
                Permission.AUDIT_EXPORT.value,
                Permission.REPORT_APPROVE.value,
            ],
            True, id="self-configured-approver-with-clean-trail",
        ),
        pytest.param(
            sorted(EXPECTED_GRANTS[Role.APPROVER.value]), True, id="approver-closure",
        ),
        pytest.param(
            sorted(EXPECTED_GRANTS[Role.ADMIN.value] | {Permission.AUDIT_MUTATE.value}),
            False, id="admin+audit-mutate-without-lifecycle-mutation",
        ),
        pytest.param(
            sorted(
                EXPECTED_GRANTS[Role.ADMIN.value]
                | {Permission.AUDIT_MUTATE.value, Permission.REPORT_APPROVE.value}
            ),
            True, id="admin+audit-mutate+approve",
        ),
        pytest.param([Permission.REPORT_GENERATE.value], False, id="generate-only"),
        pytest.param(
            [Permission.AUDIT_QUERY.value, Permission.AUDIT_EXPORT.value],
            False, id="audit-read-only",
        ),
        pytest.param(
            [Permission.CONFIGURATION_MANAGE.value, Permission.AUDIT_EXPORT.value],
            False, id="config+audit-export-without-approve",
        ),
        pytest.param([], False, id="empty-set-has-nothing-to-violate"),
    ],
)
def test_sod_violation_detected(permissions, expected_violation):
    """The configured conflict table evaluated on the merged effective set (§5.2).

    Given: an effective permission closure. When: assert_no_sod_violation runs. Then:
    it raises SegregationOfDutiesError exactly when a conflict set is a subset — the
    guard names the conflicting capabilities and never returns a discardable bool.
    """
    service = _service(_MutableMatrix())

    if expected_violation:
        with pytest.raises(SegregationOfDutiesError) as exc:
            service.assert_no_sod_violation(permissions)
        assert exc.value.code == "SOD_VIOLATION"
        assert exc.value.context["conflicting_permissions"]
    else:
        service.assert_no_sod_violation(permissions)


def test_sod_evaluated_on_union_not_per_role():
    """Two individually safe role grants can still combine into a violation.

    Generate-only and approve-only sets each pass; their union must raise — the check
    runs on the merged closure, so split-request escalation cannot slip through.
    """
    service = _service(_MutableMatrix())
    generate_only = [Permission.REPORT_GENERATE.value]
    approve_only = [Permission.REPORT_APPROVE.value]

    service.assert_no_sod_violation(generate_only)
    service.assert_no_sod_violation(approve_only)
    with pytest.raises(SegregationOfDutiesError):
        service.assert_no_sod_violation(generate_only + approve_only)


def test_role_assignment_path_refuses_sod_escalation(user_factory):
    """The aggregate's assignment path blocks Generator→Approver before persistence.

    A raised SegregationOfDutiesError must leave the role set byte-identical — a
    half-applied escalation is the state the SoD control exists to prevent.
    """
    user = user_factory.with_role(Role.GENERATOR).build()
    before = user.roles

    with pytest.raises(SegregationOfDutiesError) as exc:
        user.grant_role(Role.APPROVER, granted_by="attacker-fixture")

    assert exc.value.code == "SOD_VIOLATION"
    assert user.roles == before
    assert Role.APPROVER not in user.roles

# ------------------------------------------------------------- RLS predicate shape

def test_row_level_predicate_from_restrictions(user_factory):
    """Restriction rows derive the exact bind shape repositories consume (CWE-639).

    Given: an EU principal scoped to accounts 1000/2000. Then: the predicate carries
    those ids as a frozenset (immutable) and jurisdiction 'EU' — never a SQL string.
    """
    service = _service(_MutableMatrix())
    user = (
        user_factory.with_role(Role.GENERATOR)
        .with_jurisdiction("EU")
        .with_restrictions(
            DataRestriction(jurisdiction="EU", account_ids=frozenset({"1000", "2000"}))
        )
        .build()
    )

    predicate = service.row_level_predicate(user)

    assert isinstance(predicate, RlsPredicate)
    assert not isinstance(predicate, str)
    assert predicate.authorized_account_ids == frozenset({"1000", "2000"})
    assert isinstance(predicate.authorized_account_ids, frozenset)
    assert predicate.jurisdiction == "EU"
    assert predicate.narrows_rows is True


def test_unrestricted_principal_gets_no_narrowing_never_none(user_factory):
    """Unrestricted scope is a structured "no narrowing", never a None predicate.

    Admin carries no restriction row: dimensions are None (the role check remains the
    gate) but the predicate object always exists — a None return would read as "omit
    the WHERE clause" at the repository, which is the passthrough this pins out.
    """
    service = _service(_MutableMatrix())
    user = user_factory.with_role(Role.ADMIN).build()

    predicate = service.row_level_predicate(user)

    assert predicate is not None
    assert isinstance(predicate, RlsPredicate)
    assert predicate.authorized_account_ids is None
    assert predicate.entity_ids is None


def test_empty_restriction_denies_all(user_factory):
    """``account_ids=frozenset()`` is deny-all, never an omitted clause or ``IN ()``.

    The row exists precisely to withhold access; collapsing it to None would hand the
    principal every row (CWE-639 / BOLA at the account level).
    """
    service = _service(_MutableMatrix())
    user = (
        user_factory.with_role(Role.ADMIN)
        .with_restrictions(DataRestriction(jurisdiction="EU", account_ids=frozenset()))
        .build()
    )

    predicate = service.row_level_predicate(user)

    assert predicate.authorized_account_ids == frozenset()
    assert predicate.authorized_account_ids is not None
    assert predicate.jurisdiction == "EU"
    assert predicate.narrows_rows is True


def test_jurisdiction_boundary_holds_for_admin(user_factory):
    """Jurisdiction scoping partitions an Admin: EU-scoped predicates never cover US rows.

    Even the highest role is bound by its own restriction row: the derived jurisdiction
    stays 'EU', and the DataRestriction itself refuses a US row, so the repository's
    parameterized ``jurisdiction = :jurisdiction`` comparison cannot match US data.
    """
    service = _service(_MutableMatrix())
    restriction = DataRestriction(jurisdiction="EU", account_ids=frozenset({"1000"}))
    admin = (
        user_factory.with_role(Role.ADMIN)
        .with_jurisdiction("EU")
        .with_restrictions(restriction)
        .build()
    )

    predicate = service.row_level_predicate(admin)

    assert predicate.jurisdiction == "EU"
    assert restriction.allows_jurisdiction("US") is False
    assert restriction.allows_jurisdiction("eu") is True
    assert restriction.allows_account("5000") is False
    assert restriction.allows_account("1000") is True

# --------------------------------------------------------------------- fail-closed

@pytest.mark.parametrize(
    "action",
    [
        pytest.param("audit.delete", id="unknown-mutation-verb"),
        pytest.param("report.aрprove", id="homoglyph-action"),
        pytest.param("*", id="wildcard-caller"),
        pytest.param("report", id="resource-not-action"),
        pytest.param("audit.query " * 40, id="oversized-action"),
    ],
)
def test_unknown_action_denies(action, user_factory):
    """Actions outside the allowlist deny rather than default open (CWE-862)."""
    service = _service(_MutableMatrix())
    user = user_factory.with_role(Role.ADMIN).build()

    assert service.can(user, action, _resource_for(action)) is False


def test_require_raises_typed_denial(user_factory):
    """``require`` is the sole raising path and carries the FORBIDDEN code.

    A controller catching DomainError can map it to 403 + RFC 7807; the service itself
    stays framework-free and never answers an HTTP concept.
    """
    service = _service(_MutableMatrix())
    viewer = user_factory.with_role(Role.VIEWER).build()

    error = _require(service, viewer, Permission.USER_MANAGE.value, "user")
    assert error.code == "FORBIDDEN"


def test_inactive_principal_denies_everything(user_factory):
    """Deactivation precedes any permission lookup: an inactive principal is unauthorized."""
    service = _service(_MutableMatrix())
    user = user_factory.with_role(Role.ADMIN).build()
    user.deactivate()

    assert service.can(user, Permission.REPORT_VIEW.value, "report") is False
    assert service.can(user, Permission.USER_MANAGE.value, "user") is False


def test_role_matrix_rejects_oversized_provider():
    """A provider bloated past the role bound degrades to the domain floor, fail-closed."""
    matrix = _MutableMatrix({f"role-{index}": ["report.view"] for index in range(100)})
    service = _service(matrix)

    resolved = service.role_permission_map()

    assert set(ROLES) <= set(resolved)
    assert frozenset(resolved[Role.VIEWER.value]) == EXPECTED_GRANTS[Role.VIEWER.value]

# -------------------------------------------------------------------- cache policy

def test_cache_invalidated_immediately_by_role_changed(user_factory):
    """RoleChanged purges in the same call — the stale window is event-bound (§7.1).

    Given: a warmed matrix cache. When: the provider mutates and the event arrives with
    zero elapsed time. Then: the next read already reflects the new matrix; invalidation
    latency is bounded by event delivery, not the 5-minute TTL.
    """
    matrix = _MutableMatrix()
    service = _service(matrix)
    assert "configuration.manage" not in service.role_permission_map()[Role.VIEWER.value]

    matrix.data[Role.VIEWER.value] = [Permission.CONFIGURATION_MANAGE.value]
    service.invalidate_permission_cache(_role_changed_event())

    user = user_factory.with_role(Role.VIEWER).build()
    assert service.can(user, Permission.CONFIGURATION_MANAGE.value, "configuration") is True


def test_cache_without_event_serves_stale_until_ttl(deterministic_clock, monkeypatch):
    """Without the event the TTL is the ceiling: stale at 299 s, expired at 301 s.

    Documents §7.1's safety-net semantics through the clock seam (no wall-clock sleep):
    the TTL alone would let a revoked grant survive up to five minutes, which is exactly
    why event-driven invalidation, not the TTL, is the security mechanism (CWE-281).
    """
    clock = deterministic_clock
    monkeypatch.setattr(time, "monotonic", clock.now_epoch)

    matrix = _MutableMatrix()
    service = _service(matrix)
    assert "configuration.manage" not in service.role_permission_map()[Role.VIEWER.value]

    matrix.data[Role.VIEWER.value] = [Permission.CONFIGURATION_MANAGE.value]

    clock.advance(_TTL_SECONDS - 1)
    assert "configuration.manage" not in service.role_permission_map()[Role.VIEWER.value]

    clock.advance(2)
    assert "configuration.manage" in service.role_permission_map()[Role.VIEWER.value]


def test_invalidation_purges_every_role_not_just_the_evented_one():
    """The cache is one merged map: an event naming one role drops all cached grants."""
    matrix = _MutableMatrix({Role.APPROVER.value: ["report.annotate"]})
    service = _service(matrix)
    service.role_permission_map()

    matrix.data[Role.ADMIN.value] = [Permission.HEALTH_VIEW.value]
    matrix.data[Role.APPROVER.value] = []
    service.invalidate_permission_cache(_role_changed_event())

    resolved = service.role_permission_map()
    assert Permission.HEALTH_VIEW.value in resolved[Role.ADMIN.value]
    assert "report.annotate" not in resolved[Role.APPROVER.value]

# --------------------------------------------------------- trust-boundary structure

@pytest.mark.parametrize(
    "forged_principal",
    [
        pytest.param("admin", id="role-name-string"),
        pytest.param("viewer", id="lower-role-string"),
        pytest.param(None, id="null-identity"),
        pytest.param({"roles": ["admin"]}, id="raw-jwt-claims-dict"),
        pytest.param(True, id="boolean-flag"),
        pytest.param(["admin"], id="role-list"),
    ],
)
def test_client_supplied_claims_ignored(forged_principal):
    """Only an authenticated ``User`` aggregate can yield an allow — forged input denies.

    A role string, a claims dict, or a flag substituted for the principal must produce
    a denial, never a pass (CWE-863/A07: raw JWT material may not reach the policy).
    """
    service = _service(_MutableMatrix())

    result = service.can(forged_principal, Permission.REPORT_GENERATE.value, "report")

    assert result is False


def test_can_signature_takes_only_domain_types():
    """No ``can``/``require`` path accepts a roles/claims parameter (structural guard).

    If a future controller tries to pass wire-format roles through a keyword argument,
    the signature itself refuses: the user parameter is the only principal carrier.
    """
    forbidden = {"roles", "claims", "jwt", "permissions", "token"}
    checked = 0

    for name, method in inspect.getmembers(PermissionService, predicate=inspect.isfunction):
        if not (name.startswith("can") or name == "require"):
            continue
        checked += 1
        assert not forbidden & set(inspect.signature(method).parameters)

    assert checked >= 2


def test_resource_vocabulary_is_action_derived(user_factory):
    """Resources are exactly the actions' first segments; anything else denies.

    ``fiscal_calendar`` has no action of its own and stays outside the vocabulary, so a
    mistyped resource can never widen an otherwise-permitted action.
    """
    assert RESOURCE_VOCABULARY == frozenset(
        action.split(".", 1)[0] for action in ACTION_VOCABULARY
    )
    assert "fiscal_calendar" not in RESOURCE_VOCABULARY

    service = _service(_MutableMatrix())
    generator = user_factory.with_role(Role.GENERATOR).build()

    assert service.can(generator, Permission.REPORT_GENERATE.value, "fiscal_calendar") is False
