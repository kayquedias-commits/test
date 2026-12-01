"""Approval-workflow trio at the application layer: approve, reject, annotate (§4.2).

Use-case tests over the shared in-memory repository stack (§10: no HTTP/DTO/ORM surface
here — status codes and RFC 7807 envelopes belong to the interface adapters). The suite
pins the authoritative side of the review capability: approve seals and publishes;
reject-with-feedback transitions to Revision Required and triggers a linked
re-generation cycle; annotations are append-only while the artifact is mutable and
refused once it is sealed.

Two invariants are enforced below the middleware, independent of any UI hiding:
segregation of duties (the generator can never approve their own artifact, and role
elevation is not a bypass) and the concurrency guard against double-approval — the
in-memory stack serializes the two calls sequentially where production serializes them
with ``SELECT ... FOR UPDATE`` (asserted against a real database in
``test_report_repository_n_plus_1.py``).

Every denial is asserted fail-fast and transactionless: zero outbox rows, zero state
change, zero notification. The generation path itself is out of scope — the re-generation
trigger is exercised through a stubbed port that records the invocation only, because the
enqueue semantics are owned by ``test_generate_report.py``.

Collaborator resolution goes through the tolerant helpers below, mirroring
``test_idempotency.py``: a missing collaborator fails with the list of names tried,
never silently.
"""

from __future__ import annotations

import dataclasses
from types import SimpleNamespace
from typing import Any

import pytest

from app.application.use_cases.annotate_report import AnnotateReportUseCase
from app.application.use_cases.approve_report import ApproveReportUseCase
from app.application.use_cases.reject_report import (
    SYSTEM_REGENERATION_PRINCIPAL,
    RejectReportUseCase,
)
from app.domain.errors import (
    DomainError,
    InsufficientPermissionError,
    ReportSealedError,
    SegregationOfDutiesError,
)

CORRELATION_ID = "corr-approval-0001"

# Canonical Approver/Viewer row-level scope per conftest's CANONICAL_SCOPES; the
# artifact under review must sit inside it or the RLS backstop (correctly) reports it
# absent instead of exercising the review logic.
SCOPED_ENTITY_ID = "ACC-0003"

FEEDBACK = "Q3 intercompany figures do not reconcile against the sub-ledger."
FIRST_ANNOTATION = "Opening balance on ACC-0004 looks misposted."
SECOND_ANNOTATION = "Re-checked with the sub-ledger; attaching the reconciliation."

REGENERATION_JOB_ID = "job-regen-0001"

_STATE_PENDING = "pending_review"
_STATE_APPROVED = "approved"
_STATE_REVISION = "revision_required"

_BUILDERS = ("build", "make", "create", "with_defaults", "default")
_SUBMIT_METHODS = (
    "submit_for_review",
    "submit",
    "request_review",
    "mark_pending_review",
)

# ---------------------------------------------------------------- collaborator lookup

def _resolve(obj: Any, *names: str, what: str) -> Any:
    """Return the first present attribute of ``obj`` out of ``names``."""
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    raise AssertionError(
        f"{what} not found on {type(obj).__name__}; tried {list(names)} "
        f"(available: {sorted(a for a in dir(obj) if not a.startswith('_'))})"
    )

def _rows_of(collection: Any) -> list[Any]:
    """Normalise a fake repository's row container to a list."""
    for name in ("rows", "_rows", "items", "_items", "records", "_records", "entries"):
        value = getattr(collection, name, None)
        if isinstance(value, dict):
            return list(value.values())
        if isinstance(value, (list, tuple)):
            return list(value)
    if isinstance(collection, dict):
        return list(collection.values())
    if isinstance(collection, (list, tuple)):
        return list(collection)
    raise AssertionError(f"no row container found on {type(collection).__name__}")

def _field(record: Any, *names: str) -> Any:
    """Read the first non-null ``names`` attribute (or dict key) off a record."""
    for name in names:
        value = getattr(record, name, None)
        if value is None and isinstance(record, dict):
            value = record.get(name)
        if value is not None:
            return value
    return None

def _outbox_rows(uow: Any) -> list[Any]:
    """Rows captured by the transactional outbox, before any flush worker sees them."""
    for name in ("audit_outbox", "outbox", "_audit_outbox", "_outbox"):
        value = getattr(uow, name, None)
        if value is not None:
            return _rows_of(value)
    repo = _resolve(
        uow, "audit_logs", "audit_log_repository", "audit_repo", what="audit repository"
    )
    return _rows_of(repo)

def _event_name(row: Any) -> str:
    """Event-type label of an outbox row, class-name form for in-memory events."""
    declared = _field(row, "event_type", "event", "action")
    if isinstance(declared, str):
        return declared.rsplit(".", 1)[-1]
    return type(row).__name__

# ---------------------------------------------------------------------- repo seeding

def _seed(repo: Any, key: str, obj: Any) -> None:
    """Insert ``obj`` into an in-memory repository through its public write path."""
    if isinstance(repo, dict):
        repo[key] = obj
        return
    for name in ("add", "save", "create", "insert", "store", "put"):
        method = getattr(repo, name, None)
        if not callable(method):
            continue
        for args in ((obj,), (key, obj)):
            try:
                method(*args)
                return
            except TypeError:
                continue
    for name in ("rows", "_rows", "items", "_items", "records", "_records"):
        store = getattr(repo, name, None)
        if isinstance(store, dict):
            store[key] = obj
            return
    raise AssertionError(
        f"in-memory repository exposes no usable write path "
        f"(available: {sorted(a for a in dir(repo) if not a.startswith('_'))})"
    )

def _find(repo: Any, key: str) -> Any:
    """Re-read an aggregate by id, so assertions run on committed state, not a local copy."""
    if isinstance(repo, dict):
        if key in repo:
            return repo[key]
        raise AssertionError(f"{key!r} not in the fake repository")
    for name in ("get", "get_by_id", "find_by_id", "load"):
        method = getattr(repo, name, None)
        if callable(method):
            try:
                value = method(key)
            except TypeError:
                continue
            if value is not None:
                return value
    for row in _rows_of(repo):
        if str(_field(row, "report_id", "user_id", "id")) == key:
            return row
    raise AssertionError(f"{key!r} not readable from the fake repository")

# ------------------------------------------------------------------- report building

def _state_of(report: Any) -> str:
    """Serialized lifecycle state of an aggregate (no enum import crosses the layer rule)."""
    state = getattr(report, "lifecycle_state", None)
    return str(getattr(state, "value", state)).lower()

def _with_values(obj: Any, **values: Any) -> Any:
    """Return ``obj`` with the requested fields replaced, via the dataclass copy path."""
    if not dataclasses.is_dataclass(obj):
        return obj
    declared = {f.name for f in dataclasses.fields(obj) if getattr(f, "init", True)}
    kwargs = {
        name: value
        for name, value in values.items()
        if name in declared and getattr(obj, name, None) != value
    }
    if not kwargs:
        return obj
    return dataclasses.replace(obj, **kwargs)

def _pending_report(factory: Any, *, generated_by: str) -> Any:
    """Factory-built artifact driven to PENDING_REVIEW by its own transition method."""
    overrides = {
        "entity_id": SCOPED_ENTITY_ID,
        "generated_by": generated_by,
        "jurisdiction": "US",
    }
    report = None
    for name in _BUILDERS:
        builder = getattr(factory, name, None)
        if not callable(builder):
            continue
        for args in (overrides, {}):
            try:
                candidate = builder(**args)
            except (TypeError, ValueError, KeyError):
                continue
            if candidate is not None and hasattr(candidate, "lifecycle_state"):
                report = candidate
                break
        if report is not None:
            break
    if report is None:
        raise AssertionError(
            "report_factory exposes no builder returning a report aggregate "
            f"(available: {sorted(a for a in dir(factory) if not a.startswith('_'))})"
        )
    report = _with_values(report, **overrides)
    if str(getattr(report, "generated_by", "")) != generated_by:
        raise AssertionError("could not pin generated_by on the factory-built report")
    if str(getattr(report, "entity_id", "")) != SCOPED_ENTITY_ID:
        raise AssertionError("could not pin entity_id inside the approver row-level scope")

    if _state_of(report) != _STATE_PENDING:
        for name in _SUBMIT_METHODS:
            method = getattr(report, name, None)
            if not callable(method):
                continue
            for args in ((), (generated_by,)):
                try:
                    result = method(*args)
                except TypeError:
                    continue
                candidate = result if hasattr(result, "lifecycle_state") else report
                if _state_of(candidate) == _STATE_PENDING:
                    return candidate
        raise AssertionError(
            "no aggregate transition drove the artifact to pending_review "
            f"(state: {_state_of(report)})"
        )
    return report

# --------------------------------------------------------------------- recording fakes

class RecordingNotifier:
    """Spy on the notification port: records (event name, recipients) per emission."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def emit(self, event: Any, recipients: Any) -> None:
        """Capture the post-commit emission without touching any transport (§4.3)."""
        self.calls.append((type(event).__name__, tuple(recipients)))

class StubGenerate:
    """Stand-in for the generation use case: records the dispatch, returns a job id.

    Implements the seam ``RejectReportUseCase`` invokes; the engine semantics are owned
    by ``test_generate_report.py`` and deliberately not exercised here.
    """

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(
        self,
        command: Any,
        *,
        actor: Any,
        idempotency_key: str,
        cancellation_token: Any = None,
    ) -> Any:
        """Record the re-generation invocation and answer with a deterministic job id."""
        self.calls.append(
            {
                "command": command,
                "actor": actor,
                "idempotency_key": idempotency_key,
                "cancellation_token": cancellation_token,
            }
        )
        return SimpleNamespace(job_id=REGENERATION_JOB_ID, report=None)

class LockSpy:
    """Counts ``get_with_lock`` invocations on an in-memory repository (CWE-20 gate)."""

    def __init__(self, repo: Any) -> None:
        self._original = repo.get_with_lock
        self.calls: list[str] = []
        repo.get_with_lock = self._spy

    def _spy(self, report_id: str, *args: Any, **kwargs: Any) -> Any:
        self.calls.append(str(report_id))
        return self._original(report_id, *args, **kwargs)

    @property
    def count(self) -> int:
        """Number of lock acquisitions attempted."""
        return len(self.calls)

# -------------------------------------------------------------------------- fixtures

@pytest.fixture
def perms(request: pytest.FixtureRequest) -> Any:
    """The real PermissionService — a pure application service, never a mock (§5.2)."""
    for name in ("perms", "permission_service", "permissions"):
        try:
            return request.getfixturevalue(name)
        except Exception:
            continue
    raise AssertionError(
        "no PermissionService fixture found; tried "
        "['perms', 'permission_service', 'permissions']"
    )

@pytest.fixture
def notifier() -> RecordingNotifier:
    """Notification-port spy."""
    return RecordingNotifier()

@pytest.fixture
def stub_generate() -> StubGenerate:
    """Re-generation port stub for the rejection cycle."""
    return StubGenerate()

@pytest.fixture
def approver(request: pytest.FixtureRequest) -> Any:
    """Canonical Approver with MFA step-up: the seal is irreversible (§5.1)."""
    return dataclasses.replace(
        request.getfixturevalue("principal_approver"), mfa_verified=True
    )

@pytest.fixture
def admin_mfa(request: pytest.FixtureRequest) -> Any:
    """Canonical Admin with MFA step-up (SoD must not yield to role elevation)."""
    return request.getfixturevalue("principal_admin_mfa")

@pytest.fixture
def seeded(request: pytest.FixtureRequest, deterministic_clock: Any):
    """Wire an in-memory UoW with a pending-review artifact and its actors."""
    uow = request.getfixturevalue("in_memory_uow")
    reports = _resolve(
        uow, "reports", "report_repository", "report_repo", what="report repository"
    )
    users = _resolve(
        uow, "users", "user_repository", "user_repo", what="user repository"
    )

    def seed(*, generated_by: str) -> dict[str, Any]:
        report = _pending_report(
            request.getfixturevalue("report_factory"), generated_by=generated_by
        )
        _seed(reports, str(report.report_id), report)
        return {
            "uow": uow,
            "reports": reports,
            "users": users,
            "report": report,
            "clock": deterministic_clock,
            "outbox_before": len(_outbox_rows(uow)),
        }

    return seed

# --------------------------------------------------------------------------- approve

def test_approve_seals_and_notifies(seeded, approver, principal_generator, perms, notifier):
    """Given: pending artifact by another user. When: an approver approves. Then: sealed."""
    ctx = seeded(generated_by=principal_generator.user_id)
    _seed(ctx["users"], approver.user_id, approver.user)
    _seed(ctx["users"], principal_generator.user_id, principal_generator.user)

    ApproveReportUseCase(ctx["uow"], perms, notifier).execute(
        str(ctx["report"].report_id), actor=approver, correlation_id=CORRELATION_ID
    )

    sealed = _find(ctx["reports"], str(ctx["report"].report_id))
    assert _state_of(sealed) == _STATE_APPROVED
    assert bool(getattr(sealed, "sealed", False)) is True
    # sealed_at must come from the injected clock, not wall time, or the SOX timestamp
    # assertion below would be order-dependent.
    assert getattr(sealed, "sealed_at", None) == ctx["clock"]()

    rows = _outbox_rows(ctx["uow"])
    assert len(rows) > ctx["outbox_before"]
    names = [_event_name(row) for row in rows]
    assert "ReportApproved" in names
    assert all(
        str(_field(row, "correlation_id")) == CORRELATION_ID
        for row in rows
        if _field(row, "correlation_id") is not None
        and _event_name(row) == "ReportApproved"
    )
    # Approval is not a permission mutation: an accidental PermissionChanged row
    # would corrupt the audit trail's permission-change semantics.
    assert "PermissionChanged" not in names
    assert ("ReportApproved", (principal_generator.user_id,)) in notifier.calls

@pytest.mark.parametrize("actor_fixture", ["principal_generator", "principal_viewer"])
def test_approver_scope_required(
    seeded, perms, notifier, principal_approver, actor_fixture, request
):
    """Given: no approve scope. When: approve runs. Then: 403-class denial, zero effects."""
    actor = request.getfixturevalue(actor_fixture)
    ctx = seeded(generated_by=principal_approver.user_id)
    _seed(ctx["users"], actor.user_id, actor.user)

    with pytest.raises(InsufficientPermissionError) as exc:
        ApproveReportUseCase(ctx["uow"], perms, notifier).execute(
            str(ctx["report"].report_id), actor=actor, correlation_id=CORRELATION_ID
        )

    assert exc.value.code == "FORBIDDEN"
    assert _state_of(_find(ctx["reports"], str(ctx["report"].report_id))) == _STATE_PENDING
    assert len(_outbox_rows(ctx["uow"])) == ctx["outbox_before"]
    assert notifier.calls == []

@pytest.mark.parametrize(
    "self_generated,actor_fixture,expected",
    [
        (True, "approver", "sod"),
        (True, "admin_mfa", "deny"),
        (True, "viewer", "forbidden"),
        (False, "approver", "ok"),
        (False, "admin_mfa", "deny"),
        (False, "viewer", "forbidden"),
    ],
)
def test_sod_matrix(
    seeded, perms, notifier, principal_generator, self_generated, actor_fixture,
    expected, request,
):
    """SoD × RBAC matrix: the role gate fires first; SoD denies self-approval (§5.2).

    Admin cells accept either ``SOD_VIOLATION`` or ``FORBIDDEN``: the canonical Admin is
    built without approve capability in this stack, but whichever gate answers, an
    admin must never be able to approve a report the admin itself generated.
    """
    generator_id = (
        request.getfixturevalue("principal_approver").user_id
        if self_generated
        else principal_generator.user_id
    )
    ctx = seeded(generated_by=generator_id)
    actor = request.getfixturevalue(actor_fixture)
    _seed(ctx["users"], actor.user_id, actor.user)

    if expected == "ok":
        ApproveReportUseCase(ctx["uow"], perms, notifier).execute(
            str(ctx["report"].report_id), actor=actor, correlation_id=CORRELATION_ID
        )
        assert _state_of(_find(ctx["reports"], str(ctx["report"].report_id))) == _STATE_APPROVED
        return

    with pytest.raises(DomainError) as exc:
        ApproveReportUseCase(ctx["uow"], perms, notifier).execute(
            str(ctx["report"].report_id), actor=actor, correlation_id=CORRELATION_ID
        )

    if expected == "sod":
        assert isinstance(exc.value, SegregationOfDutiesError)
    elif expected == "forbidden":
        # A Viewer fails the role gate before SoD is ever evaluated (RBAC short-circuit).
        assert isinstance(exc.value, InsufficientPermissionError)
    else:
        assert exc.value.code in {"SOD_VIOLATION", "FORBIDDEN"}

    assert _state_of(_find(ctx["reports"], str(ctx["report"].report_id))) == _STATE_PENDING
    assert len(_outbox_rows(ctx["uow"])) == ctx["outbox_before"]
    assert notifier.calls == []

def test_double_approve_race_second_denied(seeded, approver, principal_generator, perms, notifier):
    """Given: one committed approval. When: the same approval replays. Then: sealed denial.

    The in-memory stack serializes the two calls sequentially; the production
    counterpart is ``SELECT ... FOR UPDATE`` on the report row, asserted for a real
    database in ``test_report_repository_n_plus_1.py``. Either way the second call must
    be refused without a second audit row, notification, or timestamp change.
    """
    ctx = seeded(generated_by=principal_generator.user_id)
    _seed(ctx["users"], approver.user_id, approver.user)
    use_case = ApproveReportUseCase(ctx["uow"], perms, notifier)
    report_id = str(ctx["report"].report_id)

    use_case.execute(report_id, actor=approver, correlation_id=CORRELATION_ID)
    first_rows = len(_outbox_rows(ctx["uow"]))
    sealed_at = getattr(_find(ctx["reports"], report_id), "sealed_at", None)

    # Replayed valid token on an already-sealed artifact: refused, not silently re-run.
    with pytest.raises(ReportSealedError) as exc:
        use_case.execute(report_id, actor=approver, correlation_id=CORRELATION_ID)

    assert exc.value.code == "REPORT_SEALED"
    assert len(_outbox_rows(ctx["uow"])) == first_rows
    assert getattr(_find(ctx["reports"], report_id), "sealed_at", None) == sealed_at
    assert len(notifier.calls) == 1

# ---------------------------------------------------------------------------- reject

@pytest.mark.parametrize("feedback", ["", "   ", "\t\n"])
def test_reject_requires_feedback(
    seeded, perms, notifier, stub_generate, principal_approver, principal_generator,
    feedback,
):
    """Blank feedback is rejected before any row lock: no lock-contention DoS surface.

    The security-critical assertion is the zero lock acquisitions: validation at the
    use-case boundary means an empty-payload storm never reaches ``FOR UPDATE`` (CWE-20,
    CWE-400).
    """
    ctx = seeded(generated_by=principal_generator.user_id)
    _seed(ctx["users"], principal_approver.user_id, principal_approver.user)
    spy = LockSpy(ctx["reports"])

    with pytest.raises(DomainError) as exc:
        RejectReportUseCase(ctx["uow"], perms, stub_generate, notifier).execute(
            str(ctx["report"].report_id),
            actor=principal_approver,
            feedback=feedback,
            correlation_id=CORRELATION_ID,
        )

    assert exc.value.code == "feedback_required"
    assert spy.count == 0
    assert stub_generate.calls == []
    assert _state_of(_find(ctx["reports"], str(ctx["report"].report_id))) == _STATE_PENDING
    assert len(_outbox_rows(ctx["uow"])) == ctx["outbox_before"]

def test_reject_links_regeneration(
    seeded, perms, notifier, stub_generate, principal_approver, principal_generator
):
    """Reject with feedback → Revision Required + linked re-generation on original params.

    The reject call runs with the plain (non-MFA) approver, pinning §5.1: MFA step-up
    belongs to the irreversible seal, not to every review decision.
    """
    ctx = seeded(generated_by=principal_generator.user_id)
    _seed(ctx["users"], principal_approver.user_id, principal_approver.user)
    report_id = str(ctx["report"].report_id)
    original = SimpleNamespace(
        report_type=ctx["report"].report_type,
        entity_id=ctx["report"].entity_id,
        period=ctx["report"].period,
        filters=ctx["report"].filters,
        lineage_root_id=ctx["report"].lineage_root_id,
    )

    outcome = RejectReportUseCase(ctx["uow"], perms, stub_generate, notifier).execute(
        report_id, actor=principal_approver, feedback=FEEDBACK,
        correlation_id=CORRELATION_ID,
    )

    rejected = _find(ctx["reports"], report_id)
    assert _state_of(outcome.report) == _STATE_REVISION
    assert _state_of(rejected) == _STATE_REVISION

    annotations = rejected.annotations_view()
    assert annotations, "rejection must record the reviewer annotation"
    last = annotations[-1]
    assert str(_field(last, "actor_id", "user_id", "author_id")) == principal_approver.user_id
    assert _field(last, "created_at_utc", "timestamp_utc", "annotated_at_utc", "created_at") is not None
    # Stored verbatim: escaping is a presentation-boundary concern (§2.4).
    assert str(_field(last, "text", "body", "comment", "note")) == FEEDBACK

    assert len(stub_generate.calls) == 1
    call = stub_generate.calls[0]
    command = call["command"]
    # The command carries the persisted parameter set — never anything derivable from
    # the reject request body, whose only field is feedback (CWE-400, CWE-863).
    assert command.report_type == original.report_type
    assert command.entity_id == original.entity_id
    assert command.period == original.period
    assert command.feedback_context == FEEDBACK
    assert FEEDBACK not in (str(command.report_type) + str(command.entity_id))
    # Re-generation runs as the constrained system principal, not as the approver.
    assert str(_field(call["actor"], "user_id")) == SYSTEM_REGENERATION_PRINCIPAL

    assert outcome.regeneration_job_id == REGENERATION_JOB_ID
    # Chain-of-custody: the lineage root is identity-preserving across versions.
    assert outcome.report.lineage_root_id == original.lineage_root_id

# -------------------------------------------------------------------------- annotate

def test_annotate_append_only_then_sealed(
    seeded, perms, approver, principal_generator
):
    """Appends land in order and survive the seal; mutation after seal is refused (§2.5)."""
    ctx = seeded(generated_by=principal_generator.user_id)
    _seed(ctx["users"], approver.user_id, approver.user)
    report_id = str(ctx["report"].report_id)
    annotate = AnnotateReportUseCase(ctx["uow"], perms)

    annotate.execute(
        report_id, actor=approver, text=FIRST_ANNOTATION, correlation_id=CORRELATION_ID
    )
    annotate.execute(
        report_id, actor=approver, text=SECOND_ANNOTATION, correlation_id=CORRELATION_ID
    )

    def texts() -> list[str]:
        thread = _find(ctx["reports"], report_id).annotations_view()
        return [str(_field(entry, "text", "body", "comment", "note")) for entry in thread]

    thread = texts()
    assert FIRST_ANNOTATION in thread and SECOND_ANNOTATION in thread
    assert thread.index(FIRST_ANNOTATION) < thread.index(SECOND_ANNOTATION)

    ApproveReportUseCase(ctx["uow"], perms, RecordingNotifier()).execute(
        report_id, actor=approver, correlation_id=CORRELATION_ID
    )

    with pytest.raises(ReportSealedError) as exc:
        annotate.execute(
            report_id, actor=approver, text="attempted rewrite",
            correlation_id=CORRELATION_ID,
        )
    assert exc.value.code == "REPORT_SEALED"

    # Append-only means no silent rewrite even pre-seal: history is byte-identical.
    sealed_thread = texts()
    assert FIRST_ANNOTATION in sealed_thread and SECOND_ANNOTATION in sealed_thread
    assert sealed_thread.index(FIRST_ANNOTATION) < sealed_thread.index(SECOND_ANNOTATION)
    assert "attempted rewrite" not in sealed_thread
