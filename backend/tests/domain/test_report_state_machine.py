"""Executable specification for the ``Report`` aggregate's lifecycle, sealing and lineage.

Zero I/O: no database, no network, no framework imports. States are reached only through
the root's transition methods (never attribute assignment), so the aggregate is exercised
exactly as the Application layer will exercise it (sections 3.2, 2.5, 10).

Two enforcement layers exist for post-approval immutability: the sealing asserted here,
and the DB ``BEFORE UPDATE ... WHERE sealed`` triggers. They are independent -- each must
hold if the other is dropped, and neither may be assumed to cover the other's failure.
"""

from __future__ import annotations

import dataclasses
import inspect
import itertools
import uuid
from types import MappingProxyType
from typing import Any, Callable

import pytest

from app.domain.entities.report import (
    CellKind,
    ColumnSpec,
    LifecycleState,
    Report,
    ReportCell,
    ReportRow,
    ReportSection,
)
from app.domain.errors import (
    DomainError,
    IllegalStateTransitionError,
    NotFoundError,
    ReportSealedError,
)

APPROVER_ID = "usr-approver-000001"
ANNOTATOR_ID = "usr-annotator-000001"
FEEDBACK = "Restate the rounding variance disclosure in the footer."
FEEDBACK_SECOND = "Disaggregate the accrual lines by cost center."

MIN_PAGE_SIZE = 1
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
PROBE_SECTION_ID = "SEC-TST-PAGE"
PROBE_ROW_COUNT = 251

_ACTOR_KEYS = frozenset(
    {"actor_id", "actor", "user_id", "author_id", "reviewer_id", "approver_id", "principal_id"}
)
_TEXT_KEYS = frozenset({"text", "body", "comment", "note", "message", "annotation_text"})
_FEEDBACK_KEYS = frozenset(
    {"feedback", "feedback_text", "reason", "feedback_context", "rejection_reason"}
)
_KEY_CATEGORIES: tuple[tuple[str, frozenset[str]], ...] = (
    ("actor", _ACTOR_KEYS),
    ("text", _TEXT_KEYS),
    ("feedback", _FEEDBACK_KEYS),
)

@pytest.fixture(autouse=True)
def no_io_guard(request: pytest.FixtureRequest) -> None:
    """Fail hard if this pure-domain suite ever pulls in an I/O-bound fixture."""
    forbidden = {
        "app",
        "client",
        "db",
        "db_session",
        "redis",
        "session",
        "test_client",
    }
    leaked = forbidden.intersection(request.fixturenames)
    assert not leaked, f"domain test pulled in I/O fixtures: {sorted(leaked)}"

# Root parameter spellings are internal to the aggregate: required arguments are bound by
# name class so the suite asserts the contract rather than the current signature, and any
# parameter it cannot bind fails loudly instead of passing an unvalidated call.

def _root_method(primary: str, *aliases: str) -> Callable:
    """Resolve a public root method by name, failing collection when the root lacks it."""
    for name in (primary, *aliases):
        candidate = getattr(Report, name, None)
        if callable(candidate):
            return candidate
    raise AttributeError(f"Report exposes no root method among {(primary, *aliases)}")

def _category_of(parameter: str) -> str | None:
    """Which supplied value category a root-method parameter name belongs to."""
    for category, keys in _KEY_CATEGORIES:
        if parameter in keys:
            return category
    return None

def _invoke(method: Callable, report: Report, **supplied: Any) -> Any:
    """Call a root method supplying only the parameters this suite cares about."""
    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    for parameter in inspect.signature(method).parameters.values():
        if parameter.name == "self":
            continue
        category = _category_of(parameter.name)
        required = parameter.default is inspect.Parameter.empty
        if parameter.kind in (
            inspect.Parameter.KEYWORD_ONLY,
            inspect.Parameter.VAR_KEYWORD,
        ):
            if category is not None and category in supplied:
                kwargs[parameter.name] = supplied[category]
            elif required:
                raise AssertionError(
                    f"{method.__name__} requires keyword {parameter.name!r}, "
                    "which this suite cannot bind"
                )
            continue
        if category is not None and category in supplied:
            args.append(supplied[category])
        elif required:
            raise AssertionError(
                f"{method.__name__} requires parameter {parameter.name!r}, "
                "which this suite cannot bind"
            )
        else:
            break
    return method(report, *args, **kwargs)

SUBMIT = _root_method("submit_for_review")
APPROVE = _root_method("approve")
REJECT = _root_method("reject_with", "reject", "reject_with_feedback")
ARCHIVE = _root_method("archive")
NEXT_VERSION = _root_method("next_version")
APPEND_ANNOTATION = _root_method("append_annotation", "annotate", "add_annotation")

def _submit(report: Report) -> Any:
    """DRAFT/REVISION_REQUIRED -> PENDING_REVIEW through the root."""
    return _invoke(SUBMIT, report)

def _approve(report: Report, actor: Any = APPROVER_ID) -> Any:
    """PENDING_REVIEW -> APPROVED through the root."""
    return _invoke(APPROVE, report, actor=actor)

def _reject(
    report: Report, feedback: Any = FEEDBACK, actor: Any = APPROVER_ID
) -> Any:
    """PENDING_REVIEW -> REVISION_REQUIRED through the root."""
    return _invoke(REJECT, report, actor=actor, feedback=feedback)

def _archive(report: Report) -> Any:
    """APPROVED -> ARCHIVED through the root."""
    return _invoke(ARCHIVE, report)

def _next_version(report: Report) -> Report:
    """Re-generation: a new artifact on the same parameter lineage."""
    return _invoke(NEXT_VERSION, report)

def _annotate(
    report: Report, text: Any = "Reviewer note.", actor: Any = ANNOTATOR_ID
) -> Any:
    """Append one annotation to the review thread through the root."""
    return _invoke(APPEND_ANNOTATION, report, actor=actor, text=text)

def _draft(report_factory: Any) -> Report:
    """Freshly generated artifact, straight from the factory."""
    return report_factory.build()

def _pending_state(report_factory: Any) -> Report:
    """Reach PENDING_REVIEW through the root, never by assignment."""
    report = report_factory.build()
    _submit(report)
    return report

def _approved_state(report_factory: Any) -> Report:
    """Reach APPROVED through the root, never by assignment."""
    report = _pending_state(report_factory)
    _approve(report)
    return report

def _revision_state(report_factory: Any) -> Report:
    """Reach REVISION_REQUIRED through the root, never by assignment."""
    report = _pending_state(report_factory)
    _reject(report)
    return report

def _archived_state(report_factory: Any) -> Report:
    """Reach the terminal ARCHIVED state through the root."""
    report = _approved_state(report_factory)
    _archive(report)
    return report

_BUILDERS: dict[LifecycleState, Callable[[Any], Report]] = {
    LifecycleState.DRAFT: _draft,
    LifecycleState.PENDING_REVIEW: _pending_state,
    LifecycleState.APPROVED: _approved_state,
    LifecycleState.REVISION_REQUIRED: _revision_state,
    LifecycleState.ARCHIVED: _archived_state,
}

# Every (state x root action) cell resolves to exactly one outcome, so a missing row is a
# collection error rather than a silent hole in the state machine.

ACTION_NAMES: tuple[str, ...] = ("submit", "approve", "archive", "reject")

_ACTIONS: dict[str, Callable[[Report], Any]] = {
    "submit": _submit,
    "approve": _approve,
    "archive": _archive,
    "reject": _reject,
}

_LEGAL: dict[tuple[LifecycleState, str], LifecycleState] = {
    (LifecycleState.DRAFT, "submit"): LifecycleState.PENDING_REVIEW,
    (LifecycleState.PENDING_REVIEW, "approve"): LifecycleState.APPROVED,
    (LifecycleState.PENDING_REVIEW, "reject"): LifecycleState.REVISION_REQUIRED,
    (LifecycleState.REVISION_REQUIRED, "submit"): LifecycleState.PENDING_REVIEW,
    (LifecycleState.APPROVED, "archive"): LifecycleState.ARCHIVED,
}

_ILLEGAL_ONLY = frozenset({IllegalStateTransitionError.code})
_SEALED_STATES = frozenset({LifecycleState.APPROVED, LifecycleState.ARCHIVED})
# Either guard may answer first from a sealed state; both refuse the same request.
_SEAL_OR_TRANSITION = frozenset({ReportSealedError.code, IllegalStateTransitionError.code})

def _outcome(state: LifecycleState, action: str) -> dict[str, Any]:
    """The single expected result for one (state, action) cell."""
    legal = _LEGAL.get((state, action))
    if legal is not None:
        return {"state": legal}
    if state in _SEALED_STATES:
        return {"error": DomainError, "codes": _SEAL_OR_TRANSITION}
    return {"error": DomainError, "codes": _ILLEGAL_ONLY}

MATRIX: tuple[tuple[LifecycleState, str], ...] = tuple(
    itertools.product(tuple(LifecycleState), ACTION_NAMES)
)
MATRIX_IDS: tuple[str, ...] = tuple(f"{state.value}--{action}" for state, action in MATRIX)

def _field_default(name: str) -> Any:
    """Plausible value for a required entity field this test does not constrain."""
    lowered = name.lower()
    if lowered == "id" or lowered.endswith("_id"):
        return f"TST-{uuid.uuid4().hex[:12]}"
    if lowered.endswith(("cells", "rows", "columns", "sections", "flags", "artifacts")):
        return ()
    if lowered == "kind":
        return CellKind.LABEL
    if "hash" in lowered:
        return "a" * 64
    if lowered.endswith(("_dp", "precision")):
        return 2
    if lowered.startswith("is_") or lowered in {"visible_default", "has_more"}:
        return True
    if lowered in {"level", "depth", "sort_order", "width_hint", "version_no", "index"}:
        return 1
    return "test"

def _construct(cls: type, **overrides: Any) -> Any:
    """Build a domain dataclass from public constructor arguments only.

    Unconstrained fields take plausible defaults and override names the class does not
    declare are ignored, so an internal rename costs one failing row, not the whole suite.
    """
    kwargs: dict[str, Any] = {}
    for field in dataclasses.fields(cls):
        if not getattr(field, "init", True):
            continue
        if field.name in overrides:
            kwargs[field.name] = overrides[field.name]
        elif (
            field.default is dataclasses.MISSING
            and field.default_factory is dataclasses.MISSING  # type: ignore[misc]
        ):
            kwargs[field.name] = _field_default(field.name)
    return cls(**kwargs)

def _label_row(label: str) -> ReportRow:
    """Single labelled row, unique per position so page contents are comparable."""
    cell = ReportCell(kind=CellKind.LABEL, label=label)
    return _construct(
        ReportRow,
        cells=(cell,),
        row_cells=(cell,),
        values=(cell,),
        label=label,
        title=label,
    )

def _probe_section(section_id: str, row_count: int) -> ReportSection:
    """One section with ``row_count`` labelled rows, for cursor-slice assertions."""
    return _construct(
        ReportSection,
        section_id=section_id,
        title="Pagination probe",
        columns=(ColumnSpec(key="account", label="Account", kind=CellKind.LABEL),),
        column_specs=(ColumnSpec(key="account", label="Account", kind=CellKind.LABEL),),
        rows=tuple(_label_row(f"row-{index:04d}") for index in range(row_count)),
    )

def _refusal_is_identity_only(error: DomainError, report: Report) -> bool:
    """True when a refusal names the artifact and its version and discloses nothing else."""
    message = str(error)
    named_report = (
        report.report_id in message or error.context.get("report_id") == report.report_id
    )
    named_version = (
        error.context.get("version_no") == report.version_no
        or f"v{report.version_no}" in message.lower()
    )
    return named_report and named_version and "amount" not in message.lower()

def _history_text(report: Report) -> str:
    """Flattened rejection-feedback chain, independent of the entry key spelling."""
    return " ".join(" ".join(entry) for entry in report.feedback_history_view())

def test_happy_path_lifecycle(report_factory: Any, deterministic_clock: Any) -> None:
    """Generated artifact walks DRAFT -> PENDING_REVIEW -> APPROVED -> ARCHIVED."""
    report = _draft(report_factory)

    assert report.lifecycle_state is LifecycleState.DRAFT
    assert report.approval is None

    _submit(report)
    assert report.lifecycle_state is LifecycleState.PENDING_REVIEW
    assert report.approval is None

    _approve(report)
    assert report.lifecycle_state is LifecycleState.APPROVED
    assert report.approval is not None
    assert report.updated_at_utc == deterministic_clock()
    # Seal exposure is either a stored flag or derived from the state: assert whichever the
    # root publishes, since both encode the same immutability invariant.
    sealed = getattr(report, "sealed", None)
    if sealed is not None:
        assert sealed is True
    sealed_at = getattr(report, "sealed_at", None)
    if sealed_at is not None:
        assert sealed_at == deterministic_clock()

    _archive(report)
    assert report.lifecycle_state is LifecycleState.ARCHIVED
    assert report.approval is not None

def test_transition_matrix_has_no_missing_cells() -> None:
    """Collection-time guard: five states x four root actions, all builders present."""
    assert len(MATRIX) == len(LifecycleState) * len(ACTION_NAMES)
    assert set(MATRIX) == set(itertools.product(tuple(LifecycleState), ACTION_NAMES))
    assert set(_BUILDERS) == set(LifecycleState)
    assert set(_ACTIONS) == set(ACTION_NAMES)

@pytest.mark.parametrize(("state", "action"), MATRIX, ids=list(MATRIX_IDS))
def test_transition_matrix_outcome(
    report_factory: Any, state: LifecycleState, action: str
) -> None:
    """One outcome per cell: the legal target state, or a refusal that changes nothing."""
    report = _BUILDERS[state](report_factory)
    expectation = _outcome(state, action)
    state_before = report.lifecycle_state
    annotations_before = len(report.annotations_view())
    sections_before = len(report.sections_view())

    if "state" in expectation:
        _ACTIONS[action](report)

        assert report.lifecycle_state is expectation["state"]
        if expectation["state"] is LifecycleState.APPROVED:
            assert report.approval is not None
        return

    with pytest.raises(expectation["error"]) as excinfo:
        _ACTIONS[action](report)

    assert excinfo.value.code in expectation["codes"]
    assert report.lifecycle_state is state_before
    assert len(report.annotations_view()) == annotations_before
    assert len(report.sections_view()) == sections_before
    assert len(str(excinfo.value)) < 256
    assert "amount" not in str(excinfo.value).lower()
    if expectation["codes"] == _ILLEGAL_ONLY:
        assert state_before.value in str(excinfo.value)

def test_sealed_writes_rejected(report_factory: Any) -> None:
    """Every write path refuses a sealed artifact, naming it and its version only."""
    report = _approved_state(report_factory)
    version_before = report.version_no

    attempts = (
        ("replace_sections", lambda: report.replace_sections(())),
        ("set_footer", lambda: report.set_footer(None)),
        ("record_export", lambda: report.record_export(None)),
        ("attach_data_snapshot", lambda: report.attach_data_snapshot("SNAP-TST-LATER")),
        ("append_annotation", lambda: _annotate(report, text="Attempted post-seal note.")),
    )

    for attempted, call in attempts:
        with pytest.raises(ReportSealedError) as excinfo:
            call()

        assert excinfo.value.code == ReportSealedError.code, attempted
        assert _refusal_is_identity_only(excinfo.value, report), attempted
        assert report.lifecycle_state is LifecycleState.APPROVED
        assert report.version_no == version_before

def test_annotations_are_append_only_before_seal(report_factory: Any) -> None:
    """Reviewers may extend the thread; earlier entries survive untouched and in order."""
    report = _pending_state(report_factory)

    _annotate(report, text="First reviewer note.")
    first = report.annotations_view()
    assert len(first) == 1

    _annotate(report, text="Second reviewer note.")
    after = report.annotations_view()

    assert len(after) == 2
    assert after[0] == first[0]
    assert after[1] != first[0]

def test_reject_records_feedback_actor_and_timestamp(
    report_factory: Any, deterministic_clock: Any
) -> None:
    """Rejection keeps chain-of-custody: decision actor, deterministic instant, feedback."""
    report = _pending_state(report_factory)

    _reject(report, feedback=FEEDBACK)

    assert report.lifecycle_state is LifecycleState.REVISION_REQUIRED
    assert report.approval is not None
    assert report.updated_at_utc == deterministic_clock()
    # Decision-record field spellings are internal; the custody data must be in the values.
    assert APPROVER_ID in repr(report.approval)
    assert FEEDBACK in _history_text(report)

    _submit(report)
    _reject(report, feedback=FEEDBACK_SECOND)
    history = report.feedback_history_view()

    assert len(history) >= 2
    assert FEEDBACK in _history_text(report)
    assert FEEDBACK_SECOND in _history_text(report)

@pytest.mark.parametrize("feedback", ["", "   ", None])
def test_blank_feedback_rejected_at_root(report_factory: Any, feedback: Any) -> None:
    """The domain repeats the API's ``min_length=1`` contract for rejection feedback."""
    report = _pending_state(report_factory)

    with pytest.raises(DomainError):
        _reject(report, feedback=feedback)

    assert report.lifecycle_state is LifecycleState.PENDING_REVIEW
    assert report.approval is None
    assert FEEDBACK not in _history_text(report)

@pytest.mark.parametrize("actor", [None, "", "   "])
def test_unattributed_decisions_rejected_at_root(report_factory: Any, actor: Any) -> None:
    """A decision without an actor is an unattributable audit trail, so it cannot happen."""
    report = _pending_state(report_factory)

    for attempt in (
        lambda: _approve(report, actor=actor),
        lambda: _reject(report, feedback=FEEDBACK, actor=actor),
    ):
        with pytest.raises(DomainError):
            attempt()
        assert report.lifecycle_state is LifecycleState.PENDING_REVIEW
        assert report.approval is None

def test_next_version_leaves_sealed_source_untouched(report_factory: Any) -> None:
    """Re-generation from an approved artifact yields a new draft and never reopens it."""
    original = _approved_state(report_factory)
    original_id = original.report_id
    root_id = original.lineage_root_id
    parameter_hash = original.parameter_hash
    assert root_id == original_id

    successor = _next_version(original)

    assert successor is not original
    assert successor.report_id != original_id
    assert successor.version_no == original.version_no + 1
    assert successor.lifecycle_state is LifecycleState.DRAFT
    assert successor.lineage_root_id == root_id
    assert successor.parameter_hash == parameter_hash

    assert original.report_id == original_id
    assert original.version_no == 1
    assert original.lifecycle_state is LifecycleState.APPROVED
    assert original.lineage_root_id == root_id
    with pytest.raises(ReportSealedError):
        original.replace_sections(())
    with pytest.raises(ReportSealedError):
        _annotate(original, text="Attempted post-seal note.")

def test_rejection_cycle_yields_strictly_increasing_lineage(
    report_factory: Any, deterministic_clock: Any
) -> None:
    """Acceptance cycle: reject, regenerate twice, approve -- one root, chain [1, 2, 3]."""
    first = _revision_state(report_factory)
    root_id = first.report_id
    parameter_hash = first.parameter_hash

    second = _next_version(first)
    _submit(second)
    _reject(second, feedback=FEEDBACK)

    third = _next_version(second)
    _submit(third)
    _approve(third)

    chain = [first, second, third]

    assert [item.version_no for item in chain] == [1, 2, 3]
    assert all(
        item.version_no > chain[index].version_no
        for index, item in enumerate(chain[1:], start=1)
    )
    assert all(item.lineage_root_id == root_id for item in chain)
    assert all(item.parameter_hash == parameter_hash for item in chain)
    assert chain[-1].lifecycle_state is LifecycleState.APPROVED
    assert chain[-1].updated_at_utc == deterministic_clock()
    assert chain[-1].approval is not None

def test_section_page_pagination_pure(report_factory: Any) -> None:
    """Cursor slicing is deterministic, bounded by the page ceiling, and side-effect free."""
    report = _draft(report_factory)
    report.replace_sections([_probe_section(PROBE_SECTION_ID, PROBE_ROW_COUNT)])

    first = report.section_page(PROBE_SECTION_ID)

    assert first.section_id == PROBE_SECTION_ID
    assert first.total_rows > MAX_PAGE_SIZE
    assert len(first.rows) == min(first.total_rows, DEFAULT_PAGE_SIZE)
    assert first.has_more is True
    assert first.next_cursor is not None

    assert len(report.section_page(PROBE_SECTION_ID, limit=1000).rows) == min(
        first.total_rows, MAX_PAGE_SIZE
    )
    assert len(report.section_page(PROBE_SECTION_ID, limit=MIN_PAGE_SIZE).rows) == MIN_PAGE_SIZE
    assert len(report.section_page(PROBE_SECTION_ID, limit=0).rows) == MIN_PAGE_SIZE
    assert len(report.section_page(PROBE_SECTION_ID, limit=-9).rows) == MIN_PAGE_SIZE
    assert len(report.section_page(PROBE_SECTION_ID, limit="1000").rows) == min(
        first.total_rows, DEFAULT_PAGE_SIZE
    )

    replayed = report.section_page(PROBE_SECTION_ID)
    assert replayed.rows == first.rows

    pages = [first]
    while pages[-1].has_more:
        pages.append(report.section_page(PROBE_SECTION_ID, cursor=pages[-1].next_cursor))

    collected = [row for page in pages for row in page.rows]
    assert len(collected) == first.total_rows
    assert len({repr(row) for row in collected}) == first.total_rows
    assert pages[-1].has_more is False
    assert pages[-1].next_cursor is None
    assert len(report.sections_view()[0].rows) == first.total_rows

@pytest.mark.parametrize("cursor", ["", "not-a-cursor", "########"])
def test_malformed_cursor_rejected(report_factory: Any, cursor: str) -> None:
    """A cursor the aggregate cannot decode is a refusal, never an offset wrap (CWE-1284)."""
    report = _draft(report_factory)
    report.replace_sections([_probe_section(PROBE_SECTION_ID, 10)])

    with pytest.raises(DomainError):
        report.section_page(PROBE_SECTION_ID, cursor=cursor)

def test_unknown_section_is_not_found_not_empty(report_factory: Any) -> None:
    """An absent section is 404 semantics; an empty page would be an existence oracle."""
    report = _draft(report_factory)
    report.replace_sections([_probe_section(PROBE_SECTION_ID, 3)])

    with pytest.raises(NotFoundError) as excinfo:
        report.section_page("SEC-TST-MISSING")

    assert excinfo.value.code == NotFoundError.code
    assert excinfo.value.context.get("resource_id") == "SEC-TST-MISSING"

def test_no_public_mutation_surface_after_seal(report_factory: Any) -> None:
    """After sealing, no public method rewrites sections or footer, and views are read-only."""
    report = _approved_state(report_factory)
    sections_before = report.sections_view()
    footer_before = report.footer

    attempts = (
        lambda: report.replace_sections(()),
        lambda: report.set_footer(None),
        lambda: report.record_export(None),
        lambda: report.attach_data_snapshot("SNAP-TST-OTHER"),
        lambda: _annotate(report, text="Attempted post-seal note."),
    )

    for attempt in attempts:
        with pytest.raises(DomainError) as excinfo:
            attempt()
        assert excinfo.value.code == ReportSealedError.code

    assert report.sections_view() == sections_before
    assert report.footer is footer_before

    assert isinstance(report.sections_view(), tuple)
    assert isinstance(report.annotations_view(), tuple)
    assert isinstance(report.export_artifacts_view(), tuple)
    assert isinstance(report.feedback_history_view(), tuple)
    detached = list(report.sections_view())
    detached.append(None)
    assert len(report.sections_view()) == len(sections_before)

    hints = report.presentation_hints_view()
    assert isinstance(hints, MappingProxyType)
    with pytest.raises(TypeError):
        hints["chart_type"] = "bar"

def test_factory_produces_independent_objects(report_factory: Any) -> None:
    """No fixture-level aliasing: one artifact's writes cannot leak into another's."""
    first = report_factory.build()
    second = report_factory.build()

    assert first.report_id != second.report_id
    assert first.sections is not second.sections

    _annotate(first, text="Only on the first artifact.")

    assert len(first.annotations_view()) == 1
    assert len(second.annotations_view()) == 0
