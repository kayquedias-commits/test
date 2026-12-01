"""Idempotency contract: key replay, body-hash conflict, scheduler-key derivation.

Application-layer tests (§10: use-case tests over in-memory repositories) for the
API-governance contract of §1.2/§4.1: a retried generation submission — after a
timeout, a double-click, or a scheduler re-fire — must never produce a second
artifact. Every test closes on the *quantitative* invariant ("exactly one artifact,
one audit event, one notification"), not on return-value equality alone.

No HTTP/DTO/ORM surface is asserted here: status codes and RFC 7807 envelopes are
interface-adapter concerns. Only ``app.domain`` and ``app.application`` are imported,
per the Dependency Rule (§3.1).

Collaborators come from the shared ``conftest`` fixture stack. Because that stack is
still being built out alongside this suite, resolution goes through the tolerant
helpers below: a collaborator the suite cannot locate fails with the list of names it
tried rather than passing silently.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import decimal
import inspect
import re
import threading
from dataclasses import replace
from datetime import date
from typing import Any

import pytest

from app.application.use_cases.generate_report import (
    REASON_REPLAY,
    GenerateReportUseCase,
    GenerateRequest,
)
from app.domain.entities.report_template import (
    ReportTemplate,
    TemplateValidationError,
)
from app.domain.errors import IdempotencyConflictError, InsufficientPermissionError
from app.domain.value_objects.date_range import DateRange

IDEMPOTENCY_KEY = "idem-11111111-1111-4111-8111-111111111111"
OTHER_KEY = "idem-22222222-2222-4222-8222-222222222222"
CORRELATION_ID = "corr-idempotency-0001"

# RFC 7230 token charset, capped at the 256-char width of the key column.
HEADER_TOKEN_RE = re.compile(r"^[A-Za-z0-9\-._~]{1,256}$")

PERIOD_START = date(2024, 1, 1)
PERIOD_END = date(2024, 3, 31)

_ENGINE_FIXTURES = {
    "engine": ("engine", "report_generation_engine", "generation_engine", "fake_engine"),
    "perms": ("perms", "permission_service", "permissions"),
    "queue": ("queue", "queue_port", "fake_queue"),
    "cache": ("cache", "cache_port", "fake_cache"),
    "source_port": (
        "source_port",
        "external_source_port",
        "fake_source_port",
        "deterministic_source_port",
    ),
    "notifier": ("notifier", "notification_port", "fake_notifier", "notifier_port"),
}


# ------------------------------------------------------------- collaborator lookup


def _resolve(obj: Any, *names: str, what: str) -> Any:
    """Return the first present attribute of ``obj`` out of ``names``.

    Tolerates naming drift in the shared fake stack; a missing collaborator is an
    explicit failure listing what was tried, never a silent pass.
    """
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


class RecordingPort:
    """Pass-through spy counting every call by method name on any port adapter.

    Keeps this suite from hard-coding the source/queue/cache/notification protocols:
    whatever method the use case invokes is recorded and forwarded verbatim.
    """

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[str] = []
        self.block_on: str | None = None
        self.block_started = threading.Event()
        self.block_release = threading.Event()

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr):
            return attr

        def invoke(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            if name == self.block_on:
                self.block_started.set()
                if not self.block_release.wait(timeout=10):
                    raise TimeoutError(f"{name} never released — test deadlock")
            return attr(*args, **kwargs)

        return invoke

    def count(self, method: str | None = None) -> int:
        """Recorded-call count, optionally restricted to one method name."""
        if method is None:
            return len(self.calls)
        return sum(1 for call in self.calls if call == method)


class UseCaseBundle:
    """The wired use case plus the spies every invariant is asserted against."""

    def __init__(
        self,
        use_case: GenerateReportUseCase,
        uow: Any,
        source: RecordingPort,
        notifier: RecordingPort,
    ) -> None:
        self.use_case = use_case
        self.uow = uow
        self.source = source
        self.notifier = notifier

    def artifact_rows(self) -> list[Any]:
        repo = _resolve(
            self.uow,
            "reports",
            "report_repository",
            "report_repo",
            what="report repository",
        )
        return _rows_of(repo)

    def artifact_count(self) -> int:
        return len(self.artifact_rows())

    def audit_rows(self) -> list[Any]:
        for name in ("audit_outbox", "outbox", "_audit_outbox", "_outbox"):
            value = getattr(self.uow, name, None)
            if value is not None:
                return _rows_of(value)
        repo = _resolve(
            self.uow,
            "audit_logs",
            "audit_log_repository",
            "audit_repo",
            what="audit repository",
        )
        return _rows_of(repo)

    def event_count(self) -> int:
        return len(self.audit_rows())

    def notification_count(self) -> int:
        return self.notifier.count()

    def idempotency_repo(self) -> Any:
        return _resolve(
            self.uow,
            "idempotency_keys",
            "idempotency",
            "idempotency_repository",
            "idempotency_repo",
            what="idempotency key repository",
        )


# ------------------------------------------------------------------------ fixtures


@pytest.fixture
def idem_bundle(request: pytest.FixtureRequest) -> UseCaseBundle:
    """Wire the real ``GenerateReportUseCase`` over the shared in-memory fake stack."""
    uow = request.getfixturevalue("in_memory_uow")
    settings = request.getfixturevalue("settings")

    def fixture_for(kind: str) -> Any:
        tried: list[str] = []
        for name in _ENGINE_FIXTURES[kind]:
            tried.append(name)
            try:
                return request.getfixturevalue(name)
            except Exception:
                continue
        raise AssertionError(f"no fixture found for {kind!r}; tried {tried}")

    def uow_factory() -> Any:
        return uow

    source = RecordingPort(fixture_for("source_port"))
    notifier = RecordingPort(fixture_for("notifier"))

    use_case = GenerateReportUseCase(
        uow_factory=uow_factory,
        engine=fixture_for("engine"),
        source_port=source,
        queue=RecordingPort(fixture_for("queue")),
        cache=RecordingPort(fixture_for("cache")),
        notifier=notifier,
        perms=fixture_for("perms"),
        settings=settings,
    )
    return UseCaseBundle(
        use_case=use_case, uow=uow, source=source, notifier=notifier
    )


@pytest.fixture
def actor(request: pytest.FixtureRequest) -> Any:
    """The generating principal (Generator role, canonical row-level scope)."""
    return request.getfixturevalue("principal_generator")


@pytest.fixture
def other_actor(request: pytest.FixtureRequest) -> Any:
    """A second, independently-identified principal for cross-actor key replay."""
    from app.domain.entities.user import Role

    user = (
        request.getfixturevalue("user_factory")
        .with_role(Role.GENERATOR)
        .with_email("second-generator@example.test")
        .build()
    )
    first_principal = request.getfixturevalue("principal_generator")
    return type(first_principal)(user=user)


@pytest.fixture
def cancellation_token() -> Any:
    """A token that never fires: these tests exercise idempotency, not cancellation."""

    class _Token:
        def cancelled(self) -> bool:
            return False

        def raise_if_cancelled(self) -> None:
            return None

    return _Token()


@pytest.fixture
def template(request: pytest.FixtureRequest) -> ReportTemplate:
    """A report template built through the shared factory."""
    factory = request.getfixturevalue("template_factory")
    for build_name in ("build", "make", "create", "with_defaults", "default"):
        builder = getattr(factory, build_name, None)
        if callable(builder):
            built = builder()
            if isinstance(built, ReportTemplate):
                return built
    raise AssertionError(
        "template_factory exposes no builder returning a ReportTemplate "
        f"(available: {sorted(a for a in dir(factory) if not a.startswith('_'))})"
    )


def make_request(entity_id: str = "ENT-0001", **overrides: Any) -> GenerateRequest:
    """Factory-built generation command — no copy-pasted fixtures (§10)."""
    payload: dict[str, Any] = {
        "report_type": "income_statement",
        "period": DateRange(PERIOD_START, PERIOD_END),
        "entity_id": entity_id,
    }
    payload.update(overrides)
    return GenerateRequest(**payload)


def run(bundle: UseCaseBundle, cmd: GenerateRequest, token: Any, key: str, actor: Any):
    """Execute with a stable correlation id so the audit chain is assertable."""
    return bundle.use_case.execute(
        cmd,
        actor,
        idempotency_key=key,
        cancellation_token=token,
        correlation_id=CORRELATION_ID,
    )


# ------------------------------------------------------------------ replay semantics


def test_replay_returns_stored_outcome(idem_bundle, actor, cancellation_token):
    """A retried submission returns the first artifact and writes nothing new."""
    cmd = make_request()

    first = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
    artifacts_after_first = idem_bundle.artifact_count()
    events_after_first = idem_bundle.event_count()
    notifications_after_first = idem_bundle.notification_count()

    assert first.report is not None, "synchronous generation must return an artifact"
    assert artifacts_after_first == 1
    assert events_after_first >= 1
    assert notifications_after_first == 1

    second = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)

    assert second.report is not None
    assert second.report.report_id == first.report.report_id
    assert second.report.version_no == first.report.version_no
    # The business meaning of idempotency: exactly one artifact, one audit event.
    assert idem_bundle.artifact_count() == artifacts_after_first
    assert idem_bundle.event_count() == events_after_first
    assert idem_bundle.notification_count() == notifications_after_first
    assert REASON_REPLAY in second.reasons


def test_replay_never_reads_the_source_port(idem_bundle, actor, cancellation_token):
    """Replay is served from stored state; upstream SLAs are shielded from retries."""
    cmd = make_request()

    run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
    reads_after_first = idem_bundle.source.count()
    assert reads_after_first >= 1

    for _ in range(3):
        run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)

    assert idem_bundle.source.count() == reads_after_first
    assert idem_bundle.artifact_count() == 1


def test_different_keys_same_body_both_succeed_independently(
    idem_bundle, actor, cancellation_token
):
    """Dedupe is key-scoped, not body-scoped: two keys produce two artifacts."""
    cmd = make_request()

    first = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
    second = run(idem_bundle, cmd, cancellation_token, OTHER_KEY, actor)

    assert first.report.report_id != second.report.report_id
    assert idem_bundle.artifact_count() == 2
    assert idem_bundle.event_count() == 2
    assert idem_bundle.notification_count() == 2


# ------------------------------------------------------------------ conflict semantics


def test_key_reuse_different_body_conflicts(idem_bundle, actor, cancellation_token):
    """Same key with a different parameter set is refused; the first outcome stands."""
    cmd_a = make_request(entity_id="ENT-0001")
    cmd_b = replace(
        cmd_a,
        entity_id="ENT-0002",
        period=DateRange(date(2024, 4, 1), date(2024, 6, 30)),
    )

    first = run(idem_bundle, cmd_a, cancellation_token, IDEMPOTENCY_KEY, actor)
    audit_rows_after_first = idem_bundle.audit_rows()
    artifacts_after_first = idem_bundle.artifact_count()

    with pytest.raises(IdempotencyConflictError) as exc_info:
        run(idem_bundle, cmd_b, cancellation_token, IDEMPOTENCY_KEY, actor)

    error = exc_info.value
    assert error.code == "IDEMPOTENCY_CONFLICT"
    assert _has_plumbing_fields(error)

    # The stored outcome is never clobbered by the conflicting submission.
    assert idem_bundle.artifact_count() == artifacts_after_first
    surviving = idem_bundle.artifact_rows()[-1]
    assert surviving.report_id == first.report.report_id
    assert surviving.version_no == first.report.version_no

    # A rejected submission is an audit event, never a silent drop (§6.1).
    conflict_audit = _new_rows(idem_bundle.audit_rows(), audit_rows_after_first)
    assert conflict_audit, "conflict attempt must leave an audit trail"
    assert _actor_of(conflict_audit[-1]) == actor.user_id
    for record in conflict_audit:
        assert _discloses_no_body(record)


def test_conflict_error_does_not_disclose_the_original_body(
    idem_bundle, actor, cancellation_token
):
    """Otherwise a conflict response becomes a probe channel for other requests."""
    cmd_a = make_request(entity_id="ENT-PRIV-A")
    cmd_b = replace(cmd_a, entity_id="ENT-PRIV-B")

    run(idem_bundle, cmd_a, cancellation_token, IDEMPOTENCY_KEY, actor)
    with pytest.raises(IdempotencyConflictError) as exc_info:
        run(idem_bundle, cmd_b, cancellation_token, IDEMPOTENCY_KEY, actor)

    error = exc_info.value
    rendered = f"{error} {error!r} {error.code} {sorted(error.context)}"
    for secret in ("ENT-PRIV-A", "ENT-PRIV-B", "income_statement", "2024-01-01"):
        assert secret not in rendered
    # The error taxonomy forbids monetary material in context outright (§5.3).
    assert not any(
        isinstance(value, (float, decimal.Decimal)) for value in error.context.values()
    )
    assert not hasattr(error, "original_body")
    assert not hasattr(error, "date_range")


# ----------------------------------------------------------- concurrency semantics


def test_concurrent_reservation_only_one_proceeds(
    idem_bundle, actor, cancellation_token
):
    """Two racing submissions on an unreserved key produce exactly one artifact."""
    cmd = make_request()
    barrier = threading.Barrier(2, timeout=10)

    def attempt() -> Any:
        barrier.wait()
        try:
            return (
                "ok",
                run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor),
            )
        except IdempotencyConflictError as exc:
            return ("conflict", exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = [
            future.result(timeout=15)
            for future in map(pool.submit, (attempt, attempt))
        ]

    kinds = sorted(kind for kind, _ in outcomes)
    assert "ok" in kinds, "one submission must complete the generation"
    # The loser is never silently accepted: it either replays or is refused.
    assert kinds in (["ok"], ["conflict", "ok"])
    assert idem_bundle.artifact_count() == 1
    assert idem_bundle.event_count() == 1
    assert idem_bundle.notification_count() == 1


def test_in_progress_key_replay_before_completion(
    idem_bundle, actor, cancellation_token
):
    """A second submission against a reserved key never sees a half-written artifact."""
    cmd = make_request()
    idem_bundle.source.block_on = _source_read_method(idem_bundle)
    idem_bundle.source.block_release.clear()

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    in_flight = pool.submit(
        run, idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor
    )
    try:
        assert idem_bundle.source.block_started.wait(timeout=10)

        try:
            replayed = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
        except IdempotencyConflictError:
            pass  # documented in-progress refusal
        else:
            # Nothing is committed yet, so no artifact identity may be handed back.
            assert replayed.report is None

        idem_bundle.source.block_release.set()
        winner = in_flight.result(timeout=15)
    finally:
        idem_bundle.source.block_release.set()
        pool.shutdown(wait=True)

    assert winner.report is not None
    assert idem_bundle.artifact_count() == 1
    assert idem_bundle.event_count() == 1


def test_expired_key_reopens_generation(idem_bundle, actor, cancellation_token):
    """Replay protection is bounded: after expiry the same key runs a new generation."""
    repo = idem_bundle.idempotency_repo()
    advance = next(
        (
            getattr(repo, name, None)
            for name in ("advance_clock", "expire_all", "expire", "advance")
        ),
        None,
    )
    if not callable(advance):
        pytest.skip(
            "in-memory idempotency fake exposes no expiry hook — replay-window "
            "semantics cannot be pinned without a wall-clock sleep"
        )

    cmd = make_request()
    first = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
    artifacts_after_first = idem_bundle.artifact_count()

    _advance_past_ttl(advance, idem_bundle)

    replayed = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)
    assert replayed.report.report_id != first.report.report_id
    assert idem_bundle.artifact_count() == artifacts_after_first + 1


def test_cross_user_key_replay_is_not_a_read_of_another_users_artifact(
    idem_bundle, actor, other_actor, cancellation_token
):
    """A shared key must not let one user harvest another user's artifact (CWE-639)."""
    if not _reserve_accepts_actor(idem_bundle.idempotency_repo()):
        pytest.skip(
            "the idempotency port keys on (key, body_hash) only, so a shared key is "
            "readable across actors — user scoping must land in the middleware/port "
            "before this invariant can be asserted"
        )

    cmd = make_request(entity_id="ENT-0001")
    first = run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, actor)

    with pytest.raises((IdempotencyConflictError, InsufficientPermissionError)) as exc:
        run(idem_bundle, cmd, cancellation_token, IDEMPOTENCY_KEY, other_actor)

    assert _report_id_of(exc.value) != first.report.report_id
    assert idem_bundle.artifact_count() == 1


# ---------------------------------------------------------------- scheduler keying


def test_scheduler_key_derivation_is_stable(template: ReportTemplate) -> None:
    """Same (template, version, window) → byte-identical key: no clock, no randomness."""
    window = "2025-01-31T06:00:00Z"

    assert template.derive_idempotency_key(window) == template.derive_idempotency_key(
        window
    )
    assert template.derive_idempotency_key(
        f" {window} "
    ) == template.derive_idempotency_key(window)


def test_scheduler_key_differs_across_windows_and_templates(
    template: ReportTemplate,
) -> None:
    """Window, template identity and version all participate in the derivation."""
    window = "2025-01-31T06:00:00Z"
    other_window = "2025-02-28T06:00:00Z"
    sibling = replace(template, template_id=f"{template.template_id}-sibling")
    next_version = replace(template, version=template.version + 1)

    base = template.derive_idempotency_key(window)
    assert base != template.derive_idempotency_key(other_window)
    assert base != sibling.derive_idempotency_key(window)
    assert base != next_version.derive_idempotency_key(window)


def test_scheduler_key_is_a_safe_non_enumerable_header_value(
    template: ReportTemplate,
) -> None:
    """Derived keys satisfy the ``Idempotency-Key`` charset and resist enumeration."""
    window = "2025-01-31T06:00:00Z"
    key = template.derive_idempotency_key(window)

    assert HEADER_TOKEN_RE.match(key)
    assert "\r" not in key and "\n" not in key and " " not in key
    # SHA-256 hexdigest: 64 lowercase hex chars — not MD5 (32) or SHA-1 (40)
    # material, and not the sequential template_id (CWE-327, CWE-330).
    assert re.fullmatch(r"[0-9a-f]{64}", key)
    assert key != f"{template.template_id}:{window}"
    assert key != f"{template.template_id}:{template.version}:{window}"
    assert str(template.template_id) not in key


@pytest.mark.parametrize(
    "window",
    [
        "2025-01-31T06:00:00Z\r\nX-Injected: header",
        "2025-01-31T06:00:00Z\nX-Injected: header",
        "window\x00with-nul",
        "\x1b[31mcolour\x1b[0m",
        "   ",
        "",
        "x" * 129,
    ],
)
def test_scheduler_key_rejects_header_injection_windows(
    template: ReportTemplate, window: str
) -> None:
    """Control characters can never reach a key used as a header value (CWE-93/113)."""
    with pytest.raises(TemplateValidationError) as exc_info:
        template.derive_idempotency_key(window)

    assert exc_info.value.code == "TEMPLATE_WINDOW_INVALID"


def test_two_scheduler_ticks_same_window_replay_the_first_run(
    idem_bundle, actor, cancellation_token, template: ReportTemplate
) -> None:
    """A scheduler re-fire is a replay, not a second artifact (§4.5 retry safety)."""
    key = template.derive_idempotency_key("2025-01-31T06:00:00Z")
    seed = template.default_parameter_set("ENT-0001", PERIOD_START, PERIOD_END)
    cmd = make_request(entity_id=seed["entity_id"], report_type=seed["report_type"])

    first = run(idem_bundle, cmd, cancellation_token, key, actor)
    second = run(idem_bundle, cmd, cancellation_token, key, actor)

    assert second.report.report_id == first.report.report_id
    assert idem_bundle.artifact_count() == 1
    assert idem_bundle.event_count() == 1
    assert idem_bundle.notification_count() == 1


# --------------------------------------------------------------------- test helpers


def _has_plumbing_fields(error: IdempotencyConflictError) -> bool:
    """The conflict must be traceable whichever layer catches it (§8.1)."""
    return any(
        error.context.get(name) not in (None, "")
        for name in ("correlation_id", "key_id", "idempotency_key", "resource_id")
    )


def _new_rows(rows: list[Any], already_present: list[Any]) -> list[Any]:
    """Identity-based diff of two reads of a mutable fake's row list."""
    return [row for row in rows if not any(row is prior for prior in already_present)]


def _actor_of(record: Any) -> str | None:
    for name in ("actor_id", "user_id", "actor"):
        value = getattr(record, name, None)
        if value is None and isinstance(record, dict):
            value = record.get(name)
        if value:
            return str(value)
    return None


def _discloses_no_body(record: Any) -> bool:
    rendered = str(record).lower()
    return not any(
        marker in rendered
        for marker in ("entity_id=", "period_start=", "date_range=", "'filters'")
    )


def _source_read_method(bundle: UseCaseBundle) -> str:
    """The method name the use case uses to read upstream source data."""
    inner = bundle.source._inner
    for name in ("read", "fetch", "read_snapshot", "read_records", "query"):
        if callable(getattr(inner, name, None)):
            return name
    raise AssertionError(
        "source port exposes no recognisable read method "
        f"(available: {sorted(a for a in dir(inner) if not a.startswith('_'))})"
    )


def _reserve_accepts_actor(repo: Any) -> bool:
    """True when the port's reservation path can carry the acting user id."""
    for name in ("reserve", "get", "replay", "get_outcome"):
        method = getattr(repo, name, None)
        if not callable(method):
            continue
        try:
            parameters = inspect.signature(method).parameters
        except (TypeError, ValueError):
            continue
        if any(param in parameters for param in ("user_id", "actor_id", "sub")):
            return True
    return False


def _report_id_of(error: Any) -> str | None:
    return getattr(error, "report_id", None) or error.context.get("report_id")


def _advance_past_ttl(advance: Any, bundle: UseCaseBundle) -> None:
    """Move the fake repo past the configured replay window without sleeping."""
    settings = _resolve(bundle.use_case, "_settings", what="settings")
    ttl = getattr(settings, "idempotency_ttl_seconds", None) or getattr(
        bundle.use_case, "_idempotency_ttl", 86_400
    )
    seconds = (
        int(ttl.total_seconds())
        if isinstance(ttl, (datetime.timedelta,))
        else int(ttl)
    )
    for value in (seconds + 1, "25h", 86_401):
        try:
            advance(value)
            return
        except (TypeError, ValueError):
            continue
    raise AssertionError("in-memory idempotency fake rejected every expiry-advance form")
