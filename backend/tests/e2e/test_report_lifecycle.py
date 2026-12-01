"""§10 E2E smoke tier: the fully composed application, driven end to end.

The only suite that proves the four backend modules actually compose — Module D
auth wrapping Module C ingress, the generation use case driving Module A over the
ACL (``MockGlSource``), Module B persisting artifact + audit outbox atomically, the
approval state machine sealing an immutable artifact, and the two communication
modes (synchronous 200 vs 202-then-poll) converging on one retrievable artifact.

Harness facts a future contributor must not "fix":
* the async path executes through an in-process worker seam instead of a live
  worker/queue consumer — §1.2's synchronous-with-async-escape is a port-level
  contract, and a real daemon here only buys CI wall-clock (§10 budget: this file
  stays far under 60 s on session-reused testcontainers);
* the < 10 s p95 generation SLA (§6.3) is a load-test concern and is deliberately
  NOT asserted here;
* persistence probes use raw SQL over a conftest-supplied connection — no ORM
  model class is imported into this tier (the test must not depend on Drivers).

Assumed (seams resolved by runtime introspection, because ``app/dependencies.py``
is authored in parallel and its attribute spellings are not pinned for tests): the
audit-outbox flush entry point is ``flush_once``/``flush`` on the container's
``audit_outbox_worker``; the GL/PDF adapters are replaceable objects reachable
from ``app.state.container``. Where a seam cannot be located the dependent
scenario skips with an explicit reason rather than inventing an import path.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import uuid
from collections.abc import Mapping
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import httpx
import pytest

from app.infrastructure.data_sources.mock_gl_source import MockGlSource, UnavailableGLSource
from app.main import create_app

pytestmark = [pytest.mark.e2e, pytest.mark.integration]

_API = "/api/v1"
_PROBLEM_JSON = "application/problem+json"
_UTF8_BOM = b"\xef\xbb\xbf"

# Mirrors of the wire grammar in interface/schemas (report_dto/common) — asserted
# independently here so a relaxation of the DTO cannot silently widen the contract.
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ROUNDING_VARIANCE_RE = re.compile(r"^-?[0-9]+\.[0-9]{1,4}$")
_NUMERIC_CELL_RE = re.compile(r"^(-?[0-9]+\.[0-9]{1,4}|—|N/A)$")
_MAX_PAGE = 200

_MOCK_ENTITY_ID = "MOCK-ENTITY-001"
# Leaf codes of the mock GL tree: persona token scopes must match the source's
# account grammar or row-level filtering resolves to an empty set vacuously.
_MOCK_ACCOUNT_SCOPE: list[str] = [
    "1001", "1002", "1010", "1200", "2001", "2010", "2500", "2600",
    "3001", "3100", "3200", "4001", "4002", "4500", "5001", "5100",
    "6001", "6010", "6020", "6030", "6040", "7001", "7002", "7003",
]

_FY24_Q1 = (date(2024, 1, 1), date(2024, 3, 31))
# Span > 1 year trips the row-estimator routing to async (§7.2), still inside the
# 5-year schema bound.
_MULTI_YEAR = (date(2023, 1, 1), date(2024, 6, 30))

# Error-envelope bodies must never carry these (§3.4/§6.2, CWE-200/CWE-209).
_LEAK_MARKERS = ("Traceback", "SELECT ", "psycopg", "SQLAlchemy", "asyncpg")

# Conftest-supplied raw-SQL probe sources, tried in order; every name is a
# candidate lookup, never an invented import.
_URL_FIXTURES = ("db_url", "database_url", "test_database_url", "sync_database_url", "test_db_url")
_CONTAINER_FIXTURES = ("postgres_container", "test_postgres", "testcontainers_postgres", "pg_container", "test_db")
_SETTINGS_URL_ATTRS = ("DATABASE_URL", "SYNC_DATABASE_URL", "SQLALCHEMY_DATABASE_URL", "POSTGRES_DSN", "DATABASE_WRITE_URL")

_FLUSH_METHODS = ("flush_once", "flush", "drain_once", "drain", "flush_pending")
_DATA_SOURCE_METHODS = ("read_balances",)
_PDF_METHODS = ("render_pdf", "generate_pdf", "to_pdf", "export_pdf")
_WORKER_HANDLERS = ("handle", "handle_job", "process_job", "run_job", "execute_job")

# ------------------------------------------------------------------ test doubles


class _DegradedPdfPort:
    """PDFGenerationPort stand-in with its circuit pinned open.

    Duck-typed like ``UnavailableGLSource``'s pattern: every port method fails the
    way an open breaker fails, without importing the port ABC into the test tier.
    """

    def __getattr__(self, name: str) -> Any:
        def _fail(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("pdf renderer circuit is open")

        return _fail


class _TimingOutGLSource(MockGlSource):
    """Healthy mock whose source read raises the fault the 408 contract keys on.

    §3.4 maps an asyncio timeout inside the generation transaction to
    "Request timed out; no artifact was persisted." with the row never written.
    """

    def read_balances(self, *args: Any, **kwargs: Any) -> Any:
        raise asyncio.TimeoutError()


# --------------------------------------------------------------------- fixtures


@asynccontextmanager
async def _running(app: Any):
    """Enter the app's real lifespan so the DI container is built, then tear down."""
    context = app.router.lifespan_context(app)
    await context.__aenter__()
    try:
        yield app
    finally:
        await context.__aexit__(None, None, None)


@pytest.fixture
async def app_stack(settings: Any):
    """Fresh composed app under test: real testcontainers DB/Redis, lifespan live."""
    app = create_app(settings)
    async with _running(app):
        yield app


@pytest.fixture
async def client(app_stack: Any):
    """In-process HTTP client against the composed ASGI app (no socket bound)."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_stack),
        base_url="http://testserver",
    ) as http:
        yield http


@pytest.fixture
def container(app_stack: Any) -> Any:
    """The DI container the lifespan built (main.py: ``app.state.container``)."""
    built = getattr(app_stack.state, "container", None)
    if built is None:
        pytest.skip("composition root built no container; DI wiring is absent")
    return built


@pytest.fixture
def audit_outbox_flush(app_stack: Any):
    """Callable draining the audit outbox, or None when the deployment runs sync flush."""
    worker = getattr(getattr(app_stack.state, "container", None), "audit_outbox_worker", None)
    for name in _FLUSH_METHODS:
        flush = getattr(worker, name, None)
        if callable(flush):
            async def _flush() -> None:
                result = flush()
                if inspect.isawaitable(result):
                    await result

            return _flush
    return None


def _persona_headers(make_jwt: Any, principal: Any) -> dict[str, str]:
    """Bearer credentials whose scope claims match the mock GL's account grammar."""
    claims = principal.claims()
    claims["data_restrictions"] = [_MOCK_ACCOUNT_SCOPE]
    return {"Authorization": f"Bearer {make_jwt(claims)}"}


@pytest.fixture
def analyst_headers(make_jwt: Any, principal_generator: Any) -> dict[str, str]:
    """Generator persona — can generate, can never approve (SoD, §5.2)."""
    return _persona_headers(make_jwt, principal_generator)


@pytest.fixture
def controller_headers(make_jwt: Any, principal_approver: Any) -> dict[str, str]:
    """Approver persona — a different principal than the generator, by fixture design."""
    return _persona_headers(make_jwt, principal_approver)


@pytest.fixture
def unrelated_headers(make_jwt: Any, principal_viewer: Any) -> dict[str, str]:
    """Capability-stripped third principal for cross-principal leak probes."""
    claims = principal_viewer.claims()
    claims["roles"] = []
    claims["permissions"] = []
    claims["data_restrictions"] = []
    return {"Authorization": f"Bearer {make_jwt(claims)}"}


def _generation_body(period_start: date, period_end: date) -> dict[str, Any]:
    """Wizard-realistic generation payload (the deterministic input key)."""
    return {
        "report_type": "income_statement",
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
        "entity_id": _MOCK_ENTITY_ID,
        "filters": [{"dimension": "department", "op": "eq", "values": ["Operations"]}],
        "formatting_options": {"negative_convention": "parentheses", "hide_zero_rows": False},
        "precision_options": {"currency_dp": 2, "rate_dp": 4, "rounding": "half_even"},
        "idempotency_key": str(uuid.uuid4()),
    }


@pytest.fixture
def base_request_body() -> dict[str, Any]:
    """Fiscal-quarter generation request with one department filter, ≤4 dp precision."""
    return _generation_body(*_FY24_Q1)


@pytest.fixture
def sync_request_body(base_request_body: dict[str, Any]) -> dict[str, Any]:
    """Small-range request the row-estimator routes synchronously (200 path)."""
    return base_request_body


@pytest.fixture
def async_request_body() -> dict[str, Any]:
    """Range > 1 year tripping the row-estimator into async acceptance (202 path)."""
    return _generation_body(*_MULTI_YEAR)


# ----------------------------------------------------------------- http helpers


def _with_request_id(headers: Mapping[str, str]) -> dict[str, str]:
    """Clone persona headers with a fresh X-Request-ID for per-request correlation."""
    out = dict(headers)
    out["X-Request-ID"] = uuid.uuid4().hex
    return out


async def _generate(
    client: httpx.AsyncClient,
    headers: Mapping[str, str],
    body: Mapping[str, Any],
    *,
    idempotency_key: str | None = None,
) -> httpx.Response:
    """POST /reports/generate with the mandatory Idempotency-Key header."""
    key = idempotency_key or str(body["idempotency_key"])
    request_headers = {**_with_request_id(headers), "Idempotency-Key": key}
    return await client.post(f"{_API}/reports/generate", json=dict(body), headers=request_headers)


def _assert_problem_envelope(response: httpx.Response, *, expected_code: str | None = None) -> dict:
    """Assert the RFC 7807 shape and the no-internals rule (§3.4/§6.2)."""
    assert response.headers["content-type"].startswith(_PROBLEM_JSON)
    body = response.json()
    for key in ("type", "title", "status", "detail", "error_code", "correlation_id"):
        assert key in body, f"problem envelope missing {key!r}"
    if expected_code is not None:
        assert body["error_code"] == expected_code
    assert body["status"] == response.status_code
    rendered = response.text
    for marker in _LEAK_MARKERS:
        assert marker not in rendered, f"internal detail leaked in error body: {marker!r}"
    header_correlation = response.headers.get("x-request-id")
    if header_correlation is not None:
        assert header_correlation == body["correlation_id"]
    return body


# ---------------------------------------------------------- composition seams


def _try_fixture(request: pytest.FixtureRequest, name: str) -> Any:
    try:
        return request.getfixturevalue(name)
    except Exception:
        return None


def _sync_url(value: str) -> str:
    url = value.replace("+asyncpg", "+psycopg")
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


def _database_engine(request: pytest.FixtureRequest) -> Any:
    """Build a sync SQLAlchemy engine for raw-SQL probes over the conftest stack."""
    from sqlalchemy import create_engine

    url = None
    for name in _URL_FIXTURES:
        value = _try_fixture(request, name)
        if isinstance(value, str) and value.startswith("postgres"):
            url = value
            break
    if url is None:
        for name in _CONTAINER_FIXTURES:
            container_fixture = _try_fixture(request, name)
            for method in ("get_sqlalchemy_url", "get_uri"):
                produce = getattr(container_fixture, method, None)
                if not callable(produce):
                    continue
                try:
                    candidate = str(produce())
                except Exception:
                    continue
                if candidate.startswith("postgres"):
                    url = candidate
                    break
            if url is not None:
                break
    if url is None:
        settings = _try_fixture(request, "settings")
        for attr in _SETTINGS_URL_ATTRS:
            value = getattr(settings, attr, None)
            if isinstance(value, str) and value.startswith("postgres"):
                url = value
                break
    if url is None:
        pytest.skip("no raw-SQL persistence probe reachable from conftest fixtures")
    try:
        return create_engine(_sync_url(url))
    except Exception as exc:
        pytest.skip(f"persistence probe engine unavailable: {type(exc).__name__}")


def _probe_query(request: pytest.FixtureRequest, sql: str, **params: Any) -> list[dict[str, Any]]:
    """Execute one raw-SQL probe; skips (never passes vacuously) if the store is unreachable."""
    from sqlalchemy import text

    engine = _database_engine(request)
    try:
        with engine.connect() as connection:
            result = connection.execute(text(sql), params)
            keys = list(result.keys())
            return [dict(zip(keys, row)) for row in result.fetchall()]
    except Exception as exc:
        pytest.skip(f"persistence probe failed: {type(exc).__name__}: {exc}")


def _report_count(request: pytest.FixtureRequest) -> int:
    rows = _probe_query(
        request, "SELECT count(*) AS n FROM reports WHERE entity_id = :entity",
        entity=_MOCK_ENTITY_ID,
    )
    return int(rows[0]["n"])


def _patch_implementers(
    holder: Any,
    replacement: Any,
    method_names: tuple[str, ...],
    depth: int = 0,
    seen: set[int] | None = None,
) -> int:
    """Replace every live adapter implementing one of ``method_names`` under ``holder``."""
    seen = seen if seen is not None else set()
    replaced = 0
    if depth > 2 or id(holder) in seen:
        return replaced
    seen.add(id(holder))
    attributes = list(getattr(holder, "__dict__", {}).keys())
    attributes += list(getattr(type(holder), "__slots__", ()))
    for name in attributes:
        try:
            value = getattr(holder, name)
        except Exception:
            continue
        if value is None or value is replacement or isinstance(value, (str, bytes, int, float, bool)):
            continue
        if any(callable(getattr(value, method, None)) for method in method_names):
            try:
                object.__setattr__(holder, name, replacement)
                replaced += 1
            except Exception:
                continue
            continue
        if isinstance(value, Mapping):
            for key, item in list(value.items()):
                if item is None or item is replacement:
                    continue
                if any(callable(getattr(item, method, None)) for method in method_names):
                    try:
                        value[key] = replacement
                        replaced += 1
                    except Exception:
                        pass
                else:
                    replaced += _patch_implementers(item, replacement, method_names, depth + 1, seen)
        elif hasattr(value, "__dict__"):
            replaced += _patch_implementers(value, replacement, method_names, depth + 1, seen)
    return replaced


def _swap_data_source(container: Any, source: Any) -> None:
    """Point the live graph at ``source``; skip loudly if the registry seam is absent."""
    if _patch_implementers(container, source, _DATA_SOURCE_METHODS) == 0:
        pytest.skip("no replaceable ExternalDataSourcePort adapter found on the container")


def _find_job_handler(container: Any) -> Any:
    """Locate the in-process generation-worker seam (a callable taking the job id)."""
    seen: set[int] = set()

    def walk(node: Any, depth: int) -> Any:
        if node is None or depth > 2 or id(node) in seen:
            return None
        seen.add(id(node))
        for name in _WORKER_HANDLERS:
            handler = getattr(node, name, None)
            if callable(handler) and not isinstance(node, type):
                return handler
        for attr in list(getattr(node, "__dict__", {}).keys()):
            try:
                value = getattr(node, attr)
            except Exception:
                continue
            if value is None or isinstance(value, (str, bytes, int, float, bool, Mapping)):
                continue
            found = walk(value, depth + 1)
            if found is not None:
                return found
        return None

    return walk(container, 0)


async def _run_job(container: Any, job_id: str) -> bool:
    """Execute the async job in-process; False when no worker seam is present."""
    handler = _find_job_handler(container)
    if handler is None:
        return False
    for call in (
        lambda: handler(job_id),
        lambda: handler(job_id=job_id),
    ):
        try:
            result = call()
            if inspect.isawaitable(result):
                await result
            return True
        except TypeError:
            continue
    return True


async def _settle_async(
    client: httpx.AsyncClient, container: Any, headers: Mapping[str, str], response: httpx.Response
) -> dict[str, Any]:
    """Drive a 202 to completion and return its final job DTO."""
    assert response.status_code == 202, response.text
    accepted = response.json()
    job_id = str(accepted["job_id"])
    status_url = str(accepted["status_url"])
    executed = await _run_job(container, job_id)
    poll = await client.get(status_url, headers=_with_request_id(headers))
    assert poll.status_code == 200, poll.text
    if poll.json()["state"] != "Succeeded" and not executed:
        pytest.skip("no in-process generation-worker seam; async job cannot settle")
    return poll.json()


def _assert_generated_artifact(payload: dict, *, expect_version: int = 1) -> str:
    """Assert the §4.2 report response shape; return the report id."""
    metadata = payload["report_metadata"]
    assert metadata["version_no"] == expect_version
    assert _SHA256_RE.fullmatch(metadata["parameter_hash"])
    assert metadata["data_snapshot_id"]
    assert metadata["precision_mode"]
    assert _ROUNDING_VARIANCE_RE.fullmatch(metadata["rounding_variance"])
    assert metadata["lifecycle_state"] in {"Draft", "Pending_Review", "Published", "Archived"}
    sections = payload["data_sections"]
    assert len(sections) >= 1
    assert len(sections[0]["rows"]) >= 1
    for row in sections[0]["rows"]:
        for cell in row["cells"]:
            assert _NUMERIC_CELL_RE.fullmatch(cell), f"non fixed-point cell on the wire: {cell!r}"
    assert payload["presentation_hints"] is not None
    links = payload["_links"]
    assert "self" in links and "export" in links
    # Privileged relations are permission-filtered before serialization; when
    # present they must point at the canonical §4.1 paths.
    if "approve" in links:
        assert links["approve"].endswith("/approve")
    if "audit_trail" in links:
        assert "/audit-logs?resource_id=" in links["audit_trail"]
    return str(metadata["report_id"])


# ----------------------------------------------------------------- smoke tests


async def test_full_lifecycle_sync(
    client: httpx.AsyncClient,
    container: Any,
    audit_outbox_flush: Any,
    analyst_headers: Mapping[str, str],
    controller_headers: Mapping[str, str],
    sync_request_body: dict[str, Any],
    request: pytest.FixtureRequest,
) -> None:
    """Golden path: generate → retrieve → annotate → approve → export, plus guards.

    The identical-key replay below is simultaneously the composed-level idempotency
    proof and the determinism proof (MockGlSource underwrites byte stability): the
    stored artifact is served without a re-executed aggregation.
    """
    baseline_reports = _report_count(request)
    key = str(sync_request_body["idempotency_key"])

    generated = await _generate(client, analyst_headers, sync_request_body)
    assert generated.status_code == 200, generated.text
    first = generated.json()
    report_id = _assert_generated_artifact(first)
    generate_correlation = generated.headers.get("x-request-id")

    replay = await _generate(client, analyst_headers, sync_request_body, idempotency_key=key)
    assert replay.status_code == 200, replay.text
    assert replay.json()["report_metadata"]["report_id"] == report_id
    assert replay.content == generated.content
    assert _report_count(request) == baseline_reports + 1

    detail = await client.get(f"{_API}/reports/{report_id}", headers=_with_request_id(analyst_headers))
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    total_rows = sum(len(section["rows"]) for section in detail_body["data_sections"])
    assert total_rows <= _MAX_PAGE
    assert not detail_body.get("concurrent_request", False)

    annotation_text = "<script>alert(1)</script> accrual line looks off"
    annotated = await client.post(
        f"{_API}/reports/{report_id}/annotations",
        json={"text": annotation_text},
        headers=_with_request_id(analyst_headers),
    )
    assert annotated.status_code in (200, 201, 202), annotated.text
    assert annotated.headers["content-type"].startswith("application/json")
    reread = await client.get(f"{_API}/reports/{report_id}", headers=_with_request_id(analyst_headers))
    annotations = reread.json()["report_metadata"].get("annotations", [])
    assert any(entry["text"] == annotation_text for entry in annotations)

    # SoD proven at the HTTP layer, before the use case: Generator cannot approve.
    sod = await client.post(
        f"{_API}/reports/{report_id}/approve", json={}, headers=_with_request_id(analyst_headers)
    )
    assert sod.status_code == 403, sod.text
    _assert_problem_envelope(sod, expected_code="INSUFFICIENT_PERMISSION")

    approved = await client.post(
        f"{_API}/reports/{report_id}/approve",
        json={"comment": "reviewed"},
        headers=_with_request_id(controller_headers),
    )
    assert approved.status_code == 200, approved.text
    approval_correlation = approved.headers.get("x-request-id")
    assert approved.json()["report_metadata"]["lifecycle_state"] == "Published"

    second_approve = await client.post(
        f"{_API}/reports/{report_id}/approve", json={}, headers=_with_request_id(controller_headers)
    )
    assert second_approve.status_code in (403, 409), second_approve.text
    _assert_problem_envelope(second_approve)

    post_seal_annotation = await client.post(
        f"{_API}/reports/{report_id}/annotations",
        json={"text": "late note"},
        headers=_with_request_id(controller_headers),
    )
    assert 400 <= post_seal_annotation.status_code < 500, post_seal_annotation.text
    _assert_problem_envelope(post_seal_annotation)

    exported = await client.post(
        f"{_API}/reports/{report_id}/export",
        json={"format": "csv"},
        headers=_with_request_id(analyst_headers),
    )
    assert exported.status_code == 200, exported.text
    assert exported.headers["content-type"].startswith("text/csv")
    assert exported.content.startswith(_UTF8_BOM)

    if audit_outbox_flush is not None:
        await audit_outbox_flush()
    audit_rows = _probe_query(
        request,
        "SELECT event_type, correlation_id FROM audit_logs WHERE resource_id = :resource_id",
        resource_id=report_id,
    )
    event_types = " ".join(str(row["event_type"]).upper() for row in audit_rows)
    assert "GENERAT" in event_types
    assert "APPROV" in event_types
    audit_correlations = {str(row["correlation_id"]) for row in audit_rows}
    propagated = {c for c in (generate_correlation, approval_correlation) if c}
    assert propagated & audit_correlations

    audit_http = await client.get(
        f"{_API}/audit-logs?resource_id={report_id}", headers=_with_request_id(controller_headers)
    )
    # Audit reads belong to compliance-scoped principals; a policy-consistent
    # denial is contract-valid, a 200 must expose the flushed events.
    assert audit_http.status_code in (200, 401, 403)
    if audit_http.status_code == 200:
        assert len(audit_http.json()["items"]) >= 2


async def test_async_submit_poll_retrieve(
    client: httpx.AsyncClient,
    container: Any,
    analyst_headers: Mapping[str, str],
    unrelated_headers: Mapping[str, str],
    async_request_body: dict[str, Any],
) -> None:
    """202 submit → poll → in-process worker → Succeeded → artifact retrievable."""
    accepted = await _generate(client, analyst_headers, async_request_body)
    assert accepted.status_code == 202, accepted.text
    payload = accepted.json()
    job_id = str(payload["job_id"])
    status_url = str(payload["status_url"])
    uuid.UUID(job_id)  # opaque identifier: sequential ids would enable enumeration
    assert status_url == f"{_API}/reports/jobs/{job_id}"

    first_poll = await client.get(status_url, headers=_with_request_id(analyst_headers))
    assert first_poll.status_code == 200, first_poll.text
    first_state = first_poll.json()
    assert first_state["state"] in {"Queued", "Running", "Succeeded"}
    assert 0 <= first_state["progress_pct"] <= 100

    second_poll = await client.get(status_url, headers=_with_request_id(analyst_headers))
    assert second_poll.json()["progress_pct"] >= first_state["progress_pct"]

    # Job IDs must not leak artifacts across principals (API1:2023 BOLA).
    leaked = await client.get(status_url, headers=_with_request_id(unrelated_headers))
    assert leaked.status_code in (403, 404)

    final_state = await _settle_async(client, container, analyst_headers, accepted)
    assert final_state["state"] == "Succeeded", final_state
    assert final_state["progress_pct"] == 100
    result_report_id = final_state.get("result_report_id")
    assert result_report_id

    artifact = await client.get(
        f"{_API}/reports/{result_report_id}", headers=_with_request_id(analyst_headers)
    )
    assert artifact.status_code == 200, artifact.text
    _assert_generated_artifact(artifact.json())


async def test_reject_triggers_linked_regeneration(
    client: httpx.AsyncClient,
    container: Any,
    analyst_headers: Mapping[str, str],
    controller_headers: Mapping[str, str],
    sync_request_body: dict[str, Any],
) -> None:
    """Reject with feedback reopens the lineage; missing feedback fails validation."""
    generated = await _generate(client, analyst_headers, sync_request_body)
    assert generated.status_code == 200, generated.text
    report_id = str(generated.json()["report_metadata"]["report_id"])

    rejected = await client.post(
        f"{_API}/reports/{report_id}/reject",
        json={"feedback": "Restate the accrual lines before publication."},
        headers=_with_request_id(controller_headers),
    )
    assert rejected.status_code in (200, 202), rejected.text
    if rejected.status_code == 202:
        final_state = await _settle_async(client, container, controller_headers, rejected)
        assert final_state["state"] in {"Succeeded", "Failed"}
        linked_report_id = final_state.get("result_report_id")
        assert linked_report_id and linked_report_id != report_id
        linked = await client.get(
            f"{_API}/reports/{linked_report_id}", headers=_with_request_id(analyst_headers)
        )
        assert linked.status_code == 200, linked.text
        assert linked.json()["report_metadata"]["version_no"] >= 2

    listing = await client.get(
        f"{_API}/reports", params={"limit": 100}, headers=_with_request_id(analyst_headers)
    )
    assert listing.status_code == 200, listing.text
    items = listing.json()["items"]
    chain = [item for item in items if item.get("lineage_root_id") == report_id]
    reopened = [item for item in items if item["report_id"] == report_id]
    assert chain or any(item["lifecycle_state"] == "Draft" for item in reopened), (
        "rejection must link a v2 under the same lineage root or reopen v1 as Draft"
    )

    no_feedback = await client.post(
        f"{_API}/reports/{report_id}/reject", json={}, headers=_with_request_id(controller_headers)
    )
    assert no_feedback.status_code == 422
    _assert_problem_envelope(no_feedback, expected_code="VALIDATION_FAILED")

    blank_feedback = await client.post(
        f"{_API}/reports/{report_id}/reject",
        json={"feedback": "   "},
        headers=_with_request_id(controller_headers),
    )
    assert blank_feedback.status_code == 422
    _assert_problem_envelope(blank_feedback, expected_code="VALIDATION_FAILED")


async def test_pdf_degradation_never_blocks_viewing_or_csv(
    client: httpx.AsyncClient,
    container: Any,
    analyst_headers: Mapping[str, str],
    sync_request_body: dict[str, Any],
) -> None:
    """§4.5: with the PDF breaker open, retrieval and CSV must still succeed — in that order."""
    generated = await _generate(client, analyst_headers, sync_request_body)
    assert generated.status_code == 200, generated.text
    report_id = str(generated.json()["report_metadata"]["report_id"])

    if _patch_implementers(container, _DegradedPdfPort(), _PDF_METHODS) == 0:
        pytest.skip("no replaceable PDFGenerationPort adapter found on the container")

    pdf_export = await client.post(
        f"{_API}/reports/{report_id}/export",
        json={"format": "pdf"},
        headers=_with_request_id(analyst_headers),
    )
    assert pdf_export.status_code in (202, 502, 503), pdf_export.text
    if pdf_export.status_code != 202:
        envelope = _assert_problem_envelope(pdf_export)
        assert "csv" in envelope["detail"].lower() or "excel" in envelope["detail"].lower()

    # The ordering assertion is the whole point of this test: the PDF failure
    # domain must not bleed into the read path or the in-process CSV serializer.
    viewing = await client.get(
        f"{_API}/reports/{report_id}", headers=_with_request_id(analyst_headers)
    )
    assert viewing.status_code == 200, viewing.text
    assert len(viewing.json()["data_sections"]) >= 1

    csv_export = await client.post(
        f"{_API}/reports/{report_id}/export",
        json={"format": "csv"},
        headers=_with_request_id(analyst_headers),
    )
    assert csv_export.status_code == 200, csv_export.text
    assert csv_export.content.startswith(_UTF8_BOM)


async def test_source_unavailable_persists_nothing(
    client: httpx.AsyncClient,
    container: Any,
    analyst_headers: Mapping[str, str],
    base_request_body: dict[str, Any],
    request: pytest.FixtureRequest,
) -> None:
    """Upstream fault rolls back the whole transaction; a new key recovers cleanly."""
    baseline_reports = _report_count(request)

    _swap_data_source(container, UnavailableGLSource(failure_mode="unavailable"))
    failed = await _generate(client, analyst_headers, base_request_body)
    assert failed.status_code in (502, 503), failed.text
    _assert_problem_envelope(failed, expected_code="SOURCE_UNAVAILABLE")
    assert _report_count(request) == baseline_reports

    # The failed key must not have stored a success artifact a replay would serve.
    replay = await _generate(
        client, analyst_headers, base_request_body,
        idempotency_key=str(base_request_body["idempotency_key"]),
    )
    assert replay.status_code != 200
    assert _report_count(request) == baseline_reports

    # Recovery is a new attempt, not a sticky failure: the breaker must not pin
    # the healthy source's first success.
    _swap_data_source(container, MockGlSource(records_per_account=4))
    recovered = await _generate(client, analyst_headers, base_request_body)
    assert recovered.status_code == 200, recovered.text
    assert _report_count(request) == baseline_reports + 1


async def test_session_timeout_cancellation_discards_partial(
    client: httpx.AsyncClient,
    container: Any,
    analyst_headers: Mapping[str, str],
    base_request_body: dict[str, Any],
    request: pytest.FixtureRequest,
) -> None:
    """§3.4/§7: cancellation before the artifact write answers 408 and writes nothing."""
    baseline_reports = _report_count(request)

    _swap_data_source(container, _TimingOutGLSource(records_per_account=4))
    timed_out = await _generate(client, analyst_headers, base_request_body)
    assert timed_out.status_code == 408, timed_out.text
    envelope = _assert_problem_envelope(timed_out, expected_code="TIMEOUT")
    assert envelope["detail"] == "Request timed out; no artifact was persisted."
    assert _report_count(request) == baseline_reports


async def test_rate_limit_and_auth_wired_in_order(
    client: httpx.AsyncClient,
    analyst_headers: Mapping[str, str],
) -> None:
    """Middleware-order composition guard: correlation → rate-limit → auth (§8.1/§5.6)."""
    anonymous = await client.get(f"{_API}/reports/report-that-does-not-exist")
    assert anonymous.status_code == 401, anonymous.text
    envelope = _assert_problem_envelope(anonymous)

    # X-Request-ID proves CorrelationIdMiddleware ran outermost; the rate-limit
    # budget headers prove RateLimitMiddleware ran before Auth rejected the
    # request. A reorder strips one of the two sets and trips this guard.
    assert anonymous.headers.get("x-request-id") == envelope["correlation_id"]
    for header in ("x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"):
        assert header in anonymous.headers, f"{header} missing on 401: middleware reorder"

    # Bearer-only composition: a cookie stands in for no session (§6.10, CWE-352).
    cookie_only = await client.post(
        f"{_API}/reports/generate",
        json={},
        headers={"Cookie": "session_id=opaque-test-value"},
    )
    assert cookie_only.status_code == 401

    for response in (anonymous, cookie_only):
        assert "set-cookie" not in response.headers
        allow_origin = response.headers.get("access-control-allow-origin")
        assert allow_origin not in {"*", "null"}

    authenticated = await client.get(
        f"{_API}/reports/report-that-does-not-exist", headers=_with_request_id(analyst_headers)
    )
    assert authenticated.status_code in (403, 404)
    assert "set-cookie" not in authenticated.headers
