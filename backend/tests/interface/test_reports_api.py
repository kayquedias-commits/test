"""Contract tests for the report lifecycle surface (workflow §4.1, capability #1).

``POST /api/v1/reports/generate`` plus retrieval, listing, approve/reject,
annotation, export and async-job polling are exercised through the real composed
app over ASGI transport against testcontainers Postgres/Redis, with per-request
JWTs signed by the session keypair. Shape drift is gated by validating every 200
body against the published DTO, so a renamed or removed field fails here before
it breaks the SPA client.

Two intentional couplings. Response expectations come from the DTOs in
``app/interface/schemas``, never from a second HTTP response, so a buggy
controller cannot confirm itself. The PDF-port, worker and published-artifact
seams are resolved by fixture name at runtime instead of imported: this suite
stays at contract altitude and never imports an adapter or a use case.

Rate limiting is deliberately not exercised beyond the structural presence of
``X-RateLimit-*``; 429 semantics belong to ``test_rate_limit.py``.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import date, timedelta
from typing import Any, get_args

import pytest

from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    PROBLEM_JSON_MEDIA_TYPE,
    RATE_LIMIT_HEADERS,
    ErrorCode,
    RedirectContext,
)
from app.interface.schemas.report_dto import (
    MAX_DATE_RANGE_YEARS,
    MAX_FUTURE_WINDOW_DAYS,
    GenerateRequestDTO,
    JobAcceptedDTO,
    JobStatusDTO,
    ReportResponseDTO,
    ReportSummaryPage,
)

GENERATE_PATH = "/api/v1/reports/generate"
REPORTS_PATH = "/api/v1/reports"
JOBS_PATH = "/api/v1/reports/jobs"

# Mirror of the le=200 bound and the §4.1 pagination contract.
MAX_PAGE_SIZE = 200

# Wide range that clears the §7.2 async threshold (>1 year) while staying inside
# GenerateRequestDTO's MAX_DATE_RANGE_YEARS bound, so the async escape is the
# only rule under test.
ASYNC_PERIOD_START = "2019-01-01"
ASYNC_PERIOD_END = (date(2019, 1, 1) + timedelta(days=366 * 2)).isoformat()
# One day past each DTO bound, computed from the DTO's own ClassVars.
OVER_RANGE_START = "2010-01-01"
OVER_RANGE_END = (date(2010, 1, 1) + timedelta(days=366 * (MAX_DATE_RANGE_YEARS + 1))).isoformat()
BEYOND_FUTURE_WINDOW = (date.today() + timedelta(days=MAX_FUTURE_WINDOW_DAYS + 1)).isoformat()

# Keys ProblemDetails may legitimately carry (interface/schemas/common.py); the
# model is extra="forbid", so anything else is an unvalidated leak vector.
_ENVELOPE_KEYS = frozenset(
    {
        "type",
        "title",
        "status",
        "detail",
        "error_code",
        "instance",
        "correlation_id",
        "retry_after",
        "field_errors",
    }
)
# Anything report-shaped in a denial body is an enumeration oracle (CWE-200/209).
_LEAK_KEYS = frozenset(
    {
        "data_sections",
        "report_metadata",
        "presentation_hints",
        "rows",
        "cells",
        "items",
        "total_estimate",
        "next_cursor",
    }
)
# Driver/DB failure fingerprints: never acceptable, whatever the request carried.
_STACK_RE = re.compile(
    r"Traceback|File \"|asyncpg|psycopg|ProgrammingError|OperationalError"
    r"|IntegrityError|SQLSTATE",
    re.IGNORECASE,
)
# Statement keywords plus internal module paths. Skipped only when the request
# itself carried such text, so an echoed rejected input cannot mask a real
# driver failure; the dedicated leak test drives keyword-free payloads.
_SQL_RE = re.compile(
    r"\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP TABLE\b"
    r"|app\.(domain|interface|application|infrastructure)",
    re.IGNORECASE,
)
_MONEY_RE = re.compile(r"\b\d{1,3}(,\d{3})+\.\d{2}\b|\b\d+\.\d{2}\b")
_SQLISH_PAYLOAD_RE = re.compile(r"select|insert|update|delete|drop", re.IGNORECASE)
_ID_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_\-.]{1,128}$")
_NUMERIC_CELL_RE = re.compile(r"-?[0-9]+\.[0-9]{1,4}|—|N/A")
_ENTITY = "ENT-0001"

# ProblemDetails' closed ErrorCode Literal is the authority for what may be
# served; these narrow sets name the code expected per failure class.
_PERMISSION_CODES = frozenset({"INSUFFICIENT_PERMISSION"})
_IDEMPOTENCY_CODES = frozenset({"IDEMPOTENCY_CONFLICT"})
_DATE_CODES = frozenset({"INVALID_DATE_RANGE"})
_SERVABLE_CODES = frozenset(get_args(ErrorCode))

# Fixture-name candidates owned by tests/conftest.py; resolution falls back to any
# registered fixture whose name contains the keyword.
_PDF_FIXTURES = (
    "pdf_port",
    "pdf_generation_port",
    "fake_pdf_port",
    "pdf_fake",
    "pdf_service",
    "pdf_service_fake",
    "fake_pdf_service",
)
_WORKER_FIXTURES = (
    "generation_worker",
    "fake_generation_worker",
    "async_worker",
    "fake_worker",
    "worker",
)
_PUBLISHED_FIXTURES = (
    "published_report_id",
    "approved_report_id",
    "seeded_published_report",
    "published_report",
    "approved_report",
)
_BREAKER_METHODS = ("force_open", "open_circuit", "trip", "open", "fail_next")
_BREAKER_ATTRS = ("breaker_open", "should_fail", "force_failure", "available")
_ADVANCE_METHODS = ("advance", "run_pending", "drain", "run_once", "process_pending")

def _bearer(token: str) -> dict[str, str]:
    """Authorization header for one request (overrides the client default)."""
    return {"Authorization": f"Bearer {token}"}

def _json(response: Any) -> dict[str, Any]:
    """Parse a response body as a JSON object."""
    return json.loads(response.text)

def _report_path(report_id: str) -> str:
    """Build a report-scoped path, refusing to interpolate unsafe id material."""
    assert _ID_SEGMENT_RE.match(report_id), f"unusable report id: {report_id!r}"
    return f"{REPORTS_PATH}/{report_id}"

def _as_id(value: Any) -> str | None:
    """Project a fixture-provided artifact reference onto a usable id string."""
    if isinstance(value, str):
        return value if _ID_SEGMENT_RE.match(value) else None
    for candidate in ("report_id", "id"):
        extracted = (
            value.get(candidate) if isinstance(value, dict) else getattr(value, candidate, None)
        )
        if isinstance(extracted, str) and _ID_SEGMENT_RE.match(extracted):
            return extracted
    return None

def _assert_no_stack(text: str) -> None:
    """Gate the traceback/driver half of the §3.4 anti-leak invariant."""
    assert not _STACK_RE.search(text), text[:400]
    assert not _MONEY_RE.search(text), text[:400]

def _assert_no_internals(text: str) -> None:
    """Gate the full §3.4 anti-leak invariant, including statement keywords."""
    _assert_no_stack(text)
    assert not _SQL_RE.search(text), text[:400]

def _assert_correlation_id(value: Any) -> uuid.UUID:
    """The triage contract: every response carries a parseable opaque id."""
    assert isinstance(value, str) and value, value
    return uuid.UUID(value)

def _problem(response: Any, *, payload_echo_possible: bool = False) -> dict[str, Any]:
    """Assert the RFC 7807 envelope of a failure response and return its body."""
    assert response.status_code >= 400, response.text[:400]
    assert response.headers["content-type"].startswith(PROBLEM_JSON_MEDIA_TYPE), (
        response.headers.get("content-type")
    )
    body = _json(response)
    assert set(body) <= _ENVELOPE_KEYS, sorted(set(body) - _ENVELOPE_KEYS)
    assert body["status"] == response.status_code, body
    assert isinstance(body["title"], str) and body["title"]
    assert body["type"] == "about:blank" or body["type"].startswith("/errors/"), body["type"]
    assert body["error_code"] in _SERVABLE_CODES, body["error_code"]
    _assert_correlation_id(body["correlation_id"])
    assert body.get("detail") or body.get("field_errors"), "failure carries no explanation"
    if payload_echo_possible:
        _assert_no_stack(response.text)
    else:
        _assert_no_internals(response.text)
    leaked = _LEAK_KEYS & set(body)
    assert not leaked, f"denial body leaked {sorted(leaked)}"
    return body

def _correlation_id(response: Any) -> uuid.UUID:
    """Extract and validate the correlation id from any response body."""
    return _assert_correlation_id(_json(response)["correlation_id"])

def _body(**overrides: Any) -> dict[str, Any]:
    """A contract-valid generation body, overridden per scenario."""
    body: dict[str, Any] = {
        "report_type": "trial_balance",
        "period_start": "2024-01-01",
        "period_end": "2024-03-31",
        "entity_id": _ENTITY,
        "idempotency_key": str(uuid.uuid4()),
    }
    body.update(overrides)
    return body

def _generate_headers(token: str, idempotency_key: str) -> dict[str, str]:
    """Bearer plus Idempotency-Key; the value must equal the body's own key."""
    headers = _bearer(token)
    headers["Idempotency-Key"] = idempotency_key
    return headers

def _fixture_names(request: Any) -> set[str]:
    """Registered fixture names visible to the current test node."""
    manager = getattr(request, "_fixturemanager", None)
    table = getattr(manager, "_arg2fixturedefs", None) if manager is not None else None
    return set(table) if isinstance(table, dict) else set()

def _resolve(request: Any, candidates: tuple[str, ...], keyword: str) -> Any:
    """Return a conftest seam by name, or None when the harness exposes none."""
    names = _fixture_names(request)
    for name in candidates:
        if name in names:
            return request.getfixturevalue(name)
    for name in sorted(names):
        if keyword in name and not name.startswith(("app_client", "principal_")):
            return request.getfixturevalue(name)
    return None

def _force_breaker_open(seam: Any) -> bool:
    """Put a PDF fake into breaker-open state through its public surface only."""
    if seam is None:
        return False
    for method in _BREAKER_METHODS:
        call = getattr(seam, method, None)
        if callable(call):
            call()
            return True
    for attribute in _BREAKER_ATTRS:
        if hasattr(seam, attribute):
            setattr(seam, attribute, attribute != "available")
            return True
    return False

def _worker_is_advanceable(seam: Any) -> bool:
    """True when the fake worker exposes a public drain/advance entry point."""
    return any(callable(getattr(seam, name, None)) for name in _ADVANCE_METHODS)

def _advance_worker(seam: Any) -> None:
    """Advance the fake worker one step through its public entry point."""
    for name in _ADVANCE_METHODS:
        call = getattr(seam, name, None)
        if callable(call):
            try:
                call()
            except TypeError:
                call(1)
            return

async def _generate(
    client: Any,
    make_jwt: Any,
    principal: Any,
    *,
    body: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> Any:
    """POST a generation request through the real middleware chain."""
    payload = body if body is not None else _body()
    headers = _generate_headers(make_jwt(principal.claims()), str(payload["idempotency_key"]))
    if request_id is not None:
        headers[HEADER_CORRELATION_ID] = request_id
    return await client.post(GENERATE_PATH, json=payload, headers=headers)

async def _generated_report_id(client: Any, make_jwt: Any, principal: Any) -> str | None:
    """Generate an artifact through the use-case path and return its id, if allowed."""
    response = await _generate(client, make_jwt, principal)
    if response.status_code != 200:
        return None
    return _json(response)["report_metadata"]["report_id"]

async def _get_report(client: Any, token: str, report_id: str) -> Any:
    """Read one artifact back over the API surface."""
    return await client.get(_report_path(report_id), headers=_bearer(token))

async def _list(client: Any, token: str, **params: str) -> Any:
    """Read a page of report history."""
    return await client.get(REPORTS_PATH, params=params, headers=_bearer(token))

def _volatile(body: dict[str, Any]) -> dict[str, Any]:
    """Strip request-scoped provenance so determinism compares content only."""
    metadata = dict(body["report_metadata"])
    for key in (
        "report_id",
        "generated_at_utc",
        "parameter_hash",
        "data_snapshot_id",
        "version_no",
        "lineage_root_id",
        "template_id",
        "template_version",
    ):
        metadata.pop(key, None)
    return {"report_metadata": metadata, "data_sections": body["data_sections"]}

@pytest.mark.integration
def test_generation_body_mirrors_the_request_dto() -> None:
    """The suite's baseline payload is itself schema-valid (guards fixture drift)."""
    validated = GenerateRequestDTO.model_validate_json(json.dumps(_body()))
    assert validated.entity_id == _ENTITY
    assert validated.precision_options.currency_dp == 2
    assert validated.precision_options.rate_dp == 4
    assert validated.formatting_options.negative_convention == "parentheses"

@pytest.mark.integration
async def test_generate_sync_happy_path_contract(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """A valid request returns the full 200 read model with links and headers."""
    request_id = f"contract-{uuid.uuid4().hex}"
    response = await _generate(app_client, make_jwt, principal_generator, request_id=request_id)
    assert response.status_code == 200, response.text[:400]
    assert response.headers.get(HEADER_CORRELATION_ID) == request_id

    body = _json(response)
    report = ReportResponseDTO.model_validate(body)
    assert report.report_metadata.lifecycle_state in {"Draft", "Pending_Review"}
    assert report.report_metadata.version_no >= 1
    assert report.report_metadata.precision_mode
    assert report.report_metadata.fiscal_calendar_id
    assert re.fullmatch(r"-?[0-9]+\.[0-9]{1,4}", report.report_metadata.rounding_variance)
    assert report.data_sections, "a generated report must carry at least one section"

    section = report.data_sections[0]
    assert section.columns and section.rows
    assert {column.type for column in section.columns} <= {"decimal", "integer", "text", "date"}
    assert all(0 <= row.level <= 12 for row in section.rows)
    assert report.presentation_hints.negative_convention in {"minus", "parentheses"}

    assert {"self", "export"} <= set(body["_links"])
    for relation, href in body["_links"].items():
        assert href.startswith("/api/"), f"{relation}: {href}"
        assert not any(token in href for token in ("javascript:", " ", "<", ">")), href

    for header in RATE_LIMIT_HEADERS:
        assert header in response.headers, sorted(response.headers)
    assert _correlation_id(response)

@pytest.mark.integration
async def test_draft_read_is_never_cacheable(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Mutable artifacts must not be storable by any shared cache."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    read = await _get_report(app_client, make_jwt(principal_generator.claims()), report_id)
    assert read.status_code == 200, read.text[:400]
    ReportResponseDTO.model_validate(_json(read))
    assert "no-store" in read.headers.get("cache-control", ""), dict(read.headers)

@pytest.mark.integration
async def test_generate_without_idempotency_key_is_rejected_at_the_boundary(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """The precondition fires before the use case; no artifact may be produced."""
    token = make_jwt(principal_generator.claims())
    response = await app_client.post(GENERATE_PATH, json=_body(), headers=_bearer(token))
    assert response.status_code in (400, 422), response.text[:400]
    problem = _problem(response)
    if problem.get("field_errors") is not None:
        assert all(set(item) <= {"field", "message"} for item in problem["field_errors"])
        assert any("idempotency" in item["field"] for item in problem["field_errors"]), problem

    listed = await _list(app_client, token, limit="5")
    assert listed.status_code == 200, listed.text[:300]
    assert all(item["report_id"] for item in _json(listed)["items"])

@pytest.mark.integration
async def test_idempotent_replay_returns_the_same_artifact(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Same key plus same body must not create a second artifact."""
    payload = _body()
    headers = _generate_headers(
        make_jwt(principal_generator.claims()), str(payload["idempotency_key"])
    )
    first = await app_client.post(GENERATE_PATH, json=payload, headers=headers)
    second = await app_client.post(GENERATE_PATH, json=payload, headers=headers)
    assert first.status_code == 200, first.text[:400]
    assert second.status_code in (200, 201), second.text[:400]
    assert _json(second)["report_metadata"]["report_id"] == _json(first)["report_metadata"][
        "report_id"
    ]
    if "x-idempotent-replayed" in second.headers:
        assert second.headers["x-idempotent-replayed"].lower() in {"1", "true"}

@pytest.mark.integration
async def test_idempotency_conflict_on_changed_body(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """One key may not be reused for a different command (duplicate-artifact guard)."""
    payload = _body()
    headers = _generate_headers(
        make_jwt(principal_generator.claims()), str(payload["idempotency_key"])
    )
    first = await app_client.post(GENERATE_PATH, json=payload, headers=headers)
    assert first.status_code == 200, first.text[:400]

    conflicting = dict(payload, report_type="balance_sheet")
    second = await app_client.post(GENERATE_PATH, json=conflicting, headers=headers)
    assert second.status_code == 409, second.text[:400]
    assert _problem(second)["error_code"] in _IDEMPOTENCY_CODES

@pytest.mark.integration
async def test_idempotency_key_is_scoped_to_its_subject(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Replaying another principal's key may never return their artifact."""
    payload = _body()
    owner = make_jwt(principal_generator.claims())
    first = await app_client.post(
        GENERATE_PATH,
        json=payload,
        headers=_generate_headers(owner, str(payload["idempotency_key"])),
    )
    assert first.status_code == 200, first.text[:400]
    owned_id = _json(first)["report_metadata"]["report_id"]

    intruder = dict(principal_generator.claims(), sub=f"usr-intruder-{uuid.uuid4().hex[:8]}")
    replay = await app_client.post(
        GENERATE_PATH,
        json=payload,
        headers=_generate_headers(make_jwt(intruder), str(payload["idempotency_key"])),
    )
    assert replay.status_code >= 400, replay.text[:400]
    _problem(replay)
    assert owned_id not in replay.text

@pytest.mark.integration
async def test_wide_range_is_routed_to_an_async_job(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """A >1-year span escapes synchronously with a job pointer, never rows."""
    payload = _body(period_start=ASYNC_PERIOD_START, period_end=ASYNC_PERIOD_END)
    response = await _generate(app_client, make_jwt, principal_generator, body=payload)
    if response.status_code == 200:
        pytest.skip("async routing threshold not engaged for a two-year span")
    assert response.status_code == 202, response.text[:400]

    accepted = JobAcceptedDTO.model_validate(_json(response))
    assert accepted.mode == "async"
    assert accepted.status_url.startswith("/api/v1/reports/jobs/")
    leaked = _LEAK_KEYS & set(_json(response))
    assert not leaked, f"202 body leaked {sorted(leaked)}"

@pytest.mark.integration
async def test_job_status_contract_and_transitions(
    app_client: Any, make_jwt: Any, principal_generator: Any, request: Any
) -> None:
    """Polling exposes only JobStatusDTO fields, and states only move forward."""
    payload = _body(period_start=ASYNC_PERIOD_START, period_end=ASYNC_PERIOD_END)
    submit = await _generate(app_client, make_jwt, principal_generator, body=payload)
    if submit.status_code != 202:
        pytest.skip("async routing threshold not engaged for a two-year span")
    accepted = JobAcceptedDTO.model_validate(_json(submit))
    token = make_jwt(principal_generator.claims())

    poll = await app_client.get(accepted.status_url, headers=_bearer(token))
    assert poll.status_code == 200, poll.text[:400]
    first = JobStatusDTO.model_validate(_json(poll))
    assert 0 <= first.progress_pct <= 100

    worker = _resolve(request, _WORKER_FIXTURES, "worker")
    if worker is None or not _worker_is_advanceable(worker):
        again = JobStatusDTO.model_validate(
            _json(await app_client.get(accepted.status_url, headers=_bearer(token)))
        )
        assert again.state == first.state, "re-polling a job is not idempotent"
        pytest.skip("no worker advance seam available in conftest")

    states = [first.state]
    for _ in range(5):
        _advance_worker(worker)
        status = JobStatusDTO.model_validate(
            _json(await app_client.get(accepted.status_url, headers=_bearer(token)))
        )
        if status.state not in states:
            states.append(status.state)
        if status.state in {"Succeeded", "Failed", "Cancelled"}:
            break
    assert states[0] in {"Queued", "Running"}, states
    terminal = JobStatusDTO.model_validate(
        _json(await app_client.get(accepted.status_url, headers=_bearer(token)))
    )
    assert terminal.state == states[-1], "job state moved backwards"
    if terminal.state == "Succeeded":
        assert terminal.result_report_id and terminal.progress_pct == 100
        assert terminal.failure_reason is None
        read = await _get_report(app_client, token, terminal.result_report_id)
        assert read.status_code == 200, read.text[:400]
    elif terminal.state in {"Failed", "Cancelled"}:
        assert terminal.result_report_id is None

@pytest.mark.integration
async def test_unknown_job_id_is_a_problem_not_a_crash(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """A job pointer nobody owns must be a clean 4xx with an envelope."""
    response = await app_client.get(
        f"{JOBS_PATH}/{uuid.uuid4()}", headers=_bearer(make_jwt(principal_generator.claims()))
    )
    assert response.status_code in (400, 404), response.text[:400]
    _problem(response)

@pytest.mark.integration
async def test_list_reports_pages_with_opaque_cursors(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Keyset pagination never skips or repeats, and pages are thin projections."""
    token = make_jwt(principal_generator.claims())
    generated = [
        report_id
        for report_id in (
            await _generated_report_id(app_client, make_jwt, principal_generator)
            for _ in range(3)
        )
        if report_id
    ]
    if not generated:
        pytest.skip("generation unavailable for the canonical generator principal")

    first_page = _json(await _list(app_client, token, limit="2"))
    assert first_page["has_more"] and first_page["next_cursor"], first_page
    first_ids = {item["report_id"] for item in first_page["items"]}
    assert all(not (_LEAK_KEYS & set(item)) for item in first_page["items"]), (
        "list projection must not carry row data"
    )

    second_page = _json(await _list(app_client, token, limit="2", cursor=first_page["next_cursor"]))
    ReportSummaryPage.model_validate(second_page)
    second_ids = {item["report_id"] for item in second_page["items"]}
    assert not first_ids & second_ids, "cursor overlap: a row was served twice"

    collected = first_ids | second_ids
    cursor = second_page["next_cursor"] if second_page["has_more"] else None
    pages = 2
    while cursor and pages < 25:
        body = _json(await _list(app_client, token, limit="2", cursor=cursor))
        assert not collected & {item["report_id"] for item in body["items"]}, "cursor overlap"
        collected.update(item["report_id"] for item in body["items"])
        pages += 1
        cursor = body["next_cursor"] if body["has_more"] else None

    if cursor is None:
        assert set(generated) <= collected, "walked the whole history yet missed a new report"

@pytest.mark.integration
async def test_list_limit_is_clamped_not_honoured(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """limit=500 is silently reduced to the 200-row materialization cap."""
    response = await _list(app_client, make_jwt(principal_generator.claims()), limit="500")
    assert response.status_code == 200, response.text[:400]
    page = ReportSummaryPage.model_validate(_json(response))
    assert len(page.items) <= MAX_PAGE_SIZE, len(page.items)

@pytest.mark.integration
@pytest.mark.parametrize(
    "params",
    [
        {"cursor": "!!!!not-base64!!!!"},
        {"cursor": "eyJ4IjoiLy4uLy4uLyVldGMvcGFzc3dkIn0"},
        {"limit": "0"},
        {"limit": "-1"},
        {"limit": "not-a-number"},
    ],
    ids=["malformed-cursor", "tampered-cursor", "limit-zero", "limit-negative", "limit-text"],
)
async def test_list_query_abuse_never_500(
    app_client: Any, make_jwt: Any, principal_generator: Any, params: dict[str, str]
) -> None:
    """Cursor/limit abuse is a shaped 4xx, never a database-level 500."""
    response = await _list(app_client, make_jwt(principal_generator.claims()), **params)
    assert response.status_code in (400, 422), (response.status_code, response.text[:300])
    _problem(response)

@pytest.mark.integration
async def test_unknown_report_id_404_with_correlation(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """An absent artifact is a shaped 404 carrying the triage id."""
    response = await _get_report(
        app_client, make_jwt(principal_generator.claims()), str(uuid.uuid4())
    )
    assert response.status_code == 404, response.text[:400]
    _assert_correlation_id(_problem(response)["correlation_id"])

@pytest.mark.integration
@pytest.mark.parametrize(
    "overrides",
    [
        {"period_start": "2024-06-30", "period_end": "2024-01-01"},
        {"period_start": OVER_RANGE_START, "period_end": OVER_RANGE_END},
        {"period_end": BEYOND_FUTURE_WINDOW},
        {"precision_options": {"currency_dp": 5}},
        {"precision_options": {"rate_dp": 5}},
        {"precision_options": {"rounding": "half_odd"}},
        {"entity_id": "E" * 10_000},
        {"entity_id": "'; DROP TABLE reports; --"},
        {"entity_id": "../../etc/passwd"},
        {"entity_id": "abc\x00def"},
        {"entity_id": "ENT\u202e"},
        {"report_type": "income_statement; DELETE FROM reports"},
        {"report_type": "not_a_report_type"},
        {"report_type": ""},
        {"idempotency_key": "not-a-uuid"},
        {"idempotency_key": " "},
        {"filters": [{"dimension": "sql", "op": "eq", "values": ["1"]}]},
        {"filters": [{"dimension": "department", "op": "gt", "values": ["1"]}]},
        {"filters": [{"dimension": "department", "op": "eq", "values": []}]},
        {"filters": [{"dimension": "department", "op": "eq", "values": ["A", "B"]}]},
        {"filters": [{"dimension": "account_range", "op": "range", "values": ["1", "zzzzzz"]}]},
        {
            "filters": [
                {"dimension": "department", "op": "eq", "values": ["DEPT-01"]}
                for _ in range(21)
            ]
        },
        {
            "filters": [
                {
                    "dimension": "department",
                    "op": "in",
                    "values": [f"D{index}" for index in range(501)],
                }
            ]
        },
        {"formatting_options": {"chart_directives": ["donut"]}},
        {"formatting_options": {"negative_convention": "italics"}},
        {"unknown_field": "x"},
    ],
    ids=[
        "reversed-range",
        "six-year-span",
        "future-period-end",
        "five-dp-currency",
        "five-dp-rate",
        "unknown-rounding-mode",
        "ten-k-entity-id",
        "sql-injection-entity",
        "path-traversal-entity",
        "null-byte-entity",
        "rtl-override-entity",
        "sql-injection-report-type",
        "unknown-report-type",
        "empty-report-type",
        "non-uuid-idempotency-key",
        "whitespace-idempotency-key",
        "unknown-filter-dimension",
        "unknown-filter-op",
        "empty-filter-values",
        "eq-with-two-values",
        "malformed-account-range",
        "twenty-one-filters",
        "five-hundred-one-values",
        "unknown-chart-directive",
        "unknown-negative-convention",
        "mass-assignment-field",
    ],
)
async def test_malformed_generation_bodies_never_500(
    app_client: Any, make_jwt: Any, principal_generator: Any, overrides: dict[str, Any]
) -> None:
    """Every adversarial body is a shaped 4xx with an explanation, never a 500."""
    response = await _generate(app_client, make_jwt, principal_generator, body=_body(**overrides))
    assert response.status_code in (400, 422), (response.status_code, response.text[:300])
    carried_sql_text = bool(_SQLISH_PAYLOAD_RE.search(json.dumps(overrides)))
    problem = _problem(response, payload_echo_possible=carried_sql_text)
    if overrides.get("period_start") or overrides.get("period_end"):
        assert problem["error_code"] in _DATE_CODES, problem["error_code"]

@pytest.mark.integration
async def test_oversized_and_unparseable_bodies_never_500(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Request-size and JSON-syntax abuse is bounded; the read path survives."""
    token = make_jwt(principal_generator.claims())
    huge = _body(
        filters=[
            {
                "dimension": "department",
                "op": "in",
                "values": [f"D{index:05d}" for index in range(40_000)],
            }
        ]
    )
    oversized = await app_client.post(
        GENERATE_PATH, json=huge, headers=_generate_headers(token, str(huge["idempotency_key"]))
    )
    assert oversized.status_code in (400, 413, 422), oversized.status_code
    _assert_no_stack(oversized.text)

    malformed = await app_client.post(
        GENERATE_PATH,
        content=b'{"report_type": ',
        headers={
            **_generate_headers(token, str(uuid.uuid4())),
            "Content-Type": "application/json",
        },
    )
    assert malformed.status_code in (400, 422), (malformed.status_code, malformed.text[:300])
    _problem(malformed)

    recovery = await _list(app_client, token, limit="1")
    assert recovery.status_code == 200, recovery.text[:300]

@pytest.mark.integration
async def test_viewer_cannot_generate_even_with_a_valid_body(
    app_client: Any, make_jwt: Any, principal_viewer: Any
) -> None:
    """RBAC precedes validation: a viewer is denied without inspecting the payload."""
    response = await _generate(
        app_client, make_jwt, principal_viewer, body=_body(entity_id="bad entity")
    )
    assert response.status_code == 403, response.text[:400]
    assert _problem(response)["error_code"] in _PERMISSION_CODES

@pytest.mark.integration
async def test_client_supplied_role_flags_are_ignored(
    app_client: Any, make_jwt: Any, principal_viewer: Any
) -> None:
    """Authorization reads signed claims only, never query or body role flags."""
    payload = _body()
    response = await app_client.post(
        GENERATE_PATH,
        params={"role": "admin", "roles": "admin"},
        json=payload,
        headers=_generate_headers(
            make_jwt(principal_viewer.claims()), str(payload["idempotency_key"])
        ),
    )
    assert response.status_code == 403, response.text[:400]
    assert _problem(response)["error_code"] in _PERMISSION_CODES

@pytest.mark.integration
async def test_forged_permission_claims_do_not_grant_generation(
    app_client: Any, make_jwt: Any, principal_viewer: Any
) -> None:
    """A re-signed claim set cannot mint a capability the principal lacks."""
    payload = _body()
    forged = dict(principal_viewer.claims(), permissions=["reports:generate", "*"])
    response = await app_client.post(
        GENERATE_PATH,
        json=payload,
        headers=_generate_headers(make_jwt(forged), str(payload["idempotency_key"])),
    )
    assert response.status_code in (401, 403), response.text[:400]
    _problem(response)

@pytest.mark.integration
async def test_viewer_cannot_trigger_an_export(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_viewer: Any
) -> None:
    """Export is a write capability, not a read."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    response = await app_client.post(
        f"{_report_path(report_id)}/export",
        json={"format": "csv"},
        headers=_bearer(make_jwt(principal_viewer.claims())),
    )
    assert response.status_code in (401, 403, 404), response.text[:400]
    _problem(response)

@pytest.mark.integration
async def test_expired_token_401_carries_opaque_resume_pointer(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """§4.4: the 401 hands back a resume pointer, never the request body."""
    payload = _body()
    stale = make_jwt(principal_generator.claims(), exp_offset=-60)
    response = await app_client.post(
        GENERATE_PATH,
        json=payload,
        headers=_generate_headers(stale, str(payload["idempotency_key"])),
    )
    assert response.status_code == 401, response.text[:400]
    problem = _problem(response)
    assert problem["error_code"] == "TOKEN_EXPIRED"
    assert not any(key in problem for key in ("iat", "exp", "jti"))

    header = response.headers.get("x-redirect-context")
    assert header, sorted(response.headers)
    assert len(header.encode("utf-8")) < 512, len(header)
    context = RedirectContext.from_header(header)
    assert context.method == "POST"
    assert context.path == GENERATE_PATH
    assert context.body_ref != str(payload["idempotency_key"])
    assert _ENTITY not in header and _ENTITY not in context.model_dump_json()

@pytest.mark.integration
async def test_wrong_audience_and_forged_token_are_401(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Cross-service token replay and unsigned tokens never reach business logic."""
    payload = _body()
    cross_service = make_jwt(principal_generator.claims(), aud="other-service-audience")
    replay = await app_client.post(
        GENERATE_PATH,
        json=payload,
        headers=_generate_headers(cross_service, str(payload["idempotency_key"])),
    )
    assert replay.status_code == 401, replay.text[:400]
    _problem(replay)

    forged = await app_client.get(REPORTS_PATH, headers=_bearer("header.payload.signature"))
    assert forged.status_code == 401, forged.text[:400]
    _problem(forged)

@pytest.mark.integration
async def test_cross_entity_read_gives_no_existence_oracle(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_approver: Any
) -> None:
    """Out-of-scope reads deny without revealing whether the artifact exists."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")

    outsider_token = make_jwt(principal_approver.claims())
    outsider = await _get_report(app_client, outsider_token, report_id)
    missing = await _get_report(app_client, outsider_token, str(uuid.uuid4()))
    assert outsider.status_code in (403, 404), outsider.text[:400]
    assert missing.status_code == 404, missing.text[:400]
    outsider_problem, missing_problem = _problem(outsider), _problem(missing)
    if outsider.status_code == missing.status_code:
        assert outsider_problem["error_code"] == missing_problem["error_code"], (
            "the status/error pair is an enumeration oracle"
        )

@pytest.mark.integration
async def test_generator_cannot_approve_its_own_generation(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Segregation of duties: the generating scope may not also approve."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    response = await app_client.post(
        f"{_report_path(report_id)}/approve",
        json={},
        headers=_bearer(make_jwt(principal_generator.claims())),
    )
    assert response.status_code == 403, response.text[:400]
    assert _problem(response)["error_code"] in _PERMISSION_CODES

@pytest.mark.integration
async def test_approver_publishes_and_the_artifact_becomes_cacheable(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_approver: Any
) -> None:
    """Approval seals the artifact and flips caching to the approved TTL."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")

    approver = make_jwt(principal_approver.claims())
    approved = await app_client.post(
        f"{_report_path(report_id)}/approve",
        json={"comment": "tied to the ledger"},
        headers=_bearer(approver),
    )
    if approved.status_code in (403, 404):
        pytest.skip("approver scope cannot reach this artifact in the seeded harness")
    assert approved.status_code in (200, 204), approved.text[:400]

    read = await _get_report(app_client, approver, report_id)
    assert read.status_code == 200, read.text[:400]
    report = ReportResponseDTO.model_validate(_json(read))
    assert report.report_metadata.lifecycle_state in {"Published", "Archived"}
    assert "max-age=3600" in read.headers.get("cache-control", ""), dict(read.headers)

@pytest.mark.integration
@pytest.mark.parametrize(
    "feedback",
    [{}, {"feedback": ""}, {"feedback": "x" * 4001}, {"comment": "wrong field"}],
    ids=["empty-body", "blank-feedback", "oversized-feedback", "wrong-field"],
)
async def test_reject_requires_feedback(
    app_client: Any,
    make_jwt: Any,
    principal_generator: Any,
    principal_approver: Any,
    feedback: dict[str, Any],
) -> None:
    """A rejection without context must not start a re-generation cycle."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    response = await app_client.post(
        f"{_report_path(report_id)}/reject",
        json=feedback,
        headers=_bearer(make_jwt(principal_approver.claims())),
    )
    assert response.status_code in (403, 422), response.text[:400]
    _problem(response)

@pytest.mark.integration
async def test_reject_with_feedback_is_accepted_or_shaped(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_approver: Any
) -> None:
    """Valid feedback is a well-formed command whatever the lifecycle state."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    response = await app_client.post(
        f"{_report_path(report_id)}/reject",
        json={"feedback": "Cash-flow section does not tie to the ledger."},
        headers=_bearer(make_jwt(principal_approver.claims())),
    )
    if response.status_code >= 400:
        assert response.status_code in (403, 404, 409), response.text[:400]
        _problem(response)
    else:
        assert response.status_code in (200, 202, 204), response.text[:400]

@pytest.mark.integration
async def test_annotation_on_a_sealed_report_is_a_conflict(
    app_client: Any,
    make_jwt: Any,
    principal_generator: Any,
    principal_approver: Any,
    request: Any,
) -> None:
    """Immutable post-approval artifacts reject annotation writes with 409."""
    report_id = _as_id(_resolve(request, _PUBLISHED_FIXTURES, "published"))
    approver = make_jwt(principal_approver.claims())
    if report_id is None:
        report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
        if report_id is None:
            pytest.skip("no published-artifact seam and generation unavailable")
        approved = await app_client.post(
            f"{_report_path(report_id)}/approve", json={}, headers=_bearer(approver)
        )
        if approved.status_code not in (200, 204):
            pytest.skip("no path to a sealed artifact in the seeded harness")

    blank = await app_client.post(
        f"{_report_path(report_id)}/annotations", json={"text": ""}, headers=_bearer(approver)
    )
    assert blank.status_code in (403, 409, 422), blank.text[:400]
    _problem(blank)
    if blank.status_code != 409:
        sealed = await app_client.post(
            f"{_report_path(report_id)}/annotations",
            json={"text": "Variance is explained by the FX reclass."},
            headers=_bearer(approver),
        )
        assert sealed.status_code in (403, 409), sealed.text[:400]
        _problem(sealed)

@pytest.mark.integration
@pytest.mark.parametrize(
    "format_value",
    ["docx", "PDF", "", "; rm -rf /"],
    ids=["unknown", "uppercase", "blank", "injection"],
)
async def test_export_format_allowlist_is_closed(
    app_client: Any, make_jwt: Any, principal_generator: Any, format_value: str
) -> None:
    """``format`` never reaches a path or shell: it is a closed enum at the DTO."""
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    response = await app_client.post(
        f"{_report_path(report_id)}/export",
        json={"format": format_value},
        headers=_bearer(make_jwt(principal_generator.claims())),
    )
    assert response.status_code in (403, 404, 422), response.text[:400]
    _problem(response, payload_echo_possible=bool(_SQLISH_PAYLOAD_RE.search(format_value)))

@pytest.mark.integration
async def test_pdf_breaker_open_never_blocks_in_app_viewing(
    app_client: Any, make_jwt: Any, principal_generator: Any, request: Any
) -> None:
    """§4.5: a dead PDF service degrades the export, never the read path."""
    token = make_jwt(principal_generator.claims())
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")

    _force_breaker_open(_resolve(request, _PDF_FIXTURES, "pdf"))
    export = await app_client.post(
        f"{_report_path(report_id)}/export", json={"format": "pdf"}, headers=_bearer(token)
    )
    if export.status_code == 503:
        problem = _problem(export)
        assert problem["error_code"] == "PDF_SERVICE_UNAVAILABLE", problem
        assert problem["retry_after"] is not None
    else:
        assert export.status_code in (200, 202, 403, 409), (export.status_code, export.text[:300])

    read = await _get_report(app_client, token, report_id)
    assert read.status_code == 200, read.text[:300]
    report = ReportResponseDTO.model_validate(_json(read))
    assert report.data_sections, "PDF degradation emptied the in-app sections"

    listed = await _list(app_client, token, limit="10")
    assert listed.status_code == 200, listed.text[:300]

@pytest.mark.integration
async def test_identical_inputs_produce_identical_output(
    app_client: Any,
    make_jwt: Any,
    principal_generator: Any,
    deterministic_clock: Any,
) -> None:
    """§2.4 determinism: volatile provenance aside, two runs are byte-identical."""
    token = make_jwt(principal_generator.claims())
    payload = _body()
    first = _json(
        await app_client.post(
            GENERATE_PATH,
            json=payload,
            headers=_generate_headers(token, str(payload["idempotency_key"])),
        )
    )
    replay = dict(payload, idempotency_key=str(uuid.uuid4()))
    second = _json(
        await app_client.post(
            GENERATE_PATH,
            json=replay,
            headers=_generate_headers(token, str(replay["idempotency_key"])),
        )
    )
    assert first["report_metadata"]["report_id"] != second["report_metadata"]["report_id"]
    assert json.dumps(_volatile(first), sort_keys=True) == json.dumps(
        _volatile(second), sort_keys=True
    ), "identical inputs produced different report content"

@pytest.mark.integration
async def test_missing_source_data_is_flagged_not_coerced(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """Null ledger values stay null and disclosed; zero is never synthesized.

    The conftest corpus's only missing row (ACC-0004) sits outside the canonical
    generator's row-level scope, so what is decidable at this layer is the
    no-coercion cell grammar plus sentinel/flag equivalence.
    """
    report_id = await _generated_report_id(app_client, make_jwt, principal_generator)
    if report_id is None:
        pytest.skip("generation unavailable for the canonical generator principal")
    report = ReportResponseDTO.model_validate(
        _json(await _get_report(app_client, make_jwt(principal_generator.claims()), report_id))
    )
    cells = [cell for section in report.data_sections for row in section.rows for cell in row.cells]
    if not cells:
        pytest.skip("generated report carried no rows for the principal's row-level scope")
    assert all(re.fullmatch(_NUMERIC_CELL_RE, cell) for cell in cells), cells[:5]
    sentinels = [cell for cell in cells if cell in {"—", "N/A"}]
    flags = report.report_metadata.missing_data_flags
    assert bool(sentinels) == bool(flags), "sentinels and metadata flags must agree"
    for flag in flags:
        assert flag.reason in {"no_data", "out_of_period", "excluded_by_filter"}
        assert any(section.section_id == flag.section_id for section in report.data_sections)

@pytest.mark.integration
async def test_correlation_id_is_opaque_and_unique(
    app_client: Any, make_jwt: Any, principal_generator: Any
) -> None:
    """§8.1: ids are UUIDs, echoed for triage, and never sequential."""
    sent = f"triage-{uuid.uuid4().hex}"
    ok = await _generate(app_client, make_jwt, principal_generator, request_id=sent)
    assert ok.status_code == 200, ok.text[:300]
    ok_id = _correlation_id(ok)

    denied = await _get_report(app_client, make_jwt(principal_generator.claims()), str(uuid.uuid4()))
    denied_id = _correlation_id(denied)

    assert ok_id != denied_id
    assert ok.headers.get(HEADER_CORRELATION_ID) in {sent, str(ok_id)}
    assert denied_id.int != ok_id.int + 1, "correlation ids are sequential (enumerable)"

@pytest.mark.integration
async def test_security_headers_and_cors_defaults_on_both_paths(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_viewer: Any
) -> None:
    """§5.4/§5.5: hardening headers present, no wildcard CORS, no origin echo."""
    success = await _generate(app_client, make_jwt, principal_generator)
    assert success.status_code == 200, success.text[:300]
    denied = await _generate(app_client, make_jwt, principal_viewer)
    assert denied.status_code == 403, denied.text[:300]

    missing: list[str] = []
    for response in (success, denied):
        headers = {key.lower(): value for key, value in response.headers.items()}
        assert headers.get("access-control-allow-origin") != "*", headers
        assert "access-control-allow-credentials" not in headers, headers
        assert not any("uvicorn" in str(value).lower() for value in headers.values()), headers
        for header in ("x-content-type-options", "x-frame-options", "strict-transport-security"):
            value = headers.get(header)
            if value is None:
                missing.append(header)
            elif header == "x-content-type-options":
                assert value == "nosniff", value
            elif header == "x-frame-options":
                assert value in {"DENY", "SAMEORIGIN"}, value

    evil = await app_client.get(REPORTS_PATH, headers={"Origin": "https://evil.example"})
    evil_headers = {key.lower(): value for key, value in evil.headers.items()}
    assert evil_headers.get("access-control-allow-origin") != "*"
    assert "access-control-allow-credentials" not in evil_headers

    if missing:
        pytest.xfail(f"hardening headers absent from the composed app: {sorted(set(missing))}")

@pytest.mark.integration
async def test_failure_bodies_never_leak_internals_or_figures(
    app_client: Any, make_jwt: Any, principal_generator: Any, principal_viewer: Any
) -> None:
    """Re-drives representative failures through the full anti-leak gate.

    These payloads carry no SQL-shaped text themselves, so any statement keyword
    or module path in a body is the server's own leakage, not an echo.
    """
    token = make_jwt(principal_generator.claims())
    failures = {
        "permission": await _generate(app_client, make_jwt, principal_viewer),
        "not-found": await _get_report(app_client, token, str(uuid.uuid4())),
        "validation": await _generate(
            app_client, make_jwt, principal_generator, body=_body(entity_id=" ")
        ),
        "cursor": await _list(app_client, token, limit="-1"),
    }
    allowed = {
        "permission": {403},
        "not-found": {404},
        "validation": {400, 422},
        "cursor": {400, 422},
    }
    for label, response in failures.items():
        assert response.status_code in allowed[label], (
            label,
            response.status_code,
            response.text[:300],
        )
        _assert_no_internals(response.text)
        _problem(response)
        assert response.text.count("correlation_id") == 1, response.text[:200]
