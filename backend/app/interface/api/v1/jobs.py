"""Async generation-job status router (Module C, interface adapter).

Read-only HTTP projection of the ``GenerationJob`` aggregate's persisted state:
the ``status_url`` a client polls after a ``202 Accepted``. The interface layer
performs no estimation -- ``progress_pct``/``eta_seconds`` are relayed exactly as
the worker persisted them, and no state transition happens here (``advance()``,
``succeed()``, ``fail()`` and ``cancel()`` on the aggregate are the only writers),
so this endpoint can never corrupt the monotonic-progress invariant.

Uniform 404: malformed id, absent row and someone else's row all return the same
byte-identical problem body, so the endpoint cannot be used to enumerate job ids
across the ownership boundary (OWASP API1 / CWE-639, CWE-204).

Every response is ``no-store``: progress is per-principal and ephemeral, and a
shared cache serving stale progress would break the freshness requirement.

Long-poll is bounded (``wait_seconds`` clamped to 0..30) and short-circuits on
client disconnect, so a refresh storm cannot pin workers (CWE-400).
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Final

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse

from app.application.ports.unit_of_work import UnitOfWork
from app.dependencies import uow_dep
from app.domain.errors import NotFoundError
from app.interface.middleware.auth import (
    ACTION_VIEW,
    AuthenticatedPrincipal,
    require_permission,
)
from app.interface.schemas.report_dto import JobStatusDTO

__all__ = ["router"]

_LOG = logging.getLogger(__name__)

router = APIRouter(prefix="/reports/jobs", tags=["jobs"])

# Storage keys job ids as UUID, so anything else is simply an absent resource --
# rejected before any repository call rather than reaching a statement (CWE-89,
# CWE-20) and answered with the same 404 as a genuinely missing row.
_JOB_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)

# Same identifier alphabet the auth middleware's route table and ``router.py``
# use. ``result_report_id`` is interpolated into a link, so non-conforming text is
# dropped rather than percent-encoded (CWE-22, CWE-79).
_REPORT_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}\Z")

# Closed vocabulary shape for ``failure_reason``: taxonomy codes only, never
# exception text, paths or tracebacks (CWE-209).
_REASON_CODE_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")

# Echoing an unvalidated client header into a body or log line is a log-injection
# and splitting vector, so only an allowlisted shape is ever reused.
_CORRELATION_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._:\-]{1,64}\Z")

_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")

# Domain ``JobState`` values are lowercase in storage; the published DTO contract
# is capitalized. Translation happens here and nowhere else.
_STATE_WIRE: Final[dict[str, str]] = {
    "queued": "Queued",
    "running": "Running",
    "succeeded": "Succeeded",
    "failed": "Failed",
    "cancelled": "Cancelled",
}

# States worth holding a request open for; terminal states answer immediately.
_ACTIVE_STATES: Final[frozenset[str]] = frozenset({"queued", "running"})

# ``Role.ADMIN.value``: the only scope allowed to read another principal's job.
_ADMIN_ROLE: Final[str] = "admin"

# The router is mounted under ``/api/v1`` by ``router.py``; hrefs are built from
# the absolute path so the contract matches JobAcceptedDTO.status_url exactly.
_BASE_PATH: Final[str] = "/api/v1/reports/jobs"
_REPORT_BASE_PATH: Final[str] = "/api/v1/reports"

# Ceiling on a held poll. Beyond this a request is a concurrency-exhaustion
# vector, and the port adapter enforces its own lower ceiling anyway.
_MAX_WAIT_SECONDS: Final[int] = 30

# One wait step against the port. It takes integer seconds, so the request's
# disconnect check runs at this cadence; the port's own read cadence (0.5 s) is
# what actually detects a state change sub-second, so this stays responsive.
_POLL_SLICE_SECONDS: Final[int] = 1

_RETRY_AFTER_SECONDS: Final[str] = "2"

_PROBLEM_MEDIA_TYPE: Final[str] = "application/problem+json"

# Single 404 copy shared by every denial path: bodies must be indistinguishable.
_NOT_FOUND_BODY: Final[dict[str, Any]] = {
    "type": "about:blank",
    "title": "Not Found",
    "status": 404,
    "error_code": "RESOURCE_NOT_FOUND",
    "detail": "The requested resource was not found.",
}

# Human-safe, fixed copy. Never interpolated with job data, class names or paths.
_ABANDONED_DETAIL: Final[str] = (
    "The generation request was cancelled; no artifact was persisted."
)
_WAIT_TIMEOUT_DETAIL: Final[str] = (
    "No state change occurred within the requested wait window."
)

def _safe_text(value: Any, max_length: int = 64) -> str:
    """Return a control-char-free, capped rendering safe for a log field."""
    text = value if isinstance(value, str) else str(value)
    return _CONTROL_CHARS_RE.sub("", text)[:max_length]

def _correlation_id_of(
    request: Request, principal: AuthenticatedPrincipal
) -> str | None:
    """Resolve the trace id, preferring the verified principal's stamped value.

    The authoritative id lives in the correlation middleware's context, which is
    outside this module's import contract; the principal's stamped copy and the
    echoed request header are the two reachable ones, and both must pass the same
    allowlist before being placed in a response body.
    """
    for candidate in (
        getattr(principal, "correlation_id", None),
        request.headers.get("x-request-id"),
    ):
        if isinstance(candidate, str) and _CORRELATION_RE.fullmatch(candidate):
            return candidate
    return None

def _problem_body(
    status: int, title: str, error_code: str, detail: str, correlation_id: str | None
) -> dict[str, Any]:
    """Shape the RFC 7807 envelope this API surfaces for non-200 outcomes."""
    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "error_code": error_code,
        "detail": detail,
    }
    if correlation_id is not None:
        body["correlation_id"] = correlation_id
    return body

def _respond(
    status: int,
    content: dict[str, Any],
    *,
    media_type: str,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build a response carrying the mandatory no-cache and anti-sniff headers."""
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Pragma": "no-cache",
        "Vary": "Authorization",
        "X-Content-Type-Options": "nosniff",
    }
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(
        status_code=status, content=content, media_type=media_type, headers=headers
    )

def _not_found(correlation_id: str | None) -> JSONResponse:
    """The one 404 every denial path returns, so the bodies stay identical."""
    body = dict(_NOT_FOUND_BODY)
    if correlation_id is not None:
        body["correlation_id"] = correlation_id
    return _respond(404, body, media_type=_PROBLEM_MEDIA_TYPE)

def _state_key(job: Any) -> str:
    """Return the persisted state's storage spelling, or the empty string."""
    raw = getattr(job, "state", None)
    return _safe_text(getattr(raw, "value", raw), 16)

def _wire_state(state_key: str) -> str | None:
    """Translate a storage state to the DTO's literal; ``None`` when unknown."""
    return _STATE_WIRE.get(state_key)

def _reason_code(reason: Any) -> str | None:
    """Project a persisted failure reason onto the closed taxonomy code shape.

    Anything that is not a bare upper-case code is replaced rather than echoed:
    the column is deliberately extensible, and operator-written text must never
    reach the wire (CWE-209).
    """
    if reason is None:
        return None
    text = _safe_text(getattr(reason, "value", reason), 128)
    return text if _REASON_CODE_RE.fullmatch(text) else "INTERNAL"

def _progress(job: Any) -> int:
    """Read the persisted percentage, bounded to the range the DTO accepts."""
    value = getattr(job, "progress_pct", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return min(max(value, 0), 100)

def _eta(job: Any) -> int | None:
    """Read the persisted ETA; a non-positive or malformed value reads as unknown."""
    value = getattr(job, "eta_seconds", None)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value

def _status_body(job: Any, job_id: str, wire_state: str) -> dict[str, Any]:
    """Assemble the polling body: DTO scalars plus identity, snapshot and links."""
    result_report_id = getattr(job, "result_report_id", None)
    self_href = f"{_BASE_PATH}/{job_id}"
    links = {"self": self_href, "status": self_href, "status_url": self_href}
    if wire_state == "Succeeded" and isinstance(result_report_id, str):
        if _REPORT_ID_RE.fullmatch(result_report_id):
            # Reporting the artifact is a navigation aid only: fetching it still
            # requires the caller to pass /reports/{id}'s own authorization.
            href = f"{_REPORT_BASE_PATH}/{result_report_id}"
            links["result"] = href
            links["report"] = href
        else:
            result_report_id = None

    dto = JobStatusDTO(
        state=wire_state,
        progress_pct=_progress(job),
        eta_seconds=_eta(job),
        result_report_id=result_report_id,
        failure_reason=_reason_code(getattr(job, "failure_reason", None)),
    )
    body = dict(dto.model_dump(mode="json"))
    body["job_id"] = job_id
    body["data_snapshot_id"] = getattr(job, "data_snapshot_id", None)
    body["_links"] = links
    return body

def _is_admin(principal: AuthenticatedPrincipal) -> bool:
    """Whether the principal's verified roles carry the Admin scope."""
    roles = getattr(principal, "roles", None) or ()
    return _ADMIN_ROLE in frozenset(_safe_text(role, 64).lower() for role in roles)

@router.get(
    "/{job_id}",
    response_model=None,
    name="reports.job_status",
    summary="Poll an asynchronous generation job",
)
async def get_job_status(
    job_id: str,
    request: Request,
    wait_seconds: int = Query(default=0),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_VIEW)),
    uow: UnitOfWork = Depends(uow_dep),
) -> JSONResponse:
    """Return a generation job's persisted state, optionally waiting for a change.

    GET only by design: exposing no mutation on this prefix keeps the polling
    surface out of the generate/approve segregation of duties (section 5.2).
    """
    correlation_id = _correlation_id_of(request, principal)

    if _JOB_ID_RE.fullmatch(job_id) is None:
        # Rejected before the repository; the malformed value is capped and
        # control-char-stripped because it is entirely caller-controlled.
        _LOG.debug(
            "generation_job_status_invalid_id",
            extra={"job_id": _safe_text(job_id), "actor_id": principal.subject},
        )
        return _not_found(correlation_id)

    wait = max(0, min(int(wait_seconds), _MAX_WAIT_SECONDS))

    try:
        job = uow.jobs.get(job_id)
    except NotFoundError:
        # Absent and not-yet-visible are answered identically by contract.
        _LOG.debug(
            "generation_job_status_not_found",
            extra={"job_id": _safe_text(job_id), "actor_id": principal.subject},
        )
        return _not_found(correlation_id)

    # Ownership is re-checked here because ``jobs.get`` is an unscoped point read;
    # repository/DB row-level security is defense-in-depth, not the only gate.
    # Denial and absence share one body so existence is never confirmed across the
    # boundary; the mismatch is the signal worth a WARN (CWE-204).
    owner = _safe_text(getattr(job, "requested_by", ""), 64)
    if owner != principal.subject and not _is_admin(principal):
        client = getattr(request, "client", None)
        _LOG.warning(
            "generation_job_status_denied",
            extra={
                "actor_id": principal.subject,
                "job_id": _safe_text(job_id),
                "source_ip": getattr(client, "host", None),
                "correlation_id": correlation_id,
            },
        )
        return _not_found(correlation_id)

    state_key = _state_key(job)
    previous_state = state_key
    disconnected = False

    if wait and state_key in _ACTIVE_STATES:
        # The unit of work opens a REPEATABLE READ snapshot on entry, which would
        # freeze this row for the whole hold. Releasing it here (a pure read, so
        # there is nothing to lose) lets each later read open and close its own
        # short transaction -- which is what keeps the wait off a pooled connection
        # and lets the worker's commits become visible at all.
        uow.rollback()

        deadline = time.monotonic() + wait
        polled = False
        # A slice is never started with less than one second of budget left, but at
        # least one always runs -- otherwise a short wait would answer 408 having
        # waited nothing at all. Total hold therefore overshoots by one slice only.
        while state_key in _ACTIVE_STATES and (
            not polled or time.monotonic() < deadline
        ):
            try:
                if await request.is_disconnected():
                    disconnected = True
                    break
            except Exception:  # noqa: BLE001 -- an unreadable socket is a dead one
                disconnected = True
                break

            # The port's wait is itself state-change aware and returns the moment
            # the row moves, so the loop never sleeps: the slice length only bounds
            # how often the disconnect check runs.
            try:
                job = await asyncio.to_thread(
                    uow.jobs.due_for_poll, job_id, _POLL_SLICE_SECONDS
                )
            except NotFoundError:
                return _not_found(correlation_id)

            polled = True
            state_key = _state_key(job)
            if state_key != previous_state:
                break

    wire_state = _wire_state(state_key)
    if wire_state is None:
        # A stored state outside the enum is corruption, not a client error; the
        # adapter already fails loudly on the same condition.
        raise RuntimeError("generation job carries an unrecognized state")

    if wire_state == "Cancelled":
        # 410 rather than 200: the resource's lifecycle is over and will never
        # transition again, and this is where "no partial artifact" is surfaced.
        _LOG.info(
            "generation_job_abandoned",
            extra={"job_id": _safe_text(job_id), "correlation_id": correlation_id},
        )
        return _respond(
            410,
            _problem_body(
                410,
                "Job Abandoned",
                "JOB_ABANDONED",
                _ABANDONED_DETAIL,
                correlation_id,
            ),
            media_type=_PROBLEM_MEDIA_TYPE,
        )

    if (
        wait
        and not disconnected
        and state_key in _ACTIVE_STATES
        and state_key == previous_state
    ):
        return _respond(
            408,
            _problem_body(
                408,
                "Wait Timeout",
                "JOB_WAIT_TIMEOUT",
                _WAIT_TIMEOUT_DETAIL,
                correlation_id,
            ),
            media_type=_PROBLEM_MEDIA_TYPE,
            extra_headers={"Retry-After": _RETRY_AFTER_SECONDS},
        )

    # One DEBUG line per poll, not INFO: under close-window load the polling rate
    # would otherwise dominate the triage stream (section 8.1).
    _LOG.debug(
        "generation_job_status_poll",
        extra={
            "job_id": _safe_text(job_id),
            "actor_id": principal.subject,
            "state": wire_state,
            "progress_pct": _progress(job),
            "correlation_id": correlation_id,
        },
    )
    return _respond(
        200, _status_body(job, job_id, wire_state), media_type="application/json"
    )
