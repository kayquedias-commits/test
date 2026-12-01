"""Audit-log query and sealed-trail export router (workflow §4.4, Interface Adapters).

Compliance/Admin-only read surface over the immutable, append-only trail. Exactly
two operations are registered — ``GET /api/v1/audit-logs`` and
``POST /api/v1/audit-logs/export`` (a read-shaped derivation over a query, not a
state change) — because the immutability guarantee is architectural
(``AuditLogRepository`` has no update/delete) and the API surface must not
contradict it. Chain verification, bundle assembly and export-size budgeting all
live in ``QueryAuditLogUseCase``; nothing here walks a hash chain or opens a
session.

``Cache-Control: no-store`` on every response: the store is append-only, so any
cached page can silently omit entries written a millisecond later — a regulatory
completeness gap, not a latency optimization.

The ``audit.view`` gate is a governance scope, NOT a row-level filter: a
Compliance Officer reads the whole trail by design, so this adapter must never
inject account/entity predicates from the principal or the query string. The
export's own ``audit.exported`` entry is written by the audit writer
(synchronously flushed, §7.3), never by this router.

Assumed (parallel implementation contract, pinned here so both sides agree):
* ``app.dependencies.query_audit_log`` provides ``QueryAuditLogUseCase`` wired to
  the audit-dedicated pool (bulkhead capacity 5) resolved inside the provider;
* ``QueryAuditLogUseCase.query(AuditQuery)`` returns a page-like object exposing
  ``items`` / ``next_cursor`` / ``has_more`` whose items are ``AuditLogEntryDTO``
  instances or mappings;
* ``QueryAuditLogUseCase.export(AuditQuery)`` returns a bundle-like object
  exposing ``body`` (bytes) and optionally ``filename`` / ``entry_count`` /
  ``chain_verified`` / ``queued`` / ``status_url``;
* a broken chain is raised by the use case as a taxonomy error, so zero body
  bytes can ever reach the client.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.application.use_cases.query_audit_log import AuditQuery, QueryAuditLogUseCase
from app.dependencies import query_audit_log
from app.interface.middleware.auth import (
    ACTION_AUDIT_VIEW,
    AuthenticatedPrincipal,
    require_permission,
)
from app.interface.pagination import decode_cursor
from app.interface.schemas.audit_log_dto import (
    AuditExportRequestDTO,
    AuditLogEntryDTO,
    AuditQueryParams,
)
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    PROBLEM_JSON_MEDIA_TYPE,
    PageEnvelope,
)

router = APIRouter(prefix="/audit-logs", tags=["audit"])

# Append-only store: no intermediate cache may retain a page (CWE-525).
_NO_STORE = "no-store, no-cache, must-revalidate"
_NOSNIFF = "nosniff"
_JSON_UTF8 = "application/json; charset=utf-8"
_INTEGRITY_HEADER = "X-Content-Integrity-Hash"
_CHAIN_HEADER = "X-Chain-Verified"

# Mirrors the DTO filename grammar: server-generated names only, so no crafted
# filter value reaches Content-Disposition (CWE-22, CWE-116).
_FILENAME_RE = re.compile(r"^[a-z0-9\-_.]{1,128}\.json$")
_SHA8_LEN = 8

# The export-event audit entry is written by the audit writer; this router never
# commits, so a retried export is byte-identical and needs no idempotency key.
_EXPORT_QUEUED_CODE = "AUDIT_EXPORT_QUEUED"
_CHAIN_FAILED_CODE = "AUDIT_CHAIN_VERIFICATION_FAILED"
_READ_FAILED_CODE = "audit_read_failed"
_QUEUED_TITLE = "Audit Export Queued"
_QUEUED_DETAIL = "The sealed audit trail is being assembled; poll the status URL."
# Same-route fallback: re-posting the identical query is a safe poll (read-shaped),
# so queueing never strands the caller on an undeclared status endpoint.
_EXPORT_STATUS_PATH = "/api/v1/audit-logs/export"

_MUTATION_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
_DTO_KEYS = frozenset(AuditLogEntryDTO.model_fields)
_BASE_HEADERS = {"Cache-Control": _NO_STORE, "Vary": "Authorization", "X-Content-Type-Options": _NOSNIFF}


def _correlation_id(request: Request) -> str:
    """Return the request's correlation id for problem bodies and response headers."""
    value = getattr(request.state, "correlation_id", None) or request.headers.get(HEADER_CORRELATION_ID)
    return value if isinstance(value, str) else ""


def _field(source: Any, name: str, default: Any = None) -> Any:
    """Read ``name`` from either a dataclass or a mapping (bundle shape is use-case owned)."""
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def _entry(item: Any) -> AuditLogEntryDTO:
    """Project one repository row onto the redacted read DTO."""
    if isinstance(item, AuditLogEntryDTO):
        return item
    if isinstance(item, Mapping):
        # Drop-not-reject: an aggregate-only mapper column must not 500 the read
        # path, while ``extra='forbid'`` still blocks anything named like a payload.
        return AuditLogEntryDTO.model_validate({key: value for key, value in item.items() if key in _DTO_KEYS})
    raise HTTPException(status_code=500, detail=_READ_FAILED_CODE)


def _envelope(page: Any) -> PageEnvelope[AuditLogEntryDTO]:
    """Normalize the use-case page projection into the wire envelope."""
    cursor = _field(page, "next_cursor")
    items = _field(page, "items", None) or []
    return PageEnvelope[AuditLogEntryDTO](
        items=[_entry(item) for item in items],
        next_cursor=cursor if isinstance(cursor, str) else None,
        has_more=bool(_field(page, "has_more", False)),
    )


def _export_query(body: AuditExportRequestDTO) -> AuditQuery:
    """Map the export body onto the application query — same five indexed dimensions."""
    # No cursor/limit: the DTO's mandatory closed date range IS the size bound, and
    # the export performs a full sequential chain-walk over the bounded set.
    return AuditQuery(
        actor_id=body.user_id,
        from_utc=body.from_,
        to_utc=body.to_,
        action=body.action,
        resource_id=body.resource_id,
    )


def _attachment_name(from_: datetime | None, to_: datetime | None, digest: str) -> str:
    """Build the server-generated bundle name when the use case supplies none."""
    stem = digest[:_SHA8_LEN]
    name = f"audit-trail-{stem}.json"
    if from_ is not None and to_ is not None:
        candidate = f"audit-trail-{from_:%Y%m%d}-{to_:%Y%m%d}-{stem}.json"
        if _FILENAME_RE.fullmatch(candidate):
            name = candidate
    return name


@router.get("", response_model=PageEnvelope[AuditLogEntryDTO])
def query_audit_logs(
    response: Response,
    params: AuditQueryParams = Depends(),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_AUDIT_VIEW)),
    use_case: QueryAuditLogUseCase = Depends(query_audit_log),
) -> PageEnvelope[AuditLogEntryDTO]:
    """Return one keyset page of the immutable trail, newest first."""
    # Cursor is validated at the boundary; ``None`` decodes to the first page.
    # Failures are malformed requests (400), never domain errors. Deliberately
    # no ``offset`` parameter: keyset-only pagination (§4.1) over
    # ``(timestamp_utc DESC, id DESC)`` avoids million-row OFFSET scans.
    try:
        decode_cursor(params.cursor)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_cursor") from None

    response.headers["Cache-Control"] = _NO_STORE
    response.headers["Vary"] = "Authorization"
    response.headers["X-Content-Type-Options"] = _NOSNIFF
    # Filters forwarded verbatim: the use case applies governance context, and
    # the ``audit.view`` gate above is independent of these row-level filters.
    return _envelope(use_case.query(params.to_query()))


@router.post("/export", response_model=None)
def export_audit_trail(
    request: Request,
    body: AuditExportRequestDTO,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_AUDIT_VIEW)),
    use_case: QueryAuditLogUseCase = Depends(query_audit_log),
) -> Response:
    """Return a chain-verified sealed trail bundle, or a queued/failed problem body."""
    correlation = _correlation_id(request)
    headers = dict(_BASE_HEADERS)
    if correlation:
        headers[HEADER_CORRELATION_ID] = correlation
    bundle = use_case.export(_export_query(body))

    if _field(bundle, "queued", False):
        # Synchronous budget exceeded: escape to async instead of holding the
        # request thread (and the capacity-5 audit pool). ProblemDetails.error_code
        # is a closed literal that cannot carry this informational code, so the
        # envelope is shaped here with the same field vocabulary.
        payload = {
            "type": "/errors/audit-export-queued",
            "title": _QUEUED_TITLE,
            "status": 202,
            "detail": _QUEUED_DETAIL,
            "error_code": _EXPORT_QUEUED_CODE,
            "status_url": _field(bundle, "status_url") or _EXPORT_STATUS_PATH,
        }
        if correlation:
            payload["correlation_id"] = correlation
        return JSONResponse(
            status_code=202,
            content=payload,
            media_type=PROBLEM_JSON_MEDIA_TYPE,
            headers=headers,
        )

    if _field(bundle, "chain_verified", True) is False:
        # Fail closed BEFORE any body byte exists: an unverifiable trail must never
        # reach a regulator, and no break index/hash is disclosed (CWE-345).
        raise HTTPException(status_code=500, detail=_CHAIN_FAILED_CODE)

    content = _field(bundle, "body", b"") or b""
    if isinstance(content, str):
        content = content.encode("utf-8")
    elif not isinstance(content, bytes):
        content = bytes(content)

    digest = hashlib.sha256(content).hexdigest()
    filename = _field(bundle, "filename")
    if not isinstance(filename, str) or not _FILENAME_RE.fullmatch(filename):
        filename = _attachment_name(body.from_, body.to_, digest)

    headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    headers[_INTEGRITY_HEADER] = f"sha256:{digest}"
    # Emitted only on this verified path — absent, never "false", so a proxy can
    # not serve an unverified bundle that still advertises the header.
    headers[_CHAIN_HEADER] = "true"
    return Response(content=content, status_code=200, media_type=_JSON_UTF8, headers=headers)


def _read_only_invariant() -> None:
    """Fail process start if a mutation verb is ever registered on this router."""
    for route in router.routes:
        for method in sorted(getattr(route, "methods", None) or ()):
            if method in _MUTATION_METHODS:
                raise RuntimeError(
                    f"mutation verb {method} registered on audit-log route {route.path}; "
                    "the audit trail is append-only"
                )


# Not an ``assert``: ``python -O`` strips asserts, and this control is the
# runtime twin of the OpenAPI snapshot test.
_read_only_invariant()
