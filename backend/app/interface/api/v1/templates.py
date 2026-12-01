"""Report-template listing/CRUD and the per-template schedule sub-resource.

Interface Adapters layer (§3.1): every handler is DTO -> use case -> DTO. No domain
aggregate, ORM, Redis, scheduler or exception-taxonomy type is imported here, so
``ReportTemplate.validate()`` stays the authoritative invariant gate and
``interface/errors.py`` stays the sole ``DomainError`` -> 4xx shaper; this module
catches no domain exception and builds no error body beyond transport-level 400/404s.

Authorization is the coarse action gate only (``template.view`` / ``template.manage``).
Whether Approver holds ``template.manage`` is resolved by the role->permission matrix
through ``PermissionService``, so matrix edits never require a change here, and no
role name is compared anywhere in this file. Per-object (jurisdiction/entity) access is
the use case's job: a template outside the caller's scope must answer as an absent one,
which is why the adapter never inspects the loaded record before handing it back.

Cache policy is a transport concern and lives here; Redis eviction of ``template:<id>``
lives in the configuration use case. Reads are short-lived (60s) so a superseded version
cannot outlive an admin edit, and ``Vary: Authorization`` is mandatory: ``include_superseded``
changes the payload for the same URL, so without it a shared cache could serve an Admin's
response to a Viewer. Mutations are never cached.

The schedule-write MFA exemption is deliberate: attaching a cron trigger is configuration,
not a credential or role change. It is predicated on ``SchedulePutDTO.cron`` remaining a
strictly parsed 5-field expression — if that grammar is ever relaxed, add ``require_step_up``.

Assumed (parallel implementation contract, pinned here so both sides agree):
``ConfigureTemplateUseCase`` exposes ``list_templates(report_type, enabled, include_superseded,
cursor, limit, actor_id)`` returning an object with ``items`` / ``next_cursor`` / ``has_more``
(the ``interface.pagination.Page`` shape), plus ``get_template(template_id, actor_id)``,
``create(payload, actor_id, correlation_id)`` and ``patch(template_id, payload, actor_id,
correlation_id)``, each returning a record in ``TemplateDTO``'s wire shape. It also drops
``include_superseded`` for principals lacking ``template.manage`` (silently, to avoid leaking
edit history), serves reads for a just-written template from the primary, and treats
disarming a template with no schedule as a no-op rather than an error. ``app.dependencies``
provides the ``configure_template`` and ``schedule_report`` providers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.application.use_cases.configure_template import ConfigureTemplateUseCase
from app.application.use_cases.schedule_report import ScheduleReportUseCase
from app.dependencies import configure_template, schedule_report
from app.interface.middleware.auth import (
    ACTION_TEMPLATE_MANAGE,
    ACTION_TEMPLATE_VIEW,
    AuthenticatedPrincipal,
    require_permission,
)
from app.interface.pagination import clamp_limit, decode_cursor
from app.interface.schemas.template_dto import (
    ReportType,
    SchedulePutDTO,
    TemplateCreateDTO,
    TemplatePatchDTO,
    TemplateDTO,
)

router = APIRouter(prefix="/templates", tags=["templates"])

_BASE_PATH = "/api/v1/templates"
_LIST_CACHE = "private, max-age=60, stale-while-revalidate=30"
_READ_CACHE = "private, max-age=60"
_NO_STORE = "no-store, no-cache, must-revalidate"

# Same alphabet the auth middleware's route pattern admits, bounded by
# TemplateDTO.template_id; "/" and ".." forms can never match, so a traversal-shaped
# id fails here instead of reaching a repository predicate.
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,35}")
# Mirrors the correlation-id propagation contract; anything else is dropped rather than
# forwarded, so a client cannot forge a log line (CWE-117).
_CORRELATION_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")

_DTO_KEYS = frozenset(TemplateDTO.model_fields)

@dataclass(frozen=True, slots=True)
class _Actor:
    """Human identity in the shape ``ScheduleReportUseCase.attach`` resolves scope from.

    The schedule use case reads ``getattr(actor, "user_id")`` and re-derives authorization
    from the persisted user; ``AuthenticatedPrincipal`` carries that identifier as
    ``subject``, so the adapter supplies the alias rather than widening the principal.
    """

    user_id: str

def _checked_id(template_id: str) -> str:
    """Return a well-formed path identifier, or answer exactly like an absent one."""
    if _ID_RE.fullmatch(template_id) is None:
        # 404 and not 422: distinguishing "malformed" from "absent" would let a caller
        # probe which identifier shapes the deployment recognises.
        raise HTTPException(status_code=404, detail="resource_not_found")
    return template_id

def _correlation_id(request: Request) -> str | None:
    """Return the request's correlation id when it is propagatable, else ``None``."""
    value = getattr(request.state, "correlation_id", None) or request.headers.get(
        "X-Request-ID"
    )
    if isinstance(value, str) and _CORRELATION_RE.fullmatch(value):
        return value
    return None

def _to_dto(record: TemplateDTO | Mapping[str, Any]) -> TemplateDTO:
    """Project a use-case record onto the response DTO and attach HATEOAS links."""
    if isinstance(record, TemplateDTO):
        dto = record
    else:
        # Aggregate-only columns (description, active, audit fields) are dropped, not
        # rejected: the DTO is the published contract for this resource.
        dto = TemplateDTO.model_validate(
            {key: value for key, value in record.items() if key in _DTO_KEYS}
        )
    links: dict[str, str] = {"self": f"{_BASE_PATH}/{dto.template_id}"}
    # Relations are advertised only for endpoints that exist and that the caller has
    # already cleared the gate for; no history/clone link is emitted.
    if dto.schedule is not None:
        links["schedule"] = f"{_BASE_PATH}/{dto.template_id}/schedule"
    return dto.model_copy(update={"links": links})

def _no_store(response: Response, *, location: str | None = None) -> None:
    """Mark a mutation response uncacheable, optionally pointing at the new resource."""
    response.headers["Cache-Control"] = _NO_STORE
    response.headers["Vary"] = "Authorization"
    if location is not None:
        response.headers["Location"] = location

@router.get("", response_model=dict[str, Any])
def list_templates(
    response: Response,
    report_type: ReportType | None = Query(default=None),
    enabled: bool | None = Query(default=None),
    include_superseded: bool = Query(default=False),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int | None = Query(default=None, ge=1),
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_VIEW)),
    use_case: ConfigureTemplateUseCase = Depends(configure_template),
) -> dict[str, Any]:
    """One cursor page of template cards (current versions unless Admin requests more)."""
    page_size = clamp_limit(limit)
    try:
        after = decode_cursor(cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    # include_superseded is forwarded verbatim: only PermissionService can resolve the
    # matrix, so stripping it here would duplicate authorization in the adapter.
    page = use_case.list_templates(
        report_type=report_type,
        enabled=enabled,
        include_superseded=include_superseded,
        cursor=after,
        limit=page_size,
        actor_id=principal.subject,
    )
    response.headers["Cache-Control"] = _LIST_CACHE
    response.headers["Vary"] = "Authorization"
    return {
        "items": [
            _to_dto(item).model_dump(mode="json", by_alias=True) for item in page.items
        ],
        "next_cursor": page.next_cursor,
        "has_more": bool(page.has_more),
    }


@router.get("/{template_id}", response_model=TemplateDTO)
def get_template(
    template_id: str,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_VIEW)),
    use_case: ConfigureTemplateUseCase = Depends(configure_template),
) -> TemplateDTO:
    """Read one template, including its version chain pointer and schedule."""
    response.headers["Cache-Control"] = _READ_CACHE
    response.headers["Vary"] = "Authorization"
    return _to_dto(
        use_case.get_template(
            template_id=_checked_id(template_id), actor_id=principal.subject
        )
    )


@router.post("", response_model=TemplateDTO, status_code=201)
def create_template(
    payload: TemplateCreateDTO,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_MANAGE)),
    use_case: ConfigureTemplateUseCase = Depends(configure_template),
) -> TemplateDTO:
    """Create a governed template preset at version 1."""
    dto = _to_dto(
        use_case.create(
            payload=payload.model_dump(mode="json"),
            actor_id=principal.subject,
            correlation_id=_correlation_id(request),
        )
    )
    _no_store(response, location=f"{_BASE_PATH}/{dto.template_id}")
    return dto


@router.patch("/{template_id}", response_model=TemplateDTO)
def patch_template(
    template_id: str,
    payload: TemplatePatchDTO,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_MANAGE)),
    use_case: ConfigureTemplateUseCase = Depends(configure_template),
) -> TemplateDTO:
    """Apply a JSON merge-patch, producing a new version and superseding the previous one."""
    # exclude_none carries the DTO's merge-patch meaning: absent field = unchanged,
    # while an explicit empty list survives as the filter-reset sentinel.
    dto = _to_dto(
        use_case.patch(
            template_id=_checked_id(template_id),
            payload=payload.model_dump(mode="json", exclude_none=True),
            actor_id=principal.subject,
            correlation_id=_correlation_id(request),
        )
    )
    _no_store(
        response,
        location=f"{_BASE_PATH}/{dto.template_id}?version={dto.version}",
    )
    return dto


@router.put("/{template_id}/schedule", response_model=TemplateDTO)
def put_schedule(
    template_id: str,
    payload: SchedulePutDTO,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_MANAGE)),
    use_case: ScheduleReportUseCase = Depends(schedule_report),
    reader: ConfigureTemplateUseCase = Depends(configure_template),
) -> TemplateDTO:
    """Arm the template's cron-equivalent trigger (idempotent full replacement)."""
    checked = _checked_id(template_id)
    # The write use case returns aggregate state; it is not re-projected here so that a
    # single entity->wire mapping stays in the configuration use case. The follow-up read
    # is served from the primary, so next_run_at reflects this write.
    use_case.attach(
        template_id=checked,
        cron=payload.cron,
        enabled=payload.enabled,
        actor=_Actor(user_id=principal.subject),
        correlation_id=_correlation_id(request),
    )
    _no_store(response)
    return _to_dto(reader.get_template(template_id=checked, actor_id=principal.subject))


@router.delete("/{template_id}/schedule", status_code=204, response_model=None)
def delete_schedule(
    template_id: str,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission(ACTION_TEMPLATE_MANAGE)),
    use_case: ScheduleReportUseCase = Depends(schedule_report),
) -> Response:
    """Disarm the trigger; detaching an already-absent schedule is a silent no-op."""
    use_case.attach(
        template_id=_checked_id(template_id),
        cron=None,
        enabled=False,
        actor=_Actor(user_id=principal.subject),
        correlation_id=_correlation_id(request),
    )
    return Response(
        status_code=204,
        headers={"Cache-Control": _NO_STORE, "Vary": "Authorization"},
    )
