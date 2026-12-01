"""Personal notification feed router (capability #21 read half).

Interface Adapter only (Module C). Every read and read-state mutation goes
through the ``NotificationRepository`` **port** resolved via DI: this module
deliberately imports nothing from ``app.infrastructure`` — in particular not the
SMTP notification adapter, which is an outbound-email driver and must never sit
behind a read endpoint (a broker outage then cannot take the feed down).

Security posture:

* Ownership is structural, not parameterized. ``user_id`` is taken exclusively
  from the authenticated principal; no ``userId`` query/body/path parameter is
  accepted, so enumerating another user's feed is unrepresentable at this
  surface (CWE-639 / OWASP API1).
* ``MarkReadResult.NOT_FOUND_OR_NOT_OWNED`` answers a plain 404; the taxonomy
  handler substitutes its fixed existence-agnostic copy, so "missing" and "not
  yours" are indistinguishable on the wire (CWE-204).
* Every response is ``Cache-Control: no-store`` — per-user mutable state.
* Feed access is deliberately not role-restricted: it is personal, not
  privileged, so a Viewer must reach it.

Route order is a correctness invariant: the literal ``/unread-count`` and
``/read-all`` routes are declared before ``/{notification_id}/read`` so
first-match routing never reads those words as a notification id.

Assumed (parallel-implementation contract, pinned so both sides agree):
``NotificationRepository`` exposes coroutines ``list_for_user(user_id, cursor,
limit, unread_only) -> NotificationPage``, ``mark_read(notification_id, user_id)
-> MarkReadResult``, ``mark_all_read(user_id) -> int`` and
``unread_count(user_id) -> int``; ``NotificationPage`` carries ``items``,
``next_cursor``, ``has_more`` and ``unread_count``; ``current_principal`` yields
a principal whose ``.subject`` is the user id. Database failures
(``DatabaseConnectionError``) propagate untouched to the RFC 7807 handler.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Final, Literal
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app.application.ports.repositories import (
    MarkReadResult,
    NotificationRecord,
    NotificationRepository,
)
from app.dependencies import current_principal, provide_notification_repository
from app.interface.pagination import clamp_limit, decode_cursor
from app.interface.schemas.common import HEADER_CORRELATION_ID, Links, PageEnvelope

_LOG = structlog.get_logger(__name__)

_DEFAULT_LIMIT: Final[int] = 20
_NO_STORE: Final[str] = "no-store, no-cache, must-revalidate"
_NO_STORE_HEADERS: Final[dict[str, str]] = {
    "Cache-Control": _NO_STORE,
    "Vary": "Authorization",
}

router = APIRouter(prefix="/notifications", tags=["notifications"])

class NotificationView(BaseModel):
    """One notification row projected onto the wire, with minimal HATEOAS."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    notification_id: UUID
    event_type: str
    resource_type: str
    resource_id: UUID | None = None
    report_version_no: int | None = None
    title: str
    body: str
    severity: str
    created_at_utc: datetime
    read_at_utc: datetime | None = None
    is_unread: bool
    links: Links = Field(alias="_links")

    @classmethod
    def from_record(cls, record: NotificationRecord) -> "NotificationView":
        """Map a domain record by explicit field assignment — never ``__dict__``."""
        relations: dict[str, str] = {
            "self_link": f"/api/v1/notifications/{record.notification_id}"
        }
        if record.is_unread:
            relations["mark_read"] = (
                f"/api/v1/notifications/{record.notification_id}/read"
            )
        if record.resource_type == "report" and record.resource_id is not None:
            relations["resource"] = f"/api/v1/reports/{record.resource_id}"
        return cls(
            notification_id=record.notification_id,
            event_type=record.event_type,
            resource_type=record.resource_type,
            resource_id=record.resource_id,
            report_version_no=record.report_version_no,
            title=record.title,
            body=record.body,
            severity=record.severity,
            created_at_utc=record.created_at_utc,
            read_at_utc=record.read_at_utc,
            is_unread=record.is_unread,
            links=Links.build(**relations),
        )

class NotificationPageView(PageEnvelope["NotificationView"]):
    """Cursor envelope plus the badge count, so one poll serves list and bell."""

    unread_count: int = Field(ge=0)

class UnreadCountView(BaseModel):
    """Badge-only payload for the high-frequency poll."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    unread_count: int = Field(ge=0)

class MarkedReadCountView(BaseModel):
    """How many rows ``read-all`` actually transitioned."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    marked_read_count: int = Field(ge=0)

class MarkReadStatusView(BaseModel):
    """200 body when the row was already read and nothing was mutated."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["already_read"]

def _correlation_id(request: Request) -> str:
    """Resolve the request's correlation id for the structured log line."""
    value = getattr(request.state, "correlation_id", None) or request.headers.get(
        HEADER_CORRELATION_ID
    )
    return value if isinstance(value, str) else ""

def _apply_cache_policy(response: Response) -> None:
    """Forbid caching of per-user mutable notification state."""
    response.headers["Cache-Control"] = _NO_STORE
    response.headers["Vary"] = "Authorization"

@router.get("", response_model=NotificationPageView)
async def list_notifications(
    request: Request,
    response: Response,
    cursor: str | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1),
    unread_only: bool = Query(default=False),
    principal=Depends(current_principal),
    repository: NotificationRepository = Depends(provide_notification_repository),
) -> dict[str, Any]:
    """Page the caller's own notifications newest-first, echoing the badge count."""
    # The clamped value — never the caller's raw ``limit`` — is what reaches SQL.
    page_size = clamp_limit(limit, default=_DEFAULT_LIMIT)
    try:
        payload = decode_cursor(cursor)
    except ValueError as exc:
        # Same 400 vocabulary as the other cursor-paged routes; the cursor's HMAC
        # integrity tag is what rejects a forged or truncated value.
        raise HTTPException(status_code=400, detail="invalid_cursor") from exc

    page = await repository.list_for_user(
        user_id=principal.subject,
        cursor=payload,
        limit=page_size,
        unread_only=unread_only,
    )

    _apply_cache_policy(response)
    # Titles and bodies are never logged: they can embed entity names.
    _LOG.info(
        "notifications.listed",
        correlation_id=_correlation_id(request),
        user_id=principal.subject,
        count=len(page.items),
        unread_count=page.unread_count,
    )
    view = NotificationPageView(
        items=[NotificationView.from_record(record) for record in page.items],
        next_cursor=page.next_cursor,
        has_more=bool(page.has_more),
        unread_count=page.unread_count,
    )
    return view.model_dump(mode="json", by_alias=True)

@router.get("/unread-count", response_model=UnreadCountView)
async def get_unread_count(
    request: Request,
    response: Response,
    principal=Depends(current_principal),
    repository: NotificationRepository = Depends(provide_notification_repository),
) -> dict[str, Any]:
    """Answer the bell badge without a page payload — the hot read path."""
    count = await repository.unread_count(user_id=principal.subject)
    _apply_cache_policy(response)
    _LOG.info(
        "notifications.unread_count",
        correlation_id=_correlation_id(request),
        user_id=principal.subject,
        unread_count=count,
    )
    return UnreadCountView(unread_count=count).model_dump(mode="json")

@router.post("/read-all", response_model=MarkedReadCountView)
async def mark_all_read(
    request: Request,
    response: Response,
    principal=Depends(current_principal),
    repository: NotificationRepository = Depends(provide_notification_repository),
) -> dict[str, Any]:
    """Transition every unread row of this principal in one bounded statement.

    No request body is accepted: a client-supplied id list would re-open the
    object-level-authorization surface this endpoint exists to avoid.
    """
    count = await repository.mark_all_read(user_id=principal.subject)
    _apply_cache_policy(response)
    _LOG.info(
        "notifications.marked_read",
        correlation_id=_correlation_id(request),
        user_id=principal.subject,
        scope="all",
        marked_read_count=count,
    )
    return MarkedReadCountView(marked_read_count=count).model_dump(mode="json")

@router.post(
    "/{notification_id}/read",
    status_code=204,
    response_class=Response,
    response_model=None,
)
async def mark_read(
    notification_id: UUID,
    request: Request,
    principal=Depends(current_principal),
    repository: NotificationRepository = Depends(provide_notification_repository),
) -> Response:
    """Mark one owned notification read; safe to retry after a lost response.

    204 when the row transitioned, 200 ``already_read`` when it already was
    (``read_at_utc`` is never overwritten), 404 when it is missing or belongs to
    another principal.
    """
    result = await repository.mark_read(
        notification_id=notification_id, user_id=principal.subject
    )

    _LOG.info(
        "notifications.marked_read",
        correlation_id=_correlation_id(request),
        user_id=principal.subject,
        notification_id=str(notification_id),
        result=result.value,
    )

    if result is MarkReadResult.APPLIED:
        return Response(status_code=204, headers=dict(_NO_STORE_HEADERS))
    if result is MarkReadResult.ALREADY_READ:
        return JSONResponse(
            status_code=200,
            content=MarkReadStatusView(status="already_read").model_dump(),
            headers=dict(_NO_STORE_HEADERS),
        )
    if result is MarkReadResult.NOT_FOUND_OR_NOT_OWNED:
        # Existence-agnostic 404: the taxonomy handler owns the body copy.
        raise HTTPException(status_code=404, detail="notification_not_found")
    # An unmapped enum member must never fall through to a success answer.
    raise RuntimeError(f"unhandled mark-read result: {result!r}")
