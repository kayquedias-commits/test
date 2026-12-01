"""Fiscal-calendar router (§2.4, §7, §9): period-picker reads plus Admin writes.

Interface Adapter only. It validates at the DTO boundary and delegates every
concern inward to ``ManageConfigurationUseCase``: the versioned ``superseded_by``
write, the audit outbox append, ``CalendarUpdated`` emission and the fiscal-LRU
invalidation all live below this boundary, so no business rule, cache client or
persistence type appears here. Reads are pure queries any authenticated
principal may issue (the wizard's FiscalPeriodPicker needs them); the write is
the Admin-only command. No ``try/except`` by design: ``NotFoundError``,
``InsufficientPermissionError`` and validation failures propagate to the
RFC 7807 handlers in ``interface/errors.py``, which own status, copy and
``correlation_id`` shaping — the 404 copy there is existence-agnostic.

Assumed: ``"configuration.write"`` is not in the closed permission vocabulary
(``require_permission`` raises on it), so calendar writes carry the canonical
Admin action ``configuration.manage``; fiscal calendars are org-wide config
shared across jurisdictions (no per-principal jurisdiction filter — flag to
compliance if jurisdiction partitioning is ever required).

Expected caller contract (enforced by middleware, not here): calendar writes
carry the stricter admin write rate limit (5/min) and the request body cap; the
DTO's period/holiday bounds already keep a conforming payload far below both.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from app.dependencies import manage_configuration
from app.interface.middleware.auth import (
    ACTION_CONFIGURATION_MANAGE,
    AuthenticatedPrincipal,
    current_principal,
    require_permission,
)
from app.interface.schemas.configuration_dto import (
    FiscalCalendarDTO,
    from_domain_fiscal_calendar,
)

# Same alphabet as the use case's own calendar-id check: a non-conforming
# identifier is answered as absent (existence-agnostic 404, CWE-22/CWE-204)
# instead of erroring deeper in the stack.
_CALENDAR_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

# Matches the use case's 300 s fiscal-LRU TTL (§7.1). Never ``public``:
# calendars are organization-internal configuration (CWE-525 family).
_READ_CACHE = "private, max-age=300, no-transform"
_NO_STORE = "no-store, no-cache, must-revalidate"

router = APIRouter(prefix="/fiscal-calendars", tags=["fiscal-calendars"])

def _correlation_id(request: Request) -> str:
    """Return the request's correlation id for the audit linkage, if bound."""
    value = getattr(request.state, "correlation_id", None)
    return value if isinstance(value, str) else ""

def _checked_id(value: str) -> str:
    """Return ``value`` as an opaque calendar id, or answer 404 uniformly."""
    if _CALENDAR_ID_RE.fullmatch(value) is None:
        raise HTTPException(status_code=404, detail="fiscal_calendar_not_found")
    return value

async def _maybe_await(value: Any) -> Any:
    """Await the result if the use-case method is a coroutine, else pass through."""
    if inspect.isawaitable(value):
        return await value
    return value

def _invoke(fn: Callable[..., Any], **candidates: Any) -> Any:
    """Call ``fn`` with only the candidate keywords its signature declares.

    Keeps this adapter correct against either calendar-API spelling the use case
    exposes (entity+actor vs key+id+correlation), mirroring the sibling
    routers' resolve-against-the-injected-callable posture.
    """
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return fn(**candidates)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(**candidates)
    return fn(**{k: v for k, v in candidates.items() if k in params})

def _to_dto(item: Any) -> FiscalCalendarDTO:
    """Project a calendar onto its wire DTO via the schema module's mapper.

    A cache projection may arrive as a plain mapping, in which case the DTO's
    own ``from_attributes`` path applies; anything else is the domain aggregate.
    """
    if isinstance(item, FiscalCalendarDTO):
        return item
    if isinstance(item, Mapping):
        return FiscalCalendarDTO.model_validate(dict(item))
    return from_domain_fiscal_calendar(item)

def _apply_cache_policy(response: Response, value: str) -> None:
    """Stamp cache directives; ``private`` keeps org config out of shared caches."""
    response.headers["Cache-Control"] = value
    response.headers["Vary"] = "Authorization"

@router.get("", response_model=list[FiscalCalendarDTO])
async def list_fiscal_calendars(
    request: Request,
    response: Response,
    use_case=Depends(manage_configuration),
    _principal: AuthenticatedPrincipal = Depends(current_principal),
) -> list[dict[str, Any]]:
    """List the active calendars that drive the FiscalPeriodPicker and admin grid.

    Bounded per-jurisdiction set, so no pagination per the §4.1 offset guidance;
    served from the use case's in-process LRU on warm paths.
    """
    rows = (
        await _maybe_await(
            _invoke(use_case.list_calendars, correlation_id=_correlation_id(request))
        )
        or []
    )
    _apply_cache_policy(response, _READ_CACHE)
    return [_to_dto(row).model_dump(mode="json", by_alias=True) for row in rows]

@router.get("/{calendar_id}", response_model=FiscalCalendarDTO)
async def get_fiscal_calendar(
    calendar_id: str,
    request: Request,
    response: Response,
    use_case=Depends(manage_configuration),
    _principal: AuthenticatedPrincipal = Depends(current_principal),
) -> dict[str, Any]:
    """Read one calendar by id; a missing record surfaces as the 404 problem body."""
    calendar = await _maybe_await(
        _invoke(
            use_case.get_calendar,
            calendar_id=_checked_id(calendar_id),
            correlation_id=_correlation_id(request),
        )
    )
    if calendar is None:
        raise HTTPException(status_code=404, detail="fiscal_calendar_not_found")
    _apply_cache_policy(response, _READ_CACHE)
    return _to_dto(calendar).model_dump(mode="json", by_alias=True)

@router.put("/{calendar_id}", response_model=FiscalCalendarDTO, status_code=200)
async def put_fiscal_calendar(
    calendar_id: str,
    body: FiscalCalendarDTO,
    request: Request,
    response: Response,
    use_case=Depends(manage_configuration),
    principal: AuthenticatedPrincipal = Depends(
        require_permission(ACTION_CONFIGURATION_MANAGE)
    ),
) -> dict[str, Any]:
    """Create or replace a calendar (full-resource PUT, idempotent in effect).

    Boundary validation has already run before this body executes: the DTO
    forbids unknown fields, bounds ``fy_start_month`` to 1..12, admits only
    constructable IANA ``cutoff_tz`` strings and caps periods/holidays. The
    versioned write, audit outbox append and ``CalendarUpdated`` LRU
    invalidation are the use case's transaction, not this adapter's; a
    concurrent-modification conflict propagates untouched to the 409 handler.
    """
    record = await _maybe_await(
        _invoke(
            use_case.upsert_calendar,
            calendar_id=_checked_id(calendar_id),
            calendar=body,
            jurisdiction=body.jurisdiction,
            actor=principal,
            actor_id=principal.subject,
            correlation_id=_correlation_id(request),
        )
    )
    _apply_cache_policy(response, _NO_STORE)
    return _to_dto(record).model_dump(mode="json", by_alias=True)
