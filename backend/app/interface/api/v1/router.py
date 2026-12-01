"""v1 API surface aggregator — the single composition root for ``/api/v1``.

Every sub-router is mounted here so ``main.py`` includes exactly one router;
middleware ordering, URL-path versioning (section 4.1) and the uniform
dependency stack therefore have one canonical assembly point. A future ``/v2``
arrives as a sibling module, never as an edit to this file. Pure composition:
zero business logic, no route declarations, no persistence or use-case access.

Auditability of the exemptions and guards that surround this surface:
* CORS origins are whitelisted (1-3 values) in ``Settings.cors_allow_origins``
  by ``main.py`` — no wildcard ``*`` is permitted, and none is added here;
* ``/docs`` and ``/openapi.json`` are registered by ``main.py`` only, gated on
  ``Settings.is_production``; this module never calls ``app.openapi()``;
* rate-limit and auth middleware exempt **only** ``AUTH_EXEMPT_PATHS`` below,
  matched by exact path equality — never by prefix or regex — so a sibling such
  as ``/api/v1/health/seed`` inherits no exemption;
* authorization is per-endpoint ``Depends`` inside each sub-router, backed by
  the default-deny route table in ``middleware/auth.py``. No
  ``APIRouter(dependencies=[...])`` guard is declared here on purpose: a global
  guard would force a credential onto ``/health`` and ``/auth/token``.
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import quote

from fastapi import APIRouter

from app.interface.api.v1 import (
    audit_logs,
    auth,
    configuration,
    data_sources,
    fiscal_calendars,
    health,
    jobs,
    notifications,
    reports,
    templates,
    users,
)
from app.interface.middleware.auth import EXEMPT_PATHS
from app.interface.schemas.common import Links

__all__ = [
    "API_PREFIX",
    "AUTH_EXEMPT_PATHS",
    "OPENAPI_VERSION",
    "api_router",
    "link_job_status",
    "link_related",
    "link_self",
]

# Single source of truth for the ``/metrics`` version label and OpenAPI
# ``info.version``; drift between the two is what makes deprecation notices
# unreliable, so the string lives in exactly one place.
OPENAPI_VERSION: Final[str] = "v1"

# Used only to build link hrefs. Route paths come from each sub-router's own
# prefix, and ``main.py`` mounts ``api_router`` under this same prefix.
API_PREFIX: Final[str] = "/api/v1"

# Re-exported so the whole exemption set is auditable from this one file;
# ``middleware/auth.py`` remains the authority and matches these by exact path.
AUTH_EXEMPT_PATHS: Final[frozenset[str]] = EXEMPT_PATHS

# Identifiers are interpolated into path segments, so non-conforming input is
# rejected rather than encoded (CWE-22 path traversal, CWE-79 reflected URL).
_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")


def _checked_id(value: str, field_name: str) -> str:
    """Return ``value`` if it is a safe opaque identifier, else raise."""
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} is not a valid resource identifier")
    return value


def link_self(report_id: str) -> Links:
    """Canonical self link for a stored report artifact."""
    return Links.build(self_link=f"{API_PREFIX}/reports/{_checked_id(report_id, 'report_id')}")


def link_related(report_id: str, job_id: str | None = None) -> Links:
    """Build the section 4.1 ``_links`` set for a report response payload.

    ``job_id`` is supplied only for 202 Accepted payloads, adding ``status_url``.
    Callers MUST filter privileged relations (``approve``, ``reject``,
    ``audit_trail``) against the requesting principal before attaching.
    """
    rid = _checked_id(report_id, "report_id")
    base = f"{API_PREFIX}/reports/{rid}"
    relations: dict[str, str] = {
        "self_link": base,
        "export": f"{base}/export",
        "approve": f"{base}/approve",
        "reject": f"{base}/reject",
        # Percent-encoded even after the allowlist check, so a future
        # relaxation of the id format cannot widen the query value.
        "audit_trail": f"{API_PREFIX}/audit-logs?resource_id={quote(rid, safe='')}",
    }
    if job_id is not None:
        relations["status_url"] = f"{API_PREFIX}/reports/jobs/{_checked_id(job_id, 'job_id')}"
    return Links.build(**relations)


def link_job_status(job_id: str) -> Links:
    """Navigation links for an async generation job (202 Accepted payloads)."""
    job_path = f"{API_PREFIX}/reports/jobs/{_checked_id(job_id, 'job_id')}"
    return Links.build(self_link=job_path, status_url=job_path)


api_router = APIRouter()

# Stable, non-alphabetical order keeps OpenAPI specs diffable. FastAPI merges
# these tags with each sub-router's own; matching is segment-wise, so the
# two-segment ``/reports/jobs/{job_id}`` can never be read as ``/reports/{id}``.
api_router.include_router(reports.router, tags=["reports"])
api_router.include_router(jobs.router, tags=["reports"])
api_router.include_router(templates.router, tags=["admin"])
api_router.include_router(audit_logs.router, tags=["audit"])
api_router.include_router(users.router, tags=["admin"])
api_router.include_router(auth.router, tags=["auth"])
api_router.include_router(health.router, tags=["system"])
api_router.include_router(configuration.router, tags=["admin"])
api_router.include_router(fiscal_calendars.router, tags=["admin"])
api_router.include_router(data_sources.router, tags=["admin"])
api_router.include_router(notifications.router, tags=["reports"])
