"""Authentication and authorization middleware (Module D, Interface Adapters).

Framework isolation (section 3.1): this adapter asks the ``IdentityProviderPort``
yes/no questions (verified claims, revocation, step-up) and delegates every
capability decision to ``PermissionService``. JWKS retrieval/caching, ``aud``/``iss``
binding, ``acr``/``amr`` interpretation and revocation polling all live in the
infrastructure adapter bound at composition time, so ``jwt``/``authlib``/``httpx``
are structurally unreachable from this module (architecture-guard test).

Request contract:
* exempt routes (health, metrics, token exchange/refresh) and CORS preflight pass
  through untouched; every other route must appear in ``_ROUTES`` or it is denied —
  default-deny is the allowlist posture of section 5.3;
* credentials are the ``Authorization: Bearer`` header or the httpOnly *access*
  cookie (section 4.6). The refresh cookie is never an access credential;
* ``AuthenticatedPrincipal`` and ``RlsScope`` derive **exclusively** from verified
  claims — client identity headers are stripped before dispatch and reported
  (section 5.2 "Client-supplied role flags ignored", CWE-807);
* ``step_up_required`` is evaluated **before** ``is_revoked``, per the port's
  normative ordering, so revocation fail-open cannot reach a privileged route.

Composition root is responsible for ``app.state.identity_provider`` and
``app.state.permission_service`` before routers mount; the reusable dependencies
below resolve through those attributes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Awaitable, Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any, MutableMapping

from app.application.ports.identity_provider_port import (
    MAX_TOKEN_STRING_BYTES,
    AccessTokenExpiredError,
    AccessTokenInvalidError,
    IdentityProviderPort,
    IdentityProviderUnavailableError,
    PrincipalClaims,
    PrivilegedOperation,
    StepUpRequiredError,
)
from app.application.services.permissions import ACTION_VOCABULARY, PermissionService
from app.config import Settings
from app.interface.middleware.correlation_id import bind_log_context, get_correlation_id
from app.interface.schemas.common import (
    HEADER_CORRELATION_ID,
    PROBLEM_JSON_MEDIA_TYPE,
    RedirectContext,
)

Scope = MutableMapping[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

logger = logging.getLogger(__name__)

STATE_PRINCIPAL = "principal"
STATE_CLAIMS = "claims"
STATE_RLS_SCOPE = "rls_scope"
STATE_AUTH_OUTCOME = "auth_outcome"

# Assumed: Settings exposes no cookie-name field, so carrier names are contract
# constants here. Exact-name match only — a shared-prefix refresh cookie can never
# be read as an access credential (section 4.6 token confusion).
ACCESS_TOKEN_COOKIE_NAME = "access_token"
REFRESH_TOKEN_COOKIE_NAME = "refresh_token"

# Fixed constant, never derived from request data (no redirect manipulation).
STEP_UP_RECOVERY_HINT = "POST /api/v1/auth/mfa/step-up"

# The port guarantees the 5 s ceiling; ``asyncio.wait_for`` re-asserts it locally so
# a misbehaving adapter cannot consume the request's budget (bulkhead, section 3.4).
_DEFAULT_REVOCATION_BUDGET_S = 5.0

# Exact allowlists. A traversal-encoded path matches neither an exemption nor a
# route pattern, so it fails closed instead of slipping past both.
EXEMPT_PATHS = frozenset(
    {
        "/health",
        "/api/v1/health",
        "/metrics",
        "/api/v1/auth/token",
        "/api/v1/auth/refresh",
    }
)
_EXEMPT_NORMALIZED = frozenset(path.rstrip("/") or "/" for path in EXEMPT_PATHS)

# Identity material a client is never allowed to assert (CWE-807).
_FORGERY_HEADERS = frozenset(
    {
        "x-roles",
        "x-role",
        "x-jurisdiction",
        "x-authorized-accounts",
        "x-authorized-entities",
        "x-account-ids",
        "x-entity-ids",
        "x-privileged",
        "x-scopes",
        "x-permissions",
        "x-admin",
        "x-user-id",
        "x-subject",
    }
)

# Keys that would place a credential in a URL, and therefore in access logs,
# browser history and Referer headers (CWE-598).
_QUERY_CREDENTIAL_KEYS = frozenset({"token", "access_token", "jwt", "id_token"})

_ID_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._:\-]{0,63}"

# Canonical action names. The authoritative vocabulary is the domain ``Permission``
# enum re-exported as ``ACTION_VOCABULARY``; the constructor logs an ERROR naming any
# route whose action is absent from it, and the check path denies it (fail closed).
ACTION_GENERATE = "report.generate"
ACTION_VIEW = "report.view"
ACTION_APPROVE = "report.approve"
ACTION_REJECT = "report.reject"
ACTION_EXPORT = "report.export"
ACTION_DELETE = "report.delete"
ACTION_TEMPLATE_VIEW = "template.view"
ACTION_TEMPLATE_MANAGE = "template.manage"
ACTION_AUDIT_VIEW = "audit.view"
ACTION_ROLE_ASSIGN = "user.role_assign"
ACTION_DATASOURCE_MANAGE = "data_source.manage"
ACTION_CONFIGURATION_MANAGE = "configuration.manage"


@dataclass(frozen=True, slots=True)
class RouteRequirement:
    """Declared protection for one route: capability plus optional step-up operation."""

    name: str
    methods: frozenset[str]
    pattern: re.Pattern[str]
    action: str | None
    operation: PrivilegedOperation | None = None

    def matches(self, path: str, method: str) -> bool:
        """True when ``method`` is declared and ``path`` fully matches the pattern."""
        if method not in self.methods:
            return False
        return self.pattern.fullmatch(path) is not None


# Order is significant: the specific literals precede the ``/{id}`` patterns so that
# ``/reports/jobs/{id}`` is never read as a report id.
_ROUTES: tuple[RouteRequirement, ...] = (
    RouteRequirement(
        "reports.generate",
        frozenset({"POST"}),
        re.compile(r"^/api/v1/reports/generate/?$"),
        ACTION_GENERATE,
    ),
    RouteRequirement(
        "reports.job_status",
        frozenset({"GET"}),
        re.compile(rf"^/api/v1/reports/jobs/{_ID_SEGMENT}/?$"),
        ACTION_VIEW,
    ),
    RouteRequirement(
        "reports.approve",
        frozenset({"POST"}),
        re.compile(rf"^/api/v1/reports/{_ID_SEGMENT}/approve/?$"),
        ACTION_APPROVE,
    ),
    RouteRequirement(
        "reports.reject",
        frozenset({"POST"}),
        re.compile(rf"^/api/v1/reports/{_ID_SEGMENT}/reject/?$"),
        ACTION_REJECT,
    ),
    RouteRequirement(
        "reports.export",
        frozenset({"POST"}),
        re.compile(rf"^/api/v1/reports/{_ID_SEGMENT}/export/?$"),
        ACTION_EXPORT,
    ),
    RouteRequirement(
        "reports.delete",
        frozenset({"DELETE"}),
        re.compile(rf"^/api/v1/reports/{_ID_SEGMENT}/?$"),
        ACTION_DELETE,
        PrivilegedOperation.REPORT_DELETION,
    ),
    RouteRequirement(
        "reports.list", frozenset({"GET"}), re.compile(r"^/api/v1/reports/?$"), ACTION_VIEW
    ),
    RouteRequirement(
        "reports.retrieve",
        frozenset({"GET"}),
        re.compile(rf"^/api/v1/reports/{_ID_SEGMENT}/?$"),
        ACTION_VIEW,
    ),
    RouteRequirement(
        "templates.list",
        frozenset({"GET"}),
        re.compile(r"^/api/v1/templates/?$"),
        ACTION_TEMPLATE_VIEW,
    ),
    RouteRequirement(
        "templates.retrieve",
        frozenset({"GET"}),
        re.compile(rf"^/api/v1/templates/{_ID_SEGMENT}/?$"),
        ACTION_TEMPLATE_VIEW,
    ),
    RouteRequirement(
        "templates.create",
        frozenset({"POST"}),
        re.compile(r"^/api/v1/templates/?$"),
        ACTION_TEMPLATE_MANAGE,
    ),
    RouteRequirement(
        "templates.update",
        frozenset({"PATCH", "PUT"}),
        re.compile(rf"^/api/v1/templates/{_ID_SEGMENT}/?$"),
        ACTION_TEMPLATE_MANAGE,
    ),
    RouteRequirement(
        "audit_logs.query",
        frozenset({"GET"}),
        re.compile(r"^/api/v1/audit-logs/?$"),
        ACTION_AUDIT_VIEW,
    ),
    RouteRequirement(
        "users.assign_roles",
        frozenset({"POST"}),
        re.compile(rf"^/api/v1/users/{_ID_SEGMENT}/roles/?$"),
        ACTION_ROLE_ASSIGN,
        PrivilegedOperation.ROLE_ASSIGNMENT,
    ),
    # Reading one's own permission set needs no capability beyond a valid principal;
    # naming one would invent a vocabulary entry.
    RouteRequirement(
        "users.permissions",
        frozenset({"GET"}),
        re.compile(rf"^/api/v1/users/{_ID_SEGMENT}/permissions/?$"),
        None,
    ),
    RouteRequirement(
        "data_sources.update",
        frozenset({"PATCH", "PUT"}),
        re.compile(rf"^/api/v1/data-sources/{_ID_SEGMENT}/?$"),
        ACTION_DATASOURCE_MANAGE,
        PrivilegedOperation.DATA_SOURCE_CREDENTIAL_EDIT,
    ),
    RouteRequirement(
        "configuration.role_matrix",
        frozenset({"PUT", "PATCH"}),
        re.compile(r"^/api/v1/configuration/permissions/?$"),
        ACTION_CONFIGURATION_MANAGE,
        PrivilegedOperation.ROLE_MATRIX_WRITE,
    ),
    # Authenticated but capability-free: any valid principal may raise its own
    # step-up challenge, which is what makes the 403 recovery path reachable.
    RouteRequirement(
        "auth.mfa_step_up",
        frozenset({"POST"}),
        re.compile(r"^/api/v1/auth/mfa/step-up/?$"),
        None,
    ),
)

_ROUTES_BY_NAME: Mapping[str, RouteRequirement] = {route.name: route for route in _ROUTES}

# Fixed generic copy: never exception text, never role names, never another
# principal's data (sections 3.4, 5.2; CWE-200). (status, title, detail)
_PROBLEM_COPY: Mapping[str, tuple[int, str, str]] = {
    "AUTH_MISSING_CREDENTIAL": (
        401,
        "Authentication Required",
        "A valid access credential is required.",
    ),
    "AUTH_TOKEN_INVALID": (
        401,
        "Authentication Required",
        "The access token could not be validated.",
    ),
    "AUTH_TOKEN_EXPIRED": (
        401,
        "Session Expired",
        "Access token has expired. Re-authenticate to continue.",
    ),
    "AUTH_TOKEN_REVOKED": (
        401,
        "Session Ended",
        "This session has been revoked. Re-authenticate to continue.",
    ),
    "AUTH_IDP_UNAVAILABLE": (
        401,
        "Authentication Required",
        "Identity verification is unavailable. Retry shortly.",
    ),
    "AUTH_ROUTE_UNDECLARED": (
        403,
        "Forbidden",
        "This endpoint is not authorized for this principal.",
    ),
    "AUTH_INSUFFICIENT_PERMISSION": (
        403,
        "Permission Denied",
        "This action requires a capability this session does not hold.",
    ),
    "AUTH_MFA_STEP_UP_REQUIRED": (
        403,
        "Additional Verification Required",
        "This operation requires multi-factor step-up.",
    ),
}

_MAX_DETAIL_CHARS = 512
_MAX_BODY_BYTES = 4096


@dataclass(frozen=True, slots=True)
class RlsScope:
    """Row-level scope placed on ``request.state`` for the repository layer.

    Field order and tri-state semantics mirror ``RlsPredicate`` exactly: ``None``
    means the principal carries no restriction row on that dimension (no narrowing —
    emphatically not "all accounts"), ``frozenset()`` is an explicit deny-all, a
    populated set is only the listed opaque ids. Claims are copied 1:1: never widened,
    never a ``"*"`` sentinel, never SQL text (section 5.2).
    """

    authorized_account_ids: frozenset[str] | None
    jurisdiction: str | None
    entity_ids: frozenset[str] | None

    def __post_init__(self) -> None:
        # Same refusal as RlsPredicate: type confusion would reach a bind parameter.
        for name in ("authorized_account_ids", "entity_ids"):
            identifiers = getattr(self, name)
            if identifiers is not None and not all(
                isinstance(identifier, str) for identifier in identifiers
            ):
                raise ValueError(f"{name} must contain only strings")

    @property
    def narrows_rows(self) -> bool:
        """Whether at least one dimension narrows visibility."""
        return (
            self.authorized_account_ids is not None
            or self.jurisdiction is not None
            or self.entity_ids is not None
        )


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Verified identity handed to routers and use cases; claim-derived only."""

    subject: str
    roles: frozenset[str]
    jurisdiction: str
    authorized_account_ids: frozenset[str]
    authorized_entity_ids: frozenset[str]
    scopes: frozenset[str]
    is_privileged_session: bool
    correlation_id: str
    token_grants: frozenset[str] = frozenset()

    @property
    def sub(self) -> str:
        """JWT-style alias read by the rate limiter's per-``sub`` buckets."""
        return self.subject

    @property
    def user_id(self) -> str:
        """Alias used by ``PermissionService``'s denial logging."""
        return self.subject

    @property
    def is_active(self) -> bool:
        """An accepted credential is active; expiry/revocation already gated it."""
        return True

    def effective_permissions(self) -> frozenset[str]:
        """Grants asserted by the token; ``PermissionService`` unions the role matrix."""
        return self.token_grants


@dataclass(frozen=True, slots=True)
class _PermissionSubject:
    """Claim-derived view of the principal for ``PermissionService``.

    ``PermissionService.effective_permissions`` calls back into the object it is
    handed (``effective_permissions``, ``roles``, ``is_active``) and the ``User``
    aggregate normally supplies ``can``; this shim supplies the same primitives from
    verified claims only, so neither a client header nor a request object can
    contribute to a decision. It intentionally holds no domain invariants: the
    capability decision remains the service's role-matrix + vocabulary check, this
    object only refuses structurally impossible combinations.
    """

    user_id: str
    roles: frozenset[str]
    jurisdiction: str
    token_grants: frozenset[str] = field(default_factory=frozenset)

    @property
    def is_active(self) -> bool:
        """Freshness is decided by verification/revocation, not here."""
        return True

    def effective_permissions(self) -> frozenset[str]:
        """Return token-asserted grants; the service merges the role matrix on top."""
        return self.token_grants

    def can(self, action: object, resource: object) -> bool:
        """Aggregate-side structural gate: resource must be the action's own segment."""
        if not isinstance(action, str) or not isinstance(resource, str):
            return False
        if not self.roles:
            # An identity with no role class holds no role-derived grant.
            return False
        return action.split(".", 1)[0] == resource


def _log(level: int, event: str, **fields: Any) -> None:
    """Structured JSON line; user-controlled values are never interpolated raw."""
    payload = {"event": event, "level": logging.getLevelName(level), **fields}
    logger.log(level, json.dumps(payload, ensure_ascii=True, default=str))


def _header(scope: Mapping[str, Any], name: str) -> str | None:
    """Return the last value of a (lowercased) request header, or ``None``."""
    wanted = name.lower()
    found: str | None = None
    for item in scope.get("headers") or ():
        try:
            raw_name, raw_value = item[0], item[1]
        except (TypeError, IndexError):
            continue
        if bytes(raw_name).decode("latin-1").lower() == wanted:
            found = bytes(raw_value).decode("latin-1")
    return found


def _cookies(scope: Mapping[str, Any]) -> Mapping[str, str]:
    """Parse the ``Cookie`` header into exact-name pairs (no prefix matching)."""
    raw = _header(scope, "cookie")
    if not raw:
        return {}
    parsed: dict[str, str] = {}
    for pair in raw.split(";"):
        name, separator, value = pair.strip().partition("=")
        if separator and name:
            parsed.setdefault(name, value)
    return parsed


def _query_keys(scope: Mapping[str, Any]) -> frozenset[str]:
    """Return the query-string parameter names present on the request."""
    raw = scope.get("query_string") or b""
    if isinstance(raw, bytes):
        raw = raw.decode("latin-1")
    return frozenset(pair.partition("=")[0].lower() for pair in str(raw).split("&") if pair)


def _strip_forgery_headers(scope: Scope) -> bool:
    """Remove client-asserted identity headers from the scope; report any hit."""
    headers = list(scope.get("headers") or [])
    kept = [
        (bytes(name), bytes(value))
        for name, value in headers
        if bytes(name).decode("latin-1").lower() not in _FORGERY_HEADERS
    ]
    if len(kept) == len(headers):
        return False
    scope["headers"] = kept
    return True


def _extract_token(scope: Mapping[str, Any]) -> str | None:
    """Return the bearer token, else the access cookie, else ``None``.

    The ``Authorization`` header wins outright when both carriers exist and a
    malformed bearer value is *not* allowed to fall through to the cookie; the
    refresh cookie is never consulted as an access credential.
    """
    authorization = _header(scope, "authorization")
    if authorization:
        scheme, separator, candidate = authorization.partition(" ")
        if separator and scheme.lower() == "bearer":
            token = candidate.strip()
            if token and len(token.encode("utf-8")) <= MAX_TOKEN_STRING_BYTES:
                return token
        return None

    access_cookie = _cookies(scope).get(ACCESS_TOKEN_COOKIE_NAME)
    if access_cookie:
        token = access_cookie.strip()
        if token and len(token.encode("utf-8")) <= MAX_TOKEN_STRING_BYTES:
            return token
    return None


def _claim_text(claims: PrincipalClaims, name: str) -> str:
    """Read one scalar claim, normalizing absent/blank to the empty string."""
    value = getattr(claims, name, None)
    return value.strip() if isinstance(value, str) else ""


def _claim_set(claims: PrincipalClaims, name: str) -> frozenset[str]:
    """Read one collection claim as a frozen set; a scalar reads as empty, never widened."""
    value = getattr(claims, name, None)
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        return frozenset()
    return frozenset(
        item.strip() for item in value if isinstance(item, str) and item.strip()
    )


def _claim_optional_set(claims: PrincipalClaims, name: str) -> frozenset[str] | None:
    """Read a restriction claim preserving the absent-vs-empty distinction.

    Absent means "no narrowing"; an empty collection is an explicit deny-all.
    Collapsing the two either widens access or locks the principal out.
    """
    if getattr(claims, name, None) is None:
        return None
    return _claim_set(claims, name)


def _principal_from_claims(
    claims: PrincipalClaims,
    *,
    correlation_id: str,
    step_up_acr_values: frozenset[str],
) -> AuthenticatedPrincipal:
    """Project verified claims onto the principal exposed to routers (no widening)."""
    return AuthenticatedPrincipal(
        subject=_claim_text(claims, "subject"),
        roles=_claim_set(claims, "roles"),
        jurisdiction=_claim_text(claims, "jurisdiction"),
        authorized_account_ids=_claim_set(claims, "authorized_account_ids"),
        authorized_entity_ids=_claim_set(claims, "authorized_entity_ids"),
        scopes=_claim_set(claims, "scopes"),
        # Assumed: Settings exposes no step-up ACR allow-list for the interface tier
        # (the port keeps that policy in the adapter), so membership of the injected
        # allow-list is the only derivation — no additional heuristics.
        is_privileged_session=_claim_text(claims, "acr") in step_up_acr_values,
        correlation_id=correlation_id,
        token_grants=_claim_set(claims, "permissions"),
    )


def _rls_scope_from_claims(claims: PrincipalClaims) -> RlsScope:
    """Build the row-level scope 1:1 from claims; no widening, no sentinels."""
    return RlsScope(
        authorized_account_ids=_claim_optional_set(claims, "authorized_account_ids"),
        jurisdiction=_claim_text(claims, "jurisdiction") or None,
        entity_ids=_claim_optional_set(claims, "authorized_entity_ids"),
    )


def _resource_of(action: str) -> str:
    """Resource type is the action's first dotted segment, as the service expects."""
    return action.split(".", 1)[0]


def _redirect_context(scope: Mapping[str, Any]) -> str | None:
    """Encode the resume pointer for a 401, or ``None`` when it cannot be shaped.

    base64url is an encoding, not a confidentiality control: only the shared model's
    allowlisted method/path fields are carried — never a body, cookie or token.
    ``body_ref`` stays absent because reading the request body here would buffer a
    streaming request; the idempotency layer owns any body digest.
    """
    path = str(scope.get("path", ""))
    method = str(scope.get("method", "GET")).upper()
    if not path.startswith("/api/v1/"):
        return None
    try:
        return RedirectContext(method=method, path=path, body_ref=None).to_header()
    except Exception:
        # A path the shared model rejects, or a header over the size cap: ship the
        # 401 without a resume pointer rather than failing the response.
        return None


def _problem_body(code: str, correlation_id: str, **extra: Any) -> bytes:
    """Serialize the bounded RFC 7807 body for an ``AUTH_*`` code."""
    status, title, detail = _PROBLEM_COPY.get(code) or _PROBLEM_COPY["AUTH_TOKEN_INVALID"]
    payload: dict[str, Any] = {
        "type": f"/errors/{code.lower().replace('_', '-')}",
        "title": title,
        "status": status,
        "detail": detail[:_MAX_DETAIL_CHARS],
        "error_code": code,
        "correlation_id": correlation_id[:64],
    }
    for key, value in extra.items():
        if value is not None:
            payload[key] = str(value)[:_MAX_DETAIL_CHARS]

    body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    if len(body) > _MAX_BODY_BYTES:
        payload.pop("recovery_hint", None)
        payload.pop("missing_capability", None)
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    return body


class AuthMiddleware:
    """Pure ASGI credential, revocation, step-up and permission gate.

    Not ``BaseHTTPMiddleware``: streaming export responses must pass through
    unbuffered, so the pass-through path does not wrap ``send`` at all.
    """

    def __init__(
        self,
        app: ASGIApp,
        identity_provider: IdentityProviderPort,
        permission_service: PermissionService,
        settings: Settings | None = None,
        step_up_acr_values: Iterable[str] = (),
    ) -> None:
        self.app = app
        self.identity_provider = identity_provider
        self.permission_service = permission_service
        self.step_up_acr_values = frozenset(
            value for value in step_up_acr_values if isinstance(value, str) and value.strip()
        )
        self._revocation_budget_s = float(
            getattr(settings, "REVOCATION_CHECK_WINDOW_SECONDS", _DEFAULT_REVOCATION_BUDGET_S)
            or _DEFAULT_REVOCATION_BUDGET_S
        )
        for route in _ROUTES:
            if route.action is not None and route.action not in ACTION_VOCABULARY:
                # Drift signal only: the check path already denies an action outside
                # the vocabulary, so boot is not aborted.
                _log(
                    logging.ERROR,
                    "auth_route_action_unknown",
                    route=route.name,
                    action=route.action,
                )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()

        # A preflight carries no credential by design; the CORS layer owns origin
        # validation before this middleware is reached.
        if method == "OPTIONS" or self._is_exempt(path):
            await self.app(scope, receive, send)
            return

        correlation_id = get_correlation_id()
        if _strip_forgery_headers(scope):
            # Reconnaissance signal for the compliance officer's audit review.
            _log(
                logging.WARNING,
                "ignored_client_identity_header",
                correlation_id=correlation_id,
                path=path[:256],
            )

        if _QUERY_CREDENTIAL_KEYS & _query_keys(scope):
            # Same shaping as any invalid credential: the response never confirms
            # whether the value was well formed (CWE-598, CWE-204).
            _log(logging.WARNING, "token_in_query_parameter", correlation_id=correlation_id)
            await self._deny(send, scope, "AUTH_TOKEN_INVALID", correlation_id)
            return

        token = _extract_token(scope)
        if token is None:
            await self._deny(send, scope, "AUTH_MISSING_CREDENTIAL", correlation_id)
            return

        try:
            claims = await self.identity_provider.verify_access_token(token)
        except AccessTokenExpiredError:
            await self._deny(send, scope, "AUTH_TOKEN_EXPIRED", correlation_id)
            return
        except (AccessTokenInvalidError, IdentityProviderUnavailableError) as exc:
            # Verification never degrades: a token we cannot validate is simply
            # unauthorized, and there is no "last good decision" to fall back to.
            if isinstance(exc, IdentityProviderUnavailableError):
                _log(
                    logging.WARNING,
                    "identity_verification_unavailable",
                    correlation_id=correlation_id,
                )
            await self._deny(send, scope, "AUTH_TOKEN_INVALID", correlation_id)
            return
        except Exception:
            # Unexpected adapter fault: deny without echoing anything about it.
            _log(logging.ERROR, "identity_verification_failed", correlation_id=correlation_id)
            await self._deny(send, scope, "AUTH_IDP_UNAVAILABLE", correlation_id)
            return

        principal = _principal_from_claims(
            claims,
            correlation_id=correlation_id,
            step_up_acr_values=self.step_up_acr_values,
        )
        state = self._state(scope)
        state[STATE_PRINCIPAL] = principal
        state[STATE_CLAIMS] = claims
        state[STATE_RLS_SCOPE] = _rls_scope_from_claims(claims)

        # Subject only — token material, ``acr``/``amr`` values and cookie contents
        # never enter the log pipeline (section 8.1). Unknown context keys are refused
        # by the logging allowlist and must not fail the request.
        with suppress(Exception):
            bind_log_context(user_id=principal.subject)
        _log(
            logging.DEBUG,
            "auth_principal_resolved",
            correlation_id=correlation_id,
            roles_count=len(principal.roles),
            accounts_count=len(principal.authorized_account_ids),
        )

        requirement = self._requirement_for(scope, path, method)
        if requirement is None:
            # Fail closed with 403, never 404: an undeclared route must stay
            # indistinguishable from an unauthorized one (CWE-862/863).
            await self._deny(send, scope, "AUTH_ROUTE_UNDECLARED", correlation_id)
            return

        if requirement.operation is not None and await self._step_up_required(
            claims, requirement.operation
        ):
            await self._deny(
                send,
                scope,
                "AUTH_MFA_STEP_UP_REQUIRED",
                correlation_id,
                recovery_hint=STEP_UP_RECOVERY_HINT,
            )
            return

        if await self._is_revoked(claims, correlation_id):
            await self._deny(send, scope, "AUTH_TOKEN_REVOKED", correlation_id)
            return

        if requirement.action is not None and not self._allowed(principal, requirement):
            await self._deny(
                send,
                scope,
                "AUTH_INSUFFICIENT_PERMISSION",
                correlation_id,
                # The capability string comes from the server-side table, never from
                # the client, so it cannot be used to probe the permission matrix.
                missing_capability=requirement.action,
            )
            return

        state[STATE_AUTH_OUTCOME] = "granted"
        await self.app(scope, receive, send)

    @staticmethod
    def _state(scope: Scope) -> MutableMapping[str, Any]:
        """Return a writable ``scope['state']``, materializing one if unwired."""
        state = scope.get("state")
        if isinstance(state, MutableMapping):
            return state
        state = dict(state) if isinstance(state, Mapping) else {}
        scope["state"] = state
        return state

    @staticmethod
    def _is_exempt(path: str) -> bool:
        """Exact-match exemption on the raw path; traversal forms never exempt."""
        lowered = path.lower()
        if ".." in lowered or "%2e" in lowered:
            return False
        return lowered.rstrip("/") in _EXEMPT_NORMALIZED

    @staticmethod
    def _requirement_for(
        scope: Mapping[str, Any], path: str, method: str
    ) -> RouteRequirement | None:
        """Resolve declared protection, preferring the matched route's own name."""
        name = getattr(scope.get("route"), "name", None)
        if isinstance(name, str) and name in _ROUTES_BY_NAME:
            declared = _ROUTES_BY_NAME[name]
            return declared if not declared.methods or method in declared.methods else None
        for requirement in _ROUTES:
            if requirement.matches(path, method):
                return requirement
        return None

    async def _step_up_required(
        self, claims: PrincipalClaims, operation: PrivilegedOperation
    ) -> bool:
        """Ask the port whether this session lacks the assertion ``operation`` needs.

        Local and I/O-free by port contract, so it stays enforced during an IdP
        outage; an inability to answer denies — privileged writes fail closed.
        """
        try:
            return bool(await self.identity_provider.step_up_required(claims, operation))
        except StepUpRequiredError:
            return True
        except Exception:
            _log(
                logging.ERROR,
                "step_up_check_unavailable",
                operation=operation.value,
                correlation_id=get_correlation_id(),
            )
            return True

    async def _is_revoked(self, claims: PrincipalClaims, correlation_id: str) -> bool:
        """Cached revocation view inside a hard local budget.

        Reached only for non-privileged routes (step-up is evaluated first), so the
        documented fail-open on a failed or late check cannot widen privileged
        access (section 4.4 active-session continuity).
        """
        try:
            return bool(
                await asyncio.wait_for(
                    self.identity_provider.is_revoked(claims),
                    timeout=self._revocation_budget_s,
                )
            )
        except asyncio.TimeoutError:
            _log(
                logging.WARNING,
                "revocation_check_degraded",
                reason="budget_exceeded",
                cached_decision=False,
                correlation_id=correlation_id,
            )
            return False
        except Exception:
            _log(
                logging.WARNING,
                "revocation_check_degraded",
                reason="check_failed",
                cached_decision=False,
                correlation_id=correlation_id,
            )
            return False

    def _allowed(self, principal: AuthenticatedPrincipal, requirement: RouteRequirement) -> bool:
        """Delegate the capability decision to the single authorization authority."""
        action = requirement.action or ""
        try:
            allowed = bool(
                self.permission_service.can(
                    _PermissionSubject(
                        user_id=principal.subject,
                        roles=principal.roles,
                        jurisdiction=principal.jurisdiction,
                        token_grants=principal.token_grants,
                    ),
                    action,
                    _resource_of(action),
                )
            )
        except Exception:
            # ``can`` is total by contract; reaching here means the matrix layer
            # failed, which is a fail-closed condition, not a licence to allow.
            _log(
                logging.ERROR,
                "permission_check_failed",
                route=requirement.name,
                correlation_id=principal.correlation_id,
            )
            return False
        if not allowed:
            _log(
                logging.INFO,
                "authorization_denied",
                route=requirement.name,
                action=action,
                correlation_id=principal.correlation_id,
            )
        return allowed

    async def _deny(
        self,
        send: Send,
        scope: Mapping[str, Any],
        code: str,
        correlation_id: str,
        **extra: Any,
    ) -> None:
        """Short-circuit the request with the bounded problem+json envelope."""
        status = (_PROBLEM_COPY.get(code) or _PROBLEM_COPY["AUTH_TOKEN_INVALID"])[0]
        state = scope.get("state")
        if isinstance(state, MutableMapping):
            # Read by the downstream audit emitter; no token material included.
            state[STATE_AUTH_OUTCOME] = f"denied_{code.lower()}"

        body = _problem_body(code, correlation_id, **extra)
        headers = [
            (b"content-type", PROBLEM_JSON_MEDIA_TYPE.encode("ascii")),
            (b"content-length", str(len(body)).encode("ascii")),
            (HEADER_CORRELATION_ID.lower().encode("ascii"), correlation_id[:64].encode("ascii")),
        ]
        if status == 401:
            redirect_context = _redirect_context(scope)
            if redirect_context is not None:
                headers.append((b"x-redirect-context", redirect_context.encode("ascii")))

        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


def _service(request: Any, name: str) -> Any:
    """Resolve a composition-root service, refusing to guess when unwired."""
    container = getattr(getattr(request, "app", None), "state", None)
    provider = getattr(container, name, None) if container is not None else None
    if provider is None:
        # Wiring is a boot-time invariant; a missing provider is a deployment fault
        # and must not be papered over by letting the call through.
        raise RuntimeError(f"app.state.{name} is not configured")
    return provider


def current_principal(request: Any) -> AuthenticatedPrincipal:
    """Return the middleware-resolved principal (``Depends``-compatible)."""
    principal = getattr(request.state, STATE_PRINCIPAL, None)
    if not isinstance(principal, AuthenticatedPrincipal):
        # Reached only when the middleware did not run for this route.
        raise AccessTokenInvalidError("Authentication context is missing")
    return principal


def current_rls_scope(request: Any) -> RlsScope:
    """Return the claim-derived row-level scope for repository predicates."""
    scope = getattr(request.state, STATE_RLS_SCOPE, None)
    if not isinstance(scope, RlsScope):
        raise AccessTokenInvalidError("Authentication context is missing")
    return scope


def require_permission(action: str) -> Callable[..., AuthenticatedPrincipal]:
    """Dependency asserting ``action`` through ``PermissionService``."""
    if action not in ACTION_VOCABULARY:
        raise ValueError(f"{action!r} is outside the permission vocabulary")

    def _dependency(request: Any) -> AuthenticatedPrincipal:
        principal = current_principal(request)
        service = _service(request, "permission_service")
        # ``require`` is the service's sole raising path; its domain error reaches
        # the taxonomy handler and shapes the 403 — this module does not re-map it.
        service.require(
            _PermissionSubject(
                user_id=principal.subject,
                roles=principal.roles,
                jurisdiction=principal.jurisdiction,
                token_grants=principal.token_grants,
            ),
            action,
            _resource_of(action),
        )
        return principal

    return _dependency


def require_step_up(
    operation: PrivilegedOperation,
) -> Callable[..., Awaitable[AuthenticatedPrincipal]]:
    """Dependency raising the step-up 403 for a privileged operation."""
    if not isinstance(operation, PrivilegedOperation):
        raise ValueError("operation must be a PrivilegedOperation member")

    async def _dependency(request: Any) -> AuthenticatedPrincipal:
        principal = current_principal(request)
        claims = getattr(request.state, STATE_CLAIMS, None)
        if not isinstance(claims, PrincipalClaims):
            raise AccessTokenInvalidError("Authentication context is missing")
        provider = _service(request, "identity_provider")
        if await provider.step_up_required(claims, operation):
            raise StepUpRequiredError(
                "Additional authentication is required for this operation",
                recovery_hint=STEP_UP_RECOVERY_HINT,
            )
        return principal

    return _dependency


__all__ = [
    "ACCESS_TOKEN_COOKIE_NAME",
    "ACTION_APPROVE",
    "ACTION_AUDIT_VIEW",
    "ACTION_CONFIGURATION_MANAGE",
    "ACTION_DATASOURCE_MANAGE",
    "ACTION_DELETE",
    "ACTION_EXPORT",
    "ACTION_GENERATE",
    "ACTION_REJECT",
    "ACTION_ROLE_ASSIGN",
    "ACTION_TEMPLATE_MANAGE",
    "ACTION_TEMPLATE_VIEW",
    "ACTION_VIEW",
    "AuthenticatedPrincipal",
    "AuthMiddleware",
    "EXEMPT_PATHS",
    "REFRESH_TOKEN_COOKIE_NAME",
    "RlsScope",
    "RouteRequirement",
    "STATE_AUTH_OUTCOME",
    "STATE_CLAIMS",
    "STATE_PRINCIPAL",
    "STATE_RLS_SCOPE",
    "STEP_UP_RECOVERY_HINT",
    "current_principal",
    "current_rls_scope",
    "require_permission",
    "require_step_up",
]
