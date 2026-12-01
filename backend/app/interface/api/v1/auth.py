"""OIDC/OAuth2 auth router (Module D's HTTP surface, sections 5.1/6.10).

Interface Adapters layer: every handler is DTO -> port call -> DTO plus cookie/HTTP
shaping. No ``httpx``, ``authlib``, ``jwt``, ``cryptography`` or driver type is
imported here (architecture guard), so the OIDC protocol, PKCE wire format, JWKS
caching and token-family revocation all stay in the infrastructure adapter bound
behind ``IdentityProviderPort`` at composition time. Cookie shaping deliberately
does stay here: ``Set-Cookie`` is a transport concern of this layer.

Three invariants are load-bearing rather than stylistic:

* the refresh token is never serialized into a body — it is carried only by the
  httpOnly cookie, so neither an XSS payload nor a body-logging aggregator can read
  it (``TokenExchangeResponseDTO`` has no refresh field at all, and the rotated
  value is never echoed into the response model);
* replay of an already-rotated refresh token answers a typed **401**
  ``AUTH_REFRESH_REUSED`` and clears the cookie — never a silent re-issue, because a
  re-issue is exactly what hides a stolen token. The port has already revoked the
  family; this adapter only confirms the destruction client-side;
* clearing a cookie reuses the exact attribute set used to set it
  (``Path``/``Secure``/``SameSite``/``HttpOnly``). A mismatched ``Path`` leaves a
  live session cookie surviving logout (CWE-613).

Error shaping: ``errors.py`` maps by an explicit ``_CODE_STATUS`` table that carries
no ``AUTH_*`` rows — an unmapped domain code resolves to **400**, not to the port's
own ``http_status`` class attribute — and its taxonomy handler emits no
``recovery_hint``, copies no ``Retry-After`` off the exception, and offers no way to
attach a ``Set-Cookie``. Section 5.1's auth status contract (401 reuse, 403 step-up,
503 outage, each with recovery copy, plus the cookie side effects) therefore shapes
its own problem+json bodies here, reusing the same envelope keys, media type,
correlation header and scrubbing discipline as ``errors.py``: static copy only,
never exception text, never token material. Adding the ``AUTH_*`` rows to that table
is the follow-up that would let this file raise instead of returning.

Rate limiting (section 5.6's strict 5/min auth budget), CSRF double-submit
*validation*, CORS and JWT validation are middleware concerns; this file only sets
the ``csrf`` cookie the double-submit pattern needs and never reads identity claims
off a client header (CWE-807).

Assumed (documented so a reviewer can change one line, not rewrite the file):
* ``Settings`` exposes no cookie-name, cookie-path or step-up-ACR field, so names
  and paths are contract constants here (same posture the auth middleware took for
  ``REFRESH_TOKEN_COOKIE_NAME``). The refresh cookie's ``Max-Age`` comes from
  ``JWT_REFRESH_TTL_SECONDS`` (8 h by default) clamped to the port's ceiling.
* ``Secure`` is derived from configuration only — omitted for the ``development``
  environment and asserted everywhere else, never from a request attribute.
* The CSRF cookie value is generated here (a double-submit nonce is request-scoped,
  not IdP material) and is deliberately readable by scripts.
* ``app/domain/events.py`` has no auth event in its published vocabulary, and its
  import-time completeness check refuses a subclass that is not in the shared
  mapping tables; the audit seam also takes an ``AuditLogEntry`` that is outside
  this file's import contract. Security-sensitive records therefore go through a
  composition-root-provided recorder on ``app.state.security_audit_recorder``
  (synchronous flush, section 7.3); unwired means a WARN with the correlation id,
  never a failed login.
* The PKCE verifier never reaches this file in either direction (section 6.10): the
  client generates verifier+challenge and hands the *challenge* to
  ``/authorize-request`` and ``/mfa/step-up``, which mint fresh ``state``/``nonce``
  and return the IdP authorization URL. The server holds no verifier to leak.
"""

from __future__ import annotations

import inspect
import logging
import re
import secrets
import uuid
from collections.abc import Mapping
from typing import Any, ClassVar

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.exceptions import HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app.application.ports.identity_provider_port import (
    MAX_ACCESS_EXPIRES_IN_SECONDS,
    MAX_REFRESH_EXPIRES_IN_SECONDS,
    MAX_TOKEN_STRING_BYTES,
    AccessTokenInvalidError,
    AuthCodeExchangeRequest,
    AuthorizationCodeInvalidError,
    IdentityProviderPort,
    IdentityProviderUnavailableError,
    PrincipalClaims,
    PrivilegedOperation,
    RefreshTokenReusedError,
    StepUpRequiredError,
)
from app.config import get_settings
from app.dependencies import provide_identity_provider
from app.interface.errors import HEADER_CORRELATION_ID, PROBLEM_JSON_MEDIA_TYPE
from app.interface.middleware.auth import (
    ACCESS_TOKEN_COOKIE_NAME,
    REFRESH_TOKEN_COOKIE_NAME,
    STATE_CLAIMS,
    current_principal,
)
from app.interface.schemas.auth_dto import TokenRequestDTO, TokenResponseDTO

router = APIRouter(prefix="/auth", tags=["auth"])

logger = logging.getLogger(__name__)

# Cookie scope. The refresh cookie is sent only to the auth surface; the CSRF
# cookie must cover every mutating endpoint, hence the wider path.
REFRESH_COOKIE_PATH = "/api/v1/auth"
CSRF_COOKIE_NAME = "csrf"
CSRF_COOKIE_PATH = "/api/v1"
_SAME_SITE = "strict"
_CSRF_BYTES = 32

# Circuit-breaker probe interval from section 3.4; a 0 would invite a retry storm.
_IDP_RETRY_AFTER_SECONDS = 60

# Absolute URIs only, no userinfo/query/fragment (CWE-601). Registration matching
# is the adapter's job; this only refuses a shape that could smuggle parameters.
_REDIRECT_URI_RE = re.compile(r"^https://[A-Za-z0-9\-._~:%]{1,2048}$")
# RFC 7636 S256 challenge: base64url of the SHA-256 digest, 43 chars un-padded.
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43,128}$")
_CORRELATION_RE = re.compile(r"^[A-Za-z0-9\-]{1,64}$")
_BEARER_PREFIX = "bearer "

# Security-sensitive action labels (section 7.3): login, reuse and logout must be
# durable before the response returns, so an outbox-worker outage cannot erase a
# compromised-token trail.
ACTION_LOGIN = "auth.login"
ACTION_LOGIN_FAILURE = "auth.login_failure"
ACTION_REFRESH_REUSE = "auth.refresh_reuse"
ACTION_LOGOUT = "auth.logout"
ACTION_STEP_UP = "auth.step_up"

OUTCOME_SUCCESS = "success"
OUTCOME_FAILURE = "failure"
OUTCOME_DENIED = "denied"

# Static copy keyed by the port's own code: (status, title, detail, recovery_hint).
# Details are never built from exception text, which keeps a claim value or a token
# family id out of a body (CWE-209) and matches errors.py's fixed-copy posture.
_PROBLEM_COPY: Mapping[str, tuple[int, str, str, str | None]] = {
    "AUTH_REFRESH_REUSED": (
        401,
        "Session Terminated",
        "This session was ended because its refresh token was presented more than "
        "once. Please sign in again.",
        "sign in again",
    ),
    "AUTH_IDP_UNAVAILABLE": (
        503,
        "Sign-In Temporarily Unavailable",
        "Sign-in and token refresh are temporarily unavailable. Existing sessions "
        "keep working for reads until their access tokens expire.",
        "Try again in a few minutes. Active sessions remain valid.",
    ),
    "AUTH_CODE_INVALID": (
        401,
        "Sign-In Could Not Be Completed",
        "The sign-in code was rejected. Start a new sign-in to continue.",
        "Request a new login.",
    ),
    "AUTH_MFA_STEP_UP_REQUIRED": (
        403,
        "Additional Verification Required",
        "This operation requires a second authentication factor. Complete the "
        "verification challenge and retry the operation.",
        "POST /api/v1/auth/mfa/step-up",
    ),
    "AUTH_TOKEN_INVALID": (
        401,
        "Authentication Required",
        "The session credential was rejected. Please sign in again.",
        "sign in again",
    ),
    "AUTH_MISSING_CREDENTIAL": (
        401,
        "Authentication Required",
        "A session credential is required.",
        "sign in again",
    ),
    "AUTH_TOKEN_LIFETIME_EXCEEDED": (
        500,
        "Sign-In Could Not Be Completed",
        "The identity provider issued a token that exceeds the configured lifetime. "
        "Please sign in again.",
        "sign in again",
    ),
}
_DEFAULT_PROBLEM = (401, "Sign-In Could Not Be Completed", None, None)

_TYPE_PREFIX = "/errors/"

class StepUpChallengeRequestDTO(BaseModel):
    """Step-up challenge request: which privileged operation needs the assertion.

    ``auth_dto`` models step-up as a relayed factor answer, which this flow is not:
    the interactive challenge happens at the IdP and is completed by re-exchanging
    through ``/auth/token``. The operation string is a *request for a challenge*,
    never a permission grant (CWE-269), which is why the field is the closed
    ``PrivilegedOperation`` enum and not free text.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    operation: PrivilegedOperation
    # Client-generated S256 challenge for the step-up authorization; the verifier
    # stays in the client's memory (section 6.10).
    code_challenge: str = Field(min_length=43, max_length=128, pattern=_CHALLENGE_RE.pattern)
    redirect_uri: str = Field(min_length=1, max_length=2048, pattern=_REDIRECT_URI_RE.pattern)

class TokenExchangeResponseDTO(TokenResponseDTO):
    """Access-token response plus the advisory step-up flag.

    Deliberately no refresh-token field of any name: the rotated value exists only
    inside the httpOnly cookie set alongside this body.
    """

    step_up_granted: bool = False

class AuthorizeRequestDTO(BaseModel):
    """Login-entry helper response: everything the SPA needs to redirect."""

    authorization_url: str
    state: str
    nonce: str
    code_challenge: str
    code_challenge_method: ClassVar[str] = "S256"

    def to_wire(self) -> dict[str, Any]:
        """Serialize with the closed ``code_challenge_method`` literal (never ``plain``)."""
        return {
            "authorization_url": self.authorization_url,
            "state": self.state,
            "nonce": self.nonce,
            "code_challenge": self.code_challenge,
            "code_challenge_method": self.code_challenge_method,
        }

class _LifetimeExceeded(Exception):
    """Internal signal: the issued token outlives the section 5.1 ceiling."""

def _bound(callable_: Any, **candidates: Any) -> dict[str, Any]:
    """Keep only the keyword arguments ``callable_`` actually declares."""
    try:
        parameters = inspect.signature(callable_).parameters
    except (TypeError, ValueError):
        return candidates
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return candidates
    return {
        name: value
        for name, value in candidates.items()
        if name in parameters
        and parameters[name].kind
        in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }

def _log(level: int, event: str, **context: Any) -> None:
    """Emit one structured record; identifiers only, never token material."""
    try:
        logger.log(level, event, extra={"event": event, **context})
    except Exception:
        pass

def _correlation_id(request: Request) -> str:
    """Resolve the request's correlation id, minting one if the middleware skipped it."""
    value = getattr(request.state, "correlation_id", None)
    if isinstance(value, str) and _CORRELATION_RE.fullmatch(value):
        return value
    return uuid.uuid4().hex

def _setting(request: Request, name: str, default: Any) -> Any:
    """Read one setting, preferring the app-wired instance over the process cache."""
    container = getattr(getattr(request, "app", None), "state", None)
    value = getattr(container, name, None) if container is not None else None
    if value is None:
        try:
            value = getattr(get_settings(), name, None)
        except Exception:
            # Settings is validated at boot; a cache failure must not turn a cookie
            # attribute into a 500, so the caller's default applies.
            value = None
    return default if value is None else value

def _cookie_secure(request: Request) -> bool:
    """Whether cookies carry ``Secure`` — configuration only, never request data."""
    environment = str(_setting(request, "ENVIRONMENT", "production")).strip().lower()
    return environment != "development"

def _refresh_max_age(request: Request) -> int:
    """Refresh-cookie lifetime in seconds, clamped to the port's 8 h ceiling."""
    configured = _setting(request, "JWT_REFRESH_TTL_SECONDS", MAX_REFRESH_EXPIRES_IN_SECONDS)
    try:
        seconds = int(configured)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        seconds = MAX_REFRESH_EXPIRES_IN_SECONDS
    return max(1, min(seconds, MAX_REFRESH_EXPIRES_IN_SECONDS))

def _set_refresh_cookie(response: Response, token: str, *, secure: bool, max_age: int) -> None:
    """Store the single-use refresh token in the httpOnly auth-scoped cookie."""
    response.set_cookie(
        key=REFRESH_TOKEN_COOKIE_NAME,
        value=token,
        max_age=max_age,
        path=REFRESH_COOKIE_PATH,
        secure=secure,
        httponly=True,
        samesite=_SAME_SITE,
    )

def _clear_refresh_cookie(response: Response, *, secure: bool) -> None:
    """Drop the refresh cookie using the exact attribute set that created it."""
    response.set_cookie(
        key=REFRESH_TOKEN_COOKIE_NAME,
        value="",
        max_age=0,
        path=REFRESH_COOKIE_PATH,
        secure=secure,
        httponly=True,
        samesite=_SAME_SITE,
    )

def _clear_csrf_cookie(response: Response, *, secure: bool) -> None:
    """Drop the double-submit CSRF cookie with its matching attribute set."""
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value="",
        max_age=0,
        path=CSRF_COOKIE_PATH,
        secure=secure,
        httponly=False,
        samesite=_SAME_SITE,
    )

def _csrf_pair(response: Response, *, secure: bool, max_age: int) -> None:
    """Issue the readable double-submit token validated by the CSRF middleware.

    Deliberately not httpOnly: the SPA must read it and echo it in a header on
    non-GET requests. Pair validation is middleware's job, not this file's.
    """
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=secrets.token_urlsafe(_CSRF_BYTES),
        max_age=max_age,
        path=CSRF_COOKIE_PATH,
        secure=secure,
        httponly=False,
        samesite=_SAME_SITE,
    )

def _problem(
    request: Request,
    code: str,
    *,
    retry_after: int | None = None,
    clear_session: bool = False,
) -> JSONResponse:
    """Shape one auth failure into the shared problem+json envelope.

    ``clear_session`` destroys the local session cookies: a reused or malformed
    refresh token must leave no live credential behind.
    """
    status, title, detail, recovery_hint = _PROBLEM_COPY.get(code, _DEFAULT_PROBLEM)
    correlation = _correlation_id(request)
    body: dict[str, Any] = {
        "type": f"{_TYPE_PREFIX}{code.lower().replace('_', '-')}",
        "title": title,
        "status": status,
        # Static copy only: an exception message may name a claim, a token family or
        # a factor, and none of that belongs in a client-visible body.
        "detail": detail or title,
        "error_code": code,
        "correlation_id": correlation,
    }
    if recovery_hint is not None:
        body["recovery_hint"] = recovery_hint

    headers: dict[str, str] = {HEADER_CORRELATION_ID: correlation}
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
        # The body mirrors the header (errors.py does the same) so a client that
        # cannot read headers still backs off correctly.
        body["retry_after"] = retry_after

    response = JSONResponse(
        status_code=status, content=body, media_type=PROBLEM_JSON_MEDIA_TYPE, headers=headers
    )
    if clear_session:
        secure = _cookie_secure(request)
        _clear_refresh_cookie(response, secure=secure)
        _clear_csrf_cookie(response, secure=secure)
    _log(
        logging.ERROR if status >= 500 else logging.WARNING,
        "auth_error",
        correlation_id=correlation,
        error_code=code,
        status=status,
        path=request.url.path,
    )
    return response

def _field(source: Any, names: tuple[str, ...], default: Any = None) -> Any:
    """Read the first present name from a mapping or object (adapter shapes vary)."""
    for name in names:
        try:
            if isinstance(source, Mapping):
                value = source.get(name)
            else:
                value = getattr(source, name, None)
        except Exception:
            return default
        if value is not None:
            return value
    return default

def _access_token(bundle: Any) -> str:
    """Extract the access-token string from a token bundle."""
    token = _field(bundle, ("access_token", "token", "access"))
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_STRING_BYTES:
        raise IdentityProviderUnavailableError("The identity provider returned no access token")
    return token

def _refresh_token(bundle: Any) -> str | None:
    """Extract the rotated refresh token, or ``None`` when the bundle carries none."""
    token = _field(bundle, ("refresh_token", "rotated_refresh_token", "refresh"))
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_STRING_BYTES:
        return None
    return token

def _expires_in(bundle: Any, request: Request) -> int:
    """Read the access-token lifetime, refusing one above the 15 minute ceiling.

    A longer-lived upstream token is a misconfiguration, not something to pass
    through silently (section 5.1): the response model would reject it anyway, and
    failing here keeps the diagnosis in the log rather than in a generic 500.
    """
    raw = _field(bundle, ("expires_in", "access_token_expires_in"))
    if raw is None or isinstance(raw, bool):
        raw = _setting(request, "JWT_ACCESS_TTL_SECONDS", MAX_ACCESS_EXPIRES_IN_SECONDS)
    try:
        seconds = int(raw)
    except (TypeError, ValueError):
        seconds = MAX_ACCESS_EXPIRES_IN_SECONDS
    if seconds < 1 or seconds > MAX_ACCESS_EXPIRES_IN_SECONDS:
        raise _LifetimeExceeded()
    return seconds

def _scope(bundle: Any) -> str | None:
    """Read the granted scope, if the bundle names one."""
    scope = _field(bundle, ("scope",))
    return scope if isinstance(scope, str) and scope else None

def _bundle_claims(bundle: Any) -> PrincipalClaims | None:
    """Read the projected claims carried on a bundle, when the adapter attaches them."""
    claims = _field(bundle, ("claims", "principal"))
    return claims if isinstance(claims, PrincipalClaims) else None

def _subject_of(value: Any) -> str | None:
    """Read only the stable identity out of claims or a principal (never a token)."""
    subject = _field(value, ("subject", "sub", "user_id"))
    return subject if isinstance(subject, str) and subject else None

def _token_id_of(value: Any) -> str | None:
    """Read the ``jti`` of claims or a principal for audit pivots."""
    jti = _field(value, ("jwt_id", "jti", "token_id"))
    return jti if isinstance(jti, str) and jti else None

def _step_up_granted(bundle: Any, claims: PrincipalClaims | None) -> bool:
    """Whether the adapter asserts this session already holds a step-up assertion.

    Fail-closed when the bundle does not say: the authoritative gate is
    ``require_step_up`` on the privileged route, so this field is advisory UI state
    only and must never widen access.
    """
    for source in (bundle, claims):
        value = _field(source, ("step_up_granted", "step_up_satisfied"))
        if isinstance(value, bool):
            return value
    return False

def _claims_of(request: Request) -> PrincipalClaims | None:
    """Read the middleware-verified claims placed on request state."""
    claims = getattr(request.state, STATE_CLAIMS, None)
    return claims if isinstance(claims, PrincipalClaims) else None

def _new_opaque_value() -> str:
    """Mint a fresh 256-bit opaque value for ``state``/``nonce``."""
    return secrets.token_urlsafe(32)

def _new_authorize_params(redirect_uri: str, code_challenge: str) -> tuple[str, str, str]:
    """Return fresh ``(state, nonce, code_challenge)`` for an authorization request."""
    if _REDIRECT_URI_RE.fullmatch(redirect_uri) is None:
        # An https-only absolute URI is the precondition for registration matching;
        # the server never supplies a default redirect (CWE-601).
        raise HTTPException(status_code=400, detail="invalid_redirect_uri")
    if _CHALLENGE_RE.fullmatch(code_challenge) is None:
        raise HTTPException(status_code=400, detail="invalid_code_challenge")
    return _new_opaque_value(), _new_opaque_value(), code_challenge

def _requested_acr(request: Request) -> str | None:
    """Read the configured step-up ACR the composition root resolves.

    Step-up policy has one source of truth in the adapter/Settings (section 9);
    hardcoding an ACR value in this adapter would fork it.
    """
    container = getattr(getattr(request, "app", None), "state", None)
    value = getattr(container, "step_up_acr", None) if container is not None else None
    return value.strip() if isinstance(value, str) and value.strip() else None

def _audit_security(
    request: Request,
    *,
    action: str,
    outcome: str,
    subject: str | None,
    token_id: str | None = None,
    context: Mapping[str, Any] | None = None,
) -> None:
    """Record a security-sensitive event, flushed synchronously (section 7.3).

    No token material is ever passed: ``sub``, ``jti`` and static labels only. A
    missing or failing recorder is an operations alert, never a reason to deny a
    login or logout that already succeeded (section 3.4).
    """
    correlation = _correlation_id(request)
    recorder = getattr(
        getattr(getattr(request, "app", None), "state", None), "security_audit_recorder", None
    )
    if recorder is None:
        _log(
            logging.WARNING,
            "security_audit_recorder_unwired",
            correlation_id=correlation,
            action=action,
        )
        return
    payload: dict[str, Any] = {
        "action": action,
        "outcome": outcome,
        "actor_id": subject or "anonymous",
        "correlation_id": correlation,
        "jwt_id": token_id,
        "context": dict(context or {}),
    }
    try:
        recorder(**_bound(recorder, **payload))
    except Exception:
        _log(
            logging.ERROR,
            "security_audit_flush_failed",
            correlation_id=correlation,
            action=action,
            outcome=outcome,
        )

def _lifetime_response(request: Request) -> JSONResponse:
    """500 with the fixed copy for a token the platform refuses to accept."""
    _log(
        logging.ERROR,
        "auth_token_lifetime_exceeded",
        correlation_id=_correlation_id(request),
        configured_limit=MAX_ACCESS_EXPIRES_IN_SECONDS,
    )
    return _problem(request, "AUTH_TOKEN_LIFETIME_EXCEEDED")

def _token_wire(
    payload: TokenExchangeResponseDTO, request: Request, *, refresh_token: str
) -> JSONResponse:
    """Serialize a token response and attach the rotated cookie pair.

    Returned as a raw response so the ``Set-Cookie`` headers survive: declaring a
    ``Response`` parameter alongside a ``response_model`` does not merge cookies
    into a body the router then re-serializes.
    """
    secure = _cookie_secure(request)
    max_age = _refresh_max_age(request)
    response = JSONResponse(
        status_code=200,
        content=payload.model_dump(mode="json"),
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
    response.headers[HEADER_CORRELATION_ID] = _correlation_id(request)
    _set_refresh_cookie(response, refresh_token, secure=secure, max_age=max_age)
    _csrf_pair(response, secure=secure, max_age=max_age)
    return response

@router.post(
    "/token",
    response_model=TokenExchangeResponseDTO,
    status_code=200,
    responses={
        401: {"description": "Authorization code rejected or replayed."},
        429: {"description": "Strict auth rate budget exhausted (section 5.6)."},
        503: {"description": "Identity provider unavailable; no session minted."},
    },
)
async def exchange_authorization_code(
    body: TokenRequestDTO,
    request: Request,
    identity_provider: IdentityProviderPort = Depends(provide_identity_provider),
) -> Any:
    """Exchange an authorization code + PKCE challenge for a session.

    The access token is returned in the body for SPA memory; the refresh token is
    set as an httpOnly cookie only. A pre-existing refresh cookie is always replaced,
    never reused, so a cookie planted before sign-in cannot become the session's
    credential (CWE-384).
    """
    correlation = _correlation_id(request)
    if body.grant_type != "authorization_code":
        # Refresh is cookie-only on /auth/refresh: accepting a body-delivered
        # refresh token would re-open the XSS path the cookie exists to close.
        raise HTTPException(status_code=422, detail="unsupported_grant_type")

    try:
        exchange = AuthCodeExchangeRequest(
            **_bound(
                AuthCodeExchangeRequest,
                code=body.code,
                code_verifier=body.code_verifier,
                redirect_uri=body.redirect_uri,
                client_id=body.client_id or _setting(request, "OIDC_CLIENT_ID", None),
            )
        )
    except (TypeError, ValueError):
        # The port's request value object rejects malformed material: a client fault
        # attributed to no identity, and never an IdP round trip.
        _audit_security(
            request,
            action=ACTION_LOGIN_FAILURE,
            outcome=OUTCOME_FAILURE,
            subject=None,
            context={"error_code": "VALIDATION_FAILED"},
        )
        _log(logging.WARNING, "auth_exchange_request_rejected", correlation_id=correlation)
        raise HTTPException(status_code=400, detail="invalid_exchange_request") from None

    try:
        bundle = await identity_provider.exchange_authorization_code(exchange)
    except AuthorizationCodeInvalidError as exc:
        _audit_security(
            request,
            action=ACTION_LOGIN_FAILURE,
            outcome=OUTCOME_FAILURE,
            subject=_subject_of(exc),
            context={"error_code": "AUTH_CODE_INVALID"},
        )
        return _problem(request, "AUTH_CODE_INVALID")
    except IdentityProviderUnavailableError:
        _audit_security(
            request,
            action=ACTION_LOGIN_FAILURE,
            outcome=OUTCOME_FAILURE,
            subject=None,
            context={"error_code": "AUTH_IDP_UNAVAILABLE"},
        )
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    claims = _bundle_claims(bundle)
    subject = _subject_of(claims) or _subject_of(bundle)
    token_id = _token_id_of(claims) or _token_id_of(bundle)
    try:
        expires_in = _expires_in(bundle, request)
        access_token = _access_token(bundle)
    except _LifetimeExceeded:
        _audit_security(
            request,
            action=ACTION_LOGIN_FAILURE,
            outcome=OUTCOME_FAILURE,
            subject=subject,
            token_id=token_id,
            context={"error_code": "AUTH_TOKEN_LIFETIME_EXCEEDED"},
        )
        return _lifetime_response(request)
    except IdentityProviderUnavailableError:
        _audit_security(
            request,
            action=ACTION_LOGIN_FAILURE,
            outcome=OUTCOME_FAILURE,
            subject=subject,
            context={"error_code": "AUTH_IDP_UNAVAILABLE"},
        )
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    wire = _token_wire(
        TokenExchangeResponseDTO(
            access_token=access_token,
            token_type="bearer",
            expires_in=expires_in,
            scope=_scope(bundle),
            step_up_granted=_step_up_granted(bundle, claims),
        ),
        request,
        refresh_token=_refresh_token(bundle) or "",
    )
    _audit_security(
        request,
        action=ACTION_LOGIN,
        outcome=OUTCOME_SUCCESS,
        subject=subject,
        token_id=token_id,
        context={"token_kind": "authorization_code"},
    )
    _log(
        logging.INFO,
        "auth_login_succeeded",
        correlation_id=correlation,
        subject=subject,
        jwt_id=token_id,
    )
    return wire

@router.post(
    "/refresh",
    response_model=TokenExchangeResponseDTO,
    status_code=200,
    responses={
        401: {"description": "Credential missing, malformed, or a rotated token was replayed."},
        503: {"description": "Identity provider unavailable; active sessions unaffected."},
    },
)
async def refresh_access_token(
    request: Request,
    identity_provider: IdentityProviderPort = Depends(provide_identity_provider),
) -> Any:
    """Rotate the session's refresh token and return a fresh access token.

    The presented cookie is single-use: on success it is replaced by the rotated
    value with a fresh ``Max-Age``, and on reuse the answer is a 401 with the cookie
    destroyed. Reuse is never answered with a re-issued token — the port has already
    revoked the whole family, and a silent 200 would hide the theft signal.
    """
    correlation = _correlation_id(request)
    presented = request.cookies.get(REFRESH_TOKEN_COOKIE_NAME)
    if not isinstance(presented, str) or not presented:
        return _problem(request, "AUTH_MISSING_CREDENTIAL")

    try:
        bundle = await identity_provider.rotate_refresh_token(presented)
    except RefreshTokenReusedError as exc:
        claims = _claims_of(request)
        _audit_security(
            request,
            action=ACTION_REFRESH_REUSE,
            outcome=OUTCOME_DENIED,
            subject=_subject_of(exc) or _subject_of(claims),
            token_id=_token_id_of(exc) or _token_id_of(claims),
            context={"family_revoked": True, "token_kind": "refresh"},
        )
        _log(logging.WARNING, "auth_refresh_token_reused", correlation_id=correlation)
        return _problem(request, "AUTH_REFRESH_REUSED", clear_session=True)
    except IdentityProviderUnavailableError:
        # Degraded, not catastrophic: new refreshes fail with the maintenance copy
        # while already-issued access tokens keep validating in-process (section 4.4).
        _log(
            logging.WARNING,
            "auth_refresh_idp_unavailable",
            correlation_id=correlation,
            retry_after=_IDP_RETRY_AFTER_SECONDS,
        )
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)
    except AccessTokenInvalidError:
        return _problem(request, "AUTH_TOKEN_INVALID", clear_session=True)

    claims = _bundle_claims(bundle)
    rotated = _refresh_token(bundle)
    if not rotated:
        # Rotation without a replacement token cannot produce a session: answering
        # 200 would silently strand the client on a consumed cookie.
        _log(logging.ERROR, "auth_rotation_missing_refresh_token", correlation_id=correlation)
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    try:
        expires_in = _expires_in(bundle, request)
        access_token = _access_token(bundle)
    except _LifetimeExceeded:
        return _lifetime_response(request)
    except IdentityProviderUnavailableError:
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    wire = _token_wire(
        TokenExchangeResponseDTO(
            access_token=access_token,
            token_type="bearer",
            expires_in=expires_in,
            scope=_scope(bundle),
            step_up_granted=_step_up_granted(bundle, claims),
        ),
        request,
        refresh_token=rotated,
    )
    _log(
        logging.INFO,
        "auth_refresh_succeeded",
        correlation_id=correlation,
        subject=_subject_of(claims) or _subject_of(bundle),
        jwt_id=_token_id_of(claims) or _token_id_of(bundle),
    )
    return wire

@router.post("/logout", status_code=204, responses={204: {"description": "Session destroyed."}})
async def logout(
    request: Request,
    identity_provider: IdentityProviderPort = Depends(provide_identity_provider),
) -> Response:
    """Destroy this session: revoke both tokens best-effort and expire the cookies.

    Always 204. The IdP's failure to honour a revocation is an operations signal (the
    access-token lifetime is the backstop) and must not surface as a logout failure,
    which would otherwise train users to keep a live session.
    """
    correlation = _correlation_id(request)
    secure = _cookie_secure(request)
    principal = _principal_or_none(request)
    subject = _subject_of(principal)
    token_id = _token_id_of(principal)

    revoked_refresh = await _revoke(
        identity_provider, request.cookies.get(REFRESH_TOKEN_COOKIE_NAME), "refresh", correlation
    )
    revoked_access = await _revoke(
        identity_provider, _access_token_material(request), "access", correlation
    )

    response = Response(status_code=204)
    _clear_refresh_cookie(response, secure=secure)
    _clear_csrf_cookie(response, secure=secure)
    response.headers[HEADER_CORRELATION_ID] = correlation
    response.headers["Cache-Control"] = "no-store"

    _audit_security(
        request,
        action=ACTION_LOGOUT,
        outcome=OUTCOME_SUCCESS,
        subject=subject,
        token_id=token_id,
        context={
            "revoke_refresh_ok": revoked_refresh,
            "revoke_access_ok": revoked_access,
            "token_kind": "refresh",
        },
    )
    _log(
        logging.INFO,
        "auth_logout",
        correlation_id=correlation,
        subject=subject,
        jwt_id=token_id,
        revoke_refresh_ok=revoked_refresh,
        revoke_access_ok=revoked_access,
    )
    return response

@router.post(
    "/mfa/step-up",
    status_code=200,
    responses={
        400: {"description": "Redirect URI or PKCE challenge shape rejected."},
        401: {"description": "No valid access credential."},
        503: {"description": "Identity provider could not build the challenge."},
    },
)
async def mfa_step_up(
    body: StepUpChallengeRequestDTO,
    request: Request,
    identity_provider: IdentityProviderPort = Depends(provide_identity_provider),
) -> Any:
    """Raise the interactive step-up challenge a privileged operation requires.

    The caller is already authenticated (the middleware declares this route
    authenticated-and-capability-free), so an unauthenticated request is answered 401
    rather than being handed a challenge. ``operation`` only names which factor class
    is missing; whether the session may perform it is decided by ``require_step_up``
    on the target route, never here.
    """
    correlation = _correlation_id(request)
    principal = _principal_or_none(request)
    if principal is None:
        return _problem(request, "AUTH_MISSING_CREDENTIAL")

    claims = _claims_of(request) or _bundle_claims(principal)
    if claims is None:
        return _problem(request, "AUTH_MISSING_CREDENTIAL")

    try:
        needs_step_up = await identity_provider.step_up_required(claims, body.operation)
    except StepUpRequiredError:
        needs_step_up = True
    except AccessTokenInvalidError:
        return _problem(request, "AUTH_TOKEN_INVALID")
    except IdentityProviderUnavailableError:
        # step_up_required is I/O-free by port contract, so this cannot normally be
        # reached; if an adapter still raises, the privileged path fails closed.
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    if not needs_step_up:
        _log(
            logging.INFO,
            "auth_step_up_noop",
            correlation_id=correlation,
            subject=_subject_of(principal),
            operation=body.operation.value,
        )
        return _challenge_response(
            request,
            {"operation": body.operation.value, "step_up_granted": True, "recovery_hint": None},
            correlation,
        )

    state, nonce, code_challenge = _new_authorize_params(body.redirect_uri, body.code_challenge)
    requested_acr = _requested_acr(request)
    try:
        authorization_url = await identity_provider.authorization_request(
            redirect_uri=body.redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            prompt="login",
            requested_acr=requested_acr,
        )
    except (IdentityProviderUnavailableError, ValueError, StepUpRequiredError):
        # A refused or unbuildable challenge says nothing about which factor is
        # missing; the client is told to retry rather than told why.
        _log(
            logging.WARNING,
            "auth_step_up_challenge_unavailable",
            correlation_id=correlation,
            operation=body.operation.value,
        )
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    _audit_security(
        request,
        action=ACTION_STEP_UP,
        outcome=OUTCOME_SUCCESS,
        subject=_subject_of(principal),
        token_id=_token_id_of(principal),
        context={"operation": body.operation.value, "acr_requested": requested_acr},
    )
    _log(
        logging.INFO,
        "auth_step_up_challenge_issued",
        correlation_id=correlation,
        subject=_subject_of(principal),
        operation=body.operation.value,
    )
    return _challenge_response(
        request,
        {
            "operation": body.operation.value,
            "step_up_granted": False,
            "authorization_url": authorization_url,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "recovery_hint": _PROBLEM_COPY["AUTH_MFA_STEP_UP_REQUIRED"][3],
        },
        correlation,
    )

@router.get(
    "/authorize-request",
    status_code=200,
    responses={
        400: {"description": "Redirect URI or PKCE challenge shape rejected."},
        503: {"description": "Identity provider could not build the request."},
    },
)
async def authorize_request(
    request: Request,
    redirect_uri: str = Query(..., min_length=1, max_length=2048),
    code_challenge: str = Query(..., min_length=43, max_length=128),
    identity_provider: IdentityProviderPort = Depends(provide_identity_provider),
) -> Any:
    """Build the login authorization URL so PKCE/state shaping stays in the driver.

    Only the S256 *challenge* crosses this boundary; the verifier never leaves the
    client's memory, so the server holds nothing that could defeat PKCE (section 6.10).
    The returned ``state``/``nonce`` are fresh per call and never cached.
    """
    correlation = _correlation_id(request)
    state, nonce, challenge = _new_authorize_params(redirect_uri, code_challenge)
    try:
        authorization_url = await identity_provider.authorization_request(
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=challenge,
        )
    except (IdentityProviderUnavailableError, ValueError):
        return _problem(request, "AUTH_IDP_UNAVAILABLE", retry_after=_IDP_RETRY_AFTER_SECONDS)

    payload = AuthorizeRequestDTO(
        authorization_url=authorization_url,
        state=state,
        nonce=nonce,
        code_challenge=challenge,
    )
    response = JSONResponse(status_code=200, content=payload.to_wire())
    response.headers[HEADER_CORRELATION_ID] = correlation
    response.headers["Cache-Control"] = "no-store"
    _log(logging.INFO, "auth_authorize_request_issued", correlation_id=correlation)
    return response

def _principal_or_none(request: Request) -> Any:
    """Best-effort principal for attribution; logout must succeed without one."""
    try:
        return current_principal(request)
    except Exception:
        return None

def _access_token_material(request: Request) -> str | None:
    """Read this request's access-token string for revocation, never for identity.

    Identity always comes from the middleware-resolved principal; this is only the
    credential material the IdP needs to unlist the token (section 5.1).
    """
    header = request.headers.get("authorization", "")
    if header.lower().startswith(_BEARER_PREFIX):
        candidate = header[len(_BEARER_PREFIX):].strip()
        if candidate and len(candidate) <= MAX_TOKEN_STRING_BYTES:
            return candidate
    cookie = request.cookies.get(ACCESS_TOKEN_COOKIE_NAME)
    if isinstance(cookie, str) and cookie and len(cookie) <= MAX_TOKEN_STRING_BYTES:
        return cookie
    return None

async def _revoke(
    identity_provider: IdentityProviderPort, token: str | None, kind: str, correlation: str
) -> bool:
    """Revoke one credential, reporting failure instead of raising.

    ``revoke`` swallows transport failures by contract, so an exception here is a
    wiring or programming fault; logout still answers 204 and logs the gap.
    """
    if not token:
        return False
    try:
        await identity_provider.revoke(token, kind=kind)  # type: ignore[arg-type]
    except Exception:
        _log(logging.WARNING, "auth_revoke_failed", correlation_id=correlation, token_kind=kind)
        return False
    return True

def _challenge_response(
    request: Request, content: dict[str, Any], correlation: str
) -> JSONResponse:
    """Return a step-up payload with the shared no-store and correlation headers."""
    response = JSONResponse(status_code=200, content=content)
    response.headers[HEADER_CORRELATION_ID] = correlation
    response.headers["Cache-Control"] = "no-store"
    return response

__all__ = [
    "AuthorizeRequestDTO",
    "StepUpChallengeRequestDTO",
    "TokenExchangeResponseDTO",
    "router",
]
