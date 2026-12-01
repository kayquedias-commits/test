"""Outbound port for the [External] SSO / Identity Provider (OIDC + PKCE).

Application-layer contract only; the concrete OIDC/JWKS adapter lives in
``app/infrastructure/adapters/identity_provider/`` and is injected at
composition time. Issuer, audience, JWKS URL, client id/secret, and the step-up
ACR/AMR allow-lists arrive from ``Settings``/secret manager inside the adapter
(section 5.5): this module deliberately contains **no** configuration literals
and no ``DEFAULT_STEP_UP_ACR_VALUES`` constant, so step-up policy has exactly
one source of truth. The single project import (``app.domain.errors``) is
load-bearing: it keeps httpx, PyJWT, authlib, FastAPI, and SQLAlchemy
structurally unreachable from the port, which is what makes "auth token
validation: in-process, no network call per request" (section 3.1) an enforced
property rather than a convention.

JWKS semantics (normative for every adapter implementation):
* the key set is fetched eagerly at startup, then refreshed every
  ``JWKS_REFRESH_INTERVAL_SECONDS`` and on an unknown ``kid`` at most once per
  ``kid`` per ``UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS``;
* ``verify_access_token`` NEVER performs a per-request fetch and NEVER raises
  ``IdentityProviderUnavailableError`` -- a cached key set is always sufficient
  to validate tokens that were already issued;
* rotation swaps in an immutable snapshot (copy-on-write) so concurrent
  verifications always observe one consistent key set, never a torn one.

Algorithm hardening (normative): the adapter rejects ``alg: none``, any ``alg``
outside the configured asymmetric allow-list (RS256/ES256 class only), and any
token whose header carries ``jku``/``x5u``/``x5c``, because those parameters
redirect key resolution to an attacker-controlled endpoint. ``aud`` and ``iss``
are compared by exact string equality against the configured values, never as a
substring or list-membership shortcut. A ``jti`` already seen within its own
``exp`` window is rejected: the port is the only place with the state needed for
replay detection.

Degradation matrix for ``IdentityProviderUnavailableError`` (section 4.4). One
exception type, five outcomes -- the *caller* decides, so the policy stays in
the Application layer and the mechanics stay in the adapter:

=========================  ==================================================
Method                     Behaviour on IdP outage
=========================  ==================================================
``exchange_authorization`` raise -> 503 maintenance message, no new session
``rotate_refresh_token``   raise -> 401; client re-authenticates
``verify_access_token``    does NOT raise; cached JWKS validates as normal
``is_revoked``             cached answer reused -> ``False`` (fail-open,
                           non-privileged reads only)
``revoke``                 swallowed into ``IdPHealth.last_error``
=========================  ==================================================

Accepted availability trade-off (documented, not accidental): revocation
fail-open means a revoked token can still perform *non-privileged reads* until
the cached view is refreshed. The exposure is bounded three ways -- a background
re-check within ``min(remaining exp, REVOCATION_FAIL_OPEN_MAX_RECHECK_SECONDS)``
with forced re-authentication once it reports revoked; the 15-minute access-token
lifetime; and ``step_up_required``, which is evaluated locally with zero I/O and
therefore still gates every privileged operation during an outage. Callers MUST
evaluate ``step_up_required`` *before* ``is_revoked`` so the fail-open path is
unreachable for privileged operations, preserving section 5.2's segregation of
duties while the IdP is down.

Error copy is deliberately generic: ``code`` is the client-visible boundary and
per-claim forensic detail (which check failed, which factor was missing, which
``jti`` was replayed) goes to the audit log and structured logs only, never into
an HTTP body.
"""

from __future__ import annotations

import abc
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, ClassVar, Literal

from app.domain.errors import DomainError, InfrastructureError

__all__ = [
    "JWKS_REFRESH_INTERVAL_SECONDS",
    "UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS",
    "REVOCATION_MAX_STALENESS_SECONDS",
    "REVOCATION_FAIL_OPEN_MAX_RECHECK_SECONDS",
    "MAX_SUBJECT_CHARS",
    "MAX_TOKEN_STRING_BYTES",
    "MAX_ACCESS_EXPIRES_IN_SECONDS",
    "MAX_REFRESH_EXPIRES_IN_SECONDS",
    "PKCE_VERIFIER_MIN_CHARS",
    "PKCE_VERIFIER_MAX_CHARS",
    "MAX_CODE_CHARS",
    "MAX_REDIRECT_URI_CHARS",
    "MAX_NONCE_CHARS",
    "PrivilegedOperation",
    "PrincipalClaims",
    "TokenBundle",
    "AuthCodeExchangeRequest",
    "IdPHealth",
    "IdentityProviderPort",
    "IdentityProviderUnavailableError",
    "AccessTokenInvalidError",
    "AccessTokenExpiredError",
    "AuthorizationCodeInvalidError",
    "RefreshTokenReusedError",
    "StepUpRequiredError",
]

# --- Contract-level ceilings (rules, not configuration) ----------------------
# These are invariants the port imposes on adapters. Endpoints, client
# credentials, and step-up assertion values are configuration and live in
# Settings/secret manager instead.

JWKS_REFRESH_INTERVAL_SECONDS: int = 900
UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS: int = 60
REVOCATION_MAX_STALENESS_SECONDS: int = 5
REVOCATION_FAIL_OPEN_MAX_RECHECK_SECONDS: int = 300

MAX_SUBJECT_CHARS: int = 256
# Unbounded-buffer guard for JWT parsing in the adapter.
MAX_TOKEN_STRING_BYTES: int = 16 * 1024

# Section 5.1 token lifetimes are ceilings, enforced as hard rejections at this
# boundary so a misconfigured upstream cannot silently extend sessions.
MAX_ACCESS_EXPIRES_IN_SECONDS: int = 900
MAX_REFRESH_EXPIRES_IN_SECONDS: int = 28800

PKCE_VERIFIER_MIN_CHARS: int = 43
PKCE_VERIFIER_MAX_CHARS: int = 128
MAX_CODE_CHARS: int = 4096
MAX_REDIRECT_URI_CHARS: int = 2048
MAX_NONCE_CHARS: int = 256

_PKCE_UNRESERVED: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789-._~"
)
_ZERO: timedelta = timedelta(0)


def _coerce_id_set(value: Any, field_name: str) -> frozenset[str]:
    """Coerce a claim collection into a frozen set of clean opaque identifiers.

    Malformed claim structures fail here with ``ValueError`` (adapters translate
    that into ``AccessTokenInvalidError``) rather than propagating a ``TypeError``
    or, worse, silently accepting a widened scope.
    """
    if isinstance(value, (str, bytes)):
        # A bare string claim would otherwise iterate into single characters and
        # hand back a meaningless, non-empty scope.
        raise ValueError(f"{field_name} must be a collection of strings, not a scalar")
    if not isinstance(value, Iterable):
        raise ValueError(f"{field_name} must be a collection of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be strings")
        cleaned = item.strip()
        if not cleaned or len(cleaned) > MAX_SUBJECT_CHARS:
            raise ValueError(f"{field_name} entries must be non-empty and bounded")
        if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
            raise ValueError(f"{field_name} entries must not contain control characters")
        items.append(cleaned)
    return frozenset(items)


def _require_utc(value: datetime, field_name: str) -> datetime:
    """Reject naive or non-UTC datetimes; all persistence and policy use UTC."""
    if not isinstance(value, datetime):
        raise ValueError(f"{field_name} must be a datetime")
    if value.tzinfo is None or value.utcoffset() != _ZERO:
        raise ValueError(f"{field_name} must be timezone-aware UTC")
    return value.astimezone(timezone.utc)


def _require_bounded_text(value: Any, field_name: str, max_chars: int) -> str:
    """Return ``value`` stripped, refusing empty, non-string, or oversized input."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    if len(cleaned) > max_chars:
        raise ValueError(f"{field_name} exceeds {max_chars} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise ValueError(f"{field_name} must not contain control characters")
    return cleaned


class PrivilegedOperation(str, Enum):
    """Operations requiring a fresh step-up assertion (MFA) before execution.

    Membership of this enum is the authoritative privileged-endpoint set: an
    admin-privileged endpoint absent from it is an unguarded attack surface, so
    new privileged endpoints MUST be added here as part of their change.
    Consumed by ``step_up_required``, the step-up middleware, and the audit-log
    action taxonomy.
    """

    ROLE_ASSIGNMENT = "role_assignment"
    DATA_SOURCE_CREDENTIAL_EDIT = "data_source_credential_edit"
    REPORT_DELETION = "report_deletion"
    ROLE_MATRIX_WRITE = "role_matrix_write"


@dataclass(frozen=True)
class PrincipalClaims:
    """Decoded, signature-verified identity carried into every use case.

    Value object: immutable, identity-free, equality by value. It is the single
    source of truth for authorization once ``verify_access_token`` returns --
    consumers MUST NOT mutate it, MUST NOT accept a client-supplied substitute,
    and MUST re-derive it through a fresh verification rather than editing an
    existing instance.

    Construction-invariant summary (enforced in ``__post_init__``, i.e. at the
    port boundary rather than deep inside authorization):

    * ``subject``/``jwt_id`` non-empty and bounded; ``subject`` is the only
      stable identity a downstream consumer may persist (as an audit actor id) --
      token material never does.
    * ``issued_at``/``expires_at`` timezone-aware UTC with ``expires_at`` after
      ``issued_at``; whether the token is *currently* expired is deliberately
      not checked here -- that is ``verify_access_token``'s job, with skew.
    * ``roles``, ``scopes``, ``authorized_account_ids``, ``authorized_entity_ids``
      and ``amr`` are coerced to ``frozenset``; malformed claim shapes raise
      ``ValueError``, which adapters translate to ``AccessTokenInvalidError``.
    * ``is_privileged_session`` is a derived, non-input field. Making it
      caller-supplied would let a buggy or compromised adapter mark a low-ACR
      session privileged, so it is computed from ``acr``/``amr`` against the
      configuration-supplied allow-lists at construction time.

    Deny-by-default semantics that the RLS predicate builder relies on:

    * an **empty** ``authorized_account_ids``/``authorized_entity_ids`` means
      *no* access, never unrestricted access -- predicates must degrade to
      ``WHERE FALSE``, not be omitted;
    * ``jurisdiction is None`` means "not jurisdiction-scoped", **not** "all
      jurisdictions"; a jurisdiction-scoped resource denies when it is absent;
    * an empty allow-list (``step_up_acr_values``/``step_up_amr_values``) yields
      ``is_privileged_session == False`` -- privilege elevation fails closed.
    """

    subject: str
    roles: frozenset[str]
    authorized_account_ids: frozenset[str]
    authorized_entity_ids: frozenset[str]
    scopes: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    jwt_id: str
    jurisdiction: str | None = None
    session_id: str | None = None
    acr: str | None = None
    amr: frozenset[str] = frozenset()
    # Adapter-supplied configuration snapshots, never request data. Absent means
    # fail-closed: no session is ever considered privileged.
    step_up_acr_values: frozenset[str] = frozenset()
    step_up_amr_values: frozenset[str] = frozenset()
    is_privileged_session: bool = field(init=False, default=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "subject", _require_bounded_text(self.subject, "subject", MAX_SUBJECT_CHARS)
        )
        object.__setattr__(
            self, "jwt_id", _require_bounded_text(self.jwt_id, "jwt_id", MAX_SUBJECT_CHARS)
        )
        if self.jurisdiction is not None:
            object.__setattr__(
                self, "jurisdiction", _require_bounded_text(self.jurisdiction, "jurisdiction", 64)
            )
        if self.session_id is not None:
            object.__setattr__(
                self,
                "session_id",
                _require_bounded_text(self.session_id, "session_id", MAX_SUBJECT_CHARS),
            )
        if self.acr is not None:
            object.__setattr__(self, "acr", _require_bounded_text(self.acr, "acr", 256))

        object.__setattr__(self, "issued_at", _require_utc(self.issued_at, "issued_at"))
        object.__setattr__(self, "expires_at", _require_utc(self.expires_at, "expires_at"))
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")

        object.__setattr__(self, "roles", _coerce_id_set(self.roles, "roles"))
        object.__setattr__(self, "scopes", _coerce_id_set(self.scopes, "scopes"))
        object.__setattr__(self, "amr", _coerce_id_set(self.amr, "amr"))
        object.__setattr__(
            self,
            "authorized_account_ids",
            _coerce_id_set(self.authorized_account_ids, "authorized_account_ids"),
        )
        object.__setattr__(
            self,
            "authorized_entity_ids",
            _coerce_id_set(self.authorized_entity_ids, "authorized_entity_ids"),
        )
        object.__setattr__(
            self,
            "step_up_acr_values",
            _coerce_id_set(self.step_up_acr_values, "step_up_acr_values"),
        )
        object.__setattr__(
            self,
            "step_up_amr_values",
            _coerce_id_set(self.step_up_amr_values, "step_up_amr_values"),
        )

        privileged = self.acr is not None and self.acr in self.step_up_acr_values
        privileged = privileged or bool(self.amr & self.step_up_amr_values)
        object.__setattr__(self, "is_privileged_session", privileged)

    def __repr__(self) -> str:
        # Roles, scopes, and restriction sets stay out of the repr: instances are
        # reachable from exception tracebacks and structured log context, and the
        # redaction hooks expect subject/jwt identifiers only.
        return (
            f"PrincipalClaims(subject={self.subject!r}, jwt_id={self.jwt_id!r}, "
            f"session_id={self.session_id!r})"
        )

    @property
    def expires_at_utc(self) -> datetime:
        """Expiry instant, for replay-window and revocation-cache bookkeeping."""
        return self.expires_at


@dataclass(frozen=True)
class TokenBundle:
    """Transient credential material returned by exchange and rotation calls.

    Nothing in the application layer may log, persist, or serialize these
    strings; ``__repr__`` redacts every credential field so an accidental
    inclusion in a log record or error message cannot leak them.
    ``PrincipalClaims`` intentionally carries no token material, which keeps the
    object that flows into use cases free of credentials.

    Single-use rotation is a contract, not an implementation detail: consecutive
    calls never return the same ``refresh_token``, and a reuse detection raises
    ``RefreshTokenReusedError`` and revokes the whole token family -- the adapter
    MUST NOT mint a replacement token for a family it has just flagged.
    """

    access_token: str
    access_expires_in: int
    refresh_token: str | None
    refresh_expires_in: int
    token_type: Literal["Bearer"] = "Bearer"
    csrf_token: str | None = None
    step_up_granted: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "access_token",
            _require_bounded_text(self.access_token, "access_token", MAX_TOKEN_STRING_BYTES),
        )
        if self.token_type != "Bearer":
            raise ValueError("token_type must be 'Bearer'")
        if isinstance(self.access_expires_in, bool) or not isinstance(self.access_expires_in, int):
            raise ValueError("access_expires_in must be an int")
        if not 0 < self.access_expires_in <= MAX_ACCESS_EXPIRES_IN_SECONDS:
            raise ValueError(
                f"access_expires_in must be within 1..{MAX_ACCESS_EXPIRES_IN_SECONDS} seconds"
            )
        if self.refresh_token is not None:
            object.__setattr__(
                self,
                "refresh_token",
                _require_bounded_text(self.refresh_token, "refresh_token", MAX_TOKEN_STRING_BYTES),
            )
        if isinstance(self.refresh_expires_in, bool) or not isinstance(
            self.refresh_expires_in, int
        ):
            raise ValueError("refresh_expires_in must be an int")
        if not 0 <= self.refresh_expires_in <= MAX_REFRESH_EXPIRES_IN_SECONDS:
            raise ValueError(
                f"refresh_expires_in must be within 0..{MAX_REFRESH_EXPIRES_IN_SECONDS} seconds"
            )
        if self.refresh_token is None and self.refresh_expires_in != 0:
            raise ValueError("refresh_expires_in must be 0 when no refresh token is issued")
        if self.csrf_token is not None:
            object.__setattr__(
                self, "csrf_token", _require_bounded_text(self.csrf_token, "csrf_token", 512)
            )

    def __repr__(self) -> str:
        return (
            "TokenBundle("
            f"access_token={'<redacted>' if self.access_token else 'None'}, "
            f"access_expires_in={self.access_expires_in}, "
            f"refresh_token={'<redacted>' if self.refresh_token is not None else 'None'}, "
            f"refresh_expires_in={self.refresh_expires_in}, "
            f"token_type={self.token_type!r}, "
            f"csrf_token={'<redacted>' if self.csrf_token is not None else 'None'}, "
            f"step_up_granted={self.step_up_granted})"
        )


@dataclass(frozen=True)
class AuthCodeExchangeRequest:
    """PKCE inputs for an authorization-code exchange.

    Carries only per-request PKCE material: client id/secret, redirect allow-list
    membership, and the token-endpoint URL are adapter-internal configuration and
    never travel through this DTO. ``redirect_uri`` must match the configured
    allow-list in the adapter -- an unvalidated value is both an open-redirect and
    a code-interception vector. ``code_verifier`` is validated to RFC 7636's
    charset and length so a malformed verifier cannot produce an ambiguous
    "code or verifier?" error at the IdP.
    """

    code: str
    code_verifier: str
    redirect_uri: str
    nonce: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "code", _require_bounded_text(self.code, "code", MAX_CODE_CHARS))
        object.__setattr__(
            self,
            "redirect_uri",
            _require_bounded_text(self.redirect_uri, "redirect_uri", MAX_REDIRECT_URI_CHARS),
        )
        object.__setattr__(
            self, "nonce", _require_bounded_text(self.nonce, "nonce", MAX_NONCE_CHARS)
        )

        verifier = self.code_verifier
        if not isinstance(verifier, str):
            raise ValueError("code_verifier must be a string")
        stripped = verifier.strip()
        if len(stripped) < PKCE_VERIFIER_MIN_CHARS or len(stripped) > PKCE_VERIFIER_MAX_CHARS:
            raise ValueError(
                f"code_verifier must be {PKCE_VERIFIER_MIN_CHARS}..{PKCE_VERIFIER_MAX_CHARS} "
                "characters"
            )
        if not set(stripped) <= _PKCE_UNRESERVED:
            raise ValueError(
                "code_verifier contains characters outside the PKCE unreserved set"
            )
        object.__setattr__(self, "code_verifier", stripped)


@dataclass(frozen=True)
class IdPHealth:
    """IdP readiness snapshot consumed by health aggregation and the auth router.

    ``allows_new_logins`` encodes the two-path degradation of section 4.4 in one
    flag: ``False`` means new authentications are refused with a maintenance
    message while already-issued access tokens keep validating from cached JWKS.
    The flag is *advisory to the API layer* -- an active session must not
    re-consult it per request, which would reintroduce the synchronous IdP
    dependency that ``verify_access_token`` exists to remove.

    ``jwks_last_refresh_utc`` is the freshness indicator that lets
    ``GET /health`` surface a stale key set without probing the IdP; ``None``
    means a cold start that has not completed its first fetch. ``last_error`` is
    a short operator-facing reason code or message, never a raw upstream response
    and never token material.
    """

    status: Literal["healthy", "degraded", "unavailable"]
    jwks_last_refresh_utc: datetime | None
    last_error: str | None
    allows_new_logins: bool

    def __post_init__(self) -> None:
        if self.status not in ("healthy", "degraded", "unavailable"):
            raise ValueError("status must be 'healthy', 'degraded', or 'unavailable'")
        if self.jwks_last_refresh_utc is not None:
            object.__setattr__(
                self,
                "jwks_last_refresh_utc",
                _require_utc(self.jwks_last_refresh_utc, "jwks_last_refresh_utc"),
            )
        if self.last_error is not None:
            object.__setattr__(
                self, "last_error", _require_bounded_text(self.last_error, "last_error", 512)
            )
        if not isinstance(self.allows_new_logins, bool):
            raise ValueError("allows_new_logins must be a bool")


class IdentityProviderUnavailableError(InfrastructureError):
    """IdP unreachable, in maintenance, or returning upstream errors.

    Section 4.4 dual semantics: new logins receive a 503 maintenance response,
    while already-issued access tokens keep validating against cached JWKS and
    active non-privileged sessions continue. Because the same exception means
    different things per method, callers must decide the outcome from the call
    site -- see the degradation matrix in this module's docstring. ``context``
    carries an opaque reason and the affected operation name only.
    """

    code: ClassVar[str] = "IDP_UNAVAILABLE"
    http_status: ClassVar[int] = 503

    def __init__(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        *,
        external_service: str = "idp",
    ) -> None:
        super().__init__(
            message, self.code, context, retryable=True, external_service=external_service
        )


class AccessTokenInvalidError(DomainError):
    """Signature, ``aud``, ``iss``, or claim-shape validation failed.

    One opaque code: which specific check failed is server-side forensic detail
    and must not reach the client as an oracle. Drives ``X-Redirect-Context`` so
    the frontend can replay the interrupted request after re-authentication.
    """

    code: ClassVar[str] = "AUTH_TOKEN_INVALID"
    http_status: ClassVar[int] = 401

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class AccessTokenExpiredError(AccessTokenInvalidError):
    """Token is past ``exp`` (beyond the configured skew allowance).

    Subclasses ``AccessTokenInvalidError`` so the existing 401 mapping catches
    both, while the distinct code lets the client offer a refresh instead of a
    full re-login. The code is re-declared rather than inherited because the
    taxonomy's ``__init_subclass__`` requires every concrete class to fix its
    own.
    """

    code: ClassVar[str] = "AUTH_TOKEN_EXPIRED"
    http_status: ClassVar[int] = 401


class AuthorizationCodeInvalidError(DomainError):
    """Authorization code is unknown, expired, or already exchanged.

    Covers the replayed-code case deliberately: a code presented twice is a
    possible interception, so the response stays indistinguishable from a plain
    bad code while the audit log records the detail.
    """

    code: ClassVar[str] = "AUTH_CODE_INVALID"
    http_status: ClassVar[int] = 401

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class RefreshTokenReusedError(DomainError):
    """A single-use refresh token was presented a second time: possible theft.

    The adapter revokes the entire token family as a side effect and mints no
    replacement. The client response stays opaque -- no ``jti``, family id, or
    prior-use count -- while the audit log carries the forensic detail, and the
    caller must not set a new session cookie on this path.
    """

    code: ClassVar[str] = "AUTH_REFRESH_REUSED"
    http_status: ClassVar[int] = 401

    def __init__(self, message: str, context: dict[str, Any] | None = None) -> None:
        super().__init__(message, self.code, context)


class StepUpRequiredError(DomainError):
    """A privileged operation was attempted without the required assertion.

    ``recovery_hint`` is static, non-secret copy naming the missing factor class
    (e.g. "an authenticator app or hardware key"); it is never interpolated from
    the token, the user record, or request input.
    """

    code: ClassVar[str] = "AUTH_MFA_STEP_UP_REQUIRED"
    http_status: ClassVar[int] = 403

    def __init__(
        self,
        message: str,
        context: dict[str, Any] | None = None,
        *,
        recovery_hint: str = "Additional authentication is required for this operation",
    ) -> None:
        super().__init__(message, self.code, context)
        self.recovery_hint = recovery_hint


class IdentityProviderPort(abc.ABC):
    """Port for the external OIDC/OAuth 2.0 identity provider.

    Implemented by an infrastructure adapter; consumed by the auth middleware,
    the auth router, and ``PermissionService`` (via ``PrincipalClaims``). Token
    strings cross this boundary only in the signatures below -- the interface
    layer never parses, verifies, or shapes IdP requests itself. No credential
    material is read from configuration here: issuer, audience, JWKS URL, client
    id/secret, and step-up allow-lists are resolved inside the adapter from
    ``Settings``/secret manager (section 5.5).
    """

    @abc.abstractmethod
    async def exchange_authorization_code(
        self, req: AuthCodeExchangeRequest
    ) -> TokenBundle:
        """Exchange an authorization code plus PKCE verifier for a token bundle.

        Network-bound, single round trip to the token endpoint; soft budget 3 s.
        Codes are single-use: the adapter keeps a code-digest map for at least ten
        minutes and raises ``AuthorizationCodeInvalidError`` for a code it has
        already exchanged, so a replayed callback cannot mint a second session.
        ``redirect_uri`` is checked against the configured allow-list before any
        outbound call.

        Raises:
            AuthorizationCodeInvalidError: bad, expired, or replayed code (401).
            IdentityProviderUnavailableError: outage -> 503 maintenance message;
                this is the path where that exception means "no new session".
        """

    @abc.abstractmethod
    async def rotate_refresh_token(
        self, refresh_token: str, *, family_hint: str | None = None
    ) -> TokenBundle:
        """Redeem a refresh token for a fresh bundle (single-use rotation).

        Network-bound, soft budget 3 s. Reuse of an already-rotated token is a
        theft signal and MUST raise ``RefreshTokenReusedError`` -- never a silent
        re-issue of the previous bundle -- and the adapter MUST revoke the whole
        token family as part of detecting it. Callers must not set a new session
        cookie on that path.

        Raises:
            RefreshTokenReusedError: replayed refresh token (401, family revoked).
            AccessTokenInvalidError: malformed or unknown token (401).
            IdentityProviderUnavailableError: outage -> the client re-authenticates.
        """

    @abc.abstractmethod
    async def verify_access_token(self, token: str) -> PrincipalClaims:
        """Verify an access token and project it onto ``PrincipalClaims``.

        MUST NOT perform any network I/O (section 3.1): verification is signature
        and claim checks against the adapter's immutably-snapshotted JWKS. This is
        what protects the 10 s generation SLA from an IdP round trip per request,
        and it means this method never raises
        ``IdentityProviderUnavailableError`` -- a cached key set always suffices
        for tokens that were already issued.

        Checks, all mandatory: signature against the cached key set for the
        header's ``kid``; ``alg`` within the configured asymmetric allow-list
        (``none`` and HMAC algs rejected); absence of ``jku``/``x5u``/``x5c``
        header parameters; ``exp``/``nbf``/``iat`` within a skew of at most 60
        seconds; ``aud`` equal to the configured audience; ``iss`` equal to the
        configured issuer; unseen ``jti`` within the token's own ``exp`` window.
        Input longer than ``MAX_TOKEN_STRING_BYTES`` is rejected locally without
        parsing.

        Raises:
            AccessTokenExpiredError: past ``exp`` beyond skew (401).
            AccessTokenInvalidError: any other failed check (401), opaque reason.
        """

    @abc.abstractmethod
    async def is_revoked(self, claims: PrincipalClaims) -> bool:
        """Whether ``claims`` has been revoked, within a hard 5 s ceiling.

        Answered from a cached, background-refreshed revocation view; the adapter
        enforces the ceiling with a timeout wrapper. On refresh failure the
        previously cached answer is reused until the token's ``exp``, and the
        result is ``False`` -- this method returns rather than raising so an IdP
        outage cannot turn into an authentication outage (section 4.4).

        Fail-open is confined to non-privileged reads: callers MUST evaluate
        ``step_up_required`` first, and MUST re-check within ``min(remaining exp,
        REVOCATION_FAIL_OPEN_MAX_RECHECK_SECONDS)`` so a revoked principal is
        forced to re-authenticate rather than riding the cache until ``exp``.
        """

    @abc.abstractmethod
    async def revoke(self, token: str, *, kind: Literal["access", "refresh"]) -> None:
        """Best-effort revocation/introspection of ``token`` at the IdP.

        Soft budget 2 s. Failures are recorded in ``IdPHealth.last_error`` and
        swallowed -- they MUST NOT propagate, because logout UX must succeed even
        when the IdP is unreachable. Input longer than ``MAX_TOKEN_STRING_BYTES``
        is rejected locally by the adapter rather than handed to a JWT parser.

        Raises:
            ValueError: ``kind`` is neither ``"access"`` nor ``"refresh"``.
        """

    @abc.abstractmethod
    async def step_up_required(
        self, claims: PrincipalClaims, operation: PrivilegedOperation
    ) -> bool:
        """Whether ``operation`` needs a step-up assertion this session lacks.

        Pure local predicate over ``acr``/``amr`` and the configured allow-lists:
        zero I/O, so it stays enforced while the IdP is down and therefore closes
        the revocation fail-open gap for privileged paths. Side-effect free --
        ``StepUpRequiredError`` is raised by the *caller's* decision, never here,
        so the raise-to-HTTP mapping belongs to middleware and cannot be bypassed
        by a use case catching its own exception.
        """

    @abc.abstractmethod
    async def authorization_request(
        self,
        *,
        redirect_uri: str,
        state: str,
        nonce: str,
        code_challenge: str,
        prompt: str | None = None,
        requested_acr: str | None = None,
    ) -> str:
        """Build the IdP authorization URL for login or a step-up challenge.

        Pure string construction (zero I/O) so no URL or parameter shaping leaks
        into the interface layer. Contract on the inputs and the result:
        ``code_challenge_method`` is ``S256`` only, ``plain`` is never emitted;
        ``state`` and ``nonce`` are caller-generated with at least 128 bits of
        entropy; ``redirect_uri`` is matched against the configured allow-list by
        the adapter and percent-encoded; ``prompt`` and ``requested_acr`` are
        validated against configured allow-lists; and the client secret never
        appears in an authorization URL.
        """

    @abc.abstractmethod
    async def health(self) -> IdPHealth:
        """Return the cached IdP readiness snapshot; MUST NOT raise.

        Served from adapter-maintained state (JWKS and revocation refresher
        tasks), budget 50 ms, never a live IdP probe -- so an already-failing
        dependency cannot make the health endpoint itself fail.
        """
