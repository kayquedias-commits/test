"""Auth-boundary wire contracts: OAuth2/OIDC token exchange, refresh, logout, MFA step-up.

Interface-layer DTOs for the ``/api/v1/auth/*`` surface. Behavior-free shapes
only: the httpx exchange against ``OIDC_ISSUER``, cookie
(``HttpOnly``/``Secure``/``SameSite=Strict``) configuration, refresh-token
rotation/revocation bookkeeping, and registered-redirect-URI comparison all
live in ``interface/api/v1/auth.py``. Leaf of the schemas package: imports no
web framework, no ORM, and nothing from domain/application layers.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# RFC 7636 §5.8 charset with the 43-char floor (>= 256 bits of entropy after
# base64url). Anchoring is load-bearing: an unanchored match would let a
# CRLF-bearing verifier through into IdP header forwarding (CWE-93).
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
# Absolute https-only authority; excludes userinfo '@', query '?' and
# fragment '#' so an attacker cannot smuggle redirect parameters (CWE-601).
# Final comparison against registered client URIs is the route/IdP's job.
_REDIRECT_URI_RE = re.compile(r"^https://[A-Za-z0-9\-._~:%]+$")
# Bounded opaque identifier: also the seed for auth rate-limit bucket keys,
# so it must not be an unbounded or control-char-bearing string (CWE-770).
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_\-.:]{1,128}$")
# Lowercase scope tokens, space-separated (RFC 6749 §3.3), 1024-char cap so
# no downstream parser can "accidentally" truncate distinct scopes together.
_SCOPE_RE = re.compile(r"^[a-z_:][a-z0-9_:.\- ]{0,1023}$")
# Opaque session id, log-injection-safe (CWE-117). Broader than hex/UUID only
# to accommodate IdP session identifiers that are neither.
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
# AMR method mnemonics (RFC 8176): structural hygiene only; the authoritative
# method allowlist is runtime configuration (§9), never hardcoded here.
_AMR_ELEMENT_RE = re.compile(r"^[a-z0-9_\-]{1,32}$")
_MAX_AMR_ELEMENTS = 16


class TokenRequestDTO(BaseModel):
    """Token-exchange request; field requirements are conditional on grant_type."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    grant_type: Literal["authorization_code", "refresh_token"]
    code: str | None = Field(default=None, min_length=1, max_length=512, repr=False)
    code_verifier: str | None = Field(default=None, repr=False)
    redirect_uri: str | None = Field(default=None, max_length=2048)
    refresh_token: str | None = Field(
        default=None, min_length=1, max_length=2048, repr=False
    )
    # None means "resolve OIDC_CLIENT_ID from settings at the route layer".
    client_id: str | None = Field(default=None, pattern=_CLIENT_ID_RE.pattern)

    @field_validator("code_verifier")
    @classmethod
    def _pkce_verifier_shape(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not _PKCE_VERIFIER_RE.fullmatch(v):
            raise ValueError(
                "code_verifier must be 43-128 unreserved characters (RFC 7636)"
            )
        return v

    @field_validator("redirect_uri")
    @classmethod
    def _redirect_uri_https_only(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not _REDIRECT_URI_RE.fullmatch(v):
            raise ValueError(
                "redirect_uri must be an absolute https URI without query, "
                "fragment, or userinfo"
            )
        return v

    @model_validator(mode="after")
    def _grant_fields_exclusive(self) -> "TokenRequestDTO":
        # Mutual exclusion (not just presence): a request carrying both
        # grants' material must never reach the IdP call path selection.
        if self.grant_type == "authorization_code":
            missing = [
                name
                for name in ("code", "code_verifier", "redirect_uri")
                if getattr(self, name) is None
            ]
            if missing:
                raise ValueError(
                    f"fields required when grant_type='authorization_code': "
                    f"{', '.join(missing)}"
                )
            if self.refresh_token is not None:
                raise ValueError(
                    "refresh_token must be omitted when "
                    "grant_type='authorization_code'"
                )
        else:
            if self.refresh_token is None:
                raise ValueError(
                    "refresh_token required when grant_type='refresh_token'"
                )
            forbidden = [
                name
                for name in ("code", "code_verifier", "redirect_uri")
                if getattr(self, name) is not None
            ]
            if forbidden:
                raise ValueError(
                    f"fields not permitted when grant_type='refresh_token': "
                    f"{', '.join(forbidden)}"
                )
        return self


class TokenResponseDTO(BaseModel):
    """Access-token response; secret material is repr-suppressed (CWE-532)."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    access_token: str = Field(min_length=1, max_length=8192, repr=False)
    token_type: Literal["bearer"]
    # §5.1 15-minute access-token ceiling. strict=True makes an over-long
    # IdP value a fail-closed ValidationError: the route must map it to a
    # generic upstream error + security log, never echo this message.
    expires_in: int = Field(gt=0, le=900)
    scope: str | None = Field(default=None, pattern=_SCOPE_RE.pattern)


class RefreshTokenResponseDTO(TokenResponseDTO):
    """Token response with the single-use rotated refresh token attached.

    Rotation/revocation bookkeeping (consume presented token, revoke its
    family on replay) is the route's concern; this is the wire contract.
    """

    refresh_token: str = Field(min_length=1, max_length=2048, repr=False)


class LogoutRequestDTO(BaseModel):
    """Logout request identifying the refresh token to revoke server-side."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    # Required and non-empty: revocation always needs a lookup key; clearing
    # the client cookie alone is not a logout.
    refresh_token: str = Field(min_length=1, max_length=2048, repr=False)


class MfaStepUpRequestDTO(BaseModel):
    """Interactive MFA assertion relayed to the IdP for server-side validation."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    session_id: str = Field(
        min_length=1, max_length=64, pattern=_SESSION_ID_RE.pattern
    )
    # Short cap: the challenge answer is a one-time assertion, not a data
    # channel; it must never be echoed in any response, error, or log.
    challenge_response: str = Field(min_length=1, max_length=16, repr=False)


class MfaStepUpResponseDTO(BaseModel):
    """Step-up grant outcome; acr/amr become the privileged-route gate claims."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    # Free-form passthrough: the configured acr/amr allowlist check (against
    # Module-B runtime config) happens at the route before JWT embedding —
    # hardcoding values here would violate the config-as-data rule (§9).
    acr: str = Field(min_length=1, max_length=256)
    amr: list[str]
    # Step-up window in seconds; deliberately short (<= 15 min) so the SPA
    # re-challenges before privileged operations rather than failing opaquely.
    expires_in: int = Field(gt=0, le=900)

    @field_validator("amr")
    @classmethod
    def _amr_wellformed(cls, v: list[str]) -> list[str]:
        if not 1 <= len(v) <= _MAX_AMR_ELEMENTS:
            raise ValueError(f"amr must contain 1-{_MAX_AMR_ELEMENTS} methods")
        for element in v:
            if not _AMR_ELEMENT_RE.fullmatch(element):
                raise ValueError(
                    "amr entries must be RFC 8176 method mnemonics "
                    "(lowercase, '-', '_', digits)"
                )
        return v
