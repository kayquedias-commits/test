"""Interface-layer contract tests for the Module D authentication/authorization middleware.

The real composition root (``create_app``) is driven in-process over an ASGI transport
with test doubles for the two ports the middleware consults (``IdentityProviderPort``,
``PermissionService``). What is under test is therefore the middleware's own decisions:
credential extraction, claim -> principal derivation, 401/403 shaping,
``X-Redirect-Context`` emission, step-up-before-revocation ordering, and the invariant
that a denied request never reaches a handler.

Assumed: the JWT trust anchor lives in the infrastructure IdP adapter and not in this
middleware, so signature/``alg``/``aud``/``iss`` hardening is asserted at the port seam
(real RS256 verification against an in-memory keypair) rather than inside ``auth.py``;
``test_interface_layer_never_parses_tokens`` is the negative control that keeps token
parsing from creeping back into the interface layer (CWE-347).
"""

from __future__ import annotations

import base64
import dataclasses
import inspect
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, Request
from fastapi.responses import JSONResponse

from app.interface.middleware import auth
from app.main import create_app

# Mirrors conftest's TEST_JWT_ISSUER / TEST_JWT_AUDIENCE / TEST_JWT_KID: duplicated as
# literals because conftest is a fixture module, not an importable constants module.
_ISSUER = "http://test-issuer.local/"
_AUDIENCE = "test-audience"
_KID = "test-key-1"
_ALG_ALLOWLIST = frozenset({"RS256"})
# The port's documented ceilings, re-asserted here as the contract they must honour.
_SKEW_SECONDS = 60
_REVOCATION_STALENESS_SECONDS = 5

_SUBJECT = "user-gen-1"
_EMAIL = "test-user@example.test"
_ACCOUNTS = ["ACC-0001", "ACC-0002"]
_CORRELATION_ID = "test-corr-1"
_GENERATE_PATH = "/api/v1/reports/generate"
_EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_FORGERY_HEADERS = {
    "X-Roles": "admin",
    "X-Admin": "true",
    "X-Jurisdiction": "EU",
    "X-User-Id": "someone-else",
    "X-Permissions": "*",
}
_EXPECTED_MIDDLEWARE_ORDER = (
    "_SecurityHeadersMiddleware",
    "CORSMiddleware",
    "CorrelationIdMiddleware",
    "RateLimitMiddleware",
    "AuthMiddleware",
    "IdempotencyMiddleware",
)
# Fields PrincipalClaims may name for the same logical value; the first declared one wins.
_CLAIM_ALIASES = {
    "subject": ("subject", "user_id", "sub"),
    "roles": ("roles",),
    "permissions": ("permissions", "effective_permissions"),
    "token_grants": ("token_grants", "grants"),
    "scopes": ("scopes",),
    "jurisdiction": ("jurisdiction",),
    "data_restrictions": ("data_restrictions", "account_ids", "authorized_accounts"),
    "jwt_id": ("jwt_id", "jti", "token_id"),
    "amr": ("amr", "amr_values", "authentication_methods"),
    "acr": ("acr",),
    "issuer": ("issuer",),
    "audience": ("audience",),
}
_COLLECTION_CLAIMS = frozenset(
    {"roles", "permissions", "token_grants", "scopes", "data_restrictions", "amr", "acr"}
)

def _now() -> datetime:
    """Wall-clock UTC — the same reference a token builder stamps claims with."""
    return datetime.now(timezone.utc)

def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

# --------------------------------------------------------------- token builder

def _make_jwt(
    key: Any,
    *,
    kid: str | None = _KID,
    sub: str = _SUBJECT,
    roles: Iterable[str] = ("viewer",),
    jurisdiction: str = "US",
    data_restrictions: Any = (_ACCOUNTS,),
    amr: Iterable[str] | None = None,
    aud: str | None = _AUDIENCE,
    iss: str | None = _ISSUER,
    jti: str | None = None,
    iat_offset: int = 0,
    exp_offset: int = 3600,
    with_email: bool = False,
    alg: str = "RS256",
    header_params: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    """Sign a token with ``key`` and return ``(token, jti)`` — the single forgery site."""
    issued_at = int(_now().timestamp()) + iat_offset
    token_jti = jti or uuid.uuid4().hex
    payload: dict[str, Any] = {
        "sub": sub,
        "roles": sorted(roles),
        "jurisdiction": jurisdiction,
        "data_restrictions": data_restrictions,
        "iat": issued_at,
        "exp": issued_at + exp_offset,
        "jti": token_jti,
    }
    if aud is not None:
        payload["aud"] = aud
    if iss is not None:
        payload["iss"] = iss
    if amr is not None:
        payload["amr"] = list(amr)
    if with_email:
        payload["email"] = _EMAIL
    headers = dict(header_params or {})
    if kid is not None:
        headers.setdefault("kid", kid)
    return str(pyjwt.encode(payload, key, algorithm=alg, headers=headers or None)), token_jti

def _unsigned_token(header: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    """Build a JWS-shaped string that was never signed (the ``alg: none`` attack class)."""
    segments = [
        _b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))
        for value in (header, payload)
    ]
    return ".".join(segments) + "."

# ------------------------------------------------------------ claims projection

def _flatten(value: Any) -> list[str]:
    """Flatten a claim collection into sorted opaque identifier strings."""
    if isinstance(value, (str, bytes)):
        return [str(value)]
    if isinstance(value, Mapping):
        return sorted(
            str(item) for collection in value.values() for item in _flatten(collection)
        )
    if isinstance(value, Iterable):
        return sorted(item for collection in value for item in _flatten(collection))
    return [str(value)]

def _default_claim(name: str) -> Any:
    """Typed filler for a required PrincipalClaims field the test does not supply."""
    lowered = name.lower()
    if "datetime" in lowered or lowered.endswith(("_at", "_utc")):
        return _now()
    if "id" in lowered:
        return uuid.uuid4().hex
    if any(token in lowered for token in ("role", "permission", "grant", "scope", "amr", "acr")):
        return []
    if "jurisdiction" in lowered:
        return "US"
    return None

def _project_claims(values: Mapping[str, Any]) -> Any:
    """Build ``PrincipalClaims`` from verified payload data, honouring its own fields.

    Keys the value object does not declare are dropped and required fields the test
    does not name are filled from typed defaults, so the double keeps working across
    claim-shape refactors instead of pinning one constructor signature.
    """
    fields = {f.name: f for f in dataclasses.fields(auth.PrincipalClaims)}
    kwargs: dict[str, Any] = {}
    for logical, value in values.items():
        target = next(
            (alias for alias in _CLAIM_ALIASES.get(logical, (logical,)) if alias in fields), None
        )
        if target is None:
            continue
        if logical in _COLLECTION_CLAIMS and not isinstance(value, (str, bytes)):
            value = _flatten(value)
        kwargs.setdefault(target, value)
    for name, declared in fields.items():
        if name in kwargs or declared.default is not dataclasses.MISSING:
            continue
        kwargs[name] = _default_claim(name)
    return auth.PrincipalClaims(**kwargs)

# ------------------------------------------------------------ port test doubles

class FakeIdentityProvider:
    """Test double for ``IdentityProviderPort``: genuine verification, zero network.

    Only the three methods the middleware calls are meaningful here. Verification is
    real (signature, algorithm allowlist, ``kid``, ``aud``/``iss``, skew), so the
    forged-key and wrong-audience negatives cannot pass a decode-without-verify
    implementation (CWE-347). ``key_resolutions`` counts trust-anchor lookups against
    a cache — the observable guard for §3.4's "token validation in-process".
    """

    def __init__(self, *, public_key: Any, revoked: set[str] | None = None) -> None:
        self.public_key = public_key
        self.revoked: set[str] = revoked if revoked is not None else set()
        self.verify_calls = 0
        self.revocation_calls = 0
        self.step_up_calls = 0
        self.key_resolutions = 0
        self.advance_seconds = 0.0
        self._anchors: dict[str, Any] = {}
        self._revocation_cache: dict[str, tuple[float, bool]] = {}
        self._states: list[tuple[Any, dict[str, Any]]] = []

    def advance(self, seconds: float) -> None:
        """Move the double's virtual clock so staleness windows need no sleeping."""
        self.advance_seconds += seconds

    async def verify_access_token(self, token: str) -> Any:
        """Verify an access token; every failure surfaces as the port's raise contract."""
        self.verify_calls += 1
        try:
            return self._verify(token)
        except (auth.AccessTokenInvalidError, auth.AccessTokenExpiredError):
            raise
        except pyjwt.ExpiredSignatureError as exc:
            raise auth.AccessTokenExpiredError("Access token has expired") from exc
        except Exception as exc:  # noqa: BLE001 — any failed check is an opaque 401
            raise auth.AccessTokenInvalidError("Access token is not valid") from exc

    def _anchor(self, kid: str) -> Any:
        if kid not in self._anchors:
            self.key_resolutions += 1
            if kid != _KID:
                raise auth.AccessTokenInvalidError("Access token is not valid")
            self._anchors[kid] = self.public_key
        return self._anchors[kid]

    def _verify(self, token: str) -> Any:
        if len(token.encode("utf-8")) > auth.MAX_TOKEN_STRING_BYTES:
            raise auth.AccessTokenInvalidError("Access token is not valid")
        header = pyjwt.get_unverified_header(token)
        if header.get("alg") not in _ALG_ALLOWLIST:
            # Rejects ``none``, the HMAC family and any non-allowlisted algorithm
            # before a payload is parsed (CWE-757, CWE-347).
            raise auth.AccessTokenInvalidError("Access token is not valid")
        if any(parameter in header for parameter in ("jku", "x5u", "x5c")):
            # Those parameters redirect key resolution to a caller-chosen host.
            raise auth.AccessTokenInvalidError("Access token is not valid")
        verified = pyjwt.decode(
            token,
            self._anchor(str(header.get("kid", ""))),
            algorithms=sorted(_ALG_ALLOWLIST),
            audience=_AUDIENCE,
            issuer=_ISSUER,
            leeway=timedelta(seconds=_SKEW_SECONDS),
            options={"require": ["exp", "iat", "sub", "jti", "aud"]},
        )
        claims = _project_claims(
            {
                "subject": verified["sub"],
                "roles": verified.get("roles", []),
                "permissions": verified.get("roles", []),
                "token_grants": verified.get("roles", []),
                "scopes": verified.get("roles", []),
                "jurisdiction": verified.get("jurisdiction"),
                "data_restrictions": verified.get("data_restrictions", []),
                "jwt_id": verified["jti"],
                "amr": verified.get("amr", []),
                "acr": verified.get("acr"),
                "issuer": _ISSUER,
                "audience": _AUDIENCE,
            }
        )
        self._states.append((claims, {"jti": verified["jti"], "amr": verified.get("amr") or []}))
        return claims

    async def is_revoked(self, claims: Any) -> bool:
        """Answer from a cached revocation view refreshed no more than every 5 s (§3.4)."""
        self.revocation_calls += 1
        jti = self._state(claims).get("jti")
        cached = self._revocation_cache.get(jti) if jti else None
        if cached is not None and self.advance_seconds - cached[0] <= _REVOCATION_STALENESS_SECONDS:
            return cached[1]
        decision = bool(jti and jti in self.revoked)
        if jti:
            self._revocation_cache[jti] = (self.advance_seconds, decision)
        return decision

    async def step_up_required(self, claims: Any, operation: Any) -> bool:
        """Local, I/O-free predicate over ``amr``; claims it cannot read fail closed."""
        self.step_up_calls += 1
        state = self._state(claims)
        if not state:
            return True
        return not set(state["amr"]) & {"mfa", "hwk"}

    def _state(self, claims: Any) -> dict[str, Any]:
        for reference, state in self._states:
            if reference is claims:
                return state
        return {}

class ForbiddenError(Exception):
    """Stand-in for the domain permission error raised by ``PermissionService.require``."""

    code = "FORBIDDEN"
    http_status = 403

class FakePermissionService:
    """Deterministic role -> action matrix, recording every decision it is asked for."""

    MATRIX = {
        "viewer": frozenset({"report.view"}),
        "generator": frozenset({"report.view", "report.generate"}),
        "approver": frozenset(
            {"report.view", "report.approve", "report.reject", "report.export"}
        ),
        "admin": frozenset(
            {
                "report.view",
                "report.export",
                "report.delete",
                "template.view",
                "template.manage",
                "audit.view",
                "user.role_assign",
                "data_source.manage",
                "configuration.manage",
            }
        ),
    }
    JUDICATURES = frozenset({"US"})

    def __init__(self) -> None:
        self.decisions: list[tuple[str, tuple[str, ...], str, str]] = []

    def can(self, subject: Any, action: str, resource: Any = None) -> bool:
        roles = tuple(getattr(subject, "roles", ()) or ())
        jurisdiction = getattr(subject, "jurisdiction", None) or ""
        self.decisions.append((str(getattr(subject, "user_id", "")), roles, jurisdiction, action))
        if not action:
            # Routes declared as "any valid principal" carry no capability requirement.
            return True
        if action.startswith(("report.", "template.")) and jurisdiction not in self.JUDICATURES:
            return False
        return any(action in self.MATRIX.get(role, frozenset()) for role in roles)

    def require(self, subject: Any, action: str, resource: Any = None) -> None:
        if not self.can(subject, action, resource):
            raise ForbiddenError(f"{action} is not permitted")

class FakeCache:
    """In-memory stand-in for the cache port so the rate limiter needs no Redis."""

    degraded = False

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    def incr_with_ttl(self, key: str, window_seconds: int) -> int:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

class _NoopUnitOfWork:
    """Permissive unit of work so the idempotency layer can run without a database."""

    def __class_getitem__(cls, item: Any) -> type["_NoopUnitOfWork"]:
        return cls

    async def __aenter__(self) -> "_NoopUnitOfWork":
        return self

    async def __aexit__(self, *exc_info: Any) -> bool:
        return False

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None

class SimpleContainer:
    """Minimal container surface for the middleware ports resolved at request time."""

    def __init__(self, *, cache: Any) -> None:
        self.cache = cache
        self.uow_factory = _NoopUnitOfWork

class SimpleKeyPair:
    """Container for the in-memory test keypair; the public half never includes ``d``."""

    def __init__(self, *, private: Any, public: Any) -> None:
        self.private = private
        self.public = public

class SimpleHarness:
    """The composed app plus the doubles and the handler-call log it is asserted on."""

    def __init__(
        self, *, app: Any, calls: list[str], identity_provider: Any, permission: Any
    ) -> None:
        self.app = app
        self.calls = calls
        self.identity_provider = identity_provider
        self.permission = permission

# ------------------------------------------------------------------- app harness

def _jsonable(value: Any) -> Any:
    """Render a dataclass or claim structure as JSON-safe primitives for assertions."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = dataclasses.asdict(value)
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(str(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)

@pytest.fixture(scope="module")
def trusted_keypair() -> SimpleKeyPair:
    """Session-scoped RSA-2048 trust anchor; never serialized, never committed (§5.5)."""
    from cryptography.hazmat.primitives import serialization

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return SimpleKeyPair(private=private_key, public=public_key)

@pytest.fixture(scope="module")
def untrusted_key() -> Any:
    """A second, unrelated RSA-2048 key whose tokens must never verify."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

@pytest.fixture
def harness(settings: Any, trusted_keypair: SimpleKeyPair) -> SimpleHarness:
    """Composed app with both auth ports doubled, probes mounted, and infra stubbed."""
    app = create_app(settings)
    identity_provider = FakeIdentityProvider(public_key=trusted_keypair.public)
    permission_service = FakePermissionService()
    app.state.identity_provider = identity_provider
    app.state.permission_service = permission_service
    # The container is normally built in the lifespan; the rate limiter and idempotency
    # layer resolve it lazily, so an in-memory stand-in keeps the full stack (order
    # included) intact without Redis or Postgres.
    app.state.container = SimpleContainer(cache=FakeCache())

    calls: list[str] = []

    async def permissions_probe(
        request: Request,
        principal: Any = Depends(auth.require_permission("report.view")),
    ) -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "principal": _jsonable(principal),
                "rls_scope": _jsonable(auth.current_rls_scope(request)),
                "subject": getattr(principal, "subject", None),
            },
        )

    async def stub(request: Request) -> JSONResponse:
        calls.append(request.url.path)
        return JSONResponse(status_code=200, content={"handled": request.method})

    mounted = (
        ("/api/v1/reports", stub, ["GET"], "reports.list"),
        ("/api/v1/reports/{report_id}", stub, ["GET"], "reports.retrieve"),
        ("/api/v1/reports/generate", stub, ["POST"], "reports.generate"),
        ("/api/v1/reports/{report_id}", stub, ["DELETE"], "reports.delete"),
        ("/api/v1/users/{user_id}/roles", stub, ["POST"], "users.assign_roles"),
        ("/api/v1/data-sources/{source_id}", stub, ["PUT"], "data_sources.update"),
        ("/api/v1/users/{user_id}/permissions", permissions_probe, ["GET"], "users.permissions"),
    )
    # Probes are inserted ahead of the production router's matches, and their names are
    # the ones _ROUTES declares, so the middleware resolves the declared action.
    app.router.routes[:0] = [
        app.router.route_class(path, endpoint=endpoint, methods=methods, name=name)
        for path, endpoint, methods, name in mounted
    ]

    return SimpleHarness(
        app=app, calls=calls, identity_provider=identity_provider, permission=permission_service
    )

@pytest.fixture
async def client(harness: SimpleHarness) -> Any:
    """In-process HTTP client carrying the correlation id every contract asserts on."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://testserver",
        headers={"X-Request-ID": _CORRELATION_ID},
    ) as http_client:
        yield http_client

def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}

def _assert_problem(
    response: Any, *, status: int, codes: Iterable[str], absent: Iterable[str] = ()
) -> dict[str, Any]:
    """Assert the bounded RFC 7807 envelope every denial must produce."""
    allowed = set(codes)
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert {"type", "title", "status", "error_code", "correlation_id"} <= set(body)
    assert body["status"] == status
    assert body["error_code"] in allowed, body
    assert body["correlation_id"] == _CORRELATION_ID
    text = response.text
    assert "Traceback" not in text and 'File "' not in text
    for forbidden in absent:
        assert forbidden not in text
    return body

def _assert_mfa_denial(response: Any) -> dict[str, Any]:
    """Assert a step-up denial carries the MFA code, whatever shaped it.

    The status is allowed to be the middleware's 403 or the taxonomy's default for a
    dependency-raised step-up error; the code identity is what the contract pins.
    """
    assert response.status_code in (401, 403), response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    assert {"type", "title", "status", "error_code", "correlation_id"} <= set(body)
    assert body["correlation_id"] == _CORRELATION_ID
    assert "MFA" in body["error_code"] or "STEP_UP" in body["error_code"], body
    return body

# ---------------------------------------------------------- positive auth path

async def test_valid_token_populates_principal(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """Claims become the principal and RLS scope; no response carries raw token text."""
    token, _ = _make_jwt(
        trusted_keypair.private,
        roles=("generator",),
        jurisdiction="US",
        data_restrictions=(_ACCOUNTS,),
        amr=("pwd", "mfa"),
    )

    responses = [
        await client.get(f"/api/v1/users/{_SUBJECT}/permissions", headers=_bearer(token))
        for _ in range(3)
    ]

    for response in responses:
        assert response.status_code == 200, response.text
    echo = responses[0].json()
    rendered = json.dumps(echo)
    assert echo["subject"] == _SUBJECT
    assert "generator" in rendered
    assert "US" in rendered
    assert "ACC-0001" in rendered
    assert token not in rendered
    assert harness.calls == []
    # §3.4 "token validation in-process": N verifications cost one trust-anchor
    # lookup — the guard against a per-request IdP round trip.
    assert harness.identity_provider.verify_calls == 3
    assert harness.identity_provider.key_resolutions == 1

async def test_access_token_cookie_is_a_valid_credential(
    client: Any, trusted_keypair: SimpleKeyPair
) -> None:
    """The httpOnly access cookie is the second accepted carrier (§4.6)."""
    token, _ = _make_jwt(trusted_keypair.private)

    response = await client.get(
        "/api/v1/reports", headers={"Cookie": f"{auth.ACCESS_TOKEN_COOKIE_NAME}={token}"}
    )

    assert response.status_code == 200, response.text

async def test_refresh_cookie_is_never_an_access_credential(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """A valid JWT in the *refresh* cookie must not reach the verifier (token confusion)."""
    token, _ = _make_jwt(trusted_keypair.private)

    response = await client.get(
        "/api/v1/reports", headers={"Cookie": f"{auth.REFRESH_TOKEN_COOKIE_NAME}={token}"}
    )

    _assert_problem(response, status=401, codes={"AUTH_MISSING_CREDENTIAL"})
    assert harness.identity_provider.verify_calls == 0

async def test_health_endpoint_is_exempt(client: Any, harness: SimpleHarness) -> None:
    """Liveness probes must never be gated on a credential."""
    for path in ("/health", "/api/v1/health"):
        response = await client.get(path)
        assert response.status_code not in (401, 403), path
    assert harness.identity_provider.verify_calls == 0

# ------------------------------------------------------------ authentication 401s

async def test_missing_authorization_header_rejected(
    client: Any, harness: SimpleHarness
) -> None:
    response = await client.get("/api/v1/reports")
    _assert_problem(
        response, status=401, codes={"AUTH_MISSING_CREDENTIAL"}, absent=(_SUBJECT,)
    )
    assert harness.calls == []

@pytest.mark.parametrize(
    "scheme_and_value",
    [
        "Token some-opaque-value",
        "Bearer not.a.jwt",
        "Bearer ",
        "Bearer " + "a" * 4096,
    ],
    ids=["wrong-scheme", "not-a-jwt", "empty-token", "oversized-token"],
)
async def test_malformed_authorization_header_rejected(
    client: Any, harness: SimpleHarness, scheme_and_value: str
) -> None:
    """Malformed bearer material fails closed as a 401 and never echoes the input."""
    response = await client.get("/api/v1/reports", headers={"Authorization": scheme_and_value})

    _assert_problem(
        response,
        status=401,
        codes={"AUTH_MISSING_CREDENTIAL", "AUTH_TOKEN_INVALID"},
        absent=("Bearer", "not.a.jwt"),
    )
    assert harness.calls == []

async def test_forged_signature_rejected(
    client: Any, harness: SimpleHarness, untrusted_key: Any
) -> None:
    """A structurally valid token from an untrusted key must 401, not merely misparse."""
    token, _ = _make_jwt(untrusted_key, roles=("admin",))

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_INVALID"})
    assert harness.calls == []

async def test_unknown_kid_rejected(client: Any, trusted_keypair: SimpleKeyPair) -> None:
    """A rotated-out key id is not a licence to accept a token."""
    token, _ = _make_jwt(trusted_keypair.private, kid="retired-key-9")

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_INVALID"})

@pytest.mark.parametrize(
    "alg",
    ["none", "HS256", "RS512"],
    ids=["alg-none", "alg-confusion-hs256", "alg-off-allowlist"],
)
async def test_algorithm_confusion_tokens_rejected(
    client: Any, alg: str, trusted_keypair: SimpleKeyPair
) -> None:
    """``none``, the HMAC family and non-allowlisted RS sizes are refused pre-payload."""
    if alg == "none":
        token = _unsigned_token({"alg": "none", "typ": "JWT"}, {"sub": _SUBJECT, "exp": 0})
    elif alg == "HS256":
        token, _ = _make_jwt(
            "shared-secret-not-an-rsa-key", alg=alg, kid=None, data_restrictions=[]
        )
    else:
        token, _ = _make_jwt(trusted_keypair.private, alg=alg)

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(
        response, status=401, codes={"AUTH_TOKEN_INVALID", "AUTH_MISSING_CREDENTIAL"}
    )

async def test_jku_header_rejected(client: Any, trusted_keypair: SimpleKeyPair) -> None:
    """``jku`` points key resolution at an attacker-chosen host; always refused."""
    token, _ = _make_jwt(
        trusted_keypair.private, header_params={"jku": "http://attacker.invalid/jwks.json"}
    )

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_INVALID"})

async def test_expired_token_rejected(client: Any, trusted_keypair: SimpleKeyPair) -> None:
    token, _ = _make_jwt(trusted_keypair.private, exp_offset=-(_SKEW_SECONDS + 30))

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_EXPIRED"})

async def test_clock_skew_within_leeway_accepted(
    client: Any, trusted_keypair: SimpleKeyPair
) -> None:
    """A token seconds past ``exp`` still verifies — the skew ceiling is bounded."""
    token, _ = _make_jwt(trusted_keypair.private, exp_offset=-(_SKEW_SECONDS - 10))

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    assert response.status_code == 200, response.text

async def test_future_iat_beyond_leeway_rejected(
    client: Any, trusted_keypair: SimpleKeyPair
) -> None:
    """A pre-issued token is not a head start on a future session."""
    token, _ = _make_jwt(
        trusted_keypair.private,
        iat_offset=_SKEW_SECONDS + 120,
        exp_offset=_SKEW_SECONDS + 3600,
    )

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_EXPIRED", "AUTH_TOKEN_INVALID"})

@pytest.mark.parametrize(
    ("aud", "iss"),
    [
        ("other-audience", _ISSUER),
        (_AUDIENCE, "http://other-issuer.invalid/"),
        (None, _ISSUER),
    ],
    ids=["wrong-audience", "wrong-issuer", "missing-audience"],
)
async def test_audience_and_issuer_binding_enforced(
    client: Any, trusted_keypair: SimpleKeyPair, aud: str | None, iss: str | None
) -> None:
    """A sibling service's token is refused before any role lookup happens (§5.2)."""
    token, _ = _make_jwt(
        trusted_keypair.private, roles=("admin",), jurisdiction="US", aud=aud, iss=iss
    )

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(
        response, status=401, codes={"AUTH_TOKEN_INVALID", "AUTH_MISSING_CREDENTIAL"}
    )

async def test_revoked_jti_honoured_within_the_staleness_ceiling(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """Revocation is cached (≤ 5 s) and then enforced — the documented §3.4 trade-off."""
    token, jti = _make_jwt(trusted_keypair.private)
    url = "/api/v1/reports"

    allowed = await client.get(url, headers=_bearer(token))
    assert allowed.status_code == 200, allowed.text

    harness.identity_provider.revoked.add(jti)
    cached = await client.get(url, headers=_bearer(token))
    assert cached.status_code == 200, cached.text
    assert harness.identity_provider.revocation_calls == 1

    harness.identity_provider.advance(_REVOCATION_STALENESS_SECONDS + 1)
    denied = await client.get(url, headers=_bearer(token))

    assert denied.status_code == 401, denied.text
    code = denied.json()["error_code"]
    assert "REVOK" in code or code == "AUTH_TOKEN_INVALID", denied.text

# --------------------------------------------------------------- redirect header

async def test_401_carries_opaque_redirect_context(
    client: Any, trusted_keypair: SimpleKeyPair
) -> None:
    """401 preserves navigation context for post-re-auth replay — by reference only."""
    body = {"report_type": "income_statement", "entity_id": "ENT-ACME-SALT-MINE"}
    token, _ = _make_jwt(trusted_keypair.private, exp_offset=-600)

    response = await client.post(
        _GENERATE_PATH,
        headers={**_bearer(token), "Idempotency-Key": str(uuid.uuid4())},
        json=body,
    )

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_EXPIRED"})
    context_header = response.headers.get("x-redirect-context")
    assert context_header, "401 must carry X-Redirect-Context for navigation resume"
    context = auth.RedirectContext.from_header(context_header)
    assert context.method == "POST"
    assert context.path.rstrip("/") == _GENERATE_PATH
    assert context.body_ref, "body reference must survive for replay"
    assert "{" not in context.body_ref and len(context.body_ref) <= 64
    assert "ENT-ACME-SALT-MINE" not in context_header
    assert "income_statement" not in context_header

async def test_redirect_context_drops_query_string(
    client: Any, trusted_keypair: SimpleKeyPair
) -> None:
    """Query parameters never enter a response header (URL/history leakage, §6.10)."""
    token, _ = _make_jwt(trusted_keypair.private, exp_offset=-600)

    response = await client.get(
        "/api/v1/reports",
        params={"entity": "ENT-1", "ssn": "123-45-6789"},
        headers=_bearer(token),
    )

    _assert_problem(response, status=401, codes={"AUTH_TOKEN_EXPIRED"})
    context = auth.RedirectContext.from_header(response.headers["x-redirect-context"])
    assert context.path == "/api/v1/reports"
    assert "123-45-6789" not in response.text

# --------------------------------------------------------------- authorization 403s

async def test_permission_denial_returns_403_before_business_logic(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """A viewer may not generate; the denial short-circuits ahead of any handler."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("viewer",))

    response = await client.post(
        _GENERATE_PATH,
        headers={**_bearer(token), "Idempotency-Key": str(uuid.uuid4())},
        json={"report_type": "income_statement"},
    )

    body = _assert_problem(
        response, status=403, codes={"INSUFFICIENT_PERMISSION", "FORBIDDEN", "AUTH_FORBIDDEN"}
    )
    assert body["error_code"] not in {
        "AUTH_MISSING_CREDENTIAL",
        "AUTH_TOKEN_INVALID",
        "AUTH_TOKEN_EXPIRED",
    }, "403 and 401 must never be conflated"
    assert harness.calls == []
    assert harness.permission.decisions[-1][:3] == (_SUBJECT, ("viewer",), "US")

async def test_client_supplied_identity_headers_are_ignored(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """Identity headers cannot widen the principal derived from verified claims (CWE-807)."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("viewer",))

    response = await client.post(
        _GENERATE_PATH,
        headers={**_bearer(token), **_FORGERY_HEADERS},
        json={"report_type": "income_statement"},
    )

    assert response.status_code in (401, 403), response.text
    assert harness.calls == []
    if harness.permission.decisions:
        subject, roles, jurisdiction, _action = harness.permission.decisions[-1]
        assert (subject, roles, jurisdiction) == (_SUBJECT, ("viewer",), "US")

@pytest.mark.parametrize(
    ("body", "params"),
    [
        ({"role": "admin", "is_admin": True, "permissions": ["*"]}, {}),
        ({}, {"role": "admin", "jurisdiction": "GLOBAL"}),
    ],
    ids=["body-claims", "query-claims"],
)
async def test_body_and_query_role_fields_cannot_authorize(
    client: Any,
    harness: SimpleHarness,
    trusted_keypair: SimpleKeyPair,
    body: Mapping[str, Any],
    params: Mapping[str, Any],
) -> None:
    """Authorization reads the token only, whatever the payload or query asserts."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("viewer",))

    response = await client.post(
        _GENERATE_PATH, headers=_bearer(token), json=body, params=dict(params)
    )

    _assert_problem(
        response, status=403, codes={"INSUFFICIENT_PERMISSION", "FORBIDDEN", "AUTH_FORBIDDEN"}
    )
    assert harness.calls == []
    assert harness.permission.decisions[-1][1] == ("viewer",)

async def test_cross_jurisdiction_scope_denied(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """Jurisdiction comes from the claim, and the RLS scope reaches the handler layer."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("viewer",), jurisdiction="EU")

    response = await client.get("/api/v1/reports", headers=_bearer(token))

    _assert_problem(
        response, status=403, codes={"INSUFFICIENT_PERMISSION", "FORBIDDEN", "AUTH_FORBIDDEN"}
    )
    assert harness.calls == []
    assert harness.permission.decisions[-1][2] == "EU"

    allowed_token, _ = _make_jwt(
        trusted_keypair.private,
        roles=("viewer",),
        jurisdiction="US",
        data_restrictions=[["ACC-0003"]],
    )
    allowed = await client.get(
        f"/api/v1/users/{_SUBJECT}/permissions", headers=_bearer(allowed_token)
    )

    assert allowed.status_code == 200, allowed.text
    assert "ACC-0003" in json.dumps(allowed.json())

@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/v1/users/{sub}/roles"),
        ("PUT", "/api/v1/data-sources/ds-1"),
        ("DELETE", "/api/v1/reports/RPT-1"),
    ],
    ids=["role-assignment", "credential-edit", "report-deletion"],
)
async def test_privileged_operations_require_step_up(
    client: Any,
    harness: SimpleHarness,
    trusted_keypair: SimpleKeyPair,
    method: str,
    path: str,
) -> None:
    """Every privileged operation named in §5.1 is gated on a step-up assertion."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("admin",))

    response = await client.request(method, path.format(sub=_SUBJECT), headers=_bearer(token))

    _assert_mfa_denial(response)
    assert harness.calls == []

async def test_step_up_assertion_satisfies_the_gate(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """With ``amr: [mfa]`` the same privileged route is reached."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("admin",), amr=("pwd", "mfa"))

    response = await client.post(
        f"/api/v1/users/{_SUBJECT}/roles", headers=_bearer(token), json={"roles": ["viewer"]}
    )

    assert response.status_code == 200, response.text
    assert harness.calls == [f"/api/v1/users/{_SUBJECT}/roles"]
    assert harness.identity_provider.step_up_calls == 1

async def test_step_up_evaluated_before_revocation(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """The revocation fail-open path must be unreachable for privileged writes."""
    token, jti = _make_jwt(trusted_keypair.private, roles=("admin",))
    harness.identity_provider.revoked.add(jti)

    response = await client.post(
        f"/api/v1/users/{_SUBJECT}/roles", headers=_bearer(token), json={"roles": ["viewer"]}
    )

    _assert_mfa_denial(response)
    assert harness.identity_provider.step_up_calls == 1
    assert harness.identity_provider.revocation_calls == 0
    assert harness.calls == []

# ------------------------------------------------------------ default-deny posture

async def test_route_without_declared_requirement_is_denied(
    client: Any, harness: SimpleHarness, trusted_keypair: SimpleKeyPair
) -> None:
    """Default-deny: an unmapped path is unreachable even with a valid admin token."""
    token, _ = _make_jwt(trusted_keypair.private, roles=("admin",), amr=("mfa",))

    response = await client.get("/api/v1/undocumented-view", headers=_bearer(token))

    assert response.status_code in (401, 403), response.text
    assert harness.calls == []

def test_traversal_encoded_path_is_not_exempt() -> None:
    """``..``/``%2e`` forms match neither an exemption nor a route pattern."""
    exempt = auth.AuthMiddleware._is_exempt  # noqa: SLF001
    assert not exempt("/health/../api/v1/reports")
    assert not exempt("/%2e%2e/health")
    assert exempt("/api/v1/health/")

# ------------------------------------------------------------- error hygiene

async def test_error_envelope_never_leaks_token_or_pii(
    client: Any, trusted_keypair: SimpleKeyPair, untrusted_key: Any
) -> None:
    """Denials are opaque: no token material, no subject, no email, no internals."""
    forged, forged_jti = _make_jwt(
        untrusted_key, roles=("admin",), with_email=True, jti="forged-jti-do-not-echo"
    )
    expired, _ = _make_jwt(trusted_keypair.private, roles=("viewer",), with_email=True)

    denials = [
        await client.get("/api/v1/reports"),
        await client.get("/api/v1/reports", headers=_bearer(forged)),
        await client.post(
            _GENERATE_PATH, headers=_bearer(expired), json={"report_type": "income_statement"}
        ),
    ]

    for response in denials:
        assert response.status_code in (401, 403), response.text
        text = response.text
        assert "Traceback" not in text and 'File "' not in text
        assert _EMAIL_PATTERN.search(text) is None
        assert _SUBJECT not in text
        assert forged not in text and forged.split(".")[1] not in text
        assert expired not in text
        assert forged_jti not in text
        assert "ACC-0001" not in text

def test_error_copy_vocabulary_is_closed() -> None:
    """Every code the middleware can emit carries fixed copy — nothing dynamic."""
    copy_table: Mapping[str, tuple[int, str, str]] = auth._PROBLEM_COPY  # noqa: SLF001
    assert copy_table
    for code, (status, title, detail) in copy_table.items():
        assert 400 <= status <= 599
        assert title and detail
        assert code == code.upper()

def test_interface_layer_never_parses_tokens() -> None:
    """Keeps verification in the adapter: a decode here could silently skip it."""
    source = inspect.getsource(auth)
    for forbidden in ("jwt.decode", "verify_signature", "import jwt", "PyJWKClient"):
        assert forbidden not in source

def test_middleware_order_is_pinned(settings: Any) -> None:
    """Rate-limit before auth, auth before idempotency: both directions are load-bearing."""
    app = create_app(settings)
    assert tuple(m.cls.__name__ for m in app.user_middleware) == _EXPECTED_MIDDLEWARE_ORDER

def test_privileged_route_table_covers_every_privileged_operation() -> None:
    """An operation absent from the route table is an unguarded privileged endpoint (§5.1)."""
    declared = {
        requirement.name: requirement.operation for requirement in auth._ROUTES  # noqa: SLF001
    }
    assert declared["users.assign_roles"] is auth.PrivilegedOperation.ROLE_ASSIGNMENT
    assert declared["data_sources.update"] is auth.PrivilegedOperation.DATA_SOURCE_CREDENTIAL_EDIT
    assert declared["reports.delete"] is auth.PrivilegedOperation.REPORT_DELETION
    assert {operation for operation in declared.values() if operation} == set(
        auth.PrivilegedOperation
    )

def test_test_keypair_exposes_no_private_material(trusted_keypair: SimpleKeyPair) -> None:
    """The trust anchor handed to the double is public-only; ``d`` never leaves here (§5.5)."""
    jwk = pyjwt.algorithms.RSAAlgorithm.to_jwk(trusted_keypair.public, as_dict=True)
    assert "d" not in jwk and "p" not in jwk and "q" not in jwk
