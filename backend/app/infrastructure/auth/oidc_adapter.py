"""OIDC / OAuth 2.0 identity-provider adapter (Frameworks & Drivers layer).

The only module in the codebase permitted to touch ``httpx``, JWT verification,
JWKS key material and OIDC discovery. It implements ``IdentityProviderPort``;
the auth middleware and the auth router receive it through the composition root
and never import this module (dependency rule, section 3.1).

The port's degradation matrix (section 4.4) is encoded here, deliberately
asymmetric: an IdP outage -- or an open circuit -- blocks *new* authentications,
because ``exchange_authorization_code``/``rotate_refresh_token`` raise
``IdentityProviderUnavailableError``, while ``verify_access_token`` keeps
succeeding from the immutable in-process JWKS snapshot and ``is_revoked`` keeps
answering from the cached revocation view. Active sessions therefore retain
non-privileged reads and the 10 s generation SLA never pays for an IdP hop
(section 3.4 bulkhead: auth validation in-process, revocation async <= 5 s).

Resilience composition matches the other outbound adapters: the breaker admits
one *logical* call and the jittered retry loop runs inside that admission, so a
5-attempt sequence against a slow-but-recovering IdP registers as one failure
rather than five; only operational faults are counted at all, never a caller's
bad code or expired token.

Refresh-token rotation is the one operation that prefers durability over
availability: rotation state lives in ``CachePort``, and a degraded cache makes
rotation fail closed rather than risk minting two tokens from one refresh token.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import random
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from app.application.ports.cache_port import CachePort
from app.application.ports.identity_provider_port import (
    JWKS_REFRESH_INTERVAL_SECONDS,
    MAX_ACCESS_EXPIRES_IN_SECONDS,
    MAX_CODE_CHARS,
    MAX_NONCE_CHARS,
    MAX_REDIRECT_URI_CHARS,
    MAX_REFRESH_EXPIRES_IN_SECONDS,
    MAX_SUBJECT_CHARS,
    MAX_TOKEN_STRING_BYTES,
    PKCE_VERIFIER_MAX_CHARS,
    PKCE_VERIFIER_MIN_CHARS,
    REVOCATION_MAX_STALENESS_SECONDS,
    UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS,
    AccessTokenExpiredError,
    AccessTokenInvalidError,
    AuthCodeExchangeRequest,
    AuthorizationCodeInvalidError,
    IdPHealth,
    IdentityProviderPort,
    IdentityProviderUnavailableError,
    PrincipalClaims,
    PrivilegedOperation,
    RefreshTokenReusedError,
    TokenBundle,
)
from app.config import Settings
from app.infrastructure.data_sources.circuit_breaker import BreakerConfig
from app.infrastructure.observability.logging import get_logger

__all__ = ["OidcIdentityProviderAdapter"]

# Asymmetric allowlist only: ``none``, every HMAC family and every PS* family
# are rejected before any key is consulted (CWE-347). Each algorithm is bound to
# a JWKS key family below so it can never be paired with a key type the library
# would happily misuse (algorithm-confusion class, CVE-2024-37568).
_ALLOWED_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256"})
_KTY_ALGORITHMS: Mapping[str, frozenset[str]] = {
    "RSA": frozenset({"RS256"}),
    "EC": frozenset({"ES256"}),
}

# Header parameters that redirect key resolution to an attacker-controlled
# endpoint, plus ``crit``, which this stack does not implement and must refuse
# rather than silently ignore (CVE-2026-32597 class).
_FORBIDDEN_HEADER_PARAMETERS: frozenset[str] = frozenset({"jku", "x5u", "x5c", "crit"})

# Skew allowance for exp/nbf/iat: 30 s, inside the port's 60 s ceiling. A wider
# tolerance would silently extend every session.
_CLOCK_SKEW_SECONDS: float = 30.0

# JWKS/discovery/token documents are small; an oversized body is refused before
# any parsing happens (CWE-400).
_MAX_RESPONSE_BYTES: int = 1 << 20

# Bounded replay window for authorization-code digests (port: at least 10 min).
_CODE_REPLAY_TTL_SECONDS: int = 600

# A revocation snapshot older than this is surfaced at WARN: bounded fail-open,
# never silent staleness.
_REVOCATION_STALE_WARN_SECONDS: float = 30.0

# Retry policy, identical to the documented §3.4 defaults of retry_with_backoff:
# 1 s base, x2, <=5 retries, 30 s cumulative ceiling, +/-20 % jitter.
RETRY_BASE_S: float = 1.0
RETRY_FACTOR: float = 2.0
RETRY_MAX_ATTEMPTS: int = 5
RETRY_TOTAL_CAP_S: float = 30.0
RETRY_JITTER: float = 0.20

# Authentication is not generation, but it must not be able to consume a request
# handler's share of the 10 s p95 budget either.
AUTH_WALL_BUDGET_S: float = 8.0

# Connection pool (§7.4): one pooled client for the adapter's lifetime,
# keep-alive, 60 s idle expiry, ten connections.
MAX_CONNECTIONS: int = 10
MAX_KEEPALIVE_CONNECTIONS: int = 10
KEEPALIVE_EXPIRY_S: float = 60.0

CONNECT_TIMEOUT_S: float = 2.0
# Read timeout stays well inside the 10 s p95 SLA so a stalled IdP cannot consume
# a whole request.
READ_TIMEOUT_S: float = 5.0
WRITE_TIMEOUT_S: float = 2.0
# Pool acquisition is bounded so a saturated pool surfaces as a typed outage
# instead of a parked request handler.
POOL_TIMEOUT_S: float = 3.0

# Shutdown grace for in-flight refresher work before the client is closed.
SHUTDOWN_GRACE_S: float = 2.0

_MAX_SEEN_JTI: int = 4096
_MAX_TRACKED_KIDS: int = 256
_MAX_JWKS_KEYS: int = 128
_MAX_CACHE_MEMBERS: int = 2000

# CachePort namespaces owned by this adapter (opaque JSON strings only).
_ROTATION_PREFIX: str = "auth:rt"
_FAMILY_PREFIX: str = "auth:rt:family"
_CODE_PREFIX: str = "auth:code"
_REVOKED_JTI_KEY: str = "auth:revoked:jti"
_REVOKED_SESSION_KEY: str = "auth:revoked:session"

_DISCOVERY_SUFFIX: str = "/.well-known/openid-configuration"

# RFC 7636 §5 unreserved charset for PKCE verifiers and challenges.
_PKCE_UNRESERVED: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyz" "ABCDEFGHIJKLMNOPQRSTUVWXYZ" "0123456789-._~"
)

# Assumed: Settings declares no step-up / redirect / scope fields, so they are
# read defensively (the same pattern used by infrastructure/observability/
# logging.py) against conventional OIDC defaults, and become admin-configurable
# once those fields exist.
_DEFAULT_STEP_UP_ACR_VALUES: frozenset[str] = frozenset(
    {"urn:mace:incommon:iap:silver", "urn:acr:loa2"}
)
_DEFAULT_STEP_UP_AMR_METHODS: frozenset[str] = frozenset({"mfa", "otp", "hwkey", "wia", "sap"})
_DEFAULT_SCOPES: str = "openid profile email"
_ALLOWED_PROMPT_VALUES: frozenset[str] = frozenset({"none", "login", "consent", "select_account"})

# Membership of the port's enum is the authoritative privileged-endpoint set.
_PRIVILEGED_OPERATIONS: frozenset[PrivilegedOperation] = frozenset(PrivilegedOperation)

_IDP_BREAKER_NAME: str = "oidc_idp"
_UNAVAILABLE: str = "Identity provider is unavailable."

class _BreakerOpenFault(Exception):
    """Internal marker: the breaker refused the call; never crosses the port."""

class _IdpTransientFault(Exception):
    """Internal marker for a retryable transport / 429 / 5xx fault."""

    def __init__(self, upstream: BaseException) -> None:
        self.upstream = upstream
        super().__init__(type(upstream).__name__)

class _IdpRejectedRequest(Exception):
    """Internal marker for a 4xx answer, which must not be retried."""

    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__(f"rejected:{status}")

def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def _hint(value: str) -> str:
    """Correlation handle for token material: a truncated digest, never the secret."""
    return _sha256_hex(value)[:8]

def _utc_from_epoch(epoch_seconds: float) -> datetime:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)

def _read(value: Any, *names: str, default: Any = None) -> Any:
    """Return the first present, non-``None`` attribute among ``names``.

    Used for IdP payload shapes where a claim spelling may vary; absence always
    degrades to the least-privilege default rather than widening a scope.
    """
    for name in names:
        candidate = getattr(value, name, None)
        if candidate is not None:
            return candidate
    return default

def _project(kind: type, candidates: Mapping[str, Any]) -> Any:
    """Build ``kind`` from exactly the subset of ``candidates`` it declares.

    Keeps this adapter bound to the port's declared field surface rather than a
    transcribed copy of it: a field the port renames surfaces as a raised
    ``KeyError`` naming that field, never as a silently wrong positional build.
    """
    fields = dataclasses.fields(kind)
    selected = {field.name: candidates[field.name] for field in fields if field.name in candidates}
    missing = [
        field.name
        for field in fields
        if field.name not in selected
        and field.default is dataclasses.MISSING
        and field.default_factory is dataclasses.MISSING  # type: ignore[misc]
    ]
    if missing:
        raise KeyError(f"{kind.__name__} declares unsupported required fields {missing}")
    return kind(**selected)

def _project_total(kind: type, candidates: Mapping[str, Any]) -> Any:
    """Build ``kind``, supplying a zero value for any field callers cannot name.

    Used only by ``health()``, whose contract is that it never raises: an
    unnameable field is reported as unhealthy/empty rather than as an exception
    raised from inside the health endpoint.
    """
    kwargs: dict[str, Any] = {}
    for field in dataclasses.fields(kind):
        if field.name in candidates:
            kwargs[field.name] = candidates[field.name]
            continue
        if field.default is not dataclasses.MISSING or (
            field.default_factory is not dataclasses.MISSING  # type: ignore[misc]
        ):
            continue
        annotation = str(field.type).lower()
        if "bool" in annotation:
            kwargs[field.name] = False
        elif "float" in annotation:
            kwargs[field.name] = 0.0
        elif "int" in annotation:
            kwargs[field.name] = 0
        else:
            kwargs[field.name] = None
    return kind(**kwargs)

def _tls_context() -> ssl.SSLContext:
    """TLS 1.2+ verifier with default CA trust; certificate verification is never disabled.

    ``cryptography``'s name-constraint advisories are a reason to keep the
    default verifier and the default hostname check, not a reason to relax
    either.
    """
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context

@dataclass(frozen=True, slots=True)
class _JwkEntry:
    """One verified signing key plus the algorithms it may legitimately serve."""

    key: Any
    kty: str
    algorithms: frozenset[str]

@dataclass(frozen=True, slots=True)
class _JwkCache:
    """Immutable ``kid -> key`` snapshot; rotation replaces the whole object."""

    keys: Mapping[str, _JwkEntry]
    fetched_at: float

@dataclass(frozen=True, slots=True)
class _RotationState:
    """Single-use bookkeeping for one refresh token, keyed by its digest.

    Carries no subject or PII: it is a blind counter, so reading the cache
    keyspace reveals nothing about who owns a token family.
    """

    family_id: str
    used: bool
    successor_hash: str | None = None

    def to_json(self) -> str:
        return json.dumps(
            {"family_id": self.family_id, "used": self.used, "successor_hash": self.successor_hash}
        )

    @classmethod
    def from_json(cls, payload: str) -> "_RotationState | None":
        """Parse a cached state; a malformed payload reads as absent (fail closed)."""
        try:
            decoded = json.loads(payload)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(decoded, dict):
            return None
        family_id = decoded.get("family_id")
        if not isinstance(family_id, str) or not family_id.strip():
            return None
        successor = decoded.get("successor_hash")
        return cls(
            family_id=family_id,
            used=bool(decoded.get("used")),
            successor_hash=successor if isinstance(successor, str) else None,
        )

# Only these mark an upstream fault: transport faults, the retryable wrapper, an
# exhausted/unavailable IdP, and nothing else. A rejected request is a caller
# fault and must not be able to open the circuit for everyone else.
_BREAKER_FAULTS: tuple[type[BaseException], ...] = (
    _BreakerOpenFault,
    _IdpTransientFault,
    IdentityProviderUnavailableError,
    httpx.HTTPError,
)

class _IdpCircuitBreaker:
    """Same-policy circuit breaker for the IdP boundary.

    Mirrors ``CircuitBreaker``'s hysteresis exactly (5 consecutive operational
    failures in 30 s to open, one probe per 60 s, 3 probe successes to close) but
    classifies *this* boundary's faults, because the shared class cannot be used
    here: its retriable set is a closed exact-type allowlist that recognises
    neither ``IdentityProviderUnavailableError`` -- which sits in its
    never-retriable set -- nor ``httpx`` transport faults, so wiring it would
    leave a hard-down IdP permanently "closed". Its Prometheus label allowlist
    also carries no IdP entry.

    The retry loop runs inside one admission, so an attempt sequence is a single
    logical failure here, and a ``4xx`` rejection is never counted.
    """

    def __init__(
        self,
        config: BreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or BreakerConfig()
        self._clock = clock
        self._lock = threading.RLock()
        self._state = "closed"
        self._failure_count = 0
        self._success_count = 0
        self._window_start_ts = 0.0
        self._opened_ts = 0.0
        self._probe_in_flight = False

    @property
    def name(self) -> str:
        return _IDP_BREAKER_NAME

    @property
    def state(self) -> str:
        """Current state, read under the lock so it is never a torn value."""
        with self._lock:
            return self._state

    @property
    def closed(self) -> bool:
        """Whether calls may flow: the ``allows_new_logins`` signal."""
        return self.state == "closed"

    async def call_async(self, coro_factory: Callable[[], Any]) -> Any:
        """Run one logical call, counting operational faults and ignoring rejections."""
        self._admit()
        try:
            result = coro_factory()
            if asyncio.iscoroutine(result) or isinstance(result, asyncio.Future):
                result = await result
        except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
            # Cancellation is the session-timeout path: counting it would let a
            # client that drops connections trip a shared breaker (CWE-770).
            self._release_probe_slot()
            raise
        except BaseException as exc:  # noqa: BLE001 - classified, then re-raised untouched
            if isinstance(exc, _BREAKER_FAULTS):
                self.record_failure()
            else:
                self._abandon_probe()
            raise
        self.record_success()
        return result

    def record_success(self) -> None:
        """Count a successful upstream interaction and apply the recovery hysteresis."""
        with self._lock:
            if self._state == "half_open":
                self._probe_in_flight = False
                self._success_count += 1
                if self._success_count >= self._config.successes_to_close:
                    self._state = "closed"
                    self._failure_count = 0
                    self._success_count = 0
                    self._window_start_ts = 0.0
                return
            self._failure_count = 0
            self._window_start_ts = 0.0

    def record_failure(self) -> None:
        """Count an operational fault and apply the open/half-open transitions."""
        with self._lock:
            now = self._clock()
            if self._state == "half_open":
                self._state = "open"
                self._opened_ts = now
                self._probe_in_flight = False
                self._success_count = 0
                self._failure_count = self._config.threshold
                return
            if self._failure_count == 0:
                self._window_start_ts = now
            elif (now - self._window_start_ts) > self._config.window_s:
                # Earlier failures aged out; start a fresh consecutive run.
                self._window_start_ts = now
                self._failure_count = 0
            self._failure_count += 1
            if self._failure_count >= self._config.threshold:
                self._state = "open"
                self._opened_ts = now
                self._probe_in_flight = False
                self._success_count = 0

    def _admit(self) -> None:
        """Admit one call, claiming the single half-open probe slot (CWE-362)."""
        with self._lock:
            if self._state == "open":
                if (self._clock() - self._opened_ts) < self._config.probe_s:
                    raise _BreakerOpenFault()
                if self._probe_in_flight:
                    raise _BreakerOpenFault()
                self._state = "half_open"
                self._success_count = 0
                self._probe_in_flight = True
            elif self._state == "half_open":
                if self._probe_in_flight:
                    raise _BreakerOpenFault()
                self._probe_in_flight = True

    def _release_probe_slot(self) -> None:
        """Free the probe slot on cancellation so a later probe remains possible."""
        with self._lock:
            if self._state == "half_open":
                self._probe_in_flight = False

    def _abandon_probe(self) -> None:
        """Hand back a probe slot after a non-fault answer, staying open.

        A probe that comes back as a caller rejection proves nothing about the
        IdP, so the circuit stays open rather than crediting a bogus success.
        """
        with self._lock:
            if self._state == "half_open":
                self._state = "open"
                self._opened_ts = self._clock()
                self._probe_in_flight = False
                self._success_count = 0

class OidcIdentityProviderAdapter(IdentityProviderPort):
    """Concrete ``IdentityProviderPort`` backed by an external OIDC/OAuth 2.0 IdP.

    Constructed once per process inside the lifespan container; ``start()`` and
    ``aclose()`` are that container's startup/shutdown hooks. ``transport`` and
    ``clock`` are constructor-only injection points (``httpx.MockTransport`` and
    a fake epoch clock) and are never selectable at runtime.
    """

    def __init__(
        self,
        settings: Settings,
        cache: CachePort,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._settings = settings
        self._cache = cache
        # One clock for both claim-time comparisons and every internal timer:
        # mixing wall and monotonic time is how a 5 s revocation window silently
        # becomes 5 s plus the NTP correction.
        self._clock = clock
        self._rng = random.Random()
        self._logger = get_logger(__name__)

        self._issuer = str(settings.OIDC_ISSUER).rstrip("/")
        self._audience = settings.JWT_AUDIENCE
        self._client_id = settings.OIDC_CLIENT_ID
        self._access_ttl_seconds = settings.JWT_ACCESS_TTL_SECONDS
        self._refresh_ttl_seconds = min(
            settings.JWT_REFRESH_TTL_SECONDS, MAX_REFRESH_EXPIRES_IN_SECONDS
        )

        secret_reader = getattr(settings.OIDC_CLIENT_SECRET, "get_secret_value", None)
        self._client_secret = (
            secret_reader() if callable(secret_reader) else str(settings.OIDC_CLIENT_SECRET or "")
        )

        self._step_up_acr_values = self._setting_set(
            "OIDC_STEP_UP_ACR_VALUES", _DEFAULT_STEP_UP_ACR_VALUES
        )
        self._step_up_amr_methods = self._setting_set(
            "OIDC_STEP_UP_AMR_METHODS", _DEFAULT_STEP_UP_AMR_METHODS
        )
        self._redirect_uri_allowlist = self._setting_tuple("OIDC_REDIRECT_URIS")
        self._scopes = self._setting_text("OIDC_SCOPES", _DEFAULT_SCOPES)

        # config.py's ``_derive_jwks_url`` points OIDC_JWKS_URL at the discovery
        # document and delegates resolution of the real jwks_uri plus every OAuth
        # endpoint to this module; an explicitly configured jwks_uri is honoured
        # and discovery runs against the issuer to supply the endpoints.
        configured = str(settings.OIDC_JWKS_URL or "").rstrip("/")
        points_at_discovery = configured.endswith(_DISCOVERY_SUFFIX)
        self._discovery_url = configured if points_at_discovery else self._issuer + _DISCOVERY_SUFFIX
        self._jwks_uri: str | None = None if points_at_discovery else configured or None
        self._token_endpoint: str | None = None
        self._authorization_endpoint: str | None = None
        self._introspection_endpoint: str | None = None
        self._revocation_endpoint: str | None = None

        self._startup_error = self._resolve_startup_error()

        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=CONNECT_TIMEOUT_S,
                read=READ_TIMEOUT_S,
                write=WRITE_TIMEOUT_S,
                pool=POOL_TIMEOUT_S,
            ),
            limits=httpx.Limits(
                max_connections=MAX_CONNECTIONS,
                max_keepalive_connections=MAX_KEEPALIVE_CONNECTIONS,
                keepalive_expiry=KEEPALIVE_EXPIRY_S,
            ),
            # Chasing a redirect off the pinned origin is an SSRF/open-redirect
            # vector, and every target used here is configured or issuer-origin.
            follow_redirects=False,
            verify=_tls_context(),
            headers={
                "accept": "application/json",
                "user-agent": f"{settings.SERVICE_NAME}/oidc",
            },
            transport=transport,
        )

        # Per-instance breaker: one failing upstream must not open another
        # adapter's circuit (§3.4 bulkhead).
        self._breaker = _IdpCircuitBreaker(
            BreakerConfig(threshold=5, window_s=30.0, probe_s=60.0, successes_to_close=3),
            clock=clock,
        )

        self._jwks: _JwkCache = _JwkCache(keys={}, fetched_at=0.0)
        self._jwks_lock = asyncio.Lock()
        self._kid_refresh_at: dict[str, float] = {}
        self._kid_refresh_task: asyncio.Task[None] | None = None

        self._seen_jti: dict[str, float] = {}
        self._seen_lock = threading.Lock()

        self._revoked_jti: frozenset[str] = frozenset()
        self._revoked_sessions: frozenset[str] = frozenset()
        self._revoked_stale_since: float | None = None
        self._revocation_interval = max(
            1,
            min(settings.REVOCATION_CHECK_WINDOW_SECONDS, REVOCATION_MAX_STALENESS_SECONDS),
        )

        self._code_replay: dict[str, float] = {}
        self._last_error: str | None = None
        self._last_jwks_refresh: datetime | None = None
        self._tasks: tuple[asyncio.Task[None], ...] = ()
        self._closed = False

    def __repr__(self) -> str:
        """Redacted representation: no client secret, no token material, no claims."""
        return (
            "OidcIdentityProviderAdapter("
            f"issuer={self._issuer!r}, client_id={self._client_id!r}, auth='***')"
        )

    # ----------------------------------------------------------------- startup

    async def start(self) -> None:
        """Discover endpoints, load the key set eagerly, start the refresher tasks."""
        if self._startup_error is None:
            try:
                await self._discover()
            except (IdentityProviderUnavailableError, _IdpTransientFault, _BreakerOpenFault) as exc:
                self._record_fault("discovery", exc)
            try:
                await self._get_jwks(force=True)
            except (
                IdentityProviderUnavailableError,
                _IdpTransientFault,
                _BreakerOpenFault,
            ) as exc:
                # A cold-start IdP outage must not crash the process: the
                # refresher retries and health() reports the fault.
                self._record_fault("jwks_startup", exc)
        self._tasks = (
            asyncio.create_task(self._jwks_refresh_loop(), name="oidc-jwks-refresh"),
            asyncio.create_task(self._revocation_refresh_loop(), name="oidc-revocation-poll"),
        )

    async def aclose(self) -> None:
        """Stop the refresher tasks with a bounded grace period, then close the client."""
        self._closed = True
        tasks = [task for task in (*self._tasks, self._kid_refresh_task) if task is not None]
        for task in tasks:
            task.cancel()
        if tasks:
            # In-flight IdP responses get a short window instead of being severed
            # mid-read, which is what leaves no half-written state behind.
            await asyncio.wait(tasks, timeout=SHUTDOWN_GRACE_S)
        self._tasks = ()
        self._kid_refresh_task = None
        await self._client.aclose()

    def _record_fault(self, context: str, exc: BaseException) -> None:
        """Remember the last fault for ``health()``; log counters, never payloads."""
        self._last_error = f"{context}: {type(exc).__name__}"
        self._logger.warning(
            "idp_call_failed",
            event="idp_call_failed",
            context=context,
            exc_type=type(exc).__name__,
            error_code="IDP_UNAVAILABLE",
        )

    # -------------------------------------------------------- port: token calls

    async def exchange_authorization_code(self, req: AuthCodeExchangeRequest) -> TokenBundle:
        """Redeem an authorization code plus PKCE verifier for a token bundle.

        The redirect URI is validated against the configured allowlist before any
        outbound call; a bad, expired or replayed code surfaces as
        ``AuthorizationCodeInvalidError`` (never a 500) and is never retried.
        """
        self._refuse_if_misconfigured()
        code = str(_read(req, "code", default="") or "")
        verifier = str(_read(req, "code_verifier", default="") or "")
        redirect_uri = str(_read(req, "redirect_uri", default="") or "")
        client_id = str(_read(req, "client_id", default="") or self._client_id)

        self._require_registered_redirect_uri(redirect_uri)
        if not code or len(code) > MAX_CODE_CHARS:
            raise AuthorizationCodeInvalidError("Authorization code could not be redeemed")
        self._require_wellformed_verifier(verifier)
        if client_id != self._client_id:
            raise AuthorizationCodeInvalidError("Authorization code could not be redeemed")

        code_digest = _sha256_hex(code)
        if self._code_already_exchanged(code_digest):
            # A replayed callback is a possible interception: opaque response for
            # the caller, forensic detail to the log only.
            self._logger.warning(
                "authorization_code_replay_detected",
                event="authorization_code_replay_detected",
                code_hint=_hint(code),
                error_code="AUTH_CODE_INVALID",
            )
            raise AuthorizationCodeInvalidError("Authorization code could not be redeemed")

        body = await self._post_form(
            self._require_endpoint(self._token_endpoint),
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
                "client_id": client_id,
                "client_secret": self._client_secret,
            },
            grant_type="authorization_code",
            failure=lambda: AuthorizationCodeInvalidError(
                "Authorization code could not be redeemed"
            ),
        )

        self._remember_code_digest(code_digest)
        return self._bundle_from_response(body)

    async def rotate_refresh_token(
        self, refresh_token: str, *, family_hint: str | None = None
    ) -> TokenBundle:
        """Redeem a refresh token once, rotating it and recording its family.

        Fails closed while ``CachePort`` is degraded: minting a replacement
        without recording the presented token as used is exactly the dual-mint
        this rotation exists to prevent, so durability wins for this mutation.
        """
        self._refuse_if_misconfigured()
        if not isinstance(refresh_token, str) or not refresh_token:
            raise AccessTokenInvalidError("Refresh token could not be redeemed")
        if len(refresh_token.encode("utf-8")) > MAX_TOKEN_STRING_BYTES:
            raise AccessTokenInvalidError("Refresh token could not be redeemed")

        if self._cache.degraded:
            self._logger.warning(
                "rotation_state_unavailable",
                event="rotation_state_unavailable",
                reason="cache_degraded",
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)

        presented_hash = _sha256_hex(refresh_token)
        state = self._rotation_state(presented_hash)
        if self._cache.degraded:
            raise IdentityProviderUnavailableError(_UNAVAILABLE)

        if state is not None and state.used:
            await self._revoke_family(state.family_id, presented_hash, refresh_token)
            raise RefreshTokenReusedError("Refresh token could not be redeemed")

        if state is not None:
            family_id = state.family_id
        elif family_hint:
            family_id = family_hint
        else:
            # Random and unlinked to any identity: the family id is a revocation
            # correlation handle, never a user identifier.
            family_id = _sha256_hex(f"{presented_hash}:{self._clock()}")

        body = await self._post_form(
            self._require_endpoint(self._token_endpoint),
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            },
            grant_type="refresh_token",
            failure=lambda: AccessTokenInvalidError("Refresh token could not be redeemed"),
        )

        bundle = self._bundle_from_response(body)
        successor = _read(bundle, "refresh_token", default=None)
        successor_hash = (
            _sha256_hex(successor) if isinstance(successor, str) and successor else None
        )

        self._store_state(presented_hash, _RotationState(family_id, True, successor_hash))
        if successor_hash is not None:
            self._store_state(successor_hash, _RotationState(family_id, False, None))
        self._append_to_family(family_id, *[h for h in (presented_hash, successor_hash) if h])

        if self._cache.degraded:
            # The write may have been swallowed: drop the minted successor as well,
            # so a second redemption cannot be served from it either.
            if successor_hash is not None:
                self._cache.evict(self._rotation_key(successor_hash))
            self._logger.error(
                "rotation_state_unavailable_after_write",
                event="rotation_state_unavailable_after_write",
                family_id=family_id,
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)

        return bundle

    async def verify_access_token(self, token: str) -> PrincipalClaims:
        """Verify a token against the cached key snapshot; performs no network I/O.

        An unknown ``kid`` schedules at most one throttled background refresh and
        rejects this token; nothing here awaits the IdP, which is what preserves
        both the SLA and the port's rule that this method never reports the IdP
        unavailable.
        """
        claims = self._claims_to_principal(self._decode(token))
        if not self._breaker.closed:
            # Documented privilege-staleness window: role changes at the IdP stay
            # invisible until this token expires, so every validation during an
            # outage is attributable. ``sub`` is PII: logged as a digest only.
            self._logger.warning(
                "idp_validation_while_breaker_open",
                event="idp_validation_while_breaker_open",
                subject=_subject_hint(claims),
                roles=sorted(_read(claims, "roles", default=()) or ()),
                breaker_state=self._breaker.state,
            )
        return claims

    async def is_revoked(self, claims: PrincipalClaims) -> bool:
        """Answer revocation from the cached view; never raises, never awaits the network."""
        jti = _read(claims, "jwt_id", "jti")
        session_id = _read(claims, "session_id", "sid")
        revoked = (isinstance(jti, str) and jti in self._revoked_jti) or (
            isinstance(session_id, str) and session_id in self._revoked_sessions
        )
        if revoked:
            self._logger.info(
                "revoked_principal_rejected",
                event="revoked_principal_rejected",
                subject=_subject_hint(claims),
            )
        return revoked

    async def revoke(self, token: str, *, kind: str) -> None:
        """Best-effort revocation at the IdP; failures land in ``health()`` and never propagate."""
        if kind not in ("access", "refresh"):
            raise ValueError("kind must be 'access' or 'refresh'")
        if not isinstance(token, str) or not token:
            self._last_error = "revoke_skipped: empty token"
            return
        if len(token.encode("utf-8")) > MAX_TOKEN_STRING_BYTES:
            self._last_error = "revoke_rejected: token too large"
            return
        if self._startup_error is not None or self._closed:
            self._last_error = "revoke_skipped: adapter not ready"
            return
        url = self._revocation_endpoint or self._introspection_endpoint
        if url is None:
            self._last_error = "revoke_skipped: no revocation endpoint discovered"
            return
        try:
            await self._post_form(
                url,
                {
                    "token": token,
                    "token_type_hint": f"{kind}_token",
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                },
                grant_type="revocation",
                failure=lambda: IdentityProviderUnavailableError(_UNAVAILABLE),
            )
        except Exception as exc:  # noqa: BLE001 - logout must succeed for the user anyway
            self._last_error = f"revoke_failed: {type(exc).__name__}"
            self._logger.warning(
                "idp_revocation_failed",
                event="idp_revocation_failed",
                token_kind=kind,
                token_hint=_hint(token),
                exc_type=type(exc).__name__,
                error_code="IDP_UNAVAILABLE",
            )

    async def step_up_required(
        self, claims: PrincipalClaims, operation: PrivilegedOperation
    ) -> bool:
        """Pure predicate: a privileged operation on a session lacking the assertion.

        Zero I/O, so it stays enforced while the IdP is down -- which is what
        closes the revocation fail-open gap for privileged paths.
        """
        if not isinstance(operation, PrivilegedOperation):
            raise ValueError("operation must be a PrivilegedOperation member")
        if operation not in _PRIVILEGED_OPERATIONS:
            return False
        return not bool(_read(claims, "is_privileged_session", default=False))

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
        """Build the authorization URL: pure string shaping, never a client secret."""
        self._refuse_if_misconfigured()
        self._require_registered_redirect_uri(redirect_uri)
        for name, value, limit in (
            ("state", state, MAX_NONCE_CHARS),
            ("nonce", nonce, MAX_NONCE_CHARS),
            ("code_challenge", code_challenge, MAX_CODE_CHARS),
        ):
            if not isinstance(value, str) or not value or len(value) > limit:
                raise ValueError(f"{name} must be a non-empty string of at most {limit} chars")
        if prompt is not None and prompt not in _ALLOWED_PROMPT_VALUES:
            raise ValueError("prompt is outside the configured allowlist")
        if requested_acr is not None and requested_acr not in self._step_up_acr_values:
            raise ValueError("requested_acr is outside the configured step-up allowlist")

        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": self._scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            # S256 only: ``plain`` is never emitted.
            "code_challenge_method": "S256",
        }
        if prompt is not None:
            params["prompt"] = prompt
        if requested_acr is not None:
            params["acr_values"] = requested_acr
        base = self._require_endpoint(self._authorization_endpoint)
        return f"{base}?{urlencode(params)}"

    async def health(self) -> IdPHealth:
        """Cached readiness snapshot; never a live probe, and never raises."""
        stale_seconds = self._revocation_stale_seconds()
        try:
            cache_degraded = bool(self._cache.degraded)
        except Exception:  # noqa: BLE001 - a failing cache cannot fail health()
            cache_degraded = True
        stale = stale_seconds > _REVOCATION_STALE_WARN_SECONDS
        allows_new_logins = (
            self._breaker.closed
            and self._startup_error is None
            and self._token_endpoint is not None
        )
        detail = self._last_error
        if stale:
            detail = f"{detail}; revocation_view_stale" if detail else "revocation_view_stale"
        if cache_degraded:
            detail = (
                f"{detail}; revocation_view_unavailable"
                if detail
                else "revocation_view_unavailable"
            )
        candidates: dict[str, Any] = {
            "healthy": allows_new_logins and not cache_degraded,
            "breaker_state": self._breaker.state,
            "circuit_state": self._breaker.state,
            "allows_new_logins": allows_new_logins,
            "last_jwks_refresh": self._last_jwks_refresh,
            "last_jwks_refresh_utc": self._last_jwks_refresh,
            "jwks_refreshed_at": self._last_jwks_refresh,
            "jwks_key_count": len(self._jwks.keys),
            "revoked_jti_count": len(self._revoked_jti),
            "revoked_session_count": len(self._revoked_sessions),
            "revocation_stale_seconds": stale_seconds,
            "revocation_cache_stale_seconds": stale_seconds,
            "revocation_view_stale": stale,
            "discovery_complete": self._token_endpoint is not None,
            "startup_error": self._startup_error,
            "last_error": detail,
            "detail": detail,
            "degraded": cache_degraded or stale,
        }
        try:
            return _project(IdPHealth, candidates)
        except KeyError as exc:
            self._logger.error("idp_health_projection_unsupported", detail=str(exc))
        try:
            return _project_total(IdPHealth, candidates)
        except Exception as exc:  # noqa: BLE001 - total by port contract
            self._logger.error("idp_health_projection_failed", exc_type=type(exc).__name__)
            return _project_total(IdPHealth, {})

    # --------------------------------------------------------------- background

    async def _jwks_refresh_loop(self) -> None:
        """Refresh the key set on the contract interval, keeping the old one on error."""
        while not self._closed:
            try:
                await asyncio.sleep(JWKS_REFRESH_INTERVAL_SECONDS)
                await self._get_jwks(force=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - stale keys beat no keys
                self._record_fault("jwks_refresh", exc)

    async def _revocation_refresh_loop(self) -> None:
        """Poll the shared revocation view within the <= 5 s window."""
        while not self._closed:
            try:
                await asyncio.sleep(self._revocation_interval)
                await asyncio.to_thread(self._refresh_revocation_once)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the cached view keeps serving
                self._logger.warning(
                    "revocation_refresh_failed",
                    event="revocation_refresh_failed",
                    exc_type=type(exc).__name__,
                    stale_seconds=round(self._revocation_stale_seconds(), 3),
                )

    def _refresh_revocation_once(self) -> None:
        """Swap in a fresh revocation snapshot, or keep the previous one explicitly."""
        if self._cache.degraded:
            self._note_revocation_degradation("cache_degraded")
            return
        try:
            values = self._cache.mget([_REVOKED_JTI_KEY, _REVOKED_SESSION_KEY])
        except Exception:  # noqa: BLE001 - degrade explicitly, keep the old snapshot
            self._note_revocation_degradation("read_failed")
            return
        if self._cache.degraded:
            self._note_revocation_degradation("read_degraded")
            return
        self._revoked_jti = _decode_member_set(values.get(_REVOKED_JTI_KEY))
        self._revoked_sessions = _decode_member_set(values.get(_REVOKED_SESSION_KEY))
        if self._revoked_stale_since is not None:
            self._logger.info(
                "revocation_view_recovered",
                event="revocation_view_recovered",
                stale_seconds=round(self._clock() - self._revoked_stale_since, 3),
            )
        self._revoked_stale_since = None

    def _note_revocation_degradation(self, reason: str) -> None:
        """Record the staleness start once; the WARN fires per transition, not per poll."""
        if self._revoked_stale_since is None:
            self._revoked_stale_since = self._clock()
            self._logger.warning(
                "revocation_view_stale",
                event="revocation_view_stale",
                reason=reason,
                max_staleness_s=REVOCATION_MAX_STALENESS_SECONDS,
            )

    def _revocation_stale_seconds(self) -> float:
        if self._revoked_stale_since is None:
            return 0.0
        return max(0.0, self._clock() - self._revoked_stale_since)

    # --------------------------------------------------------------------- JWKS

    async def _discover(self) -> None:
        """Resolve ``jwks_uri`` and the OAuth endpoints from the discovery document."""
        if self._token_endpoint is not None:
            return
        document = await self._get_json(self._discovery_url, context="discovery")
        for endpoint in (
            "token_endpoint",
            "authorization_endpoint",
            "introspection_endpoint",
            "revocation_endpoint",
        ):
            candidate = document.get(endpoint)
            if isinstance(candidate, str) and self._is_issuer_origin(candidate):
                setattr(self, f"_{endpoint}", candidate.rstrip("/"))
        if self._jwks_uri is None:
            discovered = document.get("jwks_uri")
            if isinstance(discovered, str) and self._is_issuer_origin(discovered):
                self._jwks_uri = discovered.rstrip("/")
            else:
                raise IdentityProviderUnavailableError(_UNAVAILABLE)
        self._last_error = None

    async def _get_jwks(self, force: bool = False) -> _JwkCache:
        """Return a fresh-enough key snapshot, fetching at most once per window."""
        snapshot = self._jwks
        if not force and self._is_jwks_fresh(snapshot):
            return snapshot
        async with self._jwks_lock:
            snapshot = self._jwks
            # Re-checked inside the lock: callers queued behind the fetch return the
            # new snapshot instead of issuing another one (single flight).
            if not force and self._is_jwks_fresh(snapshot):
                return snapshot
            document = await self._get_json(self._jwks_uri or self._discovery_url, context="jwks")
            raw_keys = document.get("keys")
            keys = self._parse_jwks(raw_keys if isinstance(raw_keys, list) else [])
            if not keys:
                raise IdentityProviderUnavailableError(_UNAVAILABLE)
            # One assignment swaps the snapshot: a concurrent verification observes
            # either the old or the new key set, never a torn one (CWE-362).
            self._jwks = _JwkCache(keys=keys, fetched_at=self._clock())
            self._last_jwks_refresh = _utc_from_epoch(self._clock())
            self._last_error = None
            self._logger.info(
                "jwks_refreshed", event="jwks_refreshed", key_count=len(keys), kids=sorted(keys)
            )
            return self._jwks

    def _is_jwks_fresh(self, snapshot: _JwkCache) -> bool:
        return bool(snapshot.keys) and (
            self._clock() - snapshot.fetched_at
        ) < JWKS_REFRESH_INTERVAL_SECONDS

    def _parse_jwks(self, raw_keys: Sequence[Any]) -> Mapping[str, _JwkEntry]:
        """Translate a JWKS document into verified entries, refusing unsafe keys."""
        entries: dict[str, _JwkEntry] = {}
        for raw in list(raw_keys)[:_MAX_JWKS_KEYS]:
            if not isinstance(raw, Mapping):
                continue
            kid = raw.get("kid")
            kty = raw.get("kty")
            if not isinstance(kid, str) or not kid.strip() or len(kid) > MAX_SUBJECT_CHARS:
                continue
            if not isinstance(kty, str) or kty not in _KTY_ALGORITHMS:
                # ``oct``/``okp``/unknown families are the HMAC-confusion and
                # empty-key forgery surface: never loadable as verification keys.
                self._logger.warning("jwks_key_skipped", kid=kid, kty=str(kty), reason="key_family")
                continue
            allowed = _KTY_ALGORITHMS[kty]
            declared = raw.get("alg")
            if isinstance(declared, str) and declared:
                if declared not in allowed:
                    self._logger.warning("jwks_key_skipped", kid=kid, kty=kty, reason="algorithm")
                    continue
                allowed = frozenset({declared})
            use = raw.get("use")
            if isinstance(use, str) and use and use != "sig":
                self._logger.warning("jwks_key_skipped", kid=kid, kty=kty, reason="use")
                continue
            try:
                key = jwt.PyJWK(dict(raw)).key
            except Exception:  # noqa: BLE001 - one malformed key must not poison the set
                self._logger.warning("jwks_key_skipped", kid=kid, kty=kty, reason="malformed")
                continue
            entries[kid] = _JwkEntry(key=key, kty=kty, algorithms=allowed)
        return entries

    def _schedule_jwks_refresh_for_kid(self, kid: str) -> None:
        """Throttle forced fetches to one per ``kid`` per cooldown (CWE-400)."""
        now = self._clock()
        if (now - self._kid_refresh_at.get(kid, 0.0)) < UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS:
            return
        if self._kid_refresh_task is not None and not self._kid_refresh_task.done():
            return
        if len(self._kid_refresh_at) > _MAX_TRACKED_KIDS:
            cutoff = now - UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS
            self._kid_refresh_at = {k: v for k, v in self._kid_refresh_at.items() if v > cutoff}
        self._kid_refresh_at[kid] = now
        self._kid_refresh_task = asyncio.create_task(self._forced_jwks_refresh())

    async def _forced_jwks_refresh(self) -> None:
        """Background fetch for an unknown ``kid``; the requesting call already failed closed."""
        try:
            await self._get_jwks(force=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - the scheduled refresher will retry
            self._record_fault("jwks_forced_refresh", exc)

    # ----------------------------------------------------------------- decoding

    def _decode(self, token: str) -> Mapping[str, Any]:
        """Verify a token's signature and claims against the cached key set."""
        if not isinstance(token, str) or not token:
            raise AccessTokenInvalidError("Access token is invalid")
        if len(token.encode("utf-8")) > MAX_TOKEN_STRING_BYTES:
            # Rejected before any parsing work: an oversized token is a resource
            # exhaustion attempt, not a verification failure (CWE-400).
            raise AccessTokenInvalidError("Access token is invalid")
        segments = token.split(".")
        if len(segments) != 3 or not all(segments):
            # An empty signature segment is a forgery shape, not a token.
            raise AccessTokenInvalidError("Access token is invalid")

        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:  # noqa: BLE001 - malformed JOSE is always invalid
            raise AccessTokenInvalidError("Access token is invalid") from exc
        if not isinstance(header, Mapping):
            raise AccessTokenInvalidError("Access token is invalid")

        forbidden = _FORBIDDEN_HEADER_PARAMETERS.intersection(header)
        if forbidden:
            self._logger.warning(
                "jwt_rejected_forbidden_header",
                event="jwt_rejected_forbidden_header",
                parameters=sorted(forbidden),
            )
            raise AccessTokenInvalidError("Access token is invalid")

        algorithm = header.get("alg")
        if not isinstance(algorithm, str) or algorithm not in _ALLOWED_ALGORITHMS:
            # ``none``, every HMAC family and every PS* family die here, before any
            # key is consulted (CWE-347).
            raise AccessTokenInvalidError("Access token is invalid")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise AccessTokenInvalidError("Access token is invalid")

        entry = self._jwks.keys.get(kid)
        if entry is None:
            self._schedule_jwks_refresh_for_kid(kid)
            # This token is refused whatever the refresh returns: accepting an
            # unverifiable signature is never an option.
            raise AccessTokenInvalidError("Access token is invalid")

        if algorithm not in entry.algorithms:
            # Key-family/algorithm coherence is decided here rather than being
            # handed to the library to guess.
            self._logger.warning(
                "jwt_algorithm_key_mismatch",
                event="jwt_algorithm_key_mismatch",
                kid=kid,
                key_family=entry.kty,
            )
            raise AccessTokenInvalidError("Access token is invalid")

        try:
            payload = jwt.decode(
                token,
                entry.key,
                algorithms=[algorithm],
                audience=self._audience,
                issuer=self._issuer,
                leeway=_CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "nbf", "iat", "sub", "aud", "iss", "jti"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AccessTokenExpiredError("Access token has expired") from exc
        except Exception as exc:  # noqa: BLE001 - library detail stays inside this module
            raise AccessTokenInvalidError("Access token is invalid") from exc
        if not isinstance(payload, Mapping):
            raise AccessTokenInvalidError("Access token is invalid")

        self._assert_claim_bindings(payload)
        self._assert_unseen_jti(payload)
        return payload

    def _assert_claim_bindings(self, payload: Mapping[str, Any]) -> None:
        """Exact issuer/audience binding plus the §5.1 lifetime ceilings."""
        issuer = payload.get("iss")
        if not isinstance(issuer, str) or issuer.rstrip("/") != self._issuer:
            # Trailing-slash normalisation on both sides closes the issuer-suffix
            # confusion variant; ``iss``/``aud`` are equality, never substring tests.
            raise AccessTokenInvalidError("Access token is invalid")

        audience = payload.get("aud")
        if isinstance(audience, (list, tuple)):
            if self._audience not in audience:
                raise AccessTokenInvalidError("Access token is invalid")
        elif audience != self._audience:
            raise AccessTokenInvalidError("Access token is invalid")

        subject = payload.get("sub")
        if (
            not isinstance(subject, str)
            or not subject.strip()
            or len(subject) > MAX_SUBJECT_CHARS
        ):
            raise AccessTokenInvalidError("Access token is invalid")

        issued_at = payload.get("iat")
        not_before = payload.get("nbf")
        expires_at = payload.get("exp")
        if not all(
            isinstance(value, (int, float)) and not isinstance(value, bool)
            for value in (issued_at, not_before, expires_at)
        ):
            raise AccessTokenInvalidError("Access token is invalid")
        now = self._clock()
        if issued_at > now + _CLOCK_SKEW_SECONDS:
            raise AccessTokenInvalidError("Access token is invalid")
        if expires_at <= issued_at:
            raise AccessTokenInvalidError("Access token is invalid")
        if (expires_at - issued_at) > (MAX_ACCESS_EXPIRES_IN_SECONDS + _CLOCK_SKEW_SECONDS):
            # The 15-minute ceiling is a contract: a misissued long-lived token is
            # refused rather than silently honoured.
            raise AccessTokenInvalidError("Access token is invalid")
        if expires_at < now - _CLOCK_SKEW_SECONDS:
            raise AccessTokenExpiredError("Access token has expired")

    def _assert_unseen_jti(self, payload: Mapping[str, Any]) -> None:
        """Reject a ``jti`` already seen within its own ``exp`` window (CWE-294)."""
        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti.strip() or len(jti) > MAX_SUBJECT_CHARS:
            raise AccessTokenInvalidError("Access token is invalid")
        expires_at = float(payload["exp"])
        now = self._clock()
        with self._seen_lock:
            seen_until = self._seen_jti.get(jti)
            if seen_until is not None and seen_until > now:
                self._logger.warning(
                    "access_token_replay_detected",
                    event="access_token_replay_detected",
                    subject=_hint(str(payload.get("sub", ""))),
                    error_code="AUTH_TOKEN_INVALID",
                )
                raise AccessTokenInvalidError("Access token is invalid")
            self._seen_jti[jti] = expires_at
            if len(self._seen_jti) > _MAX_SEEN_JTI:
                self._seen_jti = {
                    key: value for key, value in self._seen_jti.items() if value > now
                }

    def _claims_to_principal(self, payload: Mapping[str, Any]) -> PrincipalClaims:
        """Anti-corruption translator: IdP wire claims onto the port's value object.

        Unknown claims are dropped, never merged; a missing ``roles`` claim yields
        the empty set (least privilege, downstream 403) and never a default role;
        privilege derives only from ``acr``/``amr``, never from role membership.
        """
        issued_at = _utc_from_epoch(float(payload["iat"]))
        expires_at = _utc_from_epoch(float(payload["exp"]))
        restrictions = payload.get("data_restrictions")
        restriction_map = restrictions if isinstance(restrictions, Mapping) else {}
        accounts = _restriction_value(restriction_map.get("accounts"))
        entities = _restriction_value(restriction_map.get("entities"))
        role_values = _string_set(payload.get("roles"))
        scope_values = _scope_set(payload.get("scope"), payload.get("scopes"))
        acr_values = _string_set(payload.get("acr"))
        amr_values = _string_set(payload.get("amr"))
        privileged = bool(acr_values & self._step_up_acr_values) or bool(
            amr_values & self._step_up_amr_methods
        )
        jurisdiction = payload.get("jurisdiction")
        if not isinstance(jurisdiction, str):
            jurisdiction = None
        subject = str(payload["sub"])
        jwt_id = str(payload["jti"])
        session_id = payload.get("sid")
        candidates: dict[str, Any] = {
            "subject": subject,
            "user_id": subject,
            "jwt_id": jwt_id,
            "jti": jwt_id,
            "roles": role_values,
            "scopes": scope_values,
            "permissions": frozenset(),
            "jurisdiction": jurisdiction,
            "authorized_account_ids": accounts,
            "entity_ids": entities,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "authenticated_at": issued_at,
            "session_id": session_id if isinstance(session_id, str) and session_id else jwt_id,
            "acr": next(iter(sorted(acr_values)), None),
            "amr": amr_values,
            "is_privileged_session": privileged,
        }
        try:
            return _project(PrincipalClaims, candidates)
        except KeyError as exc:
            self._logger.error("claim_projection_unsupported", detail=str(exc))
            raise AccessTokenInvalidError("Access token is invalid") from exc
        except ValueError as exc:
            # A claim shape the value object refuses is an invalid token: never a
            # 500, and never a widened scope.
            raise AccessTokenInvalidError("Access token is invalid") from exc

    # ------------------------------------------------------------ rotation state

    def _rotation_key(self, token_hash: str) -> str:
        return f"{_ROTATION_PREFIX}:{token_hash}"

    def _family_key(self, family_id: str) -> str:
        return f"{_FAMILY_PREFIX}:{family_id}"

    def _rotation_state(self, token_hash: str) -> _RotationState | None:
        """Read single-use bookkeeping; a malformed payload reads as untracked."""
        raw = self._cache.get(self._rotation_key(token_hash))
        if raw is None:
            return None
        state = _RotationState.from_json(raw)
        if state is None:
            self._logger.warning("rotation_state_malformed", event="rotation_state_malformed")
        return state

    def _store_state(self, token_hash: str, state: _RotationState) -> None:
        self._cache.set(self._rotation_key(token_hash), state.to_json(), self._refresh_ttl_seconds)

    def _append_to_family(self, family_id: str, *hashes: str) -> None:
        """Extend the family index that makes reuse escalation a whole-family action."""
        if not hashes:
            return
        existing = _decode_member_set(self._cache.get(self._family_key(family_id)))
        self._cache.set(
            self._family_key(family_id),
            json.dumps(sorted(existing | set(hashes))),
            self._refresh_ttl_seconds,
        )

    async def _revoke_family(
        self, family_id: str, presented_hash: str, presented_token: str
    ) -> None:
        """Retire every family member, then attempt the IdP-side revocation.

        Only the presented token still exists as material -- its family members
        survive as digests -- so the IdP call covers the presented token while the
        rest are made unrotatable here. A partial failure is an ERROR rather than a
        swallowed event, so the compliance workflow can reconcile it.
        """
        members = _decode_member_set(self._cache.get(self._family_key(family_id)))
        members |= {presented_hash}
        evicted = 0
        for member_hash in members:
            try:
                self._cache.evict(self._rotation_key(member_hash))
                evicted += 1
            except Exception:  # noqa: BLE001 - reported below rather than hidden
                continue
        if evicted < len(members):
            self._logger.error(
                "refresh_token_family_partial_eviction",
                event="refresh_token_family_partial_eviction",
                family_id=family_id,
                evicted=evicted,
                member_count=len(members),
                error_code="AUTH_REFRESH_REUSED",
            )
        await self.revoke(presented_token, kind="refresh")
        self._logger.error(
            "refresh_token_reuse_family_revoked",
            event="refresh_token_reuse_family_revoked",
            family_id=family_id,
            member_count=len(members),
            token_hint=_hint(presented_token),
            error_code="AUTH_REFRESH_REUSED",
        )

    # -------------------------------------------------------------- code replay

    def _code_already_exchanged(self, code_digest: str) -> bool:
        """Whether this code was already redeemed, across replicas and in-process."""
        if self._cache.get(f"{_CODE_PREFIX}:{code_digest}") is not None:
            return True
        if self._cache.degraded:
            # Login availability is preserved: the in-process window still catches
            # a replay burst following an already-remembered code.
            self._logger.warning("code_replay_cache_degraded", event="code_replay_cache_degraded")
            expires_at = self._code_replay.get(code_digest)
            return expires_at is not None and expires_at > self._clock()
        return False

    def _remember_code_digest(self, code_digest: str) -> None:
        now = self._clock()
        self._code_replay[code_digest] = now + _CODE_REPLAY_TTL_SECONDS
        if len(self._code_replay) > _MAX_SEEN_JTI:
            self._code_replay = {k: v for k, v in self._code_replay.items() if v > now}
        self._cache.set(f"{_CODE_PREFIX}:{code_digest}", "1", _CODE_REPLAY_TTL_SECONDS)

    # ---------------------------------------------------------------- IdP calls

    async def _get_json(self, url: str, *, context: str) -> Mapping[str, Any]:
        """GET a JSON document through the breaker and the retry loop."""
        return await self._call(
            lambda: self._request("GET", url, None),
            context=context,
            failure=lambda: IdentityProviderUnavailableError(_UNAVAILABLE),
        )

    async def _post_form(
        self,
        url: str,
        data: Mapping[str, str],
        *,
        grant_type: str,
        failure: Callable[[], Exception],
    ) -> Mapping[str, Any]:
        """POST a form-encoded body, mapping a 4xx answer to the caller's typed error.

        ``httpx`` performs the form encoding and nothing is pre-encoded here, which
        is what stops a double-encoding or bypassed-encoding request-splitting
        vector. Only the grant type and digests are logged -- ``client_secret``,
        ``code``, ``code_verifier`` and ``refresh_token`` never reach a log line.
        """
        return await self._call(
            lambda: self._request("POST", url, dict(data)),
            context=grant_type,
            failure=failure,
        )

    async def _call(
        self,
        operation: Callable[[], Any],
        *,
        context: str,
        failure: Callable[[], Exception],
    ) -> Mapping[str, Any]:
        """Admit one logical IdP call through the breaker, retrying inside it.

        Only transport faults, 429 and 5xx re-enter the loop. A 4xx is the caller's
        typed error and never retries: re-trying ``invalid_grant`` burns the IdP's
        rate-limit budget and delays the 401 the caller is owed. A breaker
        short-circuit is never retried either -- that would amplify the very outage
        the breaker exists to cap -- and surfaces as the port's single outage
        exception, because the port's matrix names exactly one exception for
        callers and the breaker's state stays server-side detail.
        """
        try:
            return await self._breaker.call_async(
                lambda: self._retry_within_budget(operation, context=context, failure=failure)
            )
        except _BreakerOpenFault as exc:
            self._last_error = f"{context}: breaker_open"
            raise IdentityProviderUnavailableError(_UNAVAILABLE) from exc

    async def _retry_within_budget(
        self,
        operation: Callable[[], Any],
        *,
        context: str,
        failure: Callable[[], Exception],
    ) -> Mapping[str, Any]:
        """Jittered exponential backoff inside one breaker admission."""
        started = self._clock()
        spent = 0.0
        attempt = 0
        while True:
            try:
                return await operation()
            except (asyncio.CancelledError, KeyboardInterrupt, SystemExit):
                raise
            except _IdpRejectedRequest as exc:
                self._last_error = f"{context}: http_{exc.status}"
                raise failure() from exc
            except _IdpTransientFault as exc:
                last_fault: BaseException = exc.upstream
            except IdentityProviderUnavailableError as exc:
                self._record_fault(context, exc)
                raise
            except Exception as exc:  # noqa: BLE001 - unclassified faults are terminal
                last_fault = exc

            if attempt >= RETRY_MAX_ATTEMPTS:
                self._record_fault(context, last_fault)
                raise IdentityProviderUnavailableError(_UNAVAILABLE) from last_fault

            delay = RETRY_BASE_S * (RETRY_FACTOR**attempt)
            delay *= 1.0 + self._rng.uniform(-RETRY_JITTER, RETRY_JITTER)
            delay = max(delay, 0.0)
            if spent + delay > RETRY_TOTAL_CAP_S:
                self._record_fault(context, last_fault)
                raise IdentityProviderUnavailableError(_UNAVAILABLE) from last_fault
            if (self._clock() - started) + delay > AUTH_WALL_BUDGET_S:
                self._record_fault(context, last_fault)
                raise IdentityProviderUnavailableError(_UNAVAILABLE) from last_fault
            await asyncio.sleep(delay)
            spent += delay
            attempt += 1

    async def _request(
        self, method: str, url: str, data: dict[str, str] | None
    ) -> Mapping[str, Any]:
        """Issue one request, classifying the answer before anything reaches a caller."""
        try:
            async with self._client.stream(method, url, data=data) as response:
                body = await self._read_capped(response)
                status = response.status_code
        except httpx.HTTPError as exc:
            # Connect/read/pool timeouts and every transport fault are the retry
            # path; only the exception type name is ever logged, since an httpx
            # message can carry the full request URL.
            raise _IdpTransientFault(exc) from exc
        if status >= 500:
            raise _IdpTransientFault(RuntimeError(f"upstream_{status}"))
        if status >= 400:
            return self._translate_error_response(status, body)
        return self._parse_json(body)

    async def _read_capped(self, response: httpx.Response) -> bytes:
        """Consume a body incrementally and abort past the cap (CWE-400)."""
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > _MAX_RESPONSE_BYTES:
                raise IdentityProviderUnavailableError(_UNAVAILABLE)
            chunks.append(chunk)
        return b"".join(chunks)

    def _translate_error_response(self, status: int, body: bytes) -> Mapping[str, Any]:
        """Turn an OAuth error document into a control-flow decision."""
        if status == 429:
            raise _IdpTransientFault(RuntimeError("upstream_rate_limited"))
        document = self._parse_json(body)
        error = document.get("error")
        error_name = error if isinstance(error, str) else None
        if status in (401, 403) or error_name in {"invalid_client", "unauthorized_client"}:
            # A client-credential fault is a deployment fault: reporting it as an
            # outage keeps the 503 maintenance posture instead of blaming the user.
            self._logger.error(
                "idp_client_credential_rejected",
                event="idp_client_credential_rejected",
                status=status,
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        self._logger.warning(
            "idp_rejected_request",
            event="idp_rejected_request",
            status=status,
            oauth_error=error_name,
            error_code="IDP_UNAVAILABLE",
        )
        raise _IdpRejectedRequest(status)

    @staticmethod
    def _parse_json(body: bytes) -> Mapping[str, Any]:
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise IdentityProviderUnavailableError(_UNAVAILABLE) from exc
        if not isinstance(decoded, dict):
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        return decoded

    def _bundle_from_response(self, body: Mapping[str, Any]) -> TokenBundle:
        """Build the port's token value object, refusing over-long lifetimes."""
        access_token = body.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        expires_in = body.get("expires_in", self._access_ttl_seconds)
        if (
            not isinstance(expires_in, (int, float))
            or isinstance(expires_in, bool)
            or expires_in <= 0
        ):
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        if expires_in > MAX_ACCESS_EXPIRES_IN_SECONDS + _CLOCK_SKEW_SECONDS:
            self._logger.error(
                "idp_access_token_ttl_exceeds_ceiling",
                event="idp_access_token_ttl_exceeds_ceiling",
                expires_in=int(expires_in),
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        now = self._clock()
        refresh_token = body.get("refresh_token")
        scope = body.get("scope")
        candidates: dict[str, Any] = {
            "access_token": access_token,
            "refresh_token": refresh_token if isinstance(refresh_token, str) else None,
            "token_type": "bearer",
            "expires_in": int(expires_in),
            "issued_at": _utc_from_epoch(now),
            "expires_at": _utc_from_epoch(now + int(expires_in)),
            "scope": scope if isinstance(scope, str) else None,
            "refresh_expires_in": self._refresh_ttl_seconds,
            "refresh_expires_at": _utc_from_epoch(now + self._refresh_ttl_seconds),
        }
        try:
            return _project(TokenBundle, candidates)
        except KeyError as exc:
            self._logger.error("token_bundle_projection_unsupported", detail=str(exc))
            raise IdentityProviderUnavailableError(_UNAVAILABLE) from exc
        except ValueError as exc:
            raise IdentityProviderUnavailableError(_UNAVAILABLE) from exc

    # --------------------------------------------------------------- validation

    def _refuse_if_misconfigured(self) -> None:
        """Surface a boot-time misconfiguration as a 503, not as a 500 at first login."""
        if self._startup_error is not None:
            self._logger.error(
                "idp_misconfigured",
                event="idp_misconfigured",
                reason=self._startup_error,
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)

    def _require_endpoint(self, endpoint: str | None) -> str:
        if endpoint is None:
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        return endpoint

    def _require_registered_redirect_uri(self, redirect_uri: str) -> None:
        """Exact-match the caller's redirect URI against the registered list.

        The URI is never assembled from request data, and an unregistered value is
        an open-redirect vector answered as a 503 rather than a 500.
        """
        if (
            not isinstance(redirect_uri, str)
            or not redirect_uri
            or len(redirect_uri) > MAX_REDIRECT_URI_CHARS
        ):
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        if redirect_uri in self._redirect_uri_allowlist:
            return
        if self._redirect_uri_allowlist:
            self._logger.warning(
                "redirect_uri_not_registered",
                event="redirect_uri_not_registered",
                redirect_uri_length=len(redirect_uri),
                error_code="IDP_UNAVAILABLE",
            )
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        # Non-production with nothing registered: issuer-origin https only.
        parts = urlsplit(redirect_uri)
        issuer = urlsplit(self._issuer)
        if parts.scheme != "https" or parts.netloc != issuer.netloc:
            raise IdentityProviderUnavailableError(_UNAVAILABLE)
        self._logger.warning("redirect_uri_allowlist_unset", event="redirect_uri_allowlist_unset")

    @staticmethod
    def _require_wellformed_verifier(verifier: str) -> None:
        if (
            not isinstance(verifier, str)
            or not PKCE_VERIFIER_MIN_CHARS <= len(verifier) <= PKCE_VERIFIER_MAX_CHARS
            or any(character not in _PKCE_UNRESERVED for character in verifier)
        ):
            # A malformed verifier is indistinguishable from a mismatch: the 401
            # the caller expects, never a 500.
            raise AuthorizationCodeInvalidError("Authorization code could not be redeemed")

    def _is_issuer_origin(self, url: str) -> bool:
        """Refuse discovered endpoints outside the configured issuer's https origin.

        Discovery data is upstream-controlled, so it is allowlisted rather than
        fetched blindly; https plus no redirects keeps the fetch itself bounded.
        """
        try:
            parts = urlsplit(url)
            issuer = urlsplit(self._issuer)
        except ValueError:
            return False
        return parts.scheme == "https" and bool(parts.netloc) and parts.netloc == issuer.netloc

    # ------------------------------------------------------------ config readers

    def _resolve_startup_error(self) -> str | None:
        """Detect an unsafe boot now rather than at the first login attempt."""
        if not self._client_secret:
            return "oidc_client_secret_unresolved"
        if not self._redirect_uri_allowlist and self._settings.is_production:
            return "oidc_redirect_uri_allowlist_unset"
        return None

    def _setting_set(self, name: str, default: frozenset[str]) -> frozenset[str]:
        raw = getattr(self._settings, name, None)
        if isinstance(raw, str):
            parts = [part.strip() for part in raw.split(",") if part.strip()]
        elif isinstance(raw, (list, tuple, set, frozenset)):
            parts = [str(part).strip() for part in raw if str(part).strip()]
        else:
            return default
        return frozenset(parts) or default

    def _setting_tuple(self, name: str) -> tuple[str, ...]:
        raw = getattr(self._settings, name, None)
        if isinstance(raw, str):
            return tuple(part.strip() for part in raw.split(",") if part.strip())
        if isinstance(raw, (list, tuple)):
            return tuple(str(part).strip() for part in raw if str(part).strip())
        return ()

    def _setting_text(self, name: str, default: str) -> str:
        raw = getattr(self._settings, name, None)
        if isinstance(raw, str) and raw.strip():
            return " ".join(raw.split())[:1024]
        return default

def _string_set(value: Any) -> frozenset[str]:
    """Coerce a claim into a set of clean opaque strings; anything else yields nothing."""
    if isinstance(value, (bytes, bytearray)):
        return frozenset()
    if isinstance(value, str):
        stripped = value.strip()
        return frozenset({stripped}) if stripped else frozenset()
    if not isinstance(value, (list, tuple, set, frozenset)):
        return frozenset()
    cleaned: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            continue
        item = item.strip()
        if not item or len(item) > MAX_SUBJECT_CHARS:
            continue
        if any(ord(char) < 32 or ord(char) == 127 for char in item):
            continue
        cleaned.add(item)
    return frozenset(cleaned)

def _scope_set(*values: Any) -> frozenset[str]:
    """Parse a space-separated scope string or a scope array into a set."""
    collected: set[str] = set()
    for value in values:
        if isinstance(value, str):
            collected.update(part for part in value.split() if part)
        elif isinstance(value, (list, tuple, set, frozenset)):
            collected.update(_string_set(value))
    return frozenset(
        scope
        for scope in collected
        if len(scope) <= MAX_SUBJECT_CHARS
        and not any(ord(char) < 32 or ord(char) == 127 for char in scope)
    )

def _restriction_value(value: Any) -> frozenset[str] | None:
    """Tri-state row-level scope: absent means un-narrowed, an empty list denies all."""
    if value is None:
        return None
    return _string_set(value)

def _decode_member_set(raw: str | None) -> frozenset[str]:
    """Decode a cached JSON string array of revocation or family members."""
    if raw is None:
        return frozenset()
    try:
        decoded = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return frozenset()
    if not isinstance(decoded, list):
        return frozenset()
    return _string_set(decoded[:_MAX_CACHE_MEMBERS])

def _subject_hint(claims: PrincipalClaims) -> str:
    """Opaque subject handle for a log line: the digest, never the PII ``sub``."""
    subject = _read(claims, "subject", "user_id", default="")
    return _hint(str(subject)) if subject else "unknown"
