"""Connection metadata for one upstream data source (Financial-Data ACL boundary).

The application *consumes* ERP/GL/banking/payroll data through a connector
contract it owns; the upstream systems themselves are out of scope. What is in
scope is the *metadata* admins maintain about them -- endpoint, credential
**reference**, schema contract, freshness and resilience thresholds -- because
"schema stability and availability of these systems are hard operational
dependencies" (section 6.4) has to be expressed as data the readiness probe and
the circuit breakers can read.

Credential material never lives here: only a reference into the secret manager
(``vault://``, ``env://``, ``awssm://``, ``gcp_sm://``, ``kms://``), resolved at
the adapter boundary. ``validate()`` rejects anything shaped like a pasted
secret, ``redacted()`` and ``health_descriptor()`` never echo more than the
reference's scheme, and ``__repr__`` is overridden so an accidental
``logging.debug(config)`` or traceback cannot leak it (CWE-200, CWE-532).

Domain leaf module: standard library plus the domain error taxonomy only. The
port it describes (``application/ports/external_data_source_port.py``) depends
inward on this entity, never the reverse, and no probing or I/O happens here --
the health probe lives in ``SourceRegistry``/the adapters. Every kind is
read-only for this application ("no writes/mutations to source data",
section 2.5); ``SourceKind.is_read_only_required`` states that at the type
level rather than as a mutable per-instance flag.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.domain.errors import DomainError

__all__ = [
    "BREAKER_WINDOW_SECONDS",
    "CredentialScheme",
    "DataSourceConfig",
    "SourceKind",
]

# Window paired with breaker_threshold when the registry builds a CircuitBreaker:
# section 3.4 defines the policy as "opens after 5 consecutive failures in 30s".
BREAKER_WINDOW_SECONDS = 30

_MAX_SOURCE_ID_CHARS = 128
_MAX_DISPLAY_NAME_CHARS = 256
_MAX_SCHEMA_CONTRACT_CHARS = 256
_MAX_CREDENTIAL_REF_CHARS = 200
_MAX_JURISDICTION_CHARS = 10
_MAX_LAST_HEALTH_CHARS = 16
_MAX_ERROR_CODE_CHARS = 128

# 1..30 s: the ceiling is 10 s p95 plus headroom for async-routed work, so a slow
# upstream can never silently violate the synchronous SLA (section 12, risk 2).
_TIMEOUT_MIN = 1
_TIMEOUT_MAX = 30
_BREAKER_MIN = 1
_BREAKER_MAX = 20
_FRESHNESS_MIN = 1
_FRESHNESS_MAX = 1440

# source_id doubles as a log-correlation token and a URL path segment, so the
# character class excludes whitespace and control characters (log forging).
_OPAQUE_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")

# '#' is included because it is Vault's KV version separator -- the documented
# example `vault://secret/data/gl#readonly` must validate. Everything else about
# the shape stays strict: no whitespace, no '=', no second scheme separator.
_CREDENTIAL_REF_RE = re.compile(r"(?:vault|env|awssm|gcp_sm|kms)://[A-Za-z0-9._/\-#]{1,200}")

_INSECURE_HTTP_SCHEME = "http"
_DB_SCHEMES = frozenset({"postgresql", "postgresql+asyncpg"})
# Allowlist, not a blocklist: file://, gopher://, dict://, ldap:// and ftp:// are
# the usual SSRF protocol-urination vectors and are refused by never being listed.
_ENDPOINT_SCHEMES = frozenset({"https", *_DB_SCHEMES, "socket"})

_CREDENTIAL_SCHEME_PREFIXES = ("vault://", "env://", "awssm://", "gcp_sm://", "kms://")

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_JURISDICTION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9\-]{1,9}")

# Mutable through supersede_with(); everything else is identity (source_id),
# concurrency control (version), or probe-written operational state.
_MUTABLE_FIELDS = frozenset(
    {
        "kind",
        "display_name",
        "endpoint",
        "credential_reference",
        "schema_contract_id",
        "timeout_seconds",
        "breaker_threshold",
        "freshness_minutes",
        "enabled",
        "jurisdiction",
        "required_for_readiness",
        "updated_at_utc",
    }
)
_MANAGED_FIELDS = frozenset(
    {
        "source_id",
        "version",
        "last_checked_at_utc",
        "last_health",
        "last_error_code",
    }
)

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)

def _as_utc(value: datetime) -> datetime:
    """Return ``value`` UTC-aware; naive input is refused, never assumed or localized.

    A naive timestamp would make the freshness comparisons below raise ``TypeError``
    or silently mis-compare against the injected clock.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        raise DomainError(
            "data-source timestamp must be timezone-aware", "DATASOURCE_TIMESTAMP_NAIVE"
        )
    return value.astimezone(timezone.utc)

def _credential_scheme_prefix(reference: Any) -> str:
    """Return the ``scheme://`` prefix of a reference, or ``"unknown"``.

    Unknown references never echo any leading substring: a pasted opaque blob has
    no scheme, and returning its first characters would leak secret material into
    the health payload and logs.
    """
    if isinstance(reference, str):
        for prefix in _CREDENTIAL_SCHEME_PREFIXES:
            if reference.startswith(prefix):
                return prefix
    return "unknown"

def _kind_value(kind: SourceKind | str) -> str:
    """Serialize ``kind`` to its vocabulary string regardless of input form."""
    return kind.value if isinstance(kind, Enum) else str(kind)

class SourceKind(str, Enum):
    """Adapter vocabulary for upstream sources; values are the persisted literals.

    Unknown values must never resolve: there is no ``__missing__`` override, so an
    unexpected row or payload fails closed instead of reaching a default connector.
    """

    ERP = "ERP"
    GL_DATABASE = "GL_DATABASE"
    BANKING_API = "BANKING_API"
    PAYROLL = "PAYROLL"
    # In-repo reference adapter used by development and the contract tests.
    MOCK_GL = "MOCK_GL"

    @property
    def is_read_only_required(self) -> bool:
        """Type-level invariant: this application never writes to any upstream."""
        return True

class CredentialScheme(str, Enum):
    """The only accepted credential-reference prefixes; values are the wire form."""

    VAULT = "vault://"
    ENV = "env://"
    AWSSM = "awssm://"
    GCP_SM = "gcp_sm://"
    KMS = "kms://"

@dataclass(slots=True)
class DataSourceConfig:
    """Versioned connection metadata for one upstream source (no secret material).

    Identity is ``source_id``; mutation happens only through :meth:`supersede_with`,
    which copy-on-writes a new instance with an incremented ``version`` so
    concurrent admin edits surface as optimistic-lock conflicts instead of lost
    updates. ``last_checked_at_utc``/``last_health``/``last_error_code`` are written
    exclusively by the registry's health probe, never by an API request body.
    """

    source_id: str
    kind: SourceKind | str
    display_name: str
    endpoint: str
    credential_reference: str
    schema_contract_id: str
    timeout_seconds: int = 5
    breaker_threshold: int = 5
    freshness_minutes: int = 15
    enabled: bool = True
    jurisdiction: str | None = None
    required_for_readiness: bool = True
    last_checked_at_utc: datetime | None = None
    last_health: str | None = None
    last_error_code: str | None = None
    version: int = 1
    updated_at_utc: datetime | None = None

    def __repr__(self) -> str:
        """Redacting repr: credential reference reduced to its scheme, no endpoint path.

        The dataclass-generated repr would include the full credential reference and
        the endpoint's path/query, so any ``f"{config}"``, DEBUG log line or traceback
        would leak them (CWE-532).
        """
        return (
            f"DataSourceConfig(source_id={self.source_id!r}, "
            f"kind={_kind_value(self.kind)!r}, "
            f"endpoint_host={self._safe_host()!r}, "
            f"credential_reference={_redacted_reference(self.credential_reference)!r}, "
            f"enabled={self.enabled!r}, version={self.version!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def validate(self, allow_insecure: bool = False) -> None:
        """Enforce every domain invariant; raises ``DomainError`` with a stable code.

        Called by the use-case/controller before any persistence write. Nothing is
        coerced or mutated: a rejected config stays exactly as supplied so the caller
        can report the offending value. ``allow_insecure`` (plaintext ``http`` and
        unix ``socket`` endpoints) must only ever be set by a non-production bootstrap
        -- the default fails closed for a forgotten argument.
        """
        if not isinstance(self.source_id, str) or not _OPAQUE_ID_RE.fullmatch(
            self.source_id
        ):
            raise DomainError(
                f"source_id must match [A-Za-z0-9._-]{{1,{_MAX_SOURCE_ID_CHARS}}}",
                "DATASOURCE_ID_REQUIRED",
                {"source_id_type": type(self.source_id).__name__},
            )

        try:
            SourceKind(self.kind)
        except ValueError as exc:
            raise DomainError(
                f"unknown data-source kind: {_kind_value(self.kind)!r}",
                "DATASOURCE_KIND_UNKNOWN",
                {"known_kinds": [member.value for member in SourceKind]},
            ) from exc

        if (
            not isinstance(self.display_name, str)
            or not self.display_name.strip()
            or len(self.display_name) > _MAX_DISPLAY_NAME_CHARS
            or _CONTROL_CHARS_RE.search(self.display_name)
        ):
            # display_name is rendered in the admin console and echoed into health
            # JSON: a newline here forges log records, so control characters are out.
            raise DomainError(
                "display_name must be single-line text of at most "
                f"{_MAX_DISPLAY_NAME_CHARS} characters",
                "DATASOURCE_DISPLAY_NAME_INVALID",
                {"source_id": self.source_id},
            )

        if (
            not isinstance(self.schema_contract_id, str)
            or not self.schema_contract_id.strip()
            or len(self.schema_contract_id) > _MAX_SCHEMA_CONTRACT_CHARS
            or _CONTROL_CHARS_RE.search(self.schema_contract_id)
        ):
            # The opaque contract id is the ACL anchor: generation must refuse to run
            # against an undefined upstream schema version.
            raise DomainError(
                "schema_contract_id is required (single-line, at most "
                f"{_MAX_SCHEMA_CONTRACT_CHARS} characters)",
                "DATASOURCE_SCHEMA_CONTRACT_REQUIRED",
                {"source_id": self.source_id},
            )

        self._validate_endpoint(allow_insecure=allow_insecure)
        self._validate_credential_reference()

        _validate_bounded_int(
            self.timeout_seconds,
            name="timeout_seconds",
            low=_TIMEOUT_MIN,
            high=_TIMEOUT_MAX,
            code="DATASOURCE_TIMEOUT_OUT_OF_RANGE",
        )
        _validate_bounded_int(
            self.breaker_threshold,
            name="breaker_threshold",
            low=_BREAKER_MIN,
            high=_BREAKER_MAX,
            code="DATASOURCE_BREAKER_THRESHOLD_OUT_OF_RANGE",
        )
        _validate_bounded_int(
            self.freshness_minutes,
            name="freshness_minutes",
            low=_FRESHNESS_MIN,
            high=_FRESHNESS_MAX,
            code="DATASOURCE_FRESHNESS_OUT_OF_RANGE",
        )

        for flag in ("enabled", "required_for_readiness"):
            if not isinstance(getattr(self, flag), bool):
                raise DomainError(
                    f"{flag} must be a boolean",
                    "DATASOURCE_FIELD_INVALID",
                    {"field": flag},
                )

        if self.jurisdiction is not None and (
            not isinstance(self.jurisdiction, str)
            or not _JURISDICTION_RE.fullmatch(self.jurisdiction)
        ):
            # Row-level security and data-residency routing parse this value, so an
            # arbitrary string would silently widen a source's audience.
            raise DomainError(
                "jurisdiction must be None or a short region code",
                "DATASOURCE_JURISDICTION_INVALID",
                {"max_len": _MAX_JURISDICTION_CHARS},
            )

        if (
            isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or self.version < 1
        ):
            raise DomainError(
                "version must be a positive integer",
                "DATASOURCE_FIELD_INVALID",
                {"field": "version"},
            )

        if self.last_health is not None and (
            not isinstance(self.last_health, str)
            or not _OPAQUE_ID_RE.fullmatch(self.last_health)
            or len(self.last_health) > _MAX_LAST_HEALTH_CHARS
        ):
            raise DomainError(
                "last_health must be a short opaque status token",
                "DATASOURCE_LAST_HEALTH_INVALID",
                {"max_len": _MAX_LAST_HEALTH_CHARS},
            )

        if self.last_error_code is not None and (
            not isinstance(self.last_error_code, str)
            or not _OPAQUE_ID_RE.fullmatch(self.last_error_code)
            or len(self.last_error_code) > _MAX_ERROR_CODE_CHARS
        ):
            raise DomainError(
                "last_error_code must be a short opaque code",
                "DATASOURCE_ERROR_CODE_INVALID",
                {"max_len": _MAX_ERROR_CODE_CHARS},
            )

        if self.last_checked_at_utc is not None:
            _as_utc(self.last_checked_at_utc)
        if self.updated_at_utc is not None:
            _as_utc(self.updated_at_utc)

    def endpoint_host(self) -> str:
        """Hostname (plus explicitly written port) of the endpoint -- nothing else.

        Path, query, fragment and userinfo are structurally excluded: this value is
        published through ``GET /health``, which may be reachable by monitoring
        agents without full authentication.
        """
        host = self._safe_host()
        if host == "unknown":
            raise DomainError(
                "endpoint host could not be parsed",
                "DATASOURCE_ENDPOINT_INVALID",
                {"source_id": self.source_id},
            )
        return host

    def health_descriptor(self, now_utc: datetime | None = None) -> dict[str, Any]:
        """Log- and ``GET /health``-safe projection of this source.

        Emits exactly the fields ``SourceRegistry.overall_health()`` merges and
        ``DataSourceDTO`` renders. It carries no credential reference beyond the
        ``scheme://`` prefix and no endpoint path/query/fragment, so neither the
        structured logs nor the admin console can expand a reference from them.
        """
        return {
            "source_id": self.source_id,
            "kind": _kind_value(self.kind),
            "endpoint_host": self._safe_host(),
            "credential_reference_scheme": _credential_scheme_prefix(
                self.credential_reference
            ),
            "schema_contract_id": self.schema_contract_id,
            "enabled": self.enabled,
            "required": self.required_for_readiness,
            "timeout_seconds": self.timeout_seconds,
            "breaker_threshold": self.breaker_threshold,
            "freshness_minutes": self.freshness_minutes,
            "last_checked_at_utc": (
                None
                if self.last_checked_at_utc is None
                else _as_utc(self.last_checked_at_utc).isoformat()
            ),
            "last_health": self.last_health,
            "last_error_code": self.last_error_code,
            "healthy": self.is_healthy(now_utc if now_utc is not None else _utc_now()),
        }

    def is_healthy(self, now_utc: datetime, grace_multiplier: int = 2) -> bool:
        """Whether the last probe reported ``ok`` within ``freshness_minutes * grace``.

        ``now_utc`` is injected rather than read from the clock so the boundary is
        unit-testable; ``grace_multiplier`` > 1 tolerates one missed probe interval
        before readiness flips.
        """
        if self.last_health != "ok":
            return False
        return self._within_window(now_utc, self.freshness_minutes * grace_multiplier)

    def is_stale(self, now_utc: datetime) -> bool:
        """Whether data served from this source must be marked stale.

        Drives the ``X-Data-Freshness: stale`` response header: stale data may never
        be displayed without an explicit staleness indicator. A source that was never
        probed or is not reporting ``ok`` has unknown freshness, so it counts as stale.
        """
        if self.last_health != "ok":
            return True
        return not self._within_window(now_utc, self.freshness_minutes)

    def breaker_settings(self) -> tuple[int, int]:
        """``(consecutive-failure threshold, window seconds)`` for ``CircuitBreaker``.

        The registry owns the state machine; this entity only supplies its limits.
        """
        return (self.breaker_threshold, BREAKER_WINDOW_SECONDS)

    def redacted(self) -> DataSourceConfig:
        """Return a copy safe to persist in logs or render in the admin console.

        Query and fragment are stripped from ``endpoint`` and the credential
        reference is reduced to ``scheme://***``. Never mutates ``self`` -- callers
        may keep using the original to actually reach the source.
        """
        return replace(
            self,
            endpoint=_endpoint_without_query(self.endpoint),
            credential_reference=_redacted_reference(self.credential_reference),
        )

    def supersede_with(
        self, changes: Mapping[str, Any], allow_insecure: bool = False
    ) -> DataSourceConfig:
        """Return a validated, version-bumped copy carrying ``changes``.

        Identity, the version counter and the probe-written health fields cannot be
        supplied by a request body: accepting them would let an admin payload rewrite
        provenance or impersonate another source. A future-dated ``updated_at_utc`` is
        refused so config history cannot drift ahead of the audit trail.
        """
        if not isinstance(changes, Mapping):
            raise DomainError(
                "changes must be a mapping of field names to values",
                "DATASOURCE_UNKNOWN_CHANGE",
            )

        unknown = sorted(key for key in changes if key not in _MUTABLE_FIELDS)
        if unknown:
            managed = [key for key in unknown if key in _MANAGED_FIELDS]
            if managed:
                raise DomainError(
                    "fields are managed and cannot be superseded: "
                    + ", ".join(managed),
                    "DATASOURCE_FIELD_IMMUTABLE",
                    {"fields": managed},
                )
            raise DomainError(
                "unknown data-source fields: " + ", ".join(unknown),
                "DATASOURCE_UNKNOWN_CHANGE",
                {"fields": unknown},
            )

        payload = dict(changes)
        supplied_updated_at = payload.pop("updated_at_utc", None)
        if supplied_updated_at is not None:
            aware = _as_utc(supplied_updated_at)
            if aware > _utc_now():
                raise DomainError(
                    "updated_at_utc must not be in the future",
                    "DATASOURCE_TIMESTAMP_INVALID",
                    {"source_id": self.source_id},
                )
        else:
            aware = _utc_now()

        candidate = replace(self, **payload, version=self.version + 1, updated_at_utc=aware)
        candidate.validate(allow_insecure=allow_insecure)
        return candidate

    def _validate_endpoint(self, *, allow_insecure: bool) -> None:
        """Check scheme allowlist, absence of userinfo and a usable host."""
        if not isinstance(self.endpoint, str) or not self.endpoint.strip():
            raise DomainError(
                "endpoint is required",
                "DATASOURCE_ENDPOINT_INVALID",
                {"source_id": self.source_id},
            )
        try:
            parsed = urlsplit(self.endpoint)
            scheme = parsed.scheme.lower()
            has_host = bool(parsed.hostname)
            has_socket_path = bool(parsed.netloc or parsed.path)
            port = parsed.port
        except ValueError as exc:
            raise DomainError(
                "endpoint is not a valid URL",
                "DATASOURCE_ENDPOINT_INVALID",
                {"source_id": self.source_id},
            ) from exc

        # Plaintext HTTP and unix sockets are accepted only when the caller states it
        # is a non-production context; production fails closed.
        insecure = scheme == _INSECURE_HTTP_SCHEME or scheme == "socket"
        if scheme not in _ENDPOINT_SCHEMES or (insecure and not allow_insecure):
            raise DomainError(
                f"endpoint scheme {scheme!r} is not allowed; use https:// "
                "(TLS 1.2+) or an internal postgresql/socket:// endpoint",
                "DATASOURCE_ENDPOINT_INVALID",
                {
                    "scheme": scheme or "none",
                    "allowed_schemes": sorted(_ENDPOINT_SCHEMES),
                },
            )

        # '@' before the host means embedded credentials, which leak through proxy
        # and access logs; '%40' is the same userinfo percent-encoded.
        if "@" in parsed.netloc or "%40" in parsed.netloc.lower():
            raise DomainError(
                "endpoint must not embed user:pass credentials",
                "DATASOURCE_ENDPOINT_NO_USERINFO",
                {"source_id": self.source_id},
            )

        if port is not None and not 0 < port <= 65535:
            raise DomainError(
                "endpoint port is out of range",
                "DATASOURCE_ENDPOINT_INVALID",
                {"source_id": self.source_id},
            )

        if scheme == "socket":
            if not has_socket_path:
                raise DomainError(
                    "socket:// endpoint requires a socket path",
                    "DATASOURCE_ENDPOINT_INVALID",
                    {"source_id": self.source_id},
                )
        elif not has_host:
            raise DomainError(
                "endpoint must include a hostname",
                "DATASOURCE_ENDPOINT_INVALID",
                {"source_id": self.source_id},
            )

    def _validate_credential_reference(self) -> None:
        """Accept only secret-manager references; refuse anything secret-shaped.

        The lookalike checks run before the scheme regex so an opaque pasted secret is
        reported as a pasted secret rather than as a bad scheme.
        """
        reference = self.credential_reference
        if not isinstance(reference, str) or len(reference) > _MAX_CREDENTIAL_REF_CHARS:
            raise DomainError(
                "credential_reference looks like raw secret material",
                "DATASOURCE_SECRET_LOOKALIKE",
                {"max_len": _MAX_CREDENTIAL_REF_CHARS},
            )
        if (
            not reference
            or any(char.isspace() for char in reference)
            or "=" in reference
            or "::" in reference
        ):
            # Base64 blobs and key=value pairs never appear in a reference path;
            # they are the signature of a secret pasted into the wrong field.
            raise DomainError(
                "credential_reference looks like raw secret material",
                "DATASOURCE_SECRET_LOOKALIKE",
                {"source_id": self.source_id},
            )
        if not _CREDENTIAL_REF_RE.fullmatch(reference):
            raise DomainError(
                "credential_reference must be one of "
                + ", ".join(_CREDENTIAL_SCHEME_PREFIXES)
                + f" followed by a path of at most {_MAX_CREDENTIAL_REF_CHARS} characters",
                "DATASOURCE_CREDENTIAL_SCHEME_INVALID",
                {"allowed_schemes": list(_CREDENTIAL_SCHEME_PREFIXES)},
            )

    def _safe_host(self) -> str:
        """Best-effort ``host[:port]``; never raises and never leaks other URL parts."""
        if not isinstance(self.endpoint, str):
            return "unknown"
        try:
            parsed = urlsplit(self.endpoint)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            return "unknown"
        if not host:
            return "unknown"
        return f"{host}:{port}" if port is not None else host

    def _within_window(self, now_utc: datetime, minutes: int) -> bool:
        """Whether the last probe is no older than ``minutes``.

        A probe timestamp ahead of ``now_utc`` is refused as well: trusting a
        future-dated health stamp would make a tampered or mis-clocked row healthy
        forever.
        """
        if self.last_checked_at_utc is None:
            return False
        elapsed = _as_utc(now_utc) - _as_utc(self.last_checked_at_utc)
        if elapsed < timedelta(0):
            return False
        return elapsed <= timedelta(minutes=minutes)

def _validate_bounded_int(
    value: Any, *, name: str, low: int, high: int, code: str
) -> None:
    """Reject non-integers (bools included) and values outside ``low..high``."""
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise DomainError(
            f"{name} must be an integer between {low} and {high}",
            code,
            {"field": name, "low": low, "high": high},
        )

def _endpoint_without_query(endpoint: Any) -> str:
    """Rebuild ``endpoint`` without query, fragment or userinfo for safe display."""
    if not isinstance(endpoint, str):
        return ""
    try:
        parsed = urlsplit(endpoint)
    except ValueError:
        return ""
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))

def _redacted_reference(reference: Any) -> str:
    """Reduce a credential reference to ``scheme://***``; anything else to ``***``."""
    prefix = _credential_scheme_prefix(reference)
    return f"{prefix}***" if prefix != "unknown" else "***"
