"""HTTP adapter for the external digital-signature / PDF rendering service.

Frameworks & Drivers implementation of ``PDFGenerationPort``: the port lives in
the application layer, ``httpx`` is confined to this file, and nothing above the
port boundary sees a transport type. The PDF service itself is a consumed
contract only.

Degradation posture (§4.5, §6.8): every failure mode leaves this adapter as a
``PDFServiceUnavailableError`` carrying ``breaker_open``, ``retry_after_seconds``
and ``suggested_formats``, so an export answers 202/503 with CSV/XLSX fallback
while in-app report viewing — which never constructs this adapter — is unaffected.

Resilience composition (§3.4) is ordered and load-bearing: the circuit breaker
wraps the single vendor call, ``retry_with_backoff`` loops *outside* it, so a
5-retry sequence against a slow-but-recovering vendor registers as one logical
failure instead of five that would open the breaker prematurely.
"""

from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import json
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

import httpx
import structlog

from app.application.ports.pdf_generation_port import (
    ALLOWED_FONT_FAMILIES,
    MAX_COLUMNS,
    MAX_CONTENT_BYTES,
    MAX_SERIALIZED_PAYLOAD_BYTES,
    MAX_TEXT_CHARS,
    SUPPORTED_EXPORT_FALLBACKS,
    PDFGenerationPort,
    PdfHealth,
    PdfLayout,
    PdfResult,
)
from app.config import Settings
from app.domain.errors import PDFServiceUnavailableError
from app.infrastructure.data_sources.circuit_breaker import (
    BreakerOpenError,
    CircuitBreaker,
    build_pdf_breaker,
    retry_with_backoff,
)

__all__ = ["ExternalPdfAdapter"]

# structlog is configured globally (processors + redaction) by
# app.infrastructure.observability.logging at process start; this adapter may not
# import that module (dependency contract), so it resolves the same structlog
# logger and inherits the configured redaction pipeline.
logger = structlog.get_logger(__name__)

# Retry policy owned by this adapter (§3.4): 1 s base, x2, <=5 retries, 30 s
# ceiling, +/-20 % jitter. The cap is the DoS ceiling for one export request.
RETRY_BASE_S: float = 1.0
RETRY_FACTOR: float = 2.0
RETRY_MAX_RETRIES: int = 5
RETRY_TOTAL_CAP_S: float = 30.0
RETRY_JITTER: float = 0.20

# Connection pool (§7.4): ten connections per host, 60 s idle keep-alive, so a
# burst of exports does not pay a fresh TLS handshake each time.
MAX_CONNECTIONS: int = 10
MAX_KEEPALIVE_CONNECTIONS: int = 10
KEEPALIVE_EXPIRY_S: float = 60.0

CONNECT_TIMEOUT_S: float = 2.0
# Read timeout stays strictly under the 10 s p95 SLA so a stalled vendor cannot
# consume a whole export request; PDF_TIMEOUT_SECONDS may only lower it.
READ_TIMEOUT_CEILING_S: float = 8.0
WRITE_TIMEOUT_S: float = 5.0
POOL_TIMEOUT_S: float = 2.0

HEALTH_PROBE_TIMEOUT_S: float = 1.0

_MIN_PRODUCTION_API_KEY_CHARS: int = 32

_RENDER_PATH: str = "/render"
_HEALTH_PATH: str = "/health"

_PDF_MAGIC: bytes = b"%PDF-"
# Anything else (text/html, image/svg+xml, application/javascript) is a redirect
# target, a proxy error page or an XSS payload rather than a document (CWE-434).
_ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset({"application/pdf", "application/octet-stream"})

# Defense in depth against accidental exfiltration to a third-party vendor
# (CWE-200): payload scoping is the use case's job, this scan only catches regressions.
_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "jwt",
        "token",
        "access_token",
        "session_id",
        "password",
        "secret",
        "api_key",
        "apikey",
        "credentials",
        "pii",
        "ssn",
        "tax_id",
        "email",
    }
)

# header_logo_ref is a stored object key, not a URL (port contract).
_LOGO_REF_RE = re.compile(r"^[A-Za-z0-9\-_/.]+$")

# Vendor header vocabulary; this ACL absorbs header renames here and nowhere else.
_HASH_HEADERS: tuple[str, ...] = ("x-content-hash", "x-sha256", "x-content-sha256")
_PAGE_COUNT_HEADERS: tuple[str, ...] = ("x-page-count", "x-pages")
_SIGNATURE_HEADERS: tuple[str, ...] = ("x-signature-id", "x-signature")
_SERVICE_REQUEST_HEADERS: tuple[str, ...] = ("x-service-request-id", "x-vendor-request-id")
_STREAM_CHUNK_BYTES: int = 65536
_MAX_PAYLOAD_DEPTH: int = 64

# Static, user-safe copy. Vendor response bodies, PDF bytes and the API key never
# enter a message or context: the API layer maps ``reason_code`` onto its RFC 7807
# envelope (CWE-209).
_FAILURE_MESSAGES: dict[str, str] = {
    "PDF_CIRCUIT_OPEN": "PDF export is temporarily unavailable; CSV and XLSX remain available.",
    "PDF_REQUEST_REJECTED": "The PDF service rejected the report layout.",
    "PDF_INVALID_RESPONSE": "The PDF service returned an unusable response.",
    "PDF_INVALID_REDIRECT": "The PDF service redirected the rendering request.",
    "PDF_INTEGRITY_MISMATCH": "The PDF service response failed integrity verification.",
    "PDF_RESPONSE_TOO_LARGE": "The PDF service response exceeded the export memory limit.",
    "PDF_PAYLOAD_TOO_LARGE": "The report artifact exceeds the PDF payload size limit.",
    "PDF_PAYLOAD_CONTAINS_SENSITIVE_KEYS": "The report artifact carries disallowed fields.",
    "PDF_PAYLOAD_INVALID_VALUE_TYPE": "The report artifact carries an unsupported value.",
    "PDF_PAYLOAD_INVALID_KEY_TYPE": "The report artifact carries an unsupported key.",
    "PDF_PAYLOAD_TOO_DEEP": "The report artifact exceeds the nesting limit.",
    "PDF_LAYOUT_REJECTED": "The report layout cannot be rendered.",
    "PDF_ADAPTER_CLOSED": "PDF export is shutting down.",
    "PDF_SERVICE_UNAVAILABLE": "PDF export is temporarily unavailable.",
    "PDF_TRANSPORT_FAULT": "The PDF service could not be reached.",
}


class _PDFNonRetriableError(PDFServiceUnavailableError):
    """A vendor or payload rejection that retrying cannot fix.

    Subclassing instead of reusing ``PDFServiceUnavailableError`` is deliberate:
    both the retry loop and the breaker classify by *exact type*, so this class
    is never re-executed and never counted against the shared breaker. A
    malformed layout would otherwise burn 30 s of the SLA and then deny service
    to every concurrent export. Callers still catch only the port's declared type.
    """

    code = "PDF_SERVICE_UNAVAILABLE"

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            _FAILURE_MESSAGES.get(reason_code, _FAILURE_MESSAGES["PDF_REQUEST_REJECTED"])
        )
        self.reason_code = reason_code


class ExternalPdfAdapter(PDFGenerationPort):
    """Pooled, circuit-broken client for the signed-PDF rendering vendor.

    One instance per worker process; the ``httpx.Client`` is built once at
    construction and reused for the process lifetime (§7.4). ``transport`` exists
    so tests inject ``httpx.MockTransport`` without touching the production path,
    and ``breaker`` so breaker behaviour is testable independently of HTTP.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        breaker: CircuitBreaker | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._breaker = breaker if breaker is not None else build_pdf_breaker()
        self._closed = False

        base_url = self._resolve_base_url(settings)
        # Fixed, pre-resolved targets: no path segment is ever derived from the
        # payload or the caller (CWE-918).
        self._render_url = httpx.URL(f"{base_url}{_RENDER_PATH}")
        self._health_url = httpx.URL(f"{base_url}{_HEALTH_PATH}")

        self._api_key = self._resolve_api_key(settings)
        cert = self._resolve_mtls(settings)
        verify = self._resolve_ca_bundle(settings)

        self._client = httpx.Client(
            transport=transport,
            limits=httpx.Limits(
                max_connections=MAX_CONNECTIONS,
                max_keepalive_connections=MAX_KEEPALIVE_CONNECTIONS,
                keepalive_expiry=KEEPALIVE_EXPIRY_S,
            ),
            timeout=self._build_timeout(settings),
            follow_redirects=False,  # CWE-601: never chase a redirect off the pinned origin
            cert=cert,
            verify=verify,
            headers={"Accept": "application/pdf", "User-Agent": settings.SERVICE_NAME},
        )

        cap_mb = int(getattr(settings, "EXPORT_MEMORY_CAP_MB", MAX_CONTENT_BYTES // (1024 * 1024)))
        self._max_response_bytes = min(MAX_CONTENT_BYTES, cap_mb * 1024 * 1024)
        self._health_probe_enabled = bool(getattr(settings, "PDF_HEALTH_PROBE_ENABLED", False))

    def __repr__(self) -> str:
        """Redacted representation: no API key, no mTLS material, no payload data."""
        return (
            f"{type(self).__name__}(host={self._render_url.host or ''!r}, "
            f"auth='Bearer ***', breaker={self._breaker.name!r})"
        )

    # ------------------------------------------------------------------ render

    def render(self, artifact_payload: Mapping[str, Any], layout: PdfLayout) -> PdfResult:
        """Render an already-persisted artifact into a signed PDF document.

        Raises:
            PDFServiceUnavailableError: for every failure — payload or layout
                rejected locally, vendor rejection, timeout, invalid or corrupt
                response, open circuit — with ``breaker_open``,
                ``retry_after_seconds`` and ``suggested_formats`` in ``context``.
        """
        if self._closed:
            raise self._unavailable("PDF_ADAPTER_CLOSED", retry_after_s=0)

        try:
            self._validate_layout(layout)
            self._validate_payload(artifact_payload)
            body = self._serialize_body(artifact_payload, layout)
        except _PDFNonRetriableError as exc:
            # Local rejection: no vendor call, nothing counted against the breaker.
            logger.warning(
                "pdf_render_rejected_locally",
                reason_code=exc.reason_code,
                error_code=exc.code,
            )
            raise self._unavailable(exc.reason_code, retry_after_s=0) from exc

        request_id = self._request_id(artifact_payload)
        headers = self._build_request_headers(artifact_payload)

        try:
            # Breaker inside, retry outside: retries are one logical call.
            return retry_with_backoff(
                lambda: self._breaker.call(self._render_once, body, headers, request_id),
                base=RETRY_BASE_S,
                factor=RETRY_FACTOR,
                max_retries=RETRY_MAX_RETRIES,
                total_cap_s=RETRY_TOTAL_CAP_S,
                jitter=RETRY_JITTER,
            )
        except BreakerOpenError as exc:
            logger.warning(
                "pdf_render_short_circuited",
                breaker=self._breaker.name,
                breaker_state=self._breaker.state,
            )
            raise self._unavailable(
                "PDF_CIRCUIT_OPEN",
                breaker_open=True,
                retry_after_s=int(self._breaker.config.probe_s),
            ) from exc
        except _PDFNonRetriableError as exc:
            raise self._unavailable(exc.reason_code, retry_after_s=0) from exc
        except PDFServiceUnavailableError as exc:
            reason = str(exc.context.get("reason_code") or "PDF_SERVICE_UNAVAILABLE")
            raise self._unavailable(reason, breaker_open=self._breaker.state == "open") from exc

    # ------------------------------------------------------------ health / close

    def health(self) -> PdfHealth:
        """Return a readiness snapshot; never renders, never raises (§8.4).

        Breaker state alone answers the probe, so a health scrape cannot mint a
        billable PDF job. A synthetic GET to the vendor's own health endpoint runs
        only when explicitly enabled (``PDF_HEALTH_PROBE_ENABLED``).
        """
        state = self._breaker.state
        mapped = {"open": "down", "half_open": "degraded"}.get(state, "ok")
        latency_ms: int | None = None

        if self._health_probe_enabled and not self._closed:
            started = time.monotonic()
            try:
                response = self._client.get(
                    self._health_url,
                    headers={"Authorization": f"Bearer {self._api_key}"},
                    timeout=httpx.Timeout(HEALTH_PROBE_TIMEOUT_S),
                )
                if response.status_code >= 400:
                    mapped = "degraded" if mapped == "ok" else mapped
            except Exception:  # noqa: BLE001 - health() must never raise; detail stays internal
                mapped = "degraded" if mapped == "ok" else "down"
            latency_ms = int((time.monotonic() - started) * 1000)

        return PdfHealth(
            state=mapped,  # type: ignore[arg-type]
            checked_at_utc=datetime.now(timezone.utc),
            breaker_state=state.replace("_", "-"),
            latency_ms=latency_ms,
        )

    def aclose(self) -> None:
        """Terminate pooled vendor connections inside the graceful-shutdown drain."""
        self._closed = True
        self._client.close()

    def close(self) -> None:
        """Alias of :meth:`aclose` for shutdown hooks using synchronous naming."""
        self.aclose()

    # ---------------------------------------------------------------- internals

    @staticmethod
    def _resolve_base_url(settings: Settings) -> str:
        """Validate ``PDF_SERVICE_URL``; an absent or unsafe value fails at boot."""
        raw = getattr(settings, "PDF_SERVICE_URL", None)
        if raw is None or not str(raw).strip():
            raise ValueError(
                "PDF_SERVICE_URL is required for PDF export; configure it or wire a stub "
                "PDFGenerationPort (a loud misconfiguration beats a late export 500)"
            )
        text = str(raw).strip().rstrip("/")
        production = bool(getattr(settings, "is_production", False))
        if production and not text.startswith("https://"):
            raise ValueError("PDF_SERVICE_URL must use https:// in production (CWE-319)")

        url = httpx.URL(text)
        if url.username or url.password:
            raise ValueError("PDF_SERVICE_URL must not embed credentials (CWE-918)")
        if ".." in url.path:
            raise ValueError("PDF_SERVICE_URL path must not traverse (CWE-918)")

        host = url.host or ""
        if production:
            try:
                literal_ip = ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                literal_ip = None
            # Static SSRF shapes (cloud metadata, loopback, RFC-1918). Runtime
            # DNS-rebinding protection belongs to the resolver/egress policy.
            if literal_ip is not None:
                raise ValueError(
                    "PDF_SERVICE_URL must name an FQDN, not an IP literal, in production (CWE-918)"
                )
        return text

    @staticmethod
    def _resolve_api_key(settings: Settings) -> str:
        """Read the vendor API key from the secrets-manager surface of ``Settings``."""
        secret = getattr(settings, "PDF_SERVICE_API_KEY", None)
        value = secret.get_secret_value() if secret is not None else ""
        if not value.strip():
            raise ValueError("PDF_SERVICE_API_KEY is required for PDF export (CWE-798)")
        if bool(getattr(settings, "is_production", False)) and len(value) < _MIN_PRODUCTION_API_KEY_CHARS:
            raise ValueError(
                f"PDF_SERVICE_API_KEY must be at least {_MIN_PRODUCTION_API_KEY_CHARS} "
                "characters in production"
            )
        return value

    @staticmethod
    def _resolve_mtls(settings: Settings) -> tuple[str, str] | None:
        """Return the (cert, key) paths when mTLS is configured; partial config is invalid."""
        cert = getattr(settings, "PDF_SERVICE_MTLS_CERT", None)
        key = getattr(settings, "PDF_SERVICE_MTLS_KEY", None)
        if bool(cert) != bool(key):
            raise ValueError("PDF_SERVICE_MTLS_CERT and PDF_SERVICE_MTLS_KEY must be set together")
        if cert is None:
            return None
        return (str(cert), str(key))

    @staticmethod
    def _resolve_ca_bundle(settings: Settings) -> bool | str:
        """Pinned CA bundle when configured; system store otherwise, warned in production."""
        bundle = getattr(settings, "PDF_SERVICE_CA_BUNDLE", None)
        if bundle:
            return str(bundle)
        if bool(getattr(settings, "is_production", False)):
            logger.warning(
                "pdf_service_ca_not_pinned",
                detail="signature service trusts the system CA store; pin PDF_SERVICE_CA_BUNDLE",
            )
        return True

    @staticmethod
    def _build_timeout(settings: Settings) -> httpx.Timeout:
        """Connect/read/write/pool bounds, with the read bound kept under the SLA."""
        configured_read = getattr(settings, "PDF_READ_TIMEOUT_S", None)
        if configured_read is not None:
            read = float(configured_read)
        else:
            read = min(
                float(getattr(settings, "PDF_TIMEOUT_SECONDS", READ_TIMEOUT_CEILING_S)),
                READ_TIMEOUT_CEILING_S,
            )
        connect = float(getattr(settings, "PDF_CONNECT_TIMEOUT_S", CONNECT_TIMEOUT_S))
        if read <= 0 or connect <= 0:
            raise ValueError("PDF timeouts must be greater than zero")
        return httpx.Timeout(
            connect=connect,
            read=min(read, READ_TIMEOUT_CEILING_S),
            write=WRITE_TIMEOUT_S,
            pool=POOL_TIMEOUT_S,
        )

    def _build_request_headers(self, artifact_payload: Mapping[str, Any]) -> dict[str, str]:
        """Service auth plus a stable Idempotency-Key — no user context crosses (§4.6)."""
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json; charset=utf-8",
            "Idempotency-Key": self._idempotency_key(artifact_payload),
        }

    @staticmethod
    def _idempotency_key(artifact_payload: Mapping[str, Any]) -> str:
        """Deterministic per-(report, version, pdf) key so a retry cannot mint a second document.

        Digest rather than the literal ``report_id:version:pdf`` so the outbound
        header cannot be used to enumerate report identifiers downstream, while
        staying stable across retries of the same logical export.
        """
        metadata = artifact_payload.get("metadata")
        scope = metadata if isinstance(metadata, Mapping) else artifact_payload
        report_id = scope.get("report_id")
        version_no = scope.get("version_no")
        if report_id is None or version_no is None:
            # Content digest fallback: still identical for retries of the same
            # artifact, and it never invents an identifier.
            seed = json.dumps(
                artifact_payload, sort_keys=True, separators=(",", ":"), default=str
            ).encode("utf-8")
        else:
            seed = f"{report_id}:{version_no}:pdf".encode("utf-8")
        return f"{hashlib.sha256(seed).hexdigest()[:32]}:pdf"

    @classmethod
    def _serialize_body(cls, artifact_payload: Mapping[str, Any], layout: PdfLayout) -> bytes:
        """Build the request bytes once, so every retry replays identical content."""
        body = {
            "request_id": cls._request_id(artifact_payload),
            "layout": dataclasses.asdict(layout),
            "report": dict(artifact_payload),
        }
        try:
            encoded = json.dumps(
                body, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            # The payload scan above should have caught this; if a value type
            # slips through it is a request defect, not a vendor fault.
            raise _PDFNonRetriableError("PDF_PAYLOAD_INVALID_VALUE_TYPE") from exc
        if len(encoded) > MAX_SERIALIZED_PAYLOAD_BYTES:
            raise _PDFNonRetriableError("PDF_PAYLOAD_TOO_LARGE")
        return encoded

    @staticmethod
    def _request_id(artifact_payload: Mapping[str, Any]) -> str:
        """Correlation identifier propagated to the vendor for log pivoting (§8.1)."""
        metadata = artifact_payload.get("metadata")
        scope = metadata if isinstance(metadata, Mapping) else artifact_payload
        correlation = scope.get("correlation_id")
        return str(correlation)[:64] if correlation is not None else ""

    @staticmethod
    def _validate_layout(layout: PdfLayout) -> None:
        """Reject unrenderable or injectable layout parameters before any network call."""
        if not isinstance(layout, PdfLayout):
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        if layout.orientation not in ("portrait", "landscape"):
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        if layout.page_size not in ("A4", "Letter"):
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        if layout.font_family not in ALLOWED_FONT_FAMILIES:
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        if not layout.columns or len(layout.columns) > MAX_COLUMNS:
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        for text in (layout.title, layout.subtitle, layout.watermark):
            if text is not None and len(text) > MAX_TEXT_CHARS:
                raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")
        if layout.header_logo_ref is not None and (
            ".." in layout.header_logo_ref or not _LOGO_REF_RE.match(layout.header_logo_ref)
        ):
            raise _PDFNonRetriableError("PDF_LAYOUT_REJECTED")

    @classmethod
    def _validate_payload(cls, artifact_payload: Mapping[str, Any]) -> None:
        """Reject non-JSON-safe or credential/PII-bearing payloads locally."""
        if not isinstance(artifact_payload, Mapping):
            raise _PDFNonRetriableError("PDF_PAYLOAD_INVALID_VALUE_TYPE")
        cls._scan(artifact_payload, depth=0)

    @classmethod
    def _scan(cls, value: Any, *, depth: int) -> None:
        """Recursively enforce the JSON-safe, non-sensitive-key contract (CWE-200)."""
        if depth > _MAX_PAYLOAD_DEPTH:
            raise _PDFNonRetriableError("PDF_PAYLOAD_TOO_DEEP")
        if isinstance(value, Mapping):
            for key, item in value.items():
                if isinstance(key, str) and key.strip().lower() in _FORBIDDEN_PAYLOAD_KEYS:
                    raise _PDFNonRetriableError("PDF_PAYLOAD_CONTAINS_SENSITIVE_KEYS")
                if isinstance(key, float) or not isinstance(key, (str, int, bool)):
                    raise _PDFNonRetriableError("PDF_PAYLOAD_INVALID_KEY_TYPE")
                cls._scan(item, depth=depth + 1)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                cls._scan(item, depth=depth + 1)
            return
        if value is None or isinstance(value, (str, int, bool)):
            return
        # float is rejected on the wire: fixed-point is a Module A invariant and
        # currency reaches this port as display text. bytes/callables/ORM objects
        # are not serializable and indicate a leaked persistence row.
        raise _PDFNonRetriableError("PDF_PAYLOAD_INVALID_VALUE_TYPE")

    def _render_once(self, body: bytes, headers: Mapping[str, str], request_id: str) -> PdfResult:
        """One vendor round trip: streamed, size-capped, integrity-verified.

        Raises the internal fault types; ``render`` maps them onto the port's
        declared error, which is the only failure callers ever observe.
        """
        started = time.monotonic()
        status = 0
        headers_snapshot: dict[str, str] = {}
        try:
            with self._client.stream(
                "POST", self._render_url, content=body, headers=headers
            ) as response:
                status = response.status_code
                if status == 429 or status >= 500:
                    # Vendor fault. The body is deliberately unread and
                    # unpropagated (CWE-209); the breaker counts this attempt.
                    self._log_failure(request_id, status, started, 0)
                    raise self._fault("PDF_SERVICE_UNAVAILABLE")
                if 300 <= status < 400:
                    self._log_failure(request_id, status, started, 0)
                    raise _PDFNonRetriableError("PDF_INVALID_REDIRECT")
                if 400 <= status < 500:
                    self._log_failure(request_id, status, started, 0)
                    raise _PDFNonRetriableError("PDF_REQUEST_REJECTED")

                content_type = (response.headers.get("Content-Type") or "").split(";")[0].lower()
                content = self._read_stream(response, request_id, started)
                headers_snapshot = dict(response.headers)
        except httpx.HTTPError as exc:
            # Covers transport faults and stream/decoding faults alike, so no
            # httpx type escapes the port boundary. Only the exception *type name*
            # is logged — an httpx message can carry the request URL.
            logger.warning(
                "pdf_transport_fault",
                exc_type=type(exc).__name__,
                request_id=request_id,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            raise self._fault("PDF_TRANSPORT_FAULT") from None

        if content_type and content_type not in _ALLOWED_CONTENT_TYPES:
            self._log_failure(request_id, status, started, len(content))
            raise self._fault("PDF_INVALID_RESPONSE")
        if not content or not content.startswith(_PDF_MAGIC):
            self._log_failure(request_id, status, started, len(content))
            raise self._fault("PDF_INVALID_RESPONSE")

        try:
            integrity_hash = self._verify_hash(content, headers_snapshot)
        except _PDFNonRetriableError:
            self._log_failure(request_id, status, started, len(content))
            raise

        duration_ms = int((time.monotonic() - started) * 1000)
        logger.info(
            "pdf_render_completed",
            request_id=request_id,
            http_status=status,
            duration_ms=duration_ms,
            response_size_bytes=len(content),
            breaker_state=self._breaker.state,
        )

        signature_id = self._first_header(headers_snapshot, _SIGNATURE_HEADERS)
        return PdfResult(
            content=content,
            integrity_hash=integrity_hash,
            page_count=self._page_count(headers_snapshot),
            signed=signature_id is not None,
            signature_id=signature_id,
            service_request_id=self._first_header(headers_snapshot, _SERVICE_REQUEST_HEADERS),
            rendered_at_utc=datetime.now(timezone.utc),
        )

    def _read_stream(self, response: httpx.Response, request_id: str, started: float) -> bytes:
        """Consume the body incrementally and abort past the worker memory ceiling (CWE-400)."""
        buffer = bytearray()
        for chunk in response.iter_bytes(_STREAM_CHUNK_BYTES):
            buffer.extend(chunk)
            if len(buffer) > self._max_response_bytes:
                response.close()
                self._log_failure(request_id, response.status_code, started, len(buffer))
                # A deterministic oversize response will not shrink on retry.
                raise _PDFNonRetriableError("PDF_RESPONSE_TOO_LARGE")
        return bytes(buffer)

    @staticmethod
    def _verify_hash(content: bytes, headers: Mapping[str, str]) -> str:
        """Always recompute SHA-256; a disagreeing vendor header means corruption.

        The port contract fixes the algorithm and forbids trusting the advertised
        digest as an authenticity assertion — it detects transport damage only.
        """
        local = hashlib.sha256(content).hexdigest()
        advertised = ExternalPdfAdapter._first_header(headers, _HASH_HEADERS)
        if advertised is None:
            return local
        normalized = advertised.split(":")[-1].strip().lower()
        if normalized and normalized != local:
            raise _PDFNonRetriableError("PDF_INTEGRITY_MISMATCH")
        return local

    @staticmethod
    def _first_header(headers: Mapping[str, str], names: tuple[str, ...]) -> str | None:
        """First present header value among ``names``, case-insensitively."""
        lowered = {key.lower(): value for key, value in headers.items()}
        for name in names:
            value = lowered.get(name)
            if value:
                return value.strip()
        return None

    @classmethod
    def _page_count(cls, headers: Mapping[str, str]) -> int | None:
        """Vendor-supplied page count: ``None`` when absent or unparseable, never 0."""
        raw = cls._first_header(headers, _PAGE_COUNT_HEADERS)
        if raw is None:
            return None
        try:
            pages = int(raw)
        except ValueError:
            return None
        return pages if pages > 0 else None

    def _log_failure(self, request_id: str, status: int, started: float, size: int) -> None:
        """Record a vendor fault: status and counters only, never bytes or bodies (§5.5)."""
        logger.error(
            "pdf_render_failed",
            request_id=request_id,
            http_status=status,
            duration_ms=int((time.monotonic() - started) * 1000),
            response_size_bytes=size,
            breaker_state=self._breaker.state,
        )

    @staticmethod
    def _fault(reason_code: str) -> PDFServiceUnavailableError:
        """Internal retriable fault: exact type, so the breaker counts it and the retry loop runs."""
        return PDFServiceUnavailableError(
            _FAILURE_MESSAGES.get(reason_code, _FAILURE_MESSAGES["PDF_SERVICE_UNAVAILABLE"]),
            context={"reason_code": reason_code},
        )

    @staticmethod
    def _unavailable(
        reason_code: str, *, breaker_open: bool = False, retry_after_s: int | None = None
    ) -> PDFServiceUnavailableError:
        """Build the port's declared failure with its mandated resilience context.

        ``retry_after_seconds`` is ``0`` for terminal rejections and the breaker's
        probe interval when the circuit is open; ``suggested_formats`` is the
        single source of truth for the fallback copy the UI shows (§6.8).
        """
        after = int(retry_after_s) if retry_after_s is not None else int(RETRY_BASE_S)
        return PDFServiceUnavailableError(
            _FAILURE_MESSAGES.get(reason_code, _FAILURE_MESSAGES["PDF_SERVICE_UNAVAILABLE"]),
            context={
                "reason_code": reason_code,
                "breaker_open": breaker_open,
                "retry_after_seconds": max(after, 0),
                "suggested_formats": list(SUPPORTED_EXPORT_FALLBACKS),
            },
        )
