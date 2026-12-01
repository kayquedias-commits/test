"""OpenTelemetry tracing: W3C propagation, sampling policy, boundary instrumentation.

Frameworks & Drivers layer, cross-cutting. Inward dependencies are
``app.config.Settings`` and this project's logger only — no domain, application
or interface imports. Nothing inside ``app.generation.engine`` imports OTel
types: spans are opened at boundaries by the instrumentors and elsewhere only
via ``traced_span`` in composition code, so the engine stays framework-agnostic
(§3.1).

Sampling policy (§8.2)
    ``OTEL_TRACE_SAMPLE_RATIO`` (default 0.10) is a head-based decision made
    once per trace. A head-based sampler cannot retroactively sample a trace,
    so the "100 % of error paths" mandate is realised by recording non-sampled
    traces (``RECORD_ONLY``) and deciding at the export boundary —
    ``_ErrorRetentionExporter`` forwards sampled spans always, and unsampled
    spans only when they ended in ``StatusCode.ERROR``. Known trade-off:
    non-sampled spans are still built and held in-process (CPU/memory), only
    export bandwidth is saved. Raising the ratio to 1.0 removes the effect.

Correlation model (§8.2, §4.5 IT-Support triage)
    ``correlation_id`` : ``trace_id`` : ``span_id`` is 1 : N : N.
    ``correlation_id`` is echoed from ``X-Request-ID`` and is stable across a
    client's retries; ``trace_id`` names a single execution of a single
    request; ``span_id`` names one boundary hop. The triage join is therefore
    report_id/timestamp → correlation_id in the operational log → trace_id on
    that same log line → span tree in the trace backend. ``bind_trace_to_logs``
    is that bridge.

    The ``trace_id`` arriving in ``traceparent`` is attacker-controllable: it
    is a correlation identifier, NOT a security token, and must never be used
    for an access-control decision. ``baggage`` is propagated for cross-service
    continuity and is never read as a span-attribute source.

Trace-backend obligations (§6.1/§6.2)
    Span attributes here carry opaque identifiers only. The trace backend is
    normally less access-controlled than the financial database, so its
    operator must enforce encryption at rest (>= AES-256 equivalent) and
    bounded retention (~90 days) for spans carrying financial metadata. That
    is a deployment control, not a code control.
"""

from __future__ import annotations

import asyncio
import re
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator
from urllib.parse import urlparse

import structlog
import structlog.contextvars
from opentelemetry import propagate, trace
from opentelemetry.baggage.propagation import W3CBaggagePropagator
from opentelemetry.propagators.composite import CompositePropagator
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import (
    Decision,
    ParentBased,
    Sampler,
    SamplingResult,
    TraceIdRatioBased,
)
from opentelemetry.trace import SpanKind, SpanProcessor, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from app.config import Settings, get_settings
from app.infrastructure.observability.logging import bind_context, get_logger

__all__ = [
    "ErrorBiasedSampler",
    "bind_trace_to_logs",
    "configure_tracing",
    "current_span",
    "current_span_id",
    "current_trace_id",
    "set_error",
    "traced_span",
]

_INSTRUMENTATION_SCOPE = "app.infrastructure.observability.tracing"
_DEFAULT_SAMPLE_RATIO = 0.10
_DEFAULT_ERROR_CAP_PER_MINUTE = 100
_WARN_COOLDOWN_SECONDS = 60.0

# Batch bounds: export never happens on the request path, and the buffer is
# bounded so a saturated collector degrades into span loss, not memory growth.
_MAX_QUEUE_SIZE = 2048
_MAX_EXPORT_BATCH_SIZE = 512
_SCHEDULE_DELAY_MILLIS = 5000
_EXPORT_TIMEOUT_MILLIS = 30000

# Health probes and Prometheus scrapes must not consume span quota or dilute
# the success sample (~2,880 spans/day/instance otherwise).
_EXCLUDED_URLS = "health,metrics"

# Closed set of span-attribute keys (CWE-200): anything not listed is dropped.
# The trace backend is a secondary store; SQL bound parameters, currency
# amounts and PII must not reach it — the same rule the §8.1 log redactor
# enforces. Instrumentor-written semconv keys (http.*, db.system, rpc.*) are
# governed by the per-boundary configuration below rather than this set, since
# dropping them would break span-tree rendering in the trace backend.
_ALLOWED_SPAN_ATTRIBUTES = frozenset(
    {
        "correlation_id",
        "user_id",
        "report_id",
        "job_id",
        "template_id",
        "report_type",
        "mode",
        "http.method",
        "http.url",
        "http.route",
        "http.status_code",
        "db.system",
        "db.statement",
        "db.operation",
        "peer.service",
        "rpc.system",
        "rpc.service",
        "rpc.method",
        "exception.type",
        "exception.message",
        "cancelled",
    }
)

# Log-context keys ``traced_span`` inherits when the call site omits them.
_CONTEXT_INHERITED_ATTRIBUTES = ("correlation_id", "user_id", "report_id", "job_id", "template_id")

_MAX_SPAN_ATTRIBUTES = 50
_MAX_ATTRIBUTE_CHARS = 256
_MAX_EXCEPTION_MESSAGE_CHARS = 512

# Secrets a driver or upstream client may render into an exception string.
_EXCEPTION_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|secret_key|api_key|apikey|token|access_token"
    r"|refresh_token|authorization|bearer|dsn|connection_string|database_url|credential)"
    r"\s*[:=]\s*\S+"
)
# Long digit runs are account numbers, GL codes and card PANs, never diagnostics.
_LONG_DIGIT_RUN_RE = re.compile(r"\d{5,}")
_REDACTED = "[REDACTED]"

_CONFIGURED = False
_ASGI_INSTRUMENTED = False
_STATE_LOCK = threading.Lock()
_WARNED_AT: dict[str, float] = {}


def _get_logger() -> Any:
    return get_logger(__name__)


def _warn_cooled(logger: Any, event: str, **fields: Any) -> None:
    """Emit ``event`` at most once per key per cooldown window.

    Span-side warnings fire inside loops; an unbounded warning would become its
    own log-volume incident.
    """
    key = event + "".join(sorted(f"{name}={value}" for name, value in fields.items()))
    now = time.monotonic()
    with _STATE_LOCK:
        if now - _WARNED_AT.get(key, 0.0) < _WARN_COOLDOWN_SECONDS:
            return
        _WARNED_AT[key] = now
        if len(_WARNED_AT) > 512:
            _WARNED_AT.clear()
    logger.warning(event, **fields)


def _sanitize_exception_text(text: str) -> str:
    """Strip secrets and long numeric identifiers from exception-derived text.

    ``record_exception`` is deliberately never used: it serializes the raw
    message, which is exactly where SQL fragments carrying bound financial
    values surface. The operational log is the sanctioned record of a traceback.
    """
    cleaned = _EXCEPTION_SECRET_RE.sub(lambda match: f"{match.group(1)}={_REDACTED}", text)
    cleaned = _LONG_DIGIT_RUN_RE.sub(_REDACTED, cleaned)
    return cleaned.replace("\r", "\\r").replace("\n", "\\n")[:_MAX_EXCEPTION_MESSAGE_CHARS]


def _coerce_attribute(value: Any, logger: Any) -> str | int | float | bool | None:
    """Validate one attribute value; ``None`` means "drop this key"."""
    if isinstance(value, str):
        sanitized = _sanitize_exception_text(value)
        return sanitized[:_MAX_ATTRIBUTE_CHARS] if sanitized.isprintable() else None
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    # Non-scalars (dicts, lists, ORM entities, CurrencyAmount) are the shape a
    # financial payload arrives in — drop rather than stringify.
    _warn_cooled(logger, "tracing_attribute_dropped_non_scalar", error_code="TELEMETRY_ATTRIBUTE_REJECTED")
    return None


def _filter_attributes(attrs: dict[str, Any], logger: Any) -> dict[str, Any]:
    """Apply the allowlist, the per-value cap and the per-span count cap."""
    filtered: dict[str, Any] = {}
    for name, value in attrs.items():
        if value is None:
            continue
        if name not in _ALLOWED_SPAN_ATTRIBUTES:
            _warn_cooled(logger, "tracing_attribute_not_allowed", error_code="TELEMETRY_ATTRIBUTE_REJECTED")
            continue
        coerced = _coerce_attribute(value, logger)
        if coerced is None:
            continue
        if len(filtered) >= _MAX_SPAN_ATTRIBUTES:
            _warn_cooled(logger, "tracing_attribute_limit_exceeded", error_code="TELEMETRY_ATTRIBUTE_LIMIT")
            break
        filtered[name] = coerced
    return filtered


class _ConstantSampler(Sampler):
    """Sampler pinned to one decision; the parent-based branches of the policy."""

    def __init__(self, decision: Decision) -> None:
        self._decision = decision

    def should_sample(self, *args: Any, **kwargs: Any) -> SamplingResult:
        return SamplingResult(self._decision)


class _RootRatioSampler(Sampler):
    """Head-based ratio that records — rather than drops — unsampled traces.

    ``RECORD_ONLY`` instead of ``DROP`` is what makes error retention possible:
    a dropped trace yields no span object at all, so a later failure inside it
    could not be force-exported. Filtering therefore happens at export.
    """

    def __init__(self, ratio: float) -> None:
        self._inner = TraceIdRatioBased(ratio)

    def should_sample(self, *args: Any, **kwargs: Any) -> SamplingResult:
        result = self._inner.should_sample(*args, **kwargs)
        if result.decision is Decision.DROP:
            return SamplingResult(Decision.RECORD_ONLY, result.attributes)
        return result


class ErrorBiasedSampler(Sampler):
    """Parent-based sampler: honour continued traces, decide new ones by ratio.

    "Sampled out" means *not exported unless it errored*, never *not recorded*
    — see ``_RootRatioSampler`` and ``_ErrorRetentionExporter``.
    """

    def __init__(self, sample_ratio: float = _DEFAULT_SAMPLE_RATIO) -> None:
        ratio = min(max(sample_ratio, 0.0), 1.0)
        self._ratio = ratio
        self._delegate = ParentBased(
            root=_RootRatioSampler(ratio),
            local_parent_sampled=_ConstantSampler(Decision.RECORD_AND_SAMPLE),
            remote_parent_sampled=_ConstantSampler(Decision.RECORD_AND_SAMPLE),
            local_parent_unsampled=_ConstantSampler(Decision.RECORD_ONLY),
            remote_parent_unsampled=_ConstantSampler(Decision.RECORD_ONLY),
        )

    @property
    def ratio(self) -> float:
        return self._ratio

    def should_sample(self, *args: Any, **kwargs: Any) -> SamplingResult:
        return self._delegate.should_sample(*args, **kwargs)


class _ErrorRetentionExporter(SpanExporter):
    """Export gate: sampled spans always, unsampled spans only on error.

    Realises "100 % error paths / N % successes" under a head-based sampler and
    is simultaneously the fault-isolation boundary: an exporter exception is
    logged once per cooldown and swallowed, returning SUCCESS so the SDK neither
    retries nor propagates failure into the request path. Telemetry must never
    become a runtime dependency of report generation (§3.4).
    """

    def __init__(self, inner: SpanExporter, *, endpoint_label: str, error_cap_per_minute: int) -> None:
        self._inner = inner
        self._endpoint_label = endpoint_label
        self._error_cap = max(error_cap_per_minute, 0)
        self._lock = threading.Lock()
        self._bucket_minute = 0
        self._error_counts: dict[str, int] = {}

    def export(self, spans: Any) -> SpanExportResult:
        retained = [span for span in spans if self._should_export(span)]
        if not retained:
            return SpanExportResult.SUCCESS
        try:
            return self._inner.export(retained)
        except Exception:  # noqa: BLE001 - telemetry failure must not reach callers
            _warn_cooled(
                _get_logger(),
                "tracing_export_failed",
                error_code="TELEMETRY_EXPORT_FAILED",
                endpoint=self._endpoint_label,
            )
            return SpanExportResult.SUCCESS

    def shutdown(self) -> bool:
        try:
            return bool(self._inner.shutdown())
        except Exception:  # noqa: BLE001
            return False

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        try:
            flush = getattr(self._inner, "force_flush", None)
            return bool(flush(timeout_millis)) if callable(flush) else True
        except Exception:  # noqa: BLE001
            return False

    def _should_export(self, span: Any) -> bool:
        if span.context.trace_flags.sampled:
            return True
        status = getattr(span, "status", None)
        if status is None or status.status_code is not StatusCode.ERROR:
            return False
        return self._error_budget_available(span)

    def _error_budget_available(self, span: Any) -> bool:
        """Cap force-retained error spans per subject per minute.

        Without it, a caller who can trigger validation errors converts the
        error-bias rule into an unbounded collector write (denial of wallet).
        """
        if self._error_cap == 0:
            return True
        attributes = getattr(span, "attributes", None) or {}
        subject = str(attributes.get("user_id") or "anonymous")[:128]
        minute = int(time.time() // 60)
        with self._lock:
            if minute != self._bucket_minute:
                self._bucket_minute = minute
                self._error_counts.clear()
            count = self._error_counts.get(subject, 0)
            over_cap = count >= self._error_cap
            if count == self._error_cap:
                _warn_cooled(
                    _get_logger(),
                    "tracing_error_retention_cap_exceeded",
                    error_code="TELEMETRY_RETENTION_CAPPED",
                )
            self._error_counts[subject] = count + 1
            return not over_cap


class _LogContextProcessor(SpanProcessor):
    """Mirror the active span's ids into structlog contextvars.

    Reads only the span context — never baggage — so a foreign baggage entry
    cannot be promoted into log output.
    """

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        _bind_span_context(getattr(span, "context", None))

    def on_end(self, span: Any) -> None:
        # Restore the parent's ids so sibling spans and post-span log lines do
        # not keep reporting a span that has already closed.
        parent = getattr(span, "parent", None)
        if parent is not None and getattr(parent, "is_valid", False):
            _bind_span_context(parent)
        else:
            structlog.contextvars.unbind_contextvars("trace_id", "span_id")

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


def _bind_span_context(span_context: Any) -> None:
    """Write ``trace_id``/``span_id`` for one span context onto the log context."""
    if span_context is None or not getattr(span_context, "is_valid", False):
        return
    # trace_id is part of the LOG_KEYS contract; span_id is not, so it is bound
    # through structlog directly rather than bind_context (which would warn).
    bind_context(trace_id=f"{span_context.trace_id:032x}")
    structlog.contextvars.bind_contextvars(span_id=f"{span_context.span_id:016x}")


def _clamp_ratio(raw: Any) -> float:
    try:
        ratio = float(raw)
    except (TypeError, ValueError):
        return _DEFAULT_SAMPLE_RATIO
    if ratio != ratio:  # NaN
        return _DEFAULT_SAMPLE_RATIO
    return min(max(ratio, 0.0), 1.0)


class _TracingConfig:
    """Resolved tracing switches, decoupled from the Settings field surface."""

    __slots__ = (
        "enabled",
        "endpoint",
        "headers",
        "certificate",
        "sample_ratio",
        "error_cap_per_minute",
        "service_name",
        "service_version",
        "environment",
        "region",
        "is_production",
    )

    def __init__(
        self,
        *,
        enabled: bool,
        endpoint: str,
        headers: str | None,
        certificate: str | None,
        sample_ratio: float,
        error_cap_per_minute: int,
        service_name: str,
        service_version: str,
        environment: str,
        region: str,
        is_production: bool,
    ) -> None:
        self.enabled = enabled
        self.endpoint = endpoint
        self.headers = headers
        self.certificate = certificate
        self.sample_ratio = sample_ratio
        self.error_cap_per_minute = error_cap_per_minute
        self.service_name = service_name
        self.service_version = service_version
        self.environment = environment
        self.region = region
        self.is_production = is_production

    @property
    def endpoint_label(self) -> str:
        """``scheme://host:port`` only — no path, query or userinfo.

        Collector endpoints sometimes embed a token in the query string, so an
        exporter-failure log line must not carry it.
        """
        if not self.endpoint:
            return "unset"
        candidate = self.endpoint if "//" in self.endpoint else f"https://{self.endpoint}"
        parsed = urlparse(candidate)
        return f"{parsed.scheme or 'https'}://{parsed.netloc}"

    @property
    def is_unsafe_endpoint(self) -> bool:
        """True when a production deployment would transmit spans in cleartext."""
        return self.is_production and self.endpoint.lower().startswith("http://")


def _secret_text(value: Any) -> str | None:
    """Read an optional ``SecretStr``/str setting without inventing a default."""
    if value is None:
        return None
    text = value.get_secret_value() if hasattr(value, "get_secret_value") else str(value)
    return text.strip() or None


def _resolve_tracing_config(settings: Settings | None) -> _TracingConfig:
    """Map ``Settings`` onto tracing behaviour, reading undeclared fields defensively.

    The ``OTEL_*`` fields and ``SERVICE_VERSION`` are not (yet) declared on
    ``Settings``, so — exactly as ``logging._resolve_logging_config`` does — an
    absent attribute resolves to the safe default instead of raising at boot.
    The safe default for tracing is disabled, which keeps unit and application
    tests network-free (§10).
    """
    if settings is None:
        try:
            settings = get_settings()
        except Exception:  # noqa: BLE001 - tracing must not be the thing that fails boot
            settings = None

    return _TracingConfig(
        enabled=bool(getattr(settings, "OTEL_ENABLED", False)),
        endpoint=str(
            getattr(settings, "OTEL_OTLP_ENDPOINT", None)
            or getattr(settings, "OTEL_EXPORTER_OTLP_ENDPOINT", None)
            or ""
        ).strip(),
        headers=_secret_text(getattr(settings, "OTEL_OTLP_HEADERS", None)),
        certificate=_secret_text(getattr(settings, "OTEL_OTLP_CERTIFICATE", None)),
        sample_ratio=_clamp_ratio(getattr(settings, "OTEL_TRACE_SAMPLE_RATIO", _DEFAULT_SAMPLE_RATIO)),
        error_cap_per_minute=int(
            getattr(settings, "OTEL_ERROR_RETENTION_PER_USER_PER_MINUTE", _DEFAULT_ERROR_CAP_PER_MINUTE)
            or _DEFAULT_ERROR_CAP_PER_MINUTE
        ),
        service_name=str(getattr(settings, "SERVICE_NAME", None) or "finreport-backend"),
        service_version=str(getattr(settings, "SERVICE_VERSION", None) or "0.0.0-dev")[:64],
        environment=str(getattr(settings, "ENVIRONMENT", None) or "development"),
        region=str(getattr(settings, "DATA_RESIDENCY_REGION", None) or "unknown"),
        is_production=bool(getattr(settings, "is_production", False)),
    )


def configure_tracing(app: Any = None, settings: Settings | None = None) -> None:
    """Install the tracer provider, propagator and boundary instrumentation.

    Idempotent, and safe with ``app=None`` — that is how ``workers/runner.py``
    and the scheduler process initialise tracing without an ASGI app. With
    ``OTEL_ENABLED=false`` (the dev/test default) no provider and no exporter
    are created, so the rest of the process runs against non-recording spans
    and performs zero network I/O.

    ``app`` is instrumented at most once per process: ``instrument_app`` is a
    monkey-patch whose second call cannot change ``excluded_urls``, so the first
    call's configuration is the one that wins.
    """
    global _CONFIGURED, _ASGI_INSTRUMENTED

    logger = _get_logger()
    with _STATE_LOCK:
        if _CONFIGURED:
            return
        _CONFIGURED = True

    config = _resolve_tracing_config(settings)

    # Propagation is installed even when export is off: an inbound
    # ``traceparent`` is still honoured, and outbound calls still carry the
    # context that makes the backend<->GL and backend<->PDF hops joinable.
    propagate.set_global_textmap(
        CompositePropagator([TraceContextTextMapPropagator(), W3CBaggagePropagator()])
    )

    if not config.enabled:
        logger.info("tracing_disabled", service=config.service_name, environment=config.environment)
        _instrument_fastapi(app, logger)
        return

    if config.is_unsafe_endpoint:
        # CWE-319: refuse to initialise export rather than send financial
        # metadata in cleartext. Inbound/outbound propagation is retained.
        logger.error(
            "tracing_disabled_insecure_endpoint",
            error_code="TELEMETRY_ENDPOINT_INSECURE",
            endpoint=config.endpoint_label,
        )
        _instrument_fastapi(app, logger)
        return

    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": config.service_name,
                "service.version": config.service_version,
                "deployment.environment": config.environment,
                "data.residency.region": config.region,
            }
        ),
        sampler=ErrorBiasedSampler(config.sample_ratio),
    )
    provider.add_span_processor(_LogContextProcessor())

    inner_exporter = _build_otlp_exporter(config)
    if inner_exporter is None:
        logger.error(
            "tracing_exporter_unavailable",
            error_code="TELEMETRY_EXPORTER_UNAVAILABLE",
            endpoint=config.endpoint_label,
        )
        _instrument_fastapi(app, logger)
        return

    provider.add_span_processor(
        BatchSpanProcessor(
            _ErrorRetentionExporter(
                inner_exporter,
                endpoint_label=config.endpoint_label,
                error_cap_per_minute=config.error_cap_per_minute,
            ),
            max_queue_size=_MAX_QUEUE_SIZE,
            max_export_batch_size=_MAX_EXPORT_BATCH_SIZE,
            schedule_delay_millis=_SCHEDULE_DELAY_MILLIS,
            export_timeout_millis=_EXPORT_TIMEOUT_MILLIS,
        )
    )
    trace.set_tracer_provider(provider)

    # Ratio is logged as a string: the §8.1 redactor treats any float under a
    # non-financial key as a figure and would redact it.
    logger.info(
        "tracing_configured",
        service=config.service_name,
        environment=config.environment,
        sample_ratio=f"{config.sample_ratio:.4f}",
        endpoint=config.endpoint_label,
    )

    _instrument_fastapi(app, logger)
    _instrument_sqlalchemy(logger)
    _instrument_httpx(logger)
    _instrument_redis(logger)


def _build_otlp_exporter(config: _TracingConfig) -> SpanExporter | None:
    """Construct the OTLP/gRPC exporter, or ``None`` if the package is absent.

    Auth material (headers/token) and any internal CA bundle come from settings
    only; there is no embedded default credential and verification is never
    disabled (CWE-798, CWE-295).
    """
    try:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    except ImportError:
        return None

    kwargs: dict[str, Any] = {"timeout": max(_EXPORT_TIMEOUT_MILLIS // 1000, 1)}
    if config.endpoint:
        kwargs["endpoint"] = config.endpoint
    if config.headers:
        kwargs["headers"] = config.headers
    if config.certificate:
        kwargs["certificate"] = config.certificate
    try:
        return OTLPSpanExporter(**kwargs)
    except Exception:  # noqa: BLE001 - bad endpoint material must not fail boot
        return None


def _instrument_fastapi(app: Any, logger: Any) -> None:
    """Instrument inbound HTTP; health and metrics stay untraced."""
    global _ASGI_INSTRUMENTED
    if app is None or _ASGI_INSTRUMENTED:
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    except ImportError:
        logger.warning("tracing_instrumentation_missing", error_code="TELEMETRY_UNAVAILABLE")
        return
    try:
        FastAPIInstrumentor.instrument_app(app, excluded_urls=_EXCLUDED_URLS)
        _ASGI_INSTRUMENTED = True
    except Exception:  # noqa: BLE001
        logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")


def _omit_db_statement(*args: Any, **kwargs: Any) -> None:
    """SQLAlchemy callback: returning falsy omits ``db.statement`` entirely.

    Safer than sanitizing the statement — this system's bound parameters ARE
    the financial values and the row-level-security account list (§5.2), so
    nothing derived from them may leave the process. Duration and ``db.system``
    are still recorded.
    """
    return None


def _redis_command_only(*args: Any, **kwargs: Any) -> str:
    """Redis statement callback: command name only, never keys or values.

    Cached report bytes and report identifiers live in Redis values; the
    command name arrives as the third positional argument of the instrumentor's
    callback.
    """
    candidate = args[2] if len(args) > 2 else kwargs.get("command_name")
    if isinstance(candidate, str) and candidate.replace("_", "").isalnum():
        return f"redis {candidate[:32]}"
    return "redis"


def _instrument_httpx(logger: Any) -> None:
    """Instrument outbound GL/PDF/webhook calls.

    No ``request_hook``/``response_hook`` is registered: the default attribute
    set is method/url/status only, and a hook is the surface through which
    ``Authorization`` headers or response bodies would enter a span.
    """
    try:
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
    except ImportError:
        return
    try:
        HTTPXClientInstrumentor().instrument()
    except Exception:  # noqa: BLE001
        logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")


def _instrument_sqlalchemy(logger: Any) -> None:
    """Instrument DB spans with statement and parameter capture disabled."""
    try:
        from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
    except ImportError:
        return
    instrumentor = SQLAlchemyInstrumentor()
    try:
        instrumentor.instrument(
            bind_parameter_set_callback=_omit_db_statement,
            comment=False,
            request_hook=None,
            response_hook=None,
        )
    except TypeError:
        # Keyword drift across instrumentation releases: retry with the minimum
        # that still suppresses statement/parameter capture.
        try:
            instrumentor.instrument(bind_parameter_set_callback=_omit_db_statement)
        except Exception:  # noqa: BLE001
            logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")
    except Exception:  # noqa: BLE001
        logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")


def _instrument_redis(logger: Any) -> None:
    """Instrument cache/queue hops without recording keys or values."""
    try:
        from opentelemetry.instrumentation.redis import RedisInstrumentor
    except ImportError:
        return
    try:
        RedisInstrumentor().instrument(db_statement_callback=_redis_command_only)
    except TypeError:
        try:
            RedisInstrumentor().instrument()
        except Exception:  # noqa: BLE001
            logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")
    except Exception:  # noqa: BLE001
        logger.warning("tracing_instrumentation_failed", error_code="TELEMETRY_UNAVAILABLE")


def _span_kind(raw: Any) -> SpanKind:
    mapping = {
        "server": SpanKind.SERVER,
        "client": SpanKind.CLIENT,
        "internal": SpanKind.INTERNAL,
        "producer": SpanKind.PRODUCER,
        "consumer": SpanKind.CONSUMER,
    }
    if isinstance(raw, SpanKind):
        return raw
    return mapping.get(str(raw or "").lower(), SpanKind.INTERNAL)


@contextmanager
def traced_span(name: str, **attrs: Any) -> Iterator[object]:
    """Open a span as the current context; yields a (possibly no-op) ``Span``.

    Safe inside a coroutine: this is the synchronous ``contextlib.contextmanager``
    over a synchronous span, so the span opens and closes on the task that
    created it. Callers must not ``await`` while holding no span open.

    ``**attrs`` is the only attribute source; nothing is read from baggage. Keys
    outside ``_ALLOWED_SPAN_ATTRIBUTES`` are dropped with a warning. Pass
    ``span_kind`` ("server"|"client"|…) to set the boundary kind.
    """
    logger = _get_logger()
    merged: dict[str, Any] = {
        key: value
        for key, value in structlog.contextvars.get_contextvars().items()
        if key in _CONTEXT_INHERITED_ATTRIBUTES
    }
    merged.update(attrs)
    kind = _span_kind(merged.pop("span_kind", None))
    attributes = _filter_attributes(merged, logger)

    with trace.get_tracer(_INSTRUMENTATION_SCOPE).start_as_current_span(
        str(name)[:256],
        kind=kind,
        attributes=attributes,
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        try:
            yield span
        except BaseException as exc:
            set_error(span, exc)
            raise


def current_span() -> object:
    """Return the active span (a non-recording span when tracing is off)."""
    return trace.get_current_span()


def current_trace_id() -> str | None:
    """Active trace id as 32 lowercase hex, or ``None`` when there is no span."""
    span_context = trace.get_current_span().get_span_context()
    return f"{span_context.trace_id:032x}" if span_context.is_valid else None


def current_span_id() -> str | None:
    """Active span id as 16 lowercase hex, or ``None`` when there is no span."""
    span_context = trace.get_current_span().get_span_context()
    return f"{span_context.span_id:016x}" if span_context.is_valid else None


def set_error(span: object, exc: BaseException) -> None:
    """Record ``exc`` on ``span`` with the project's error semantics.

    ``CancelledError`` — the session-timeout path (§3.4, §7) — is recorded as
    ``cancelled=true`` with ``StatusCode.OK``, never as an error, so expected
    cancellations do not poison the §8.3 p95/error-rate alerts.
    """
    is_recording = getattr(span, "is_recording", None)
    if not callable(is_recording) or not is_recording():
        return

    if isinstance(exc, asyncio.CancelledError) or type(exc).__name__ == "CancelledError":
        span.set_attribute("cancelled", True)  # type: ignore[attr-defined]
        span.set_status(Status(StatusCode.OK))  # type: ignore[attr-defined]
        return

    exception_type = f"{type(exc).__module__}.{type(exc).__name__}"[:_MAX_ATTRIBUTE_CHARS]
    span.set_attribute("exception.type", exception_type)  # type: ignore[attr-defined]
    message = _sanitize_exception_text(str(exc))
    if message:
        span.set_attribute("exception.message", message)  # type: ignore[attr-defined]
    # Status description is deliberately omitted: it would carry the same
    # driver-rendered text we just sanitized, unredacted.
    span.set_status(Status(StatusCode.ERROR))  # type: ignore[attr-defined]


def bind_trace_to_logs() -> None:
    """Bind the active span's ``trace_id``/``span_id`` into the log context.

    The §8.2 pivot: every log line then carries both ``correlation_id`` (set by
    the correlation middleware, stable across a client's retries) and
    ``trace_id`` (per span tree), letting support go from a report id or a
    timestamp to the whole request chain. Only the span context is read —
    baggage is never promoted into log output.
    """
    _bind_span_context(trace.get_current_span().get_span_context())
