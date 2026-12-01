# syntax=docker/dockerfile:1.7
# ============================================================================
# Financial Report Generation Application - backend image
# One image, three deployables (selected by the compose `command:` override):
#   api       : uvicorn app.main:app --host 0.0.0.0 --port 8000
#   worker    : python -m app.workers.runner   (async generation + export + outbox)
#   scheduler : python -m app.workers.runner   (SCHEDULER_ENABLED=true)
# The same image also serves the GL-source stub (mock_gl_source serve --port 9100),
# which is why the probe targets are env-parameterized rather than hard-coded.
# Multi-stage: the compiler toolchain never reaches the runtime layer.
# Non-root (10001:10001), stdlib-only health probe, no baked secrets (§5.5).
# ============================================================================
ARG PYTHON_VERSION=3.12
ARG PYTHON_VARIANT=slim-bookworm

# ----------------------------------------------------------------- build stage
FROM python:${PYTHON_VERSION}-${PYTHON_VARIANT} AS build

# PYTHONFAULTHANDLER stays build-only: a segfault traceback from a C extension
# would otherwise leak absolute paths + installed versions into the log pipeline.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

# Build-only system dependencies (C extensions / wheel builds). Installed before
# any source COPY so source edits never invalidate this layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libpq-dev \
      ca-certificates \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build
# Single-context copy keeps the build hermetic; .dockerignore is the primary
# hygiene control for what `COPY . .` captures.
COPY . .
# In-image tripwire behind .dockerignore: fail the build loudly if a secret-
# bearing file ever reaches the build stage, where it could survive in builder
# cache layers even though it is never copied into the runtime stage.
RUN test ! -f .env && test ! -f .env.local && test ! -f .env.production \
 && test ! -f secrets.json && test ! -f credentials.yml && test ! -d secrets \
 || (echo "FATAL: secret file leaked into build context" && exit 1)

# Dependency integrity: once a hash-pinned lockfile is committed (the resolution
# contract declared in pyproject.toml), it becomes the install path and the
# application itself installs with --no-deps so nothing resolves unpinned.
# Without a lockfile the build falls back to the version floors in pyproject.toml.
# The `dev` extra is never installed: testcontainers/Docker SDK must not ship.
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m pip install --upgrade pip \
 && if [ -f requirements.lock ]; then \
      python -m pip install --require-hashes -r requirements.lock \
      && python -m pip install --no-deps "." ; \
    else \
      python -m pip install "." ; \
    fi

# --------------------------------------------------------------- runtime stage
FROM python:${PYTHON_VERSION}-${PYTHON_VARIANT} AS runtime

# Fixed-point/UTF-8/determinism-safe interpreter posture. PYTHONHASHSEED=0 pins
# dict/set iteration order so identical inputs produce identical output bytes
# (§2.4). No .pyc is written to the read-only rootfs; PYCACHEPREFIX is the
# backstop for any child process that re-enables bytecode writing.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONPYCACHEPREFIX=/tmp/pycache \
    PYTHONHASHSEED=0 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TZ=UTC \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/opt/finreport \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SERVICE_PORT=8000 \
    METRICS_PORT=8001 \
    HEALTHCHECK_URL=http://127.0.0.1:8000/health

# Runtime deps only: trust store for TLS to IdP / PDF service / GL sources (§5.4).
# Fixed numeric UID/GID so compose can drop capabilities and run a read-only rootfs.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 appgroup \
 && useradd --uid 10001 --gid appgroup --no-create-home \
      --shell /usr/sbin/nologin appuser \
 && mkdir -p /var/lib/finreport/artifacts /opt/finreport /tmp/pycache \
 && chown -R 10001:10001 /var/lib/finreport /opt/finreport /tmp/pycache

WORKDIR /opt/finreport

# Third-party dependencies first (cached unless pyproject/source changes) ...
COPY --from=build /opt/venv /opt/venv
# ... then the application package + migration config, so `app` on PYTHONPATH is
# the source of truth and `alembic -c alembic.ini upgrade head` runs from here.
# Never auto-migrate at start: schema evolution is a deploy-time step
# (expand -> backfill -> contract, §11).
COPY --from=build --chown=10001:10001 /build/app ./app
COPY --from=build --chown=10001:10001 /build/alembic.ini ./alembic.ini

# Least privilege: nothing in this image needs root at runtime.
USER 10001:10001

# 8000 only. The Prometheus exposition on METRICS_PORT is a non-public listener
# (§8.3): advertising it here would invite orchestrators/operators to publish it.
EXPOSE 8000

# Exec form (JSON) so `\n` decodes to real newlines before python -c sees them;
# shell form would pass literal backslash-n and the probe would never exit 0.
# Stdlib only (no curl/wget shipped). 200 healthy, 503 tolerated: a 503 still
# proves the HTTP loop is serving - dependency failure is *readiness*, judged
# separately by compose/LB (which require 200). Non-API deployables (worker,
# scheduler) serve no port 8000, so compose either sets a per-service
# `healthcheck:` block or points HEALTHCHECK_CMD at a process-alive probe.
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python","-c","import os,subprocess,sys,urllib.error,urllib.request\nprobe=os.environ.get('HEALTHCHECK_CMD','')\nif probe:\n    sys.exit(subprocess.call(probe,shell=True))\nstatus=0\ntry:\n    status=urllib.request.urlopen(os.environ.get('HEALTHCHECK_URL','http://127.0.0.1:8000/health'),timeout=2).status\nexcept urllib.error.HTTPError as exc:\n    status=exc.code\nexcept Exception:\n    status=0\nsys.exit(0 if status in (200,503) else 1)\n"]

# Default command = API deployable; compose overrides `command:` for worker/scheduler.
# --forwarded-allow-ips is confined to loopback + RFC-1918 (the compose proxy network):
# trusting "*" lets any source spoof X-Forwarded-For to evade per-token rate limits
# and poison audit-log actor/IP fields. Topologies with a different trust boundary
# override `command:` rather than widening this default.
# --timeout-graceful-shutdown 30 implements the §11 30-second in-flight drain.
CMD ["uvicorn", "app.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--proxy-headers", \
     "--forwarded-allow-ips", "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", \
     "--backlog", "2048", \
     "--limit-concurrency", "200", \
     "--timeout-graceful-shutdown", "30"]
