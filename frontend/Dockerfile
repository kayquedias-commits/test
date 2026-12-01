# syntax=docker/dockerfile:1.7
# ============================================================================
# Financial Report Generation Application - frontend SPA image
# Stage 1 builds the Vite bundle (Node exists ONLY here); stage 2 serves dist/
# with nginx-unprivileged (uid 101, port 8080). Same-origin /api reverse proxy
# lives in nginx.conf so the browser never needs a wildcard CORS origin (§5.5).
# ============================================================================
ARG NODE_VERSION=20.18.1
ARG NODE_VARIANT=alpine3.20
ARG NGINX_RUNTIME_IMAGE=nginxinc/nginx-unprivileged:1.27-alpine

# ----------------------------------------------------------------- build stage
FROM node:${NODE_VERSION}-${NODE_VARIANT} AS build

WORKDIR /app

# npm audit is deliberately left ON: `npm ci` installs the exact lockfile tree,
# but that tree can still reference packages with later-disclosed advisories, and
# this is the only advisory signal available inside the build. A dedicated external
# lockfile scan (Trivy/Grype/npm audit through OSV) gates the pipeline separately.
ENV NODE_ENV=production \
    npm_config_fund=false \
    npm_config_update_notifier=false

# Manifests first: this layer is reused until the manifest/lockfile changes.
# `npm ci` is the intended install path (lockfile-exact, reproducible), which
# REQUIRES frontend/package-lock.json to be committed: regenerate it once with
# `npm install` and commit it. The glob + conditional keep `docker build` working
# from a working copy that predates the lockfile without ever swapping the
# install strategy silently back to a floating resolution.
COPY package*.json ./
RUN --mount=type=cache,target=/root/.npm \
    if [ -f package-lock.json ]; then \
        npm ci --no-fund; \
    else \
        echo "WARN: package-lock.json absent - falling back to npm install; commit the lockfile for reproducible builds" && \
        npm install --no-fund; \
    fi

# Build-time public configuration (Vite inlines VITE_* into the shipped bundle).
# Public by design (OIDC public client): the client id/issuer are not secrets and
# no token, key or credential may ever be threaded through here.
ARG VITE_API_BASE_URL=/api/v1
ARG VITE_OIDC_ISSUER=
ARG VITE_OIDC_CLIENT_ID=
ARG VITE_APP_VERSION=1.0.0
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL \
    VITE_OIDC_ISSUER=$VITE_OIDC_ISSUER \
    VITE_OIDC_CLIENT_ID=$VITE_OIDC_CLIENT_ID \
    VITE_APP_VERSION=$VITE_APP_VERSION

# These values are inlined into the bundle, so a secret passed here is
# unrecoverable post-build (it ships in every layer and in `docker inspect`).
RUN if printf '%s\n%s\n' "$VITE_OIDC_ISSUER" "$VITE_OIDC_CLIENT_ID" \
       | grep -qiE '://[^/]*:.*@|secret|passw|private_key|BEGIN [A-Z]* PRIVATE KEY'; then \
        echo "FATAL: secret-like value passed to a public VITE_* build arg" && exit 1; \
    fi

# Sources last (most volatile layer).
COPY tsconfig.json tsconfig.node.json vite.config.ts index.html ./
COPY src/ ./src/

# `npm run build` = `tsc -b && vite build` -> /app/dist
RUN --mount=type=cache,target=/root/.npm \
    --mount=type=cache,target=/app/node_modules/.cache \
    npm run build

# --------------------------------------------------------------- runtime stage
FROM ${NGINX_RUNTIME_IMAGE} AS runtime

# nginx-unprivileged: non-root uid 101, listens on 8080, includes conf.d/*.conf.
# Ownership set explicitly so the image also runs correctly when compose forces
# `user: "101:101"`.
COPY --chown=101:101 nginx.conf /etc/nginx/conf.d/default.conf
COPY --chown=101:101 --from=build /app/dist /usr/share/nginx/html

# No static-server runtime deps are installed: the base image plus its module set
# (gzip, proxy, headers, realip, static) is the complete surface we need.
USER 101:101

EXPOSE 8080

# Liveness of the serving tier itself; /healthz is a plain `return 200` location in
# nginx.conf, so the probe never depends on the SPA history fallback or the API.
# Fetched with GET (not `wget --spider`, which sends HEAD) because the health
# location and any edge in front of it accept GET only. Uses the base image's
# busybox wget, so no extra package is installed for the probe.
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

# Base image's own entrypoint/CMD (docker-entrypoint.sh + nginx -g 'daemon off;')
# is intentionally inherited.
