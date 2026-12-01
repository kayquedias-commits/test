# Solution Document


Solution summary
================



## 1. Solution Summary

The Financial Report Generation Application is delivered as a fully containerized, orchestratable workload stack (ref. spec 11) managed through a Docker Compose v2.24+ topology. The root `docker-compose.yml` file defines and coordinates the complete set of services, persistent storage, and credential resolution mechanisms required to produce financial reports in a production-grade environment.

### Container Topology

The stack is composed of the following logical tiers, each realized as one or more Docker Compose services:

- **Transactional data tier** – PostgreSQL (relational persistence).
- **Cache / queue / rate-limit tier** – Redis.
- **Schema migration** – a dedicated migration service that applies database schema changes prior to application startup.
- **API tier** – the primary HTTP service handling report-generation requests.
- **Async generation workers** – background consumers that execute long-running report-generation jobs off the critical request path.
- **Template scheduler** – a service responsible for periodic template lifecycle operations.
- **Frontend SPA + same-origin reverse proxy** – a single-page application served behind a reverse proxy that ensures same-origin delivery of static assets and API calls.

The exact internal data-flow wiring between these tiers (e.g., which services enqueue work into Redis, which workers poll which queues, the migration-service execution order relative to the API tier) is governed by the root Compose file's `depends_on` and `links` declarations and is documented in the per-service configuration reference [External].

### Storage Strategy

All top-level named volumes are declared in a **dedicated storage manifest** (consumed via the Compose `include:` directive) that is separate from the root orchestration file. This manifest enforces:

- A consistent **volume naming policy**.
- Per-volume **size budgets**.
- **Encryption expectations** at rest for export scratch storage.
- **Fault-isolation bulkhead separation**, ensuring that export scratch volumes do not share failure domains with primary data volumes.

The root Compose file retains *volume declaration ownership*; service-level files may reference volumes but must not redefine them.

### Secret & Credential Resolution

Credentials are declared in a **Compose secret-resolution manifest**, also consumed via the `include:` directive (requires Docker Compose ≥ 2.24). The manifest:

- Specifies **which** credentials the stack consumes and **how** each is resolved (environment-variable interpolation or bind-mounted file).
- Contains **zero secret material**—only resolution metadata.
- Enforces a **fail-closed contract** for mandatory secrets: if a required credential cannot be resolved, the stack refuses to start.
- Allows **graceful degradation** for optional integration credentials: the stack may start with reduced functionality if an optional integration secret is absent.
- Enforces a **secret-only-via-interpolation** rule at the service level, preventing literal credential values from appearing in service environment blocks.

### Cross-Cutting Invariants

Every service in the topology adheres to the following invariants declared and validated by the root orchestration file:

| Invariant | Mechanism |
|---|---|
| Graceful shutdown | `SIGTERM` signal followed by a **30-second grace period** before `SIGKILL`. |
| Non-root execution | All containers run as a non-root user. |
| No literal secrets in manifests | Secrets are interpolated at deploy time only. |
| Single-owner volume declarations | Volumes are declared once in the storage manifest; services reference them. |

### Deployment & Orchestration Scope

The solution is orchestrated exclusively through Docker Compose. Details of any higher-level deployment tooling (Kubernetes manifests, Helm charts, CI/CD pipeline definitions, infrastructure-as-code for host provisioning) are **[External]** and outside the scope of this document.



Table of tools
==============



## 2. Table of Tools

The Financial Report Generation Application is deployed as a containerized, orchestratable stack. The table below enumerates every tool and component explicitly declared in the project's Docker Compose topology. Components whose specific vendor or version is not stated in the orchestration manifests are marked accordingly.

| # | Tool / Component | Role in Stack | Declared By | Key Constraints / Notes |
|---|------------------|---------------|-------------|--------------------------|
| 1 | **Docker Compose** (>= 2.24) | Root orchestration engine; consumes sub-manifests via the `include:` directive | Root `docker-compose.yml` | Enforces graceful shutdown (SIGTERM + 30 s grace), non-root container security, secret-only-via-interpolation, and volume declaration ownership |
| 2 | **Docker Compose Volumes** (storage manifest) | Declares the entire top-level volumes topology for export scratch storage | Dedicated volumes manifest (included via `include:`) | Naming policy enforcement, size budgets, encryption expectations, fault-isolation bulkhead separation |
| 3 | **Docker Compose Secrets** (secret-resolution manifest) | Declares which credentials the stack consumes and *how* each is resolved (env var or file); contains zero secret material | Dedicated secrets manifest (included via `include:`) | Fail-closed contract for mandatory secrets; graceful degradation for optional integration credentials |
| 4 | **PostgreSQL** | Transactional data tier | Root `docker-compose.yml` (service definition) | Version / image tag: TBD |
| 5 | **Redis** | Cache, queue, and rate-limit tier | Root `docker-compose.yml` (service definition) | Version / image tag: TBD |
| 6 | **Schema Migration Tool** | One-shot job that applies database schema changes before the API tier starts | Root `docker-compose.yml` (service definition) | Specific migration tool & version: TBD |
| 7 | **API Tier** | Synchronous request handling for the application | Root `docker-compose.yml` (service definition) | Framework / runtime: [External]; non-root execution enforced |
| 8 | **Async Generation Workers** | Background processing for report generation workloads | Root `docker-compose.yml` (service definition) | Worker framework / queue consumer library: TBD |
| 9 | **Template Scheduler** | Periodic / scheduled trigger of template-based report generation | Root `docker-compose.yml` (service definition) | Scheduling library / cron mechanism: TBD |
| 10 | **Frontend SPA** | Single-page application served to end-users | Root `docker-compose.yml` (service definition) | UI framework / build tooling: [External] |
| 11 | **Same-Origin Reverse Proxy** | Serves the frontend SPA and routes API traffic on a single origin to eliminate CORS | Root `docker-compose.yml` (service definition, sidecar or embedded) | Proxy software (e.g., Nginx, Caddy, Traefik): TBD |

### Orchestration Invariants (Cross-Cutting)

The root `docker-compose.yml` enforces the following invariants across **all** services listed above:

- **Graceful shutdown** – every container receives `SIGTERM` followed by a 30-second grace window before forced termination.
- **Non-root security** – no container runs as UID 0.
- **Secret-only-via-interpolation** – credentials are never hard-coded in service definitions; they are injected exclusively through Compose variable interpolation referencing the secrets manifest.
- **Volume declaration ownership** – volumes are declared once in the dedicated storage manifest and referenced (never re-declared) by consuming services, preventing topology drift.

> **Note:** Items marked *TBD* or *[External]* indicate details not specified in the orchestration manifests available to this document. They will be resolved once the corresponding service definitions or image registries are finalized.



Prerequisites
=============



## 3. Prerequisites

### 3.1 Container Runtime & Orchestration

| Prerequisite | Requirement | Source |
|---|---|---|
| Docker Compose | Version **≥ 2.24** (required to support the `include:` directive used by the storage manifest, secret-resolution manifest, and root orchestration file) | Compose `include:` usage across all three top-level manifests |
| Container runtime (Docker Engine / equivalent) | TBD — the stack is defined as "containerized, orchestratable workloads" (Spec 11); the specific runtime version is not declared in the provided manifests. [External] | Spec 11 reference in root `docker-compose.yml` |

### 3.2 Container Security Posture

- All workloads **must** run as a **non-root** user inside the container.
- Secrets are passed into containers **exclusively via interpolation** (environment-variable or file resolution). No secret material is embedded in Compose manifests.
- Graceful-shutdown invariant: every long-running container must honour **SIGTERM** with a **30-second grace period** before termination.

### 3.3 Service Dependencies

The root `docker-compose.yml` defines the following tiers, each of which must be available and healthy before the full stack can operate:

| Tier | Component(s) | Role |
|---|---|---|
| Transactional data tier | PostgreSQL | Primary relational datastore |
| Cache / Queue / Rate-limit tier | Redis | Caching, message queue, and rate-limiting |
| Schema management | Migration service [External – tool/version TBD] | Applies database schema migrations |
| API tier | TBD [External] | Serves synchronous request/response |
| Async generation workers | TBD [External] | Processes report-generation jobs asynchronously |
| Template scheduler | TBD [External] | Schedules template-based report tasks |
| Frontend SPA + reverse proxy | TBD [External] | Single-page application served behind a same-origin reverse proxy |

> Specific container images, tags, and registry sources for each tier are **TBD** — they are not enumerated in the provided technical details. [External]

### 3.4 Storage & Volume Prerequisites

The **Dedicated Storage Manifest** (consumed via Compose `include:`) declares the top-level volume topology. Before deploying, the host environment must support:

- **Named volume provisioning** that conforms to the enforced **naming policy**.
- **Size budgets** per volume as declared in the manifest (exact quotas: TBD). [External]
- **Encryption at rest** expectations for export scratch storage volumes (cipher/mechanism: TBD). [External]
- **Fault-isolation bulkhead separation** for export scratch storage — volumes used by the export pipeline must be isolated from those used by the transactional and cache tiers to prevent cross-tier I/O interference.

### 3.5 Secrets Provisioning

The **Compose Secret-Resolution Manifest** declares every credential the stack consumes. Operators must ensure:

| Requirement | Detail |
|---|---|
| Mandatory secrets | Supplied via **environment variable** or **file**; the stack enforces a **fail-closed** contract — absence of a mandatory secret causes deployment to abort. |
| Optional integration credentials | Supplied via environment variable or file; absence triggers **graceful degradation** (the affected integration is disabled) rather than a hard failure. |
| Zero secret material in manifests | The secret-resolution manifest contains **no plaintext credentials**; it defines *which* secrets exist and *how* they are resolved, not their values. |
| Specific secret names/keys | TBD — individual secret identifiers are not listed in the provided details. [External] |

### 3.6 Network & Host Considerations

- The frontend SPA and reverse proxy are co-located behind a **same-origin** boundary, implying the host must expose (or route) traffic on a single origin for the SPA and its proxied backend endpoints. Exact ports, TLS/certificate provisioning, and load-balancer expectations are **TBD**. [External]
- Specific host OS, CPU, RAM, and disk requirements are **TBD**. [External]



Macro solution diagram
======================



This section presents the macro-level solution topology of the Financial Report Generation Application as declared by the root `docker-compose.yml` and its two included manifests: the service/network topology, the configuration-and-secret delivery topology, and the storage/persistence topology.

### 4.1 Composition model — declaration ownership

The stack is assembled from three files rather than one. The root file owns services, networks, and the enforced invariants (graceful shutdown via SIGTERM with a 30-second grace period, non-root execution, secrets supplied only via interpolation, and volume-declaration ownership). Volume declarations are owned exclusively by `volumes/docker-volumes.yml`, and secret resolution is owned exclusively by `secrets/compose-secrets.yml`; both are consumed by the root file through the Compose `include:` directive, which requires Compose >= 2.24.

The secret manifest declares *which* credentials the stack consumes and *how* each is resolved (environment variable or file), and contains zero secret material itself. It enforces a fail-closed contract for mandatory secrets and graceful degradation for optional integration credentials.

```mermaid
flowchart LR
    subgraph SRC["Compose source of truth - declaration ownership"]
        ROOT["root docker-compose.yml<br/>services, network, invariants:<br/>SIGTERM + 30s grace, non-root,<br/>secret-only-via-interpolation"]
        VOLS["volumes/docker-volumes.yml<br/>owns ALL volume declarations"]
        SECS["secrets/compose-secrets.yml<br/>owns secret resolution,<br/>zero secret material"]
    end

    ENVF[".env host file"]
    MNT["file mount /run/secrets/*<br/>read-only, never in process Env list"]
    PYD["Pydantic Settings in-process config"]
    SM["SECRETS_DIR mount written by secret manager External"]
    SVC["Service topology postgres, backend, worker,<br/>scheduler, export-worker-1/2/3, API"]

    ROOT -->|"include Compose 2.24+"| VOLS
    ROOT -->|"include Compose 2.24+"| SECS
    ENVF -->|"env_file delivery path"| PYD
    MNT -->|"file delivery path"| PYD
    PYD --> SVC
    SECS -->|"per-service consumer mapping SoD 5.2"| SVC
    VOLS -->|"bulkhead + shared volume attachments"| SVC
    SM -.->|"production swap to file entries under SECRETS_DIR"| MNT
```

### 4.2 Service topology and the single application network

All services attach to a single user-defined bridge network, `financial_reports_app`, configured non-internal and `attachable: false`. This network exists for service DNS resolution only — `backend:8000`, `postgres:5432`, `redis:6379`. The frontend (nginx) is the **sole published entrypoint**; backend ports are never published, so external traffic can only reach the API tier through the frontend's same-origin reverse proxy.

The declared service topology is `postgres`, `backend`, `worker`, `scheduler`, `export-worker-1`, `export-worker-2`, `export-worker-3`, and `API` *(the precise distinction, if any, between the `backend` and `API` entries in the declared list is TBD — not inferred here)*. Backend, worker, and scheduler share the **same image** and differ only by the `SERVICE_ROLE` environment variable (`api` / `worker` / `scheduler`). Horizontal scaling is parameterized per role: backend scales via `UVICORN_WORKERS`, worker via `WORKER_REPLICAS` (default 2), and scheduler is pinned to exactly 1 replica.

`migrate` is a one-shot service that acts as a startup gate: no application replica starts until it completes, enforced with the `service_completed_successfully` condition. Worker and scheduler additionally depend on `postgres`, `redis`, and `migrate` completion.

```mermaid
flowchart TD
    USER(["Client browser / report consumer"])

    subgraph NET["Bridge network financial_reports_app - non-internal, attachable false"]
        FE["frontend - nginx SPA host<br/>SOLE published entrypoint<br/>same-origin reverse proxy"]
        BE["backend - API<br/>SERVICE_ROLE api<br/>backend:8000, ports never published"]
        WRK["worker + export-worker-1/2/3<br/>SERVICE_ROLE worker"]
        SCH["scheduler<br/>SERVICE_ROLE scheduler<br/>pinned 1 replica"]
        PG[("postgres<br/>DNS postgres:5432")]
        RDS[("redis<br/>DNS redis:6379")]
        MIG["migrate - one-shot schema migration<br/>gate service_completed_successfully"]
    end

    IDP(["OIDC identity provider External"])
    PDF(["PDF service API External"])
    LPIPE(["Log pipeline JSON structlog External"])

    USER ==> FE
    FE -->|"same-origin reverse proxy"| BE
    BE -->|"SQL"| PG
    BE -->|"rate-limit counters"| RDS
    WRK -->|"SQL"| PG
    WRK <-->|"async job queue Redis Streams"| RDS
    SCH -->|"SQL"| PG
    SCH -->|"declared redis dependency"| RDS
    BE -.->|"oidc_client_secret"| IDP
    BE -.->|"pdf_service_api_key"| PDF
    BE -->|"stdout"| LPIPE
    WRK -->|"stdout"| LPIPE
    SCH -->|"stdout"| LPIPE
    MIG -.->|"completion gate"| BE
    MIG -.->|"completion gate"| WRK
    MIG -.->|"completion gate"| SCH
```

The ordering guarantee implied by the migrate gate is shown below.

```mermaid
sequenceDiagram
    participant DC as Docker Compose
    participant MIG as migrate one-shot
    participant PG as postgres
    participant APP as backend worker scheduler replicas
    participant FE as frontend nginx

    DC->>MIG: start schema-migration service
    MIG->>PG: apply migrations
    MIG-->>DC: exit 0 service_completed_successfully
    Note over DC,APP: gate satisfied - no app replica starts before this
    DC->>APP: start replicas backend, worker, export-worker-1/2/3, scheduler
    FE->>APP: same-origin reverse-proxy request
    Note over DC,APP: shutdown SIGTERM + 30s grace
```

### 4.3 Storage, logging, and queue topology

Export scratch storage is partitioned into three bulkhead-separated pools to enforce fault isolation (spec 3.4): one 512 MiB tmpfs volume for the synchronous `api-sync` path served by the backend, one for the async worker pool, and one for the template scheduler. Each is a separate volume, so a saturating burst in one pool cannot starve the others. In contrast, a single shared `app-logs` volume spans backend, worker, and scheduler to provide one triage surface (spec 4.5).

Two durable paths are distinguished from the tmpfs scratch and the shared log volume. The durable log path is `stdout` → log pipeline, using JSON-formatted structlog (spec 8.1). The durable audit record is the hash-chained `audit_outbox` table in PostgreSQL, relying on PostgreSQL page checksums. Redis carries the async job queue implemented as Redis Streams plus token-bucket rate-limit counters.

```mermaid
flowchart TD
    B1["backend SERVICE_ROLE api - synchronous export path"]
    W1["worker + export-worker-1/2/3 - async export generation"]
    S1["scheduler SERVICE_ROLE scheduler - template scheduling"]

    subgraph SCRATCH["Export scratch storage - fault-isolation bulkheads spec 3.4"]
        VA["scratch pool api-sync<br/>512 MiB tmpfs"]
        VB["scratch pool async-worker<br/>512 MiB tmpfs"]
        VC["scratch pool template-scheduler<br/>512 MiB tmpfs"]
    end

    LOGS[("shared volume app-logs<br/>unified triage spec 4.5")]
    PIPE["log pipeline JSON structlog spec 8.1 External"]
    AUDIT["audit_outbox hash-chained durable audit record"]
    PGT[("postgres with page checksums")]
    RDT[("redis")]
    STREAMS["async job queue Redis Streams"]
    BUCKETS["token-bucket rate-limit counters"]

    B1 --> VA
    W1 --> VB
    S1 --> VC
    B1 --> LOGS
    W1 --> LOGS
    S1 --> LOGS
    B1 -->|"stdout"| PIPE
    W1 -->|"stdout"| PIPE
    S1 -->|"stdout"| PIPE
    B1 --> AUDIT
    AUDIT --> PGT
    B1 --> BUCKETS
    BUCKETS --> RDT
    STREAMS --> RDT
    RDT -->|"queued jobs"| W1
```

### 4.4 Secret state, blast-radius control, and production swap

Resolved secret state exists at the canonical path `/run/secrets/<key>`, mounted read-only. Secrets in that form are never present in the process environment list and are never readable via `docker inspect`. Two delivery paths are declared: `env_file`, where `.env` feeds Pydantic Settings, and the `file` mount path under `/run/secrets/*`.

Blast radius is controlled by a per-service consumer mapping, so each service can only reach the credentials it consumes (SoD section 5.2). The production swap requires no service-definition changes: setting `SECRETS_DIR` to a mount written by a secret manager [External] and replacing `environment:` entries with `file:` entries under that directory is sufficient.

Graceful degradation is explicit for the two optional integration credentials:
- Absence of `pdf_service_api_key` triggers a degraded response (section 4.5).
- Absence of `oidc_client_secret` disables interactive login only; cached tokens continue to validate until expiry (section 4.4, IdP-outage behavior).

Mandatory secrets follow the fail-closed contract declared in the secrets manifest — the stack does not start in a partially configured state for those keys.



Data flow diagram
=================



## 5.1 Primary request-path data flow

The synchronous path begins at the only published entrypoint in the topology — the `frontend` (nginx) service — and is reverse-proxied same-origin to the `backend` (API) tier at `backend:8000`. Backend ports are never published. From the API tier, data flows outward to the two stateful services on the shared user-defined bridge network (`postgres:5432` for transactional data and the durable audit record, `redis:6379` for rate-limit decisions and async job hand-off), and to the API's own export scratch bulkhead.

```mermaid
sequenceDiagram
    autonumber
    participant FE as frontend nginx
    participant API as backend API, SERVICE_ROLE api
    participant RD as redis
    participant PG as postgres

    FE->>API: same-origin reverse proxy request, backend:8000
    API->>RD: token-bucket rate-limit check
    RD-->>API: allow or deny
    alt rate limit exhausted
        API-->>FE: rate-limited response
    else within budget
        API->>PG: transactional read on postgres:5432
        PG-->>API: result set
        API->>API: write export scratch to api-sync 512 MiB tmpfs
        API->>PG: append hash-chained audit_outbox record
        API->>RD: enqueue async generation job onto Redis Streams
        opt pdf_service_api_key absent
            API-->>FE: degraded response per section 4.5
        end
        API-->>FE: response
    end
    Note over API,PG: audit_outbox is the durable audit record, protected by PostgreSQL page checksums
    Note over API,RD: durable log path is stdout to the log pipeline, JSON structlog per spec 8.1
```

The `migrate` service is a one-shot gate in this path: no application replica starts until it reports `service_completed_successfully`. Its role in the data flow is a schema precondition only; it holds no steady-state traffic.

## 5.2 Async generation flow

Async generation work is carried as **Redis Streams** jobs. The worker family consumes from the stream, materialises report artefacts inside its own export scratch volume, and persists job state and report data to PostgreSQL. The `worker` and `scheduler` services depend on both `postgres` and `redis`, plus `migrate` completion.

```mermaid
sequenceDiagram
    autonumber
    participant MIG as migrate
    participant RD as redis
    participant WRK as worker family, SERVICE_ROLE worker
    participant PG as postgres
    participant LOG as log pipeline, stdout JSON structlog

    MIG->>PG: apply schema migrations, one-shot
    Note over MIG: service_completed_successfully required before any app replica starts
    WRK->>RD: consume job from Redis Streams
    RD-->>WRK: job payload
    WRK->>WRK: render report into async-worker 512 MiB tmpfs
    WRK->>PG: persist job state and report artifacts
    WRK->>LOG: structured log records, plus shared app-logs volume
    Note over WRK,LOG: backend, worker and scheduler share the backend image, differ only by SERVICE_ROLE
```

`backend`, `worker`, and `scheduler` are the **same image**, differentiated only by the `SERVICE_ROLE` env var (`api` / `worker` / `scheduler`). Scaling is therefore a data-flow capacity concern rather than a topology change: `backend` scales via `UVICORN_WORKERS`, `worker` via `WORKER_REPLICAS` (default `2`), and `scheduler` is pinned to a single replica.

## 5.3 End-to-end topology and volume flow

The diagram below shows the full declared data flow across the `financial_reports_app` network: the request path, the stateful tier, the three bulkhead-separated export scratch volumes, and both log/audit persistence paths.

```mermaid
graph TD
    FE["frontend nginx<br/>sole published entrypoint"]

    subgraph NET["user-defined bridge network financial_reports_app"]
        MIG["migrate<br/>one-shot gate"]
        API["backend API<br/>SERVICE_ROLE=api<br/>backend:8000"]
        WRK["worker<br/>SERVICE_ROLE=worker<br/>WORKER_REPLICAS default 2"]
        EXP["export-worker-1 2 3<br/>worker family"]
        SCH["scheduler<br/>SERVICE_ROLE=scheduler<br/>pinned 1 replica"]
    end

    subgraph SVC["stateful services"]
        PG["postgres PostgreSQL<br/>postgres:5432<br/>hash-chained audit_outbox"]
        RD["redis<br/>redis:6379<br/>Redis Streams job queue, token-bucket counters"]
    end

    subgraph TMP["export scratch bulkheads, 512 MiB tmpfs each"]
        VSAPI["api-sync"]
        VSASYNC["async-worker"]
        VSSCHED["template-scheduler"]
    end

    APPLOG["app-logs<br/>shared volume"]
    STDOUT["log pipeline<br/>stdout JSON structlog"]

    subgraph SEC["secret state"]
        DOTENV[".env<br/>env_file to Pydantic Settings"]
        RUNSEC["/run/secrets/&lt;key&gt;<br/>read-only file mount"]
        SDIR["SECRETS_DIR<br/>secret-manager-written mount"]
    end

    FE -->|"same-origin reverse proxy"| API
    MIG -->|"service_completed_successfully gate"| API
    MIG -->|"service_completed_successfully gate"| WRK
    MIG -->|"service_completed_successfully gate"| SCH

    API -->|"transactional reads and writes"| PG
    API -->|"audit records"| PG
    API -->|"rate-limit check and decrement"| RD
    API -->|"enqueue async generation jobs"| RD
    API -->|"sync export scratch"| VSAPI

    RD -->|"consume job stream"| WRK
    WRK -->|"job state and report data"| PG
    WRK -->|"async export scratch"| VSASYNC
    RD -->|"consume job stream"| EXP
    EXP -->|"job state and report data"| PG

    SCH -->|"template schedule reads and writes"| PG
    SCH -->|"rate-limit counters"| RD
    SCH -->|"scheduled template scratch"| VSSCHED

    API -.->|"unified triage"| APPLOG
    WRK -.->|"unified triage"| APPLOG
    SCH -.->|"unified triage"| APPLOG

    API -->|"structured log records"| STDOUT
    WRK -->|"structured log records"| STDOUT
    SCH -->|"structured log records"| STDOUT

    DOTENV -->|"credential injection"| API
    DOTENV -->|"credential injection"| WRK
    DOTENV -->|"credential injection"| SCH
    RUNSEC -->|"per-service consumer mapping"| API
    RUNSEC -->|"per-service consumer mapping"| WRK
    RUNSEC -->|"per-service consumer mapping"| SCH
    SDIR -->|"production file source"| RUNSEC
```

**Scratch-volume flow and fault isolation (spec 3.4).** Export scratch writes are partitioned into three separate `512 MiB` tmpfs volumes — `api-sync` (backend), `async-worker`, and `template-scheduler`. Because each pool is its own tmpfs, a saturating export burst in one pool cannot starve the others. The `export-worker-{1,2,3}` services are present in the service topology; their specific scratch-pool assignment is **TBD** from the extracted knowledge and is therefore shown without a volume edge.

**Two independent persistence paths.** Durable *operational* state follows `stdout → log pipeline` (JSON `structlog`, spec 8.1), while `backend`, `worker`, and `scheduler` additionally share the single `app-logs` volume for unified triage (spec 4.5). Durable *audit* state does not travel through either log path — it is a hash-chained `audit_outbox` record written to PostgreSQL and protected by page checksums.

**Volume ownership.** Volume declarations are owned by `volumes/docker-volumes.yml` and consumed by the root compose file via the `include:` directive; the volumes are declared independently of the service/network/secret definitions that reference them.

## 5.4 Secret resolution and degradation flow

Secrets reach services by exactly two paths — `env_file` (`.env` → Pydantic Settings) or a read-only file mount at the canonical path `/run/secrets/<key>`. File-backed secrets never appear in the process environment list and are never readable via `docker inspect`. The blast radius is bounded by a per-service consumer mapping (SoD section 5.2): each service only sees the credential keys mapped to it.

```mermaid
flowchart LR
    START["secret consumer needs credential"] --> Q1{"resolution mode"}
    Q1 -->|"env_file path"| DOTENV[".env to Pydantic Settings"]
    Q1 -->|"file mount path"| RUNSEC["/run/secrets/&lt;key&gt;<br/>read-only"]
    SDIR["SECRETS_DIR set to<br/>secret-manager-written mount"] -->|"production swap<br/>environment entries to file entries"| RUNSEC
    DOTENV --> INJ["process receives value"]
    RUNSEC --> INJ
    RUNSEC --> NOTE["never in process Env list,<br/>never readable via docker inspect"]
    INJ --> Q2{"mandatory or optional"}
    Q2 -->|"mandatory missing"| FAIL["fail closed, container fails to start"]
    Q2 -->|"pdf_service_api_key missing"| DEG["degraded response per section 4.5"]
    Q2 -->|"oidc_client_secret missing"| IDP["interactive login disabled only,<br/>cached tokens validate until expiry"]
    Q2 -->|"present"| OK["full functionality"]
```

The production swap is a data-source change only: setting `SECRETS_DIR` to a secret-manager-written mount and converting `environment:` entries to `file:` entries under that directory requires **no service-definition changes**. Absent an optional integration credential, behaviour degrades along the declared path rather than failing — `pdf_service_api_key` produces a degraded response (section 4.5), and `oidc_client_secret` disables interactive login only, with cached tokens continuing to validate until expiry (section 4.4, IdP-outage behaviour).

## 5.5 Network boundary of the flow

All inter-service edges above resolve over a **single** user-defined bridge network, `financial_reports_app` (non-internal, `attachable: false`), using Compose service DNS names `backend:8000`, `postgres:5432`, and `redis:6379`. Because `attachable: false` prevents ad-hoc container attachment, the only ingress into the flow is the `frontend` published port; no path exists from an external client directly to `backend`, `postgres`, or `redis`.



Data structures (DB)
====================



## 6. Data Structures (Database)

### 6.1 Overview

The Financial Report Generation Application persists state across two dedicated Docker Compose volumes: a PostgreSQL transactional data tier and a Redis cache/queue/rate-limit tier. Both volumes are **UNCAPPED by design**—growth is managed through alerting, tablespace management, and retention jobs rather than mount-level quotas. No column-level schemas or foreign-key definitions are declared in the source manifests; detailed table structures are **TBD** (external to this orchestration layer).

---

### 6.2 PostgreSQL — Transactional Data Tier

| Attribute | Value |
|---|---|
| Compose volume | `financial_reports_postgres_data` |
| Image | `postgres:16-alpine` |
| Default database name | `financial_reports` |
| Init flag | `--data-checksums` |
| Retention obligation | 7 years |
| RPO | ≤ 4 hours |
| RTO | ≤ 2 hours |
| Backup strategy | Streaming replication + WAL / Point-in-Time Recovery (PITR) |

#### 6.2.1 Declared Tables

The following 16 tables are referenced by the application and are expected to exist within the `financial_reports` database. **Column definitions, primary/foreign keys, and index specifications are not declared in this manifest** and remain **TBD**.

| # | Table | Purpose (inferred from name only) |
|---|---|---|
| 1 | `reports` | TBD |
| 2 | `report_sections` | TBD |
| 3 | `report_rows` | TBD |
| 4 | `report_templates` | TBD |
| 5 | `audit_logs` | TBD |
| 6 | `audit_outbox` | TBD |
| 7 | `users` | TBD |
| 8 | `roles` | TBD |
| 9 | `permissions` | TBD |
| 10 | `data_restrictions` | TBD |
| 11 | `fiscal_calendars` | TBD |
| 12 | `report_artifacts` | TBD |
| 13 | `generation_jobs` | TBD |
| 14 | `idempotency_keys` | TBD |
| 15 | `app_configuration` | TBD |
| 16 | `notifications` | TBD |

> **Note:** No relationships (1-to-N, M:N, self-referencing) are explicitly declared between these tables in the available source material. ER relationships are **TBD** and must be documented from Alembic migration files or ORM model definitions.

#### 6.2.2 Server Configuration (docker-compose overrides)

| Parameter | Value |
|---|---|
| `wal_level` | `replica` |
| `max_wal_senders` | `4` |
| `max_replication_slots` | `4` |
| `wal_keep_size` | `512 MB` |
| `max_connections` | `120` |
| `shared_buffers` | `256 MB` |
| `log_min_duration_statement` | `1000` (ms) |

#### 6.2.3 Connection Secrets (Fail-Closed Contract)

PostgreSQL authentication is enforced through **two coupled secrets** that must be provisioned atomically from a single step to prevent credential drift:

| Secret | Resolution | Behaviour |
|---|---|---|
| `DATABASE_URL` | Environment-variable interpolation | Full DSN with embedded password; treated as an **opaque atomic value** by `session.py`. |
| `database_password` | File mount | Must match the password embedded in `DATABASE_URL`. |

A mismatch between the two values **fails PostgreSQL boot** rather than permitting silent partial authentication.

#### 6.2.4 Connection Pooling

| Parameter | Default |
|---|---|
| `DATABASE_POOL_SIZE` | 20 |
| `DATABASE_MAX_OVERFLOW` | 10 |
| `DATABASE_POOL_RECYCLE_SECONDS` | 3600 |
| `DATABASE_POOL_TIMEOUT_SECONDS` | 5 |

#### 6.2.5 Read-Replica Support

| Parameter | Default |
|---|---|
| `DATABASE_READ_REPLICA_URL` | Optional (graceful degradation if unset) |
| `DATABASE_REPLICA_LAG_FALLBACK_MS` | 500 |

When the replica lag exceeds the fallback threshold, queries revert to the primary connection.

#### 6.2.6 Schema Migrations

Schema evolution is managed exclusively through **Alembic** (forward-only, versioned). Deployments execute `alembic upgrade head`. Rollback migrations are not part of the supported workflow.

---

### 6.3 Redis — Cache / Queue / Rate-Limit Tier

| Attribute | Value |
|---|---|
| Compose volume | `financial_reports_redis_data` |
| Durability | `appendonly yes`, AOF policy `everysec`, RDB `save 900 1` |
| Eviction policy | `volatile-lru` |
| Eviction scope | Only keys with an TTL are evicted; **Redis Stream entries are never evicted** |

#### 6.3.1 Data Roles

| Role | Mechanism | Notes |
|---|---|---|
| Distributed cache | Key-value with TTL | Subject to `volatile-lru` eviction |
| Rate-limit counters | Key-value with TTL | Subject to `volatile-lru` eviction |
| Async job queue | **Redis Streams** (`XADD`/`XREAD`/`XACK`) | Entries are **not** subject to eviction |
| Idempotency replay fast-path | Key-value with TTL | Accelerates duplicate-request detection before hitting PostgreSQL `idempotency_keys` table |

> No key naming conventions, stream group names, or per-key TTL values are declared in the available source material (**TBD**).

---

### 6.4 Volume Lifecycle & Growth Management

```mermaid
graph TD
    A["Root docker-compose.yml\n(include: volumes.yml)"] --> B["financial_reports_postgres_data\n(PostgreSQL 16-alpine)"]
    A --> C["financial_reports_redis_data\n(Redis)"]

    B --> D["UNCAPPED size\nGrowth via alerting\n+ tablespace/retention jobs"]
    B --> E["Streaming replication\nWAL / PITR\nRPO ≤ 4h · RTO ≤ 2h"]
    B --> F["7-year retention obligation"]

    C --> G["UNCAPPED size\nGrowth via alerting\n+ tablespace/retention jobs"]
    C --> H["AOF everysec\n+ RDB save 900 1"]
    C --> I["volatile-lru eviction\n(Stream entries protected)"]
```

*Figure: Top-level volume topology and durability characteristics for the two data stores.*

---

### 6.5 Open / Unresolved Items (TBD)

| Item | Status |
|---|---|
| Column-level schemas for all 16 PostgreSQL tables | **TBD** – not declared in orchestration manifests |
| Explicit foreign-key / ER relationships between tables | **TBD** – must be derived from Alembic migration chain or ORM models |
| Redis key naming conventions and stream group topology | **TBD** |
| Per-key TTL values and rate-limit window definitions | **TBD** |
| Tablespace partitioning / archival strategy for 7-year retention | **TBD** – referenced as "retention jobs" but not defined here |
| Read-replica provisioning and topology management | **[External]** – referenced via environment variable only |



Input/output specs (API)
========================



## 7. Input/Output Specifications (API)

### 7.1 Endpoint Surface Overview

This application defines a **minimal, proxied HTTP surface**. No individual REST endpoint paths (e.g., resource CRUD routes) are declared in the orchestration manifests provided. The only explicitly defined internal paths are the liveness probe and the Prometheus metrics endpoint. All application-level API routes are served behind a same-origin reverse proxy and are **TBD** (defined within the application source code at `app.main:app`, not in the Compose topology).

| Property | Value |
|----------|-------|
| Application framework | Uvicorn (`app.main:app`) |
| Internal bind address | `0.0.0.0:8000` (API) |
| Metrics bind address | Port `0.001`¹ on `0.0.0.0` (Prometheus `/metrics`) |
| Host-published ports | **None** (neither 8000 nor metrics port is published) |
| Public ingress | Frontend container, single port `8080` (internal) mapped to `${FRONTEND_PUBLISH_HOST:-127.0.0.1}:${FRONTEND_PUBLISH_PORT:-3000}` (host) |
| Proxy path prefix | `/api` (nginx → backend uvicorn) |

> ¹ The specification states "0.001" for the Prometheus metrics port. Interpretation is ambiguous; recorded verbatim.

---

### 7.2 Request Flow

The only externally reachable HTTP path is through the frontend nginx container, which reverse-proxies `/api/*` to the backend service on the internal Docker network. The diagram below illustrates the request/response flow for a typical client call.

```mermaid
sequenceDiagram
    participant Client
    participant Frontend as Frontend Nginx (:8080)
    participant API as Uvicorn API (:8000)
    participant OIDC as OIDC IdP [External]
    participant PDF as PDF Service [External]

    Client->>Frontend: HTTP Request → /api/...
    Frontend->>API: Reverse-proxy (same-origin)
    API->>API: Validate JWT (aud: financial-reports-api)
    alt Token expired / missing
        API-->>Frontend: 401 Unauthorized
        Frontend-->>Client: 401 Unauthorized
    else Valid token
        API->>API: Enforce rate limit (token/generate/read bucket)
        opt Report generation request
            API->>PDF: Deliver pdf_service_api_key [External]
            PDF-->>API: PDF artifact [External]
        end
        API-->>Frontend: 200 OK (response body)
        Frontend-->>Client: 200 OK (response body)
    end
```

---

### 7.3 Defined Internal Endpoints

| Method | Path | Listener | Purpose | Expected Status |
|--------|------|----------|---------|-----------------|
| `GET` | `/health` | `127.0.0.1:8000` (container-local) | Liveness/readiness healthcheck | `200 OK` |
| `GET` | `/metrics` | `0.0.0.0:0.001`¹ (container-local) | Prometheus metrics scrape | `200 OK` (Prometheus exposition format) |

These endpoints are **not reachable from the host network**; they exist solely for Docker Compose healthcheck probes and internal service mesh consumption.

---

### 7.4 Application API Routes

Individual business-logic endpoint paths (report CRUD, generation, template management, etc.) are **not declared in the orchestration manifests**. They are implemented within `app.main:app` and are reachable exclusively via the `/api` proxy path on the frontend.

**Known operation categories** (inferred from rate-limit bucket names, **paths TBD**):

| Operation Category | Rate Limit | Bucket |
|--------------------|------------|--------|
| Token issuance / refresh | 5 requests / min | `tokens` |
| Report generation (export) | 30 requests / min | `generate` |
| Report read / retrieval | 200 requests / min | `read` |

> Full endpoint paths, HTTP methods, request schemas, response schemas, and status codes: **[External]** — defined in application source, not in Compose topology.

---

### 7.5 Authentication & Authorization

| Parameter | Value |
|-----------|-------|
| Token format | JWT (Bearer) |
| `aud` (audience) claim | `financial-reports-api` |
| Access token TTL | 900 seconds (15 min) |
| Refresh token TTL | 28,800 seconds (8 h) |
| Signing key source | `JWT_SIGNING_KEY` (interpolated secret) |
| OIDC issuer | `OIDC_ISSUER` (interpolated env/secret) |
| OIDC client ID | `OIDC_CLIENT_ID` (interpolated env/secret) |
| OIDC client secret | Delivered at `/run/secrets/oidc_client_secret` → consumed by `oidc_adapter` |

Authentication is delegated to an **External OIDC Identity Provider [External]**. The `oidc_adapter` component within the application resolves tokens against `OIDC_ISSUER`.

---

### 7.6 External Service Interfaces

The application consumes two external HTTP services. Their contracts are not defined in this orchestration layer.

| Service | Consumer Component | Credential Path | Transport | Interface Details |
|---------|-------------------|-----------------|-----------|-------------------|
| OIDC Identity Provider | `oidc_adapter` | `/run/secrets/oidc_client_secret` | HTTPS (implied by OIDC spec) | **[External]** — standard OIDC discovery/authorization/token endpoints |
| PDF Generation Service | `external_pdf_adapter` | `/run/secrets/pdf_service_api_key` | **[External]** | **[External]** — invoked on API tier + export worker containers |

---

### 7.7 Secret / Credential Delivery (I/O Inputs to Containers)

Secrets are injected into containers via Docker Compose secret mounts. No secret material is present in manifests; all values are resolved at deploy time.

| Secret Name | Mount Path (in-container) | Consuming Service(s) | Resolution Mode |
|-------------|--------------------------|----------------------|-----------------|
| OIDC client secret | `/run/secrets/oidc_client_secret` | `oidc_adapter` (API) | File mount |
| PDF service API key | `/run/secrets/pdf_service_api_key` | `external_pdf_adapter` (API + export workers) | File mount |
| `OIDC_ISSUER` | Environment interpolation | API (OIDC adapter init) | Env variable (`${…}`) |
| `OIDC_CLIENT_ID` | Environment interpolation | API (OIDC adapter init) | Env variable (`${…}`) |
| `JWT_SIGNING_KEY` | Environment interpolation | API (JWT verification) | Env variable (`${…}`) |

All secrets follow a **fail-closed** contract: mandatory secrets (OIDC client secret, JWT signing key) must resolve or the container refuses to start. Optional integration credentials (PDF service key) allow graceful degradation.

---

### 7.8 Volume-Based I/O (Non-HTTP)

The volumes manifest defines persistent storage topology for export scratch and data tiers. Volume mount paths are consumed by services at runtime; they do not expose an HTTP interface.

| Volume / Mount Purpose | Consumed By | Notes |
|------------------------|-------------|-------|
| Export scratch storage (bulkhead-separated) | Export workers, API | Naming policy + size budget enforced at Compose level |
| Transactional data (PostgreSQL) | `postgres` service | Encrypted at rest (expectation-level policy) |
| Cache / queue / rate-limit store (Redis) | `redis` service | Volatile; not persisted across full stack teardown |

> Specific mount paths (e.g., `/var/lib/postgresql/data`, `/data/scratch`) are declared in the volumes manifest but are not HTTP I/O and are referenced here only for completeness.

---

### 7.9 Rate Limiting (API I/O Constraint)

Rate limits are enforced **per-client / per-token** at the API tier:

```mermaid
graph TD
    A[Client Request via /api proxy] --> B{Auth Valid?}
    B -->|No| C[401 Unauthorized]
    B -->|Yes| D{Rate Limit Bucket Check}
    D -->|tokens: ≤5/min| E[Process Token Request]
    D -->|generate: ≤30/min| F[Dispatch to Export Worker]
    D -->|read: ≤200/min| G[Return Report Data]
    D -->|Exceeded| H[429 Too Many Requests]
    E --> I[200 Response]
    F --> I
    G --> I
```

> Exact HTTP status code for rate-limit rejection (assumed `429`) is **[External]** — not explicitly declared in orchestration manifests.

---

### 7.10 Frontend Proxy Routing

| Host Binding | Container Port | Internal Upstream | Path Prefix |
|--------------|---------------|-------------------|-------------|
| `${FRONTEND_PUBLISH_HOST:-127.0.0.1}:${FRONTEND_PUBLISH_PORT:-3000}` | `8080` | Backend uvicorn on network port `8000` | `/api` → uvicorn; all other paths → SPA static assets |

The frontend container is the **sole HTTP entry point**. Backend ports (8000, metrics port) are never published to the Docker host and are inaccessible outside the internal compose network.



Triggering rules
================



## 8. Triggering Rules

### 8.1 Fail-Closed Secret Resolution Trigger

The Compose stack enforces a binary resolution contract at `docker compose config` validation time. Mandatory secrets sourced from environment variables trigger a **hard failure** (non-zero exit) when the variable is absent. No `:-default` fallback is permitted on mandatory entries—this is a deliberate design constraint to prevent silent credential loss.

Optional (degradable) secrets trigger a **graceful degradation** path instead of a hard failure:

| Secret | `fail_closed` | Trigger Condition | Degradation Behavior |
|---|---|---|---|
| `pdf_service_api_key` | `false` | Variable absent at config time | PDF export feature degrades (non-fatal) |
| `oidc_client_secret` | `false` | Variable absent at config time | IdP outage allows cached-token read-only sessions |

All other declared secrets are mandatory; their absence causes immediate validation failure.

The `x-secret-resolution` extension block serves as a reviewable policy inventory. It is **ignored by Compose** at runtime but **preserved by `docker compose config`** output, making it available for audit review.

### 8.2 Service-Role Differentiation Trigger

The `SERVICE_ROLE` environment variable acts as the primary trigger for per-container behavior branching. The Compose file defines five distinct roles; each activates or suppresses specific subsystems:

| `SERVICE_ROLE` | Entrypoint / Command | Triggered Behaviors | Suppressed Behaviors |
|---|---|---|---|
| `migrate` | one-shot Alembic migration | Schema migration execution | `restart: no` — exits after completion |
| `api` | `uvicorn` | `AUDIT_OUTBOX_FLUSH_ENABLED=true` (sole flusher) | `GENERATION_WORKER_ENABLED=false`, `SCHEDULER_ENABLED=false` |
| `worker` | `python -m app.workers.runner` | `GENERATION_WORKER_ENABLED=true`, pool size 10 | `SCHEDULER_ENABLED=false`, `AUDIT_OUTBOX_FLUSH_ENABLED=false` |
| `scheduler` | `python -m app.workers.runner` | `SCHEDULER_ENABLED=true`, `SCHEDULER_LEASE_ENABLED=true` | `GENERATION_WORKER_ENABLED=false`, `AUDIT_OUTBOX_FLUSH_ENABLED=false` |
| *(frontend SPA)* | Same-origin reverse proxy | Serves SPA + reverse-proxies API | — |

**Audit outbox flush ownership rule:** Exactly one component—the API tier within its application lifespan—holds `AUDIT_OUTBOX_FLUSH_ENABLED=true`. Both `worker` and `scheduler` roles keep this flag explicitly disabled. This prevents duplicate or conflicting flush operations.

### 8.3 Queue Depth Scaling Trigger (Worker Pool)

The worker pool uses a two-threshold hysteresis trigger on queue depth:

This diagram shows the queue-depth scaling trigger logic for the export worker pool.

```mermaid
flowchart TD
    A[Queue depth monitored] --> B{depth >= 50?}
    B -- Yes --> C[Scale UP worker pool]
    C --> A
    B -- No --> D{depth <= 10?}
    D -- Yes --> E[Scale DOWN worker pool]
    E --> A
    D -- No --> A
```

- **Scale-up trigger:** queue depth reaches **50**.
- **Scale-down trigger:** queue depth drops to **10**.
- Base pool size is **10** workers.
- Close-window peak scale factor is **configurable**, defaulting to **3×** (i.e., up to 30 concurrent workers during peak demand windows).

### 8.4 Graceful Shutdown Trigger Sequence

Every long-running service (API, worker loop, scheduler) registers a shutdown trigger on receiving `SIGTERM`. The sequence is:

This diagram shows the SIGTERM-triggered graceful shutdown sequence enforced across all long-running services.

```mermaid
sequenceDiagram
    participant Orchestrator as Docker Orchestrator
    participant Service as Service (uvicorn / APScheduler / worker loop)
    participant Inflight as In-flight Requests / Tasks

    Orchestrator->>Service: SIGTERM signal
    Service->>Inflight: Initiate graceful drain (flush + cancel tokens)
    Note over Service,Inflight: 30-second grace window
    Inflight-->>Service: All inflow drained or cancelled
    Service->>Orchestrator: Clean exit (exit 0)
    Note over Orchestrator: If 30s elapses without exit → force-kill
```

- Trigger: `SIGTERM` received.
- Grace period: **30 seconds**.
- Actions during grace: flush pending work, propagate cancel tokens to active tasks, drain inflow.
- If the service does not exit within 30 s, the orchestrator force-kills the container.

### 8.5 Scheduler Single-Instance Lease Trigger

The scheduler role enforces single-instance execution via a **lease** mechanism with an **idempotency key** composed of:

```
idempotency_key = template_id + execution_window
```

- Trigger: `SCHEDULER_ENABLED=true` **and** `SCHEDULER_LEASE_ENABLED=true`.
- Only one scheduler instance may hold the lease for a given `(template_id, execution_window)` pair at any time.
- This prevents duplicate report generation for the same template in the same execution window.

### 8.6 Size-Budget Hard Limit Triggers

| Volume / Resource | Hard Limit (bytes) | Enforcement Mechanism |
|---|---|---|
| `app-logs` (tmpfs) | 536,870,912 (512 MiB) | tmpfs `size=` mount option — writes beyond limit fail |
| Each `export-temp-storage-*` | 536,870,912 (512 MiB) | Per-worker memory cap per spec 7.3; volume `size` budget |
| Per-container stdout logging | 52,428,800 (50 MiB) × 5 files | Docker logging driver `max-size` × `max-file` — oldest file rotated/overwritten |

**Ephemerality note:** `app-logs` is intentionally ephemeral. The durable audit record resides in the database (`audit_outbox`, hash-chained), not on the volume. Tamper evidence is enforced **in-database** (PostgreSQL page checksums, WAL-verify checksums on failover), not at the volume layer. Host-root is considered outside the container threat model.

### 8.7 Secret Rotation Trigger

- **Cadence:** ≥ 90 days between rotations (policy minimum).
- **Mechanism:** Rotation is a **source-side** operation (update the secret source—env file, vault, etc.). There is **no hot-swap** capability.
- **Re-read trigger:** Services must be **restarted** to pick up the new credential value. The new value is read at container start via Compose interpolation; it is not re-read mid-lifetime.
- **Provisioning invariant:** `POSTGRES_PASSWORD` and the password component of `DATABASE_URL` **must** be produced from **one provisioning step** to prevent drift.

### 8.8 Default-Mode Fallback Triggers

Two adapter modes default to `'mock'` when their respective environment variables are unset:

| Environment Variable | Default Trigger Value | Effect |
|---|---|---|
| `DATA_SOURCE_MODE` | `'mock'` | Data layer returns synthetic/mock data instead of querying the transactional data tier |
| `PDF_ADAPTER` | `'mock'` | PDF generation returns a mock artifact instead of invoking the external PDF service |

These defaults ensure the stack can boot and be exercised end-to-end without external dependencies. They are **not** fail-closed—absence of the variable triggers the mock path silently rather than causing a validation failure.



Implementation details
======================



## 9. Implementation Details

### Size-Budget Policy

All declared volumes and logging configurations enforce hard resource ceilings to prevent unbounded growth within container boundaries:

| Resource | Limit | Rationale |
|----------|-------|-----------|
| `app-logs` (tmpfs) | 512 MiB (536 870 912 bytes), hard tmpfs cap | Ephemerality is intentional; durable record lives in DB audit trail, not on volume |
| Each `export-temp-storage-*` | 512 MiB | Matches Spec §7.3 per-worker memory cap |
| Per-container stdout logging | 50 MiB `max-size` × 5 `max-file` | Bounded log retention per container |
| Export worker memory limit | 512 MB | Enforced at container level |

The `app-logs` volume is explicitly ephemeral. Tamper evidence is enforced **in-database** (hash-chained `audit_outbox` table, PostgreSQL page checksums), not on the volume layer. Host-root access is considered outside the container threat model; tampering is detected via WAL-verify checksums on failover rather than volume-level integrity.

### Naming Policy

Volume `name:` values in the storage manifest are **stable public identifiers**. Renaming a volume orphans existing datasets. Evolution of naming conventions is handled via comment annotation only—never by altering the identifier string.

### Secret Resolution — Fail-Closed Contract

The Compose secret-resolution manifest enforces a strict binary classification of credentials:

- **Mandatory secrets** (environment-sourced): If the referenced environment variable is absent, `docker compose config` **fails**. Deliberately, no `:-default` fallback syntax is used on these entries.
- **Optional/degradable secrets** (`fail_closed=false`):
  - `pdf_service_api_key` — PDF export functionality degrades gracefully if the key is unavailable.
  - `oidc_client_secret` — during an IdP outage, cached-token read-only sessions remain available.

The `x-secret-resolution` extension block serves as a reviewable policy inventory. It is ignored by the Compose engine at runtime but preserved in the output of `docker compose config` for operational auditing.

**Provisioning invariant:** `POSTGRES_PASSWORD` and the password component embedded in `DATABASE_URL` are produced from a **single provisioning step** to prevent drift between the two references.

**Rotation policy:** Minimum 90-day rotation interval. Rotation is a source-side operation (update the secret store / environment source); there is no hot-swap mechanism. Services must be restarted to re-read updated secrets.

### Service Role Differentiation

Runtime behaviour is determined at startup by the `SERVICE_ROLE` environment variable. Each role activates a distinct subset of application features:

This diagram shows how the single `SERVICE_ROLE` env variable partitions the application image into four mutually exclusive runtime roles with distinct feature-flag configurations.

```mermaid
flowchart TD
    A[SERVICE_ROLE env at container start] --> B{Role}
    B -->|migrate| C[One-shot alembic migration]
    C --> C1[restart: no]
    B -->|api| D[uvicorn]
    D --> D1[GENERATION_WORKER_ENABLED=false]
    D --> D2[SCHEDULER_ENABLED=false]
    D --> D3[AUDIT_OUTBOX_FLUSH_ENABLED=true]
    B -->|worker| E[python -m app.workers.runner]
    E --> E1[GENERATION_WORKER_ENABLED=true]
    E --> E2[pool size 10]
    E --> E3[Queue scale: up at depth 50, down at depth 10]
    B -->|scheduler| F[python -m app.workers.runner]
    F --> F1[SCHEDULER_ENABLED=true]
    F --> F2[SCHEDULER_LEASE_ENABLED=true]
    F --> F3[Single-instance lease]
    F --> F4[Idempotency key = template_id + execution_window]
```

**Audit outbox flush ownership** is strictly singular: the flusher runs exclusively in the API service lifespan context. The worker and scheduler roles keep `AUDIT_OUTBOX_FLUSH_ENABLED` disabled to prevent duplicate flushes.

### Feature-Flag Defaults

| Variable | Default | Purpose |
|----------|---------|---------|
| `DATA_SOURCE_MODE` | `mock` | Selects data retrieval backend at startup |
| `PDF_ADAPTER` | `mock` | Selects PDF rendering backend at startup |

These defaults allow the stack to boot without external integrations during development or CI. Production deployments override via environment interpolation.

### Graceful Shutdown Sequence

All long-running services (uvicorn, APScheduler, worker loop) honour a uniform shutdown contract:

1. Receive **SIGTERM**.
2. Initiate 30-second grace window.
3. Within the window: flush in-flight audit records, cancel active tokens, drain queue work.
4. On grace-window expiry or completion: process exits.

The close-window peak scale factor (used for horizontal autoscaling headroom calculation) is configurable, defaulting to **3×**.



Environment variables
=====================



## 10. Environment Variables

This section documents all environment variables consumed by the Financial Report Generation Application's Docker Compose stack, their resolution mechanisms, defaults, and constraints. All secrets are resolved via environment variable interpolation or file-mount; no secret material is stored in committed files.

### Prerequisites

| Item | Requirement |
|---|---|
| Docker Compose CLI | >= **v2.24.0** (required for the `include:` directive) |
| Fallback invocation (older CLI) | `docker compose -f docker-compose.yml -f secrets/compose-secrets.yml -f volumes/docker-volumes.yml up` |

---

### Secrets Resolution Model

The compose secret-resolution manifest (`secrets/compose-secrets.yml`) declares **how** each credential is sourced. It contains **zero secret material**. Secrets are consumed by services via Compose `include:` (>= 2.24) or the multi-file `-f` fallback.

| Secret | Resolution | Constraint |
|---|---|---|
| `DATABASE_URL` | Host environment variable **or** git-ignored `.env` file | **Required** — fail-closed; stack will not start if absent |
| `SECRET_KEY` | Host environment variable **or** git-ignored `.env` file | **Required** — fail-closed |
| `JWT_SIGNING_KEY` | Host environment variable **or** git-ignored `.env` file | **Required** — fail-closed |
| `SMTP_URL` | Host environment variable **or** git-ignored `.env` file | Optional — graceful degradation if omitted |
| `REDIS_URL` | Host environment variable **or** git-ignored `.env` file | **Required** (listed among required secrets in compose manifest) |

#### Secrets Directory

| Variable / Path | Value | Notes |
|---|---|---|
| `SECRETS_DIR` | `./secrets/local` (default) | In **production** the directory **must** be mode `0700`, owned by a non-root user. The directory is **never** baked into production images. |
| `secrets/local/` | — | Git-ignored; **never committed** to the repository. |
| `.env.example` | — | Template file checked in as the canonical shape reference. |
| `.env` | — | Git-ignored; loaded via `env_file` on service definitions (see below). |

---

### Application Environment Variables

The following variables are consumed by the backend, worker, scheduler, and migration services. Services that load these variables declare `env_file: [.env]` in their Compose definitions.

#### Core / Runtime

| Variable | Default | Description |
|---|---|---|
| `APP_ENV` | `production` | Runtime environment selector. |
| `LOG_LEVEL` | `info` | Application log verbosity. |
| `SERVICE_NAME` | `financial-report-backend` | Service identifier used in logging and metrics labels. |
| `IMAGE_TAG` | `local` | Container image tag applied during orchestration. |
| `UVICORN_WORKERS` | `2` | Number of Uvicorn worker processes for the API tier. |
| `WORKER_REPLICAS` | `2` | Number of async generation worker replicas. |

#### Database & Cache

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | *(required secret — no default)* | Connection string for the PostgreSQL transactional data tier. |
| `DATABASE_POOL_SIZE` | `20` | Maximum connection-pool size per backend/worker process. |
| `REDIS_URL` | *(required secret — no default)* | Connection string for the Redis cache / queue / rate-limit tier. |

#### Authentication & Authorization

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | *(required secret — no default)* | Application-level cryptographic secret. |
| `JWT_SIGNING_KEY` | *(required secret — no default)* | Key used to sign/verify JWTs. |
| `JWT_AUDIENCE` | `financial-reports-api` | Expected `aud` claim in incoming JWTs. |

#### Feature / Integration Adapters

| Variable | Default | Description |
|---|---|---|
| `DATA_SOURCE_MODE` | `mock` | Data-source adapter selection (`mock` for local/dev). Production value: [External]. |
| `PDF_ADAPTER` | `mock` | PDF-generation adapter selection (`mock` for local/dev). Production value: [External]. |
| `SMTP_URL` | *(optional — no default)* | Outbound SMTP connection string for email delivery. Omitting gracefully degrades email notifications. |

#### Rate Limiting

| Variable | Default | Description |
|---|---|---|
| `RATE_LIMIT_*` | *(thresholds — see Compose definitions)* | Threshold-prefixed variables controlling API rate limits. Specific threshold keys and values: TBD. |

#### Business / Operational Tuning

| Variable | Default | Description |
|---|---|---|
| `MAX_DATE_RANGE_YEARS` | `5` | Maximum span (in years) allowed in a single report-generation request. |
| `AUDIT_OUTBOX_FLUSH_SECONDS` | `5` | Interval (seconds) between audit-outbox flush cycles. |
| `AUDIT_SYNC_FLUSH_MODE` | `outbox` | Audit write mode. Accepted value documented: `outbox`. Other values: TBD. |
| `ARTIFACT_RETENTION_YEARS` | `7` | Retention period (years) for generated report artifacts. |
| `CLOSE_WINDOW_PEAK_SCALE_FACTOR` | `3` | Scale multiplier applied during close-window peak demand. |

#### Network / Frontend Publishing

| Variable | Default | Description |
|---|---|---|
| `FRONTEND_PUBLISH_HOST` | `127.0.0.1` | Host address on which the frontend SPA is published. |
| `FRONTEND_PUBLISH_PORT` | `3000` | Host port mapped to the frontend SPA. |
| `METRICS_PORT` | `8001` | Port on which Prometheus / metrics endpoints are exposed. |

---

### Service-Level `env_file` Declaration

The following services explicitly declare `env_file: [.env]` in the root `docker-compose.yml`, causing all variables above (including secrets) to be injected at container start:

- **backend** (API tier)
- **worker** (async report-generation workers)
- **scheduler** (template scheduler)
- **migrate** (schema-migration job)

Services not listed above (e.g., PostgreSQL, Redis) receive their configuration through dedicated mechanism [External].

---

### Volume & Storage Configuration Reference

The volume manifest (`volumes/docker-volumes.yml`) is included via the Compose `include:` directive and declares the full top-level volume topology. It is not consumed as an environment-variable source directly, but its settings interact with the runtime configuration above.

| Volume / Mount | Driver | Size Budget | Mount Options | Purpose |
|---|---|---|---|---|
| `app-logs` (tmpfs) | `tmpfs` (`type=tmpfs`, `device=tmpfs`) | 536 870 912 bytes (512 MiB) | `mode=1777` (world-writable + sticky), `noexec`, `nosuid`, `nodev` | Application log scratch (see spec 8.1 — log pipeline). |
| `export-temp-storage-*` (tmpfs, per-worker bulkhead) | `tmpfs` (`type=tmpfs`, `device=tmpfs`) | 536 870 912 bytes (512 MiB) | `mode=1770`, `noexec`, `nosuid`, `nodev` | Export scratch storage with fault-isolation bulkhead separation (see spec 3.4). |

> **Encryption note:** The `local` volume driver provides **no at-rest encryption**. Volumes carrying sensitive data are expected to rely on host-level or infrastructure-layer encryption. See `com.financial-reports.encryption-required` label below.

#### Compose Volume Labels

Every declared volume carries the following label taxonomy:

| Label | Purpose |
|---|---|
| `com.financial-reports.tier` | Logical tier assignment. |
| `com.financial-reports.backed-up` | Whether the volume is subject to backup policy. |
| `com.financial-reports.retention-years` | Data-retention horizon for the volume. |
| `com.financial-reports.encryption-required` | Flag indicating at-rest encryption expectation (see spec 5.4 — encryption / data residency). |
| `com.financial-reports.cost-track` | Cost-attribution marker. |
| `com.financial-reports.bulkhead` | Fault-isolation bulkhead grouping (see spec 3.4). |
| `com.financial-reports.size-bytes` | Declared size budget in bytes. |

Referenced specs for volume policy: **3.4** (fault isolation), **4.5** (triage workflow), **5.4** (encryption / data residency), **7.3** (worker memory cap), **8.1** (log pipeline).

---

### Logging Configuration

Container-level logging is configured at the service definitions in `docker-compose.yml`:

| Parameter | Value |
|---|---|
| Driver | `json-file` |
| Max size | `50m` (50 MiB per file) |
| Max file count | `5` |

Log data is written to the `app-logs` tmpfs volume (512 MiB budget) at runtime.

---

### Compose Include Files

The root `docker-compose.yml` loads the following modules via the `include:` directive (requires Compose >= 2.24):

| File | Role |
|---|---|
| `volumes/docker-volumes.yml` | Declares the entire top-level volume topology, naming policy, size budgets, and label taxonomy. |
| `secrets/compose-secrets.yml` | Declares secret resolution contracts (env-var vs. file) with zero secret material. |

When using the multi-file `-f` fallback, both files are passed explicitly on the command line (see Prerequisites table above).



Security details
================



## Encryption at Rest

The application delegates AES-256 encryption at rest (per spec 5.4) entirely to the host storage layer. Docker's local volume driver provides **no** built-in volume encryption. The operator **must** verify block-device encryption (LUKS on bare-metal, EBS encryption on AWS, GCP CMEK on GCP) before the first deployment to any environment.

This delegation is a deliberate architectural decision: encryption is a storage-infrastructure concern, not an application-container concern, and is never expressed as a Docker `driver_opts` flag.

| Volume Class | Encryption Mechanism | Data Residency |
|---|---|---|
| Persistent data volumes (PostgreSQL WAL, audit_outbox) | Host block-device encryption (LUKS / cloud KMS) | Host physical location |
| tmpfs volumes (`app-logs`, `export-temp-storage-*`) | None (host-RAM only; data never persists to disk) | Host physical location, determined by jurisdictionally required region |

tmpfs content never leaves the machine. Data residency for all tmpfs is governed by the physical location of the host in the required jurisdictional region.

## Volume Mount Hardening

Scratch and log volumes enforce restrictive POSIX mount options to limit blast radius if a writer process is compromised:

- **`noexec`** – prevents compromised writers from planting and executing ELF binaries on scratch mounts.
- **`nosuid`** – prevents privilege escalation via setuid bits.
- **`nodev`** – prevents device-node creation.

Per-volume access control:

| Volume | Mode | Rationale |
|---|---|---|
| `app-logs` | `1777` (sticky bit) | Multi-service append target; sticky bit prevents cross-service file clobber. |
| `export-temp-storage-*` | `1770` | Single-service mount; no cross-writer. Group-restricted. |
| Frontend tmpfs | `1777` | Restricted tmpfs for SPA static assets. |

## Log Content Security

All log output is PII and financial-data-redacted **at source** (per spec 8.1) before it reaches the `app-logs` tmpfs. The logging pipeline does not rely on downstream sanitization; redaction is the responsibility of the emitting service.

## Secret Management and Resolution

### Zero Credential Material in VCS

No secret value is committed to version control (per section 5.5). The Compose secret-resolution manifest declares **which** credentials the stack consumes and **how** each is resolved (environment variable or file path), but contains **zero** secret material itself.

### Fail-Closed Contract

Mandatory secrets are enforced via Docker Compose interpolation guards (`:?`) at stack instantiation time. If any required value is absent, the stack **fails to start** rather than degrading silently:

```
DATABASE_URL
REDIS_URL
SECRET_KEY
JWT_SIGNING_KEY
POSTGRES_PASSWORD
REDIS_PASSWORD
```

Optional integration credentials (e.g., `OIDC_CLIENT_SECRET` for external IdP) support graceful degradation: the corresponding feature is disabled rather than the stack crashing.

### Secret Ownership and Separation of Duties (spec 5.2)

The following table and diagram define the minimum-privilege mapping between secret owners and consuming services. Secrets are never exported as process-environment blobs to prevent `docker inspect Env` leakage.

| Secret | Owner / Tier | Consuming Service(s) |
|---|---|---|
| `JWT_SIGNING_KEY` | IT Security (highest tier) | API |
| `OIDC_CLIENT_SECRET` | IT Security (external IdP) | API only |
| `DATABASE_URL` | Application Administrator / DBA | API, Worker |
| `database_password` | Application Administrator / DBA | PostgreSQL |
| `SECRET_KEY` | Application Administrator | Backend (app-level signing) |
| `pdf_service_api_key` | TBD | Export workers + API |

This section describes the Separation of Duties mapping between secret owners and the services authorized to consume them.

```mermaid
graph LR
    subgraph Owners
        IT["IT Security"]
        DBA["App Admin / DBA"]
    end

    subgraph Services
        API["API"]
        PG["PostgreSQL"]
        WRK["Export Workers"]
    end

    IT -->|"JWT_SIGNING_KEY"| API
    IT -->|"OIDC_CLIENT_SECRET"| API
    DBA -->|"database_password"| PG
    DBA -->|"DATABASE_URL"| API
    DBA -->|"DATABASE_URL"| WRK
    DBA -->|"SECRET_KEY"| API
    WRK -.->|"pdf_service_api_key"| WRK
    API -.->|"pdf_service_api_key"| API
```

### Runtime Secret Materialization

In production, secret-manager agents write resolved credentials to a restricted directory owned by a **non-root** user, permissions **mode 0700**. No credential literals appear in Compose `environment:` blocks—only `env_file`, interpolation references, or Compose `secrets:` directives are permitted (Invariant B).

## Container Hardening Profile

A shared hardening profile (`x-hardening`) is applied to application-tier containers:

| Directive | Effect |
|---|---|
| `security_opt: no-new-privileges:true` | Blocks setuid/setgid and capability-granting exec. |
| `cap_drop: ALL` | Removes all Linux capabilities; containers run without ambient privilege. |
| `pids_limit: 512` | Prevents fork-bomb / resource-exhaustion DoS from a single container. |

**Applies to:** backend (API), worker, scheduler, frontend.
**Deliberately excluded from:** PostgreSQL and Redis vendor images, which require `chown` on their data directories at startup and cannot operate under a full `cap_drop ALL` without additional vendor-specific configuration.

> **TBD:** Whether the vendor-image exclusion is revisited in a future hardening pass is undocumented.

## Network and Port Isolation

- **Backend API, workers, scheduler** expose **no published host ports**. They are reachable only via the Compose internal network.
- **Frontend** is the **sole** service publishing a port (serving the SPA and reverse-proxying to the API same-origin).
- **Network `attachable: false`** prevents arbitrary `docker run --network=…` attachment; only declared Compose services can join the application network.
- **No named volume is bound to a host path** (Invariant D), eliminating an entire class of host-filesystem escape via volume mounts.

## Authentication and Data-Plane Controls

- **Redis:** `requirepass` authentication is enforced; all client connections must present the `REDIS_PASSWORD` secret.
- **API / Backend:** Inbound authentication relies on `JWT_SIGNING_KEY` validation. OIDC token exchange uses `OIDC_CLIENT_SECRET` at the IdP boundary. *(Detailed auth flow is TBD — no sequence is specified in the available documentation.)*

## Threat Model Boundary and Tamper Evidence

- **Host root is explicitly considered outside the container threat model.** Container-level mitigations assume the host kernel and root namespace are trusted.
- **Tamper evidence** is provided at the application data layer via:
  - Hash-chained `audit_outbox` records (append-only, each row references the previous hash).
  - WAL-verify checksums validated on PostgreSQL failover.

These mechanisms detect post-compromise data manipulation within the threat model's boundary.

## Vendor Image Integrity

Image tags in the Compose file are **mutable** (e.g., `redis:7`, `postgres:16`) for developer ergonomics. For production deployment, the CI pipeline **must** resolve every tag to an immutable `sha256` digest before image pull. This pinning step is defined as **out-of-scope** for the Compose manifest itself and is TBD as a CI-gate enforcement detail.



Frontend (UX/AI)
================



## Frontend (UX/AI)

### Overview

The Financial Report Generation Application's frontend tier is a **single-page application (SPA)** built with **Vite** and served by **nginx** within a Docker container. No UI component library, component tree, or client-side state management is declared or observable within the root Docker Compose stack or its include files (`volumes.yml`, `secrets.yml`, `docker-compose.yml`).

> **Important:** This section documents the *deployment topology and serving configuration* of the frontend. Actual UI components, user-facing screens, interactions, and AI/ML feature integrations are **not defined in any file visible to this documentation scope** and are marked TBD or [External] where applicable.

---

### Container Topology & Build Pipeline

The frontend service is defined in the root `docker-compose.yml` and builds from `./frontend/Dockerfile` using a **multi-stage build**:

1. **Build stage:** Compiles the SPA via Vite, producing static assets (JS, CSS, HTML).
2. **Runtime stage:** A lightweight nginx image into which the compiled `dist/` output is **baked** (copied at build time, not mounted at runtime).

The frontend-dist volume is **deliberately not declared**. Mounting a volume over the document root would shadow the baked assets and is explicitly prohibited by design.

---

### Request Routing (Client-Side Flow)

The following diagram shows the observable request-routing topology for the frontend container as configured in the Compose stack:

```mermaid
flowchart LR
    Client[Browser Client] -->|HTTP| Proxy[nginx :8080]
    Proxy -->|Static asset request| SPA[Serve baked dist/ from document root]
    Proxy -->|"Path: /api/*"| API[backend:8000]
    API -->|Response| Proxy
    Proxy -->|Response| Client
```

- **All user traffic** enters through the nginx reverse proxy.
- **Static asset requests** (HTML, JS, CSS, images) are served directly from the baked `dist/` directory.
- **API requests** matching the path prefix `/api` are reverse-proxied to the backend service at `BACKEND_UPSTREAM=backend:8000`.

---

### Network & Port Configuration

| Property | Value | Source |
|----------|-------|--------|
| Internal container port | `8080` | `docker-compose.yml` (frontend service) |
| Host publication | `FRONTEND_PUBLISH_HOST:FRONTEND_PUBLISH_PORT` → `8080` | Environment-variable interpolation at Compose parse time |
| Backend upstream (via `/api`) | `backend:8000` | `BACKEND_UPSTREAM` env var / Compose service DNS |

The application's **single public entrypoint** for users is the published frontend port. There is no separate externally exposed API port in this topology; the backend is reached exclusively through the nginx reverse proxy on the frontend container, enforcing same-origin policy for the SPA.

---

### Runtime Writability & Filesystem Constraints

The frontend container's security posture enforces a **read-only filesystem** with one exception:

| Path | Type | Purpose |
|------|------|---------|
| `/` (root) | Read-only | Baked nginx config + static assets; immutable at runtime |
| `/tmp` | **tmpfs** mount | nginx cache, PID file, and transient runtime data |

No named Docker volume is mounted into the frontend container. The absence of a writable document-root volume ensures asset integrity and prevents configuration drift.

---

### Healthcheck

No dedicated `/healthz` (or similar) route is assumed to exist on the frontend container. The Compose-defined healthcheck targets the **root path (`/`)**, which serves the SPA's `index.html`. A successful HTTP `200` response from `/` constitutes a healthy state.

| Healthcheck Target | Method | Expected Outcome |
|--------------------|--------|------------------|
| `http://localhost:8080/` | GET | HTTP 200 (SPA index page served) |

> **Note:** If a dedicated health endpoint is introduced in the future, the Compose healthcheck definition will require updating.

---

### AI / ML Feature Integration

**TBD.** No AI or ML service container, model-loading volume, inference endpoint configuration, or client-side AI SDK dependency is observable in any file within this documentation's scope. The frontend service definition contains no references to model servers, GPU resource constraints, or streaming inference proxies.

- Client-side AI feature flags, SDK initialization, or API-key injection: **[External]** — not present in the Compose topology.
- Backend-side AI/ML worker services: **[External]** — outside this section's scope.

---

### UI Components & User-Facing Screens

**No frontend/UI components are defined in the files documented here.** The Compose stack orchestrates containers and their networking; it does not declare:

- Page/screen definitions
- Component hierarchies or routing tables (e.g., Vue Router, React Router)
- Form validation schemas
- Data-binding or state-management logic (e.g., Pinia, Redux, Zustand stores)
- Accessibility (a11y) policies or component contracts
- Theme or design-token configuration

These artifacts reside within the `./frontend/` source directory (compiled by Vite into the baked `dist/`) and are outside the observable scope of this Compose-level documentation.

---

### Shutdown & Lifecycle (Frontend Container)

The frontend nginx container participates in the stack's **graceful shutdown** contract:

- On `docker compose down` or orchestrator stop, nginx receives **`SIGTERM`**.
- Compose grace period: **30 seconds** before `SIGKILL`.
- Nginx completes in-flight responses within the grace window; the tmpfs at `/tmp` is discarded on container termination.

No persistent state is lost during shutdown due to the read-only filesystem design.

---

### Configuration Variables (Frontend Service)

| Variable | Resolution | Required? | Role |
|----------|-----------|-----------|------|
| `FRONTEND_PUBLISH_HOST` | Compose env interpolation | Yes (default TBD) | Host interface to bind the published port |
| `FRONTEND_PUBLISH_PORT` | Compose env interpolation | Yes (default TBD) | Host port mapped to container `:8080` |
| `BACKEND_UPSTREAM` | Compose env interpolation / Compose DNS | Yes | nginx reverse-proxy target for `/api/*` |

All secrets consumed by the frontend tier are resolved via the Compose `secrets.yml` manifest (zero secret material in Compose files). No frontend-specific credentials are declared as mandatory secrets in the observed manifest.

