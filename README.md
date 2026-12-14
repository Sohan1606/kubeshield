# KubeShield AI

**Kubernetes runtime detection with a response impact preview.** Investigate unexpected process, file and network activity in a pod, see the supporting evidence, then compare the potential disruption of four response plans before requesting a change. Try the training console without a cluster, login or real telemetry.

[Run and push: CMD, Bash & PowerShell](docs/TERMINAL.md) · [Setup and operations](docs/SETUP.md) · [Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Rules](docs/RULES.md) · [Validation](docs/VALIDATION.md) · [Security](SECURITY.md)

![Cluster overview with a synthetic threat feed, node density, and workload health](docs/images/overview.webp)

## Start locally

From the extracted project directory, with Docker running in **Linux containers** mode and Compose v2.24 or newer:

```sh
docker compose up -d --build --wait demo
```

Open **[127.0.0.1:8090](http://127.0.0.1:8090/)**. Scroll the mountain scene in either direction, or click **Overview** at the bottom to enter the console. [Go directly to the console](http://127.0.0.1:8090/#/overview). Choose **Threats** to inspect the event chain, **Matrix** to see detection gaps, **Profiles** for learned behavior, **Reports** for PDF/CSV, or **Rules** to try the rule editor. Click the mountain icon to go back.

```sh
docker compose ps demo
docker compose logs --tail 60 demo
docker compose stop demo
```

**Demo is intentionally unauthenticated.** It uses synthetic data, an isolated SQLite store and simulated responses. Its host port is bound to loopback. Never put it behind a public proxy. No Docker socket, kubeconfig, real logs, live credentials, kernel access or internet assets are needed at runtime. Temporary state resets when the container's tmpfs is discarded. For a local build without Docker, see [native setup](docs/SETUP.md#native-development).

Use the **same project directory** for development, running the console, tests and Git. `demo` is a local mode of this codebase, not a second application. Compose publishes only the loopback port `8090`; inside the container the service listens on `8080`.

### Would isolating one pod take a service offline?

Open **Overview → any threat → Impact**. Select **Quarantine** in the read-only comparison. The sample inventory shows five pods for the workload on five different nodes. Four *other* workloads share the selected node. These are different scopes: scaling a Deployment to zero can stop all its replicas, whereas cordoning a node changes future scheduling without evicting its existing pods.

![Read-only impact preview comparing workload and scheduling scope](docs/images/impact.webp)

Switch between **Alert**, **Restrict**, **Quarantine** and **Terminate**. The comparison sends no change request. It flags stale or conflicting identities and distinguishes recent observations from live Kubernetes state. An unknown estimate is not reported as zero risk. The [impact API](docs/API.md#read-only-response-impact) requires only viewer access; [actual responses](docs/ARCHITECTURE.md#response-semantics) follow separate authorization, policy and identity checks.

## How it works

```mermaid
flowchart LR
    subgraph Node[Linux node]
      B[CO-RE probes] --> R[Ring or perf buffer] --> A[Go agent]
      K[Pod inventory + cgroups] --> A
    end
    A -->|mTLS · protobuf + JSON| D[Detector receiver]
    F[Inert fixtures · opt-in] -.->|separate identity| D
    D --> Q[(Redis Streams)]
    Q --> W[Detection workers]
    P[ConfigMap + ThreatRule + API rules] --> W
    W --> M[Profiles · models · rule correlations · ATT&CK]
    M -->|one transaction| DB[(PostgreSQL + TimescaleDB)]
    W --> CP[ApplicationProfile CRs]
    DB -->|response jobs| C[Response controller + Lease]
    RP[ResponsePolicy + deployment limits] --> C
    C -->|record outcome| DB
    C -.->|gated| E[Evidence PV + optional S3]
    C -.->|explicit opt-in| K8[Kubernetes API + image admission]
    UI[React + Nginx] <-->|REST + WebSocket| G[API gateway]
    G <--> DB
    G <--> S[(Redis sessions · limits · cache)]
```

| Component | Implementation |
|---|---|
| [Agent](agent/) | Go + C/libbpf, two CO-RE objects, bounded batches, mTLS, node-local inventory. No full command lines or file bodies in event JSON. |
| [Detection engine](detection-engine/app/) | Thirty-minute revision baselines, process/IO/flow drift, robust rule parsing, temporal correlations, Isolation Forest, one-class SVM, resource statistics. Optional LSTM, VAE and graph model with offline training. |
| [ATT&CK](detection-engine/app/mitre/) | 56 catalogued techniques, including 48 native Container techniques in the imported snapshot. Coverage is a much smaller subset. Gaps stay visible. |
| [Controller](response-controller/) | Four response tiers, cooldown, decay, server-side approval gates, Kubernetes Lease, durable claims and evidence checkpoints. Disruptive actions are **off by default**. |
| [Gateway](detection-engine/app/api/) | FastAPI, short-lived JWTs and Kubernetes TokenReview, server-side role checks, HttpOnly cookies, validation, throttling and idempotent mutations. Separate deployment of the engine image. |
| [Console](dashboard/) | React 19, strict TypeScript, Material UI 6, TanStack Query/Table, D3 and Recharts. Light/dark themes, six views, live invalidations and reduced motion. |
| [Shared services](kscore/) | Redis Streams transport; SQL receipts, telemetry, profile and outbox transactions; Prometheus and OTLP trace propagation. Redis and PostgreSQL are mandatory outside the demo. |
| [Deployment](deploy/) | Compose, Helm, three CRDs, Kustomize dev/staging/prod, resource limits, RBAC, NetworkPolicies and persistent storage. The optional three-broker Kafka quorum is separate and **not connected** to ingestion. |
| [Fixtures and tests](attack-simulator/) | Fourteen metadata-only scenarios. The simulator never performs the represented activity. Includes [pipeline, browser, load and Kind tests](tests/). |

## Choose the right environment

- **Demo:** one local container with seeded data; no login or cluster traffic. Safe place to try bulk actions and rule changes.
- **Lab:** optional local HTTPS console, test identity, detector, Redis Streams, TimescaleDB and controller. Synthetic replay only. Run `make lab-init` once, then `make lab` and `make replay` after installing the Python prerequisites. [Lab instructions](docs/SETUP.md#authenticated-compose-lab).
- **Cluster:** build your own images and select a trusted registry. The chart intentionally uses a `.invalid` registry until configured. Start in observe-only mode; review storage, networking, identity, host capabilities and evidence handling. [Cluster guide](docs/SETUP.md#kubernetes).

## Verification and limits

```sh
make help
make verify              # Python, Go/CO-RE, TypeScript, Helm, Kustomize and Compose config
make benchmark           # synthetic validation and SQLite learning/commit
make benchmark-adapters  # local mTLS + Redis + PostgreSQL, no target argument
make benchmark-timescale # local TimescaleDB extension + Redis AOF + PostgreSQL fsync
make package             # artifacts/kubeshield-ai.zip and its SHA-256
```

These developer targets require the [listed toolchains](docs/CONTRIBUTING.md). See the [measured results and failure matrix](docs/VALIDATION.md). The extended local run passed **91 Python tests** (84.66% combined coverage), **six Go tests** and the Chromium console checks. **The latest one-worker TimescaleDB test committed 30,000 records at 4,254 events/s, below the 10,000 events/s target.** The sensor CPU objective (<1%), kernel attach, container images for this revision, Kind and live enforcement still require qualification. Start in observe-only mode. This is not a production certification or a guarantee against compromise.

## Project notes

[Architecture and delivery guarantees](docs/ARCHITECTURE.md) · [Data model](docs/DATABASE.md) · [Detection and training](docs/RULES.md) · [API contract](docs/openapi.json) · [Dashboard design](docs/DESIGN.md) · [Operational risks](SECURITY.md) · [Contributing](docs/CONTRIBUTING.md)

First-party source: [Apache 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party terms](docs/THIRD_PARTY.md) for ATT&CK, fonts, original scene provenance and dependency obligations.
