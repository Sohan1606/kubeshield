# Setup and operations

[ZIP extraction, local startup and Git commands for Windows CMD, Bash and PowerShell](TERMINAL.md)

## Default local console

Run `docker compose up -d --build --wait demo` from the root. The only default Compose service is `demo`, at `http://127.0.0.1:8090/`. `GET /readyz` must return `{"ready":true}`. `/healthz` is process liveness; `/metrics` is Prometheus text. The isolated demo builds a React bundle and serves it with FastAPI. It does not run Nginx, a privileged daemon or a production authentication flow. A periodic synthetic event exercises the feed. Stop with `docker compose stop demo`.

Use Linux containers, Compose 2.24+ and a current Docker engine. Ensure room for image layers and builds; on desktop give Docker several GB RAM. The console needs no CDN after build. Keep any demo port local to a trusted workstation. Do not mount sensitive data, set a real `DATABASE_URL` or forward this port to a shared network.

## Native development

The serving code targets Python 3.13. The web build needs Node 22.12+ or 20.19+ and npm. The hashed locks target CPython 3.13 on Linux. Use a virtual environment and a clean shell without unrelated `KS_*`, `DATABASE_URL`, `REDIS_URL` or OTLP settings. From the root in Bash:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
make setup
make dev
```

This builds the UI, then serves the isolated demo at `http://127.0.0.1:8090/`. The native SQLite file is under `.runtime/` and survives restarts. `Ctrl+C` stops it. For hot UI reload, leave the API running, then `npm --prefix dashboard run dev` in a second terminal. Vite proxies the same-origin API and WebSocket. Use Docker Desktop on Windows or run the native path in a WSL Linux filesystem. For background tests, run `make browser` against a running local demo after installing Playwright; that script changes **demo records only**.

## Authenticated Compose lab

This optional path is independent of the demo. It uses a local test issuer, HTTPS Nginx, separate gateway/detector processes, mTLS fixture replay, Redis Streams, TimescaleDB and a dry-run controller. No Kubernetes client or Linux agent is needed. Use a local Linux filesystem with POSIX permissions. On Windows use a WSL home directory rather than an NTFS-mounted project for this lab.

1. Activate the Python environment above. If only using Compose, `python -m pip install -r scripts/requirements.txt` in an isolated 3.13 environment supplies the offline bootstrap helpers.
2. From the project root, generate the lab's throwaway credentials once. **Never commit, paste into chat, or include `.secrets` in a build.** The bootstrap refuses an existing directory. Its mode is 0700. Container-mounted files are readable inside their individual mounts; do not broaden access to the parent directory.

```bash
python scripts/bootstrap.py lab
docker compose --profile lab up -d --build dashboard detection-engine response-controller
docker compose --profile lab ps -a
curl --cacert .secrets/dashboard/ca.crt https://localhost:8443/healthz
```

3. Wait for the migration to exit successfully and the backend to be available. Confirm `/api/v1/session` over HTTPS with the same `--cacert` option. Only trust the lab CA in an isolated test browser profile, not your system trust store. The certificate is for **localhost**, not 127.0.0.1. Do not disable TLS verification. Open `https://localhost:8443/`. Select Overview and paste this short-lived **lab-only** token into the login dialog:

```bash
python scripts/bootstrap.py token
```

The development issuer signs a synthetic verified MFA claim for `oidc:lab-operator`. It is not an identity provider or actual proof of MFA. Never trust this issuer or key in a real deployment. Do not record terminal output. The token expires after eight minutes. The session is held in an HttpOnly cookie, not localStorage.

4. Replay one batch of inert metadata and refresh Threats or Profiles:

```bash
docker compose --profile lab --profile replay run --build --rm simulator
docker compose --profile lab logs --tail 50 detection-engine response-controller
```

`Accepted 37 synthetic records` means enqueue, not a completed response. Look for the `ks-fixtures` namespace and simulated outcomes. Use `make lab-stop` to stop the stack without deleting its volumes. Generating different passwords over an old database does not rotate its roles. Preserve matching credentials, back up data, and use an explicit rotation/migration plan. Do not remove named volumes to troubleshoot. Avoid pasting expanded `docker compose config` because it can include secrets; use `config --quiet`.

## Kubernetes

This is an **operator-managed installation**, not part of the default local run. Start on a disposable, authorized Linux cluster. Helm 3.19, kubectl with Kustomize, Kubernetes 1.28+ APIs, a NetworkPolicy-capable CNI, CoreDNS, storage provisioning and metrics-server are expected. Render and check the chart before applying. API schema checks are not admission, runtime or policy checks.

### Disposable Kind exercise

Install Docker, Kind, Helm, kubectl and the Python development tools. The script only runs after explicit opt-in, uses a temporary kubeconfig and a new cluster, preloads local images, disables the host agent, automatic enforcement and the broker quorum, then verifies profiles and simulated outcomes with a reviewed service account. It does **not** exercise eBPF. Pre-pull and verify third-party images according to your policy.

```bash
make images
KS_RUN_KIND=yes make kind-e2e
```

The script leaves the isolated cluster available for review and prints its name and temporary kubeconfig location. Delete the test cluster only after confirming its name, context and retention needs; remove the protected temporary kubeconfig separately. The default Kind network may not enforce NetworkPolicy. Do not interpret this exercise as a CNI isolation test.

### Observe-only Helm deployment

Use a trusted, scanned registry. The chart defaults to `registry.invalid/kubeshield`; it must not fall back to an unknown public publisher. Build from the root. The example only builds; publishing images requires your separate authenticated release process.

```bash
read -r -p 'Trusted registry/repository prefix (no scheme): ' REGISTRY
export REGISTRY TAG=0.1.0
make images
make manifests
kubectl config current-context
```

For a **fresh disposable test namespace**, first review the current context and authorization. The following commands create a namespace and secrets; skip them if credentials are managed externally. The local bootstrap is not a production key management solution. `kubectl create` intentionally fails on existing objects. Do not pipe its input through `tee`, a CI log or an interactive editor.

```bash
set -o pipefail
kubectl create namespace kubeshield-system
python scripts/bootstrap.py kubernetes | kubectl create -f -
```

For production use your PKI/secret operator to provision the names and keys in [the secret contract](#secret-contract). Supply `imagePullSecrets` when needed. Keep site values outside source control, e.g. `.runtime/site.yaml`. Review `deploy/helm/kubeshield/values.yaml` and amend the following **example**. The origin and CIDRs below are documentation values, not universal cluster defaults:

```yaml
createNamespace: false
origin: https://security.example.invalid
identities:
  system:serviceaccount:kubeshield-system:console-viewer: viewer
  oidc:replace-with-exact-issuer-subject: analyst
jwt:
  issuer: https://issuer.example.invalid
  audience: kubeshield
  publicKeyConfigMap: approved-issuer-key
network:
  apiCIDRs: ["10.96.0.1/32", "192.0.2.10/32"]
  nodes: ["192.0.2.0/24"]
  ingressNamespace: ingress-nginx
  observabilityNamespace: monitoring
agent: {enabled: false}
detection: {fixtures: false, enableModels: false}
response: {enforce: false, admission: false, maxTier: 1}
storage:
  kafka: {enabled: false}
```

The ConfigMap named by `jwt.publicKeyConfigMap` must contain the issuer's **public** RSA key under `public.pem`. Remove the JWT block and OIDC subject for a TokenReview-only test. Use the same namespace in the Helm release, `values.namespace`, identity bindings and certificate SANs. The site example starts without telemetry: no profiles will appear until qualified agents are installed. For fixtures, use the dedicated Kind path instead. Never use demo or lab tokens for the cluster.

```bash
helm template kubeshield deploy/helm/kubeshield --include-crds \
  -n kubeshield-system -f .runtime/site.yaml --set-string registry="$REGISTRY" --set-string tag="$TAG" \
  > .runtime/review.yaml
# After operator review, only in the intended namespace:
helm upgrade --install kubeshield deploy/helm/kubeshield -n kubeshield-system \
  -f .runtime/site.yaml --set-string registry="$REGISTRY" --set-string tag="$TAG" \
  --wait --wait-for-jobs --timeout 15m
kubectl -n kubeshield-system get pods,jobs,svc,pvc,hpa
kubectl -n kubeshield-system get responsepolicies,applicationprofiles,threatrules
```

- Expose `dashboard:8080` through your HTTPS ingress, with WebSocket upgrades, matching `PUBLIC_ORIGIN` and no access to management endpoints from outside the operator network. Do not expose the gateway directly. No ingress, external DNS, certificate manager, default admin, production SSO configuration or external observability service is provisioned.
- Ensure `network.apiCIDRs` includes actual control-plane paths before/after service translation, and `network.nodes` is restricted to your node addresses. Adapt the DNS policy to NodeLocal DNS if used. The host-network agent may bypass pod NetworkPolicy; apply host firewalls. Validate policy with your actual CNI.
- `network.trustedProxyCIDRs` is empty by default. Rate limiting can therefore aggregate traffic at a proxy. Only trust addresses exclusive to an authenticated proxy that **overwrites** the single forwarded IP. Nginx uses its direct peer. Configure and validate real-client handling at the ingress before raising limits.
- Chart defaults: detector 3 with CPU HPA 3–9, gateway and dashboard 2, controller 1 with Lease, agent DaemonSet, one TimescaleDB and Redis PVC each, evidence PVC and optional independent 3-broker KRaft. An operator can disable the unused brokers to save resources. A single database/cache is not HA. For production, review authenticated, encrypted external storage and backups. Helm deployments should use application digests via approved admission or a digest-pinned rendering step.
- Existing CRDs are **not** upgraded automatically by Helm. Plan schema upgrades, rollback compatibility, database snapshots and restore drills separately; changing a chart release cannot undo external actions. Do not install Helm and Kustomize over the same resources.

### Kustomize alternative

`deploy/kustomize/base/platform.yaml` is generated from the default chart and CRDs. Run `make render` after changing the bundled rules, init script or Helm source; `make manifests` checks consistency. Inspect a rendering without applying:

```bash
kubectl kustomize deploy/kustomize/overlays/dev
kubectl kustomize deploy/kustomize/overlays/staging
kubectl kustomize deploy/kustomize/overlays/prod
```

Dev permits fixtures and uses fewer replicas. Staging and prod deliberately contain placeholder origins. All three require site-specific `images:` substitutions, Secrets and policy checks. Apply namespace and CRDs before custom resources; wait for CRD establishment. Do not deploy placeholder renderings unmodified.

### Secret contract

| Secret (default name) | Required entries |
|---|---|
| `kubeshield-runtime` | `DATABASE_URL` for non-owner `ks_runtime` with `postgresql+psycopg://` and `REDIS_URL` (`rediss://` preferred) |
| `kubeshield-database` | owner `DATABASE_URL`, `POSTGRES_PASSWORD`, `KS_RUNTIME_PASSWORD`; initial database `kubeshield`, owner `ks_owner` |
| `kubeshield-cache` | `REDISCLI_AUTH` and `redis.conf` with authentication, persistence and `noeviction` |
| `kubeshield-detector-tls` | `tls.key`, `tls.crt`, `ca.crt`; SAN for `detection-engine` |
| `kubeshield-agent-tls` | same filenames; client certificate CN `kubeshield-agent` |
| `kubeshield-simulator-tls` | test only; CN `kubeshield-simulator`; only generated with `--fixtures` or lab bootstrap |
| `kubeshield-admission-tls` | only for admission; SAN `response-controller.kubeshield-system.svc`; trust the issuing CA through `response.caBundle` |
| optional incident secret | `url` (HTTPS), `token`; separate optional S3 credentials Secret, preferably use workload identity |

The demo uses none of these. Local leaf certificates last 90 days; the signing key is not retained by the bootstrap. Plan rotation with overlapping trust, an explicit rolling restart for components that load keys at startup and a test of both old and new chains. Never reuse the lab CA. Never commit secrets or pass raw credentials in `helm --set` arguments.

## Sensor prerequisites

Use Linux nodes with kernel BTF (`/sys/kernel/btf/vmlinux`), tracefs, supported tracepoints and libbpf. CO-RE ring output is selected on Linux 5.8+, perf output for 5.4–5.7. Kernel configuration and LSMs matter; a version number alone is insufficient. The chart requests host PID/network, read-only BTF, tracefs and cgroup directories, and normally BPF, PERFMON and SYS_RESOURCE. A reviewed node-local seccomp policy can be supplied as `agent.seccompLocalhost`; the default sensor exception is Unconfined. Older kernels can require SYS_ADMIN and extra review. Never silently broaden privileges or disable node security to get telemetry. Non-root capabilities, tracefs read permissions, v1/v2 cgroup visibility and access to descriptor paths vary by distribution/runtime. Measure both CPU and event loss at different `agent.sampleHotEvery` values (default 64) on representative nodes before rollout.

## Operations

Check readiness, migrations, `ks:dead` and pending stream depth, schema version, latest profile projection, and per-workload event freshness. Collect Prometheus metrics and errors before restarting. An agent receipt is **not** a threat or response acknowledgement. See [failure and recovery matrix](VALIDATION.md) and [security controls](../SECURITY.md) before enabling any mutating response. For a rollback, pause the scheduler, reconcile running/uncertain jobs and verify independent state (network permissions, previous replica counts, node scheduling, image block and incident records). Never assume a Helm rollback or alert acknowledgement reverses an action.
