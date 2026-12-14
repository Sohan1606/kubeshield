# Contributing and local verification

## Development toolchain

Run from the repository root. Use Linux for the full suite; the demo also runs on desktop Linux containers. You need Python 3.13 in a virtual environment, Node 22.12+ with npm, Go 1.26.12, a C compiler and make, Clang with BPF support, libbpf/ELF/zlib development headers and Linux user headers. On Debian-family build hosts these include `clang`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `linux-libc-dev`, `gcc`, `make`. Helm 3.19, kubectl 1.34 with Kustomize, Docker Compose ≥2.24 and Docker Engine are used by deployment targets. Check compatibility before substituting other versions.

```bash
python3.13 -m venv .venv
source .venv/bin/activate
make setup
make lint
make check-agent
make test-cov
make dashboard
make manifests
```

`make verify` runs the checks and builds above. The agent build/test does not load kernel probes. The adapter tests require non-root `initdb`, `pg_ctl`, `psql` and `redis-server` on PATH (e.g. `export PATH="$(pg_config --bindir):$PATH"` if that is your server installation). They create short-lived private Unix socket servers; no live DSNs or external clusters are used. To exercise both the ordinary PostgreSQL and TimescaleDB paths, make a compatible TimescaleDB extension and loader available to the local test server and run `KS_TEST_TIMESCALE=yes make verify`. No existing cluster, data or service needs to be stopped. Optional offline training smoke needs PyTorch CPU; review any `SKIPPED` output. Coverage includes branches and the training/controller code, excluding generated protobuf stubs. CI requires at least 75% combined coverage and emits `coverage.xml`. Never reduce the threshold to hide a regression.

### UI test

Install `playwright==1.63.0` in your testing environment and run `python -m playwright install chromium` with the required system libraries. Run `make demo` or `make dev` separately, then `make browser`. Optionally `KS_SHOTS=.runtime/shots make browser` saves local screenshots. The test checks the current mode before any mutation and refuses a non-demo server. Do not point it at a shared instance. The console is built with `npm --prefix dashboard run build`; `npm --prefix dashboard run format` formats TS/CSS. Use `ruff format .` and `gofmt` for the other components.

### Contracts and artifacts

- `proto/telemetry.proto` is authoritative. Install `protoc-gen-go@v1.36.10` from `google.golang.org/protobuf/cmd/protoc-gen-go` and `protoc-gen-go-grpc@v1.5.1` from `google.golang.org/grpc/cmd/protoc-gen-go-grpc` with `go install`, add `GOBIN` to PATH, then `make proto`. The generator also fixes the relative Python import. Never edit descriptor bytes.
- `make openapi` writes the offline HTTP schema. Document auth, idempotency, error statuses and socket changes separately in `docs/API.md`.
- Edit the source rules in `rules/`, database entrypoint under `deploy/database/`, and Helm templates under `deploy/helm/`. Run `make render && make manifests`; do not edit the generated Kustomize base directly. Verify `git diff --check` and inspect selectors and permissions in all overlays.
- `make train` writes synthetic artifacts under `.runtime/models`; it does not replace bundled weights. See [model review](RULES.md). A new rule needs an inert positive case, a negative case and a timing/scope test when applicable.
- `make fixtures` prints synthetic metadata only. `make benchmark`, `make benchmark-adapters` and the opt-in `make benchmark-timescale` offer a fixed event rate. Read throughput **and** backlog/lag. `make images` uses local `kubeshield/<component>:0.1.0` tags by default. `KS_RUN_KIND=yes make kind-e2e` creates a disposable cluster and needs explicit authorization. See [setup](SETUP.md).

### Dependencies, repository and release

Request review before changing dependencies, token semantics, target selection or schema. Preserve version pins, review hashes and upstream license changes. Recreate the Python locks independently with a reviewed `uv` installation on Python 3.13 Linux. Different runtimes can resolve different transitive versions.

```bash
for f in requirements-dev.txt detection-engine/requirements.txt response-controller/requirements.txt attack-simulator/requirements.txt; do
  uv pip compile --python-version 3.13 --generate-hashes --no-emit-index-url --no-emit-trusted-host --no-header "$f" -o "${f%.txt}.lock"
done
```

Install Gitleaks 8.30.1, `pip-audit==2.10.1` and `govulncheck` (`golang.org/x/vuln/cmd/govulncheck@v1.11.0`) from authenticated distribution channels. `make hooks` writes this checkout's `core.hooksPath`; use it on a fresh repository, not over an existing team's hooks. `make audit` scans four separate Python lock files, the npm lock and Go modules. Also use `govulncheck -mode=binary agent/build/agent` after building. Review all findings; a clean advisory lookup is not a penetration test.

The three pinned workflows are:

- `ci.yml`: build and test Go/BPF, Python, the UI and deployment configuration; run a Docker-based Chromium demo test. Upload the source archive and coverage results on trusted runners.
- `security-scan.yml`: check Git history, locked dependencies, files and first-party images. Fixable HIGH/CRITICAL vulnerability findings block; the Trivy infrastructure report is advisory so the sensor exceptions must be reviewed explicitly. External runtime images and infrastructure need their own current scans.
- `release.yml`: a `vX.Y.Z` tag reruns verification and security jobs, then uses the `release` environment to publish images and an OCI Helm chart under `ghcr.io/<owner>/<repository>`. Configure a required reviewer on that environment and protect tags first. Default publishing is for the runner's platform, not a multi-architecture guarantee. Publication rebuilds; attest and re-scan the exact release digests before trusting them. No workflow installs a production cluster.

Use a small branch, a concrete acceptance test, a safety impact assessment and a rollback plan for each change. In the PR distinguish measured results from unverified assumptions. Never include real payloads, evidence, cluster credentials or customer details. `make package` makes `artifacts/kubeshield-ai.zip` from an allowlisted, source-only tree. Review the archive before sharing it.
