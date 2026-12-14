SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help
ROOT := $(CURDIR)
export PYTHONPATH := $(ROOT)/detection-engine:$(ROOT)/response-controller/app:$(ROOT):$(ROOT)/attack-simulator
export OMP_NUM_THREADS := 1
export OPENBLAS_NUM_THREADS := 1
COMPOSE ?= docker compose
REGISTRY ?= kubeshield
TAG ?= 0.1.0
export REGISTRY TAG
export KS_DEMO_PORT ?= 8090
CHART := deploy/helm/kubeshield
EPS ?= 10000
SECONDS_RUN ?= 3

.PHONY: help setup demo demo-stop dev lab-init lab replay lab-stop token agent check-agent dashboard lint test test-cov browser benchmark benchmark-adapters benchmark-timescale fixtures train helm-check render manifests verify images kind-e2e proto audit hooks package chart
help:
	@printf '%s\n' 'make demo | demo-stop    Docker: isolated local console' 'make setup               Python 3.13 venv + Node dependencies' 'make dev                 Built dashboard and local demo, no Docker' 'make lab-init | lab      Credentials once, then the optional local stack' 'make verify              Lint, tests, Go/CO-RE, dashboard, manifests' 'make test-cov | browser  Python coverage / local demo interaction test' 'make benchmark           Validation and SQLite ingest baselines' 'make benchmark-adapters  Private mTLS + Redis + PostgreSQL load test' 'make benchmark-timescale As above with TimescaleDB, fsync and Redis AOF' 'make images | kind-e2e   Local images / opt-in Kind test' 'make package | chart     Source archive / versioned Helm chart'
setup:
	@test -n "$${VIRTUAL_ENV:-}" || { echo 'Activate a private Python 3.13 virtual environment first.'; exit 2; }
	python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.lock
	npm --prefix dashboard ci --ignore-scripts --no-audit --no-fund
demo:
	$(COMPOSE) up -d --build --wait demo
	@echo "http://127.0.0.1:$(KS_DEMO_PORT)/"
demo-stop:
	$(COMPOSE) stop demo
dev: dashboard
	mkdir -p .runtime
	KS_MODE=demo KS_ENFORCE=false DATABASE_URL=sqlite:///.runtime/demo.db python -m uvicorn app.main:create --factory --host 127.0.0.1 --port $(KS_DEMO_PORT) --no-proxy-headers --no-access-log --ws-max-size 8192 --limit-concurrency 120
lab-init:
	python scripts/bootstrap.py lab
lab:
	@test -f .secrets/runtime.env || { echo 'Run make lab-init once before starting the lab.'; exit 2; }
	$(COMPOSE) --profile lab up -d --build dashboard detection-engine response-controller
replay:
	$(COMPOSE) --profile lab --profile replay run --build --rm simulator
lab-stop:
	$(COMPOSE) --profile lab stop dashboard api-gateway detection-engine response-controller redis timescaledb
token:
	@python scripts/bootstrap.py token
agent:
	$(MAKE) -C agent all
check-agent:
	cd agent && go mod verify && test -z "$$(gofmt -l cmd pkg)"
	$(MAKE) -C agent check all
dashboard:
	npm --prefix dashboard run build
lint:
	ruff check --no-cache .
	ruff format --check .
	npm --prefix dashboard run lint
	@for f in scripts/*.sh tests/*.sh; do bash -n "$$f"; done
	sh -n deploy/database/10-runtime.sh
test:
	python -m pytest -q --tb=short
test-cov:
	python -m pytest -q --tb=short --cov --cov-report=term --cov-report=xml:coverage.xml --cov-fail-under=75
browser:
	python tests/browser.py
benchmark:
	python tests/load.py --eps $(EPS) --seconds $(SECONDS_RUN) --mixed
	python tests/load.py --eps $(EPS) --seconds $(SECONDS_RUN) --mixed --pipeline
benchmark-adapters:
	python tests/load_adapters.py --eps $(EPS) --seconds $(SECONDS_RUN)
benchmark-timescale:
	python tests/load_adapters.py --eps $(EPS) --seconds $(SECONDS_RUN) --timescale
fixtures:
	@python attack-simulator/replay.py
train:
	mkdir -p .runtime/models
	python -m app.training.train --out .runtime/models
	python -m app.training.train_isolation_forest --out .runtime/models/reference.npz
helm-check:
	helm lint --strict $(CHART)
render:
	cp rules/*.yaml $(CHART)/files/rules/
	cp deploy/database/10-runtime.sh $(CHART)/files/10-runtime.sh
	@f=$$(mktemp); trap 'rm -f "$$f"' EXIT; helm template kubeshield $(CHART) --include-crds | sed 's/[[:blank:]]*$$//' >"$$f"; cp "$$f" deploy/kustomize/base/platform.yaml
manifests:
	python scripts/validate_manifests.py
	$(COMPOSE) config --quiet
	$(COMPOSE) --profile lab --profile replay config --quiet
verify: lint test-cov check-agent dashboard manifests
images:
	for service in agent engine controller dashboard simulator; do bash scripts/build-image.sh "$$service"; done
kind-e2e:
	bash tests/kind-e2e.sh
proto:
	bash scripts/generate-wire.sh
audit:
	bash scripts/audit-locks.sh
	npm --prefix dashboard audit --audit-level=high
	cd agent/cmd/agent && govulncheck -scan=module
hooks:
	@command -v gitleaks >/dev/null
	git config --local core.hooksPath .githooks
package:
	python scripts/package.py
chart: helm-check
	mkdir -p artifacts
	helm package $(CHART) --destination artifacts
.PHONY: openapi
openapi:
	python scripts/export_openapi.py
