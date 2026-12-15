# TrajectDB v0.3.0 Developer & Operations Makefile
SHELL := /bin/bash
CARGO ?= cargo
BIN := ./target/release/trajectdb

.PHONY: help quickstart dev build build-lib test clippy bench chaos docker helm-lint helm-aws helm-gcp helm-azure helm-local clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build optimized release binary and native library (target/release/trajectdb + libtrajectdb.*)
	$(CARGO) build --locked --release

build-lib: ## Build native C-ABI cdylib & staticlib and verify include/trajectdb.h C99/FFI parity
	$(CARGO) build --locked --release --lib
	python3 scripts/check_native_c_abi.py --link-lib ./target/release

quickstart: build ## Launch 1-command local demo with sample AI data & Web UI (:4318/ui + PGwire :5432)
	$(BIN) quickstart

dev: ## Start local single-node server (HTTP :4318 + PGwire :5432, loopback, no auth)
	$(CARGO) run -- serve --data ./trajectdb_dev --bind 127.0.0.1:4318 --pg-bind 127.0.0.1:5432 --workers 8

clippy: ## Run strict Clippy (-D warnings)
	$(CARGO) clippy --locked --all-targets -- -D warnings

test: ## Run all unit, DST, fuzz, integration & multi-language SDK E2E tests
	$(CARGO) test --locked --all-targets
	$(CARGO) build --locked --release
	python3 sdk/python/test_sdk_e2e.py
	node --experimental-strip-types sdk/typescript/test_sdk_e2e.ts
	cd sdk/go && go test -count=1 -v ./...

bench: build ## Run reproducible embedded + live network benchmarks
	$(BIN) bench --traces 250 --turns 25
	python3 deploy/benchmarks/bench_release.py

chaos: build ## Run live 3-shard file-store + Compactor + Coordinator SIGKILL recovery smoke test
	./deploy/benchmarks/soak_and_chaos.sh

docker: ## Build multi-stage production container image
	docker build -t trajectdb:0.3.0 .

helm-lint: ## Strict lint Helm chart across all cloud overlays
	helm lint deploy/helm/trajectdb --strict
	@for v in deploy/helm/trajectdb/values/*.yaml; do \
		echo "Rendering $$v..."; \
		helm template trajectdb deploy/helm/trajectdb -f "$$v" >/dev/null; \
	done
	@echo "All cloud Helm overlays rendered cleanly!"

helm-aws: ## Preview rendered AWS EKS + S3 + IRSA manifests
	helm template trajectdb deploy/helm/trajectdb -n trajectdb -f deploy/helm/trajectdb/values/values-aws-eks.yaml

helm-gcp: ## Preview rendered GCP GKE + GCS manifests
	helm template trajectdb deploy/helm/trajectdb -n trajectdb -f deploy/helm/trajectdb/values/values-gcp-gke.yaml

helm-azure: ## Preview rendered Azure AKS manifests
	helm template trajectdb deploy/helm/trajectdb -n trajectdb -f deploy/helm/trajectdb/values/values-azure-aks.yaml

helm-local: ## Preview rendered 1-shard local dev K8s manifests
	helm template trajectdb deploy/helm/trajectdb -n trajectdb-dev -f deploy/helm/trajectdb/values/values-local-dev.yaml

clean: ## Remove local dev data directories
	rm -rf ./trajectdb_dev ./trajectdb_quickstart
