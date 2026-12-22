APP_PATH     := $(shell dirname $(realpath $(lastword $(MAKEFILE_LIST))))
SCRIPTS_PATH := $(APP_PATH)/scripts
BIN_DIR      := $(APP_PATH)/bin
GO_FLAGS     := $(shell go env GOFLAGS)
CONF         ?= configs/config.yaml
LINT_VERSION ?= v2.16.0
LINT_BIN      := $(BIN_DIR)/tools/golangci-lint/$(LINT_VERSION)/golangci-lint

.PHONY: all build release docker-build contract-check monitoring-check run fmt lint test cluster-test scale-test soak-test slo-test rc-canary rc-soak rc-dr rc-test docker-dr-test dr-test console-test test-coverage wire mocks dao templ buf buf-lint openapi api-check migrate-up migrate-down migrate-version migrate-create tidy check docker-up docker-down clean

all: build test

build:
	@sh scripts/build.sh build

release: contract-check
	@sh scripts/build.sh release

docker-build: release
	@sh scripts/image.sh oci

contract-check:
	@sh scripts/contract.sh | diff -u api/contract.sha256 -

PROMTOOL ?= docker run --rm --network none -v "$(SCRIPTS_PATH)/monitoring:/rules:ro" -w /rules --entrypoint /bin/promtool prom/prometheus:v3.7.3@sha256:49214755b6153f90a597adcbff0252cc61069f8ab69ce8411285cd4a560e8038
monitoring-check:
	@cd scripts/monitoring && $(PROMTOOL) check config prometheus.example.yml && $(PROMTOOL) test rules alerts.test.yml

run:
	@go run ./cmd/server -c $(CONF)

fmt:
	@sh $(SCRIPTS_PATH)/fmt.sh

# Install the pinned official release (including its checksum verification) on demand.
$(LINT_BIN):
	@mkdir -p "$(dir $(LINT_BIN))"
	@set -e; installer=$$(mktemp); trap 'rm -f "$$installer"' EXIT; \
		curl -fsSL --retry 3 "https://raw.githubusercontent.com/golangci/golangci-lint/$(LINT_VERSION)/install.sh" -o "$$installer"; \
		sh "$$installer" -b "$(dir $(LINT_BIN))" "$(LINT_VERSION)"
	@test -x "$(LINT_BIN)"

lint: $(LINT_BIN)
	@"$(LINT_BIN)" run -c $(SCRIPTS_PATH)/lint/.golangci.yaml ./...

test:
	@go test -race -v $(GO_FLAGS) -count=1 -shuffle=on ./...

# Only the opt-in browser tests need Node. Reuse NODE_PATH or cache the
# pinned driver alongside the other test tools, without installing a browser.
CONSOLE_TOOLS := $(BIN_DIR)/tools/console
PLAYWRIGHT_VERSION := 1.65.1

# Optional end-to-end checks against the same disposable services as cluster-test.
console-test:
	@node --test web/*.test.mjs
	@set -e; export NODE_PATH="$${NODE_PATH:+$$NODE_PATH:}$(CONSOLE_TOOLS)/node_modules"; \
	if ! node -e 'require.resolve("playwright-core")' 2>/dev/null; then \
		npm install --prefix "$(CONSOLE_TOOLS)" --no-save --no-package-lock --ignore-scripts --prefer-offline --no-audit --no-fund playwright-core@$(PLAYWRIGHT_VERSION); \
	fi; \
	AUTHZLY_CONSOLE_BROWSER=1 $(MAKE) cluster-test CLUSTER_TEST_FLAGS="-run ^TestConsoleBrowser"

# Disposable loopback-only PostgreSQL, Redis and three production-mode servers.
cluster-test:
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	go build $(CLUSTER_BUILD_FLAGS) -o "$$dir/" ./cmd/server ./cmd/migrate ./cmd/bootstrap-admin; \
	PATH="$$PATH:$(BIN_DIR)/tools/cluster/postgres/bin:$(BIN_DIR)/tools/cluster/redis" \
	AUTHZLY_TEST_BIN="$$dir" go test -tags=integration -count=1 -v -timeout=5m $(CLUSTER_TEST_FLAGS) ./scripts/cluster

# Burst plus optional paced soak. The test only accepts a positive duration or zero.
SOAK ?= 0s
SCALE_INTERVAL ?= 100ms
scale-test:
	AUTHZLY_SCALE_DURATION="$(SOAK)" AUTHZLY_SCALE_INTERVAL="$(SCALE_INTERVAL)" $(MAKE) cluster-test CLUSTER_TEST_FLAGS="-timeout=26h -run ^TestScaleCluster"

# Keep the long-lived database out of locations swept by OS temp cleaners.
SOAK_DIR ?= $(BIN_DIR)/.soak-data
soak-test: SOAK=24h
soak-test: SCALE_INTERVAL=250ms
soak-test: export SCALE_MIN_RPS=48
soak-test: export SCALE_MAX_P99=500ms
soak-test: export SCALE_MAX_RSS_MIB=768
soak-test: export SCALE_MIN_FREE_MIB=4096
soak-test:
	@mkdir -p "$(SOAK_DIR)"
	@TMPDIR="$$(cd "$(SOAK_DIR)" && pwd -P)" $(MAKE) scale-test SOAK="$(SOAK)" SCALE_INTERVAL="$(SCALE_INTERVAL)"

# Two isolated runs. Wall-clock throughput includes checkpoint overhead.
SLO_DURATION ?= 2m
slo-test:
	@mkdir -p "$(SOAK_DIR)"
	@TMPDIR="$$(cd "$(SOAK_DIR)" && pwd -P)" AUTHZLY_SLO_DURATION="$(SLO_DURATION)" $(MAKE) cluster-test CLUSTER_TEST_FLAGS="-timeout=50h -run ^TestProductionSLO"

# Disposable image-only checks. No builds, database URLs or external traffic.
RC_SOURCE ?= oci
RC_STORAGE ?= tmpfs
rc-canary rc-soak rc-dr:
	@python3 -Bu scripts/cluster/rc.py $(@:rc-%=%) --source "$(RC_SOURCE)" --storage "$(RC_STORAGE)"

rc-test:
	@python3 -B -m unittest discover -s scripts/cluster -p 'test_rc*.py'

# Opt-in only. Two disposable Linux hosts, with credentials supplied by SSH.
DR_ARCH ?= $(shell go env GOARCH)
docker-dr-test: export DR_MAX_RECOVERY_MS ?= 15000
dr-test docker-dr-test:
	@set -eu; script=dr.py; if [ "$@" = docker-dr-test ]; then script=docker_dr.py; else : "$${DR_PRIMARY:?set DR_PRIMARY}" "$${DR_STANDBY:?set DR_STANDBY}" "$${DR_PRIMARY_IP:?set DR_PRIMARY_IP}" "$${DR_STANDBY_IP:?set DR_STANDBY_IP}"; fi; \
	dir=$$(mktemp -d); trap 'rm -f "$$dir/server" "$$dir/migrate" "$$dir/bootstrap-admin"; rmdir "$$dir"' EXIT; \
	CGO_ENABLED=0 GOOS=linux GOARCH="$(DR_ARCH)" go build -trimpath -ldflags="-s -w" -o "$$dir/" ./cmd/server ./cmd/migrate ./cmd/bootstrap-admin; \
	python3 -B scripts/cluster/$$script "$$dir"

test-coverage:
	@go test -race $(GO_FLAGS) -count=1 -shuffle=on -coverprofile=coverage.out -covermode=atomic ./...
	@go tool cover -func=coverage.out

wire:
	@go tool wire ./cmd/server

mocks:
	@go generate ./...

dao:
	@go run ./cmd/gen/dao

templ:
	@go generate ./web

buf:
	@cd $(APP_PATH)/api && buf generate

buf-lint:
	@cd $(APP_PATH)/api && buf format --diff --exit-code && buf lint

openapi:
	@mkdir -p $(APP_PATH)/api/gen/openapi
	@go generate ./cmd/gen/oapi/...

api-check: contract-check buf-lint
	@go test -race -count=1 ./internal/bootstrap/ioc -run '^TestOpenAPI'

migrate-up:
	@go run ./cmd/migrate -c $(CONF) up

migrate-down:
	@go run ./cmd/migrate -c $(CONF) down 1

migrate-version:
	@go run ./cmd/migrate -c $(CONF) version

migrate-create:
	@if [ -z "$(NAME)" ]; then echo "usage: make migrate-create NAME=init_schema"; exit 1; fi
	@go run ./cmd/migrate -c $(CONF) create $(NAME)

tidy:
	@go mod tidy

check: tidy fmt api-check lint test

docker-up:
	@docker compose -f $(SCRIPTS_PATH)/docker/docker-compose.yml up -d

docker-down:
	@docker compose -f $(SCRIPTS_PATH)/docker/docker-compose.yml down -v

clean:
	@rm -rf $(BIN_DIR) coverage.out coverage.html
