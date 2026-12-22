PROJECTS ?= $(abspath $(CURDIR)/../../..)
EXT_PROC ?= $(PROJECTS)/obs-transform
AUTHZ ?= $(PROJECTS)/cel-authz
SANDBOX_ARCH ?= $(shell docker version --format '{{.Server.Arch}}')

# Public images only; do not use the host's Docker credential helpers.
ifndef DOCKER_HOST
export DOCKER_HOST := $(shell docker context inspect --format '{{.Endpoints.docker.Host}}')
endif
export DOCKER_CONFIG := $(CURDIR)/.docker
COMPOSE = docker compose
TEST_ARGS ?= -v

.PHONY: prepare build up test tenancy check compile lint down reset status logs

prepare:
	@mkdir -p .docker generated/bin
	@if [ -d "$(HOME)/.docker/cli-plugins" ] && [ ! -e .docker/cli-plugins ]; then ln -s "$(HOME)/.docker/cli-plugins" .docker/cli-plugins; fi
	go run ./cmd/setup

build: prepare
	CGO_ENABLED=0 GOOS=linux GOARCH=$(SANDBOX_ARCH) go -C "$(EXT_PROC)" build -o "$(CURDIR)/generated/bin/obs-transform" ./cmd/obs-transform
	CGO_ENABLED=0 GOOS=linux GOARCH=$(SANDBOX_ARCH) go -C "$(AUTHZ)" build -o "$(CURDIR)/generated/bin/cel-authz" ./cmd/cel-authz
	$(COMPOSE) build

up: build
	$(COMPOSE) up -d --force-recreate
	$(MAKE) check

test: up

tenancy: build
	$(COMPOSE) up -d --force-recreate oauth2 authz ext-proc gateway-ui alertmanager
	SANDBOX_TENANCY=1 go -C conformance test -tags=conformance -count=1 -timeout=5m $(TEST_ARGS) -run '^TestAlertmanagerTenancy' .

check:
	go -C conformance test -tags=conformance -count=1 -timeout=5m $(TEST_ARGS) ./...

compile:
	@mkdir -p generated
	go -C conformance test -tags=conformance -c -o ../generated/conformance.test .

lint:
	cd conformance && go tool -modfile=../../../tools/go.mod golangci-lint run --config=../../../.golangci.yml

down:
	$(COMPOSE) down --remove-orphans

reset:
	$(COMPOSE) down --volumes --remove-orphans

status:
	$(COMPOSE) ps

# Provider request logs can contain authentication material. Inspect only
# the other services by default.
logs:
	$(COMPOSE) logs --tail=50 gateway-api gateway-ui authz ext-proc otel-collector-api otel-collector-ui
