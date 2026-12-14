PROJECTS ?= $(HOME)/Desktop/projects
EXT_PROC ?= $(PROJECTS)/obs_ext_proc
AUTHZ ?= $(PROJECTS)/rhobs-authz-new
GOARCH ?= $(shell go env GOARCH)

# Public images only; do not use the host's Docker credential helpers.
export DOCKER_CONFIG := $(CURDIR)/.docker
export DOCKER_HOST ?= unix:///var/run/docker.sock
COMPOSE = docker compose
TEST_ARGS ?= -v

.PHONY: prepare build up test check compile lint down reset status logs

prepare:
	@mkdir -p .docker generated/bin
	go run ./cmd/setup

build: prepare
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go -C "$(EXT_PROC)" build -o "$(CURDIR)/generated/bin/obs-ext-proc" ./cmd/obs-ext-proc
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go -C "$(AUTHZ)" build -o "$(CURDIR)/generated/bin/rhobs-ext-authz" ./cmd/rhobs-ext-authz
	$(COMPOSE) build

up: build
	$(COMPOSE) up -d
	$(MAKE) check

test: up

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
