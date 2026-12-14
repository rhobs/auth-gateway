.PHONY: check-tools kind-tool setup cmctl e2e-compile test

CLUSTER_NAME ?= auth-gateway-e2e
KIND_NODE_IMAGE ?= kindest/node:v1.34.0@sha256:7416a61b42b1662ca6ca89f02028ac133a309a2a30ba309614e8ec94d976dc5a
ENVOY_IMAGE ?= envoyproxy/envoy:v1.39.1
OTEL_COLLECTOR_IMAGE ?= otel/opentelemetry-collector-contrib:0.135.0
HTTPBIN_IMAGE ?= ghcr.io/mccutchen/go-httpbin:2.25.0
CERT_MANAGER_VERSION ?= v1.18.2
CERT_MANAGER_CONTROLLER_IMAGE ?= quay.io/jetstack/cert-manager-controller:$(CERT_MANAGER_VERSION)
CERT_MANAGER_CAINJECTOR_IMAGE ?= quay.io/jetstack/cert-manager-cainjector:$(CERT_MANAGER_VERSION)
CERT_MANAGER_WEBHOOK_IMAGE ?= quay.io/jetstack/cert-manager-webhook:$(CERT_MANAGER_VERSION)
CERT_MANAGER_MANIFEST ?= https://github.com/cert-manager/cert-manager/releases/download/$(CERT_MANAGER_VERSION)/cert-manager.yaml
CMCTL_BIN ?= $(CURDIR)/tools/cmctl
KIND_TOOL := go -C tools tool kind
CERT_MANAGER_MANIFEST_ARG = $(if $(filter http://% https://%,$(CERT_MANAGER_MANIFEST)),$(CERT_MANAGER_MANIFEST),$(abspath $(CERT_MANAGER_MANIFEST)))
GINKGO_ARGS ?=
GINKGO_PROCS ?= 2
E2E_STATE_DIR ?= .state
E2E_RUN_ID ?= r$(shell od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
E2E_RUN_ID := $(E2E_RUN_ID)

E2E_STATE_ROOT := $(abspath $(E2E_STATE_DIR))
E2E_TEST_BIN := $(E2E_STATE_ROOT)/bin/$(E2E_RUN_ID)/auth-gateway.test

check-tools:
	@set -eu; \
	for tool in docker go; do \
		command -v "$$tool" >/dev/null || { echo "$$tool is required" >&2; exit 1; }; \
	done
	@docker info >/dev/null

kind-tool:
	$(KIND_TOOL) version >/dev/null

setup: check-tools kind-tool
	@set -eu; \
	mkdir -p '$(E2E_STATE_ROOT)'; \
	lock='$(E2E_STATE_ROOT)/cluster-$(CLUSTER_NAME).lock'; \
	until mkdir "$$lock" 2>/dev/null; do sleep 1; done; \
	trap 'rmdir "$$lock"' EXIT; \
	clusters=$$($(KIND_TOOL) get clusters); \
	if printf '%s\n' "$$clusters" | grep -qx '$(CLUSTER_NAME)'; then \
		$(KIND_TOOL) export kubeconfig --name '$(CLUSTER_NAME)'; \
	else \
		$(KIND_TOOL) create cluster --name '$(CLUSTER_NAME)' --image '$(KIND_NODE_IMAGE)' --wait 180s; \
		$(KIND_TOOL) export kubeconfig --name '$(CLUSTER_NAME)'; \
	fi
	docker pull '$(ENVOY_IMAGE)'
	docker pull '$(HTTPBIN_IMAGE)'
	docker pull '$(OTEL_COLLECTOR_IMAGE)'
	docker pull '$(CERT_MANAGER_CONTROLLER_IMAGE)'
	docker pull '$(CERT_MANAGER_CAINJECTOR_IMAGE)'
	docker pull '$(CERT_MANAGER_WEBHOOK_IMAGE)'
	@set -eu; \
	lock='$(E2E_STATE_ROOT)/cluster-$(CLUSTER_NAME).lock'; \
	until mkdir "$$lock" 2>/dev/null; do sleep 1; done; \
	trap 'rmdir "$$lock"' EXIT; \
	$(KIND_TOOL) load docker-image --name '$(CLUSTER_NAME)' '$(ENVOY_IMAGE)' '$(HTTPBIN_IMAGE)' '$(OTEL_COLLECTOR_IMAGE)' '$(CERT_MANAGER_CONTROLLER_IMAGE)' '$(CERT_MANAGER_CAINJECTOR_IMAGE)' '$(CERT_MANAGER_WEBHOOK_IMAGE)'

cmctl:
	go -C tools tool cmctl --help >/dev/null

test: cmctl setup
	go -C .. test -tags=e2e ./e2e/internal/framework
	@mkdir -p "$(dir $(E2E_TEST_BIN))"
	go -C .. test -tags=e2e -c -o "$(E2E_TEST_BIN)" ./e2e
	@set -eu; \
	trap 'rm -rf "$(dir $(E2E_TEST_BIN))"' EXIT; \
	env \
		AUTH_GATEWAY_E2E_ROOT='$(abspath ..)' \
		AUTH_GATEWAY_E2E_CONTEXT='kind-$(CLUSTER_NAME)' \
		AUTH_GATEWAY_E2E_RUN_ID='$(E2E_RUN_ID)' \
		AUTH_GATEWAY_E2E_CMCTL='$(abspath $(CMCTL_BIN))' \
		AUTH_GATEWAY_E2E_CERT_MANAGER_MANIFEST='$(CERT_MANAGER_MANIFEST_ARG)' \
		go -C .. tool ginkgo --procs='$(GINKGO_PROCS)' --timeout=30m --no-color \
		$(GINKGO_ARGS) '$(E2E_TEST_BIN)'

e2e-compile:
	@mkdir -p "$(dir $(E2E_TEST_BIN))"
	go -C .. test -tags=e2e -c -o "$(E2E_TEST_BIN)" ./e2e
