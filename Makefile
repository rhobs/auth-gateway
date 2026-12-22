.PHONY: test lint e2e update-golden test-runtime tools
.PHONY: sandbox-up sandbox-down sandbox-check sandbox-test sandbox-compile sandbox-status sandbox-logs sandbox-reset sandbox-prepare sandbox-build
.DEFAULT_GOAL := test

test:
	go test ./...

lint:
	@unformatted=$$(gofmt -l pkg e2e); \
	if [ -n "$$unformatted" ]; then printf '%s\n' "$$unformatted"; exit 1; fi
	sh scripts/check-markdown-links.sh
	go tool -modfile=tools/go.mod golangci-lint run
	$(MAKE) -C e2e/sandox lint

tools:
	go tool ginkgo version
	go tool -modfile=tools/go.mod golangci-lint version
	$(MAKE) -C e2e cmctl kind-tool

test-runtime:
	go test -tags=envoyruntime ./pkg/gateway -run 'TestPinnedImagesValidateGoldenFiles|TestEnvoyReloadsFileBasedResources|TestEnvoyReloadsClientCAForNewConnections|TestEnvoyAdmissionControlIsolatesAPIs|TestEnvoyAPIKeyAttributeLayouts|TestEnvoyForwardsFixedAPIAttributes|TestEnvoyForwardsFixedAuthenticatorAttributes|TestEnvoyExternalAuthorizationBridgeUsesRouteContext|TestEnvoyExternalProcessing|TestEnvoyOIDC' -count=1

update-golden:
	go test ./pkg/gateway -update

e2e:
	$(MAKE) -C e2e test

# Make treats "tenancy" as a second goal. Only accept it after sandbox-up.
ifeq ($(MAKECMDGOALS),sandbox-up tenancy)
.PHONY: tenancy
tenancy: sandbox-up ;
sandbox-up:
	$(MAKE) -C e2e/sandox tenancy
else
sandbox-up:
	$(MAKE) -C e2e/sandox up
endif

sandbox-down sandbox-check sandbox-test sandbox-compile sandbox-status sandbox-logs sandbox-reset sandbox-prepare sandbox-build:
	$(MAKE) -C e2e/sandox $(@:sandbox-%=%)
