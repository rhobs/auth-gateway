# Contributing

Use Go 1.26 or later. `make tools` prepares the pinned Ginkgo, lint, Kind,
and cmctl tools through Go's tool cache. Ginkgo is pinned in the application
module, golangci-lint v2.14.0 in [tools/go.mod](tools/go.mod), and Kind and
cmctl in [e2e/tools/go.mod](e2e/tools/go.mod).

`make lint` selects the lint module with `go tool -modfile=tools/go.mod`,
keeping the repository root as the working directory for configuration and
package discovery. Manage lint dependencies in the tooling module and run
`go -C tools mod tidy` after updating them.

## Pull requests

Develop feature and fix changes on a feature branch, then submit them to the
upstream repository through a pull request for review. Do not push directly to
`main`. Feature work is complete when it has passed review and is merged
upstream; local changes are for development and validation.

## Checks

Run checks relevant to the change. Before handoff, run the full e2e suite as
well:

```sh
make test
make lint
go test -tags=e2e,envoyruntime -run '^$' ./...
go test -tags=e2e ./e2e/internal/framework
make test-runtime
make e2e
```

For changes to sandbox scenarios or the integration contract with the local
authorization and processing services, also run:

```sh
make sandbox-compile
make sandbox-test
```

The conformance suite uses the sandbox's real backends and the official
Prometheus and Alertmanager clients. Its separate Go module keeps those
dependencies out of the gateway library. `sandbox-compile` needs no running
services. `sandbox-test` builds and starts Compose, then runs the suite.
See [the sandbox guide](e2e/sandox/README.md) for required local checkouts.

`make test` runs unit tests and golden comparisons. `make lint` checks formatting,
tagged code, linters, and Markdown links. The tagged compile command does not
start a cluster. `make test-runtime` uses Docker to validate checked-in Envoy
goldens and exercise valid Envoy file reloads and per-API admission isolation.
`make e2e` runs the live Kind suite
and needs Docker, Go, and network access. It creates or reuses the
`auth-gateway-e2e` cluster and removes its test namespaces afterward. For
JWT-only iteration, run
`make -C e2e test GINKGO_ARGS='--label-filter=jwt'`; a filtered run does not
replace the full suite before handoff.

To keep local Docker configuration, the generated Kind kubeconfig, build files,
locks, and test binaries under `/tmp`, run:

```sh
e2e_run_dir=$(mktemp -d /tmp/auth-gateway-e2e.XXXXXX)
mkdir "$e2e_run_dir/docker" "$e2e_run_dir/tmp"
DOCKER_CONFIG="$e2e_run_dir/docker" \
DOCKER_HOST=unix:///var/run/docker.sock \
KUBECONFIG="$e2e_run_dir/kubeconfig" \
TMPDIR="$e2e_run_dir/tmp" \
make e2e E2E_STATE_DIR="$e2e_run_dir/state"
```

`E2E_STATE_DIR` defaults to `e2e/.state` when invoked from the repository root.
The Make target supplies the repository root to the compiled suite so fixtures
can be found when the binary runs from a temporary directory. Override
`CLUSTER_NAME` to use a different Kind cluster.

## Test ownership

| Location | Contract |
|----------|----------|
| `pkg/api/duration_test.go` | Duration value encoding. |
| `pkg/gateway/<feature>_test.go` | Loading, validation, and generation for the matching feature file. |
| `pkg/gateway/runtime*_test.go` | Pinned image validation, file reloads, and admission isolation. |
| `e2e/internal/framework/*_test.go` | Reusable Kubernetes test infrastructure. |
| `e2e/*_test.go` | Observable routing, authentication, authorization, processing, TLS, reload, and metrics behavior. |
| `e2e/sandox/conformance/*_test.go` | Authentication, authorization, tenant processing, browser sessions, and tracing against the real Compose services. |

Keep feature implementations and their unit tests in matching files. Keep
shared test support in `test_helpers_test.go` and fixtures in `pkg/gateway/testdata`.

Give each test one contract and an observable result. Use valid baselines,
explicit YAML or fixtures, and independent expected values. For validation,
change one typed field and assert the expected error field or cause. Do not
build YAML through string replacement or use documentation examples as test
baselines.

E2E cases should assert the method, path, headers, and body received by
httpbin. Denied requests must not reach the backend. Keep scenarios isolated
and preserve cleanup and failure diagnostics. Keep Envoy-only behavior such as
timeouts, retries, overload, and flow control out of gateway e2e tests.

## Golden files

Tests compare generated output with checked-in references; they do not update
them. For an intentional output change, run:

```sh
make update-golden
git diff -- pkg/gateway/testdata
make test
git diff --check
```

Review every changed reference. Do not regenerate goldens to hide an unexpected
output change.
