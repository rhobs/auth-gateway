# Auth Gateway

Auth Gateway is an API for configuring Envoy Proxy as an authentication and
authorization proxy, primarily for observability workloads. It also suits other
APIs with simple access patterns, such as reading or writing a resource.

It uses attribute-based access control (ABAC), deriving attributes throughout
the request lifecycle for authorization, upstream headers, and further processing.

The API is provided as a Go library that loads YAML and generates Envoy files
or Kubernetes resources. It does not run Envoy or a controller.

## Table of contents

- [Gateway behavior](#gateway-behavior)
- [Requirements](#requirements)
- [Generate configuration](#generate-configuration)
- [Local sandbox](#local-sandbox)
- [Development and contributions](#development-and-contributions)
- [License](#license)

## Gateway behavior

The gateway matches a request to a server by hostname, then to an API route by
method and path. The server's API binding defines who can use it. Protected
requests must pass authentication and authorization before reaching the upstream.

- [Gateway concepts](docs/concepts.md) explains how servers, APIs, authenticators,
  attributes, and access rules fit together.
- [Expressions and keywords](docs/expressions.md) lists the operations, source
  types, and configuration choices available at each layer.
- [Authentication and authorization](docs/auth/README.md) covers credentials,
  attribute-based access rules, and forwarding attributes to upstream headers.
- [OIDC browser login](docs/auth/oidc.md) protects UIs such as Alertmanager
  with provider login, cookie sessions, and claim-based access rules.
- [Traffic protection](docs/traffic-protection.md) covers circuit breakers,
  admission control, overload protection, and timeouts.
- [Logs, metrics, and traces](docs/envoy.md#logs-metrics-and-traces) describes
  how to observe gateway traffic.
- [Fault injection](docs/fault-injection.md) covers controlled HTTP errors for
  SLO tests.
- [Deployment and updates](docs/envoy.md#files-and-reloads) explains required
  external resources, live reloads, and when to roll out the Deployment.

## Requirements

Importing this module requires Go 1.26 or later.

## Generate configuration

Install the module:

```sh
go get github.com/rhobs/auth-gateway
```

The public configuration structs live in `pkg/api/types.go`. `pkg/gateway`
loads and validates the API and generates Envoy files, Kubernetes resources,
and collector configuration. Feature code and unit tests share matching file
names, with one fixture tree under `pkg/gateway/testdata`.

Load and generate files or a Kubernetes manifest from Go:

```go
package main

import (
	"fmt"
	"log"
	"strings"

	"github.com/rhobs/auth-gateway/pkg/gateway"
)

func main() {
	cfg, err := gateway.Load(strings.NewReader(`version: 1
servers:
  - hostname: status.example.com
    apis:
      - name: status
        public: true
apis:
  - name: status
    upstream: {address: httpbin, port: 8080}
    routes:
      - methods: [GET]
        path: {expression: equals, value: /status}
kubernetes:
  name: auth-gateway
  namespace: observability
`))
	if err != nil {
		log.Fatal(err)
	}

	files, err := gateway.Generate(cfg)
	if err != nil {
		log.Fatal(err)
	}
	resources, err := gateway.GenerateKubernetes(cfg)
	if err != nil {
		log.Fatal(err)
	}
	manifest, err := resources.YAML()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(files.EnvoyBootstrap.Path)
	fmt.Print(string(manifest))
}
```

`gateway.Generate` returns Envoy files with their required paths. It does not
need Kubernetes settings. `gateway.GenerateKubernetes` requires a `kubernetes`
section and returns typed resources. Neither call contacts a cluster or creates
the referenced namespace, TLS Secrets, API-key Secret, or CA ConfigMaps. Create
those resources first, then apply the manifest.

The [full configuration example](config.example.yaml) covers the supported
schema and comments optional settings and defaults. The
[configuration reference](docs/configuration-reference.md) lists every field,
default, and validation rule. Empty Kubernetes image values use the pinned Go
defaults documented there; set image fields to use approved images or mirrors.

For file-based API-key deployments, omit `api_key.secret` and provide the
separate API-key ECDS file. mTLS deployments must provide the configured client
CA bundle. See the [API-key guide](docs/auth/api-key.md) for the credential
format and the [mTLS guide](docs/auth/mtls.md) for client certificate setup.

## Local sandbox

For tenant UIs with OIDC, JWT reads, and API-key writes running together,
use the [observability sandbox](e2e/sandox/README.md). It uses the local
authorization and request-processing projects with Prometheus, Alertmanager,
Loki, mock OAuth, an OpenTelemetry Collector, and Jaeger.

```sh
make sandbox-up
make sandbox-check
make sandbox-test
make sandbox-status
make sandbox-logs
make sandbox-down
```

`sandbox-up` starts the stack and runs the conformance suite. Use
`sandbox-check` to rerun against an existing stack, or `sandbox-test` to build,
start, and test it. The suite uses the real authz and processing services with
official Prometheus and Alertmanager clients.

Use `make sandbox-prepare` to generate configuration, `make sandbox-build` to
build the local service images, and `make sandbox-reset` to stop the stack and
remove its data volumes. See the sandbox guide for local checkout requirements,
UI URLs, and demo credentials.

## Development and contributions

Develop feature changes on a branch and submit them to the upstream repository
through a pull request for review. See [CONTRIBUTING.md](CONTRIBUTING.md) for
the contribution workflow, checks, and golden-file updates.

## License

This project is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
