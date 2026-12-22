# Gateway sandbox

Run the API and browser entrypoints together against real observability
services. The directory name is intentionally `sandox`.

Requires Docker Compose, Go 1.27.5+, OpenSSL and these local checkouts
relative to the `auth-gateway` repository root:

- `../cel-authz` — [rhobs/cel-authz](https://github.com/rhobs/cel-authz)
- `../obs-transform` — [rhobs/obs-transform](https://github.com/rhobs/obs-transform)

From the repository root:

```sh
make sandbox-up       # Start the full example and run all tests, including Alertmanager.
make sandbox-up tenancy  # Start only the Alertmanager tenant-isolation tests.
```

This builds both local services, generates Envoy files through the gateway
Go API, starts Compose, and runs conformance tests. Override checkout paths
with `make sandbox-up tenancy EXT_PROC=/path/to/obs-transform AUTHZ=/path/to/cel-authz`.
No changes are made to those checkouts.

`config/envoy.api.yaml` defines JWT reads and API-key writes on port 9445.
`config/envoy.ui.yaml` defines browser APIs with OIDC login on port 9443.
Each file is a complete gateway configuration with its own listener,
authenticators, external services, APIs, servers, and observability settings.
Setup loads and generates each independently into `generated/envoy-api/`
and `generated/envoy-ui/`. Both Envoys run at once.
Generated files and synthetic credentials stay under the ignored
`generated/` directory. The JWT/OIDC issuer runs the official mock OAuth
image directly and is treated as an external service.

| Entrypoint | URL |
| --- | --- |
| Shared Alertmanager | https://alertmanager.127.0.0.1.nip.io:9443 |
| Tenant A metrics | https://tenant-a.prometheus.127.0.0.1.nip.io:9443 |
| Tenant B metrics | https://tenant-b.prometheus.127.0.0.1.nip.io:9443 |
| Read and write APIs | https://api.127.0.0.1.nip.io:9445 |
| Mock issuer | https://auth.127.0.0.1.nip.io:9444/oidc |
| Jaeger | http://localhost:16687 |

## Shared Alertmanager UI

Use `make sandbox-up tenancy` to start the UI gateway, issuer, policy service,
processor and Alertmanager without the metrics and log generators. This runs
`TestAlertmanagerTenancy*` with fresh OIDC sessions and the real v2 client,
not a JavaScript browser. The stack stays up for manual checks. Test alerts
and silences expire during cleanup. Use separate browser profiles or visit
`/oauth2/logout` before switching users.

The mock issuer assigns `realm_access.roles` in `config/oauth2.json`.
Envoy selects the logical policy tenant `alertmanager-ui` and an operation.
`cel-authz` authorizes the operation; `obs-transform` scopes it using the same
verified ID token. A write role includes read access to that tenant.

| Sign-in | Realm roles | Read | Silence writes |
| --- | --- | --- | --- |
| Alice | `alertmananger-tenant-a-read` | A | None |
| Bob | `alertmananger-tenant-b-write` | B | B |
| Carmen | `alertmananger-tenant-a-read`, `alertmananger-tenant-b-read`, `alertmananger-tenant-a-write` | A, B | A |
| Daniel | `alertmanager-admin` | All | All |
| Elena | `alertmananger-tenant-a-write`, `alertmananger-tenant-b-write` | A, B | A, B |

The tests seed alerts and silences for `tenant-a` through `tenant-d`. C and D
are admin-only control data: Carmen has no implicit access to C. Additional
test-only identities exercise missing and unrelated roles.

Only admins can read `/api/v2/status` and `/api/v2/receivers`.
Neither gateway accepts alert ingestion, even for Daniel. The machine API
has no Alertmanager routes. The tests simulate Thanos Ruler by running
BusyBox wget inside the Alertmanager container via `docker compose exec`.
It posts labeled alerts and their resolutions to `http://alertmanager:9093/api/v2/alerts`
on the Compose network. Alertmanager's port is not published to the host.
Other global routes are not published. An unauthorized operation returns
`403`; an authorized operation on a foreign silence ID returns `404`.
The UI may still show controls; the gateway enforces permissions server-side.

The fixture reserves `tenant_id="no-op"` for an empty scope. Ordered
`replace` policies start there for non-admin reads and override it with
`tenant_id="tenant-a"`, `tenant_id="tenant-b"` or
`tenant_id=~"tenant-a|tenant-b"`. This covers an unrecognized role on the
configured policy tenant, not a missing processor or an unmatched API.

Alertmanager v0.35 compares stored silence matchers **literally** for list
filters. Tenant writers therefore store both the equality and the union
regex on the same label. They are ANDed, so only one tenant is silenced,
but either the equality or the union finds that silence. The tests check
actual `silencedBy` IDs. Elena without a narrower matcher silences
both tenants. Admin writes are not rewritten. Older or admin-created
silences without the union matcher will not appear in a dual-tenant list,
even when an individual ID is readable. This convention is specific to
the A+B role combination, not a general solution for arbitrary combinations.

## Browser and API access

The IP in each nip.io name resolves to loopback. If your DNS resolver
blocks loopback answers, use a local DNS override for these hostnames.
The automated checker resolves them directly to loopback and still verifies
TLS hostnames and the generated CA.

For browser access, trust `generated/ca.crt` in your development browser
profile, or accept the development certificate warnings for the UI and
mock issuer. Setup does not install certificates or modify system settings.
To use a locally built copy of the mock server, set `MOCK_OAUTH2_IMAGE`.
For a fast rerun against the focused stack, use:

```sh
SANDBOX_TENANCY=1 make sandbox-check TEST_ARGS='-v -run ^TestAlertmanagerTenancy'
```

API paths are:

- `GET/POST /prometheus/api/v1/query` and `query_range`
- `POST /prometheus/api/v1/write` (remote-write receiver)
- `GET/POST /loki/api/v1/query` and `query_range`
- `POST /loki/api/v1/push` (native Loki ingestion)
- `POST /loki/otlp/v1/logs` (OTLP/HTTP log ingestion)

Alice and Bob retain their tenant-specific Prometheus UIs.
Browser POST and DELETE requests also require a matching `Origin` or `Referer`;
missing or foreign sources return `403` even with a valid session.

API reads use `Authorization: Bearer ...` and `X-Tenant: tenant-a` or
`tenant-b`. This includes POST requests to query endpoints. The mock token
endpoint accepts the client credentials grant, client ID `sandbox`, demo
secret `sandbox-only`, and `subject=alice` or `subject=bob`.

API writes use `X-API-Key` and `X-Tenant`. Setup generates separate demo keys
for each tenant and each write role: `metrics:write` and `logs:write`.
They are stored in `generated/writers/<tenant>-metrics.key` and
`generated/writers/<tenant>-logs.key`. Native gateway grants compare
the requested tenant with the tenant bound to the key, then check its role.
A metrics key cannot write logs. Keys cannot read APIs, and JWTs cannot
write APIs. Browser writes continue to use OIDC and the shared authz service.
Tests consume only generated demo credentials and never print them.

A second Prometheus scrapes itself with tenant and namespace labels, then
remote-writes through the authenticated gateway into the receiver. Query
`up` in either Prometheus UI to see its tenant's samples. Two telemetrygen
processes send labelled logs to separate collector inputs, which export
through the gateway's OTLP endpoint using each tenant's logs key. Prometheus
remote write uses each tenant's metrics key. Tests also exercise
native Loki push with logs keys.

JWT and browser authorization use one local `cel-authz` service with
`config/authz.yaml`. API-key writers use native gateway grants.
Both Envoys name their authenticator `sandbox-sso`, so verified claims
arrive at `envoy.filters.http.jwt_authn.sandbox-sso` for both credential
types. Both gateways connect
directly to the policy service and request processor over plaintext HTTP/2.
Set `upstream.tls_config` on either service to enable verified TLS.
Authorization inputs use `auth_gateway.ext_authz.attributes`;
the request processor uses `auth_gateway.ext_proc.attributes`.

Both gateways, the policy service, processor, Prometheus,
Alertmanager, and Loki export traces to Jaeger through the collectors.
Each Envoy has a local collector, matching the gateway's sidecar setup.
The UI collector forwards traces to the API collector, which also receives
backend traces and generated logs. Collector internal traces go directly
to Jaeger to avoid tracing its own export path. Jaeger
also records its query requests. OAuth query strings and credential
attributes are removed from exported application spans.
The two Prometheus instances appear as `prometheus` and `prometheus-source`;
Loki appears as `loki-all`. The gateways appear as `auth-gateway-api` and
`auth-gateway-ui`; the policy and processing services appear as `cel-authz`
and `obs-transform`. These trace checks require the full stack.
The issuer is excluded from tracing and trace checks.

The shared backends demonstrate query scoping, not full storage isolation.
The processor scopes PromQL and LogQL queries and supported Alertmanager
operations. Prometheus and Loki metadata endpoints are not scoped by the
processor; the Prometheus UI can show shared label names and global status.
Write authorization binds the key to the requested tenant, but the
processor does not validate or rewrite Prometheus sample labels or Loki
log labels during ingestion. The demo writers supply those labels.
Prometheus UI entrypoints do not allow remote writes
or administrative POST operations. Backend ports are internal to Compose;
only gateway, mock issuer, and Jaeger ports are published on loopback.

```sh
make sandbox-check   # Check APIs, tenant scoping, OIDC login, and traces.
make sandbox-test    # Build, start, and run conformance tests.
make sandbox-status  # Show container state.
make sandbox-logs    # Recent gateway, policy, processor, and collector logs.
make sandbox-down    # Stop containers and retain data.
make sandbox-reset   # Stop containers and remove this stack's data volumes.
```

The conformance suite is in `conformance/`, with its own Go module and an
explicit `conformance` build tag. It uses the official Prometheus query API
and Alertmanager v2 clients for normal operations. Raw HTTP cases exercise
request framing, invalid input, authentication failures, Loki ingestion and
queries, and browser redirects and cookies.

The suite covers:

- JWT signatures and issuer checks, missing credentials, mixed credentials,
  native writer scopes, unassigned subjects, and tenant/role boundaries.
- PromQL and LogQL instant/range queries over GET and form POST, forged
  selectors, aggregates, concurrent tenant requests, malformed input,
  compression, and body limits.
- Loki push and OTLP ingestion with subsequent scoped reads.
- Internal alert delivery, scoped alerts and groups, silence matcher enforcement,
  silence CRUD, and rejection of foreign silence reads, updates, and deletion.
- OIDC redirects, PKCE/state, callbacks, CSRF origin checks, host-only secure cookies, tenant/role
  checks, logout, and session isolation across UI hosts.
- Managed-service traces and shared trace IDs across gateway, authorization,
  processing, and backend spans. The issuer is treated as external.

Tests create uniquely named alerts, silences, and log streams. They expire
their alerts and silences during cleanup; ingested logs follow Loki retention.
They preserve unrelated data. Metadata/status endpoints and ingestion-label
integrity retain the limitations documented above.

```sh
make sandbox-compile
make sandbox-check TEST_ARGS='-v -run TestAlertmanagerTenancyMutations'
```

`sandbox-compile` checks the suite without starting services. `sandbox-check`
requires a running stack; `sandbox-test` starts it. Tests have bounded waits
for ingestion and tracing and a five-minute suite timeout.

The log generators run for 24 hours. Restart them with
`docker compose restart logs-a logs-b` from this directory to generate another
batch. Run Compose with `DOCKER_CONFIG="$PWD/.docker"` to keep the sandbox's
empty Docker configuration, or use the Make targets. After changing
configuration, run `make sandbox-down && make sandbox-up` from the repository
root to regenerate files and restart the static bootstrap.
