# OIDC browser login

Use OIDC to protect browser UIs such as Alertmanager. A browser without a valid
session is redirected to your identity provider, then returned to its original
path and query string. The gateway verifies the ID token and applies access
rules to its claims before forwarding a request.

## Provider and client

Register a confidential OIDC client with authorization-code flow,
`client_secret_basic` authentication, and PKCE with S256. Register the exact
callback URL, for example `https://alerts.example.com/oauth2/callback`.
Configure the provider to include the claims used by your access rules in the
ID token. An opaque OAuth access token is supported alongside that ID token;
access-token claims are not used for authorization.

Copy the issuer, authorization endpoint, token endpoint, and JWKS URI from
your provider's discovery document into the configuration. Generation does
not fetch discovery documents or credentials.

```yaml
authenticators:
  - name: browser-sso
    oidc:
      issuer: https://sso.example.com/realms/observability
      authorization_endpoint: https://sso.example.com/realms/observability/protocol/openid-connect/auth
      token_endpoint:
        uri: https://sso.example.com/realms/observability/protocol/openid-connect/token
      jwks:
        uri: https://sso.example.com/realms/observability/protocol/openid-connect/certs
      client_id: alertmanager
      credentials:
        secret: browser-sso
      scopes: [openid, profile, email, groups]
    attributes:
      - name: subject
        from: {claim: [sub]}
      - name: groups
        from: {claim: [groups]}
```

`scopes` defaults to `[openid]`; explicit lists must include `openid`. Only
request scopes your provider supports. In particular, group claims may need
client-specific configuration rather than a `groups` scope. The ID token must
have the configured issuer, a nonempty subject, a valid signature and expiry,
and an audience
matching `client_id`. Existing scalar and list claim expressions work on these
verified claims. To allow every authenticated user, match a declared `sub`
attribute with `expression: nonempty` instead of requiring a group.

## Alertmanager UI

This example requires the `observability` group and exposes the UI, assets,
and HTTP API under one host. Browsers do not need a custom tenant header.

```yaml
version: 1
# Include the authenticators block above.
servers:
  - hostname: alerts.example.com
    tls_config:
      secret: alerts-tls
    apis:
      - name: alertmanager
        access:
          - name: browser
            authentication:
              oidc:
                authenticator: browser-sso
                redirect_uri: https://alerts.example.com/oauth2/callback
            authorization:
              grants:
                - authenticator: browser-sso
                  match:
                    attributes:
                      - {name: groups, expression: has, value: observability}
apis:
  - name: alertmanager
    upstream:
      address: alertmanager.observability.svc.cluster.local
      port: 9093
    routes:
      - methods: [GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS]
        path: {expression: prefix, value: /}
kubernetes:
  name: auth-gateway
  namespace: observability
```

Configure Alertmanager's external URL as `https://alerts.example.com/` and
restrict direct access to its Service so requests pass through the gateway.
For a UI under a subpath, configure its external URL and route prefix to match
that subpath, and adjust the gateway route and any rewrite accordingly.

The callback and logout paths are registered automatically, ahead of API
routes. Reserve them for login; do not use them as application endpoints.
Callback URLs must use HTTPS and the server's configured hostname. They can
include an explicit public port. TLS may terminate at Envoy or at an external
proxy that forwards requests to this server hostname. Redirect origins come
from the configured callback URL.

The default local logout path is `/oauth2/logout`; override it with
`authentication.oidc.logout_path`. Logout clears this gateway session. The
provider's SSO session remains active, so visiting the UI again may sign the
user back in without prompting.

## Credentials and sessions

Create the TLS Secret and a separate existing Opaque Secret named `browser-sso`
in the gateway namespace before applying the generated resources. It needs two
keys:

- `client-secret`: the client secret issued by the identity provider.
- `hmac-secret`: a high-entropy random cookie key, at least 32 bytes, shared
  by all replicas.

For example, run this yourself with credential files supplied by your normal
secret-management process:

```sh
kubectl -n observability create secret generic browser-sso \
  --from-file=client-secret=/secure/oidc/client-secret \
  --from-file=hmac-secret=/secure/oidc/hmac-secret
```

Generation references this Secret and never reads or includes its contents in
a ConfigMap. For deployments outside Kubernetes, omit `credentials.secret`
and configure both `credentials.client_secret_file` and
`credentials.hmac_secret_file` as absolute paths. Envoy reads those files at
startup. Credential changes, including Secret rotation, require an explicit
Deployment rollout. Rotating the cookie key invalidates existing sessions.

Session cookies are encrypted, Secure, HttpOnly, host-only, and use
`SameSite=Lax` with the `__Host-auth-gateway-` prefix. Keep ID-token claims
small enough for browser cookie limits. Refresh tokens are used when the
provider supplies them; refreshed ID-token claims are verified again before
access rules run.

OIDC application routes enforce CSRF protection on POST, PUT, PATCH, and DELETE
requests. The gateway checks `Origin`, falling back to `Referer` when `Origin`
is absent. The source host and port must match the request's host and port;
missing, null, or mismatched sources receive `403` before login or forwarding.
Browsers normally supply these headers. Scripts using browser session cookies
must supply a matching `Origin`, including for read-only POST query endpoints.
Bearer-JWT and API-key routes do not require these headers. Callback and logout
paths remain GET-only and use the OAuth flow's state and session checks.
Callback and logout requests are excluded from tracing so their query strings
do not enter exported spans.

If TLS terminates at an external proxy, preserve the public request host and
port when forwarding to Envoy so its CSRF check sees the browser's destination.
Enabling these checks on an existing deployment requires regenerating the
configuration and explicitly rolling out the Deployment.

Entries with identical OIDC provider, callback URL, and logout path on the same
server share a session. Other flows use distinct cookies and must have distinct
callback and logout paths. Gateway cookies, tokens, and internal identity
headers are removed before forwarding, while application cookies remain.
Forward individual verified claims using the existing
[request-header mappings](../configuration-reference.md#route-processing).

Users who authenticate but fail the configured grant receive `403`. Untrusted
ID tokens are rejected before the upstream. Sessions without usable cookies or refresh credentials
restart login; a failed token exchange does not reach the application. API
clients should use separate bearer-JWT access paths when they need `401`
responses instead of browser redirects.
