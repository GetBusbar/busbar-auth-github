<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-github

The GitHub OAuth login plugin implements the auth ABI's login capability. With a browser_login block and an https public_url, Busbar serves hosted redirect sign-in through it at /auth/token.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `github` | `busbar-auth-github-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

<!-- SPDX-License-Identifier: Apache-2.0 -->

<a href="https://codecov.io/gh/GetBusbar/busbar-auth-github"><img src="https://codecov.io/gh/GetBusbar/busbar-auth-github/branch/dev/graph/badge.svg" alt="Coverage"></a>

This auth plugin exposes REDIRECT login through plugin ABI 3. Its login steps return the GitHub
identity `github-v2:<domain>:user:<id>`, the corresponding user grant, and
`github-v2:<domain>:org:<id>` organization grants for policy bindings.

**Hosted browser sign-in is served on 1.6.0.** A native auth plugin that declares login serves hosted
sign-in at `/auth/token` when its provider has a `browser_login` block, and this plugin declares REDIRECT
login (ABI 3). Busbar sends the browser to GitHub, creates the state and checks it before the plugin is
called, and returns the browser to `<public_url>/auth/token`; the plugin's own PKCE and STATE exchange is
described below. Hosted sign-in needs top-level `public_url` (absolute `https`, or `http` on a loopback host)
and `auth.signing_key`, and the provider's settings must name `authorize_base` (set it explicitly for
GitHub; without it that login is left unserved, with warning BUSBAR-3177). See `browser_login` in
[docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md).

### Why GitHub is its own plugin (not an OIDC config)

GitHub OAuth issues an **opaque** access token and **no `id_token` JWT**, so the OIDC/JWKS
verify path does not apply — there is nothing to verify offline. Identity instead comes from
GitHub's REST API (`/user`, `/user/orgs`). The plugin drives the token exchange and REST requests
through the SDK's FETCH operation. It obtains the client secret from core using the handle bound
from `settings.client_secret`.

### The login flow (hop sequence)

| step | input | the plugin |
|------|-------|------------|
| begin | `begin_login` (kernel-minted `state` key) | mints its own PKCE pair (host `random` + `digest`), answers the GitHub authorize URL with the S256 `code_challenge`, and keeps the verifier in its STATE answer |
| 1 | `complete_login`: `code` + `redirect_uri`, the verifier from STATE | `POST .../login/oauth/access_token` with `client_secret` when configured |
| 2 | the token response | `GET .../user` (bearer) |
| 3 | the `/user` JSON | `GET .../user/orgs` or, if `fetch_orgs = false`, returns the immutable user subject and user grant |
| 4 | the `/user/orgs` JSON | follows its `Link: rel="next"` page by page (on the API's origin, up to 10 pages), then returns the immutable user subject, user grant, and provider-scoped numeric organization grants |

COMPLETE refuses missing or malformed verifier STATE with `SECURITY_CHECK` before processing the
callback. A callback with a missing or empty `code` or `redirect_uri` is declined
without making a hop. A callback carrying the provider's `error` instead of a `code` is declined, except
`server_error`, `temporarily_unavailable`, `redirect_uri_mismatch` and `application_suspended`,
which are outages. The plugin also declines a `401` from `/user` or `/user/orgs`, and a token
endpoint `400` or `401` carrying an RFC 6749 §5.2 error or a recognized GitHub authorization-code
error. In a successful HTTP response from the token endpoint, only `bad_verification_code`,
`invalid_grant`, and `expired_token` count as credential errors.

The plugin reports provider outages as failed login outcomes. Outages include transport failures,
redirects, other unexpected statuses, token errors such as `incorrect_client_credentials`,
`redirect_uri_mismatch`, or `application_suspended`, and successful HTTP responses without a usable
bearer token, user profile, or organization list. A `403` from `/user/orgs` without a rate-limit
signal is logged as a possible missing `read:org` grant. On any response it classifies as an
outage, the plugin reports the delay in seconds from a valid `Retry-After` value, accepting delta
seconds or an HTTP date. For `5xx`, `429`, and rate-limit `403` responses, it can fall back to the
seconds until `X-RateLimit-Reset` if `Retry-After` provides no usable delay and
`X-RateLimit-Remaining` is `0`. For a `403`, the first UTF-8-decodable `Retry-After` field signals
a rate limit even when its value supplies no usable delay. `X-RateLimit-Remaining: 0` also signals a
rate limit.

The authenticated REST profile establishes GitHub identity. The plugin uses PKCE to bind the
token exchange to the authorization request.

## Config

Only `client_id` is required in the plugin settings. With the defaults, the browser and token
endpoints use `https://github.com` and REST requests use `https://api.github.com`. The following
illustrates `identity-providers.<name>.settings` for a GitHub OAuth client with an
environment-backed secret.

```json
{
  "client_id": "Iv1.abc123",
  "client_secret": { "env": "GITHUB_CLIENT_SECRET" }
}
```

Each base must be an HTTP(S) URL with a host. `authorize_base` and `token_base` must omit query
strings and fragments. The plugin's `check` declares the token endpoint, `/user`, and the first
`/user/orgs` page when `fetch_orgs` is enabled, including endpoints derived from defaults.
`authorize_base` supplies the browser redirect and is outside these FETCH declarations. Core
evaluates transport policy against the declared endpoints. Plain HTTP for a FETCH endpoint requires
`insecure_transport.accept` to include `plaintext` on the identity-provider instance, including
for loopback and private addresses.

| field | default | notes |
|-------|---------|-------|
| `client_id` | *(required)* | GitHub OAuth App / GitHub App client id |
| `client_secret` | *(none)* | Secret reference in the identity provider's `settings`. An instance opened without one logs a warning and omits it from the token exchange |
| `scopes` | `["read:org","read:user"]` | OAuth scope tokens requested during authorization |
| `api_base` | `https://api.github.com` | GHES: `https://<host>/api/v3` |
| `authorize_base` | `https://github.com` | GHES: `https://<host>` |
| `token_base` | `https://github.com` | GHES: `https://<host>` |
| `fetch_orgs` | `true` | `false` skips organization lookup and emits only the user grant. `true` requires `read:org`, `write:org`, `admin:org`, or `user` |
| `ca_cert_pem` | *(none)* | Instance CA in PEM format for GitHub Enterprise Server |

The plugin reports unknown and missing field names, uses a generic document diagnostic for wrong
types, and names the field for semantic errors such as `settings.client_id: empty`. These
diagnostics omit setting values. Core binds the secret reference to a handle before `check` and
`open`. The plugin resolves the handle and checks the bytes when building the token request. If
custody reports the configured secret as missing, denied, or unavailable, or returns invalid
UTF-8, the plugin fails the login with `F_UNAVAILABLE` before sending that request.

### GitHub Enterprise Server (GHES)

Point the three base URLs at your instance — authorize/token live at `https://<host>/login/oauth/...`
and the REST API at `https://<host>/api/v3`:

```json
{
  "client_id": "...",
  "api_base": "https://ghe.corp.example/api/v3",
  "authorize_base": "https://ghe.corp.example",
  "token_base": "https://ghe.corp.example"
}
```

### Immutable identity and upgrade

**1.6 changes GitHub identity and grant IDs. Existing deployments require cold reconciliation
before activation; replacing the plugin alone is not a safe migration.**

The subject and user grant are `github-v2:<domain>:user:<id>`; organization grants are
`github-v2:<domain>:org:<id>`. IDs are positive unsigned 64-bit integers returned by GitHub.
`<domain>` is unpadded base64url of the canonical API base: URL-normalized scheme, host and port,
including the GHES API path, with trailing slashes removed. For example `https://api.github.com`
encodes to `aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ`. API bases with credentials, query, fragment,
whitespace or control bytes are refused. Different API deployments never share a subject or grant.
Changing a login or org name with the same numeric ID does not change authorization or accounting.
Names remain display metadata. Missing, zero, negative, fractional or string IDs refuse the response.

No `github:<login>`, `github:id/<id>` or `github:org/<slug>` identity is emitted as a fallback.
Bind policy only to the new provider-qualified IDs. The settings schema declares
`x-busbar-principal-format: github-v2` and lists `/api_base` as an optional domain field for the
host's principal-transition gate. With `api_base` omitted, the plugin uses the public API base
for the identity domain.

A one-off cold migration must establish the historical numeric account and organization owners
from trusted retained evidence. Looking up an old username or organization slug today does not
prove ownership: both names can be reassigned. Unprovable rows require explicit operator
reconciliation or remain held; never automatically grant the new owner continuity.
The migration must reconcile all provider role bindings (including organization/admin grants),
self-key subjects and revocations, user groups, usage/debt and budget associations. Quiesce senders
and storage, retain the old evidence/ledger, and use the host's conditional principal-transition
receipts. The plugin does not modify persistent state or relax the host's transition gate.
The root migration owner must cover role-binding conversion as well as principal records before
this patch is integrated for existing deployments; no plugin-only migration claim is made.


## Build

```
cargo build --release        # produces the platform-specific cdylib plugin
cargo clippy --all-targets -- -D warnings
cargo test
```

The `busbar-auth-github` crate (`auth-github/`) is the reusable logic (statically linkable);
`busbar-auth-github-plugin` (`auth-github-plugin/`) is the thin `cdylib` that exports the plugin's one symbol via `busbar_plugin_sdk::export!`
(exporting `busbar_auth_github::PLUGIN`).

### ABI notes / caveats

- **PKCE and STATE.** The pinned `Auth::login` contract specifies host-minted
  `L_CODE_CHALLENGE` and `L_CODE_VERIFIER` inputs and keeps the verifier outside STATE. This
  plugin ignores those inputs and derives its own S256 challenge from 32 host-drawn random bytes.
  The plugin returns STATE as `0x01` (version), `0x2B` (length 43), and the unpadded base64url
  verifier. The authorize URL includes the challenge and the token form uses the verifier from
  STATE. A compatible host must protect this verifier-bearing STATE server-side and return it
  as `L_STATE` for the matching callback.
- **Request headers on GET hops.** GitHub REST calls **require** an `Authorization: Bearer <token>`
  and a `User-Agent` header. The plugin sends both plus `Accept` and rejects access tokens
  containing ASCII control bytes before sending the request.
- **Credential handling.** The plugin resolves the secret handle through the SDK's SECRET operation
  for the token exchange only. It writes the form body and bearer header into wiping `SecureVec`
  buffers, which FETCH borrows for the request. The plugin holds the authorization code, PKCE
  verifier, access token, and FETCH reply bodies in wiping buffers. It drops the token reply body
  before the first REST request and clears the access token when the flow ends.
- **`ca_cert_pem`.** Core parses the configured PEM during binding and provides a trust handle.
  The plugin passes that handle with every FETCH. Core uses the instance's PEM roots as the sole
  trust anchors for certificate-chain verification on those requests. Omitting the setting uses
  core's regular connector trust policy.
- **Multi-hop flow state.** The access token is seen once (the token response) but is needed to
  authenticate the REST requests, and the `/user` identity is needed at the `/user/orgs` step.
  Each login has its own `Flow`, which clears this state on completion.
- **Org pages.** `/user/orgs` requests 100 orgs a page, following GitHub's `Link: rel="next"` on the
  `api_base` origin and within its base path, for at most **10 pages**. An unreadable `Link` field,
  an invalid or out-of-base next link, or a page carrying more than 100 entries ends the login as
  an outage. If a valid next link remains after the tenth page, the user signs in with the groups
  collected so far and the plugin logs a warning that the org list was truncated.
- **Reply fields.** The plugin reads `link`, `retry-after`, `x-ratelimit-remaining`, and
  `x-ratelimit-reset` from the FETCH reply headers.
- **Reply cap.** The plugin sets FETCH's `max_body` to 256 KiB on each hop and treats an oversized
  reply as an outage.

## Tests

```bash
cargo test --workspace --locked
```

`testing/conformance/cases.toml` holds the auth and `migrate` conformance cases, run in CI by `busbar-plugin-conformance` (the busbar-release runner, crate `crates/busbar-release-plugin-conformance`)
against the built image. `auth-github/src/login/tests.rs` tests the hop sequence without I/O,
`auth-github/src/tests.rs` exercises the pure helpers. The login flows (PKCE, forged STATE, outages, cancelled FETCH wipe) are `[[login]]` cases in `testing/conformance/cases.toml`.

## License

Apache-2.0. See [LICENSE](LICENSE).
