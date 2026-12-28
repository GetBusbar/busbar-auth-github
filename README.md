# busbar-auth-github

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

GitHub OAuth sign-in for Busbar: a `kind: auth` plugin (config alias `github`, crate
`busbar-auth-github-plugin`) that serves REDIRECT login through plugin ABI 3 and turns a GitHub
sign-in into an immutable, provider-qualified user subject plus organization grants. It is **not
linked into the default Busbar 1.6.0 binary**; install it as a signed plugin tarball.

## Installation and enabling (Busbar 1.6.0)

Drop the signed `.tar.gz` into the plugin directory and enable plugin loading:

```yaml
plugins:
  enabled: true
  dir: plugins
```

First-party tarballs are verified automatically: the ECDSA P-256 plugin root keys embedded in the
Busbar binary verify a signed keys document, which authorizes the signer of the release manifest
carried in each tarball. `busbar --list-plugins` inventories the directory's tarballs from their
manifests with their signature status (it does not open the plugin); check a config with
`busbar --validate`. See
[docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

## Why GitHub is its own plugin (not an OIDC config)

GitHub OAuth issues an **opaque** access token and **no `id_token` JWT**, so the OIDC/JWKS verify
path does not apply: there is nothing to verify offline. Identity comes from GitHub's REST API
(`/user`, `/user/memberships/orgs`). The plugin drives the token exchange and the REST requests through the
SDK's FETCH operation, so core's connector applies egress and transport-policy checks on every hop
and TLS on HTTPS hops. Without an instance CA override, the server is verified under the
destination's outbound trust policy, which may be certificate-chain or pin-only (`verify: pin`)
verification; an admitted plaintext `http` hop is dialed without TLS.

## Configuration (1.6.0 YAML)

Declare the provider in the `identity-providers:` map:

```yaml
identity-providers:
  github:
    module: github
    settings:
      client_id: Iv1.abc123
      client_secret: { env: GITHUB_CLIENT_SECRET }
      authorize_base: https://github.com
```

The plugin declares `LOGIN` only, not `VERIFY`/`VERIFY_IO`, so it cannot verify inbound callers. Do
not list it in `auth.chain`: Busbar refuses to boot when a chain member's plugin does not verify
inbound callers.

Both `client_id` and `client_secret` are required, including when using PKCE. By default, the
browser and token endpoints use `https://github.com` and REST requests use `https://api.github.com`.

**Hosted browser sign-in.** The plugin declares REDIRECT login (`LOGIN_REDIRECT`) and answers the
`begin_login`/`complete_login` steps below. Busbar's configuration docs describe a `browser_login`
block that serves this flow at `/auth/token` (see `browser_login` in
[docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)), but
the current Busbar `dev` handler for `GET /auth/token` returns a static "Busbar sign-in" page and
does not dispatch to a login provider or handle its callback. Do not rely on hosted GitHub sign-in
until the host implements that route.

### Settings

| field | type | default | notes |
|-------|------|---------|-------|
| `client_id` | string | *(required)* | GitHub OAuth App / GitHub App client id. Empty is refused |
| `client_secret` | secret reference | *(required)* | Core binds the reference to a secret handle before `check`/`open`. Only the token exchange uses the secret |
| `scopes` | array of strings | `["read:org","read:user"]` | Each entry must be an RFC 6749 §3.3 scope token (no spaces, `"`, `\` or control characters). Scopes the host requests at begin are appended after the configured ones; entries that are not valid scope tokens are dropped and duplicates removed |
| `api_base` | string | `https://api.github.com` | REST API base; GHES: `https://<host>/api/v3`. Also defines the identity domain. Credentials, query, fragment, whitespace and control characters are refused |
| `authorize_base` | string | `https://github.com` | Browser authorization base; GHES: `https://<host>`. Credentials, query and fragment are refused. Core requires `authorize_base` to be set explicitly (even to its default) to serve hosted login; omitting it hides the sign-in button and answers 404 on sign-in. A non-loopback `http://` value passes plugin validation but is unusable to core (use `https://` for non-loopback origins) |
| `token_base` | string | `https://github.com` | Token endpoint base; GHES: `https://<host>`. Credentials, query and fragment are refused |
| `fetch_orgs` | bool | `true` | `false` skips the organization lookup and emits only the user grant. `true` requires `scopes` to include `read:org`, `write:org`, `admin:org` or `user` |
| `ca_cert_pem` | PEM string | *(none)* | Instance CA for GitHub Enterprise Server. Core parses it during binding and passes a trust handle |

Each base must be an `http(s)` URL with a host and an optional decimal port from 0 to 65535.
Encode spaces in paths. Raw whitespace, control characters, backslashes and unknown settings are refused.
Diagnostics are `R_CONFIG` refusals naming the field (for example `settings.client_id: empty`);
wrong types get a generic document diagnostic, and no diagnostic echoes a setting value.

`check` declares the token endpoint, `/user`, and (when `fetch_orgs` is on) the first `/user/memberships/orgs`
page, including endpoints derived from defaults. `authorize_base` is a browser redirect target and
is not fetched. Core judges transport policy against the declared endpoints: a plain-`http` FETCH
endpoint requires `insecure_transport.accept` to include `plaintext` on the identity-provider
instance, including for loopback and private addresses.

### GitHub Enterprise Server (GHES)

Point all three bases at your instance; authorize and token live at `https://<host>/login/oauth/...`
and the REST API at `https://<host>/api/v3`:

```yaml
identity-providers:
  ghes:
    module: github
    # Required when GHES resolves to a private/internal IP address; core refuses private egress without it.
    private_reach: true
    settings:
      client_id: Iv1.abc123
      client_secret: { env: GHES_CLIENT_SECRET }
      api_base: https://ghe.corp.example/api/v3
      authorize_base: https://ghe.corp.example
      token_base: https://ghe.corp.example
```

If your GHES host resolves to a private or internal IP address, set `private_reach: true` on the
`identity-providers:` instance; core refuses egress to private addresses without it, causing every
hop to fail.

## Behavior

### Login hop sequence

| step | input | the plugin |
|------|-------|------------|
| begin | `begin_login` (core-minted `state` key) | mints its own PKCE pair (host `random` + `digest`), answers the GitHub authorize URL with the S256 `code_challenge`, and keeps the verifier in its STATE answer |
| 1 | `complete_login`: `code` + `redirect_uri`, the verifier from STATE | `POST {token_base}/login/oauth/access_token` (`Accept: application/json`), with `client_secret` |
| 2 | the token response | `GET {api_base}/user` (bearer) |
| 3 | the `/user` JSON | `GET {api_base}/user/memberships/orgs?state=active&per_page=100`, or, if `fetch_orgs: false`, returns the user subject and user grant |
| 4 | each `/user/memberships/orgs` page | follows `Link: rel="next"` (up to 10 pages), then returns the user subject, user grant and organization grants |

A login sends at most 12 hops (token, `/user`, 10 org pages); a further hop is an outage.

### Outcomes

- **Identity:** subject `github-v2:<domain>:user:<id>`, groups = that user grant plus one
  `github-v2:<domain>:org:<id>` per organization, and a `name` claim (the profile name, else the login).
- **Declined (`BAD_CREDENTIAL`):** a callback `error` without a usable `code`, except
  `server_error`, `temporarily_unavailable`, `redirect_uri_mismatch` and `application_suspended`,
  which are outages (the provider `error` takes precedence over missing fields); a callback without
  such an `error` that is missing or has an empty `code` or `redirect_uri` (no hop is made); a `401` from `/user` or `/user/memberships/orgs`; a token-endpoint `400`/`401` carrying an RFC 6749
  §5.2 error or `bad_verification_code`/`invalid_grant`/`expired_token`/`unverified_user_email`. In a `2xx` token response,
  only `bad_verification_code`, `invalid_grant`, `expired_token` and `unverified_user_email` count as credential errors.
- **Outage (`F_UNAVAILABLE`):** transport failures (a FETCH timeout propagates as `F_TIMEOUT`), redirects, `5xx`, `429`, rate-limit `403`, any
  other unexpected status, operator errors (`incorrect_client_credentials`, `redirect_uri_mismatch`,
  `application_suspended`), and `2xx` replies without a usable bearer token, user profile or
  organization list. A non-rate-limit `403` from `/user/memberships/orgs` is logged as a possible missing
  `read:org` grant. When FETCH returns a reply the plugin can classify, the outage carries the
  upstream HTTP status as `FACT_BACKEND_STATUS` and any retry delay as `FACT_RETRY_AFTER_S`. When
  a reply body exceeds the FETCH cap, core reports `NeedErr::Limit` and the plugin yields
  `F_UNAVAILABLE` without either fact, even if the upstream sent a status and a valid
  `Retry-After`.
- **Refused (`SECURITY_CHECK`):** COMPLETE with missing or malformed verifier STATE, before the
  callback is processed.

**Retry hints.** A valid `Retry-After` (delta seconds or HTTP date) is reported on any outage reply
that FETCH returns to the plugin.
For `5xx`, `429` and rate-limit `403`, the plugin falls back to the seconds until
`X-RateLimit-Reset` when `Retry-After` gives no usable delay and `X-RateLimit-Remaining` is `0`. A
`403` is treated as a rate limit when it carries a UTF-8-decodable `Retry-After` value or
`X-RateLimit-Remaining: 0`; for each of these headers only the first UTF-8-decodable value is kept.
The plugin reads only `link`, `retry-after`, `x-ratelimit-remaining` and `x-ratelimit-reset` from
reply headers.

### Organization pages

For OAuth Apps and GitHub Apps, the plugin requests
[active memberships](https://docs.github.com/en/rest/orgs/members#list-organization-memberships-for-the-authenticated-user)
and reads each grant from `organization.id`. A missing or non-active `state` makes the page invalid.
The plugin requests 100 memberships per page and follows `Link: rel="next"` only on the `api_base` origin
(scheme, host, effective port) and under its base path, for at most **10 pages**. An unreadable
`Link` field, an invalid, out-of-base or userinfo-bearing next link, a cyclic next link, or a page
carrying more than 100 entries ends the login as an outage. If a valid next link remains after the
tenth page, the user signs in with the orgs collected so far and the plugin logs a warning that the
org list was truncated. Duplicate org IDs across pages yield one grant.

### Limits

- Each hop sets FETCH `max_body` to **1 MiB**; an oversized reply is an outage.
- User and org logins must be 1–64 bytes of ASCII letters, digits, `-` or `_`; anything else makes
  the reply an outage. Profile names with control, Unicode format (`Cf`) or line/paragraph
  separator characters are replaced by the login; longer than 256 characters are truncated.

## Immutable identity and upgrade

**1.6 changes GitHub identity and grant IDs. Existing deployments require cold reconciliation
before activation; replacing the plugin alone is not a safe migration.** See the
[1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

The subject and user grant are `github-v2:<domain>:user:<id>`; organization grants are
`github-v2:<domain>:org:<id>`. IDs are positive unsigned 64-bit integers returned by GitHub;
missing, zero, negative, fractional or string IDs refuse the response. `<domain>` is unpadded
base64url of the canonical API base (URL-normalized scheme, host and port, including the GHES API
path, trailing slashes removed). For example `https://api.github.com` encodes to
`aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ`. Different API deployments never share a subject or grant.
Renaming a user or org with the same numeric ID does not change authorization or accounting; names
are display metadata only.

No `github:<login>`, `github:id/<id>` or `github:org/<slug>` identity is emitted as a fallback. Bind
policy only to the provider-qualified IDs. The settings schema declares
`x-busbar-principal-format: github-v2` and lists `/api_base` as an optional domain field for the
host's principal-transition gate; with `api_base` omitted, the public API base is the identity
domain.

A one-off cold migration must establish the historical numeric account and organization owners
from trusted retained evidence. Looking up an old username or organization slug today does not
prove ownership: both names can be reassigned. Unprovable rows require explicit operator
reconciliation or remain held; never automatically grant the new owner continuity. The migration
must reconcile all provider role bindings (including organization/admin grants), self-key subjects
and revocations, user groups, usage/debt and budget associations. Quiesce senders and storage,
retain the old evidence/ledger, and use the host's conditional principal-transition receipts. The
plugin does not modify persistent state or relax the host's transition gate.

## Security

- **PKCE and STATE.** BEGIN draws 32 random bytes from the host, uses their unpadded base64url as
  the verifier (43 chars) and sends its S256 challenge. STATE is `0x01` (version), `0x2B`
  (length 43), then the verifier. COMPLETE takes the verifier from STATE alone and refuses any other
  shape with `SECURITY_CHECK`. This matches the pinned SDK's `Auth::login` contract, which retires
  the host-minted `L_CODE_CHALLENGE`/`L_CODE_VERIFIER` tags and has a login plugin make its own proof
  key and keep it in STATE; the host must protect the verifier-bearing STATE and return it as
  `L_STATE` for the matching callback.
- **Credential handling.** The client secret is resolved through the SDK's SECRET operation for the
  token exchange only. If custody denies access or returns a missing, empty or invalid UTF-8 secret,
  the login fails with `F_UNAVAILABLE` before the request is sent. The form body, bearer header,
  authorization code, PKCE verifier, access token and FETCH reply bodies are held in wiping
  `SecureVec` buffers; the access token is cleared when the flow ends.
- **Request validation.** Access tokens must match the RFC 6750 `b64token` grammar before use; a
  `token_type` other than `bearer` is refused. REST hops send `Authorization: Bearer <token>`,
  `User-Agent: busbar` and `Accept: application/vnd.github+json`.
- **Trust.** With `ca_cert_pem`, core uses the instance's PEM roots as the sole trust anchors for
  certificate-chain verification on HTTPS FETCH hops; without it, core's regular connector trust policy
  applies.
- **No `unsafe`.** Both crates forbid `unsafe_code`.

Report vulnerabilities per [SECURITY.md](SECURITY.md).

## Development

The workspace has two crates: `busbar-auth-github` (`auth-github/`) holds the logic, and
`busbar-auth-github-plugin` (`auth-github-plugin/`) is the thin `cdylib` exporting the plugin's one
symbol via `busbar_plugin_sdk::export!(busbar_auth_github::PLUGIN)`.

```bash
cargo build --release
cargo test --workspace --locked
```

`auth-github/src/login/tests.rs` tests the hop sequence without I/O and `auth-github/src/tests.rs`
the pure helpers. `testing/conformance/cases.toml` holds the `open`, `auth`, `migrate` and
`[[login]]` conformance cases (PKCE, forged STATE, outages, cancelled-FETCH wipe), run against the
built plugin image.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
