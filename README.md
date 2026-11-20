<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-github

The GitHub-OAuth login module as a droppable busbar plugin: a cdylib exporting the auth C ABI (login-capable). Drop it in the plugins folder and add github to auth.chain with a browser_login block (the core injects client_secret).

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `github` | `busbar-auth-github-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

<!-- SPDX-License-Identifier: Apache-2.0 -->

<a href="https://codecov.io/gh/GetBusbar/busbar-auth-github"><img src="https://codecov.io/gh/GetBusbar/busbar-auth-github/branch/dev/graph/badge.svg" alt="Coverage"></a>

**GitHub-OAuth login for busbar** — a login-capable auth plugin (the auth kind, REDIRECT login, plugin ABI 3). A user signs in with GitHub; busbar establishes their identity as
`github-v2:<domain>:user:<id>` with that same user grant and `github-v2:<domain>:org:<id>` organization grants, then resolves those groups to policy
through the operator's `auth.role_bindings.github:` bindings.

It is independent of the busbar core release.

### Why GitHub is its own plugin (not an OIDC config)

GitHub OAuth issues an **opaque** access token and **no `id_token` JWT**, so the OIDC/JWKS
verify path does not apply — there is nothing to verify offline. Identity instead comes from
GitHub's REST API (`/user`, `/user/orgs`). On busbar 1.6 the plugin runs those hops itself over its
selected outbound `http` need, and holds its own confidential-client **secret** (the kernel resolves
`browser_login.client_secret` into `OpenIn.secrets`).

### The login flow (hop sequence)

| step | input | the plugin |
|------|-------|------------|
| begin | `begin_login` (kernel-minted `state` key) | mints its own PKCE pair (host `random` + `digest`), answers the GitHub authorize URL with the S256 `code_challenge`, and keeps the verifier in its STATE answer |
| 1 | `complete_login`: `code` + `redirect_uri`, the verifier from STATE | `POST .../login/oauth/access_token` with its own `client_secret` |
| 2 | the token response | `GET .../user` (bearer) |
| 3 | the `/user` JSON | `GET .../user/orgs` (or identifies now if `fetch_orgs = false`) |
| 4 | the `/user/orgs` JSON | follows its `Link: rel="next"` page by page (on the API's origin, up to 10 pages), then identifies the immutable user subject plus provider-scoped numeric organization grants |

A STATE that carries no verifier this plugin minted is refused `SECURITY_CHECK` before anything
else is read. Only a credential error is a declined sign-in (a bad credential, 401): a callback without a
`code` or `redirect_uri` (or with one empty, as when the user cancels on GitHub's
consent page; no hop is made), the token endpoint's `400`/`401` carrying an RFC 6749 §5.2 `error`,
its HTTP 200 answer carrying the user's own code (`bad_verification_code`, `invalid_grant`,
`expired_token`), and a `401` from `/user` or `/user/orgs` (the access token is not accepted).
Everything else is an outage (503, retryable):
GitHub answering `5xx` or `429`, its `403` rate limit (`retry-after` or `x-ratelimit-remaining: 0`),
a `403` on `/user/orgs` (the token lacks `read:org`: logged at warn as the operator's to fix), a
redirect, `404`, `408` or any other status; a 200 token error that is the operator's
(`incorrect_client_credentials`, `redirect_uri_mismatch`, `application_suspended`, logged at warn)
or unknown; a 2xx with no token, no user or no org list (empty, HTML, malformed JSON, a
`token_type` other than `bearer`, a login with a character GitHub logins never carry, an org page
past its 100 entries); a hop that cannot be made (refused, connect, TLS, timeout); a reply past
256 KiB. An outage carries GitHub's retry hint (`retry-after` seconds or HTTP-date, or the seconds
to `x-ratelimit-reset`) for the host. GitHub identity is established only by the authenticated
REST profile. Unused response members such as `id_token` do not establish identity or trigger
OIDC claim processing. The host still checks browser state and the flow still uses PKCE.

## Config

`client_id`, `token_base` and `api_base` are required, **even for github.com**. The two hop bases
must be written out because the hop allowlist is built only from the URL strings written in the
settings (1.5.5 parity): `validate`/`open` refuse settings that leave `token_base` or `api_base` at
its default (`settings.token_base: must be written out: the hop allowlist is built only from URLs in
the settings`). `authorize_base` is a browser redirect, not a hop, and may stay at its default. An
empty `client_id`, a base that is not an http(s) URL with a host, and a `token_base` or `api_base`
on plain `http` to a host that is not loopback or private (`settings.api_base: plain http to a host
that is not loopback or private: use https`; the hop guard would refuse every hop to it) are
refused too. The `client_secret` is **never** in this config — it is
`browser_login.client_secret`, which the kernel delivers to the plugin.

```json
{
  "client_id": "Iv1.abc123",
  "scopes": ["read:org", "read:user"],
  "api_base": "https://api.github.com",
  "authorize_base": "https://github.com",
  "token_base": "https://github.com",
  "fetch_orgs": true
}
```

| field | default | notes |
|-------|---------|-------|
| `client_id` | *(required)* | GitHub OAuth App / GitHub App client id |
| `scopes` | `["read:org","read:user"]` | `read:org` powers the org→group hop |
| `api_base` | *(required)* | `https://api.github.com`; GHES: `https://<host>/api/v3` |
| `authorize_base` | `https://github.com` | GHES: `https://<host>` |
| `token_base` | *(required)* | `https://github.com`; GHES: `https://<host>` |
| `fetch_orgs` | `true` | `false` = login-only, no org groups, one fewer hop. `true` needs a scope that reads orgs (`read:org`, `write:org`, `admin:org` or `user`), else `validate`/`open` refuse it |
| `ca_cert_pem` | *(none)* | An extra trusted root (PEM) for a GHES behind an internal CA (see below) |

The config is `deny_unknown_fields` (a typo fails loudly at boot). Every refusal is the contract's
instance-relative line, `settings.<path>: <reason>` (`settings: <reason>` for the document), and
never quotes a value: a mistyped value is written `***` (`settings.client_id: invalid type: integer
\`***\`, expected a string`). A client secret that is not UTF-8 answers
`secrets: \`client_secret\` is not UTF-8`.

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
`x-busbar-principal-format: github-v2` and required domain field `/api_base` so the host's
principal-transition gate can refuse activation against unreconciled persistent state.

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
cargo build --release        # produces the cdylib plugin (libbusbar_auth_github_plugin.{so,dylib,dll})
cargo clippy --all-targets -- -D warnings
cargo test
```

The `busbar-auth-github` crate (`auth-github/`) is the reusable logic (statically linkable);
`busbar-auth-github-plugin` (`auth-github-plugin/`) is the thin `cdylib` that exports the plugin's one symbol via `busbar_plugin_abi::export!`
(exporting `busbar_auth_github::PLUGIN`).

### ABI notes / caveats

- **PKCE.** GitHub supports S256 PKCE on the web authorization-code flow (2024+). The plugin mints
  the pair itself at begin: 32 bytes from the host `random` (a DRBG failure fails the begin), the
  `code_verifier` their unpadded base64url (43 characters), the `code_challenge` the host SHA-256 of
  it. The verifier is kept in the STATE answer core seals server side, laid out as `0x01` (version),
  `0x2B` (length 43), then the verifier; complete reads it from there alone, and a STATE without one
  is refused `SECURITY_CHECK`. Core's `L_CODE_CHALLENGE` / `L_CODE_VERIFIER` are not read. The
  challenge is always sent; a GitHub OAuth App that has not opted into PKCE simply ignores it, and
  the paired `code_verifier` rides the token exchange harmlessly.
- **Request headers on GET hops.** GitHub REST calls **require** an `Authorization: Bearer <token>`
  and a `User-Agent` header. The plugin sends the public ones (`User-Agent`, `Accept`) on the
  `/user` and `/user/orgs` hops and writes the bearer beside them. Headers are sanitized (CR/LF/NUL and hop-control headers rejected) and a
  hop only goes to a host on the allowlist built from the settings' URLs.
- **Credentials are the SDK chip's.** The client secret and the access token are
  `abi::sdk::cred::Cred`s: the secret goes out only as a sealed `FormBody` value, the token only as
  the sealed `authorization: Bearer` field, both written by the SDK at the wire and required to go
  out on a secured connection when their base is `https`. A received token body is wiped as soon
  as its step consumes it, before the next hop; the code, verifier and every hop answer are also
  wiped when they go, and nothing formats them.
- **`ca_cert_pem`.** The Statement declares two outbound `http` needs: one trusting
  `settings.ca_cert_pem` beside the public roots, one the public roots only. A config that names a
  `ca_cert_pem` goes out on the first, any other on the second; the host's connector does the TLS,
  and certificate validation is only widened, never disabled. A value with no PEM certificate in it
  is refused (`settings.ca_cert_pem: not a PEM certificate (no -----BEGIN CERTIFICATE----- line)`),
  and so is one written blank (`settings.ca_cert_pem: blank: omit it, or give a PEM certificate`).
- **Multi-hop flow state.** The access token is seen once (the token response) but is needed to
  authenticate both GETs, and the `/user` identity is needed at the `/user/orgs` step. Each flow
  (`LoginFlow`) owns this state, so concurrent logins never share a slot; a finished flow holds
  neither.
- **Org pages.** `/user/orgs` requests 100 orgs a page, following GitHub's `Link: rel="next"` on the
  `api_base` origin (a next link anywhere else is an outage, never followed, on every page), for at
  most **10 pages**. A page carrying more than the 100 entries it asked for is an outage. If a next
  link remains after the tenth page, or a `Link` field cannot be read, the user signs in with the
  groups read and the plugin logs a WARN that the org list was truncated (fail-safe: fewer roles,
  never more).
- **Kept reply fields.** Both needs keep (`KEEP_NAMED`) exactly the reply fields the login reads:
  `link`, `retry-after`, `x-ratelimit-remaining` and `x-ratelimit-reset`; no other far-end header
  reaches the plugin.
- **Reply cap.** Every hop's reply is capped at 256 KiB (`MAX_HOP_REPLY_BYTES`, the exchange's
  `reply_limit`); a reply past it ends the login as an outage.

## Tests

```bash
cargo test --workspace --locked
```

`auth-github-plugin/tests/suite.rs` runs the SDK auth and `migrate` suites (`busbar-plugin-test`) on the
linked plugin and, in CI, its release cdylib. The hop machine is tested sans-IO in `auth-github/src/login/tests.rs`,
the pure helpers in `auth-github/src/tests.rs`, and `tests/abi_scan.rs` holds R131 (no `unsafe` outside
`busbar-ffi`) over the repository.

## License

Apache-2.0. See [LICENSE](LICENSE).

The GitHub browser-login flow through a booted core is tested in core's QA suite
(`dist/default/tests/auth_github_login_flow.rs`, GetBusbar/busbar#217), not here.
