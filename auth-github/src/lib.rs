// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **GitHub-OAuth login module** for busbar — a login-capable auth PLUGIN that establishes identity
//! from a GitHub sign-in. Unlike the OIDC module, GitHub issues an OPAQUE access token and NO
//! `id_token` JWT, so there is nothing to verify offline against a JWKS: identity comes from GitHub's
//! REST API (`/user`, `/user/orgs`).
//!
//! ## The hop sequence
//!
//! 1. `begin_login`: the GitHub authorize URL (`client_id`, `redirect_uri`, `scope`, `state`, PKCE
//!    `code_challenge`+`S256`). NO `client_secret`.
//! 2. The callback's `code` + `redirect_uri` + `code_verifier` → a [`LoginHop`]: `POST` to
//!    `.../login/oauth/access_token`, its `client_secret` field named by `secret_form_field`.
//! 3. The token response → `GET .../user`, bearer-authenticated.
//! 4. The `/user` response → `GET .../user/orgs` (skipped when `fetch_orgs = false`, in which case
//!    identity is established here).
//! 5. The `/user/orgs` response → provider-scoped numeric user and organization
//!    groups.
//!
//! The module asserts IDENTITY only; busbar's `auth.role_bindings.github:` resolves those groups to
//! policy AFTER.
//!
//! ## The plugin runs its own hops
//!
//! The plugin holds its own client secret and runs the hop chain itself over its own need
//! ([`login`]: the step machine, driven over a one-shot pending exchange, which injects the secret
//! into the named form field; [`guard`]: the hop guard). [`door`] is the auth
//! kind's door over it: a compiled-in build links [`door::door`], and the `busbar-auth-github-plugin`
//! image exports it. The `build_*` helpers below DESCRIBE each hop as the contract's [`LoginHop`];
//! [`login`] renders and sends it.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod door;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod guard;
// busbar:request-path
pub(crate) mod cold;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod login;
pub(crate) mod reply_probe;
// Boot-time settings reading: cold, so it carries no request-path marker.
pub(crate) mod settings;

use busbar_contract::abi::sdk::cred::{json_text_members, Cred};
use busbar_contract::auth::{LoginHop, Principal};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

/// The default OAuth scopes requested: `read:org` (to enumerate the caller's org memberships → groups)
/// and `read:user` (the profile `/user` read). Operators can override via `scopes`; the door asks
/// for the configured scopes plus any the host requests at begin time.
fn default_scopes() -> Vec<String> {
    vec!["read:org".to_string(), "read:user".to_string()]
}
/// Default REST API base (`api.github.com`). Overridden for GitHub Enterprise Server (GHES), whose
/// REST API lives at `https://<host>/api/v3`.
fn default_api_base() -> String {
    "https://api.github.com".to_string()
}
/// The public GitHub web base shared by the authorize and token endpoint defaults (both `github.com`;
/// each is overridden to `https://<host>` for GHES). Single source so the two defaults can't drift.
const GITHUB_WEB_BASE: &str = "https://github.com";
/// Default web base for the authorize endpoint (`github.com`). Overridden to `https://<host>` for GHES.
fn default_authorize_base() -> String {
    GITHUB_WEB_BASE.to_string()
}
/// Default web base for the token endpoint (`github.com`). Overridden to `https://<host>` for GHES.
fn default_token_base() -> String {
    GITHUB_WEB_BASE.to_string()
}
fn default_true() -> bool {
    true
}

/// The operator's `auth.modules.github.config` (equivalently the `browser_login`-bearing chain
/// entry's config) settings, deserialized from the JSON the engine passes to the plugin's `open`.
///
/// `#[serde(deny_unknown_fields)]` makes a typo'd/stray operator key a loud boot failure, never a
/// silent no-op. [`login::GithubLogin::open`] further refuses a `token_base` or `api_base` not
/// written out (the hop allowlist is built only from the URLs in the settings) and a
/// `ca_cert_pem` that is no PEM certificate. The confidential-client `client_secret` is DELIBERATELY absent: the kernel
/// resolves `browser_login.client_secret` and hands it to the plugin beside the settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitHubConfig {
    /// The GitHub OAuth App / GitHub App **client id** (required). Presented on the authorize URL and
    /// the token exchange. The matching client SECRET is never here.
    pub client_id: String,
    /// OAuth scopes to request. Default `["read:org", "read:user"]`. `read:org` is what lets the org
    /// hop enumerate memberships into groups; drop it (and set `fetch_orgs: false`) for login-only.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// REST API base, e.g. `https://api.github.com`; for **GitHub Enterprise Server**
    /// `https://<ghes-host>/api/v3`. Must be written out in the settings (the parsed default is
    /// not on the hop allowlist, so `open` refuses settings without it).
    #[serde(default = "default_api_base")]
    pub api_base: String,
    /// Web base for the **authorize** endpoint. Default `https://github.com`. For GHES set to
    /// `https://<ghes-host>`.
    #[serde(default = "default_authorize_base")]
    pub authorize_base: String,
    /// Web base for the **token** endpoint, e.g. `https://github.com`; for GHES
    /// `https://<ghes-host>`. Must be written out in the settings, as `api_base`.
    #[serde(default = "default_token_base")]
    pub token_base: String,
    /// Whether to chain `/user/orgs` and populate immutable organization grants. Default `true`.
    /// `false` establishes identity from `/user` alone (no groups) and saves a hop.
    #[serde(default = "default_true")]
    pub fetch_orgs: bool,
    /// RETIRED: a GHES instance behind an internal CA is trusted through busbar's trust store
    /// (`advanced.tls.destinations: [{match: <ghes host>, trust_anchors: [...]}]`). A value here is
    /// refused at validate/open (BUSBAR-3415); `busbar --migrate-config` moves it.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// The authorize endpoint URL (`{authorize_base}/login/oauth/authorize`).
#[cfg(test)]
fn authorize_endpoint(cfg: &GitHubConfig) -> String {
    format!(
        "{}/login/oauth/authorize",
        cfg.authorize_base.trim_end_matches('/')
    )
}
/// The token endpoint URL (`{token_base}/login/oauth/access_token`).
fn token_endpoint(cfg: &GitHubConfig) -> String {
    [
        cfg.token_base.trim_end_matches('/'),
        "/login/oauth/access_token",
    ]
    .concat()
}
/// The `/user` endpoint URL (`{api_base}/user`).
fn user_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.api_base.trim_end_matches('/'), "/user"].concat()
}
/// The `/user/orgs` endpoint URL (`{api_base}/user/orgs?per_page=100`): its first page. GitHub
/// paginates this list (30 entries a page by default; `per_page=100` is its most). The login follows
/// each page's `Link: rel="next"` ([`read_link`]) on the API's origin, up to
/// [`login::MAX_ORG_PAGES`] pages, each subject to the reply byte cap and to [`ORGS_PER_PAGE`]
/// entries; past that the org list is logged as truncated.
fn orgs_endpoint(cfg: &GitHubConfig) -> String {
    const PAGE: &str = "/user/orgs?per_page=100";
    const _: () = assert!(
        ORGS_PER_PAGE == 100,
        "the first page's query names ORGS_PER_PAGE"
    );
    [cfg.api_base.trim_end_matches('/'), PAGE].concat()
}

/// The org entries one `/user/orgs` page is asked for (`per_page`, GitHub's most). A page that
/// carries more is no answer GitHub gives to that request: [`parse_org_groups`] refuses it, which
/// bounds the groups one login can assert at [`login::MAX_ORG_PAGES`] pages of this many.
pub(crate) const ORGS_PER_PAGE: usize = 100;

/// Percent-encode `s` for a URL QUERY-component value (RFC 3986 unreserved kept literal, everything
/// else `%`-escaped). Used only for the authorize URL; the token-exchange form is encoded by the
/// SDK's `FormBody`. The authorize URL is built with [`push_pct`]; this is its test oracle.
#[cfg(test)]
fn pct(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0x0f)]));
            }
        }
    }
    out
}

/// A byte RFC 3986 keeps literal in a query component (`unreserved`).
fn unreserved(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
}

/// The length of `s` percent-encoded ([`push_pct`]).
fn pct_len(s: &str) -> usize {
    s.bytes().map(|b| if unreserved(b) { 1 } else { 3 }).sum()
}

/// Append `s` to `out`, percent-encoded for a URL QUERY-component value (RFC 3986 unreserved kept
/// literal, everything else `%`-escaped).
fn push_pct(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        if unreserved(b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}

/// Whether `s` is a valid RFC 6749 S3.3 scope-token: `1*( %x21 / %x23-5B / %x5D-7E )`.
pub(crate) fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

/// The space-delimited `scope` value: the configured scopes plus `extra` (the host's requested scopes),
/// order preserved and de-duplicated. An extra scope that is not a valid RFC 6749 scope-token is
/// silently dropped (defence-in-depth: the host is trusted, but a malformed scope must not reach
/// the authorize URL).
#[cfg(test)]
fn scope_value<S: AsRef<str>>(cfg: &GitHubConfig, extra: impl IntoIterator<Item = S>) -> String {
    // A scope token holds no space, so the value written so far is searched split on spaces.
    let mut out = String::new();
    let mut add = |s: &str| {
        if is_scope_token(s) && !out.split(' ').any(|x| x == s) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
    };
    for s in &cfg.scopes {
        add(s);
    }
    for s in extra {
        add(s.as_ref());
    }
    out
}

/// The scopes [`scope_value`] joins, borrowed: the configured ones plus `extra`, order preserved,
/// de-duplicated, an `extra` that is not a scope-token dropped.
fn scopes_of<'a, S: AsRef<str>>(cfg: &'a GitHubConfig, extra: &'a [S]) -> Vec<&'a str> {
    let mut scopes: Vec<&str> = Vec::with_capacity(cfg.scopes.len() + extra.len());
    for s in cfg
        .scopes
        .iter()
        .map(String::as_str)
        .chain(extra.iter().map(|s| s.as_ref()))
    {
        if is_scope_token(s) && !scopes.contains(&s) {
            scopes.push(s);
        }
    }
    scopes
}

/// Build the GitHub **authorization-code** authorize URL: `response_type=code`, `client_id`,
/// `redirect_uri`, `scope` (the configured scopes, plus `extra_scopes`: the host's requested scopes), `state`, and PKCE `code_challenge` +
/// `code_challenge_method=S256`. Structurally cannot contain a `client_secret`: the begin path is
/// public.
///
/// GitHub supports S256 PKCE on the web authorization-code flow (2024+); the `code_challenge` the
/// kernel minted is always sent. A GitHub OAuth App that has not opted into PKCE simply ignores it, and the
/// paired `code_verifier` still rides the token exchange harmlessly. See the crate README's PKCE note.
pub(crate) fn build_github_authorize_url<S: AsRef<str>>(
    cfg: &GitHubConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    extra_scopes: impl IntoIterator<Item = S>,
) -> String {
    const AUTHORIZE: &str = "/login/oauth/authorize?response_type=code&client_id=";
    const REDIRECT: &str = "&redirect_uri=";
    const SCOPE: &str = "&scope=";
    const SPACE: &str = "%20";
    const STATE: &str = "&state=";
    const CHALLENGE: &str = "&code_challenge=";
    const METHOD: &str = "&code_challenge_method=S256";
    let base = cfg.authorize_base.trim_end_matches('/');
    let extra: Vec<S> = extra_scopes.into_iter().collect();
    let scopes = scopes_of(cfg, &extra);
    // The one allocation, sized exactly: the scopes join with a percent-encoded space.
    let len = base.len()
        + AUTHORIZE.len()
        + pct_len(&cfg.client_id)
        + REDIRECT.len()
        + pct_len(redirect_uri)
        + SCOPE.len()
        + scopes.iter().map(|s| pct_len(s)).sum::<usize>()
        + SPACE.len() * scopes.len().saturating_sub(1)
        + STATE.len()
        + pct_len(state)
        + CHALLENGE.len()
        + pct_len(code_challenge)
        + METHOD.len();
    let mut url = String::with_capacity(len);
    url.push_str(base);
    url.push_str(AUTHORIZE);
    push_pct(&mut url, &cfg.client_id);
    url.push_str(REDIRECT);
    push_pct(&mut url, redirect_uri);
    url.push_str(SCOPE);
    for (i, scope) in scopes.iter().enumerate() {
        if i > 0 {
            url.push_str(SPACE);
        }
        push_pct(&mut url, scope);
    }
    url.push_str(STATE);
    push_pct(&mut url, state);
    url.push_str(CHALLENGE);
    push_pct(&mut url, code_challenge);
    url.push_str(METHOD);
    url
}

/// [`build_github_authorize_url`] as it was built (`format!` over [`pct`] and [`scope_value`]):
/// the oracle its bytes are pinned to.
#[cfg(test)]
pub(crate) fn authorize_url_by_format(
    cfg: &GitHubConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    extra_scopes: &[String],
) -> String {
    format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        authorize_endpoint(cfg),
        pct(&cfg.client_id),
        pct(redirect_uri),
        pct(&scope_value(cfg, extra_scopes)),
        pct(state),
        pct(code_challenge),
    )
}

/// Build the token-exchange hop: `POST` to the token endpoint with `client_id`, `code`,
/// `redirect_uri`, and the PKCE `code_verifier`. The `client_secret` is an EMPTY placeholder keyed by
/// `secret_form_field`: [`login`]'s renderer seals the client secret (the chip's `Cred`) into that
/// slot of the form body (or drops the field when no secret was given).
///
/// GitHub's token endpoint answers `application/x-www-form-urlencoded` UNLESS the request sends
/// `Accept: application/json`, which this hop sends. [`parse_access_token`] still reads BOTH shapes,
/// for a GitHub App or GHES that answers the form anyway. The form is 1.5.5's, byte for byte (no
/// `grant_type`: GitHub's endpoint does not ask for it).
pub(crate) fn build_token_exchange(
    cfg: &GitHubConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> LoginHop {
    LoginHop {
        method: "POST".to_string(),
        url: token_endpoint(cfg),
        form: vec![
            ("client_id".to_string(), cfg.client_id.clone()),
            ("code".to_string(), code.to_string()),
            ("redirect_uri".to_string(), redirect_uri.to_string()),
            ("code_verifier".to_string(), code_verifier.to_string()),
            // Placeholder ONLY: the renderer overwrites this value with the held client secret.
            ("client_secret".to_string(), String::new()),
        ],
        secret_form_field: Some("client_secret".to_string()),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
    }
}

/// The public request headers of an authenticated GitHub REST hop: the mandatory `User-Agent`
/// (GitHub rejects a UA-less request) and the `Accept` GitHub recommends. Its `Authorization:
/// Bearer <token>` is the chip's, sealed in ahead of them when the hop is rendered.
pub(crate) fn userinfo_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".to_string(), "busbar".to_string()),
        (
            "Accept".to_string(),
            "application/vnd.github+json".to_string(),
        ),
    ]
}

/// Build the `/user` profile GET hop, with the `User-Agent` + `Accept` headers
/// ([`userinfo_headers`]); the bearer is sealed in when it is rendered.
pub(crate) fn build_userinfo_get(cfg: &GitHubConfig) -> LoginHop {
    LoginHop {
        method: "GET".to_string(),
        url: user_endpoint(cfg),
        form: Vec::new(),
        secret_form_field: None,
        headers: userinfo_headers(),
    }
}

/// Build the `/user/orgs` GET hop, with the same headers as [`build_userinfo_get`].
pub(crate) fn build_orgs_get(cfg: &GitHubConfig) -> LoginHop {
    LoginHop {
        method: "GET".to_string(),
        url: orgs_endpoint(cfg),
        form: Vec::new(),
        secret_form_field: None,
        headers: userinfo_headers(),
    }
}

/// Build the GET hop of a later `/user/orgs` page: `url` is the previous page's `Link: rel="next"`
/// (the login checks it is on the API's origin; the hop guard vets it as every hop), with the same
/// headers as [`build_orgs_get`].
pub(crate) fn build_orgs_page_get(url: &str) -> LoginHop {
    LoginHop {
        method: "GET".to_string(),
        url: url.to_string(),
        form: Vec::new(),
        secret_form_field: None,
        headers: userinfo_headers(),
    }
}

/// An RFC 7230 `tchar` ([`guard::is_tchar`]): what a link-param name or bare value is made of.
fn is_tchar(c: char) -> bool {
    u8::try_from(c).is_ok_and(guard::is_tchar)
}

/// Read an RFC 8288 `Link` field for its `rel="next"` link (`<url>; rel="next", ...`):
/// `Some(Some(target))` at the first link whose first `rel` names `next`, `Some(None)` when the
/// field is read to its end with none, `None` when it cannot be read before a next link is found
/// (not `<URI-Reference>` link-values with `;` params, separated by `,`). A `rel` may list several
/// relation types (`rel="next last"`); its name and value are matched ASCII case-insensitively.
/// Only a link's FIRST `rel` parameter counts (RFC 8288 §3.3), and a quoted value is read as one
/// quoted-string (a `;`, `,` or `<` inside it is not syntax).
pub(crate) fn read_link(link: &str) -> Option<Option<&str>> {
    const OWS: [char; 2] = [' ', '\t'];
    let mut rest = link;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(None);
        }
        let after = rest.strip_prefix('<')?;
        let close = after.find('>')?;
        let target = &after[..close];
        rest = &after[close + 1..];
        let mut rel: Option<bool> = None;
        loop {
            rest = rest.trim_start_matches(OWS);
            let Some(param) = rest.strip_prefix(';') else {
                break;
            };
            rest = param.trim_start_matches(OWS);
            let name_end = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
            let name = &rest[..name_end];
            if name.is_empty() {
                return None;
            }
            rest = rest[name_end..].trim_start_matches(OWS);
            let mut value = String::new();
            if let Some(v) = rest.strip_prefix('=') {
                rest = v.trim_start_matches(OWS);
                if let Some(quoted) = rest.strip_prefix('"') {
                    let mut chars = quoted.char_indices();
                    let mut end = None;
                    while let Some((at, c)) = chars.next() {
                        match c {
                            '\\' => value.push(chars.next()?.1),
                            '"' => {
                                end = Some(at);
                                break;
                            }
                            c => value.push(c),
                        }
                    }
                    rest = &quoted[end? + 1..];
                } else {
                    let end = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
                    value.push_str(&rest[..end]);
                    rest = &rest[end..];
                }
            }
            if rel.is_none() && name.eq_ignore_ascii_case("rel") {
                rel = Some(
                    value
                        .split_ascii_whitespace()
                        .any(|r| r.eq_ignore_ascii_case("next")),
                );
            }
        }
        if rel == Some(true) {
            return Some(Some(target.trim()));
        }
        rest = rest.trim_start_matches(OWS);
        if !(rest.is_empty() || rest.starts_with(',')) {
            return None;
        }
    }
}

/// A GitHub `/user` profile, reduced to what identity needs.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct GhUser {
    /// The GitHub username (`login`), retained only as display metadata.
    pub login: String,
    /// The IMMUTABLE numeric account id. A `login` can be renamed, released and re-registered by
    /// someone else; this cannot. Used in the provider-qualified subject and user grant so operators have something
    /// stable to bind to — see [`build_principal`].
    pub id: u64,
    /// Optional display name.
    pub name: Option<String>,
}

/// Parse the access token out of a token-endpoint response body, accepting BOTH the JSON shape
/// (`{"access_token": "..."}`) and the `application/x-www-form-urlencoded` shape
/// (`access_token=...&scope=...&token_type=bearer`) GitHub returns without an `Accept: application/json`
/// header. The SDK decodes the token into a wiping holder, then captures it as [`Cred`]; the response is
/// wiped when its step consumes it, before the next hop. Returns `None` when absent, which covers
/// GitHub's fail-CLOSED case where the token endpoint answers `HTTP 200` with an `{"error": "..."}`
/// body (a bad/expired code), so a missing token is never a success with an empty token. A JSON
/// array (the `/user/orgs` shape) is never a token response, so its text can never reach the form
/// branch.
///
/// A `token_type` other than `bearer` (ASCII case-insensitive) is a token this plugin does not
/// understand and so never presents (RFC 6749 §7.1): `None`. An absent `token_type` keeps GitHub's
/// bearer meaning.
pub(crate) fn parse_access_token(body: &str) -> Option<Cred> {
    let trimmed = body.trim();
    if trimmed.starts_with('[') {
        return None;
    }
    if trimmed.starts_with('{') {
        let [token, token_type] =
            json_text_members(trimmed.as_bytes(), ["access_token", "token_type"]).ok()?;
        if token_type.is_some_and(|t| !t.eq_ignore_ascii_case("bearer")) {
            return None;
        }
        return token.filter(|t| !t.is_empty()).map(|mut token| {
            Cred::captured(Zeroizing::new(std::mem::take(&mut *token).into_bytes()))
        });
    }
    let mut token = None;
    for pair in trimmed.split('&') {
        match pair.split_once('=') {
            Some(("access_token", val)) if token.is_none() => {
                let val = form_decode(val);
                if !val.is_empty() {
                    token = Some(Cred::captured(val));
                }
            }
            Some(("token_type", val)) if !form_decode(val).eq_ignore_ascii_case(b"bearer") => {
                return None;
            }
            _ => {}
        }
    }
    token
}

/// Minimal `application/x-www-form-urlencoded` value decode (`+` → space, `%XX` → byte), into a
/// buffer wiped on drop, sized once so no growth leaves a copy behind. Sufficient for a GitHub
/// access token / scope value; not a general-purpose decoder.
fn form_decode(s: &str) -> Zeroizing<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                busbar_contract::secure::append(&mut out, b" ");
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        busbar_contract::secure::append(&mut out, &[(h * 16 + l) as u8]);
                        i += 3;
                    }
                    _ => {
                        busbar_contract::secure::append(&mut out, &[bytes[i]]);
                        i += 1;
                    }
                }
            }
            b => {
                busbar_contract::secure::append(&mut out, &[b]);
                i += 1;
            }
        }
    }
    out
}

/// The most bytes a GitHub login (a user's or an org's) may hold here; GitHub's own limit is 39 (an
/// Enterprise Managed User's login adds a `_<shortcode>` suffix to it).
pub(crate) const MAX_LOGIN_BYTES: usize = 64;
/// The most characters of a profile `name` kept; a longer one is cut.
pub(crate) const MAX_NAME_CHARS: usize = 256;

/// Whether `login` is one a GitHub reply can carry: non-empty, at most [`MAX_LOGIN_BYTES`], and
/// only GitHub's login characters: ASCII letters, digits, `-` and `_` (the `_` of an Enterprise
/// Managed User's `<handle>_<shortcode>`). Hyphen placement is not judged: accounts that predate
/// GitHub's single-hyphen rule still sign in. Anything else (a control, a format or bidi
/// character, a separator, `/`, `:`, `@`, non-ASCII) is no login GitHub issues, so the reply
/// carrying it is foreign (the caller's outage), never an identity or a group.
fn plain_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= MAX_LOGIN_BYTES
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parse a GitHub `/user` response body into a [`GhUser`]. Fail-CLOSED: a missing, empty or
/// foreign `login` (any character but GitHub's, over [`MAX_LOGIN_BYTES`]), a missing numeric `id`,
/// or non-JSON yields `None` (the caller's outage). A `name` holding a control, a Unicode format
/// character (`General_Category=Cf`, so also the invisible ZWNJ/ZWJ joiners: the name is display
/// text an admin compares by eye) or a line/paragraph separator is not taken (the login is shown
/// instead); a longer one than [`MAX_NAME_CHARS`] is cut.
pub(crate) fn parse_user(body: &str) -> Option<GhUser> {
    let body = body.trim();
    match reply_probe::user(body) {
        Ok(members) => {
            let m = members?;
            gh_user(
                m.login.as_ref().and_then(reply_probe::Scalar::as_str),
                m.id.as_ref().and_then(reply_probe::Scalar::as_u64),
                m.name.as_ref().and_then(reply_probe::Scalar::as_str),
            )
        }
        Err(reply_probe::Unsure) => parse_user_value(body),
    }
}

/// [`parse_user`] over the body decoded as a `Value`: the decoder of a body the probe leaves to it.
fn parse_user_value(body: &str) -> Option<GhUser> {
    let v: Value = serde_json::from_str(body).ok()?;
    gh_user(
        v.get("login").and_then(Value::as_str),
        v.get("id").and_then(Value::as_u64),
        v.get("name").and_then(Value::as_str),
    )
}

/// The [`GhUser`] of a `/user` reply's `login`, `id` and `name` members (see [`parse_user`]).
fn gh_user(login: Option<&str>, id: Option<u64>, name: Option<&str>) -> Option<GhUser> {
    let login = login.filter(|s| plain_login(s))?.to_string();
    let id = id.filter(|id| *id != 0)?;
    let name = name
        .filter(|s| {
            !s.is_empty()
                && !s.chars().any(|c| {
                    c.is_control()
                        || matches!(
                            c,
                            // Unicode 17.0 General_Category=Cf, plus the line/paragraph separators.
                            '\u{00ad}'
                                | '\u{0600}'..='\u{0605}'
                                | '\u{061c}'
                                | '\u{06dd}'
                                | '\u{070f}'
                                | '\u{0890}'..='\u{0891}'
                                | '\u{08e2}'
                                | '\u{180e}'
                                | '\u{200b}'..='\u{200f}'
                                | '\u{2028}'..='\u{202e}'
                                | '\u{2060}'..='\u{2064}'
                                | '\u{2066}'..='\u{206f}'
                                | '\u{feff}'
                                | '\u{fff9}'..='\u{fffb}'
                                | '\u{110bd}'
                                | '\u{110cd}'
                                | '\u{13430}'..='\u{1343f}'
                                | '\u{1bca0}'..='\u{1bca3}'
                                | '\u{1d173}'..='\u{1d17a}'
                                | '\u{e0001}'
                                | '\u{e0020}'..='\u{e007f}'
                        )
                })
        })
        .map(|s| s.chars().take(MAX_NAME_CHARS).collect());
    Some(GhUser { login, id, name })
}

/// The bytes an identity adds around its domain at most: `github-v2:` and `:user:` (16) plus a
/// `u64` id's 20 digits. A domain whose identity could not be measured in a `u32` is refused.
const MAX_IDENTITY_FRAME: usize = "github-v2:".len() + ":user:".len() + 20;

/// The provider namespace used by immutable account and organization identities.
/// API base includes the GHES deployment path; client IDs and mutable names are not domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentityDomain(String);

impl IdentityDomain {
    /// Parse a configured API base into its canonical, path-safe identity namespace.
    /// Credentials, query strings, fragments and control bytes are not identity domains.
    pub fn from_api_base(base: &str) -> Option<Self> {
        use base64::Engine;
        if base.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        let url = url::Url::parse(base).ok()?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let canonical = url.as_str().trim_end_matches('/');
        let length =
            base64::encoded_len(canonical.len(), false)?.checked_add(MAX_IDENTITY_FRAME)?;
        u32::try_from(length).ok()?;
        Some(Self(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canonical),
        ))
    }

    /// The immutable account subject, also emitted as its explicit user grant identity.
    pub fn user(&self, id: u64) -> String {
        self.identity(":user:", id)
    }

    /// The immutable organization grant identity.
    pub fn org(&self, id: u64) -> String {
        self.identity(":org:", id)
    }

    /// `github-v2:<domain><kind><id>`, in one allocation (a `format!` estimate regrows it).
    fn identity(&self, kind: &str, id: u64) -> String {
        use std::fmt::Write as _;
        const PREFIX: &str = "github-v2:";
        let mut s = String::with_capacity(PREFIX.len() + self.0.len() + kind.len() + digits(id));
        s.push_str(PREFIX);
        s.push_str(&self.0);
        s.push_str(kind);
        // Writing a u64 into a String with room for it cannot fail or regrow.
        let _ = write!(s, "{id}");
        s
    }
}

/// The decimal digits of `n`.
fn digits(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

/// Parse one bounded organization page into immutable positive numeric IDs.
/// The login is checked as profile metadata but never emitted as an authorization role.
/// Any malformed entry refuses the whole page; a valid empty page has no org grants.
#[cfg(test)]
pub(crate) fn parse_org_groups(body: &str) -> Option<Vec<u64>> {
    let mut groups = Vec::new();
    parse_org_groups_into(body, &mut groups)?;
    Some(groups)
}

/// [`parse_org_groups`], the page's ids appended to `groups` (left as it was when the page is
/// refused).
pub(crate) fn parse_org_groups_into(body: &str, groups: &mut Vec<u64>) -> Option<()> {
    let body = body.trim();
    match reply_probe::org_ids(body, ORGS_PER_PAGE, plain_login, groups) {
        Ok(page) => page,
        Err(reply_probe::Unsure) => {
            let page = org_groups_value(body)?;
            groups.extend(page);
            Some(())
        }
    }
}

/// [`parse_org_groups`] over the page decoded as a `Value`: the decoder of a page the probe leaves
/// to it.
fn org_groups_value(body: &str) -> Option<Vec<u64>> {
    let v: Value = serde_json::from_str(body).ok()?;
    let orgs = v.as_array().filter(|orgs| orgs.len() <= ORGS_PER_PAGE)?;
    let mut groups = Vec::with_capacity(orgs.len());
    for org in orgs {
        org.get("login")
            .and_then(Value::as_str)
            .filter(|s| plain_login(s))?;
        groups.push(
            org.get("id")
                .and_then(Value::as_u64)
                .filter(|id| *id != 0)?,
        );
    }
    Some(groups)
}

/// Assemble immutable, provider-qualified identity and grant IDs. User and organization
/// logins are display metadata only: no historical handle/slug identity fallback is emitted.
/// Existing persistent state requires the host's cold principal transition and explicit
/// organization-binding reconciliation before this format is activated.
pub(crate) fn build_principal(
    domain: &IdentityDomain,
    user: &GhUser,
    org_ids: Vec<u64>,
) -> Principal {
    let mut p = Principal::from_id(domain.user(user.id));
    p.name = Some(user.name.clone().unwrap_or_else(|| user.login.clone()));
    p.roles = Vec::with_capacity(org_ids.len() + 1);
    p.roles.push(p.id.clone());
    p.roles.extend(org_ids.into_iter().map(|id| domain.org(id)));
    p
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod diagnostics;

/// The validated plugin entry and its generated registration descriptor.
pub use door::{door, MACRO_DOOR};
