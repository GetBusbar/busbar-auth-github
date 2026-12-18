// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **GitHub-OAuth login module** for busbar: a login-capable auth PLUGIN (kind auth, REDIRECT login) that
//! establishes identity from a GitHub sign-in. Unlike the OIDC module, GitHub issues an OPAQUE access token
//! and NO `id_token` JWT, so there is nothing to verify offline against a JWKS: identity comes from GitHub's
//! REST API (`/user`, `/user/memberships/orgs`).
//!
//! ## The hop sequence
//!
//! 1. `login` BEGIN: the GitHub authorize URL (`client_id`, `redirect_uri`, `scope`, `state`, PKCE
//!    `code_challenge`+`S256`). The plugin echoes the host's state key, generates its PKCE pair using host
//!    `random` and `digest`, and returns the verifier in STATE.
//! 2. `login` COMPLETE: the callback's `code` + `redirect_uri` + `code_verifier` (from STATE) → `POST`
//!    `.../login/oauth/access_token`, its `client_secret` field the secret the config's `/client_secret`
//!    handle names.
//! 3. The token response → `GET .../user`, bearer-authenticated.
//! 4. The `/user` response → `GET .../user/memberships/orgs`. When `fetch_orgs = false`, the login
//!    finishes here with the user subject and grant.
//! 5. The `/user/memberships/orgs` response → the user subject and grant plus provider-scoped numeric
//!    organization grants.
//!
//! The module asserts IDENTITY only; busbar's `auth.role_bindings.github:` resolves those groups to policy
//! AFTER. Every hop is a FETCH need: core's connector does the TLS, the egress judgement and the transport
//! policy; `check` declares the configured FETCH endpoints ([`plugin`]). The plugin can report a provider
//! retry delay as a fact on a FAILED answer for the host to interpret.
//!
//! [`login`] is the sans-IO step machine, [`settings`] the config reader, [`plugin`] the kind impl and the
//! `typed_plugin!` line.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

pub(crate) mod login;
pub(crate) mod plugin;
pub(crate) mod settings;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{value::MapAccessDeserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use sonic_rs::JsonValueTrait;
use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

pub use plugin::PLUGIN;

/// The default OAuth scopes requested: `read:org` (to enumerate the caller's org memberships → groups)
/// and `read:user` (the profile `/user` read). Operators can override via `scopes`; the login asks for the
/// configured scopes plus any the host requests at begin time.
fn default_scopes() -> Vec<String> {
    vec!["read:org".to_string(), "read:user".to_string()]
}
/// Default REST API base (`api.github.com`). Overridden for GitHub Enterprise Server (GHES), whose
/// REST API lives at `https://<host>/api/v3`.
fn default_api_base() -> String {
    "https://api.github.com".to_string()
}
/// Default web base of the authorize and token endpoints (`github.com`). Each is overridden to
/// `https://<host>` for GHES.
fn default_web_base() -> String {
    "https://github.com".to_string()
}
fn default_true() -> bool {
    true
}

/// A secret position as core's binder wrote it (`{"$secret": n}`, IF §12.7): the handle the plugin asks
/// custody for. Never the secret itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    /// The 1-based handle.
    #[serde(rename = "$secret")]
    pub n: u32,
}

/// A trust-anchor position as core's binder wrote it (`{"$trust": n}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustRef {
    /// The 1-based handle.
    #[serde(rename = "$trust")]
    pub n: u32,
}

/// The operator's settings for this instance, as core's binder hands them to `check` and `open` (its secret
/// and trust positions already replaced by handles).
///
/// `#[serde(deny_unknown_fields)]` makes a typo'd/stray operator key a loud refusal, never a silent no-op.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitHubConfig {
    /// The GitHub OAuth App / GitHub App **client id** (required). Presented on the authorize URL and
    /// the token exchange. The matching client SECRET is never here: it is the `client_secret` handle.
    pub client_id: String,
    /// OAuth scopes to request. Default `["read:org", "read:user"]`. `read:org` allows the plugin
    /// to look up organization memberships. With `fetch_orgs` set to `false`, you can omit `read:org`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// REST API base, e.g. `https://api.github.com`; for **GitHub Enterprise Server**
    /// `https://<ghes-host>/api/v3`.
    #[serde(default = "default_api_base")]
    pub api_base: String,
    /// Web base for the **authorize** endpoint. Default `https://github.com`. For GHES set to
    /// `https://<ghes-host>`.
    #[serde(default = "default_web_base")]
    pub authorize_base: String,
    /// Web base for the **token** endpoint, e.g. `https://github.com`; for GHES `https://<ghes-host>`.
    #[serde(default = "default_web_base")]
    pub token_base: String,
    /// Whether to chain `/user/memberships/orgs` and populate immutable organization grants. Default `true`.
    /// `false` skips the organization membership lookup and returns the user subject and grant
    /// from `/user`.
    #[serde(default = "default_true")]
    pub fetch_orgs: bool,
    /// Trust handle bound from `settings.ca_cert_pem`. Core uses the instance's PEM roots as the sole
    /// trust anchors for certificate-chain verification on FETCH requests carrying this handle.
    #[serde(default, deserialize_with = "optional_object")]
    pub ca_cert_pem: Option<TrustRef>,
    /// Secret handle bound from the OAuth client secret reference in `settings.client_secret`.
    #[serde(deserialize_with = "required_object")]
    pub client_secret: SecretRef,
}

/// One GitHub hop as the step machine describes it: method, absolute URL, the form fields and the public
/// headers. The client secret is NOT in `form`: the driver writes it last, as `client_secret`, into the
/// one hop that has a form (the token exchange). Not `Clone`: a hop's form holds the callback's code and
/// verifier, and there is one copy of each.
#[derive(Debug)]
pub(crate) struct HopSpec {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The absolute URL.
    pub url: String,
    /// The `application/x-www-form-urlencoded` fields (empty for a GET).
    pub form: Vec<(&'static str, SecureVec)>,
    /// The public request headers (lowercase names).
    pub headers: &'static [(&'static str, &'static str)],
}

/// The token exchange path.
pub(crate) const TOKEN_PATH: &str = "/login/oauth/access_token";
/// The profile path.
pub(crate) const USER_PATH: &str = "/user";
/// The organization listing path.
pub(crate) const ORGS_PATH: &str = "/user/memberships/orgs";

/// The token endpoint URL (`{token_base}/login/oauth/access_token`).
pub(crate) fn token_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.token_base.trim_end_matches('/'), TOKEN_PATH].concat()
}
/// The `/user` endpoint URL (`{api_base}/user`).
pub(crate) fn user_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.api_base.trim_end_matches('/'), USER_PATH].concat()
}
/// First page of active memberships for OAuth App and GitHub App user tokens. GitHub
/// paginates this list (30 entries a page by default; `per_page=100` is its most). The login follows
/// each page's `Link: rel="next"` ([`busbar_plugin_sdk::http1::link_with_rel`]) on the API's origin, up to
/// [`login::MAX_ORG_PAGES`] pages, each subject to the reply byte cap and to [`ORGS_PER_PAGE`]
/// entries; past that the org list is logged as truncated.
pub(crate) fn orgs_endpoint(cfg: &GitHubConfig) -> String {
    const _: () = assert!(
        ORGS_PER_PAGE == 100,
        "the first page's query names ORGS_PER_PAGE"
    );
    [
        cfg.api_base.trim_end_matches('/'),
        ORGS_PATH,
        "?state=active&per_page=100",
    ]
    .concat()
}

/// The org entries one `/user/memberships/orgs` page is asked for (`per_page`, GitHub's most). A page that
/// carries more is no answer GitHub gives to that request: [`parse_org_groups_into`] refuses it, which
/// bounds the groups one login can assert at [`login::MAX_ORG_PAGES`] pages of this many.
pub(crate) const ORGS_PER_PAGE: usize = 100;

/// Whether `s` is a valid RFC 6749 S3.3 scope-token: `1*( %x21 / %x23-5B / %x5D-7E )`.
pub(crate) fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

/// The scopes the authorize URL asks for, lent: the configured ones then `extra` (the host's requested
/// scopes), order preserved, each once. An `extra` that is not a valid RFC 6749 scope-token is dropped
/// (defence-in-depth: the host is trusted, but a malformed scope must not reach the authorize URL).
fn scopes<'a>(cfg: &'a GitHubConfig, extra: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    let mut scopes = Vec::with_capacity(cfg.scopes.len());
    for s in cfg.scopes.iter().map(String::as_str).chain(extra) {
        if is_scope_token(s) && seen.insert(s) {
            scopes.push(s);
        }
    }
    scopes
}

/// The length of `s` once percent-encoded for a URL query value: RFC 3986 unreserved bytes stay literal,
/// every other byte becomes three.
fn pct_len(s: &str) -> usize {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                1
            } else {
                3
            }
        })
        .sum()
}

/// Build the GitHub **authorization-code** authorize URL: `response_type=code`, `client_id`,
/// `redirect_uri`, `scope` (the configured scopes, plus `extra_scopes`: the host's requested scopes),
/// `state` (core's state key), and PKCE `code_challenge` (the plugin's S256 of its own verifier) +
/// `code_challenge_method=S256`. Structurally cannot contain a `client_secret`: the begin path is public.
///
/// GitHub supports S256 PKCE on the web authorization-code flow (2024+); the plugin's `code_challenge` is
/// always sent. A GitHub OAuth App that has not opted into PKCE simply ignores it, and the paired
/// `code_verifier` still rides the token exchange harmlessly. See the crate README's PKCE note.
pub(crate) fn build_github_authorize_url<'a>(
    cfg: &'a GitHubConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    extra_scopes: impl IntoIterator<Item = &'a str>,
) -> String {
    const AUTHORIZE: &str = "/login/oauth/authorize?response_type=code&client_id=";
    const REDIRECT: &str = "&redirect_uri=";
    const SCOPE: &str = "&scope=";
    const SPACE: &str = "%20";
    const STATE: &str = "&state=";
    const CHALLENGE: &str = "&code_challenge=";
    const METHOD: &str = "&code_challenge_method=S256";
    let base = cfg.authorize_base.trim_end_matches('/');
    let scopes = scopes(cfg, extra_scopes.into_iter());
    let len = base.len()
        + AUTHORIZE.len()
        + pct_len(&cfg.client_id)
        + REDIRECT.len()
        + pct_len(redirect_uri)
        + SCOPE.len()
        + scopes
            .iter()
            .map(|s| pct_len(s) + SPACE.len())
            .sum::<usize>()
            .saturating_sub(SPACE.len())
        + STATE.len()
        + pct_len(state)
        + CHALLENGE.len()
        + pct_len(code_challenge)
        + METHOD.len();
    let mut url = String::with_capacity(len);
    url.push_str(base);
    url.push_str(AUTHORIZE);
    codec::push_percent_encoded(&mut url, cfg.client_id.as_bytes(), b"");
    url.push_str(REDIRECT);
    codec::push_percent_encoded(&mut url, redirect_uri.as_bytes(), b"");
    url.push_str(SCOPE);
    for (i, scope) in scopes.iter().enumerate() {
        if i > 0 {
            url.push_str(SPACE);
        }
        codec::push_percent_encoded(&mut url, scope.as_bytes(), b"");
    }
    url.push_str(STATE);
    codec::push_percent_encoded(&mut url, state.as_bytes(), b"");
    url.push_str(CHALLENGE);
    codec::push_percent_encoded(&mut url, code_challenge.as_bytes(), b"");
    url.push_str(METHOD);
    url
}

/// Build the token-exchange hop: `POST` to the token endpoint with `client_id`, `code`, `redirect_uri`, and
/// the PKCE `code_verifier` read back from STATE. The driver appends the required `client_secret`.
///
/// GitHub's token endpoint answers `application/x-www-form-urlencoded` UNLESS the request sends
/// `Accept: application/json`, which this hop sends. [`parse_access_token`] still reads BOTH shapes,
/// for a GitHub App or GHES that answers the form anyway. The form is 1.5.5's, byte for byte (no
/// `grant_type`: GitHub's endpoint does not ask for it).
pub(crate) fn build_token_exchange(
    cfg: &GitHubConfig,
    code: SecureVec,
    redirect_uri: &str,
    code_verifier: &str,
) -> HopSpec {
    HopSpec {
        method: "POST",
        url: token_endpoint(cfg),
        form: vec![
            ("client_id", SecureVec::from(cfg.client_id.as_bytes())),
            ("code", code),
            ("redirect_uri", SecureVec::from(redirect_uri.as_bytes())),
            ("code_verifier", SecureVec::from(code_verifier.as_bytes())),
        ],
        headers: &[("accept", "application/json")],
    }
}

/// The public request headers of an authenticated GitHub REST hop: the mandatory `User-Agent`
/// (GitHub rejects a UA-less request) and the `Accept` GitHub recommends. Its `Authorization:
/// Bearer <token>` is the driver's, written beside them.
pub(crate) const REST_HEADERS: &[(&str, &str)] = &[
    ("user-agent", "busbar"),
    ("accept", "application/vnd.github+json"),
];

/// The GET hop of an authenticated GitHub REST read (`/user`, a `/user/memberships/orgs` page) at `url`, with
/// [`REST_HEADERS`]; the bearer is written in when it is sent.
pub(crate) fn rest_get(url: String) -> HopSpec {
    HopSpec {
        method: "GET",
        url,
        form: Vec::new(),
        headers: REST_HEADERS,
    }
}

/// A GitHub `/user` profile, reduced to what identity needs.
#[derive(Debug, PartialEq)]
pub(crate) struct GhUser {
    /// The GitHub username (`login`), retained only as display metadata.
    pub login: String,
    /// The IMMUTABLE numeric account id. A `login` can be renamed, released and re-registered by
    /// someone else; this cannot. Used in the provider-qualified subject and user grant so operators have
    /// something stable to bind to — see [`build_principal`].
    pub id: u64,
    /// Optional display name.
    pub name: Option<String>,
}

/// Borrow all three fields from the same guarded JSON decode.
#[derive(Deserialize)]
struct TokenWire<'a> {
    #[serde(borrow)]
    access_token: Option<&'a str>,
    #[serde(borrow)]
    token_type: Option<&'a str>,
    #[serde(borrow)]
    error: Option<&'a str>,
}

/// The reason a successful HTTP response supplied no usable token.
pub(crate) enum TokenError {
    /// A provider error, including GitHub's HTTP 200 refusals.
    Provider(SecureVec),
    /// Missing or malformed token, or an unsupported token type.
    Malformed,
}

/// Decode a JSON or form reply once. An explicit provider error takes precedence over a token.
/// JSON arrays cannot fall through to form decoding. Token and error bytes stay in wiping custody.
pub(crate) fn parse_access_token(body: &str) -> Result<SecureVec, TokenError> {
    use TokenError::{Malformed, Provider};

    let trimmed = body.trim();
    if trimmed.starts_with('[') {
        return Err(Malformed);
    }
    if trimmed.starts_with('{') {
        let mut decoded = SecureVec::zeroed(trimmed.len());
        let wire: TokenWire<'_> = sonic_rs::from_slice_borrowed(trimmed.as_bytes(), &mut decoded)
            .map_err(|_| Malformed)?;
        if let Some(error) = wire.error {
            return Err(Provider(SecureVec::from(error.as_bytes())));
        }
        if wire
            .token_type
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return Err(Malformed);
        }
        return wire
            .access_token
            .filter(|t| !t.is_empty())
            .map(|token| SecureVec::from(token.as_bytes()))
            .ok_or(Malformed);
    }
    let mut token = None;
    let mut bearer = true;
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, val) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded;
        let name = if name.contains(['%', '+']) {
            decoded = codec::percent_decode_lossy(name.as_bytes(), true);
            decoded.as_slice()
        } else {
            name.as_bytes()
        };
        match name {
            b"access_token" if token.is_none() => {
                let val = codec::percent_decode_lossy(val.as_bytes(), true);
                if !val.as_slice().is_empty() {
                    token = Some(val);
                }
            }
            b"token_type"
                if !codec::percent_decode_lossy(val.as_bytes(), true)
                    .as_slice()
                    .eq_ignore_ascii_case(b"bearer") =>
            {
                // A later provider error still determines the refusal.
                bearer = false;
            }
            b"error" if !val.is_empty() => {
                return Err(Provider(codec::percent_decode_lossy(val.as_bytes(), true)));
            }
            _ => {}
        }
    }
    token.filter(|_| bearer).ok_or(Malformed)
}

/// Validate the raw credential using the RFC 6750 §2.1 `b64token` grammar.
fn valid_bearer_token(bytes: &[u8]) -> bool {
    let padding_start = bytes
        .iter()
        .position(|&byte| byte == b'=')
        .unwrap_or(bytes.len());
    let (token, padding) = bytes.split_at(padding_start);
    !token.is_empty()
        && token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(byte))
        && padding.iter().all(|&byte| byte == b'=')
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

/// Deserialize a record from named fields in a JSON object.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn required_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Object::<T>::deserialize(deserializer).map(|Object(value)| value)
}

fn optional_object<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Object<T>>::deserialize(deserializer).map(|object| object.map(|Object(value)| value))
}

/// The `/user` members identity reads, each as whatever JSON value the reply carried (so a member of the
/// wrong type reads as absent, as it always did).
#[derive(Deserialize)]
struct UserWire {
    login: Option<sonic_rs::Value>,
    id: Option<sonic_rs::Value>,
    name: Option<sonic_rs::Value>,
}

/// Parse a GitHub `/user` response body into a [`GhUser`]. Fail-CLOSED: a missing, empty or
/// foreign `login` (any character but GitHub's, over [`MAX_LOGIN_BYTES`]), a missing numeric `id`,
/// or non-JSON yields `None` (the caller's outage). A `name` holding a control, a Unicode format
/// character (`General_Category=Cf`, so also the invisible ZWNJ/ZWJ joiners: the name is display
/// text an admin compares by eye) or a line/paragraph separator is not taken (the login is shown
/// instead); a longer one than [`MAX_NAME_CHARS`] is cut.
pub(crate) fn parse_user(body: &str) -> Option<GhUser> {
    let Object(wire): Object<UserWire> = sonic_rs::from_str(body.trim()).ok()?;
    gh_user(
        wire.login.as_ref().and_then(|v| v.as_str()),
        wire.id.as_ref().and_then(|v| v.as_u64()),
        wire.name.as_ref().and_then(|v| v.as_str()),
    )
}

/// The [`GhUser`] of a `/user` reply's `login`, `id` and `name` members (see [`parse_user`]).
fn gh_user(login: Option<&str>, id: Option<u64>, name: Option<&str>) -> Option<GhUser> {
    let login = login.filter(|s| plain_login(s))?;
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
        .map(|s| {
            let end = s
                .char_indices()
                .nth(MAX_NAME_CHARS)
                .map_or(s.len(), |(at, _)| at);
            s[..end].to_string()
        });
    Some(GhUser {
        login: login.to_string(),
        id,
        name,
    })
}

const IDENTITY_PREFIX: &str = "github-v2:";
const USER_IDENTITY_KIND: &str = ":user:";
const ORG_IDENTITY_KIND: &str = ":org:";

/// The bytes an identity adds around its domain at most: `github-v2:` and `:user:` (16) plus a
/// `u64` id's 20 digits. A domain whose identity could not be measured in a `u32` is refused.
const MAX_IDENTITY_FRAME: usize =
    IDENTITY_PREFIX.len() + USER_IDENTITY_KIND.len() + u64::MAX.ilog10() as usize + 1;

fn parse_http_base(raw: &str) -> Option<url::Url> {
    // Reject syntax the URL parser would silently trim or repair before checking the host and port.
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let (_, rest) = raw.split_once(':')?;
    let rest = rest.strip_prefix("//")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return None;
    }
    url::Url::parse(raw)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
}

/// The provider namespace used by immutable account and organization identities.
/// API base includes the GHES deployment path; client IDs and mutable names are not domains.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct IdentityDomain(String);

impl IdentityDomain {
    #[cfg(test)]
    fn from_api_base(raw: &str) -> Option<Self> {
        let url = parse_http_base(raw)?;
        Self::canonical_api_base(&url).map(|(_, domain)| domain)
    }

    /// Derive the endpoint base and namespace from the same canonical HTTP(S) URL.
    fn canonical_api_base(url: &url::Url) -> Option<(&str, Self)> {
        use base64::Engine;
        if !url.username().is_empty()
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
        Some((
            canonical,
            Self(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canonical)),
        ))
    }

    /// The immutable account subject, also emitted as its explicit user grant identity.
    pub fn user(&self, id: u64) -> String {
        self.identity(USER_IDENTITY_KIND, id)
    }

    /// The immutable organization grant identity.
    pub fn org(&self, id: u64) -> String {
        self.identity(ORG_IDENTITY_KIND, id)
    }

    /// `github-v2:<domain><kind><id>`, in one allocation (a `format!` estimate regrows it).
    fn identity(&self, kind: &str, id: u64) -> String {
        use std::fmt::Write as _;
        let mut s =
            String::with_capacity(IDENTITY_PREFIX.len() + self.0.len() + kind.len() + digits(id));
        s.push_str(IDENTITY_PREFIX);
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

/// Only an active membership can confer a grant, even if a subsequent page loses the filter.
#[derive(Deserialize)]
struct MembershipWire {
    state: String,
    organization: Object<OrgWire>,
}

/// The nested organization, with the immutable ID and display login.
#[derive(Deserialize)]
struct OrgWire {
    login: Option<sonic_rs::Value>,
    id: Option<sonic_rs::Value>,
}

impl OrgWire {
    /// The entry's positive numeric id, when its login is a plain GitHub login (checked, never emitted).
    fn id(&self) -> Option<u64> {
        self.login
            .as_ref()
            .and_then(|v| v.as_str())
            .filter(|s| plain_login(s))?;
        self.id
            .as_ref()
            .and_then(|v| v.as_u64())
            .filter(|id| *id != 0)
    }
}

/// One `/user/memberships/orgs` page's ids, staged on the stack. Each entry is judged as the decoder reaches it, so a
/// malformed entry or one past [`ORGS_PER_PAGE`] stops the decode before the rest is materialised.
struct OrgPage {
    ids: [u64; ORGS_PER_PAGE],
    len: usize,
}

impl<'de> Deserialize<'de> for OrgPage {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PageVisitor;

        impl<'de> Visitor<'de> for PageVisitor {
            type Value = OrgPage;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON array of at most 100 organizations")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<OrgPage, A::Error> {
                let mut page = OrgPage {
                    ids: [0; ORGS_PER_PAGE],
                    len: 0,
                };
                while let Some(Object(membership)) = seq.next_element::<Object<MembershipWire>>()? {
                    if membership.state != "active" {
                        return Err(A::Error::custom(
                            "expected an active organization membership",
                        ));
                    }
                    let Object(org) = membership.organization;
                    let slot = page
                        .ids
                        .get_mut(page.len)
                        .ok_or_else(|| A::Error::custom("more organizations than a page holds"))?;
                    *slot = org
                        .id()
                        .ok_or_else(|| A::Error::custom("a malformed organization"))?;
                    page.len += 1;
                }
                Ok(page)
            }
        }

        deserializer.deserialize_seq(PageVisitor)
    }
}

/// The org ids a login read, in first-seen order, each once; `seen` makes the membership test O(log n).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct OrgIds {
    ids: Vec<u64>,
    seen: BTreeSet<u64>,
}

impl OrgIds {
    fn insert(&mut self, id: u64) {
        if self.seen.insert(id) {
            self.ids.push(id);
        }
    }

    /// The ids, in first-seen order.
    #[cfg(test)]
    pub(crate) fn as_slice(&self) -> &[u64] {
        &self.ids
    }

    pub(crate) fn into_vec(self) -> Vec<u64> {
        self.ids
    }
}

/// Parse one bounded organization page into immutable positive numeric IDs, appended to `groups` (left
/// as it was when the page is refused). An id `groups` already holds is not appended again: an org that
/// moves between offset pages while they are read, or a page read twice, is still one grant.
/// The login is checked as profile metadata but never emitted as an authorization role.
/// Any malformed entry refuses the whole page; a valid empty page has no org grants.
pub(crate) fn parse_org_groups_into(body: &str, groups: &mut OrgIds) -> Option<()> {
    // The whole page is judged before any id reaches the accumulated groups.
    let page: OrgPage = sonic_rs::from_str(body.trim()).ok()?;
    for &id in page.ids.get(..page.len)? {
        groups.insert(id);
    }
    Some(())
}

/// The identity a login reached: the subject, the display name and the roles (groups) the immutable
/// numeric ids make. What core reads back as ID_SUBJECT, ID_CLAIM(`name`) and ID_GROUP*.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Principal {
    /// The subject: `github-v2:<domain>:user:<id>`.
    pub id: String,
    /// The display name (the profile name, else the login).
    pub name: String,
    /// One `github-v2:<domain>:org:<id>` per organization.
    org_groups: Vec<String>,
}

impl Principal {
    /// The explicit user grant, followed by one grant per organization.
    pub(crate) fn groups(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.org_groups.iter().map(String::as_str))
    }
}

/// Assemble immutable, provider-qualified identity and grant IDs. User and organization
/// logins are display metadata only: no historical handle/slug identity fallback is emitted.
/// Existing persistent state requires the host's cold principal transition and explicit
/// organization-binding reconciliation before this format is activated.
pub(crate) fn build_principal(
    domain: &IdentityDomain,
    user: GhUser,
    org_ids: Vec<u64>,
) -> Principal {
    let mut org_groups = Vec::with_capacity(org_ids.len());
    org_groups.extend(org_ids.into_iter().map(|id| domain.org(id)));
    Principal {
        id: domain.user(user.id),
        name: user.name.unwrap_or(user.login),
        org_groups,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod credential_custody;
