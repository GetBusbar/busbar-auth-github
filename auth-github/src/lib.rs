// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **GitHub-OAuth login module** for busbar: a login-capable auth PLUGIN (kind auth, REDIRECT login) that
//! establishes identity from a GitHub sign-in. Unlike the OIDC module, GitHub issues an OPAQUE access token
//! and NO `id_token` JWT, so there is nothing to verify offline against a JWKS: identity comes from GitHub's
//! REST API (`/user`, `/user/orgs`).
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
//! 4. The `/user` response → `GET .../user/orgs`. When `fetch_orgs = false`, the login
//!    finishes here with the user subject and grant.
//! 5. The `/user/orgs` response → the user subject and grant plus provider-scoped numeric
//!    organization grants.
//!
//! The module asserts IDENTITY only; busbar's `auth.role_bindings.github:` resolves those groups to policy
//! AFTER. Every hop is a FETCH need: core's connector does the TLS, the egress judgement and the transport
//! policy; `check` declares the configured FETCH endpoints ([`plugin`]). The plugin can report a provider
//! retry delay as a fact on a FAILED answer for the host to interpret.
//!
//! [`login`] is the sans-IO step machine, [`settings`] the config reader, [`plugin`] the kind impl and the
//! `plugin!` line.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub(crate) mod login;
pub(crate) mod plugin;
pub(crate) mod settings;

use busbar_plugin_abi::secure::SecureVec;
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::Deserialize;
use sonic_rs::JsonValueTrait;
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
    /// Whether to chain `/user/orgs` and populate immutable organization grants. Default `true`.
    /// `false` skips the organization membership lookup and returns the user subject and grant
    /// from `/user`.
    #[serde(default = "default_true")]
    pub fetch_orgs: bool,
    /// Trust handle bound from `settings.ca_cert_pem`. Core uses the instance's PEM roots as the sole
    /// trust anchors for certificate-chain verification on FETCH requests carrying this handle.
    #[serde(default, deserialize_with = "optional_object")]
    pub ca_cert_pem: Option<TrustRef>,
    /// Secret handle bound from the OAuth client secret reference in `settings.client_secret`.
    /// If omitted, the token exchange omits the field.
    #[serde(default, deserialize_with = "optional_object")]
    pub client_secret: Option<SecretRef>,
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
pub(crate) const ORGS_PATH: &str = "/user/orgs";

/// The token endpoint URL (`{token_base}/login/oauth/access_token`).
pub(crate) fn token_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.token_base.trim_end_matches('/'), TOKEN_PATH].concat()
}
/// The `/user` endpoint URL (`{api_base}/user`).
pub(crate) fn user_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.api_base.trim_end_matches('/'), USER_PATH].concat()
}
/// The `/user/orgs` endpoint URL (`{api_base}/user/orgs?per_page=100`): its first page. GitHub
/// paginates this list (30 entries a page by default; `per_page=100` is its most). The login follows
/// each page's `Link: rel="next"` ([`read_link`]) on the API's origin, up to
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
        "?per_page=100",
    ]
    .concat()
}

/// The org entries one `/user/orgs` page is asked for (`per_page`, GitHub's most). A page that
/// carries more is no answer GitHub gives to that request: [`parse_org_groups_into`] refuses it, which
/// bounds the groups one login can assert at [`login::MAX_ORG_PAGES`] pages of this many.
pub(crate) const ORGS_PER_PAGE: usize = 100;

/// A byte RFC 3986 keeps literal in a query component (`unreserved`).
fn unreserved(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~')
}

/// The length of `s` percent-encoded ([`push_pct`]).
fn pct_len(s: &str) -> usize {
    s.bytes().map(|b| if unreserved(b) { 1 } else { 3 }).sum()
}

/// Append `s` to `out`, percent-encoded for a URL QUERY-component value (RFC 3986 unreserved kept literal,
/// everything else `%`-escaped). Used only for the authorize URL; the token-exchange form is encoded by
/// `url::form_urlencoded`.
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

/// The scopes the authorize URL asks for, lent: the configured ones then `extra` (the host's requested
/// scopes), order preserved, each once. An `extra` that is not a valid RFC 6749 scope-token is dropped
/// (defence-in-depth: the host is trusted, but a malformed scope must not reach the authorize URL).
fn scopes<'a>(
    cfg: &'a GitHubConfig,
    extra: impl Iterator<Item = &'a str> + Clone,
) -> impl Iterator<Item = &'a str> + Clone {
    let all = cfg.scopes.iter().map(String::as_str).chain(extra);
    all.clone()
        .enumerate()
        .filter(move |&(i, s)| is_scope_token(s) && !all.clone().take(i).any(|x| x == s))
        .map(|(_, s)| s)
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
    extra_scopes: impl IntoIterator<Item = &'a str, IntoIter: Clone>,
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
    // The one allocation, sized exactly: the scopes join with a percent-encoded space.
    let len = base.len()
        + AUTHORIZE.len()
        + pct_len(&cfg.client_id)
        + REDIRECT.len()
        + pct_len(redirect_uri)
        + SCOPE.len()
        + scopes
            .clone()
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
    push_pct(&mut url, &cfg.client_id);
    url.push_str(REDIRECT);
    push_pct(&mut url, redirect_uri);
    url.push_str(SCOPE);
    for (i, scope) in scopes.enumerate() {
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

/// Build the token-exchange hop: `POST` to the token endpoint with `client_id`, `code`, `redirect_uri`, and
/// the PKCE `code_verifier` (the plugin's, read back from STATE). The driver writes the client secret after them, as `client_secret`
/// (or leaves it out when the instance has none).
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

/// The GET hop of an authenticated GitHub REST read (`/user`, a `/user/orgs` page) at `url`, with
/// [`REST_HEADERS`]; the bearer is written in when it is sent.
pub(crate) fn rest_get(url: String) -> HopSpec {
    HopSpec {
        method: "GET",
        url,
        form: Vec::new(),
        headers: REST_HEADERS,
    }
}

/// An RFC 7230 `tchar`: what a link-param name or bare value is made of.
fn is_tchar(c: char) -> bool {
    u8::try_from(c).is_ok_and(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The encoded contents of a quoted Link parameter and the rest after its closing quote.
fn quoted_link_param(param: &str) -> Option<(&str, &str)> {
    let mut chars = param.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((&param[..at], &param[at + 1..])),
            '\\' => {
                // An escaped character belongs to the value even when it is a quote or backslash.
                chars.next()?;
            }
            _ => {}
        }
    }
    None
}

/// Read an RFC 8288 `Link` field for its `rel="next"` link (`<url>; rel="next", ...`):
/// `Some(Some(target))` for the first unanchored link whose first `rel` names `next`, `Some(None)`
/// for a readable field with no such link, and `None` if any part of the field is unreadable.
/// A `rel` may list several relation types (`rel="next last"`). Its name and value are matched
/// ASCII case-insensitively.
/// Each link requires a `rel` parameter with at least one relation type. Only the first `rel`
/// counts (RFC 8288 §3.3), and a quoted value is read as one quoted-string.
/// Links with an `anchor` parameter are skipped (RFC 8288 §3.2).
pub(crate) fn read_link(link: &str) -> Option<Option<&str>> {
    const OWS: [char; 2] = [' ', '\t'];
    let mut rest = link;
    let mut next = None;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        if rest.is_empty() {
            return Some(next);
        }
        let after = rest.strip_prefix('<')?;
        let close = after.find('>')?;
        let target = &after[..close];
        rest = &after[close + 1..];
        let mut rel: Option<bool> = None;
        let mut anchored = false;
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
            let mut value = "";
            if let Some(v) = rest.strip_prefix('=') {
                rest = v.trim_start_matches(OWS);
                if let Some(quoted) = rest.strip_prefix('"') {
                    (value, rest) = quoted_link_param(quoted)?;
                } else {
                    let end = rest.find(|c: char| !is_tchar(c)).unwrap_or(rest.len());
                    if end == 0 {
                        return None;
                    }
                    (value, rest) = rest.split_at(end);
                }
            }
            if name.eq_ignore_ascii_case("anchor") {
                anchored = true;
            } else if rel.is_none() && name.eq_ignore_ascii_case("rel") {
                let decoded;
                let value = if value.contains('\\') {
                    let mut chars = value.chars();
                    decoded = std::iter::from_fn(|| match chars.next()? {
                        '\\' => chars.next(),
                        c => Some(c),
                    })
                    .collect::<String>();
                    decoded.as_str()
                } else {
                    value
                };
                let mut relations = value.split_ascii_whitespace().peekable();
                relations.peek()?;
                rel = Some(relations.any(|r| r.eq_ignore_ascii_case("next")));
            }
        }
        if !(rest.is_empty() || rest.starts_with(',')) {
            return None;
        }
        let is_next = rel?;
        if next.is_none() && !anchored && is_next {
            next = Some(target.trim());
        }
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

/// The two members of a token reply the token read takes (its `error` is read by `login::github_error`).
#[derive(Deserialize)]
struct TokenWire<'a> {
    #[serde(borrow)]
    access_token: Option<&'a str>,
    #[serde(borrow)]
    token_type: Option<&'a str>,
}

/// Parse the access token out of a token-endpoint response body, accepting BOTH the JSON shape
/// (`{"access_token": "..."}`) and the `application/x-www-form-urlencoded` shape
/// (`access_token=...&scope=...&token_type=bearer`) GitHub returns without an `Accept: application/json`
/// header. The token is moved into a wiping holder as it is read. Returns `None` when absent, which covers
/// GitHub's fail-CLOSED case where the token endpoint answers `HTTP 200` with an `{"error": "..."}`
/// body (a bad/expired code), so a missing token is never a success with an empty token. A JSON
/// array (the `/user/orgs` shape) is never a token response, so its text can never reach the form
/// branch.
///
/// A `token_type` other than `bearer` (ASCII case-insensitive) is a token this plugin does not
/// understand and so never presents (RFC 6749 §7.1): `None`. An absent `token_type` keeps GitHub's
/// bearer meaning.
pub(crate) fn parse_access_token(body: &str) -> Option<SecureVec> {
    let trimmed = body.trim();
    if trimmed.starts_with('[') {
        return None;
    }
    if trimmed.starts_with('{') {
        let mut decoded = SecureVec::zeroed(trimmed.len());
        let wire: TokenWire<'_> =
            sonic_rs::from_slice_borrowed(trimmed.as_bytes(), &mut decoded).ok()?;
        if wire
            .token_type
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return None;
        }
        return wire
            .access_token
            .filter(|t| !t.is_empty())
            .map(|token| SecureVec::from(token.as_bytes()));
    }
    let mut token = None;
    for pair in trimmed.split('&') {
        match pair.split_once('=') {
            Some(("access_token", val)) if token.is_none() => {
                let val = form_decode(val);
                if !val.as_slice().is_empty() {
                    token = Some(val);
                }
            }
            Some(("token_type", val))
                if !form_decode(val).as_slice().eq_ignore_ascii_case(b"bearer") =>
            {
                return None;
            }
            _ => {}
        }
    }
    token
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

/// Minimal `application/x-www-form-urlencoded` value decode (`+` → space, `%XX` → byte), into a
/// buffer wiped on drop, sized once so no growth leaves a copy behind. Sufficient for a GitHub
/// access token / scope value; not a general-purpose decoder.
pub(crate) fn form_decode(s: &str) -> SecureVec {
    let bytes = s.as_bytes();
    let mut out = SecureVec::with_capacity(bytes.len()).expect("form decode allocation");
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ').expect("preallocated form decode");
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8)
                            .expect("preallocated form decode");
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]).expect("preallocated form decode");
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b).expect("preallocated form decode");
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
        Self::canonical_api_base(raw, &url).map(|(_, domain)| domain)
    }

    /// Derive the endpoint base and namespace from the same canonical HTTP(S) URL.
    fn canonical_api_base<'a>(raw: &str, url: &'a url::Url) -> Option<(&'a str, Self)> {
        use base64::Engine;
        if raw.chars().any(|c| c.is_control() || c.is_whitespace())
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

/// One `/user/orgs` entry, each member as whatever JSON value the reply carried.
#[derive(Deserialize)]
struct OrgWire {
    login: Option<sonic_rs::Value>,
    id: Option<sonic_rs::Value>,
}

/// Parse one bounded organization page into immutable positive numeric IDs, appended to `groups` (left
/// as it was when the page is refused). An id `groups` already holds is not appended again: an org that
/// moves between offset pages while they are read, or a page read twice, is still one grant.
/// The login is checked as profile metadata but never emitted as an authorization role.
/// Any malformed entry refuses the whole page; a valid empty page has no org grants.
pub(crate) fn parse_org_groups_into(body: &str, groups: &mut Vec<u64>) -> Option<()> {
    let orgs: Vec<Object<OrgWire>> = sonic_rs::from_str(body.trim()).ok()?;
    // Stage one bounded page on the stack so a bad entry cannot mutate the accumulated groups.
    let mut page = [0; ORGS_PER_PAGE];
    let page = page.get_mut(..orgs.len())?;
    for (Object(org), id) in orgs.iter().zip(page.iter_mut()) {
        org.login
            .as_ref()
            .and_then(|v| v.as_str())
            .filter(|s| plain_login(s))?;
        *id = org
            .id
            .as_ref()
            .and_then(|v| v.as_u64())
            .filter(|id| *id != 0)?;
    }
    for &id in &*page {
        if !groups.contains(&id) {
            groups.push(id);
        }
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
    Principal {
        id: domain.user(user.id),
        name: user.name.unwrap_or(user.login),
        org_groups: org_ids.into_iter().map(|id| domain.org(id)).collect(),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod credential_custody;
