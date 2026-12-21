// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GitHub OAuth redirect login plugin establishing identity via GitHub's REST API (`/user` and
//! `/user/memberships/orgs`).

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

fn default_scopes() -> Vec<String> {
    vec!["read:org".to_string(), "read:user".to_string()]
}
fn default_api_base() -> String {
    "https://api.github.com".to_string()
}
fn default_web_base() -> String {
    "https://github.com".to_string()
}
fn default_true() -> bool {
    true
}

/// Host-bound secret handle (`{"$secret": n}`), never the secret material itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    #[serde(rename = "$secret")]
    pub n: u32,
}

/// Host-bound trust anchor handle (`{"$trust": n}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustRef {
    #[serde(rename = "$trust")]
    pub n: u32,
}

/// Bound instance settings; `deny_unknown_fields` fails closed on stray keys.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitHubConfig {
    pub client_id: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_web_base")]
    pub authorize_base: String,
    #[serde(default = "default_web_base")]
    pub token_base: String,
    #[serde(default = "default_true")]
    pub fetch_orgs: bool,
    #[serde(default, deserialize_with = "optional_object")]
    pub ca_cert_pem: Option<TrustRef>,
    #[serde(deserialize_with = "required_object")]
    pub client_secret: SecretRef,
}

/// Non-`Clone` so callback codes and PKCE verifiers stay in single wiping custody;
/// the driver appends `client_secret` last when encoding the token-exchange form.
#[derive(Debug)]
pub(crate) struct HopSpec {
    pub method: &'static str,
    pub url: String,
    pub form: Vec<(&'static str, SecureVec)>,
    pub headers: &'static [(&'static str, &'static str)],
}

pub(crate) const TOKEN_PATH: &str = "/login/oauth/access_token";
pub(crate) const USER_PATH: &str = "/user";
pub(crate) const ORGS_PATH: &str = "/user/memberships/orgs";

pub(crate) fn token_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.token_base.trim_end_matches('/'), TOKEN_PATH].concat()
}
pub(crate) fn user_endpoint(cfg: &GitHubConfig) -> String {
    [cfg.api_base.trim_end_matches('/'), USER_PATH].concat()
}
/// First page of active org memberships (`per_page=100` is GitHub's max);
/// pagination follows same-origin `Link: rel="next"` up to [`login::MAX_ORG_PAGES`].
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

/// GitHub's `per_page` max; [`parse_org_groups_into`] rejects larger pages to bound total org grants.
pub(crate) const ORGS_PER_PAGE: usize = 100;

/// RFC 6749 §3.3 scope-token: `1*( %x21 / %x23-5B / %x5D-7E )`.
pub(crate) fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

/// Deduplicated configured and host-requested scopes in order; invalid scope tokens are dropped.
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

/// Build the authorization-code URL with S256 PKCE. Apps without PKCE ignore the challenge/verifier.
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

/// Build the token-exchange POST hop without `client_secret` (appended by the driver) or `grant_type`
/// (omitted by GitHub's token endpoint). `Accept: application/json` requests JSON, though form replies still parse.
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

/// GitHub rejects REST requests without `User-Agent`; the driver attaches `Authorization: Bearer`.
pub(crate) const REST_HEADERS: &[(&str, &str)] = &[
    ("user-agent", "busbar"),
    ("accept", "application/vnd.github+json"),
];

pub(crate) fn rest_get(url: String) -> HopSpec {
    HopSpec {
        method: "GET",
        url,
        form: Vec::new(),
        headers: REST_HEADERS,
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct GhUser {
    /// Display metadata only; mutable on GitHub.
    pub login: String,
    /// Immutable numeric account ID used for subject and grant identity; see [`build_principal`].
    pub id: u64,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct TokenWire<'a> {
    #[serde(borrow)]
    access_token: Option<&'a str>,
    #[serde(borrow)]
    token_type: Option<&'a str>,
    #[serde(borrow)]
    error: Option<&'a str>,
}

pub(crate) enum TokenError {
    /// Explicit provider error, including GitHub HTTP 200 refusals.
    Provider(SecureVec),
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
        let wire: TokenWire<'_> =
            busbar_plugin_sdk::json::from_slice_borrowed(trimmed.as_bytes(), &mut decoded)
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

/// GitHub's login cap is 39 bytes; 64 accommodates Enterprise Managed User `_<shortcode>` suffixes.
pub(crate) const MAX_LOGIN_BYTES: usize = 64;
pub(crate) const MAX_NAME_CHARS: usize = 256;

/// Fail closed on non-GitHub login characters; `_` is allowed for EMU `<handle>_<shortcode>` logins,
/// and hyphen placement is unchecked for legacy accounts.
fn plain_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= MAX_LOGIN_BYTES
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Rejects JSON arrays/scalars where serde would otherwise accept positional tuples for structs.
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

/// Typed as `sonic_rs::Value` so mismatched field types degrade to absent rather than failing decode.
#[derive(Deserialize)]
struct UserWire {
    login: Option<sonic_rs::Value>,
    id: Option<sonic_rs::Value>,
    name: Option<sonic_rs::Value>,
}

/// Fail-closed `/user` parser; drops `name` containing control, Unicode `Cf`, or separator chars
/// to prevent invisible/bidi spoofing in admin UIs.
pub(crate) fn parse_user(body: &str) -> Option<GhUser> {
    let Object(wire): Object<UserWire> = sonic_rs::from_str(body.trim()).ok()?;
    gh_user(
        wire.login.as_ref().and_then(|v| v.as_str()),
        wire.id.as_ref().and_then(|v| v.as_u64()),
        wire.name.as_ref().and_then(|v| v.as_str()),
    )
}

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

/// Max fixed framing around the encoded domain (`github-v2:` + `:user:` + 20-digit `u64`),
/// used to ensure rendered identity lengths fit in `u32`.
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

    pub fn user(&self, id: u64) -> String {
        self.identity(USER_IDENTITY_KIND, id)
    }

    pub fn org(&self, id: u64) -> String {
        self.identity(ORG_IDENTITY_KIND, id)
    }

    fn identity(&self, kind: &str, id: u64) -> String {
        use std::fmt::Write as _;
        let mut s =
            String::with_capacity(IDENTITY_PREFIX.len() + self.0.len() + kind.len() + digits(id));
        s.push_str(IDENTITY_PREFIX);
        s.push_str(&self.0);
        s.push_str(kind);
        let _ = write!(s, "{id}");
        s
    }
}

fn digits(n: u64) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

/// Only active memberships confer grants, even if a paginated response omits the filter.
#[derive(Deserialize)]
struct MembershipWire {
    state: String,
    organization: Object<OrgWire>,
}

#[derive(Deserialize)]
struct OrgWire {
    login: Option<sonic_rs::Value>,
    id: Option<sonic_rs::Value>,
}

impl OrgWire {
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

/// Stack-staged page so malformed entries or pages exceeding [`ORGS_PER_PAGE`] abort decode early.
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

/// Deduplicated org IDs preserving first-seen order.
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

    #[cfg(test)]
    pub(crate) fn as_slice(&self) -> &[u64] {
        &self.ids
    }

    pub(crate) fn into_vec(self) -> Vec<u64> {
        self.ids
    }
}

/// Validate an entire page before mutating `groups`; deduplicates IDs across shifting offset pages.
pub(crate) fn parse_org_groups_into(body: &str, groups: &mut OrgIds) -> Option<()> {
    let page: OrgPage = sonic_rs::from_str(body.trim()).ok()?;
    for &id in page.ids.get(..page.len)? {
        groups.insert(id);
    }
    Some(())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Principal {
    pub id: String,
    pub name: String,
    org_groups: Vec<String>,
}

impl Principal {
    /// Emits the explicit user grant followed by each organization grant.
    pub(crate) fn groups(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.id.as_str()).chain(self.org_groups.iter().map(String::as_str))
    }
}

/// Build immutable provider-qualified subject and org grants; logins remain display metadata only.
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
