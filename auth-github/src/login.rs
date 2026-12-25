// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sans-IO GitHub OAuth login state machine. Only credential errors decline sign-in;
//! transport errors, rate limits, and non-credential HTTP errors classify as retryable outages.

use std::borrow::Cow;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::date;
use busbar_plugin_sdk::http1;
use busbar_plugin_sdk::secure::SecureVec;
use serde::Deserialize;

use crate::{
    build_principal, build_token_exchange, orgs_endpoint, parse_access_token,
    parse_org_groups_into, parse_user, rest_get, user_endpoint, valid_bearer_token, GhUser,
    GitHubConfig, HopSpec, IdentityDomain, OrgIds, Principal, TokenError, ORGS_PATH, TOKEN_PATH,
    USER_PATH,
};

/// Cap on `/user/memberships/orgs` pages per login; further pages mark the org list truncated.
pub(crate) const MAX_ORG_PAGES: usize = 10;
pub(crate) const MAX_HOPS: usize = 2 + MAX_ORG_PAGES;
pub(crate) const MAX_HOP_REPLY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplyFields {
    pub retry_after: Option<String>,
    pub ratelimit_remaining: Option<String>,
    pub ratelimit_reset: Option<String>,
    pub link: Option<String>,
}

impl ReplyFields {
    /// Extract rate-limit and pagination headers. Repeated `Link` headers are comma-joined, with
    /// non-UTF-8 bytes replaced by U+FFFD so malformed headers fail closed instead of looking absent.
    pub(crate) fn kept<'a>(fields: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        let mut kept = Self::default();
        for (name, value) in fields {
            if name.eq_ignore_ascii_case("link") {
                let text = std::str::from_utf8(value).map_or("\u{fffd}", str::trim);
                match &mut kept.link {
                    Some(link) => {
                        link.push_str(", ");
                        link.push_str(text);
                    }
                    None => kept.link = Some(text.to_string()),
                }
                continue;
            }
            let slot = if name.eq_ignore_ascii_case("retry-after") {
                &mut kept.retry_after
            } else if name.eq_ignore_ascii_case("x-ratelimit-remaining") {
                &mut kept.ratelimit_remaining
            } else if name.eq_ignore_ascii_case("x-ratelimit-reset") {
                &mut kept.ratelimit_reset
            } else {
                continue;
            };
            if slot.is_none() {
                if let Ok(text) = std::str::from_utf8(value) {
                    *slot = Some(text.trim().to_string());
                }
            }
        }
        kept
    }
}

pub(crate) struct Answer {
    pub status: u16,
    pub fields: ReplyFields,
    pub body: SecureVec,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Done {
    Identity {
        principal: Principal,
        truncated: bool,
    },
    Decline(Cow<'static, str>),
    Outage {
        retry_after: Option<u64>,
        status: Option<u16>,
        why: Cow<'static, str>,
    },
}

#[derive(Debug)]
pub(crate) enum Step {
    Send(HopSpec),
    Done(Done),
}

#[derive(Default)]
struct FlowState {
    access_token: Option<SecureVec>,
    user: Option<GhUser>,
    orgs: OrgIds,
    pages: usize,
    hop: Hop,
    org_page_url: String,
    /// Tracks fetched org page URLs so cyclic `rel="next"` links fail closed.
    seen_org_urls: Vec<String>,
}

pub(crate) struct Flow {
    first: Option<HopSpec>,
    provider_error: Option<SecureVec>,
    state: FlowState,
    turns: usize,
}

pub(crate) struct GithubLogin {
    pub(crate) cfg: GitHubConfig,
    pub(crate) domain: IdentityDomain,
}

impl GithubLogin {
    /// Start a callback flow using the plugin-minted PKCE verifier from STATE.
    pub(crate) fn start(
        &self,
        code: Option<SecureVec>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        provider_error: Option<SecureVec>,
    ) -> Flow {
        let code = code.filter(|code| !code.is_empty());
        let first =
            match (code, given(redirect_uri), given(code_verifier)) {
                (Some(code), Some(redirect_uri), Some(code_verifier)) => Some(
                    build_token_exchange(&self.cfg, code, redirect_uri, code_verifier),
                ),
                _ => None,
            };
        // A usable code outranks the provider's `error`; an unusable one does not hide it.
        let provider_error = provider_error.filter(|_| first.is_none());
        Flow {
            first,
            provider_error,
            state: FlowState::default(),
            turns: 0,
        }
    }

    /// Advance one turn; wipes flow state (including the access token) immediately on terminal outcomes.
    pub(crate) fn advance(&self, flow: &mut Flow, answer: Option<Answer>, now_s: u64) -> Step {
        let mut step = match answer.as_ref() {
            Some(a) if a.body.as_slice().len() > MAX_HOP_REPLY_BYTES => outage(
                None,
                Some(a.status),
                format!("a hop reply passed the {MAX_HOP_REPLY_BYTES}-byte cap"),
            ),
            answer => self.step(flow, answer, now_s),
        };
        if let (Some(answer), Step::Done(Done::Outage { retry_after, .. })) = (answer, &mut step) {
            // Reset fallback applies only in refused_answer for unavailable/rate-limited replies.
            *retry_after = retry_after.or_else(|| retry_after_header(&answer.fields, now_s));
        }
        match step {
            Step::Send(hop) if flow.turns < MAX_HOPS => {
                flow.turns += 1;
                Step::Send(hop)
            }
            end => {
                flow.state = FlowState::default();
                match end {
                    Step::Send(_) => outage(
                        None,
                        None,
                        format!("hop limit ({MAX_HOPS}) spent without an identity"),
                    ),
                    done => done,
                }
            }
        }
    }

    fn step(&self, flow: &mut Flow, answer: Option<&Answer>, now_s: u64) -> Step {
        let Some(Answer {
            status,
            fields,
            body,
        }) = answer
        else {
            return match flow.first.take() {
                Some(first) => Step::Send(first),
                None => match flow.provider_error.take() {
                    Some(error) => callback_error(&error),
                    None => decline(
                        "declined, the callback lacks its code, redirect_uri or code_verifier (or one is empty)",
                    ),
                },
            };
        };
        let status = *status;
        let body = std::str::from_utf8(body.as_slice()).unwrap_or("");
        let hop = flow.state.hop;
        if !(200..300).contains(&status) {
            return refused_answer(hop, status, fields, body, now_s);
        }
        match hop {
            Hop::Token => {
                let token = match parse_access_token(body) {
                    Ok(token) if valid_bearer_token(token.as_slice()) => token,
                    Ok(_) => return token_refusal(status, TokenError::Malformed),
                    Err(reason) => return token_refusal(status, reason),
                };
                flow.state = FlowState {
                    access_token: Some(token),
                    hop: Hop::User,
                    ..FlowState::default()
                };
                Step::Send(rest_get(user_endpoint(&self.cfg)))
            }
            Hop::User => {
                let Some(user) = parse_user(body) else {
                    return outage(
                        None,
                        Some(status),
                        "/user answered 2xx with no user (a login and a numeric id)",
                    );
                };
                if !self.cfg.fetch_orgs {
                    return identify(build_principal(&self.domain, user, Vec::new()), false);
                }
                let first_url = orgs_endpoint(&self.cfg);
                flow.state.user = Some(user);
                flow.state.hop = Hop::Orgs;
                flow.state.org_page_url.clone_from(&first_url);
                flow.state.seen_org_urls = vec![first_url.clone()];
                Step::Send(rest_get(first_url))
            }
            Hop::Orgs => {
                let FlowState {
                    access_token,
                    user,
                    mut orgs,
                    pages,
                    org_page_url,
                    mut seen_org_urls,
                    ..
                } = std::mem::take(&mut flow.state);
                let (Some(user), Some(())) = (user, parse_org_groups_into(body, &mut orgs)) else {
                    return outage(
                        None,
                        Some(status),
                        "/user/memberships/orgs answered 2xx with no org list",
                    );
                };
                let pages = pages + 1;

                let next = match fields
                    .link
                    .as_deref()
                    .map(|link| http1::link_with_rel(link, "next"))
                {
                    None => None,
                    Some(Some(next)) => next,
                    Some(None) => {
                        return outage(
                            None,
                            Some(status),
                            format!("/user/memberships/orgs answered a Link field that cannot be read (page {pages}); login cannot finish"),
                        );
                    }
                };
                let mut truncated = false;
                if let Some(next) = next {
                    let Some(next) = next_on_origin(next, &org_page_url, &self.cfg.api_base) else {
                        return outage(
                            None,
                            Some(status),
                            "/user/memberships/orgs answered an invalid or foreign-origin next link; login cannot finish",
                        );
                    };
                    let next_url: String = next.into();
                    if seen_org_urls.iter().any(|seen| seen == &next_url) {
                        return outage(
                            None,
                            Some(status),
                            "/user/memberships/orgs answered a cyclic next link; login cannot finish",
                        );
                    }
                    if pages < MAX_ORG_PAGES {
                        seen_org_urls.push(next_url.clone());
                        flow.state = FlowState {
                            access_token,
                            user: Some(user),
                            orgs,
                            pages,
                            hop: Hop::Orgs,
                            org_page_url: next_url.clone(),
                            seen_org_urls,
                        };
                        return Step::Send(rest_get(next_url));
                    }
                    truncated = true;
                }
                identify(
                    build_principal(&self.domain, user, orgs.into_vec()),
                    truncated,
                )
            }
        }
    }

    pub(crate) fn bearer<'f>(&self, flow: &'f Flow) -> Option<&'f SecureVec> {
        flow.state.access_token.as_ref()
    }

    pub(crate) fn hop_path(&self, flow: &Flow) -> &'static str {
        flow.state.hop.path()
    }
}

fn given(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

fn identify(principal: Principal, truncated: bool) -> Step {
    Step::Done(Done::Identity {
        principal,
        truncated,
    })
}

fn decline(why: impl Into<Cow<'static, str>>) -> Step {
    Step::Done(Done::Decline(why.into()))
}

fn outage(
    retry_after: Option<u64>,
    status: Option<u16>,
    why: impl Into<Cow<'static, str>>,
) -> Step {
    Step::Done(Done::Outage {
        retry_after,
        status,
        why: why.into(),
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Hop {
    #[default]
    Token,
    User,
    Orgs,
}

impl Hop {
    fn path(self) -> &'static str {
        match self {
            Hop::Token => TOKEN_PATH,
            Hop::User => USER_PATH,
            Hop::Orgs => ORGS_PATH,
        }
    }
}

/// Resolve `next` against `request` and constrain it to `base`'s origin and path prefix without userinfo.
fn next_on_origin(next: &str, request: &str, base: &str) -> Option<url::Url> {
    let mut next = url::Url::parse(request).ok()?.join(next).ok()?;
    let base = url::Url::parse(base).ok()?;
    if next.origin() != base.origin() || !next.username().is_empty() || next.password().is_some() {
        return None;
    }
    let base_path = base.path().trim_end_matches('/');
    if !base_path.is_empty() {
        let np = next.path();
        // Segment-boundary check: the next path must equal the base or continue with '/'.
        let on_base = np == base_path
            || (np.starts_with(base_path) && np.as_bytes().get(base_path.len()) == Some(&b'/'));
        if !on_base {
            return None;
        }
    }
    next.set_fragment(None);
    Some(next)
}

fn rate_limited(fields: &ReplyFields) -> bool {
    fields.retry_after.is_some() || fields.ratelimit_remaining.as_deref() == Some("0")
}

/// Compute retry delay in seconds from `Retry-After` or exhausted `X-RateLimit-Reset`.
pub(crate) fn retry_hint(fields: &ReplyFields, now: u64) -> Option<u64> {
    if let Some(after) = retry_after_header(fields, now) {
        return Some(after);
    }
    if fields.ratelimit_remaining.as_deref() == Some("0") {
        return fields
            .ratelimit_reset
            .as_deref()
            .and_then(secs)
            .map(|reset| reset.saturating_sub(now));
    }
    None
}

fn retry_after_header(fields: &ReplyFields, now: u64) -> Option<u64> {
    let after = fields.retry_after.as_deref()?;
    secs(after).or_else(|| date::parse_http_date(after, now).map(|at| at.saturating_sub(now)))
}

fn secs(v: &str) -> Option<u64> {
    (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse::<u64>().unwrap_or(u64::MAX))
}

const MAX_LOGGED_CODE_BYTES: usize = 64;

/// Allowlist remote error codes (`[a-z0-9_]`) before logging so untrusted strings never reach logs.
fn loggable(code: &str) -> &str {
    let plain = !code.is_empty()
        && code.len() <= MAX_LOGGED_CODE_BYTES
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain {
        code
    } else {
        "<unrecognised>"
    }
}

/// Classify non-2xx responses: credential errors decline, while 5xx/429/rate-limit/operator errors are outages.
#[cold]
#[inline(never)]
fn refused_answer(hop: Hop, status: u16, fields: &ReplyFields, body: &str, now_s: u64) -> Step {
    let path = hop.path();
    let unavailable = status >= 500 || status == 429;
    if unavailable || (status == 403 && rate_limited(fields)) {
        let retry_after = retry_hint(fields, now_s);
        let what = if unavailable {
            "the identity provider is unavailable"
        } else {
            "GitHub's API rate limit is spent"
        };
        return outage(
            retry_after,
            Some(status),
            format!("{what} (status {status}, hop {path})"),
        );
    }
    match hop {
        Hop::Token => {
            let code = if matches!(status, 400 | 401) {
                github_error(body)
            } else {
                None
            };
            match code.as_ref().map(|code| loggable(error_text(code))) {
                Some(code) if OPERATOR_TOKEN_ERRORS.contains(&code) => {
                    operator_error(status, code)
                }
                Some(code @ ("invalid_client" | "unauthorized_client")) => decline(format!(
                    "declined, the token endpoint refused this client (status {status}, error {code}; check client_id and client_secret)"
                )),
                Some(code)
                    if RFC6749_TOKEN_ERRORS.contains(&code)
                        || USER_TOKEN_ERRORS.contains(&code) =>
                {
                    decline(format!(
                        "declined, the token endpoint refused the code (status {status}, error {code})"
                    ))
                }
                _ => outage(
                    None,
                    Some(status),
                    format!("the token endpoint answered a status that is no credential error (status {status})"),
                ),
            }
        }
        Hop::User | Hop::Orgs => {
            if status == 401 {
                return decline(format!(
                    "declined, GitHub did not accept the access token (status {status}, hop {path})"
                ));
            }
            if status == 403 && hop == Hop::Orgs {
                return outage(
                    None,
                    Some(status),
                    "/user/memberships/orgs answered 403. The access token may lack the read:org scope (check the OAuth App and the scopes setting)",
                );
            }
            outage(
                None,
                Some(status),
                format!("the GitHub API answered a status that is no sign-in answer (status {status}, hop {path})"),
            )
        }
    }
}

/// Extract only `error` from a 400/401 token body so any sibling token is never copied.
fn github_error(body: &str) -> Option<SecureVec> {
    #[derive(Deserialize)]
    struct ErrorMember<'a> {
        #[serde(borrow)]
        error: Option<&'a str>,
    }
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let mut decoded = SecureVec::zeroed(trimmed.len());
        return busbar_plugin_sdk::json::from_slice_borrowed::<ErrorMember<'_>>(
            trimmed.as_bytes(),
            &mut decoded,
        )
        .ok()?
        .error
        .map(|error| SecureVec::from(error.as_bytes()));
    }
    if trimmed.starts_with('[') {
        return None;
    }
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if value.is_empty() {
            continue;
        }
        let decoded;
        let name = if name.contains(['%', '+']) {
            decoded = codec::percent_decode_lossy(name.as_bytes(), true);
            decoded.as_slice()
        } else {
            name.as_bytes()
        };
        if name == b"error" {
            return Some(codec::percent_decode_lossy(value.as_bytes(), true));
        }
    }
    None
}

/// Map invalid UTF-8 to U+FFFD so `loggable` treats it as `<unrecognised>` without allocating.
fn error_text(code: &SecureVec) -> &str {
    std::str::from_utf8(code.as_slice()).unwrap_or("\u{fffd}")
}

/// RFC 6749 §5.2 token error codes that decline sign-in on 400/401.
const RFC6749_TOKEN_ERRORS: [&str; 6] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
];
const USER_TOKEN_ERRORS: [&str; 4] = [
    "bad_verification_code",
    "invalid_grant",
    "expired_token",
    "unverified_user_email",
];
const OPERATOR_TOKEN_ERRORS: [&str; 3] = [
    "incorrect_client_credentials",
    "redirect_uri_mismatch",
    "application_suspended",
];

/// Classify a 2xx token response lacking a usable bearer token (GitHub reports exchange errors on HTTP 200).
#[cold]
#[inline(never)]
fn token_refusal(status: u16, reason: TokenError) -> Step {
    let TokenError::Provider(code) = reason else {
        return outage(
            None,
            Some(status),
            "the token endpoint answered 2xx without a usable bearer access_token or an error",
        );
    };
    let code = loggable(error_text(&code));
    if USER_TOKEN_ERRORS.contains(&code) {
        return decline(format!(
            "declined, the token endpoint refused the code (error {code})"
        ));
    }
    if OPERATOR_TOKEN_ERRORS.contains(&code) {
        return operator_error(status, code);
    }
    outage(
        None,
        Some(status),
        format!("the token endpoint answered an error that is no declined sign-in (error {code})"),
    )
}

/// RFC 6749 §4.1.2.1 outage errors plus GitHub operator-misconfiguration callback errors.
const OUTAGE_CALLBACK_ERRORS: [&str; 4] = [
    "server_error",
    "temporarily_unavailable",
    "redirect_uri_mismatch",
    "application_suspended",
];

#[cold]
#[inline(never)]
fn callback_error(code: &SecureVec) -> Step {
    let code = loggable(error_text(code));
    if OUTAGE_CALLBACK_ERRORS.contains(&code) {
        return outage(
            None,
            None,
            format!("the authorization endpoint answered the callback with an error that is no declined sign-in (error {code})"),
        );
    }
    decline(format!(
        "declined, the provider answered the callback with an error (error {code})"
    ))
}

#[cold]
#[inline(never)]
fn operator_error(status: u16, code: &str) -> Step {
    outage(
        None,
        Some(status),
        format!("the token endpoint refused this client: the operator's configuration (error {code}; check client_id, client_secret, the OAuth App's callback URL and that the app is not suspended)"),
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod rc1_promises;
