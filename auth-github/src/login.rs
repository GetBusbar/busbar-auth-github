// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The login's hop machine, sans-IO: [`GithubLogin::advance`] takes the answer to the hop sent last (none at
//! the start) and says what to do next: send this hop, or the login is over. The driver ([`crate::plugin`])
//! sends each hop as a FETCH need and feeds the reply back; this module holds no I/O, no clock and no logger.
//!
//! What the answer means:
//!
//! | answer | outcome |
//! |---|---|
//! | an identity reached | [`Done::Identity`] |
//! | a credential error, declined | [`Done::Decline`] (REFUSED `BAD_CREDENTIAL`) |
//! | the IdP not answering, a hop unreadable, the hop limit spent | [`Done::Outage`] (FAILED `F_UNAVAILABLE`, the IdP's Retry-After as a fact) |
//!
//! The HTTP status, the page and the delay each verdict is shown with are core's, not this plugin's.
//!
//! Any HTTP status the IdP answers is fed back to the step machine, per hop (OWNER-SIGNED 2026-10-30: only a
//! credential error is a declined sign-in). The token endpoint's `400`/`401` carrying an RFC 6749 §5.2 `error`,
//! and a revoked token's `401` from `/user` or `/user/memberships/orgs`, are declined. A `5xx`, a `429`, GitHub's `403`
//! rate limit, a `403` on `/user/memberships/orgs` (the token may lack `read:org`), a redirect, a `404`, a `408` or any other
//! status is the IdP not answering: an outage, carrying the IdP's retry hint (`retry-after` seconds or
//! HTTP-date, or the seconds to `x-ratelimit-reset`) when it gave one.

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

/// The most `/user/memberships/orgs` pages read per login (requests ask for [`crate::ORGS_PER_PAGE`] entries a
/// page, and a page carrying more is refused). A next link left after the last is logged as a
/// truncated org list, and the login identifies with the orgs read.
pub(crate) const MAX_ORG_PAGES: usize = 10;
/// The bound on the hops one callback sends: the token exchange, `/user`, and the org pages.
pub(crate) const MAX_HOPS: usize = 2 + MAX_ORG_PAGES;
/// The most a hop's reply body may carry: 256 KiB, the bound on a token or userinfo endpoint's answer (the
/// FETCH states it as `max_body`; `advance` checks it again).
pub(crate) const MAX_HOP_REPLY_BYTES: usize = 256 * 1024;

/// The reply header fields the step machine reads, and no others: GitHub's rate-limit answer
/// (`retry-after`, `x-ratelimit-remaining`, `x-ratelimit-reset`) and its pagination (`link`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplyFields {
    /// `retry-after`.
    pub retry_after: Option<String>,
    /// `x-ratelimit-remaining`.
    pub ratelimit_remaining: Option<String>,
    /// `x-ratelimit-reset` (Unix seconds).
    pub ratelimit_reset: Option<String>,
    /// `link` (RFC 8288).
    pub link: Option<String>,
}

impl ReplyFields {
    /// The kept fields of a reply's field block, names matched case-insensitively. Repeated Link
    /// lines are one comma-separated list, a line that is not UTF-8 kept in it as one U+FFFD (so
    /// the list reads as unreadable, never as absent); other fields keep the first UTF-8 value.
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

/// What the far end answered to the hop sent last.
pub(crate) struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The header fields the step machine reads.
    pub fields: ReplyFields,
    /// The body bytes, wiped on drop: the token response carries the access token.
    pub body: SecureVec,
}

/// Where the login ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Done {
    /// Identified. `truncated`: the org list was cut at [`MAX_ORG_PAGES`] pages, so the groups are the orgs read.
    Identity {
        /// The identity.
        principal: Principal,
        /// Whether the org list was cut.
        truncated: bool,
    },
    /// The IdP answered and the sign-in is declined, with an explanation to log at info.
    Decline(Cow<'static, str>),
    /// The IdP could not be reached, or the login could not finish.
    Outage {
        /// The seconds the IdP asked to be left alone for (its `Retry-After`, or its rate-limit reset), when it
        /// named any.
        retry_after: Option<u64>,
        /// The status the IdP answered, when it answered one.
        status: Option<u16>,
        /// The explanation to log at warn.
        why: Cow<'static, str>,
    },
}

/// What `advance` decided.
#[derive(Debug)]
pub(crate) enum Step {
    /// Send this hop, then call `advance` with its answer.
    Send(HopSpec),
    /// The login is over.
    Done(Done),
}

/// The state kept per flow between hops, owned by the flow.
#[derive(Default)]
struct FlowState {
    access_token: Option<SecureVec>,
    user: Option<GhUser>,
    /// The org groups the pages read so far gave.
    orgs: OrgIds,
    /// The org pages read so far.
    pages: usize,
    /// The hop the next answer is the answer of (the one sent last).
    hop: Hop,
    /// The current organization page URL, the base for relative pagination.
    org_page_url: String,
    /// Organization page URLs already fetched in this flow, so a cyclic `rel="next"` fails closed.
    seen_org_urls: Vec<String>,
}

/// One login in flight: the callback's first hop until it is sent, the step machine's state, the hops sent.
pub(crate) struct Flow {
    /// The token exchange the callback's code, redirect URI and verifier make, until the first step takes it
    /// (`None` when one of them was absent or empty). Its guarded values also wipe if never taken.
    first: Option<HopSpec>,
    /// The `error` the provider answered the callback with in place of a code, until the first step judges it.
    provider_error: Option<SecureVec>,
    state: FlowState,
    turns: usize,
}

/// The GitHub login: the settings and the identity domain they name.
pub(crate) struct GithubLogin {
    pub(crate) cfg: GitHubConfig,
    pub(crate) domain: IdentityDomain,
}

impl GithubLogin {
    /// A new GitHub callback flow. `code_verifier` is the PKCE verifier the plugin minted at BEGIN and read
    /// back from STATE (never core's `L_CODE_VERIFIER`). The nonce core minted is unused: GitHub identity
    /// comes from authenticated REST /user, not an OIDC ID token. `provider_error` is the callback's `error`,
    /// kept only when no token exchange can be built (`callback_error` judges it at the first step).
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

    /// Run the machine one turn: `answer` is the reply to the hop sent last (none before the first). `now_s` is
    /// the host's wall clock, read only to turn an absolute retry time into a delay.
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
            // Every response outage can carry an explicit hint. The reset fallback applies only
            // where refused_answer treats the response as unavailable or rate-limited.
            *retry_after = retry_after.or_else(|| retry_after_header(&answer.fields, now_s));
        }
        match step {
            Step::Send(hop) if flow.turns < MAX_HOPS => {
                flow.turns += 1;
                Step::Send(hop)
            }
            // Every end leaves the flow holding nothing: the access token is wiped here, not at the drop.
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

    /// The `complete_login` step machine, over the flow's own state.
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
        // OWNER-SIGNED 2026-10-30: only a credential error is a declined sign-in; every other answer that is no
        // 2xx is the IdP not answering this hop, an outage (retryable); the step carries the IdP's retry hint
        // when it gave one.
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

    /// The access token the hop about to be sent presents (an authenticated hop), if the flow holds one.
    pub(crate) fn bearer<'f>(&self, flow: &'f Flow) -> Option<&'f SecureVec> {
        flow.state.access_token.as_ref()
    }
}

/// A callback value, `None` when absent or empty.
fn given(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

/// The login identified (and whether the org list was cut).
fn identify(principal: Principal, truncated: bool) -> Step {
    Step::Done(Done::Identity {
        principal,
        truncated,
    })
}

/// The IdP declined the sign-in.
fn decline(why: impl Into<Cow<'static, str>>) -> Step {
    Step::Done(Done::Decline(why.into()))
}

/// The IdP could not answer, or answered something that is no sign-in answer.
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

/// The hops of a GitHub login.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Hop {
    /// The token exchange.
    #[default]
    Token,
    /// `GET /user`.
    User,
    /// `GET /user/memberships/orgs`.
    Orgs,
}

impl Hop {
    /// The hop as a log names it (never the URL string).
    fn path(self) -> &'static str {
        match self {
            Hop::Token => TOKEN_PATH,
            Hop::User => USER_PATH,
            Hop::Orgs => ORGS_PATH,
        }
    }
}

/// Resolve a next-page reference against the page that supplied it, then require the API's
/// scheme, host, effective port AND a path under the API base. Userinfo is never accepted from
/// an untrusted next link.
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

/// Whether a reply is GitHub's rate limit: it names a `retry-after`, or no requests remain.
fn rate_limited(fields: &ReplyFields) -> bool {
    fields.retry_after.is_some() || fields.ratelimit_remaining.as_deref() == Some("0")
}

/// The IdP's retry hint, in seconds at `now` (Unix seconds): its `retry-after` (delta seconds, else an
/// HTTP-date, as the seconds from `now` to it), else, when no requests remain, the seconds to its
/// `x-ratelimit-reset`.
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

/// Strict delta seconds; the full accepted u64 is preserved for the host to interpret.
fn secs(v: &str) -> Option<u64> {
    (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse::<u64>().ok())
        .flatten()
}

/// The most bytes of an IdP error code a log prints.
const MAX_LOGGED_CODE_BYTES: usize = 64;

/// An IdP error code as a log may print it: the code when it is `[a-z0-9_]` and at most
/// [`MAX_LOGGED_CODE_BYTES`] long, else `<unrecognised>` (a far-end string is never logged raw).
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

/// The turn a hop's non-2xx answer is (OWNER-SIGNED 2026-10-30: only credential errors are a declined
/// sign-in):
///
/// * any hop: a 5xx or 429 is the IdP unavailable, an outage carrying its retry hint;
/// * the token endpoint: a 400/401 carrying a §5.2 `error` or a GitHub user-error code
///   ([`USER_TOKEN_ERRORS`]) is declined, unless the code is the operator's
///   ([`OPERATOR_TOKEN_ERRORS`], an outage at warn); anything else is an outage;
/// * `/user`, `/user/memberships/orgs`: a 401 (the token is not accepted) is declined; a 403 that is GitHub's
///   rate limit is an outage carrying its retry hint; any other 403 on `/user/memberships/orgs` is an outage
///   that may indicate a missing scope; anything else is an outage.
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

/// GitHub's `error` code from a 400/401 token response body (JSON `error` or form `error=`), if any. Only the `error`
/// member is read: the access token beside it is never copied.
fn github_error(body: &str) -> Option<SecureVec> {
    /// The `error` member alone; every other member is ignored unread.
    #[derive(Deserialize)]
    struct ErrorMember<'a> {
        #[serde(borrow)]
        error: Option<&'a str>,
    }
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let mut decoded = SecureVec::zeroed(trimmed.len());
        return sonic_rs::from_slice_borrowed::<ErrorMember<'_>>(trimmed.as_bytes(), &mut decoded)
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

/// Invalid UTF-8 error bytes keep the prior unrecognised-code outcome without a String copy.
fn error_text(code: &SecureVec) -> &str {
    std::str::from_utf8(code.as_slice()).unwrap_or("\u{fffd}")
}

/// The RFC 6749 §5.2 error codes a `400`/`401` token answer declines the sign-in with.
const RFC6749_TOKEN_ERRORS: [&str; 6] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
];
/// The token endpoint's codes that are the user's own: a bad or expired code, an invalid grant.
const USER_TOKEN_ERRORS: [&str; 3] = ["bad_verification_code", "invalid_grant", "expired_token"];
/// The token endpoint's codes that are the operator's: the OAuth App's credentials, its callback
/// URL, the app itself.
const OPERATOR_TOKEN_ERRORS: [&str; 3] = [
    "incorrect_client_credentials",
    "redirect_uri_mismatch",
    "application_suspended",
];

/// The turn a 2xx token reply carrying no usable access token is (GitHub answers a refused exchange
/// with HTTP 200 and an `error`), OWNER-SIGNED 2026-10-30: only the user's own code is a declined
/// sign-in; the operator's misconfiguration is an outage; any other code, and a reply with neither a bearer
/// token nor an error (empty, HTML, not JSON, another `token_type`), is an outage.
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

/// The authorization endpoint's callback `error` codes that are no declined sign-in: the IdP not answering
/// (RFC 6749 §4.1.2.1 `server_error`, `temporarily_unavailable`) and the operator's misconfiguration GitHub
/// redirects to the callback (`redirect_uri_mismatch`, `application_suspended`).
const OUTAGE_CALLBACK_ERRORS: [&str; 4] = [
    "server_error",
    "temporarily_unavailable",
    "redirect_uri_mismatch",
    "application_suspended",
];

/// The turn a callback carrying the provider's `error` and no `code` is (OWNER-SIGNED 2026-10-30: only a
/// credential error is a declined sign-in): a code in [`OUTAGE_CALLBACK_ERRORS`] is an outage, as the
/// same operator codes are at the token endpoint; any other code (`access_denied`, the user's refusal)
/// is declined.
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

/// The token endpoint refusing this client for a reason that is the operator's to fix: an outage.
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
