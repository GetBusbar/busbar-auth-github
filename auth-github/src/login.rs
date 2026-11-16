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
//! and a revoked token's `401` from `/user` or `/user/orgs`, are declined. A `5xx`, a `429`, GitHub's `403`
//! rate limit, a `403` on `/user/orgs` (the token lacks `read:org`), a redirect, a `404`, a `408` or any other
//! status is the IdP not answering: an outage, carrying the IdP's retry hint (`retry-after` seconds or
//! HTTP-date, or the seconds to `x-ratelimit-reset`) when it gave one.

use std::borrow::Cow;
use std::time::UNIX_EPOCH;

use serde::Deserialize;
use zeroize::Zeroize;

use crate::wipe::Wiped;
use crate::{
    build_github_authorize_url, build_orgs_get, build_orgs_page_get, build_principal,
    build_token_exchange, build_userinfo_get, form_decode, parse_access_token,
    parse_org_groups_into, parse_user, read_link, GhUser, GitHubConfig, HopSpec, IdentityDomain,
    Principal,
};

/// The most `/user/orgs` pages read per login (requests ask for [`crate::ORGS_PER_PAGE`] entries a
/// page, and a page carrying more is refused). A next link left after the last is logged as a
/// truncated org list, and the login identifies with the orgs read.
pub(crate) const MAX_ORG_PAGES: usize = 10;
/// The bound on the hops one callback sends: the token exchange, `/user`, and the org pages.
pub(crate) const MAX_HOPS: usize = 2 + MAX_ORG_PAGES;
/// The most a hop's reply body may carry: 256 KiB, the bound on a token or userinfo endpoint's answer (the
/// FETCH states it as `max_body`; `advance` checks it again). A GitHub token response or `/user` is under
/// 2 KiB; a full 100-entry `/user/orgs` page is ~100 KiB.
pub(crate) const MAX_HOP_REPLY_BYTES: usize = 256 * 1024;

/// The reply header fields the step machine reads, and no others: GitHub's rate-limit answer
/// (`retry-after`, `x-ratelimit-remaining`, `x-ratelimit-reset`) and its pagination (`link`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
                match std::str::from_utf8(value) {
                    Ok(text) => match &mut kept.link {
                        Some(link) => {
                            link.push_str(", ");
                            link.push_str(text.trim());
                        }
                        None => kept.link = Some(text.trim().to_string()),
                    },
                    Err(_) => match &mut kept.link {
                        Some(link) => {
                            link.push_str(", ");
                            link.push('\u{fffd}');
                        }
                        None => kept.link = Some(String::from('\u{fffd}')),
                    },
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
    pub body: Wiped,
}

/// Why an outcome is what it is: the line the driver logs (info for a decline, warn for an outage).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Why(pub String);

/// Where the login ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Done {
    /// Identified. `truncated`: the org list was cut at [`MAX_ORG_PAGES`] pages, so the groups are the orgs read.
    Identity {
        /// The identity.
        principal: Principal,
        /// Whether the org list was cut.
        truncated: bool,
    },
    /// The IdP answered and the sign-in is declined.
    Decline(Why),
    /// The IdP could not be reached, or the login could not finish.
    Outage {
        /// The seconds the IdP asked to be left alone for (its `Retry-After`, or its rate-limit reset), when it
        /// named any.
        retry_after: Option<u64>,
        /// The status the IdP answered, when it answered one.
        status: Option<u16>,
        /// The line to log.
        why: Why,
    },
}

/// What `advance` decided.
pub(crate) enum Step {
    /// Send this hop, then call `advance` with its answer.
    Send(HopSpec),
    /// The login is over.
    Done(Done),
}

/// The state kept per flow between hops, owned by the flow.
#[derive(Default)]
struct FlowState {
    access_token: Option<Wiped>,
    user: Option<GhUser>,
    /// The org groups the pages read so far gave.
    orgs: Vec<u64>,
    /// The org pages read so far.
    pages: usize,
    /// The hop the next answer is the answer of (the one sent last).
    hop: Hop,
    /// The URL the last hop was sent to (the base for relative pagination).
    sent_to: String,
}

/// One login in flight: the callback's first hop until it is sent, the step machine's state, the hops sent.
pub(crate) struct Flow {
    /// The token exchange the callback's code, redirect URI and verifier make, until the first step takes it
    /// (`None` when one of them was absent or empty). Its values are wiped once it is taken.
    first: Option<HopSpec>,
    state: FlowState,
    turns: usize,
}

impl Drop for Flow {
    /// A first hop never taken (the flow dropped before its first step) still wipes its code and verifier.
    fn drop(&mut self) {
        if let Some(hop) = &mut self.first {
            wipe_hop(hop);
        }
    }
}

/// The GitHub login: the settings and the identity domain they name.
pub(crate) struct GithubLogin {
    pub(crate) cfg: GitHubConfig,
    pub(crate) domain: IdentityDomain,
}

impl GithubLogin {
    /// The GitHub authorize URL for a BEGIN.
    pub(crate) fn begin_login<S: AsRef<str>>(
        &self,
        redirect_uri: &str,
        state: &str,
        code_challenge: &str,
        scopes: impl IntoIterator<Item = S>,
    ) -> String {
        build_github_authorize_url(&self.cfg, redirect_uri, state, code_challenge, scopes)
    }

    /// A new GitHub callback flow. The nonce core minted is unused: GitHub identity comes from authenticated
    /// REST /user, not an OIDC ID token.
    pub(crate) fn start(
        &self,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Flow {
        let first =
            match (given(code), given(redirect_uri), given(code_verifier)) {
                (Some(code), Some(redirect_uri), Some(code_verifier)) => Some(
                    build_token_exchange(&self.cfg, code, redirect_uri, code_verifier),
                ),
                _ => None,
            };
        Flow {
            first,
            state: FlowState::default(),
            turns: 0,
        }
    }

    /// Run the machine one turn: `answer` is the reply to the hop sent last (none before the first). `now_s` is
    /// the host's wall clock, read only to turn an absolute reset time into a retry hint.
    pub(crate) fn advance(&self, flow: &mut Flow, answer: Option<Answer>, now_s: u64) -> Step {
        let answered = match answer {
            Some(a) => {
                if a.body.as_slice().len() > MAX_HOP_REPLY_BYTES {
                    flow.state = FlowState::default();
                    return Step::Done(Done::Outage {
                        retry_after: None,
                        status: Some(a.status),
                        why: Why(format!(
                            "a hop reply passed the {MAX_HOP_REPLY_BYTES}-byte cap"
                        )),
                    });
                }
                Some(a)
            }
            None => None,
        };
        match self.step(flow, answered, now_s) {
            Turn::Exchange(mut hop) => {
                if flow.turns >= MAX_HOPS {
                    wipe_hop(&mut hop);
                    flow.state = FlowState::default();
                    return Step::Done(Done::Outage {
                        retry_after: None,
                        status: None,
                        why: Why(format!("hop limit ({MAX_HOPS}) spent without an identity")),
                    });
                }
                flow.turns += 1;
                flow.state.sent_to.clone_from(&hop.url);
                Step::Send(hop)
            }
            Turn::Identify(principal, truncated) => Step::Done(Done::Identity {
                principal,
                truncated,
            }),
            Turn::Decline(why) => Step::Done(Done::Decline(why)),
            Turn::Outage {
                retry_after,
                status,
                why,
            } => Step::Done(Done::Outage {
                retry_after,
                status,
                why,
            }),
        }
    }

    /// The `complete_login` step machine, over the flow's own state.
    fn step(&self, flow: &mut Flow, answer: Option<Answer>, now_s: u64) -> Turn {
        let Some(Answer {
            status,
            fields,
            body,
        }) = answer
        else {
            let Some(first) = flow.first.take() else {
                return Turn::Decline(Why(
                    "declined, the callback lacks its code, redirect_uri or code_verifier (or one is empty)"
                        .to_string(),
                ));
            };
            return Turn::Exchange(first);
        };
        let body = body.text();
        let request_url = std::mem::take(&mut flow.state.sent_to);

        let hop = flow.state.hop;
        // OWNER-SIGNED 2026-10-30: only a credential error is a declined sign-in; every other answer that is no
        // 2xx is the IdP not answering this hop, an outage (retryable); the step carries the IdP's retry hint
        // when it gave one.
        if !(200..300).contains(&status) {
            let turn = refused_answer(hop, status, &fields, body, now_s);
            flow.state = FlowState::default();
            return turn;
        }
        match hop {
            Hop::Token => {
                let Some(token) = parse_access_token(body) else {
                    flow.state = FlowState::default();
                    return token_refusal(body);
                };
                flow.state = FlowState {
                    access_token: Some(token),
                    hop: Hop::User,
                    ..FlowState::default()
                };
                Turn::Exchange(build_userinfo_get(&self.cfg))
            }
            Hop::User => {
                let Some(user) = parse_user(body) else {
                    flow.state = FlowState::default();
                    return outage(
                        None,
                        Some(status),
                        "/user answered 2xx with no user (a login and a numeric id)".to_string(),
                    );
                };
                if !self.cfg.fetch_orgs {
                    flow.state = FlowState::default();
                    return Turn::Identify(build_principal(&self.domain, &user, Vec::new()), false);
                }
                flow.state.user = Some(user);
                flow.state.hop = Hop::Orgs;
                Turn::Exchange(build_orgs_get(&self.cfg))
            }
            Hop::Orgs => {
                let mut state = std::mem::take(&mut flow.state);
                let mut orgs = std::mem::take(&mut state.orgs);
                let (Some(user), Some(())) = (state.user, parse_org_groups_into(body, &mut orgs))
                else {
                    return outage(
                        None,
                        Some(status),
                        "/user/orgs answered 2xx with no org list".to_string(),
                    );
                };
                let pages = state.pages + 1;

                let next = match fields.link.as_deref().map(read_link) {
                    None => None,
                    Some(Some(next)) => next,
                    Some(None) => {
                        return outage(
                            None,
                            Some(status),
                            format!("/user/orgs answered a Link field that cannot be read (page {pages}); login cannot finish"),
                        );
                    }
                };
                let mut truncated = false;
                if let Some(next) = next {
                    let Some(next) = next_on_origin(next, &request_url, &self.cfg.api_base) else {
                        return outage(
                            None,
                            Some(status),
                            "/user/orgs answered an invalid or foreign-origin next link; login cannot finish"
                                .to_string(),
                        );
                    };
                    if pages < MAX_ORG_PAGES {
                        flow.state = FlowState {
                            access_token: state.access_token,
                            user: Some(user),
                            orgs,
                            pages,
                            hop: Hop::Orgs,
                            sent_to: String::new(),
                        };
                        return Turn::Exchange(build_orgs_page_get(next.as_str()));
                    }
                    truncated = true;
                }
                Turn::Identify(build_principal(&self.domain, &user, orgs), truncated)
            }
        }
    }

    /// The access token the hop about to be sent presents (an authenticated hop), if the flow holds one.
    pub(crate) fn bearer<'f>(&self, flow: &'f Flow) -> Option<&'f Wiped> {
        flow.state.access_token.as_ref()
    }
}

/// A callback value, `None` when absent or empty.
fn given(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

/// What one turn of the step machine decided.
enum Turn {
    /// Send this hop.
    Exchange(HopSpec),
    /// Identified (and whether the org list was cut).
    Identify(Principal, bool),
    /// The IdP declined the sign-in.
    Decline(Why),
    /// The IdP could not answer, or answered something that is no sign-in answer.
    Outage {
        retry_after: Option<u64>,
        status: Option<u16>,
        why: Why,
    },
}

fn outage(retry_after: Option<u64>, status: Option<u16>, why: String) -> Turn {
    Turn::Outage {
        retry_after,
        status,
        why: Why(why),
    }
}

/// The hops of a GitHub login.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Hop {
    /// The token exchange.
    #[default]
    Token,
    /// `GET /user`.
    User,
    /// `GET /user/orgs`.
    Orgs,
}

impl Hop {
    /// The hop as a log names it (never the URL string).
    fn path(self) -> &'static str {
        match self {
            Hop::Token => "/login/oauth/access_token",
            Hop::User => "/user",
            Hop::Orgs => "/user/orgs",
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
    if let Some(after) = fields.retry_after.as_deref() {
        if let Some(after) = secs(after) {
            return Some(after);
        }
        if let Some(at) = http_date_unix(after) {
            return Some(at.saturating_sub(now));
        }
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

/// An HTTP-date (RFC 9110 §5.6.7, all three formats) as Unix seconds.
fn http_date_unix(text: &str) -> Option<u64> {
    httpdate::parse_http_date(text)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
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
/// * `/user`, `/user/orgs`: a 401 (the token is not accepted) is declined; a 403 that is GitHub's
///   rate limit is an outage carrying its retry hint; any other 403 on `/user/orgs` is the token
///   lacking `read:org`, the operator's to fix (an outage, at warn); anything else is an outage.
fn refused_answer(hop: Hop, status: u16, fields: &ReplyFields, body: &str, now_s: u64) -> Turn {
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
            let code = code.as_deref().map(loggable);
            if let Some(code) = code.filter(|code| OPERATOR_TOKEN_ERRORS.contains(code)) {
                return outage(
                    None,
                    Some(status),
                    format!("the token endpoint refused this client: the operator's configuration (error {code}; check client_id, client_secret, the OAuth App's callback URL and that the app is not suspended)"),
                );
            }
            if let Some(code) = code.filter(|code| RFC6749_TOKEN_ERRORS.contains(code)) {
                return Turn::Decline(Why(
                    if matches!(code, "invalid_client" | "unauthorized_client") {
                        format!("declined, the token endpoint refused this client (status {status}, error {code}; check client_id and client_secret)")
                    } else {
                        format!("declined, the token endpoint refused the code (status {status}, error {code})")
                    },
                ));
            }
            if let Some(code) = code.filter(|code| USER_TOKEN_ERRORS.contains(code)) {
                return Turn::Decline(Why(format!(
                    "declined, the token endpoint refused the code (status {status}, error {code})"
                )));
            }
            outage(
                None,
                Some(status),
                format!("the token endpoint answered a status that is no credential error (status {status})"),
            )
        }
        Hop::User | Hop::Orgs => {
            if status == 401 {
                return Turn::Decline(Why(format!(
                    "declined, GitHub did not accept the access token (status {status}, hop {path})"
                )));
            }
            if status == 403 && hop == Hop::Orgs {
                return outage(
                    None,
                    Some(status),
                    "/user/orgs answered 403: the access token lacks the read:org scope (check the OAuth App and the scopes setting)"
                        .to_string(),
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

/// GitHub's `error` code from a token response body (JSON `error` or form `error=`), if any. Only the `error`
/// member is read: the access token beside it is never copied.
fn github_error(body: &str) -> Option<Cow<'_, str>> {
    /// The `error` member alone; every other member is ignored unread.
    #[derive(Deserialize)]
    struct ErrorMember {
        error: Option<String>,
    }
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return sonic_rs::from_str::<ErrorMember>(trimmed)
            .ok()?
            .error
            .map(Cow::Owned);
    }
    if trimmed.starts_with('[') {
        return None;
    }
    trimmed
        .split('&')
        .find_map(|p| p.strip_prefix("error="))
        .map(|v| {
            if !v.contains(['+', '%']) {
                return Cow::Borrowed(v);
            }
            // Decoded bytes that are not UTF-8 are no loggable code (`loggable` prints them as
            // unrecognised, as it does the U+FFFD they would read as).
            match String::from_utf8(form_decode(v).as_slice().to_vec()) {
                Ok(code) => Cow::Owned(code),
                Err(_) => Cow::Borrowed("\u{fffd}"),
            }
        })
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
fn token_refusal(body: &str) -> Turn {
    let Some(code) = github_error(body) else {
        return outage(
            None,
            None,
            "the token endpoint answered 2xx with neither a bearer access_token nor an error"
                .to_string(),
        );
    };
    let code = loggable(&code);
    if USER_TOKEN_ERRORS.contains(&code) {
        return Turn::Decline(Why(format!(
            "declined, the token endpoint refused the code (error {code})"
        )));
    }
    if OPERATOR_TOKEN_ERRORS.contains(&code) {
        return outage(
            None,
            None,
            format!("the token endpoint refused this client: the operator's configuration (error {code}; check client_id, client_secret, the OAuth App's callback URL and that the app is not suspended)"),
        );
    }
    outage(
        None,
        None,
        format!("the token endpoint answered an error that is no declined sign-in (error {code})"),
    )
}

/// Wipe the described hop's values once it is sent: `HopSpec.form` carries the code and the verifier.
pub(crate) fn wipe_hop(hop: &mut HopSpec) {
    for (_, v) in &mut hop.form {
        v.zeroize();
    }
}

#[cfg(test)]
mod tests;
