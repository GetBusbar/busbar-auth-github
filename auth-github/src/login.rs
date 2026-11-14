// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin-owned login: it holds its own client secret and makes its token exchange through its
//! own need, one-shot `exchange()` per hop.
//!
//! The plugin runs the hop loop itself, sans-IO: [`GithubLogin::drive`] turns the step machine over
//! one flow's own state, renders each hop (vetting its URL, injecting `client_secret`, sanitising its
//! headers), and hands it to an [`Exchange`], which answers [`Fetched::Pending`] until the response
//! is in. A pending exchange returns [`LoginStep::Pending`] with the flow parked on that hop; the
//! next `drive` re-issues the SAME request (a one-shot exchange answers its stored result on the
//! re-issue, never sending twice).
//!
//! What the answer means:
//!
//! | answer | step |
//! |---|---|
//! | an identity reached | [`LoginStep::Identity`] |
//! | a credential error, declined (`LOGIN_BAD_CREDENTIAL`) | [`LoginStep::BadCredential`] |
//! | the IdP not answering, a hop refused or unreachable, the hop limit spent (`LOGIN_OUTAGE`) | [`LoginStep::Outage`] |
//!
//! The HTTP status each verdict is answered with is the host's, not this plugin's.
//!
//! Any HTTP status the IdP answers is fed back to the step machine, per hop (OWNER-SIGNED
//! 2026-10-30: only a credential error is a declined sign-in). The token endpoint's `400`/`401`
//! carrying an RFC 6749 §5.2 `error`, and a revoked token's `401` from `/user` or `/user/orgs`, are
//! declined. A `5xx`, a `429`, GitHub's `403` rate limit, a `403` on `/user/orgs` (the token lacks
//! `read:org`), a redirect, a `404`, a `408` or any other status is the IdP not answering:
//! [`LoginStep::Outage`], which the host answers 503, retryable, carrying the IdP's retry hint
//! (`retry-after` seconds or HTTP-date, or the seconds to `x-ratelimit-reset`) when it gave one.
//!
//! The auth ABI adapter is [`crate::door`]: it calls [`GithubLogin::open`],
//! [`GithubLogin::begin_login`], [`GithubLogin::start`] and [`GithubLogin::drive`], keeping one
//! [`LoginFlow`] per ticket and each [`Exchange`] one framed `exchange()` over the plugin's need.

use crate::guard::{sanitize_hop_header, vet_hop_url, Refused};
use crate::{
    build_github_authorize_url, build_orgs_get, build_orgs_page_get, build_principal,
    build_token_exchange, build_userinfo_get, parse_access_token, parse_org_groups_into,
    parse_user, read_link, GhUser, GitHubConfig, IdentityDomain,
};
use busbar_contract::abi::sdk::cred::{Cred, FormBody};
use busbar_contract::abi::sdk::exchange::{Exchange as Wire, Request};
use busbar_contract::auth::{LoginHop, Principal};
use busbar_contract::net::scheme_is;
use busbar_contract::secure::{SecureString, SecureVec};
use foldhash::HashSet;
use std::borrow::Cow;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// The per-hop request timeout.
pub const HOP_TIMEOUT_MS: u64 = 10_000;
/// The most `/user/orgs` pages read per login (requests ask for [`crate::ORGS_PER_PAGE`] entries a
/// page, and a page carrying more is refused). A next link left after the last is logged as a
/// truncated org list, and the login identifies with the orgs read.
pub const MAX_ORG_PAGES: usize = 10;
/// The bound on the hops one callback sends: the token exchange, `/user`, and the org pages.
pub const MAX_HOPS: usize = 2 + MAX_ORG_PAGES;
/// The most a hop's reply body may carry: 256 KiB, the auth kind's bound on a token or userinfo
/// endpoint's answer (the exchange refuses past it, `reply_limit`; `drive` checks it again). A
/// GitHub token response or `/user` is under 2 KiB; a full 100-entry `/user/orgs` page is ~100 KiB.
pub const MAX_HOP_REPLY_BYTES: usize = 256 * 1024;

/// One hop, rendered as it goes on the wire: method, target, the public header fields in order
/// (lowercase names), the bearer (the chip's), the form body (its secret the chip's), the timeout.
///
/// The method and the header fields are held as the bytes the SDK request owns, so [`Self::wire`]
/// moves them into it rather than copying.
#[derive(Clone, PartialEq, Eq)]
pub struct HopRequest {
    /// `GET` or `POST`. Moved into the SDK request by [`Self::wire`].
    pub method: String,
    /// The absolute URL.
    pub target: String,
    /// The public header fields, in order, as bytes. Moved into the SDK request by [`Self::wire`].
    pub fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// The access token an authenticated hop presents: sealed in as `authorization: Bearer` first
    /// (right after `content-type` on a hop that has one, where 1.5.5's http stack wrote it).
    pub bearer: Option<Cred>,
    /// The `application/x-www-form-urlencoded` body (empty for a GET). The token exchange's
    /// carries the client secret sealed; its public values (the code, the verifier) are wiped
    /// with it.
    pub body: FormBody,
    /// The hop's timeout.
    pub timeout_ms: u64,
}

/// The header names of a request's fields, for `Debug` (a value may be a credential).
struct FieldNames<'a>(&'a [(Vec<u8>, Vec<u8>)]);

impl fmt::Debug for FieldNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(n, _)| String::from_utf8_lossy(n)))
            .finish()
    }
}

impl fmt::Debug for HopRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopRequest")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("fields", &FieldNames(&self.fields))
            .field("bearer", &self.bearer.is_some())
            .field("body", &self.body)
            .finish()
    }
}

/// A request target: the path and query of a URL, as the request line writes it. A URL with no path
/// is `/`, and one whose query follows the authority directly is `/` then the query; the leading
/// `/` is a static string, so the target is the URL's own text, never rebuilt.
#[derive(Clone, Copy)]
pub(crate) struct Target<'a> {
    lead: &'static str,
    rest: &'a str,
}

impl Target<'_> {
    /// The target's length in bytes.
    pub(crate) fn len(&self) -> usize {
        self.lead.len() + self.rest.len()
    }

    /// The target as the bytes the SDK request owns: one allocation of the exact size, written once.
    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.len()];
        let (lead, rest) = out.split_at_mut(self.lead.len());
        lead.copy_from_slice(self.lead.as_bytes());
        rest.copy_from_slice(self.rest.as_bytes());
        out
    }
}

/// `url` as the need's target (scheme and authority) and the request target (path and query).
pub(crate) fn split(url: &str) -> Option<(&str, Target<'_>)> {
    let host_at = url.find("://")? + 3;
    let path_at = url[host_at..]
        .find(['/', '?'])
        .map_or(url.len(), |i| host_at + i);
    let (origin, path) = url.split_at(path_at);
    let target = match path.as_bytes().first() {
        None => Target {
            lead: "/",
            rest: "",
        },
        Some(b'?') => Target {
            lead: "/",
            rest: path,
        },
        Some(_) => Target {
            lead: "",
            rest: path,
        },
    };
    Some((origin, target))
}

impl HopRequest {
    /// The SDK exchange that sends this hop: the public fields framed as they are, the bearer
    /// sealed in as `authorization` first (after a `content-type`), the form encoded by the SDK
    /// into the body it sends, the reply bounded by `reply_limit`. `None`: the URL has no scheme
    /// and authority, the form could not be encoded, or the exchange refused the request.
    ///
    /// The method and the fields MOVE into the exchange (this request keeps its target, bearer and
    /// body): a hop is framed once, and the framed exchange is what a re-issue answers from.
    #[must_use]
    pub fn wire(&mut self, reply_limit: usize) -> Option<Wire> {
        let Some((_, target)) = split(&self.target) else {
            tracing::warn!(
                module = "github",
                "github login: a hop URL has no scheme and authority to split"
            );
            return None;
        };
        let body = match self.body.encoded() {
            Ok(body) => body,
            Err(_) => {
                tracing::warn!(
                    module = "github",
                    "github login: the hop's form body could not be encoded"
                );
                return None;
            }
        };
        let fields = std::mem::take(&mut self.fields);
        let at = fields
            .iter()
            .position(|(n, _)| n.as_slice() == b"content-type")
            .map_or(0, |i| i + 1);
        let sealed = match &self.bearer {
            Some(b) => vec![(at, Vec::from(*b"authorization"), b.bearer())],
            None => Vec::new(),
        };
        let request = Request {
            method: std::mem::take(&mut self.method).into_bytes(),
            target: target.bytes(),
            fields,
            body: Vec::new(),
            timeout_ms: self.timeout_ms,
        };
        match Wire::request_with(request, sealed, Some(body)) {
            Ok(w) => Some(w.reply_limit(reply_limit)),
            Err(e) => {
                tracing::warn!(module = "github", error = ?e, "github login: the hop request was refused");
                None
            }
        }
    }
}

/// The reply header fields the step machine reads, and no others: GitHub's rate-limit answer
/// (`retry-after`, `x-ratelimit-remaining`, `x-ratelimit-reset`) and its pagination (`link`). Every
/// other field the far end sent is dropped where the reply is read. These are exactly the names
/// the door's needs declare kept ([`KEPT_REPLY_FIELDS`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplyFields {
    /// `retry-after`.
    pub retry_after: Option<String>,
    /// `x-ratelimit-remaining`.
    pub ratelimit_remaining: Option<String>,
    /// `x-ratelimit-reset` (Unix seconds).
    pub ratelimit_reset: Option<String>,
    /// `link` (RFC 8288).
    pub link: Option<String>,
}

/// The response head fields [`ReplyFields`] reads (lower-case), and so the ones the door's needs
/// name under `KEEP_NAMED`: the host hands the plugin these and no others.
pub const KEPT_REPLY_FIELDS: [&str; 4] = [
    "link",
    "retry-after",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
];

impl ReplyFields {
    /// The kept fields of a reply's field block, names matched case-insensitively. Repeated Link
    /// lines are one comma-separated list, a line that is not UTF-8 kept in it as one U+FFFD (so
    /// the list reads as unreadable, never as absent); other fields keep the first UTF-8 value.
    ///
    /// A value passed owned is moved into the kept field (trimmed in place), never copied; every
    /// value that is not kept is wiped as it is dropped, as the reply it came from would be.
    pub fn kept<N, V>(fields: impl IntoIterator<Item = (N, V)>) -> Self
    where
        N: AsRef<[u8]>,
        V: Into<Vec<u8>>,
    {
        let mut kept = Self::default();
        for (name, value) in fields {
            let name: &[u8] = name.as_ref();
            let mut value = SecureVec::from(Into::<Vec<u8>>::into(value));
            if name.eq_ignore_ascii_case(b"link") {
                match std::str::from_utf8(&value) {
                    Ok(text) => match &mut kept.link {
                        Some(link) => {
                            link.push_str(", ");
                            link.push_str(text.trim());
                        }
                        None => kept.link = Some(trimmed(take_text(&mut value))),
                    },
                    Err(_) => match &mut kept.link {
                        Some(link) => {
                            link.push_str(", ");
                            link.push('\u{fffd}');
                        }
                        None => kept.link = Some(crate::cold::unreadable_link()),
                    },
                }
                continue;
            }
            let slot = if name.eq_ignore_ascii_case(b"retry-after") {
                &mut kept.retry_after
            } else if name.eq_ignore_ascii_case(b"x-ratelimit-remaining") {
                &mut kept.ratelimit_remaining
            } else if name.eq_ignore_ascii_case(b"x-ratelimit-reset") {
                &mut kept.ratelimit_reset
            } else {
                continue;
            };
            if slot.is_none() && std::str::from_utf8(&value).is_ok() {
                *slot = Some(trimmed(take_text(&mut value)));
            }
        }
        kept
    }
}

/// `bytes` known to be UTF-8, moved out of its wiping owner as the text it is.
fn take_text(bytes: &mut SecureVec) -> String {
    String::from_utf8(std::mem::take(bytes).into_vec()).unwrap_or_default()
}

/// `text` without its leading and trailing whitespace, trimmed in place.
fn trimmed(mut text: String) -> String {
    let end = text.trim_end().len();
    text.truncate(end);
    let lead = text.len() - text.trim_start().len();
    if lead != 0 {
        text.drain(..lead);
    }
    text
}

/// What the far end answered.
#[derive(Clone)]
pub struct HopResponse {
    /// The HTTP status.
    pub status: u16,
    /// The header fields the step machine reads ([`ReplyFields`]).
    pub fields: ReplyFields,
    /// The body bytes, wiped on drop: the token response carries the access token.
    pub body: SecureVec,
}

impl PartialEq for HopResponse {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status
            && self.fields == other.fields
            && self.body.as_slice() == other.body.as_slice()
    }
}

impl Eq for HopResponse {}

impl fmt::Debug for HopResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// What a one-shot exchange answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// Not yet: the wake fires when it is; re-issue the same request then.
    Pending,
    /// The response.
    Ready(HopResponse),
    /// No response: refused, connect, TLS, timeout or an unreadable body.
    Unreachable,
}

/// The one-shot exchange over the plugin's own need (the SDK's `exchange()` in the door).
pub trait Exchange {
    /// Send `request` (or, re-issued, answer its stored result). The first send frames the hop
    /// ([`HopRequest::wire`]), which moves the request's method and fields into the exchange.
    fn exchange(&mut self, request: &mut HopRequest) -> Fetched;

    /// The wall clock, read only when the IdP answered something that is no success, to turn a
    /// reset time into a retry hint. `None`: no wall clock is readable.
    fn wall_now(&mut self) -> Option<SystemTime> {
        None
    }
}

/// Where one `drive` left the login.
#[derive(Debug, Clone, PartialEq)]
pub enum LoginStep {
    /// Waiting on an exchange.
    Pending,
    /// Identified.
    Identity(Principal),
    /// The IdP answered and the sign-in is declined.
    BadCredential,
    /// The IdP could not be reached, or the login could not finish.
    Outage {
        /// The seconds the IdP asked to be left alone for (its `Retry-After`, or its rate-limit
        /// reset), when it named any.
        retry_after: Option<u64>,
    },
}

/// The state kept per flow between hops, owned by the flow.
#[derive(Default)]
struct FlowState {
    access_token: Option<Cred>,
    user: Option<GhUser>,
    /// The org groups the pages read so far gave.
    orgs: Vec<u64>,
    /// The org pages read so far.
    pages: usize,
    /// The hop the next answer is the answer of (the one sent last).
    hop: Hop,
}

/// The callback's first hop and the last hop answer the step machine reads, every credential among
/// them wiped on drop.
#[derive(Default)]
struct Callback {
    /// The token exchange the callback's code, redirect URI and verifier make, until the first step
    /// takes it (`None` when one of them was absent or empty). Its public values are wiped once it
    /// is rendered, so the callback's inputs are copied once, into the hop that carries them.
    first: Option<LoginHop>,
    /// The unconsumed answer: status, kept fields, body and request URL (the base for relative
    /// pagination). The body is wiped when consumed, before issuing or parking the next hop.
    answer: Option<(u16, ReplyFields, SecureString, String)>,
    /// The wall clock read when a non-2xx answer arrived, for the retry hint it may carry.
    wall: Option<SystemTime>,
}

impl Drop for Callback {
    /// A first hop never taken (the flow dropped before its first step) still wipes its code and verifier.
    fn drop(&mut self) {
        if let Some(hop) = &mut self.first {
            wipe_hop(hop);
        }
    }
}

/// One login in flight: the callback's inputs, the step machine's state, the hop parked on a
/// pending exchange, and the answer once reached (a re-call is served from it, never re-run: an
/// authorization code redeems once).
pub struct LoginFlow {
    req: Callback,
    state: FlowState,
    turns: usize,
    inflight: Option<HopRequest>,
    done: Option<LoginStep>,
}

impl fmt::Debug for LoginFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginFlow")
            .field("turns", &self.turns)
            .field("inflight", &self.inflight)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

/// The GitHub login, holding its own client secret.
pub struct GithubLogin {
    pub(crate) cfg: GitHubConfig,
    pub(crate) domain: IdentityDomain,
    pub(crate) client_secret: Option<Cred>,
    pub(crate) allowed_hosts: HashSet<String>,
}

impl fmt::Debug for GithubLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubLogin")
            .field("client_id", &self.cfg.client_id)
            .finish_non_exhaustive()
    }
}

impl GithubLogin {
    /// Start a login: the GitHub authorize URL.
    #[must_use]
    pub fn begin_login<S: AsRef<str>>(
        &self,
        redirect_uri: &str,
        state: &str,
        code_challenge: &str,
        scopes: impl IntoIterator<Item = S>,
    ) -> String {
        build_github_authorize_url(&self.cfg, redirect_uri, state, code_challenge, scopes)
    }

    /// A new GitHub callback flow. The shared ABI nonce is unused: GitHub identity
    /// comes from authenticated REST /user, not an OIDC ID token.
    #[must_use]
    pub fn start(
        &self,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        _nonce: Option<&str>,
    ) -> LoginFlow {
        let first =
            match (given(code), given(redirect_uri), given(code_verifier)) {
                (Some(code), Some(redirect_uri), Some(code_verifier)) => Some(
                    build_token_exchange(&self.cfg, code, redirect_uri, code_verifier),
                ),
                _ => None,
            };
        LoginFlow {
            req: Callback {
                first,
                answer: None,
                wall: None,
            },
            state: FlowState::default(),
            turns: 0,
            inflight: None,
            done: None,
        }
    }

    /// Run `flow` as far as it goes without waiting: the hop loop, over `ex`. A finished flow
    /// keeps its answer: a re-call answers it again, never re-running the hops.
    #[cfg(test)] // The door drives with `drive_once`.
    pub fn drive(&self, flow: &mut LoginFlow, ex: &mut dyn Exchange) -> LoginStep {
        self.run(flow, ex, Keep::Answer)
    }

    /// [`Self::drive`] for a caller that drops `flow` once it is not pending (the door): the
    /// answer is handed over, not copied, and the flow keeps only an outage in its place, so a
    /// re-call still never re-runs the hops (an authorization code redeems once).
    pub fn drive_once(&self, flow: &mut LoginFlow, ex: &mut dyn Exchange) -> LoginStep {
        self.run(flow, ex, Keep::Outage)
    }

    fn run(&self, flow: &mut LoginFlow, ex: &mut dyn Exchange, keep: Keep) -> LoginStep {
        if let Some(done) = &flow.done {
            return done.clone();
        }
        let finish = |flow: &mut LoginFlow, step: LoginStep| finish(flow, step, keep);
        loop {
            let mut request = match flow.inflight.take() {
                Some(parked) => parked,
                None => match self.step(flow) {
                    Turn::Identify(p) => return finish(flow, LoginStep::Identity(p)),
                    Turn::Decline => return finish(flow, LoginStep::BadCredential),

                    Turn::Outage { retry_after } => {
                        return finish(flow, LoginStep::Outage { retry_after })
                    }
                    Turn::Exchange(mut hop) => {
                        if flow.turns >= MAX_HOPS {
                            wipe_hop(&mut hop);
                            tracing::warn!(
                                module = "github",
                                "github login: hop limit ({MAX_HOPS}) spent without an identity"
                            );
                            return finish(flow, LoginStep::Outage { retry_after: None });
                        }
                        flow.turns += 1;
                        let rendered = self.render(&mut hop, flow.state.access_token.as_ref());
                        wipe_hop(&mut hop);
                        match rendered {
                            Ok(r) => r,

                            Err(Refused) => {
                                return finish(flow, LoginStep::Outage { retry_after: None })
                            }
                        }
                    }
                },
            };
            match ex.exchange(&mut request) {
                Fetched::Pending => {
                    flow.inflight = Some(request);
                    return LoginStep::Pending;
                }
                Fetched::Unreachable => {
                    tracing::warn!(
                        module = "github",
                        hop = flow.state.hop.path(),
                        "github login: the hop could not be made (refused, connect, TLS, timeout, or a request that could not be framed)"
                    );
                    return finish(flow, LoginStep::Outage { retry_after: None });
                }
                Fetched::Ready(mut resp) => {
                    if resp.body.len() > MAX_HOP_REPLY_BYTES {
                        tracing::warn!(
                            module = "github",
                            bytes = resp.body.len(),
                            "github login: a hop reply passed the {MAX_HOP_REPLY_BYTES}-byte cap"
                        );
                        return finish(flow, LoginStep::Outage { retry_after: None });
                    }
                    let body = text_of(std::mem::take(&mut resp.body).into_vec());
                    if !(200..300).contains(&resp.status) {
                        flow.req.wall = ex.wall_now();
                    }

                    flow.req.answer = Some((
                        resp.status,
                        std::mem::take(&mut resp.fields),
                        body,
                        request.target,
                    ));
                }
            }
        }
    }

    /// The `complete_login` step machine, over the flow's own state.
    fn step(&self, flow: &mut LoginFlow) -> Turn {
        let Some((status, fields, body, request_url)) = flow.req.answer.take() else {
            let Some(first) = flow.req.first.take() else {
                tracing::info!(module = "github", "github login: declined, the callback lacks its code, redirect_uri or code_verifier (or one is empty)");
                return Turn::Decline;
            };
            return Turn::Exchange(first);
        };
        let body = body.as_str();

        let hop = flow.state.hop;
        // OWNER-SIGNED 2026-10-30: only a credential error is a declined sign-in; every other
        // answer that is no 2xx is the IdP not answering this hop, an outage (the host answers
        // 503, retryable); the step carries the IdP's retry hint when it gave one.
        if !(200..300).contains(&status) {
            let turn = refused_answer(hop, status, &fields, body, flow.req.wall.take());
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
                    access_token: Some(
                        token.require_secure_if(scheme_is(&self.cfg.api_base, "https")),
                    ),
                    hop: Hop::User,
                    ..FlowState::default()
                };
                Turn::Exchange(build_userinfo_get(&self.cfg))
            }
            Hop::User => {
                let Some(user) = parse_user(body) else {
                    tracing::warn!(
                        module = "github",
                        hop = hop.path(),
                        "github login: /user answered 2xx with no user (a login and a numeric id)"
                    );
                    flow.state = FlowState::default();
                    return Turn::Outage { retry_after: None };
                };
                if !self.cfg.fetch_orgs {
                    flow.state = FlowState::default();
                    return Turn::Identify(build_principal(&self.domain, &user, Vec::new()));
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
                    tracing::warn!(
                        module = "github",
                        hop = hop.path(),
                        "github login: /user/orgs answered 2xx with no org list"
                    );
                    return Turn::Outage { retry_after: None };
                };
                let pages = state.pages + 1;

                let next = match fields.link.as_deref().map(read_link) {
                    None => None,
                    Some(Some(next)) => next,
                    Some(None) => {
                        tracing::warn!(
                            module = "github",
                            pages,
                            "github login: /user/orgs answered a Link field that cannot be read; login cannot finish"
                        );
                        return Turn::Outage { retry_after: None };
                    }
                };
                if let Some(next) = next {
                    let Some(next) = next_on_origin(next, &request_url, &self.cfg.api_base) else {
                        tracing::warn!(
                            module = "github",
                            "github login: /user/orgs answered an invalid or foreign-origin next link; login cannot finish"
                        );
                        return Turn::Outage { retry_after: None };
                    };
                    if pages < MAX_ORG_PAGES {
                        flow.state = FlowState {
                            access_token: state.access_token,
                            user: Some(user),
                            orgs,
                            pages,
                            hop: Hop::Orgs,
                        };
                        return Turn::Exchange(build_orgs_page_get(next.as_str()));
                    }
                    tracing::warn!(
                        module = "github",
                        pages,
                        "github login: the org list is truncated at {MAX_ORG_PAGES} pages: org groups past it are not granted"
                    );
                }
                Turn::Identify(build_principal(&self.domain, &user, orgs))
            }
        }
    }

    /// Render a hop up to the send: vet the URL, seal the client secret into the named form
    /// field (or drop the placeholder when there is none), and lay out the fields as the http
    /// stack wrote them (`content-type` first when the hop has a form body, the hop's sanitised
    /// headers, then the default `accept: */*` when the hop set none). An authenticated hop carries
    /// `bearer`, which the chip writes as `authorization` first (after `content-type`, if any).
    ///
    /// The hop's method, URL and headers MOVE into the request (the hop is spent, its form values
    /// wiped by the caller); the plugin never holds the secret's or the bearer's bytes here: the body
    /// is a [`FormBody`] the SDK encodes at the wire.
    fn render(&self, hop: &mut LoginHop, bearer: Option<&Cred>) -> Result<HopRequest, Refused> {
        vet_hop_url(&hop.url, &self.allowed_hosts)?;

        if bearer.is_some_and(|b| !b.is_field_value()) {
            tracing::warn!(
                module = "github",
                header = "authorization",
                "github login: hop refused, a header value has a control byte"
            );
            return Err(Refused);
        }
        let field = hop.secret_form_field.as_deref();
        let mut body = FormBody::new();
        let mut sealed = false;
        for (k, v) in &hop.form {
            if Some(k.as_str()) == field {
                if let Some(secret) = &self.client_secret {
                    body = body.sealed(k, secret);
                    sealed = true;
                }
            } else {
                body = body.public(k, v);
            }
        }
        if let (Some(field), Some(secret), false) = (field, &self.client_secret, sealed) {
            body = body.sealed(field, secret);
            sealed = true;
        }
        if hop.method.is_empty() || !hop.method.bytes().all(|b| b.is_ascii_alphabetic()) {
            tracing::warn!(
                module = "github",
                "github login: hop refused, method is not a non-empty alphabetic token"
            );
            return Err(Refused);
        }
        let method = std::mem::take(&mut hop.method);
        let target = std::mem::take(&mut hop.url);

        // One slot per field, sized once: `content-type` when the hop has a form body, each of the
        // hop's own headers, and the default `accept` when it set none.
        let content_type = !hop.form.is_empty() || sealed;
        let accepts = hop
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("accept"));
        let mut fields = vec![
            (Vec::new(), Vec::new());
            usize::from(content_type) + hop.headers.len() + usize::from(!accepts)
        ];
        let mut slots = fields.iter_mut();
        if content_type {
            if let Some(slot) = slots.next() {
                *slot = (
                    crate::cold::field_bytes(b"content-type"),
                    crate::cold::field_bytes(b"application/x-www-form-urlencoded"),
                );
            }
        }
        for (name, value) in std::mem::take(&mut hop.headers) {
            let (name, value) = sanitize_hop_header(name, value)?;
            if let Some(slot) = slots.next() {
                *slot = (name.into_bytes(), value.into_bytes());
            }
        }
        if !accepts {
            if let Some(slot) = slots.next() {
                *slot = (
                    crate::cold::field_bytes(b"accept"),
                    crate::cold::field_bytes(b"*/*"),
                );
            }
        }
        Ok(HopRequest {
            method,
            target,
            fields,
            bearer: bearer.cloned(),
            body,
            timeout_ms: HOP_TIMEOUT_MS,
        })
    }
}

/// A reply body as text, moved, never copied: valid UTF-8 is the buffer itself; otherwise the
/// lossy text, the bytes it was read from wiped.
fn text_of(bytes: Vec<u8>) -> SecureString {
    match String::from_utf8(bytes) {
        Ok(text) => SecureString::from(text),
        Err(e) => {
            let bytes = SecureVec::from(e.into_bytes());
            SecureString::from(crate::cold::lossy_text(&bytes))
        }
    }
}

/// A callback value, `None` when absent or empty.
fn given(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

/// What one turn of the step machine decided.
enum Turn {
    /// Send this hop.
    Exchange(LoginHop),
    /// Identified.
    Identify(Principal),
    /// The IdP declined the sign-in.
    Decline,
    /// The IdP could not answer, or answered something that is no sign-in answer.
    Outage {
        /// The IdP's retry hint, in seconds.
        retry_after: Option<u64>,
    },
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

/// The IdP's retry hint, in seconds at `now` (Unix seconds): its `retry-after` (delta seconds, else
/// an HTTP-date, as the seconds from `now` to it), else, when no requests remain, the seconds to
/// its `x-ratelimit-reset`.
fn retry_hint(fields: &ReplyFields, now: u64) -> Option<u64> {
    if let Some(after) = fields.retry_after.as_deref() {
        if let Some(after) = secs(after) {
            return Some(after);
        }
        if let Some(at) = busbar_contract::abi::auth::http_date_unix(after, now)
            .and_then(|at| u64::try_from(at).ok())
        {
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

/// Strict delta seconds; the full accepted u64 is preserved for the host to interpret.
fn secs(v: &str) -> Option<u64> {
    (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.parse::<u64>().ok())
        .flatten()
}

/// The IdP's retry hint at the wall-clock time `at`. Absolute times (an HTTP-date `retry-after`, a
/// reset) require a usable wall clock. A delta Retry-After remains meaningful when the clock is
/// unavailable; never reinterpret an absolute time as a delay from epoch zero.
fn retry_hint_at(fields: &ReplyFields, at: SystemTime) -> Option<u64> {
    match at.duration_since(UNIX_EPOCH) {
        Ok(now) => retry_hint(fields, now.as_secs()),
        Err(_) => delta_hint(fields),
    }
}

/// The IdP's retry hint with no usable wall clock: only a delta `retry-after`, said at warn.
fn delta_hint(fields: &ReplyFields) -> Option<u64> {
    tracing::warn!(
        module = "github",
        "github login: wall clock unavailable; omitting any absolute rate-limit reset hint"
    );
    fields.retry_after.as_deref().and_then(secs)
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

/// The turn a hop's non-2xx answer is (OWNER-SIGNED 2026-10-30: only credential errors are a
/// declined sign-in):
///
/// * any hop: a 5xx or 429 is the IdP unavailable, an outage carrying its retry hint;
/// * the token endpoint: a 400/401 carrying a §5.2 `error` or a GitHub user-error code
///   ([`USER_TOKEN_ERRORS`]) is declined, unless the code is the operator's
///   ([`OPERATOR_TOKEN_ERRORS`], an outage at warn); anything else is an outage;
/// * `/user`, `/user/orgs`: a 401 (the token is not accepted) is declined; a 403 that is GitHub's
///   rate limit is an outage carrying its retry hint; any other 403 on `/user/orgs` is the token
///   lacking `read:org`, the operator's to fix (an outage, at warn); anything else is an outage.
fn refused_answer(
    hop: Hop,
    status: u16,
    fields: &ReplyFields,
    body: &str,
    now: Option<SystemTime>,
) -> Turn {
    let path = hop.path();
    let unavailable = status >= 500 || status == 429;
    if unavailable || (status == 403 && rate_limited(fields)) {
        let retry_after = match now {
            Some(at) => retry_hint_at(fields, at),
            None => delta_hint(fields),
        };
        if unavailable {
            tracing::warn!(
                module = "github",
                status,
                hop = path,
                retry_after,
                "github login: the identity provider is unavailable"
            );
        } else {
            tracing::warn!(
                module = "github",
                status,
                hop = path,
                retry_after,
                "github login: GitHub's API rate limit is spent"
            );
        }
        return Turn::Outage { retry_after };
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
                tracing::warn!(
                    module = "github",
                    status,
                    error = code,
                    "github login: the token endpoint refused this client: the operator's configuration (check client_id, client_secret, the OAuth App's callback URL and that the app is not suspended)"
                );
                return Turn::Outage { retry_after: None };
            }
            if let Some(code) = code.filter(|code| RFC6749_TOKEN_ERRORS.contains(code)) {
                if matches!(code, "invalid_client" | "unauthorized_client") {
                    tracing::warn!(
                        module = "github",
                        status,
                        error = code,
                        "github login: declined, the token endpoint refused this client (check client_id and client_secret)"
                    );
                } else {
                    tracing::info!(
                        module = "github",
                        status,
                        error = code,
                        "github login: declined, the token endpoint refused the code"
                    );
                }
                return Turn::Decline;
            }
            if let Some(code) = code.filter(|code| USER_TOKEN_ERRORS.contains(code)) {
                tracing::info!(
                    module = "github",
                    status,
                    error = code,
                    "github login: declined, the token endpoint refused the code"
                );
                return Turn::Decline;
            }
            tracing::warn!(
                module = "github",
                status,
                hop = path,
                "github login: the token endpoint answered a status that is no credential error"
            );
            Turn::Outage { retry_after: None }
        }
        Hop::User | Hop::Orgs => {
            if status == 401 {
                tracing::info!(
                    module = "github",
                    status,
                    hop = path,
                    "github login: declined, GitHub did not accept the access token"
                );
                return Turn::Decline;
            }
            if status == 403 && hop == Hop::Orgs {
                tracing::warn!(
                    module = "github",
                    status,
                    hop = path,
                    "github login: /user/orgs answered 403: the access token lacks the read:org scope (check the OAuth App and the scopes setting)"
                );
                return Turn::Outage { retry_after: None };
            }
            tracing::warn!(
                module = "github",
                status,
                hop = path,
                "github login: the GitHub API answered a status that is no sign-in answer"
            );
            Turn::Outage { retry_after: None }
        }
    }
}

/// GitHub's `error` code from a token response body (JSON `error` or form `error=`), if any. Only
/// the `error` member is decoded: the access token beside it is skipped, never copied.
fn github_error(body: &str) -> Option<Cow<'_, str>> {
    /// The `error` member alone; every other member is ignored unread.
    #[derive(serde::Deserialize)]
    struct ErrorMember<'a> {
        #[serde(borrow)]
        error: Option<Cow<'a, str>>,
    }
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str::<ErrorMember<'_>>(trimmed).ok()?.error;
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
            match String::from_utf8(crate::form_decode(v).into_vec()) {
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
/// sign-in (at info); the operator's misconfiguration is an outage at warn; any other code, and a
/// reply with neither a bearer token nor an error (empty, HTML, not JSON, another `token_type`), is
/// an outage.
fn token_refusal(body: &str) -> Turn {
    let Some(code) = github_error(body) else {
        tracing::warn!(
            module = "github",
            "github login: the token endpoint answered 2xx with neither a bearer access_token nor an error"
        );
        return Turn::Outage { retry_after: None };
    };
    let code = loggable(&code);
    if USER_TOKEN_ERRORS.contains(&code) {
        tracing::info!(
            module = "github",
            error = code,
            "github login: declined, the token endpoint refused the code"
        );
        return Turn::Decline;
    }
    if OPERATOR_TOKEN_ERRORS.contains(&code) {
        tracing::warn!(
            module = "github",
            error = code,
            "github login: the token endpoint refused this client: the operator's configuration (check client_id, client_secret, the OAuth App's callback URL and that the app is not suspended)"
        );
    } else {
        tracing::warn!(
            module = "github",
            error = code,
            "github login: the token endpoint answered an error that is no declined sign-in"
        );
    }
    Turn::Outage { retry_after: None }
}

/// What a finished flow keeps for a re-call.
#[derive(Clone, Copy)]
enum Keep {
    /// The answer itself.
    #[cfg(test)]
    Answer,
    /// An outage (its caller drops the flow).
    Outage,
}

fn finish(flow: &mut LoginFlow, step: LoginStep, keep: Keep) -> LoginStep {
    flow.inflight = None;
    flow.state = FlowState::default();
    flow.req = Callback::default();
    flow.done = Some(match keep {
        #[cfg(test)]
        Keep::Answer => step.clone(),
        Keep::Outage => LoginStep::Outage { retry_after: None },
    });
    step
}

/// Wipe the plugin-owned values of a described hop once it is rendered: `LoginHop.form` carries
/// the code and the verifier, in the contract's plain `String`s. Its headers are public.
fn wipe_hop(hop: &mut LoginHop) {
    for (_, v) in &mut hop.form {
        drop(SecureString::from(std::mem::take(v)));
    }
}

// The settings document as the login tests read and edit it (the login itself reads its settings
// through `crate::settings`).
#[cfg(test)]
use serde_json::Value;

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
