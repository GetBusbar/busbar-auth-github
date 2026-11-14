// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door: the GitHub login on the auth kind's table (`busbar_contract::abi::auth`, v3), every
//! slot a [`SafeSlot`] over the SDK's safe surface, so this crate holds no `unsafe`. The verify-only
//! `auth_verify_door!` refuses the login ops, so the door is this crate's own `plugin_door!`.
//!
//! * The lifecycle is the SDK's ([`Life`]): `validate`/`open`/`refresh` parse the settings
//!   ([`GithubLogin::open`]); the client secret is the Statement's one secret
//!   reference, resolved by the kernel into `OpenIn.secrets[0]`, never a settings value.
//! * `begin_login` answers the GitHub authorize URL under a lease.
//! * `complete_login` runs the hop chain itself ([`GithubLogin::drive`]) over one of the Statement's
//!   outbound needs, each hop one framed `exchange()`; PENDING parks the flow on the ticket. A
//!   ticket-less call cannot wait on I/O and answers REFUSED. A parked flow is driven by the login
//!   it began under, to its end, whatever `refresh` swapped in meanwhile. An identity that does
//!   not fit the host's buffer is the short answer, and the retry is served from the identity
//!   reached (an authorization code redeems once).
//! * `verify` and the outbound ops are not served (the tail states only `CAP_LOGIN`): REFUSED.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::Poll;
#[cfg(test)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_contract::abi::auth::{
    AuthTail, BeginLoginIn, BeginLoginOut, CompleteLoginIn, IdentifyOut, IdentityBuf,
    BEGIN_AUTHORIZE, CANCEL_ABANDONED, CAP_LOGIN, LOGIN_BAD_CREDENTIAL, LOGIN_KIND_REDIRECT,
};
use busbar_contract::abi::host::conn::connector::{
    Need, DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED,
};
use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Outcome};
use busbar_contract::abi::mechanism::door::{Rewrite, Statement};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::auth_door::with_tail;
use busbar_contract::abi::sdk::auth_kit::{login_identity, login_outage};
use busbar_contract::abi::sdk::conn::{Connector, Host};
use busbar_contract::abi::sdk::door::{abi_str, alias, statement, AbiIn, AbiOut};
use busbar_contract::abi::sdk::exchange::{exchange, Exchange as Wire};
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::{Instance, Lent, Out, SafeSlot};
use busbar_contract::auth::Principal;

use crate::login::{
    split, Exchange, Fetched, GithubLogin, HopRequest, HopResponse, LoginFlow, LoginStep,
    ReplyFields, KEPT_REPLY_FIELDS, MAX_HOP_REPLY_BYTES,
};
use zeroize::Zeroizing;

/// The plugin's name (the manifest name).
pub const NAME: &str = "busbar-auth-github";
/// The name config gives it (`auth.chain`, `identity-providers.<name>.module`).
pub const ALIAS: &str = "github";
/// The settings key whose value is the client secret's reference; the kernel resolves it into
/// `OpenIn.secrets[0]`.
pub const CLIENT_SECRET_KEY: &str = "client_secret";

const SECRET_REFS: &[AbiStr] = &[abi_str(CLIENT_SECRET_KEY)];
const REWRITES: &[Rewrite] = &[alias(ALIAS)];
/// The need a login whose settings name a `ca_cert_pem` goes out on (it trusts that root beside
/// the public ones).
const NEED_ANCHORED: u32 = 0;
/// The need every other login goes out on (the public roots only). The host refuses a need whose
/// `trust_from` names nothing at declaration, so the anchored one of a login with no
/// `ca_cert_pem` is never asked for a connection.
const NEED_PUBLIC: u32 = 1;
/// The setting the anchored need's extra trusted root comes from (a config path the host reads).
const CA_CERT_PATH: &str = "settings.ca_cert_pem";

/// The reply head fields the needs keep ([`KEPT_REPLY_FIELDS`]: GitHub's rate-limit answer and its
/// pagination), and under `KEEP_NAMED` the only ones the host hands the plugin.
const KEPT: &[AbiStr] = &[
    abi_str(KEPT_REPLY_FIELDS[0]),
    abi_str(KEPT_REPLY_FIELDS[1]),
    abi_str(KEPT_REPLY_FIELDS[2]),
    abi_str(KEPT_REPLY_FIELDS[3]),
];

/// An outbound need (anchored or public, see [`need_of`]) to the IdP over the `http` transport (the scheme the http framer claims; an
/// `https` target is secured by the connector), its target named per hop (token, `/user`,
/// `/user/orgs`), bounded by a per-hop timeout, keeping exactly the [`KEPT`] reply fields, trusting
/// `trust_from`'s root beside the public roots (`ABSENT`: the public roots only).
const fn need(trust_from: AbiStr) -> Need {
    let mut n = Need::EMPTY;
    n.direction = DIRECTION_OUTBOUND;
    n.egress_class = EGRESS_DEFAULT;
    n.transport = abi_str("http");
    n.timeout_ms = crate::login::HOP_TIMEOUT_MS;
    n.keep_mode = KEEP_NAMED;
    n.trust_from = trust_from;
    n.with_keep_response_headers(KEPT)
}

/// The needs, in index order: [`NEED_ANCHORED`], [`NEED_PUBLIC`].
const NEEDS: &[Need] = &[need(abi_str(CA_CERT_PATH)), need(AbiStr::ABSENT)];

/// The need `login`'s hops go out on.
fn need_of(login: &GithubLogin) -> u32 {
    if login.anchored() {
        NEED_ANCHORED
    } else {
        NEED_PUBLIC
    }
}

/// A redirect login, nothing else.
const TAIL: AuthTail = {
    let mut t = AuthTail::EMPTY;
    t.caps = CAP_LOGIN;
    t.login_kind = LOGIN_KIND_REDIRECT;

    t.operator_principal = abi_str("");
    t
};

/// The most `complete_login`/`begin_login` calls the Statement lets the host keep in flight at once
/// (`max_inflight`).
const MAX_INFLIGHT: u32 = 64;

/// JSON Schema for the lifecycle settings document, embedded in the signed Statement.
const SETTINGS_SCHEMA: &[u8] = include_bytes!("../settings.schema.json");

/// This plugin's Statement.
pub const STATEMENT: Statement = with_tail(
    Statement {
        settings_schema: busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA),
        ..statement(NAME, env!("CARGO_PKG_VERSION"), MAX_INFLIGHT)
            .with_secret_refs(SECRET_REFS)
            .with_rewrites(REWRITES)
            .with_needs(NEEDS)
    },
    &TAIL,
);

/// The most short answers kept for their retry at once.
const ANSWERED_MAX: usize = 1024;

/// How long a short answer waits for its retry: an entry older is dropped on the next access.
const ANSWERED_TTL: Duration = Duration::from_secs(10 * 60);

/// A point on a monotonic clock, as the answered store stamps its entries.
pub(crate) trait Stamp: Copy + Ord {
    /// Whether an entry stamped `kept` is older than [`ANSWERED_TTL`] at `self`.
    fn outlives(self, kept: Self) -> bool;
}

#[cfg(test)]
impl Stamp for Instant {
    fn outlives(self, kept: Self) -> bool {
        self.saturating_duration_since(kept) > ANSWERED_TTL
    }
}

/// A reading of the host's monotonic clock (`clock.now`'s `mono_ns`): the kernel's one clock, so
/// the plugin reads no clock of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HostMono(u64);

impl Stamp for HostMono {
    fn outlives(self, kept: Self) -> bool {
        Duration::from_nanos(self.0.saturating_sub(kept.0)) > ANSWERED_TTL
    }
}

/// The host's monotonic clock now, through the op's connector; `None` when no host is lent or its
/// clock does not answer (the store then reads its newest stamp as now: see [`Answered::newest`]).
fn host_mono(
    host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
    ticket: Ticket,
) -> Option<HostMono> {
    match host?.connector(ticket).clock_now() {
        Poll::Ready(Ok(reading)) => Some(HostMono(reading.mono_ns)),
        _ => {
            tracing::warn!(
                module = "github",
                "github login: no host clock reading; the short-answer store reads its newest stamp as now"
            );
            None
        }
    }
}

/// The identities short answers reached, by the ticket whose retry they wait for, each stamped with
/// when it was kept. The entries are also ordered by that stamp (then by arrival), so the stale ones
/// and the oldest one are always at the front: expiry and eviction pop from it, never sweep the map.
pub(crate) struct Answered<T = HostMono> {
    by_ticket: foldhash::HashMap<Ticket, (T, u64)>,
    by_age: BTreeMap<(T, u64), (Ticket, Principal)>,
    arrivals: u64,
}

impl<T: Stamp> Answered<T> {
    /// An empty store.
    pub(crate) fn new() -> Self {
        Self {
            by_ticket: foldhash::HashMap::default(),
            by_age: BTreeMap::new(),
            arrivals: 0,
        }
    }

    /// How many identities are kept.
    pub(crate) fn len(&self) -> usize {
        self.by_ticket.len()
    }

    /// Whether none is kept.
    pub(crate) fn is_empty(&self) -> bool {
        self.by_ticket.is_empty()
    }

    /// The newest stamp kept, if any: what the store reads as now when the host's clock does not
    /// answer, so an unreadable clock neither drops a short answer nor expires the rest (the cap
    /// still bounds the store).
    pub(crate) fn newest(&self) -> Option<T> {
        self.by_age.last_key_value().map(|(&(stamp, _), _)| stamp)
    }

    /// Whether an identity is kept for `ticket`.
    pub(crate) fn contains_key(&self, ticket: &Ticket) -> bool {
        self.by_ticket.contains_key(ticket)
    }

    /// Drop the identity kept for `ticket`, returning it.
    fn remove(&mut self, ticket: &Ticket) -> Option<Principal> {
        let age = self.by_ticket.remove(ticket)?;
        self.by_age.remove(&age).map(|(_, p)| p)
    }

    /// Drop the oldest identity, if any.
    fn evict_oldest(&mut self) -> bool {
        let Some(entry) = self.by_age.first_entry() else {
            return false;
        };
        let (ticket, _) = entry.remove();
        self.by_ticket.remove(&ticket);
        true
    }
}

/// Drop every entry older than [`ANSWERED_TTL`] at `now`.
fn sweep<T: Stamp>(map: &mut Answered<T>, now: T) -> usize {
    let mut dropped = 0;
    while let Some(entry) = map.by_age.first_entry() {
        if !now.outlives(entry.key().0) {
            break;
        }
        let (ticket, _) = entry.remove();
        map.by_ticket.remove(&ticket);
        dropped += 1;
    }
    dropped
}

/// The identity a short answer reached for `ticket`, taken for its retry, if it is not stale.
fn take<T: Stamp>(map: &mut Answered<T>, now: T, ticket: Ticket) -> Option<Principal> {
    if !map.is_empty() {
        sweep(map, now);
    }
    map.remove(&ticket)
}

/// Keep `p` for `ticket`'s retry, at most `max` at once: entries past [`ANSWERED_TTL`] go first;
/// at the cap the OLDEST entry goes, never the rest (an in-flight short answer awaiting its retry
/// must survive).
fn keep<T: Stamp>(map: &mut Answered<T>, max: usize, at: T, ticket: Ticket, p: Principal) -> usize {
    let mut evicted = if map.is_empty() { 0 } else { sweep(map, at) };
    if map.len() >= max && !map.contains_key(&ticket) && map.evict_oldest() {
        evicted += 1;
    }
    map.remove(&ticket);
    map.arrivals += 1;
    let age = (at, map.arrivals);
    map.by_ticket.insert(ticket, age);
    map.by_age.insert(age, (ticket, p));
    evicted
}

/// One bounded record per cache access, after its mutex is released; no identity or ticket data.
fn warn_evicted(evicted: usize) {
    if evicted != 0 {
        tracing::warn!(
            module = "github",
            evicted,
            "github login: short-buffer identities expired or were evicted before their retry"
        );
    }
}

/// One instance: the login (swapped whole on `refresh`) and the identities a short answer reached,
/// kept for the retry on the same ticket.
pub struct Github {
    login: RwLock<Arc<GithubLogin>>,
    answered: Mutex<Answered>,
}

impl std::fmt::Debug for Github {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Github").finish_non_exhaustive()
    }
}

impl Github {
    fn login(&self) -> Arc<GithubLogin> {
        self.login
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn answered(&self) -> std::sync::MutexGuard<'_, Answered> {
        self.answered.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The login from settings bytes and the resolved secrets (the client secret first, if any).
fn login_from(settings: &[u8], secrets: &[&[u8]]) -> Result<GithubLogin, Refusal> {
    let settings =
        std::str::from_utf8(settings).map_err(|_| Refusal::failed("settings: not UTF-8"))?;
    let secret = match secrets.first() {
        None => None,
        Some(s) => Some(
            std::str::from_utf8(s)
                .map_err(|_| Refusal::failed("secrets: `client_secret` is not UTF-8"))?,
        ),
    };
    GithubLogin::open(settings, secret).map_err(Refusal::failed)
}

/// Say once, at warn, that the login was `opened` or `refreshed` with no client secret: its token
/// exchanges then omit it, and GitHub refuses them (the operator's to fix, not the user's).
fn warn_without_secret(secrets: &[&[u8]], verb: &'static str) {
    if secrets.first().is_none_or(|secret| secret.is_empty()) {
        tracing::warn!(
            module = "github",
            "github login: {verb} without a client_secret; token exchanges omit it (check the OAuth App and secret reference if sign-in fails)"
        );
    }
}

impl Life for Github {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    const CANCEL: u32 = CANCEL_ABANDONED;

    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        login_from(settings, &[]).map(|_| ())
    }

    fn open(settings: &[u8], secrets: &[&[u8]], _generation: u64) -> Result<Self, Refusal> {
        let instance = Self {
            login: RwLock::new(Arc::new(login_from(settings, secrets)?)),
            answered: Mutex::new(Answered::new()),
        };
        warn_without_secret(secrets, "opened");
        Ok(instance)
    }

    fn refresh(
        &self,
        settings: &[u8],
        secrets: &[&[u8]],
        _generation: u64,
    ) -> Result<Refreshed, Refusal> {
        let login = login_from(settings, secrets)?;
        warn_without_secret(secrets, "refreshed");
        *self.login.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(login);
        Ok(Refreshed::default())
    }
}

/// REFUSED, said once at info with its reason word.
fn refused(reason: &'static str, why: &'static str) -> Outcome {
    tracing::info!(module = "github", reason, "github login: refused: {why}");
    Outcome::Refused
}

/// A lent string, `None` when absent or not UTF-8.
fn text(s: Lent<'_, AbiStr>) -> Option<&str> {
    if s.is_absent() {
        return None;
    }
    s.as_str().ok()
}

/// A lent blob as UTF-8, `None` when absent or not UTF-8.
fn blob_text(b: Lent<'_, Blob>) -> Option<&str> {
    if b.is_absent() {
        return None;
    }
    std::str::from_utf8(b.bytes()).ok()
}

/// `begin_login`: the GitHub authorize URL, leased. The scopes the host requests
/// (`BeginLoginIn.scopes`) are asked for alongside the configured ones; a requested scope that is
/// not UTF-8 refuses the call rather than being skipped.
#[derive(Debug)]
pub struct Begin;

impl SafeSlot for Begin {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = BeginLoginIn;
    type Out = BeginLoginOut;
    type State = Held<Github>;
    fn call(
        instance: Instance<'_, Held<Github>, busbar_contract::plugin::markers::AuthKind>,
        input: Lent<'_, BeginLoginIn>,
        mut out: Out<'_, BeginLoginOut>,
    ) -> Outcome {
        let Some(h) = instance.get() else {
            return refused("no-instance", "the op arrived on no open instance");
        };
        let (Some(redirect_uri), Some(state), Some(challenge)) = (
            text(input.redirect_uri()),
            text(input.state()),
            text(input.code_challenge()),
        ) else {
            return out.fail(Refusal::failed(
                "begin_login: redirect_uri, state and code_challenge are required UTF-8",
            ));
        };
        if input.scopes().iter().any(|scope| text(scope).is_none()) {
            return out.fail(Refusal::failed(
                "begin_login: a requested scope is absent or not UTF-8",
            ));
        }
        let url = h.life().login().begin_login(
            redirect_uri,
            state,
            challenge,
            input.scopes().iter().filter_map(text),
        );
        out.set(|o| &o.shape, BEGIN_AUTHORIZE);
        out.lease_str(|o| &o.authorize_url, h.leases(), url);
        Outcome::Ready
    }
}

/// What a pending `complete_login` parks on its ticket: the login the flow began under, the flow,
/// the exchange in flight, and how many connector services the finished hops made (the next hop's
/// handles count on from there).
struct Parked {
    login: Arc<GithubLogin>,
    flow: LoginFlow,
    wire: Option<Wire>,
    base: u32,
}

/// Drive `parked` as far as it goes, by the login it began under, to its end: a `refresh` swaps
/// the instance's login for the flows begun after it, while a flow parked before it keeps its own
/// client secret, bases and allowlist (the hop parked on a pending exchange was rendered by it).
/// `make` builds the flow's exchange from that login's need and the parked wire and base.
fn drive_parked<'p, E: Exchange>(
    parked: &'p mut Parked,
    make: impl FnOnce(u32, &'p mut Option<Wire>, &'p mut u32) -> E,
) -> LoginStep {
    let login = parked.login.clone();
    let mut ex = make(need_of(&login), &mut parked.wire, &mut parked.base);
    login.drive(&mut parked.flow, &mut ex)
}

/// The hop exchange over the instance's connector: one framed `exchange()` per hop on the login's need (anchored or public, see `need_of`).
struct Over<'c, 'h> {
    c: Connector<'h, busbar_contract::plugin::markers::AuthKind>,
    need: u32,
    wire: &'c mut Option<Wire>,
    base: &'c mut u32,
}

impl Exchange for Over<'_, '_> {
    fn wall_now(&mut self) -> Option<SystemTime> {
        match self.c.clock_now() {
            Poll::Ready(Ok(reading)) => {
                UNIX_EPOCH.checked_add(Duration::from_nanos(reading.wall_ns))
            }
            _ => None,
        }
    }

    fn exchange(&mut self, request: &mut HopRequest) -> Fetched {
        if split(&request.target).is_none() {
            tracing::warn!(
                module = "github",
                "github login: a hop URL has no scheme and authority to send it to"
            );
            return Fetched::Unreachable;
        }
        if self.wire.is_none() {
            match request.wire(MAX_HOP_REPLY_BYTES) {
                Some(w) => *self.wire = Some(w),
                None => return Fetched::Unreachable,
            }
        }
        let (Some(wire), Some((origin, _))) = (self.wire.as_mut(), split(&request.target)) else {
            return Fetched::Unreachable;
        };
        match exchange(&mut self.c, wire, self.need, Some(origin)) {
            Poll::Pending => Fetched::Pending,
            Poll::Ready(answer) => {
                *self.wire = None;
                *self.base = self.c.issued();
                match answer {
                    Ok(reply) => {
                        let mut reply = Zeroizing::new(reply);
                        Fetched::Ready(HopResponse {
                            status: reply.status,
                            fields: ReplyFields::kept(std::mem::take(&mut reply.fields)),
                            body: Zeroizing::new(std::mem::take(&mut reply.body)),
                        })
                    }

                    Err(e) => {
                        tracing::warn!(module = "github", error = ?e, "github login: the hop exchange failed");
                        Fetched::Unreachable
                    }
                }
            }
        }
    }
}

/// No connector was lent (the instance's need was not carried): every hop is unreachable.
struct Unarmed;

impl Exchange for Unarmed {
    fn exchange(&mut self, _: &mut HopRequest) -> Fetched {
        tracing::warn!(
            module = "github",
            "github login: no connector lent: the instance's outbound http need was not granted"
        );
        Fetched::Unreachable
    }

    fn wall_now(&mut self) -> Option<SystemTime> {
        None
    }
}

/// Write `p` into the host's identity buffer and answer READY, or answer the short FAILED (every
/// `needed_*` at its full size), keeping `p` for the retry on `ticket`.
fn identify(
    g: &Github,
    host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
    ticket: Ticket,
    p: Principal,
    buf: Lent<'_, IdentityBuf>,
    out: &mut Out<'_, IdentifyOut>,
) -> Outcome {
    let outcome = login_identity(&p, buf, out);
    if outcome == Outcome::Failed {
        let read = host_mono(host, ticket);
        let evicted = {
            let mut answered = g.answered();
            let at = read.or_else(|| answered.newest()).unwrap_or(HostMono(0));
            keep(&mut answered, ANSWERED_MAX, at, ticket, p)
        };
        warn_evicted(evicted);
    }
    outcome
}

/// `complete_login`: the hop chain, run by the plugin over its need.
#[derive(Debug)]
pub struct Complete;

impl SafeSlot for Complete {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = CompleteLoginIn;
    type Out = IdentifyOut;
    type State = Held<Github>;
    fn call(
        instance: Instance<'_, Held<Github>, busbar_contract::plugin::markers::AuthKind>,
        input: Lent<'_, CompleteLoginIn>,
        mut out: Out<'_, IdentifyOut>,
    ) -> Outcome {
        let Some(h) = instance.get() else {
            return refused("no-instance", "the op arrived on no open instance");
        };
        let ticket = instance.ticket();
        if ticket.is_none() {
            return refused(
                "no-ticket",
                "complete_login arrived without a ticket (it waits on I/O); the host resubmits it on one",
            );
        }
        let g = h.life();
        let buf = input.out_buf();
        let (reached, expired) = {
            let mut answered = g.answered();
            let now = if answered.is_empty() {
                None
            } else {
                host_mono(h.host(), ticket).or_else(|| answered.newest())
            };
            if let Some(now) = now {
                let before = answered.len();
                let reached = take(&mut answered, now, ticket);
                let expired = before - answered.len() - usize::from(reached.is_some());
                (reached, expired)
            } else {
                (None, 0)
            }
        };
        warn_evicted(expired);
        if let Some(p) = reached {
            return identify(g, h.host(), ticket, p, buf, &mut out);
        }
        let mut parked = match instance.resume::<Parked>() {
            Some(p) => *p,
            None => {
                let login = g.login();
                Parked {
                    flow: login.start(
                        blob_text(input.code()),
                        text(input.redirect_uri()),
                        blob_text(input.code_verifier()),
                        text(input.nonce()),
                    ),
                    login,
                    wire: None,
                    base: 0,
                }
            }
        };
        let step = match h.host() {
            None => drive_parked(&mut parked, |_, _, _| Unarmed),
            Some(host) => {
                let c = host.connector_from(ticket, parked.base);
                drive_parked(&mut parked, move |need, wire, base| Over {
                    c,
                    need,
                    wire,
                    base,
                })
            }
        };
        match step {
            LoginStep::Pending => {
                instance.park(parked);
                Outcome::Pending
            }
            LoginStep::Identity(p) => identify(g, h.host(), ticket, p, buf, &mut out),
            LoginStep::Outage { retry_after } => login_outage(retry_after, buf, &mut out),
            LoginStep::BadCredential => {
                out.set(|o| &o.verdict, LOGIN_BAD_CREDENTIAL);
                Outcome::Ready
            }
        }
    }
}

/// An auth op this plugin does not serve (`verify`, the outbound family): explained REFUSED.
#[derive(Debug)]
pub struct NotServed<I, O>(PhantomData<(I, O)>);

impl<I: AbiIn, O: AbiOut> SafeSlot for NotServed<I, O> {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = I;
    type Out = O;
    type State = Held<Github>;
    fn call(
        _: Instance<'_, Held<Github>, busbar_contract::plugin::markers::AuthKind>,
        _: Lent<'_, I>,
        _: Out<'_, O>,
    ) -> Outcome {
        refused(
            "unsupported-operation",
            "this plugin serves GitHub login operations only; verify and outbound auth are not supported",
        )
    }
}

mod table {
    use super::{Begin, Complete, Github, NotServed};
    use busbar_contract::abi::auth::{
        FieldsIn, FieldsOut, IdentifyOut, OpenOutboundIn, OpenOutboundOut, OutboundReadyIn,
        OutboundReadyOut, VerifyIn,
    };
    use busbar_contract::abi::sdk::Safe;

    busbar_contract::plugin_door! {
        ops: busbar_contract::abi::auth::Ops,
        statement: super::STATEMENT,
        lifecycle: life(Github),
        kind_ops: {
            verify: Safe<NotServed<VerifyIn, IdentifyOut>>,
            begin_login: Safe<Begin>,
            complete_login: Safe<Complete>,
            open_outbound: Safe<NotServed<OpenOutboundIn, OpenOutboundOut>>,
            outbound_ready: Safe<NotServed<OutboundReadyIn, OutboundReadyOut>>,
            fields: Safe<NotServed<FieldsIn, FieldsOut>>,
        },
    }
}

/// This plugin's door: the one a compiled-in build links and the dropped-in image exports.
pub use table::{door, MACRO_DOOR};

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "settings_schema_tests.rs"]
mod settings_schema_tests;
