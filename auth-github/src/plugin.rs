// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind impl: the GitHub login on the auth kind (`busbar_plugin_sdk::Auth`, ABI 3), its `Open`, its
//! `check` (every endpoint the config names, TRANSPORT-SECURITY-POLICY §5) and the one `plugin!` line.
//!
//! * `describe` declares the one method this plugin serves, `login`, the REDIRECT login kind
//!   (`FB_LOGIN_REDIRECT`), the settings schema and the two bound positions: `/client_secret` (a secret handle)
//!   and `/ca_cert_pem` (a trust handle).
//! * `login` BEGIN answers REDIRECT (the GitHub authorize URL) and STATE. Core minted the state key, which
//!   this plugin echoes; the PKCE pair is this plugin's own (E01 phase 2): 32 bytes drawn with the host
//!   `random`, the verifier their unpadded base64url (RFC 7636 §4.1), the S256 challenge the host `digest`
//!   of it. This differs from the pinned `Auth::login` contract, which specifies host-supplied PKCE inputs
//!   and keeps the verifier outside STATE. A compatible host must protect this plugin's verifier-bearing
//!   STATE ([`STATE_V1`] layout) server-side and return it for the matching COMPLETE. The pinned core has
//!   native hosted login disabled.
//! * `login` COMPLETE takes the verifier from STATE alone (a STATE without one is REFUSED
//!   `SECURITY_CHECK`), runs the hop chain over FETCH needs ([`crate::login::GithubLogin::advance`]) and answers
//!   the identity (ID_SUBJECT, ID_GROUP*, ID_CLAIM `name`), REFUSED `BAD_CREDENTIAL` when GitHub declined the
//!   sign-in, or FAILED `F_UNAVAILABLE` with GitHub's Retry-After as `FACT_RETRY_AFTER_S` and its status as
//!   `FACT_BACKEND_STATUS` when GitHub could not answer (IF §8.3 login outcomes, C-LOGIN-OUTAGE).
//! * `verify`, `verify_io`, `outbound`, `refresh` and `serve` are not served: the kind's defaults answer REFUSED
//!   `R_UNSUPPORTED`, and `describe` does not declare them.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_plugin_sdk::auth::{self, tag as auth_tag};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::host::{level, Digest, Hash, Host, HostExt};
use busbar_plugin_sdk::need::need as needs;
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{endpoint_purpose, tag, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::Auth;

use crate::login::{Answer, Done, Flow, GithubLogin, ReplyFields, Step, MAX_HOP_REPLY_BYTES};
use crate::{
    build_github_authorize_url, orgs_endpoint, settings, token_endpoint, user_endpoint,
    valid_bearer_token, HopSpec,
};

/// The settings document's JSON Schema (it covers every shape `check` accepts; the secret and trust positions
/// are the binder's `{"$secret": n}` / `{"$trust": n}` objects).
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// One instance: the login (settings and identity domain).
pub(crate) struct Github {
    login: GithubLogin,
}

/// The logged line, in this module's voice.
fn say(h: &Host, level: u32, text: &str) {
    h.log(level, &format!("github login: {text}"));
}

impl Open for Github {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (cfg, domain) = config.with(settings::read)?;
        if cfg.client_secret.is_none() {
            say(
                h,
                level::WARN,
                "opened without a client_secret; token exchanges omit it (check the OAuth App and secret reference if sign-in fails)",
            );
        }
        Ok(Github {
            login: GithubLogin { cfg, domain },
        })
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (cfg, _) = settings::read(config)?;
        // Every URL this config will FETCH, as the Need will state it. The authorize URL is a browser redirect,
        // never fetched. Later `/user/orgs` pages are on the API's origin (`next_on_origin`).
        ends.fetch(&token_endpoint(&cfg), egress::DEFAULT);
        ends.fetch(&user_endpoint(&cfg), egress::DEFAULT);
        if cfg.fetch_orgs {
            ends.fetch(&orgs_endpoint(&cfg), egress::DEFAULT);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_LOGIN)
            .facts(auth::FB_LOGIN_REDIRECT)
            .schema(SETTINGS_SCHEMA)
            .secret_path("/client_secret")
            .trust_path("/ca_cert_pem")
            // INTERFACE-MOVE row 17: the operator-written hosts core dials for this instance (FETCH) and the browser
            // login target (BROWSER_REDIRECT). Their dial classes never take private reach, so nothing widens.
            .endpoint_path(endpoint_purpose::FETCH, "/api_base")
            .endpoint_path(endpoint_purpose::FETCH, "/token_base")
            .endpoint_path(endpoint_purpose::BROWSER_REDIRECT, "/authorize_base");
    }
}

/// What a login step reads from its input records, lent from the call's own bytes (nothing is copied).
/// Records this plugin does not use (`L_RETURN_TO`, `L_NONCE`: GitHub has no ID token to bind one to) are
/// skipped, as are `L_CODE_CHALLENGE` and `L_CODE_VERIFIER`. This plugin mints the PKCE pair at BEGIN and
/// takes the verifier from STATE at COMPLETE.
#[derive(Default)]
struct Inputs<'a> {
    redirect_uri: Option<&'a str>,
    state_key: Option<&'a str>,
    callback_query: Option<&'a str>,
    /// `L_STATE`: the STATE this plugin answered at BEGIN, returned by the host.
    state: Option<&'a [u8]>,
    scope: Option<&'a str>,
    connect: bool,
}

/// `input` read as login records.
fn read_inputs(bytes: &[u8]) -> Result<Inputs<'_>, Fail> {
    let mut inputs = Inputs::default();
    for rec in Records::new(bytes) {
        let rec = rec?;
        let slot = match rec.tag {
            auth_tag::L_REDIRECT_URI => &mut inputs.redirect_uri,
            auth_tag::L_STATE_KEY => &mut inputs.state_key,
            auth_tag::L_CALLBACK_QUERY => &mut inputs.callback_query,
            auth_tag::L_SCOPE => &mut inputs.scope,
            auth_tag::L_STATE => {
                inputs.state = Some(rec.body);
                continue;
            }
            auth_tag::L_CONNECT => {
                inputs.connect = true;
                continue;
            }
            _ => continue,
        };
        *slot = Some(rec.text()?);
    }
    Ok(inputs)
}

/// The STATE layout's version byte. The STATE this plugin answers at BEGIN and expects as `L_STATE` at
/// COMPLETE is length-prefixed:
///
/// | offset | bytes | value |
/// |---|---|---|
/// | 0 | 1 | [`STATE_V1`] (`0x01`), the layout version |
/// | 1 | 1 | `n`, the verifier's length: [`VERIFIER_LEN`] (43) |
/// | 2 | `n` | the PKCE `code_verifier`: unpadded base64url of [`VERIFIER_DRAW`] host-drawn bytes |
///
/// Any other STATE (empty, as 1.6 phase 1 answered; another version or length; a byte outside the
/// base64url alphabet; a byte past the verifier) is no login this plugin began: REFUSED `SECURITY_CHECK`.
pub(crate) const STATE_V1: u8 = 1;
/// The random bytes a PKCE verifier is drawn from (RFC 7636 §4.1: 32 octets, 256 bits).
pub(crate) const VERIFIER_DRAW: usize = 32;
/// The verifier's length: [`VERIFIER_DRAW`] bytes as unpadded base64url.
pub(crate) const VERIFIER_LEN: u8 = 43;
/// The version and verifier length bytes at the start of STATE.
const STATE_HEADER: [u8; 2] = [STATE_V1, VERIFIER_LEN];
/// The STATE's whole length: the version, the length byte and the verifier.
const STATE_LEN: usize = STATE_HEADER.len() + VERIFIER_LEN as usize;

/// BEGIN's PKCE pair: the STATE carrying the verifier ([`STATE_V1`] layout, in wiping custody) and the S256
/// `code_challenge` of that verifier. The draw and the digest are the host's; a DRBG or digest error is
/// FAILED `F_UNAVAILABLE` (no login begins without its own verifier, and nothing stands in for one).
fn mint_pkce(h: &Host) -> Result<(SecureVec, String), Fail> {
    let unavailable = || {
        Fail::failed_because(
            failed::F_UNAVAILABLE,
            "begin: the host could not draw or digest the PKCE verifier",
        )
    };
    let mut draw = SecureVec::zeroed(VERIFIER_DRAW);
    h.random_into(&mut draw).map_err(|_| unavailable())?;
    let mut state = SecureVec::zeroed(STATE_LEN);
    let (head, verifier) = state.split_at_mut(STATE_HEADER.len());
    head.copy_from_slice(&STATE_HEADER);
    let written = URL_SAFE_NO_PAD
        .encode_slice(draw.as_slice(), verifier)
        .map_err(|_| unavailable())?;
    drop(draw);
    if written != verifier.len() {
        return Err(unavailable());
    }
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, verifier, &mut digest)
        .map_err(|_| unavailable())?;
    let challenge = URL_SAFE_NO_PAD.encode(digest.as_slice());
    Ok((state, challenge))
}

/// The PKCE verifier the STATE carries ([`STATE_V1`] layout), or REFUSED `SECURITY_CHECK`: a STATE that is
/// absent or in any other shape is no login this plugin began, and no other verifier stands in for it.
fn state_verifier(state: Option<&[u8]>) -> Result<&str, Fail> {
    let refused = || {
        Fail::refused_because(
            auth::SECURITY_CHECK,
            "complete: the login state carries no PKCE verifier this plugin minted",
        )
    };
    let Some([STATE_V1, VERIFIER_LEN, verifier @ ..]) = state else {
        return Err(refused());
    };
    let base64url = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_';
    if verifier.len() != usize::from(VERIFIER_LEN) || !verifier.iter().all(base64url) {
        return Err(refused());
    }
    std::str::from_utf8(verifier).map_err(|_| refused())
}

/// The callback's first `code`, and the first `error` the provider answered.
fn callback_code(query: &str) -> (Option<SecureVec>, Option<SecureVec>) {
    let mut code = None;
    let mut error = None;
    for pair in query.trim_start_matches('?').split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded;
        let name = if name.contains(['%', '+']) {
            decoded = codec::percent_decode_lossy(name.as_bytes(), true);
            decoded.as_slice()
        } else {
            name.as_bytes()
        };
        match name {
            b"code" if code.is_none() => {
                let decoded = codec::percent_decode_lossy(value.as_bytes(), true);
                // A code that is UTF-8 (every one GitHub issues) is kept as decoded, never copied again.
                code = Some(if std::str::from_utf8(decoded.as_slice()).is_ok() {
                    decoded
                } else {
                    lossy(decoded.as_slice())
                });
            }
            b"error" if error.is_none() => {
                error = Some(codec::percent_decode_lossy(value.as_bytes(), true))
            }
            _ => {}
        }
    }
    (code, error)
}

/// `bytes` with each malformed UTF-8 sequence replaced by U+FFFD, as the previous URL decoder read a
/// callback: the valid runs and the replacement characters appended directly into custody, without a
/// lossy String allocation.
fn lossy(mut rest: &[u8]) -> SecureVec {
    let mut text = SecureVec::new();
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(_) => {
                text.extend_from_slice(rest);
                break;
            }
            Err(error) => {
                text.extend_from_slice(&rest[..error.valid_up_to()]);
                text.extend_from_slice("\u{fffd}".as_bytes());
                let skipped = error
                    .error_len()
                    .unwrap_or(rest.len() - error.valid_up_to());
                rest = &rest[error.valid_up_to() + skipped..];
            }
        }
    }
    text
}

/// The token hop's form, encoded by the same URL codec directly into shared byte custody: its fields,
/// then the client secret as `client_secret` when the instance has one. A hop with no form has no body.
fn token_form(hop: &HopSpec, secret: Option<&[u8]>) -> Result<SecureVec, Fail> {
    if hop.form.is_empty() {
        return Ok(SecureVec::new());
    }
    if secret.is_some_and(|secret| std::str::from_utf8(secret).is_err()) {
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "settings.client_secret: the secret is not UTF-8 text",
        ));
    }
    let fields = hop
        .form
        .iter()
        .map(|(n, v)| (*n, v.as_slice()))
        .chain(secret.map(|secret| ("client_secret", secret)));
    // Room for every byte escaped (`%XX`), so the form is written once and never moved while it grows.
    let room = fields
        .clone()
        .map(|(name, value)| name.len() + 3 * value.len() + 2)
        .sum::<usize>();
    let mut body = SecureVec::with_capacity(room).unwrap_or_default();
    for (name, value) in fields {
        if !body.is_empty() {
            body.extend_from_slice(b"&");
        }
        for part in url::form_urlencoded::byte_serialize(name.as_bytes()) {
            body.extend_from_slice(part.as_bytes());
        }
        body.extend_from_slice(b"=");
        for part in url::form_urlencoded::byte_serialize(value) {
            body.extend_from_slice(part.as_bytes());
        }
    }
    Ok(body)
}

/// A finished login as the answer core reads (IF §8.3 login outcomes): the identity reply, or the failed or
/// declined refusal.
fn ended(h: &Host, done: Done) -> Result<Reply, Fail> {
    match done {
        Done::Identity {
            principal,
            truncated,
        } => {
            if truncated {
                say(
                    h,
                    level::WARN,
                    "the org list is truncated: org groups past the page limit are not granted",
                );
            }
            let mut reply = Reply::new();
            reply.put_text(tag::ID_SUBJECT, &principal.id)?;
            for group in principal.groups() {
                reply.put_text(tag::ID_GROUP, group)?;
            }
            reply.put_pair(tag::ID_CLAIM, "name", principal.name.as_bytes())?;
            Ok(reply)
        }
        Done::Decline(text) => Err(declined(h, &text)),
        Done::Outage {
            retry_after,
            status,
            why,
        } => {
            say(h, level::WARN, &why);
            Err(outage(
                retry_after,
                status,
                "GitHub could not be reached or did not answer",
            ))
        }
    }
}

/// REFUSED `BAD_CREDENTIAL`: GitHub declined the sign-in, `why` logged at info.
fn declined(h: &Host, why: &str) -> Fail {
    say(h, level::INFO, why);
    Fail::refused_because(auth::BAD_CREDENTIAL, "GitHub declined the sign-in")
}

/// FAILED `F_UNAVAILABLE`, with GitHub's Retry-After and status as the facts it stated (IF §8.3, round 21).
fn outage(retry_after: Option<u64>, status: Option<u16>, text: &'static str) -> Fail {
    let mut fail = Fail::failed_because(failed::F_UNAVAILABLE, text);
    if let Some(seconds) = retry_after {
        fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, seconds);
    }
    if let Some(status) = status {
        fail = fail.with_fact(fact::FACT_BACKEND_STATUS, u64::from(status));
    }
    fail
}

/// Map an egress refusal or exhausted FETCH limit to a provider outage. Other errors use the SDK mapping.
fn fetch_failed(e: NeedErr) -> Fail {
    match e {
        NeedErr::Denied => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "core refused the hop (check the endpoint settings and the egress policy)",
        ),
        NeedErr::Limit => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the GitHub hop exceeded a FETCH limit",
        ),
        other => Fail::from(other),
    }
}

/// A configured secret that custody cannot supply prevents the token exchange.
fn secret_failed(e: NeedErr) -> Fail {
    match e {
        NeedErr::Absent | NeedErr::Denied | NeedErr::Unavailable => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "settings.client_secret: the configured secret is unavailable",
        ),
        other => Fail::from(other),
    }
}

impl Github {
    /// The trust handle for each hop. `TrustHandle::NONE` uses core's connector trust policy.
    fn trust(&self) -> TrustHandle {
        self.login
            .cfg
            .ca_cert_pem
            .map_or(TrustHandle::NONE, |t| TrustHandle(t.n))
    }

    /// Send one hop as a FETCH. Form and Authorization owners wipe on return, refusal or cancellation.
    async fn send(
        &self,
        hop: &HopSpec,
        bearer: Option<&SecureVec>,
        secret: Option<&[u8]>,
    ) -> Result<Answer, Fail> {
        let body = token_form(hop, secret)?;
        if bearer.is_some_and(|token| !valid_bearer_token(token.as_slice())) {
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the access token has invalid bearer syntax",
            ));
        }
        let auth = bearer.map(|token| {
            const PREFIX: &[u8] = b"Bearer ";
            let mut auth = SecureVec::with_capacity(PREFIX.len() + token.len()).unwrap_or_default();
            auth.extend_from_slice(PREFIX);
            auth.extend_from_slice(token.as_slice());
            auth
        });
        let mut headers: Vec<(&str, &[u8])> = Vec::with_capacity(hop.headers.len() + 2);
        if !body.is_empty() {
            headers.push(("content-type", b"application/x-www-form-urlencoded"));
        }
        if let Some(auth) = &auth {
            headers.push(("authorization", auth.as_slice()));
        }
        headers.extend(hop.headers.iter().map(|(n, v)| (*n, v.as_bytes())));
        let request = needs::Fetch {
            method: hop.method,
            url: &hop.url,
            headers: &headers,
            body: body.as_slice(),
            max_body: MAX_HOP_REPLY_BYTES as u64,
            trust: self.trust(),
            cert: None,
            egress: egress::DEFAULT,
        };
        let fetched = needs::fetch(&request).await.map_err(fetch_failed)?;
        Ok(Answer {
            status: fetched.status,
            fields: ReplyFields::kept(
                fetched
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_slice())),
            ),
            body: fetched.body,
        })
    }

    /// BEGIN: the GitHub authorize URL, core's state key echoed in it beside this plugin's own S256 PKCE
    /// challenge, and the STATE that keeps the challenge's verifier ([`STATE_V1`] layout).
    fn begin(&self, h: &Host, inputs: &Inputs<'_>) -> Result<Reply, Fail> {
        if inputs.connect {
            return Err(Fail::unsupported());
        }
        let (Some(redirect_uri), Some(state_key)) = (inputs.redirect_uri, inputs.state_key) else {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "begin: redirect_uri and state key are required",
            ));
        };
        let (state, challenge) = mint_pkce(h)?;
        let url = build_github_authorize_url(
            &self.login.cfg,
            redirect_uri,
            state_key,
            &challenge,
            inputs.scope.unwrap_or("").split(' '),
        );
        let mut reply = Reply::new();
        reply.put_text(auth_tag::REDIRECT, &url)?;
        reply.put(auth_tag::STATE, state.as_slice())?;
        Ok(reply)
    }

    /// COMPLETE, before any hop: the STATE's verifier and the callback read into the flow that exchanges its
    /// code. The STATE is judged first: one this plugin did not answer is REFUSED `SECURITY_CHECK`, whatever
    /// the callback says. A provider `error` with no `code` beside it ends the flow at its first step.
    fn callback(&self, inputs: &Inputs<'_>) -> Result<Flow, Fail> {
        if inputs.connect {
            return Err(Fail::unsupported());
        }
        let verifier = state_verifier(inputs.state)?;
        let (code, provider_error) = inputs.callback_query.map_or((None, None), callback_code);
        let provider_error = provider_error.filter(|_| code.is_none());
        Ok(self
            .login
            .start(code, inputs.redirect_uri, Some(verifier), provider_error))
    }

    /// COMPLETE: the callback's code to an identity.
    async fn complete(&self, h: &'static Host, mut flow: Flow) -> Result<Reply, Fail> {
        let login = &self.login;
        let mut answer = None;
        loop {
            match login.advance(&mut flow, answer.take(), h.now_s()) {
                Step::Done(done) => return ended(h, done),
                Step::Send(hop) => {
                    // The client secret is asked of custody for the one hop that carries it (the token
                    // exchange, the hop with a form) and is wiped when that hop returns.
                    let secret = match login.cfg.client_secret {
                        Some(handle) if !hop.form.is_empty() => Some(
                            needs::secret(SecretHandle(handle.n))
                                .await
                                .map_err(secret_failed)?,
                        ),
                        _ => None,
                    };
                    let sent = self
                        .send(&hop, login.bearer(&flow), secret.as_deref())
                        .await;
                    match sent {
                        Ok(a) => answer = Some(a),
                        Err(fail) => {
                            say(h, level::WARN, "the GitHub hop failed");
                            return Err(fail);
                        }
                    }
                }
            }
        }
    }
}

impl Auth for Github {
    async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        // The input is read where it is lent: a BEGIN answers inside the loan, a COMPLETE leaves it with
        // the flow (the token exchange's own guarded form), so no record is copied to be read.
        match step {
            auth::LOGIN_BEGIN => input.with(|bytes| self.begin(h, &read_inputs(bytes)?)),
            auth::LOGIN_COMPLETE => {
                let flow = input.with(|bytes| self.callback(&read_inputs(bytes)?))?;
                self.complete(h, flow).await
            }
            _ => input.with(|bytes| read_inputs(bytes).and(Err(Fail::unsupported()))),
        }
    }
}

busbar_plugin_sdk::plugin!(Auth, Github, former_names: "github,busbar-auth-github-plugin");

#[cfg(test)]
mod tests;
