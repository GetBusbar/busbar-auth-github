// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Auth` plugin implementation for GitHub redirect login with plugin-owned PKCE state.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{
    Answer as Replied, Auth, Deny, Facts, Input, Later, Login, LoginIn, Methods, Step as LoginStep,
};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, fact, failed, refused, Ctx, Describe, Endpoints, Fail, Fetch,
    NeedErr, Plugin, SecretHandle, TrustHandle,
};

use crate::login::{Answer, Done, Flow, GithubLogin, ReplyFields, Step, MAX_HOP_REPLY_BYTES};
use crate::{
    build_github_authorize_url, orgs_endpoint, settings, token_endpoint, user_endpoint,
    valid_bearer_token, HopSpec,
};

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

pub(crate) struct Github {
    login: GithubLogin,
}

#[cold]
#[inline(never)]
fn say(h: &impl HostExt, level: u32, text: &str) {
    h.log(level, &format!("github login: {text}"));
}

impl Plugin for Github {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, config: &[u8]) -> Result<Self, Fail> {
        let (cfg, domain) = settings::read(config)?;
        Ok(Github {
            login: GithubLogin { cfg, domain },
        })
    }

    fn check(_cx: Ctx<'static>, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let (cfg, _) = settings::read(config)?;
        // Authorize is a browser redirect (never fetched); paginated org URLs stay on api_base's origin.
        ends.fetch(&token_endpoint(&cfg), egress::DEFAULT);
        ends.fetch(&user_endpoint(&cfg), egress::DEFAULT);
        if cfg.fetch_orgs {
            ends.fetch(&orgs_endpoint(&cfg), egress::DEFAULT);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path("/client_secret")
            .trust_path("/ca_cert_pem")
            .endpoint_path(endpoint_purpose::FETCH, "/api_base")
            .endpoint_path(endpoint_purpose::FETCH, "/token_base")
            .endpoint_path(endpoint_purpose::BROWSER_REDIRECT, "/authorize_base");
    }
}

/// STATE wire layout: `[STATE_V1, VERIFIER_LEN, <43-byte unpadded base64url PKCE verifier>]`.
/// Any other shape fails closed with `SECURITY_CHECK`.
pub(crate) const STATE_V1: u8 = 1;
/// RFC 7636 §4.1: 32 random octets encode to a 43-byte unpadded base64url verifier.
pub(crate) const VERIFIER_DRAW: usize = 32;
pub(crate) const VERIFIER_LEN: u8 = 43;
const STATE_HEADER: [u8; 2] = [STATE_V1, VERIFIER_LEN];
const STATE_LEN: usize = STATE_HEADER.len() + VERIFIER_LEN as usize;

/// Mint STATE (carrying the PKCE verifier in wiping custody) and its S256 challenge via host crypto.
fn mint_pkce(h: &impl HostExt) -> Result<(SecureVec, String), Fail> {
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

fn state_verifier(state: Option<&[u8]>) -> Result<&str, Fail> {
    let refused = || {
        Deny::SecurityCheck
            .because("complete: the login state carries no PKCE verifier this plugin minted")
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

/// Lossy UTF-8 replacement directly into wiping custody without an intermediate `String`.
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

/// Encode form fields and `client_secret` directly into wiping custody so the raw secret can drop before FETCH.
fn token_form(hop: &HopSpec, secret: &[u8]) -> Result<SecureVec, Fail> {
    if secret.is_empty() {
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "settings.client_secret: the secret is empty",
        ));
    }
    if std::str::from_utf8(secret).is_err() {
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "settings.client_secret: the secret is not UTF-8 text",
        ));
    }
    let fields = hop
        .form
        .iter()
        .map(|(n, v)| (*n, v.as_slice()))
        .chain([("client_secret", secret)]);
    let room = fields
        .clone()
        .map(|(name, value)| {
            url::form_urlencoded::byte_serialize(name.as_bytes())
                .chain(url::form_urlencoded::byte_serialize(value))
                .map(str::len)
                .sum::<usize>()
                + 2
        })
        .sum::<usize>()
        .saturating_sub(1);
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

fn warn_if_truncated(h: &impl HostExt, truncated: bool) {
    if truncated {
        say(
            h,
            level::WARN,
            "the org list is truncated: org groups past the page limit are not granted",
        );
    }
}

fn ended<'w>(h: &impl HostExt, done: Done, out: Login<'w, Later>) -> Result<Replied<'w>, Fail> {
    match done {
        Done::Identity {
            principal,
            truncated,
        } => {
            warn_if_truncated(h, truncated);
            let mut id = out.allow(&principal.id)?;
            for group in principal.groups() {
                id.group(group)?;
            }
            id.claim("name", principal.name.as_bytes())?;
            Ok(id.done())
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
                "GitHub could not complete the sign-in request",
            ))
        }
    }
}

fn declined(h: &impl HostExt, why: &str) -> Fail {
    say(h, level::INFO, why);
    Deny::BadCredential.because("GitHub declined the sign-in")
}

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

fn secret_failed(e: NeedErr) -> Fail {
    match e {
        NeedErr::Absent | NeedErr::Denied | NeedErr::Unavailable => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "settings.client_secret: the configured secret is unavailable",
        ),
        other => Fail::from(other),
    }
}

/// Inline header budget: optional `content-type`, optional `authorization`, and [`crate::REST_HEADERS`].
const MAX_HOP_HEADERS: usize = 4;

const _: () = assert!(crate::REST_HEADERS.len() + 2 <= MAX_HOP_HEADERS);

/// Stack-backed header list avoiding heap allocation for all standard hops.
struct HopHeaders<'a> {
    inline: [(&'a str, &'a [u8]); MAX_HOP_HEADERS],
    len: usize,
    spill: Vec<(&'a str, &'a [u8])>,
}

impl<'a> HopHeaders<'a> {
    fn build(
        has_body: bool,
        auth: Option<&'a [u8]>,
        static_headers: &'static [(&'static str, &'static str)],
    ) -> Self {
        let total = usize::from(has_body) + usize::from(auth.is_some()) + static_headers.len();
        if total <= MAX_HOP_HEADERS {
            let mut inline = [("", &b""[..]); MAX_HOP_HEADERS];
            let mut len = 0;
            if has_body {
                inline[len] = ("content-type", b"application/x-www-form-urlencoded");
                len += 1;
            }
            if let Some(auth) = auth {
                inline[len] = ("authorization", auth);
                len += 1;
            }
            for &(name, value) in static_headers {
                inline[len] = (name, value.as_bytes());
                len += 1;
            }
            Self {
                inline,
                len,
                spill: Vec::new(),
            }
        } else {
            let mut spill = Vec::with_capacity(total);
            if has_body {
                spill.push((
                    "content-type",
                    b"application/x-www-form-urlencoded".as_slice(),
                ));
            }
            if let Some(auth) = auth {
                spill.push(("authorization", auth));
            }
            spill.extend(static_headers.iter().map(|&(n, v)| (n, v.as_bytes())));
            Self {
                inline: [("", &b""[..]); MAX_HOP_HEADERS],
                len: 0,
                spill,
            }
        }
    }

    fn as_slice(&self) -> &[(&'a str, &'a [u8])] {
        if self.spill.is_empty() {
            &self.inline[..self.len]
        } else {
            self.spill.as_slice()
        }
    }
}

impl Github {
    fn trust(&self) -> TrustHandle {
        self.login
            .cfg
            .ca_cert_pem
            .map_or(TrustHandle::NONE, |t| TrustHandle(t.n))
    }

    async fn send(
        &self,
        cx: Ctx<'static>,
        hop: &HopSpec,
        bearer: Option<&SecureVec>,
    ) -> Result<Answer, Fail> {
        let body = if hop.form.is_empty() {
            SecureVec::new()
        } else {
            let secret = cx
                .need(SecretHandle(self.login.cfg.client_secret.n))
                .await
                .map_err(secret_failed)?;
            token_form(hop, &secret)?
        };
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
        let headers = HopHeaders::build(!body.is_empty(), auth.as_deref(), hop.headers);
        let request = Fetch {
            method: hop.method,
            url: &hop.url,
            headers: headers.as_slice(),
            body: body.as_slice(),
            max_body: MAX_HOP_REPLY_BYTES as u64,
            trust: self.trust(),
            cert: None,
            egress: egress::DEFAULT,
        };
        let fetched = cx.need(&request).await.map_err(fetch_failed)?;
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

    /// Build the authorize redirect URL with host state and plugin-minted S256 PKCE challenge,
    /// returning the verifier in [`STATE_V1`] custody.
    fn begin(&self, h: &impl HostExt, input: &LoginIn<'_>) -> Result<(String, SecureVec), Fail> {
        if input.connect().is_some() {
            return Err(Fail::unsupported());
        }
        let (Some(redirect_uri), Some(state_key)) = (input.redirect_uri(), input.state_key())
        else {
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
            input.scope().unwrap_or("").split(' '),
        );
        Ok((url, state))
    }

    /// Verify STATE first so forged or missing state fails closed with `SECURITY_CHECK` regardless of callback query.
    fn callback(&self, input: &LoginIn<'_>) -> Result<Flow, Fail> {
        if input.connect().is_some() {
            return Err(Fail::unsupported());
        }
        let verifier = state_verifier(input.state())?;
        let (code, provider_error) = input.callback_query().map_or((None, None), callback_code);
        let code = code.filter(|c| !c.is_empty());
        Ok(self
            .login
            .start(code, input.redirect_uri(), Some(verifier), provider_error))
    }

    async fn complete<'w>(
        &self,
        cx: Ctx<'static>,
        mut flow: Flow,
        out: Login<'w, Later>,
    ) -> Result<Replied<'w>, Fail> {
        let h = cx.services();
        let login = &self.login;
        let mut answer = None;
        loop {
            match login.advance(&mut flow, answer.take(), h.now_s()) {
                Step::Done(done) => return ended(h, done, out),
                Step::Send(hop) => match self.send(cx, &hop, login.bearer(&flow)).await {
                    Ok(a) => answer = Some(a),
                    Err(fail) => {
                        say(
                            h,
                            level::WARN,
                            &format!("the GitHub hop failed (hop {})", login.hop_path(&flow)),
                        );
                        return Err(fail);
                    }
                },
            }
        }
    }
}

impl Auth for Github {
    const METHODS: Methods = Methods::LOGIN;
    const FACTS: Facts = Facts::LOGIN_REDIRECT;

    async fn login<'w>(
        &self,
        cx: Ctx<'static>,
        step: LoginStep,
        input: Input<LoginIn<'_>>,
        out: Login<'w, Later>,
    ) -> Result<Replied<'w>, Fail> {
        match step {
            LoginStep::Begin => {
                let (url, state) = input.read(|i| self.begin(cx.services(), &i))?;
                out.redirect(&url, state.as_slice())
            }
            LoginStep::Complete => {
                let flow = input.read(|i| self.callback(&i))?;
                self.complete(cx, flow, out).await
            }
            LoginStep::Credential | LoginStep::Other(_) => Err(Fail::unsupported()),
        }
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, Github, former_names: "github,busbar-auth-github-plugin");

#[cfg(test)]
mod tests;
