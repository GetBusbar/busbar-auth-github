// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind impl: the GitHub login on the auth kind (`busbar_plugin_abi::Auth`, ABI 3), its `Open`, its
//! `check` (every endpoint the config names, TRANSPORT-SECURITY-POLICY §5) and the one `plugin!` line.
//!
//! * `describe` declares the one method this plugin serves, `login`, the REDIRECT login kind
//!   (`FB_LOGIN_REDIRECT`), the settings schema and the two bound positions: `/client_secret` (a secret handle)
//!   and `/ca_cert_pem` (a trust handle).
//! * `login` BEGIN answers REDIRECT (the GitHub authorize URL) and an empty STATE: core minted the state key
//!   and the PKCE challenge, and this plugin only echoes them (IF §8.3, C-LOGIN-PKCE).
//! * `login` COMPLETE runs the hop chain over FETCH needs ([`crate::login::GithubLogin::advance`]) and answers
//!   the identity (ID_SUBJECT, ID_GROUP*, ID_CLAIM `name`), REFUSED `BAD_CREDENTIAL` when GitHub declined the
//!   sign-in, or FAILED `F_UNAVAILABLE` with GitHub's Retry-After as `FACT_RETRY_AFTER_S` and its status as
//!   `FACT_BACKEND_STATUS` when GitHub could not answer (IF §8.3 login outcomes, C-LOGIN-OUTAGE). The page, the
//!   status and the delay shown are core's.
//! * `verify`, `verify_io`, `outbound`, `refresh` and `serve` are not served: the kind's defaults answer REFUSED
//!   `R_UNSUPPORTED`, and `describe` does not declare them.

use busbar_plugin_abi::auth::{self, tag as auth_tag};
use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::need as needs;
use busbar_plugin_abi::need::need::NeedErr;
use busbar_plugin_abi::need::{egress, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use busbar_plugin_abi::Auth;

use crate::login::{Answer, Done, Flow, GithubLogin, ReplyFields, Step, Why, MAX_HOP_REPLY_BYTES};
use crate::wipe::Wiped;
use crate::{orgs_endpoint, settings, token_endpoint, user_endpoint, HopSpec};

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
            .trust_path("/ca_cert_pem");
    }
}

/// What a login step reads from its input records. Records this plugin does not use (`L_RETURN_TO`, `L_NONCE`,
/// `L_STATE`) are skipped.
#[derive(Default)]
struct Inputs {
    redirect_uri: Option<String>,
    state_key: Option<String>,
    code_challenge: Option<String>,
    callback_query: Option<String>,
    code_verifier: Option<String>,
    scope: Option<String>,
    connect: bool,
}

/// `input` read as login records.
fn read_inputs(bytes: &[u8]) -> Result<Inputs, Fail> {
    let mut inputs = Inputs::default();
    for rec in Records::new(bytes) {
        let rec = rec?;
        let slot = match rec.tag {
            auth_tag::L_REDIRECT_URI => &mut inputs.redirect_uri,
            auth_tag::L_STATE_KEY => &mut inputs.state_key,
            auth_tag::L_CODE_CHALLENGE => &mut inputs.code_challenge,
            auth_tag::L_CALLBACK_QUERY => &mut inputs.callback_query,
            auth_tag::L_CODE_VERIFIER => &mut inputs.code_verifier,
            auth_tag::L_SCOPE => &mut inputs.scope,
            auth_tag::L_CONNECT => {
                inputs.connect = true;
                continue;
            }
            _ => continue,
        };
        *slot = Some(rec.text()?.to_owned());
    }
    Ok(inputs)
}

/// The callback's `code`, and whether the provider answered an `error` instead.
fn callback_code(query: &str) -> (Option<String>, bool) {
    let mut code = None;
    let mut error = false;
    for (name, value) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
        match name.as_ref() {
            "code" if code.is_none() => code = Some(value.into_owned()),
            "error" => error = true,
            _ => {}
        }
    }
    (code, error)
}

/// A failed or declined login as the answer core reads (IF §8.3 login outcomes).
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
            for group in &principal.roles {
                reply.put_text(tag::ID_GROUP, group)?;
            }
            if let Some(name) = &principal.name {
                reply.put_pair(tag::ID_CLAIM, "name", name.as_bytes())?;
            }
            Ok(reply)
        }
        Done::Decline(Why(text)) => {
            say(h, level::INFO, &text);
            Err(Fail::refused_because(
                auth::BAD_CREDENTIAL,
                "GitHub declined the sign-in",
            ))
        }
        Done::Outage {
            retry_after,
            status,
            why: Why(text),
        } => {
            say(h, level::WARN, &text);
            Err(outage(
                retry_after,
                status,
                "GitHub could not be reached or did not answer",
            ))
        }
    }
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

/// The Fail a refused or failed FETCH is: core's egress verdict and every connection failure are the provider
/// not answering (an outage), a timeout stays a timeout.
fn fetch_failed(e: NeedErr) -> Fail {
    match e {
        NeedErr::Denied => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "core refused the hop (check the endpoint settings and the egress policy)",
        ),
        other => Fail::from(other),
    }
}

impl Github {
    /// The trust handle the hops go out with (`TrustHandle::NONE`: the public roots only).
    fn trust(&self) -> TrustHandle {
        self.login
            .cfg
            .ca_cert_pem
            .map_or(TrustHandle::NONE, |t| TrustHandle(t.n))
    }

    /// Send one hop as a FETCH and read its reply. The form (it carries the client secret) is wiped as the reply
    /// comes back; so is the `Authorization` value.
    async fn send(
        &self,
        hop: &HopSpec,
        bearer: Option<&Wiped>,
        secret: Option<&[u8]>,
    ) -> Result<Answer, Fail> {
        use zeroize::Zeroize;
        let mut body = String::new();
        if !hop.form.is_empty() {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in &hop.form {
                form.append_pair(name, value);
            }
            if let (Some(field), Some(secret)) = (hop.secret_form_field, secret) {
                let Ok(secret) = std::str::from_utf8(secret) else {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        "settings.client_secret: the secret is not UTF-8 text",
                    ));
                };
                form.append_pair(field, secret);
            }
            body = form.finish();
        }
        let auth = bearer.map(|token| token.prefixed(b"Bearer "));
        if auth
            .as_ref()
            .is_some_and(|a| a.as_slice().iter().any(u8::is_ascii_control))
        {
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "the access token holds a control byte; the hop is not sent",
            ));
        }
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
            body: body.as_bytes(),
            max_body: MAX_HOP_REPLY_BYTES as u64,
            trust: self.trust(),
            cert: None,
            egress: egress::DEFAULT,
        };
        let fetched = needs::fetch(&request).await;
        body.zeroize();
        let fetched = fetched.map_err(fetch_failed)?;
        Ok(Answer {
            status: fetched.status,
            fields: ReplyFields::kept(
                fetched
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_slice())),
            ),
            body: Wiped::new(fetched.body),
        })
    }

    /// COMPLETE: the callback's code to an identity.
    async fn complete(&self, h: &'static Host, inputs: Inputs) -> Result<Reply, Fail> {
        let login = &self.login;
        let (code, provider_error) = inputs
            .callback_query
            .as_deref()
            .map_or((None, false), callback_code);
        if code.is_none() && provider_error {
            return ended(
                h,
                Done::Decline(Why(
                    "declined, the provider answered the callback with an error".to_string(),
                )),
            );
        }
        let mut flow: Flow = login.start(
            code.as_deref(),
            inputs.redirect_uri.as_deref(),
            inputs.code_verifier.as_deref(),
        );
        // The client secret is asked of custody once, after the callback is known to carry a code.
        let secret = match login.cfg.client_secret {
            Some(handle) => Some(needs::secret(SecretHandle(handle.n)).await?),
            None => None,
        };
        let mut answer = None;
        loop {
            match login.advance(&mut flow, answer.take(), h.now_s()) {
                Step::Done(done) => return ended(h, done),
                Step::Send(hop) => {
                    let sent = self
                        .send(&hop, login.bearer(&flow), secret.as_deref().map(|s| &s[..]))
                        .await;
                    let mut hop = hop;
                    crate::login::wipe_hop(&mut hop);
                    match sent {
                        Ok(a) => answer = Some(a),
                        Err(fail) => {
                            say(
                                h,
                                level::WARN,
                                "the hop could not be made (refused, connect, TLS or timeout)",
                            );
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
        let inputs = input.with(read_inputs)?;
        match step {
            auth::LOGIN_BEGIN => {
                if inputs.connect {
                    return Err(Fail::unsupported());
                }
                let (Some(redirect_uri), Some(state_key), Some(challenge)) = (
                    inputs.redirect_uri.as_deref(),
                    inputs.state_key.as_deref(),
                    inputs.code_challenge.as_deref(),
                ) else {
                    return Err(Fail::refused_because(
                        refused::R_INVALID,
                        "begin: redirect_uri, state key and code challenge are required",
                    ));
                };
                let scopes = inputs.scope.as_deref().unwrap_or("").split(' ');
                let url = self
                    .login
                    .begin_login(redirect_uri, state_key, challenge, scopes);
                let mut reply = Reply::new();
                reply.put_text(auth_tag::REDIRECT, &url)?;
                // The state core keeps carries nothing the plugin needs besides the key, the challenge and the
                // verifier core holds itself (IF §8.3, round 22).
                reply.put(auth_tag::STATE, &[])?;
                Ok(reply)
            }
            auth::LOGIN_COMPLETE => {
                if inputs.connect {
                    return Err(Fail::unsupported());
                }
                self.complete(h, inputs).await
            }
            _ => Err(Fail::unsupported()),
        }
    }
}

busbar_plugin_abi::plugin!(Auth, Github, former_names: "github,busbar-auth-github-plugin");

#[cfg(test)]
mod tests;
