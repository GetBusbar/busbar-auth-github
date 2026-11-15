// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The login's settings: reading and vetting the operator's settings document once, when an
//! instance is validated, opened or refreshed. This is boot-time work, never a call's path, so it is
//! its own (cold) module and its refusal texts are built here, not in [`crate::login`].

use crate::guard::secure_or_private;
use crate::login::GithubLogin;
use crate::{GitHubConfig, IdentityDomain};
use busbar_contract::abi::sdk::cred::{self, Cred, SettingsError};
use busbar_contract::net::{extract_normalized_host, scheme_is};
use foldhash::HashSet;
use serde_json::Value;

/// A settings decoder error as the contract's instance-relative line: `settings.<path>: <reason>`
/// (`settings: <reason>` for the document), every value in it written `***`.
fn settings_line(e: &SettingsError) -> String {
    let text = e.to_string();
    let reason = text.strip_prefix("settings: ").unwrap_or(&text);
    if e.path().is_empty() {
        format!("settings: {reason}")
    } else {
        format!("settings.{}: {reason}", e.path())
    }
}

/// The hop host-allowlist, derived from the OPERATOR's settings only: the host of every absolute http(s) URL string
/// anywhere in the settings tree, lowercased. Never derived from anything an IdP answered.
///
/// A key the operator left at its default is not in the settings, so its host is not allowed: a GitHub
/// method whose `token_base`/`api_base` were not written out would have every hop refused.
/// [`GithubLogin::open`] therefore refuses such settings up front, explained.
pub(crate) fn collect_allowed_hosts(settings: &Value) -> HashSet<String> {
    fn walk(v: &Value, hosts: &mut HashSet<String>) {
        match v {
            Value::String(s) => {
                if s.starts_with("http://") || s.starts_with("https://") {
                    if let Some(mut h) = extract_normalized_host(s) {
                        h.make_ascii_lowercase();
                        hosts.insert(h);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, hosts)),
            Value::Object(o) => o.values().for_each(|x| walk(x, hosts)),
            _ => {}
        }
    }
    let mut hosts = HashSet::default();
    if let Value::Object(o) = settings {
        // The URL strings of the same tree (`api_base`, `authorize_base`, `token_base`) are what the walk covers.
        o.values().for_each(|v| walk(v, &mut hosts));
    }
    hosts
}

impl GithubLogin {
    /// Build the login from its settings and the client secret the kernel resolved from
    /// `browser_login.client_secret`, which arrives in `OpenIn.secrets`, never in `settings`: a
    /// `client_secret` key in the settings is refused (`deny_unknown_fields`).
    ///
    /// No secret (`None` or empty) is NOT a refusal: a headless-only provider has no `browser_login`
    /// block, and a hop's `client_secret` field is then dropped. A redirect method missing its secret
    /// is refused by the kernel.
    ///
    /// # Errors
    /// Empty or invalid settings (a decoder error keeps serde's text only when it names a key, never
    /// a value); an empty `client_id`; `fetch_orgs` with no scope that reads orgs; a base that is not
    /// an http(s) URL with a host; a `token_base` or `api_base` on plain `http` to a host that is not
    /// loopback or private (the hop guard would refuse every hop to it); a `ca_cert_pem` that is
    /// blank or no PEM certificate; a `token_base` or `api_base` not written out (the hop allowlist is
    /// built only from the URLs written in the settings, so every hop to a defaulted base would be
    /// refused).
    pub fn open(settings: &str, client_secret: Option<&str>) -> Result<Self, String> {
        if settings.trim().is_empty() {
            return Err("settings: empty: the github plugin requires client_id".to_string());
        }
        let cfg: GitHubConfig =
            cred::settings(settings.as_bytes()).map_err(|e| settings_line(&e))?;
        let raw: Value = serde_json::from_str(settings)
            .map_err(|_| "settings: not a JSON document".to_string())?;
        if cfg.client_id.is_empty() {
            return Err("settings.client_id: empty".to_string());
        }

        // RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ).
        for scope in &cfg.scopes {
            if !crate::is_scope_token(scope) {
                return Err(format!(
                    "settings.scopes: {:?} is not a valid OAuth scope token (no spaces, quotes, backslashes or control characters)",
                    scope
                ));
            }
        }
        if cfg.fetch_orgs
            && !cfg
                .scopes
                .iter()
                .any(|s| matches!(s.as_str(), "read:org" | "write:org" | "admin:org" | "user"))
        {
            return Err("settings.scopes: fetch_orgs reads /user/orgs, which needs the read:org scope (or write:org, admin:org, user): add it, or set fetch_orgs: false".to_string());
        }
        for (key, url) in [
            ("api_base", &cfg.api_base),
            ("authorize_base", &cfg.authorize_base),
            ("token_base", &cfg.token_base),
        ] {
            let http = url.starts_with("https://") || url.starts_with("http://");
            let Some(host) = busbar_contract::net::extract_normalized_host(url).filter(|_| http)
            else {
                return Err(format!("settings.{key}: not an http(s) URL with a host"));
            };
            if key != "authorize_base" && !secure_or_private(url, &host) {
                return Err(format!(
                    "settings.{key}: plain http to a host that is not loopback or private: use https"
                ));
            }
        }
        if cfg
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| p.trim().is_empty())
        {
            return Err(
                "settings.ca_cert_pem: blank: omit it, or give a PEM certificate".to_string(),
            );
        }
        if cfg
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| !p.contains("-----BEGIN CERTIFICATE-----"))
        {
            return Err(
                "settings.ca_cert_pem: not a PEM certificate (no -----BEGIN CERTIFICATE----- line)"
                    .to_string(),
            );
        }

        for key in ["token_base", "api_base"] {
            if raw.get(key).is_none() {
                return Err(format!(
                    "settings.{key}: must be written out: the hop allowlist is built only from URLs in the settings"
                ));
            }
        }

        let domain = IdentityDomain::from_api_base(&cfg.api_base).ok_or_else(||
            "settings.api_base: invalid identity domain (no credentials, query, fragment or whitespace)".to_string()
        )?;
        let client_secret = client_secret.filter(|s| !s.is_empty()).map(|s| {
            Cred::captured(busbar_contract::secure::SecureVec::from(s.as_bytes()))
                .require_secure_if(scheme_is(&cfg.token_base, "https"))
        });
        Ok(Self {
            cfg,
            domain,
            client_secret,
            allowed_hosts: collect_allowed_hosts(&raw),
        })
    }

    /// Whether the settings name an operator CA (`ca_cert_pem`; `open` refuses a blank one): the
    /// hops then go out on the need that trusts it beside the public roots.
    #[must_use]
    pub fn anchored(&self) -> bool {
        self.cfg
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
    }
}
