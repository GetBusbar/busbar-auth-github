// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The login's settings: reading and vetting the bound config once, in `check` (DRY_RUN) and in `open`. This is
//! boot-time work, never a call's path.
//!
//! The config is what core's binder hands the plugin (IF §12.7): the operator's JSON with the client secret
//! (`/client_secret`) and the extra root CA (`/ca_cert_pem`) already replaced by `{"$secret": n}` and
//! `{"$trust": n}` handles. The settings of 1.5.5 had this same shape (its `client_secret` was lent beside them
//! under the same name, its `ca_cert_pem` was PEM text), so `open` accepts every shape 1.5.5 wrote and there is
//! nothing to convert or write back (`Open::settled` writes nothing: the bag is canonical as it stands).
//!
//! There is no transport policy here (TRANSPORT-SECURITY-POLICY §5): a base on plain `http://` is a declared
//! TLS_NONE endpoint ([`crate::plugin`]'s `check`), and core judges it.

use busbar_plugin_abi::fail::{refused, Fail};

use crate::{GitHubConfig, IdentityDomain};

/// A config reader's refusal as the operator reads it: REFUSED R_CONFIG, the text naming the field. Only a key
/// name is ever echoed, never a value (a mistyped value is not repeated).
fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The decoder's complaint reduced to what names a key: serde's own text for an unknown or a missing field
/// (`unknown field \`x\``, `missing field \`client_id\``), else a fixed line. A decoder message about a wrong
/// type quotes the value it met, so it is never passed on.
fn decoder_line(error: &sonic_rs::Error) -> String {
    let text = error.to_string();
    let named = ["unknown field `", "missing field `"]
        .into_iter()
        .find_map(|lead| {
            let at = text.find(lead)?;
            let rest = &text[at + lead.len()..];
            let end = rest.find('`')?;
            Some(format!("{lead}{}`", &rest[..end]))
        });
    match named {
        Some(line) => format!("settings: {line}"),
        None => "settings: not a valid GitHub login settings document (a wrong type, or not a JSON object)"
            .to_string(),
    }
}

/// The settings document of one instance, read and vetted.
///
/// # Errors
/// REFUSED R_CONFIG naming the field: not a JSON object, an unknown key, a wrong type, a missing or empty
/// `client_id`, a scope that is no RFC 6749 scope token, `fetch_orgs` with no scope that reads orgs, a base
/// that is not an http(s) URL with a host, an OAuth base with a query or fragment, an `api_base` that is
/// no identity domain, a handle that is 0.
pub(crate) fn read(config: &[u8]) -> Result<(GitHubConfig, IdentityDomain), Fail> {
    let cfg: GitHubConfig =
        sonic_rs::from_slice(config).map_err(|e| config_refusal(decoder_line(&e)))?;
    if cfg.client_id.is_empty() {
        return Err(config_refusal("settings.client_id: empty"));
    }
    // RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E ).
    if cfg.scopes.iter().any(|scope| !crate::is_scope_token(scope)) {
        return Err(config_refusal(
            "settings.scopes: an entry is not a valid OAuth scope token (no spaces, quotes, backslashes or control characters)",
        ));
    }
    if cfg.fetch_orgs
        && !cfg
            .scopes
            .iter()
            .any(|s| matches!(s.as_str(), "read:org" | "write:org" | "admin:org" | "user"))
    {
        return Err(config_refusal(
            "settings.scopes: fetch_orgs reads /user/orgs, which needs the read:org scope (or write:org, admin:org, user): add it, or set fetch_orgs: false",
        ));
    }
    for (key, raw) in [
        ("api_base", &cfg.api_base),
        ("authorize_base", &cfg.authorize_base),
        ("token_base", &cfg.token_base),
    ] {
        let Some(url) = url::Url::parse(raw)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
        else {
            return Err(config_refusal(format!(
                "settings.{key}: not an http(s) URL with a host"
            )));
        };
        if key != "api_base" && (url.query().is_some() || url.fragment().is_some()) {
            return Err(config_refusal(format!(
                "settings.{key}: query and fragment are refused"
            )));
        }
    }
    if cfg.ca_cert_pem.is_some_and(|t| t.n == 0) {
        return Err(config_refusal("settings.ca_cert_pem: not a trust handle"));
    }
    if cfg.client_secret.is_some_and(|s| s.n == 0) {
        return Err(config_refusal(
            "settings.client_secret: not a secret handle",
        ));
    }
    let domain = IdentityDomain::from_api_base(&cfg.api_base).ok_or_else(|| {
        config_refusal(
            "settings.api_base: invalid identity domain (no credentials, query, fragment or whitespace)",
        )
    })?;
    Ok((cfg, domain))
}

#[cfg(test)]
mod tests;
