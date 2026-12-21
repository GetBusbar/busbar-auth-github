// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time settings validation for bound GitHub login configs (`check` and `open`).
//! Transport policy (such as plain `http://`) is enforced by core on endpoints declared in `check`.

use busbar_plugin_sdk::fail::{refused, Fail};

use crate::{GitHubConfig, IdentityDomain, Object};

fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// Echo only unknown/missing key names; never pass serde type errors through, as they quote config values.
fn decoder_line(error: &sonic_rs::Error) -> String {
    let text = error.to_string();
    let named = ["unknown field `", "missing field `"]
        .into_iter()
        .find_map(|lead| {
            let rest = text.strip_prefix(lead)?;
            let end = rest.find('`')?;
            let key = &rest[..end];
            if key.chars().any(char::is_control) {
                return None;
            }
            Some(format!("{lead}{key}`"))
        });
    match named {
        Some(line) => format!("settings: {line}"),
        None => "settings: not a valid GitHub login settings document (a wrong type, or not a JSON object)"
            .to_string(),
    }
}

fn parse_base(key: &str, raw: &str) -> Result<url::Url, Fail> {
    crate::parse_http_base(raw)
        .ok_or_else(|| config_refusal(format!("settings.{key}: not an http(s) URL with a host")))
}

fn canonical_web_base(key: &str, raw: &str) -> Result<String, Fail> {
    let url = parse_base(key, raw)?;
    // Credentials here would ride every authorize redirect or the token FETCH URL.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(config_refusal(format!(
            "settings.{key}: credentials are refused"
        )));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(config_refusal(format!(
            "settings.{key}: credentials, query and fragment are refused"
        )));
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub(crate) fn read(config: &[u8]) -> Result<(GitHubConfig, IdentityDomain), Fail> {
    let Object(cfg): Object<GitHubConfig> =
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
            "settings.scopes: fetch_orgs reads /user/memberships/orgs, which needs the read:org scope (or write:org, admin:org, user): add it, or set fetch_orgs: false",
        ));
    }
    let api_url = parse_base("api_base", &cfg.api_base)?;
    let authorize_base = canonical_web_base("authorize_base", &cfg.authorize_base)?;
    let token_base = canonical_web_base("token_base", &cfg.token_base)?;
    if cfg.ca_cert_pem.is_some_and(|t| t.n == 0) {
        return Err(config_refusal("settings.ca_cert_pem: not a trust handle"));
    }
    if cfg.client_secret.n == 0 {
        return Err(config_refusal(
            "settings.client_secret: not a secret handle",
        ));
    }
    let (api_base, domain) =
        IdentityDomain::canonical_api_base(&api_url).ok_or_else(|| {
            config_refusal(
                "settings.api_base: invalid identity domain (no credentials, query, fragment or whitespace)",
            )
        })?;
    let cfg = GitHubConfig {
        api_base: api_base.to_owned(),
        authorize_base,
        token_base,
        ..cfg
    };
    Ok((cfg, domain))
}

#[cfg(test)]
mod tests;
