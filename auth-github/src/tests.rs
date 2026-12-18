// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GitHub-login logic tests: the pure helpers (URLs, hop descriptions, body parsers), hermetic.

use super::*;
use busbar_plugin_sdk::http1;

/// Percent-encode `s` for a URL query-component value: the oracle the authorize URL's encoding is pinned to.
fn pct(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 0x0f)]));
            }
        }
    }
    out
}

/// The space-delimited `scope` value as it was built: the configured scopes plus `extra`, order
/// preserved and de-duplicated, an `extra` that is no scope-token dropped. The oracle [`scopes`] is
/// pinned to.
fn scope_value(cfg: &GitHubConfig, extra: &[String]) -> String {
    // A scope token holds no space, so the value written so far is searched split on spaces.
    let mut out = String::new();
    for s in cfg.scopes.iter().chain(extra) {
        if is_scope_token(s) && !out.split(' ').any(|x| x == s) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(s);
        }
    }
    out
}

/// [`build_github_authorize_url`] as it was built (`format!` over [`pct`] and [`scope_value`]):
/// the oracle its bytes are pinned to.
fn authorize_url_by_format(
    cfg: &GitHubConfig,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    extra_scopes: &[String],
) -> String {
    format!(
        "{}/login/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        cfg.authorize_base.trim_end_matches('/'),
        pct(&cfg.client_id),
        pct(redirect_uri),
        pct(&scope_value(cfg, extra_scopes)),
        pct(state),
        pct(code_challenge),
    )
}

/// One organization page's ids ([`parse_org_groups_into`] over an empty list).
fn parse_org_groups(body: &str) -> Option<Vec<u64>> {
    let mut groups = OrgIds::default();
    parse_org_groups_into(body, &mut groups)?;
    Some(groups.into_vec())
}

/// Whether `token` holds exactly `want`.
fn holds(token: Result<SecureVec, TokenError>, want: &str) -> bool {
    token.is_ok_and(|t| t.as_slice() == want.as_bytes())
}

/// The principal the production decoders ([`parse_user`], [`parse_org_groups`]) and
fn principal(user_body: &str, orgs_body: Option<&str>) -> Option<Principal> {
    let user = parse_user(user_body)?;
    let groups = match orgs_body {
        Some(body) => parse_org_groups(body)?,
        None => Vec::new(),
    };
    Some(build_principal(
        &IdentityDomain::from_api_base("https://api.github.com")?,
        user,
        groups,
    ))
}

/// The SDK's Link reader asked for `rel="next"` (the plugin's one use of it).
fn read_link(link: &str) -> Option<Option<&str>> {
    http1::link_with_rel(link, "next")
}

/// The `rel="next"` target of a `Link` field, an unreadable field read as none.
fn next_link(link: &str) -> Option<&str> {
    read_link(link).flatten()
}

fn cfg() -> GitHubConfig {
    GitHubConfig {
        client_id: "Iv1.client".to_string(),
        scopes: default_scopes(),
        api_base: default_api_base(),
        authorize_base: default_web_base(),
        token_base: default_web_base(),
        fetch_orgs: true,
        ca_cert_pem: None,
        client_secret: SecretRef { n: 1 },
    }
}

#[test]
fn build_github_authorize_url_has_state_scope_no_secret() {
    let url = build_github_authorize_url(
        &cfg(),
        "https://busbar.example/auth/token",
        "state-xyz",
        "challenge-abc",
        std::iter::empty::<&str>(),
    );
    assert!(
        url.starts_with("https://github.com/login/oauth/authorize?"),
        "{url}"
    );
    assert!(url.contains("client_id=Iv1.client"), "{url}");
    assert!(url.contains("state=state-xyz"), "{url}");
    assert!(url.contains("code_challenge=challenge-abc"), "{url}");
    assert!(url.contains("code_challenge_method=S256"), "{url}");

    assert!(url.contains("scope=read%3Aorg%20read%3Auser"), "{url}");

    assert!(
        url.contains("redirect_uri=https%3A%2F%2Fbusbar.example%2Fauth%2Ftoken"),
        "{url}"
    );

    assert!(
        !url.contains("client_secret") && !url.contains("secret"),
        "{url}"
    );
}

/// The token-exchange hop: POST to the token endpoint, the secret field named for the driver
#[test]
fn the_token_exchange_hop_names_the_secret_field_and_leaves_it_empty() {
    let hop = build_token_exchange(
        &cfg(),
        SecureVec::from(&b"authcode"[..]),
        "https://busbar.example/auth/token",
        "verifier",
    );
    assert_eq!(hop.method, "POST");
    assert_eq!(hop.url, "https://github.com/login/oauth/access_token");
    let form: std::collections::HashMap<_, _> = hop
        .form
        .iter()
        .map(|(name, value)| {
            (
                *name,
                std::str::from_utf8(value.as_slice()).expect("form text"),
            )
        })
        .collect();
    assert_eq!(form.get("client_id").copied(), Some("Iv1.client"));
    assert_eq!(form.get("code").copied(), Some("authcode"));
    assert_eq!(
        form.get("redirect_uri").copied(),
        Some("https://busbar.example/auth/token")
    );
    assert_eq!(form.get("code_verifier").copied(), Some("verifier"));
    assert_eq!(
        form.get("client_secret"),
        None,
        "the secret is the driver's, never the step machine's"
    );
}

/// The `/user` hop carries the public User-Agent + Accept headers, no form, no secret field: the
#[test]
fn the_userinfo_hop_carries_the_public_headers_and_no_bearer() {
    let hop = rest_get(user_endpoint(&cfg()));
    assert_eq!(hop.method, "GET");
    assert_eq!(hop.url, "https://api.github.com/user");
    assert!(hop.form.is_empty());
    assert!(!hop
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
    assert!(hop
        .headers
        .iter()
        .any(|(k, v)| *k == "user-agent" && *v == "busbar"));
    assert_eq!(hop.headers, REST_HEADERS);
}

/// Both token-response shapes parse; GitHub's 200-with-`error` body and an empty token do not.
#[test]
fn parse_access_token_reads_both_shapes_and_refuses_an_empty_or_missing_token() {
    assert!(holds(
        parse_access_token("access_token=synthetic_form&x=1"),
        "synthetic_form"
    ));
    assert!(holds(
        parse_access_token(r#"{"access_token":"synthetic_json"}"#),
        "synthetic_json"
    ));
    assert!(parse_access_token(r#"{"error":"bad_verification_code"}"#).is_err());
    assert!(parse_access_token(r#"{"access_token":""}"#).is_err());
    assert!(parse_access_token("access_token=&scope=read:org").is_err());
}

#[test]
fn complete_login_after_userinfo_identifies() {
    let user = r#"{"login":"octocat","id":583231,"name":"The Octocat"}"#;
    let orgs = r#"[{"state":"active","organization":{"login":"github","id":3}},{"state":"active","organization":{"login":"octo-org","id":4}}]"#;

    let p = principal(user, Some(orgs)).expect("identifies");
    assert_eq!(p.id, "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:583231");
    assert_eq!(p.name, "The Octocat");

    assert_eq!(
        p.groups().collect::<Vec<_>>(),
        [
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:583231",
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:org:3",
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:org:4"
        ]
    );
}

#[test]
fn reject_on_malformed_user_json() {
    assert_eq!(parse_user("{ not json"), None);
    assert_eq!(principal("{ not json", None), None);
}

#[test]
fn ghes_base_urls_config() {
    let c = GitHubConfig {
        client_id: "ent-client".to_string(),
        scopes: default_scopes(),
        api_base: "https://ghe.corp.example/api/v3".to_string(),
        authorize_base: "https://ghe.corp.example".to_string(),
        token_base: "https://ghe.corp.example".to_string(),
        fetch_orgs: true,
        ca_cert_pem: None,
        client_secret: SecretRef { n: 1 },
    };

    let url = build_github_authorize_url(
        &c,
        "https://busbar/auth/token",
        "s",
        "ch",
        std::iter::empty::<&str>(),
    );
    assert!(
        url.starts_with("https://ghe.corp.example/login/oauth/authorize?"),
        "{url}"
    );

    let hop = build_token_exchange(
        &c,
        SecureVec::from(&b"code"[..]),
        "https://busbar/auth/token",
        "v",
    );
    assert_eq!(hop.url, "https://ghe.corp.example/login/oauth/access_token");

    assert_eq!(user_endpoint(&c), "https://ghe.corp.example/api/v3/user");
    assert_eq!(
        orgs_endpoint(&c),
        "https://ghe.corp.example/api/v3/user/memberships/orgs?state=active&per_page=100"
    );
}

#[test]
fn parse_org_groups_maps_valid_entries_and_refuses_foreign_entries() {
    let groups = parse_org_groups(
        r#"[{"state":"active","organization":{"login":"a","id":5}},{"state":"active","organization":{"login":"b","id":6}}]"#,
    );
    assert_eq!(groups, Some(vec![5, 6]));
    assert!(parse_org_groups(
        r#"[{"state":"active","organization":{"login":"a","id":5}},{"state":"active","organization":{"id":1}},{"state":"active","organization":{"login":""}},{"state":"active","organization":{"login":"b","id":6}}]"#
    )
    .is_none());

    assert_eq!(parse_org_groups("[]"), Some(Vec::new()));

    assert!(parse_org_groups(r#"{"message":"Not Found"}"#).is_none());
    assert!(parse_org_groups("[{bad").is_none());
    assert!(parse_org_groups("not json at all").is_none());
}

#[test]
fn identity_malformed_orgs_rejects_but_empty_array_identifies() {
    let user = r#"{"login":"octocat","id":1}"#;

    assert_eq!(principal(user, Some("[{bad")), None);

    let p = principal(user, Some("[]")).expect("identifies");
    assert_eq!(p.id, "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1");
    assert_eq!(
        p.groups().collect::<Vec<_>>(),
        ["github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1"]
    );

    let p = principal(
        user,
        Some(r#"[{"state":"active","organization":{"login":"acme","id":1}}]"#),
    )
    .expect("identifies");
    assert_eq!(
        p.groups().collect::<Vec<_>>(),
        [
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1",
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:org:1"
        ]
    );
}

/// The `/user` body must carry a numeric `id`. That shape check is the only thing standing between
#[test]
fn a_user_body_without_a_numeric_id_is_refused() {
    assert!(
        parse_user(r#"{"login":"alice"}"#).is_none(),
        "a /user body with no id must not parse into an identity"
    );
    assert!(
        parse_user(r#"{"login":"alice","id":"not-a-number"}"#).is_none(),
        "a non-numeric id must not parse into an identity"
    );
    assert!(
        parse_user(r#"{"login":"alice","id":42}"#).is_some(),
        "the well-formed shape must still parse"
    );
}

#[test]
fn user_and_org_records_require_json_objects() {
    let user = parse_user(r#"{"login":"sample","id":42,"name":"Sample"}"#).expect("object");
    assert_eq!(user.id, 42);

    let mut groups = OrgIds::default();
    assert_eq!(
        parse_org_groups_into(
            r#"[{"state":"active","organization":{"login":"seed-org","id":7}}]"#,
            &mut groups
        ),
        Some(())
    );
    assert_eq!(
        parse_org_groups_into(
            r#"[{"state":"active","organization":{"login":"example-org","id":13}}]"#,
            &mut groups
        ),
        Some(())
    );
    assert_eq!(groups.as_slice(), [7, 13]);

    let user = parse_user(r#"["sample",42,"Sample"]"#);
    let page = parse_org_groups_into(
        r#"[{"state":"active","organization":{"login":"another-org","id":14}},["sample-org",15]]"#,
        &mut groups,
    );
    assert_eq!((user, page, groups.as_slice()), (None, None, &[7, 13][..]));
}

/// An org that moves onto the next offset page while the pages are read (or a page read twice) is one
/// grant, not two.
#[test]
fn an_org_read_on_two_pages_is_one_grant() {
    let mut groups = OrgIds::default();
    assert_eq!(
        parse_org_groups_into(
            r#"[{"state":"active","organization":{"login":"first-org","id":3}},{"state":"active","organization":{"login":"moved-org","id":4}}]"#,
            &mut groups,
        ),
        Some(())
    );
    assert_eq!(
        parse_org_groups_into(
            r#"[{"state":"active","organization":{"login":"moved-org","id":4}},{"state":"active","organization":{"login":"last-org","id":5}},{"state":"active","organization":{"login":"last-org","id":5}}]"#,
            &mut groups,
        ),
        Some(())
    );
    assert_eq!(groups.as_slice(), [3, 4, 5]);
}

#[test]
fn orgs_hop_url_requests_per_page_100() {
    let url = orgs_endpoint(&cfg());
    assert!(
        url.contains("per_page=100"),
        "orgs hop must raise the page cap: {url}"
    );
}

/// A released GitHub handle must not silently inherit the previous owner's bindings.
#[test]
fn the_stable_numeric_id_distinguishes_two_accounts_sharing_one_handle() {
    let original = r#"{"login":"alice","id":1001,"name":"Alice"}"#;
    let impostor = r#"{"login":"alice","id":90210,"name":"Not Alice"}"#;

    let a = principal(original, None).expect("identifies");
    let b = principal(impostor, None).expect("identifies");

    assert_ne!(
        a.id, b.id,
        "different numeric accounts never share an enforcement subject"
    );

    assert!(
        a.groups()
            .any(|id| id == "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1001"),
        "{:?}",
        a
    );
    assert!(
        b.groups()
            .any(|id| id == "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:90210"),
        "{:?}",
        b
    );
    assert!(
        !b.groups()
            .any(|id| id == "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1001"),
        "the impostor must not carry the original's stable id: {:?}",
        b
    );
}

#[test]
fn an_orgs_array_with_an_embedded_access_token_pair_is_not_a_token_response() {
    let poisoned = r#"[{"state":"active","organization":{"login":"acme","id":1,"description":"x&access_token=synthetic_ATTACKER&y"}}]"#;
    assert!(parse_access_token(poisoned).is_err());

    let truncated = r#"[{"login":"acme","id":1,"description":"x&access_token=synthetic_ATTACKER&"#;
    assert!(parse_access_token(truncated).is_err());
}

/// Form-encoded token values are percent- and plus-decoded.
#[test]
fn parse_access_token_form_decodes_percent_and_plus() {
    assert!(holds(
        parse_access_token(concat!("access", "_token=synthetic%5Fab+c&scope=x")),
        "synthetic_ab c"
    ));
    assert!(holds(
        parse_access_token("scope=x&access_token=a%2Bb%3D"),
        "a+b="
    ));
}

#[test]
fn next_link_reads_the_next_relation_only() {
    let link = r#"<https://api.github.com/user/memberships/orgs?page=2>; rel="next", <https://api.github.com/user/memberships/orgs?page=5>; rel="last""#;
    assert_eq!(
        next_link(link),
        Some("https://api.github.com/user/memberships/orgs?page=2")
    );
    let last_first =
        r#"<https://a.example/p?page=1>; rel="prev", <https://a.example/p?page=3>; REL=next"#;
    assert_eq!(next_link(last_first), Some("https://a.example/p?page=3"));
    assert_eq!(
        next_link(r#"<https://a.example/x>; rel="next last""#),
        Some("https://a.example/x")
    );
    for none in [
        "",
        r#"<https://a.example/p?page=1>; rel="prev""#,
        r#"<https://a.example/p?page=1>; rel="nextish""#,
        "garbage",
        "<unterminated; rel=\"next\"",
    ] {
        assert_eq!(next_link(none), None, "{none}");
    }
}

/// RFC 8288 §3.3: only a link's first `rel` counts, and a quoted value is one quoted-string (a `;`,
/// `,`, `<` or `rel=next` inside it is not syntax). A field that cannot be read is told apart from
/// one with no next link.
#[test]
fn next_link_honours_the_first_rel_and_quoted_values_only() {
    for (link, want) in [
        (r#"<https://a.example/9>; rel="prev"; rel="next""#, None),
        (
            r#"<https://a.example/2>; rel=next; rel="prev""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/9>; rel="last"; title="x;rel=next", <https://a.example/2>; rel="next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/9>; title="<https://evil.example/>; rel=next"; rel="last""#,
            None,
        ),
        (
            r#"<https://a.example/2>; title="a \"q\" b"; rel="next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/2> ; REL = "Next""#,
            Some("https://a.example/2"),
        ),
        (
            r#"<https://a.example/2>; title="a\é"; rel="prev n\ext""#,
            Some("https://a.example/2"),
        ),
    ] {
        assert_eq!(next_link(link), want, "{link}");
        assert_eq!(read_link(link), Some(want), "{link}");
    }
    for unreadable in [
        "garbage",
        "<unterminated; rel=\"next\"",
        r#"<https://a.example/1>; title="open"#,
        r#"<https://a.example/1>; rel="prev" junk, <https://a.example/2>; rel="next""#,
        r#"<https://a.example/1>; =x"#,
    ] {
        assert_eq!(read_link(unreadable), None, "{unreadable}");
        assert_eq!(next_link(unreadable), None, "{unreadable}");
    }
    assert_eq!(read_link(""), Some(None));
    assert_eq!(
        read_link(r#"<https://a.example/1>; rel="prev""#),
        Some(None)
    );
}

/// RFC 8288 §3.2 requires skipping links whose anchor context is unsupported.
#[test]
fn an_anchored_link_does_not_supply_the_next_page() {
    let links = concat!(
        r#"</pages?page=4>; rel="next"; anchor="/archive","#,
        r#" </pages?page=2>; rel="next""#,
    );
    assert_eq!(read_link(links), Some(Some("/pages?page=2")));
    assert_eq!(
        read_link(r#"</pages?page=4>; rel="next"; anchor="/archive""#),
        Some(None)
    );
}

#[test]
fn next_link_requires_a_link_value_delimiter() {
    for link in [
        r#"</items?page=2>; rel="next" trailing"#,
        "</items?page=2>; rel=next trailing, </items?page=3>; rel=last",
    ] {
        assert_eq!(read_link(link), None, "{link}");
    }
}

/// A `/user/memberships/orgs` page holds at most the entries it asked for.
#[test]
fn an_org_page_holds_at_most_the_entries_it_asked_for() {
    let page = |n: usize| {
        let entries: Vec<String> = (0..n)
            .map(|i| {
                format!(
                    r#"{{"state":"active","organization":{{"login":"o{i}","id":{}}}}}"#,
                    i + 1
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    };
    assert_eq!(
        parse_org_groups(&page(ORGS_PER_PAGE)).map(|g| g.len()),
        Some(ORGS_PER_PAGE)
    );
    assert_eq!(parse_org_groups(&page(ORGS_PER_PAGE + 1)), None);
    assert!(orgs_endpoint(&cfg()).ends_with("/user/memberships/orgs?state=active&per_page=100"));
}

#[test]
fn immutable_identity_survives_rename_and_rejects_recycled_names() {
    let before = principal(
        r#"{"login":"alice","id":1001}"#,
        Some(r#"[{"state":"active","organization":{"login":"acme","id":700}}]"#),
    )
    .unwrap();
    let renamed = principal(
        r#"{"login":"renamed","id":1001}"#,
        Some(r#"[{"state":"active","organization":{"login":"new-org-name","id":700}}]"#),
    )
    .unwrap();
    let recycled = principal(
        r#"{"login":"alice","id":90210}"#,
        Some(r#"[{"state":"active","organization":{"login":"acme","id":701}}]"#),
    )
    .unwrap();
    assert_eq!(before.id, renamed.id);
    assert!(before.groups().eq(renamed.groups()));
    assert_ne!(before.id, recycled.id);
    assert!(before
        .groups()
        .all(|role| !recycled.groups().any(|other| other == role)));
    assert!(before.groups().all(|role| !role.starts_with("github:")));
}

#[test]
fn immutable_identity_domains_are_canonical_and_deployment_scoped() {
    let public = IdentityDomain::from_api_base("https://api.github.com").unwrap();
    assert_eq!(
        public,
        IdentityDomain::from_api_base("https://API.GITHUB.COM:443///").unwrap()
    );
    assert_eq!(
        public.user(1),
        "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:1"
    );
    for base in [
        "https://ghe.example/api/v3",
        "https://ghe.example/other",
        "https://api.github.com:8443",
    ] {
        let other = IdentityDomain::from_api_base(base).unwrap();
        assert_ne!(public.user(1), other.user(1));
        assert_ne!(public.org(1), other.org(1));
    }
    for base in [
        "https://u:p@api.github.com",
        "https://api.github.com?x=1",
        "https://api.github.com#x",
        "https://api.github.com/\n",
        "ftp://api.github.com",
    ] {
        assert!(IdentityDomain::from_api_base(base).is_none(), "{base}");
    }
}

#[test]
fn immutable_ids_require_positive_u64_without_name_fallback() {
    for id in ["null", "0", "-1", "1.5", "\"123\"", "18446744073709551616"] {
        assert!(
            parse_user(&format!(r#"{{"login":"alice","id":{id}}}"#)).is_none(),
            "{id}"
        );
        assert!(
            parse_org_groups(&format!(
                r#"[{{"state":"active","organization":{{"login":"acme","id":{id}}}}}]"#
            ))
            .is_none(),
            "{id}"
        );
    }
    assert!(parse_org_groups(r#"[{"state":"active","organization":{"login":"acme"}}]"#).is_none());
    let user = parse_user(r#"{"login":"alice","id":18446744073709551615}"#).unwrap();
    assert_eq!(user.id, u64::MAX);
    assert_eq!(
        parse_org_groups(
            r#"[{"state":"active","organization":{"login":"acme","id":18446744073709551615}}]"#
        ),
        Some(vec![u64::MAX])
    );
}

/// Every authorize-URL value is percent-encoded: a reserved character in the client id, the state or
/// the challenge can never end its parameter or start another.
#[test]
fn the_authorize_url_encodes_the_client_id_state_and_challenge() {
    let mut c = cfg();
    c.client_id = "Iv1.a&scope=admin:org".to_string();
    let url = build_github_authorize_url(
        &c,
        "https://busbar.example/cb",
        "s t#&x=1",
        "c+h/=",
        std::iter::empty::<&str>(),
    );
    let query = url.split_once('?').expect("a query").1;
    let params: Vec<&str> = query.split('&').collect();
    assert_eq!(
        params,
        [
            "response_type=code",
            "client_id=Iv1.a%26scope%3Dadmin%3Aorg",
            "redirect_uri=https%3A%2F%2Fbusbar.example%2Fcb",
            "scope=read%3Aorg%20read%3Auser",
            "state=s%20t%23%26x%3D1",
            "code_challenge=c%2Bh%2F%3D",
            "code_challenge_method=S256",
        ]
    );
    assert!(!url.contains('#'), "{url}");
}

/// A form token answer that repeats `access_token` keeps the first non-empty one.
#[test]
fn a_repeated_form_access_token_keeps_the_first() {
    assert!(holds(
        parse_access_token("access_token=synthetic_first&access_token=synthetic_second"),
        "synthetic_first"
    ));
    assert!(!holds(
        parse_access_token("access_token=synthetic_first&access_token=synthetic_second"),
        "synthetic_second"
    ));
    assert!(holds(
        parse_access_token("access_token=&access_token=synthetic_second"),
        "synthetic_second"
    ));
}

#[test]
fn parse_access_token_guarded_json_preserves_escapes_and_rejects_ambiguous_fields() {
    assert!(holds(
        parse_access_token(r#"{"access\u005ftoken":"synthetic_\u0061","token_type":"BEARER"}"#),
        "synthetic_a"
    ));
    for body in [
        r#"{"access_token":"secret","access\u005ftoken":"other"}"#,
        r#"{"access_token":"secret","token_type":false}"#,
        r#"{"access_token":"secret","unknown":"bad\q"}"#,
        r#"{"access_token":"secret"} trailing"#,
    ] {
        assert!(parse_access_token(body).is_err());
    }
}

#[test]
fn the_authorize_url_is_byte_for_byte_the_format_built_one_in_one_allocation() {
    let mut odd = cfg();
    odd.authorize_base = "https://ghes.example/sub///".to_string();
    odd.client_id = "Iv1.a b&c=d/é~".to_string();
    odd.scopes = vec![
        "read:org".to_string(),
        "user".to_string(),
        "read:org".to_string(),
    ];
    let mut none = cfg();
    none.scopes = Vec::new();
    let extras: [&[&str]; 5] = [
        &[],
        &["repo"],
        &["read:org", "gist", "gist"],
        &["bad scope", "\"q\"", "", "ok\\no", "x"],
        &["a\u{7f}", "~!#$&'()*+,;=[]"],
    ];
    for c in [cfg(), odd, none] {
        for extra in extras {
            let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
            for (redirect, state, challenge) in [
                ("https://busbar.example/auth/token", "state-xyz", "chal_-.~"),
                ("", "", ""),
                (
                    "https://b.example/cb?x=1&y=2#f",
                    "s t#&x=1\u{0}\n",
                    "c+h/=%",
                ),
                ("ünïcödé", "😀", "\\"),
            ] {
                let url = build_github_authorize_url(
                    &c,
                    redirect,
                    state,
                    challenge,
                    extra.iter().map(String::as_str),
                );
                assert_eq!(
                    url,
                    authorize_url_by_format(&c, redirect, state, challenge, &extra)
                );
                assert_eq!(url.capacity(), url.len(), "{url}");
            }
        }
    }
}

#[test]
fn identities_are_byte_for_byte_the_format_built_ones_in_one_allocation() {
    for base in ["https://api.github.com", "https://ghes.example/api/v3/"] {
        let d = IdentityDomain::from_api_base(base).expect("a domain");
        for id in [
            0,
            1,
            9,
            10,
            99,
            100,
            583_231,
            u64::from(u32::MAX),
            10u64.pow(19) - 1,
            10u64.pow(19),
            u64::MAX,
        ] {
            for (got, want) in [
                (d.user(id), format!("github-v2:{}:user:{id}", d.0)),
                (d.org(id), format!("github-v2:{}:org:{id}", d.0)),
            ] {
                assert_eq!(got, want);
                assert_eq!(got.capacity(), got.len(), "{got}");
            }
        }
    }
}

#[test]
fn parse_access_token_rejects_non_bearer_form_token_type() {
    assert!(parse_access_token("access_token=synthetic_tok&token_type=mac").is_err());
    assert!(parse_access_token("token_type=mac&access_token=synthetic_tok").is_err());
    assert!(holds(
        parse_access_token("access_token=synthetic_tok&token_type=Bearer"),
        "synthetic_tok"
    ));
}

#[test]
fn plain_login_and_parse_user_sanitize_login_and_display_name() {
    let max_login = "a".repeat(MAX_LOGIN_BYTES);
    assert!(plain_login(&max_login));
    let over_login = "a".repeat(MAX_LOGIN_BYTES + 1);
    assert!(!plain_login(&over_login));
    for bad in ["", "a@b", "a/b", "a:b", "álice", "a\nb"] {
        assert!(!plain_login(bad), "{bad:?}");
        let body = serde_json::json!({"login": bad, "id": 1}).to_string();
        assert!(parse_user(&body).is_none(), "{bad:?}");
    }

    let bidi_body = "{\"login\":\"octocat\",\"id\":42,\"name\":\"Alice\\u202eAdmin\"}";
    let bidi_user = parse_user(bidi_body).expect("valid user");
    assert_eq!(bidi_user.name, None);
    assert_eq!(
        principal(bidi_body, None).expect("principal").name,
        "octocat"
    );

    let ctrl_body = r#"{"login":"octocat","id":42,"name":"Alice\nAdmin"}"#;
    let ctrl_user = parse_user(ctrl_body).expect("valid user");
    assert_eq!(ctrl_user.name, None);
    assert_eq!(
        principal(ctrl_body, None).expect("principal").name,
        "octocat"
    );

    let empty_name_body = r#"{"login":"octocat","id":42,"name":""}"#;
    assert_eq!(
        principal(empty_name_body, None).expect("principal").name,
        "octocat"
    );

    let long_name = "é".repeat(MAX_NAME_CHARS + 10);
    let long_body = format!(r#"{{"login":"octocat","id":42,"name":"{long_name}"}}"#);
    let long_user = parse_user(&long_body).expect("valid user");
    assert_eq!(
        long_user.name.as_deref().map(|n| n.chars().count()),
        Some(MAX_NAME_CHARS)
    );
}

#[test]
fn parse_access_token_decodes_form_parameter_names() {
    assert!(holds(
        parse_access_token("access%5Ftoken=synthetic_form&scope=x"),
        "synthetic_form"
    ));
    assert!(holds(
        parse_access_token("%61ccess%5ftoken=synthetic_form&token%5Ftype=Bearer"),
        "synthetic_form"
    ));
    assert!(holds(
        parse_access_token("access%5Ftoken=&access%5Ftoken=synthetic_second"),
        "synthetic_second"
    ));
    assert!(parse_access_token("access_token=synthetic_tok&token%5Ftype=mac").is_err());
    assert!(parse_access_token("access_token=synthetic_tok&token%5Ftype").is_err());
    assert!(parse_access_token("access+token=synthetic_form").is_err());
}
