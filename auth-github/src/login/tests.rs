// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hop machine's tests: scripted far-end answers fed to [`GithubLogin::advance`], hermetic (the machine is
//! sans-IO). They cover what the old door tests held and the SDK suites cannot reach (a login is FETCH needs,
//! which `suites::auth` does not script): the hop order, what each answer means, pagination, the rate-limit
//! hint, and the outage/decline split core's outcome page rests on (IF §8.3, C-LOGIN-OUTAGE).

use super::*;
use crate::settings;

const REDIRECT: &str = "https://busbar.example/auth/token";
const USER: &str = r#"{"login":"octocat","id":583231,"name":"The Octocat"}"#;
const DOMAIN: &str = "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ";

fn login_with(config: &str) -> GithubLogin {
    let (cfg, domain) = settings::read(config.as_bytes()).expect("settings read");
    GithubLogin { cfg, domain }
}

fn login() -> GithubLogin {
    login_with(r#"{"client_id":"Iv1.client","client_secret":{"$secret":1}}"#)
}

fn reply(status: u16, body: &str) -> Answer {
    Answer {
        status,
        fields: ReplyFields::default(),
        body: SecureVec::from(body.as_bytes()),
    }
}

fn reply_with(status: u16, fields: &[(&str, &str)], body: &str) -> Answer {
    Answer {
        status,
        fields: ReplyFields::kept(fields.iter().map(|(n, v)| (*n, v.as_bytes()))),
        body: SecureVec::from(body.as_bytes()),
    }
}

/// The hop the step asks to send.
fn send(step: Step) -> HopSpec {
    match step {
        Step::Send(hop) => hop,
        Step::Done(done) => panic!("expected a hop, the login ended: {done:?}"),
    }
}

/// The outcome the step ended with.
fn done(step: Step) -> Done {
    match step {
        Step::Done(done) => done,
        Step::Send(hop) => panic!(
            "expected the login to end, it sent {} {}",
            hop.method, hop.url
        ),
    }
}

fn started(l: &GithubLogin) -> (Flow, HopSpec) {
    let mut flow = l.start(
        Some(SecureVec::from(&b"authcode"[..])),
        Some(REDIRECT),
        Some("verifier"),
        None,
    );
    let hop = send(l.advance(&mut flow, None, 1_000));
    (flow, hop)
}

/// Run the chain: the answers in order, each fed after its hop is sent. Returns the hops sent and the end.
fn run(l: &GithubLogin, answers: Vec<Answer>) -> (Vec<HopSpec>, Done) {
    let (mut flow, first) = started(l);
    let mut hops = vec![first];
    for answer in answers {
        match l.advance(&mut flow, Some(answer), 1_000) {
            Step::Send(hop) => hops.push(hop),
            Step::Done(end) => return (hops, end),
        }
    }
    panic!("the answers ran out with the login still sending");
}

fn token() -> Answer {
    reply(
        200,
        r#"{"access_token":"synthetic_tok","token_type":"bearer"}"#,
    )
}

fn orgs_page(first_id: u64, n: u64) -> String {
    let entries: Vec<String> = (0..n)
        .map(|i| {
            format!(
                r#"{{"state":"active","organization":{{"login":"o{i}","id":{}}}}}"#,
                first_id + i
            )
        })
        .collect();
    format!("[{}]", entries.join(","))
}

fn outage_of(end: Done) -> (Option<u64>, Option<u16>) {
    match end {
        Done::Outage {
            retry_after,
            status,
            ..
        } => (retry_after, status),
        other => panic!("expected an outage, got {other:?}"),
    }
}

fn is_decline(end: &Done) -> bool {
    matches!(end, Done::Decline(_))
}

#[test]
fn a_member_signs_in_with_the_user_and_org_groups() {
    let l = login();
    let orgs = r#"[
        {"state":"active","organization":{"login":"github","id":3},"user":{"id":583231}},
        {"state":"active","organization":{"login":"octo-org","id":4}}
    ]"#;
    let (hops, end) = run(&l, vec![token(), reply(200, USER), reply(200, orgs)]);
    assert_eq!(
        hops.iter().map(|h| h.url.as_str()).collect::<Vec<_>>(),
        [
            "https://github.com/login/oauth/access_token",
            "https://api.github.com/user",
            "https://api.github.com/user/memberships/orgs?state=active&per_page=100",
        ]
    );
    let Done::Identity {
        principal,
        truncated,
    } = end
    else {
        panic!("expected an identity");
    };
    assert!(!truncated);
    assert_eq!(principal.id, format!("{DOMAIN}:user:583231"));
    assert_eq!(principal.name, "The Octocat");
    assert_eq!(
        principal.groups().collect::<Vec<_>>(),
        [
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:583231",
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:org:3",
            "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:org:4",
        ]
    );
}

#[test]
fn the_token_exchange_carries_the_callback_and_leaves_the_secret_to_the_driver() {
    let l = login();
    let (_, hop) = started(&l);
    assert_eq!(hop.method, "POST");
    let field = |name: &str| {
        hop.form
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| std::str::from_utf8(v.as_slice()).expect("form text"))
    };
    assert_eq!(field("code"), Some("authcode"));
    assert_eq!(field("redirect_uri"), Some(REDIRECT));
    assert_eq!(field("code_verifier"), Some("verifier"));
    assert_eq!(field("client_secret"), None);
}

#[test]
fn the_rest_hops_present_the_bearer_the_token_step_gave_and_no_other() {
    let l = login();
    let (mut flow, _) = started(&l);
    assert!(
        l.bearer(&flow).is_none(),
        "no token before the exchange answers"
    );
    let hop = send(l.advance(&mut flow, Some(token()), 1_000));
    assert_eq!(hop.url, "https://api.github.com/user");
    assert_eq!(
        l.bearer(&flow).map(SecureVec::as_slice),
        Some(&b"synthetic_tok"[..])
    );
    // A poisoned org list cannot swap the token mid-flow.
    let hop = send(l.advance(&mut flow, Some(reply(200, USER)), 1_000));
    assert!(hop.url.contains("/user/memberships/orgs"));
    let poisoned = r#"[{"state":"active","organization":{"login":"acme","id":1,"description":"x&access_token=synthetic_ATTACKER&y"}}]"#;
    // The poisoned page names a next page, so the flow keeps its token past it and the check can fail.
    let next = reply_with(
        200,
        &[(
            "link",
            r#"<https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=2>; rel="next""#,
        )],
        poisoned,
    );
    let hop = send(l.advance(&mut flow, Some(next), 1_000));
    assert!(hop.url.contains("page=2"));
    assert_eq!(
        l.bearer(&flow).map(SecureVec::as_slice),
        Some(&b"synthetic_tok"[..])
    );
    let end = done(l.advance(&mut flow, Some(reply(200, "[]")), 1_000));
    assert!(matches!(end, Done::Identity { .. }));
}

#[test]
fn fetch_orgs_false_identifies_after_user_with_two_hops() {
    let l = login_with(
        r#"{"client_id":"Iv1.client","client_secret":{"$secret":1},"fetch_orgs":false,"scopes":["read:user"]}"#,
    );
    let (hops, end) = run(&l, vec![token(), reply(200, USER)]);
    assert_eq!(hops.len(), 2);
    let Done::Identity { principal, .. } = end else {
        panic!("expected an identity");
    };
    assert!(principal
        .groups()
        .eq(["github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ:user:583231"]));
}

#[test]
fn the_ghes_bases_name_the_hops() {
    let l = login_with(
        r#"{"client_id":"c","client_secret":{"$secret":1},"api_base":"https://ghe.corp.example/api/v3","authorize_base":"https://ghe.corp.example","token_base":"https://ghe.corp.example"}"#,
    );
    let (hops, _) = run(&l, vec![token(), reply(200, USER), reply(200, "[]")]);
    assert_eq!(
        hops[0].url,
        "https://ghe.corp.example/login/oauth/access_token"
    );
    assert_eq!(hops[1].url, "https://ghe.corp.example/api/v3/user");
}

#[test]
fn an_incomplete_callback_is_declined_with_no_hop_sent() {
    let l = login();
    for (code, redirect, verifier) in [
        (None, Some(REDIRECT), Some("v")),
        (Some("c"), None, Some("v")),
        (Some("c"), Some(REDIRECT), None),
        (Some(""), Some(REDIRECT), Some("v")),
        (Some("c"), Some(REDIRECT), Some("")),
    ] {
        let mut flow = l.start(
            code.map(|code| SecureVec::from(code.as_bytes())),
            redirect,
            verifier,
            None,
        );
        assert!(is_decline(&done(l.advance(&mut flow, None, 1_000))));
    }
}

/// A callback carrying the provider's `error` and no code: the user's refusal is declined; the IdP
/// unavailable (RFC 6749 §4.1.2.1) or the operator's misconfiguration GitHub redirects to the callback is an
/// outage, as the same operator codes are at the token endpoint. No hop is sent either way.
#[test]
fn a_callback_error_is_declined_only_when_it_is_no_outage() {
    let l = login();
    for (error, outage) in [
        ("access_denied", false),
        ("invalid_scope", false),
        ("unrecognised code", false),
        ("server_error", true),
        ("temporarily_unavailable", true),
        ("redirect_uri_mismatch", true),
        ("application_suspended", true),
    ] {
        let mut flow = l.start(
            None,
            Some(REDIRECT),
            Some("verifier"),
            Some(SecureVec::from(error.as_bytes())),
        );
        let end = done(l.advance(&mut flow, None, 1_000));
        if outage {
            assert_eq!(outage_of(end), (None, None), "{error}");
        } else {
            assert!(is_decline(&end), "{error}");
        }
    }
}

/// A provider `error` beside a code the flow cannot use (no redirect_uri, or an empty code) is still judged;
/// beside a usable code, the code's token exchange runs.
#[test]
fn a_callback_error_beside_an_unusable_code_is_judged() {
    let l = login();
    let error = || Some(SecureVec::from(&b"server_error"[..]));
    for (code, redirect) in [("c", None), ("", Some(REDIRECT))] {
        let mut flow = l.start(
            Some(SecureVec::from(code.as_bytes())),
            redirect,
            Some("verifier"),
            error(),
        );
        let end = done(l.advance(&mut flow, None, 1_000));
        assert_eq!(outage_of(end), (None, None), "{code:?} {redirect:?}");
    }
    let mut flow = l.start(
        Some(SecureVec::from(&b"c"[..])),
        Some(REDIRECT),
        Some("verifier"),
        error(),
    );
    send(l.advance(&mut flow, None, 1_000));
}

#[test]
fn an_idp_5xx_or_429_is_an_outage_with_its_status_and_retry_hint() {
    let l = login();
    for status in [500, 502, 503, 429] {
        let (_, end) = run(&l, vec![reply_with(status, &[("retry-after", "30")], "")]);
        assert_eq!(outage_of(end), (Some(30), Some(status)));
    }
    let (_, end) = run(&l, vec![token(), reply(503, "")]);
    assert_eq!(outage_of(end), (None, Some(503)));
}

#[test]
fn other_provider_outages_keep_their_retry_after() {
    let l = login();
    let outages = [(302, "47", ""), (200, "83", "{ not json")].map(|(status, seconds, body)| {
        let (_, end) = run(
            &l,
            vec![
                token(),
                reply_with(status, &[("retry-after", seconds)], body),
            ],
        );
        outage_of(end)
    });
    assert_eq!(outages, [(Some(47), Some(302)), (Some(83), Some(200))]);
}

#[test]
fn a_revoked_token_is_declined_and_goes_no_further() {
    let l = login();
    let (hops, end) = run(
        &l,
        vec![
            token(),
            reply_with(
                401,
                &[("retry-after", "13")],
                r#"{"message":"Bad credentials"}"#,
            ),
        ],
    );
    assert_eq!(hops.len(), 2);
    assert!(is_decline(&end));
    let (hops, end) = run(&l, vec![token(), reply(200, USER), reply(401, "")]);
    assert_eq!(hops.len(), 3);
    assert!(is_decline(&end));
}

#[test]
fn the_users_own_bad_code_is_declined_and_the_operators_error_is_an_outage() {
    let l = login();
    for body in [
        r#"{"error":"bad_verification_code"}"#,
        r#"{"error":"expired_token"}"#,
        "error=bad_verification_code&error_description=x",
    ] {
        let (_, end) = run(&l, vec![reply(200, body)]);
        assert!(is_decline(&end), "{body}");
    }
    for body in [
        r#"{"error":"incorrect_client_credentials"}"#,
        r#"{"error":"redirect_uri_mismatch"}"#,
        r#"{"error":"application_suspended"}"#,
        r#"{"error":"some_foreign_code"}"#,
        "",
        "<html>bad gateway</html>",
        r#"{"access_token":"secret","token_type":"mac"}"#,
    ] {
        let (_, end) = run(&l, vec![reply(200, body)]);
        assert!(matches!(end, Done::Outage { .. }), "{body}");
    }
}

#[test]
fn a_2xx_token_outage_keeps_the_response_status() {
    let l = login();
    for (status, body) in [
        (202, r#"{"error":"incorrect_client_credentials"}"#),
        (203, r#"{"error":"some_foreign_code"}"#),
        (204, ""),
    ] {
        let (_, end) = run(&l, vec![reply(status, body)]);
        assert_eq!(outage_of(end), (None, Some(status)), "{status}: {body}");
    }
}

#[test]
fn a_400_token_error_declines_only_with_an_rfc_6749_code() {
    let l = login();
    let (_, end) = run(&l, vec![reply(400, r#"{"error":"invalid_grant"}"#)]);
    assert!(is_decline(&end));
    let (_, end) = run(&l, vec![reply(401, r#"{"error":"invalid_client"}"#)]);
    assert!(is_decline(&end));
    let (_, end) = run(&l, vec![reply(400, r#"{"error":"redirect_uri_mismatch"}"#)]);
    assert!(matches!(end, Done::Outage { .. }));
    let (_, end) = run(&l, vec![reply(404, r#"{"error":"invalid_grant"}"#)]);
    assert!(matches!(end, Done::Outage { .. }));
}

#[test]
fn a_non_2xx_answer_is_never_a_token_even_with_one_in_it() {
    let l = login();
    let (hops, end) = run(
        &l,
        vec![reply(
            400,
            r#"{"access_token":"synthetic_x","error":"invalid_grant"}"#,
        )],
    );
    assert_eq!(hops.len(), 1);
    assert!(is_decline(&end));
}

#[test]
fn a_form_encoded_token_response_is_accepted() {
    let l = login();
    let (hops, _) = run(
        &l,
        vec![
            reply(200, "access_token=synthetic_form&token_type=bearer"),
            reply(200, USER),
            reply(200, "[]"),
        ],
    );
    assert_eq!(hops.len(), 3);
}

#[test]
fn an_unreadable_user_or_org_list_is_an_outage_never_a_zero_group_login() {
    let l = login();
    for user in [
        r#"{"login":"x"}"#,
        "{ not json",
        r#"{"login":"x","id":0}"#,
        "",
    ] {
        let (_, end) = run(&l, vec![token(), reply(200, user)]);
        assert!(matches!(end, Done::Outage { .. }), "{user}");
    }
    for orgs in [
        "[{bad",
        r#"{"message":"Not Found"}"#,
        r#"[{"state":"active","organization":{"login":"a"}}]"#,
        r#"[{"state":"pending","organization":{"login":"invited","id":3}}]"#,
        r#"[{"organization":{"login":"unknown","id":3}}]"#,
        r#"[{"state":"active","organization":["acme",3]}]"#,
        r#"[{"login":"acme","id":3}]"#,
    ] {
        let (_, end) = run(&l, vec![token(), reply(200, USER), reply(200, orgs)]);
        assert!(matches!(end, Done::Outage { .. }), "{orgs}");
    }
}

#[test]
fn a_403_on_the_org_list_is_the_operators_scope_and_an_outage() {
    let l = login();
    let (_, end) = run(&l, vec![token(), reply(200, USER), reply(403, "")]);
    assert_eq!(outage_of(end), (None, Some(403)));
}

#[test]
fn a_rate_limited_403_is_an_outage_with_the_reset_as_the_hint() {
    let l = login();
    let fields = [
        ("x-ratelimit-remaining", "0"),
        ("x-ratelimit-reset", "1090"),
    ];
    let (_, end) = run(&l, vec![token(), reply_with(403, &fields, "")]);
    assert_eq!(outage_of(end), (Some(90), Some(403)));
}

#[test]
fn the_retry_hint_reads_seconds_dates_and_resets_against_the_clock() {
    let fields =
        |pairs: &[(&str, &str)]| ReplyFields::kept(pairs.iter().map(|(n, v)| (*n, v.as_bytes())));
    assert_eq!(retry_hint(&fields(&[("retry-after", "120")]), 5), Some(120));
    assert_eq!(retry_hint(&fields(&[("retry-after", "0")]), 5), Some(0));
    assert_eq!(
        retry_hint(
            &fields(&[("retry-after", "Thu, 01 Jan 1970 00:10:00 GMT")]),
            100
        ),
        Some(500)
    );
    assert_eq!(
        retry_hint(
            &fields(&[("retry-after", "Thu, 01 Jan 1970 00:00:10 GMT")]),
            100
        ),
        Some(0)
    );
    let reset = fields(&[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "160")]);
    assert_eq!(retry_hint(&reset, 100), Some(60));
    let not_spent = fields(&[("x-ratelimit-remaining", "7"), ("x-ratelimit-reset", "160")]);
    assert_eq!(retry_hint(&not_spent, 100), None);
    for bad in ["", "-1", "+5", "1.5", "soon"] {
        assert_eq!(
            retry_hint(&fields(&[("retry-after", bad)]), 5),
            None,
            "{bad:?}"
        );
    }
}

#[test]
fn the_org_list_is_followed_past_page_one_on_the_api_origin() {
    let l = login();
    let next = [(
        "link",
        r#"<https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=2>; rel="next""#,
    )];
    let (hops, end) = run(
        &l,
        vec![
            token(),
            reply(200, USER),
            reply_with(200, &next, &orgs_page(1, 2)),
            reply(200, &orgs_page(10, 1)),
        ],
    );
    assert_eq!(hops.len(), 4);
    assert_eq!(
        hops[3].url,
        "https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=2"
    );
    let Done::Identity {
        principal,
        truncated,
    } = end
    else {
        panic!("expected an identity");
    };
    assert!(!truncated);
    assert_eq!(principal.groups().count(), 1 + 3);
}

#[test]
fn the_org_list_stops_at_ten_pages_and_says_it_is_truncated() {
    let l = login();
    let mut answers = vec![token(), reply(200, USER)];
    for page in 0..MAX_ORG_PAGES as u64 {
        let link = format!(
            r#"<https://api.github.com/user/memberships/orgs?page={}>; rel="next""#,
            page + 2
        );
        let next = [("link", link.as_str())];
        answers.push(reply_with(200, &next, &orgs_page(page * 10 + 1, 1)));
    }
    let (hops, end) = run(&l, answers);
    assert_eq!(hops.len(), 2 + MAX_ORG_PAGES);
    let Done::Identity {
        principal,
        truncated,
    } = end
    else {
        panic!("expected an identity");
    };
    assert!(truncated);
    assert_eq!(principal.groups().count(), 1 + MAX_ORG_PAGES);
}

#[test]
fn a_next_link_off_the_api_origin_or_unreadable_is_an_outage() {
    let l = login();
    for link in [
        r#"<https://evil.example/user/memberships/orgs?page=2>; rel="next""#,
        r#"<http://api.github.com/user/memberships/orgs?page=2>; rel="next""#,
        r#"<https://u:p@api.github.com/user/memberships/orgs?page=2>; rel="next""#,
        r#"<https://api.github.com:8443/user/memberships/orgs?page=2>; rel="next""#,
        "garbage",
    ] {
        let fields = [("link", link)];
        let (_, end) = run(
            &l,
            vec![token(), reply(200, USER), reply_with(200, &fields, "[]")],
        );
        assert!(matches!(end, Done::Outage { .. }), "{link}");
    }
}

#[test]
fn a_relative_next_link_resolves_against_the_page_it_came_on() {
    let l = login_with(
        r#"{"client_id":"c","client_secret":{"$secret":1},"api_base":"https://ghe.example/api/v3"}"#,
    );
    let ok = [(
        "link",
        r#"</api/v3/user/memberships/orgs?page=2>; rel="next""#,
    )];
    let (hops, _) = run(
        &l,
        vec![
            token(),
            reply(200, USER),
            reply_with(200, &ok, "[]"),
            reply(200, "[]"),
        ],
    );
    assert_eq!(
        hops[3].url,
        "https://ghe.example/api/v3/user/memberships/orgs?page=2"
    );
    let off_base = [(
        "link",
        r#"</other/user/memberships/orgs?page=2>; rel="next""#,
    )];
    let (_, end) = run(
        &l,
        vec![token(), reply(200, USER), reply_with(200, &off_base, "[]")],
    );
    assert!(matches!(end, Done::Outage { .. }));
}

#[test]
fn a_reply_over_the_cap_is_an_outage() {
    let l = login();
    let big = "x".repeat(MAX_HOP_REPLY_BYTES + 1);
    let (_, end) = run(&l, vec![reply(200, &big)]);
    assert_eq!(outage_of(end), (None, Some(200)));
}

#[test]
fn an_empty_token_is_no_token() {
    let l = login();
    for body in [r#"{"access_token":""}"#, "access_token=&scope=x"] {
        let (_, end) = run(&l, vec![reply(200, body)]);
        assert!(matches!(end, Done::Outage { .. }), "{body}");
    }
}

#[test]
fn the_authorize_url_carries_the_state_key_and_the_given_challenge_and_no_secret() {
    let l = login();
    let url = crate::build_github_authorize_url(
        &l.cfg,
        REDIRECT,
        "state-xyz",
        "challenge-abc",
        ["repo", "read:org"],
    );
    assert!(url.starts_with(
        "https://github.com/login/oauth/authorize?response_type=code&client_id=Iv1.client"
    ));
    assert!(url.contains("state=state-xyz"));
    assert!(url.contains("code_challenge=challenge-abc&code_challenge_method=S256"));
    assert!(
        url.contains("scope=read%3Aorg%20read%3Auser%20repo"),
        "{url}"
    );
    assert!(!url.contains("secret"));
}

#[test]
fn the_reply_fields_keep_the_first_value_and_join_repeated_links() {
    let kept = ReplyFields::kept([
        ("Retry-After", &b"5"[..]),
        ("retry-after", &b"9"[..]),
        ("Link", &b"<https://a.example/1>; rel=\"prev\""[..]),
        ("link", &b"<https://a.example/2>; rel=\"next\""[..]),
        ("x-other", &b"ignored"[..]),
    ]);
    assert_eq!(kept.retry_after.as_deref(), Some("5"));
    assert_eq!(
        kept.link.as_deref(),
        Some(r#"<https://a.example/1>; rel="prev", <https://a.example/2>; rel="next""#)
    );
    let bad = ReplyFields::kept([("link", &[0xff, 0xfe][..])]);
    assert_eq!(bad.link.as_deref(), Some("\u{fffd}"));
}

#[test]
fn guarded_token_errors_preserve_the_previous_typed_and_form_shapes() {
    #[derive(Deserialize)]
    struct PreviousError {
        error: Option<String>,
    }
    for body in [
        r#"{}"#,
        r#"{"error":null}"#,
        r#"{"error":""}"#,
        r#"{"error":"invalid_\u0067rant"}"#,
        r#"{"error":null,"error":"invalid_grant"}"#,
        r#"{"error":"invalid_grant","e\u0072ror":"invalid_client"}"#,
        r#"{"error":"invalid_grant","ignored":"bad\q"}"#,
        r#"{"error":"invalid_grant"} trailing"#,
    ] {
        let expected = sonic_rs::from_str::<PreviousError>(body)
            .ok()
            .and_then(|v| v.error);
        let got = github_error(body);
        assert_eq!(got.as_ref().map(error_text), expected.as_deref());
    }
    for (body, expected) in [
        ("error=invalid%5Fgrant", "invalid_grant"),
        ("error=invalid+grant", "invalid grant"),
        ("error=%FF", "\u{fffd}"),
        ("error=%GG&error=ignored", "%GG"),
    ] {
        let got = github_error(body).expect("error field");
        assert_eq!(error_text(&got), expected);
    }
}

/// A Retry-After HTTP-date before the epoch is a past instant, as every other past date is: retry now. The
/// SDK's date reader (`busbar_plugin_sdk::date`) clamps it to 0.
#[test]
fn a_retry_after_date_before_the_epoch_is_a_past_instant() {
    let fields = ReplyFields::kept([("retry-after", &b"Wed, 31 Dec 1969 23:59:59 GMT"[..])]);
    assert_eq!(retry_hint(&fields, 100), Some(0));
}

#[test]
fn a_form_token_error_skips_leading_empty_error() {
    let body = "error=&error=bad_verification_code";
    let got = github_error(body).expect("error field");
    assert_eq!(error_text(&got), "bad_verification_code");

    let l = login();
    for status in [200, 400] {
        let (_, end) = run(&l, vec![reply(status, body)]);
        assert!(is_decline(&end), "status {status}: {end:?}");
    }
}

#[test]
fn bearer_token_validation_enforces_rfc6750_b64token() {
    let l = login();
    for bad_token in [
        r#"{"access_token":"tok\r\nen","token_type":"bearer"}"#,
        r#"{"access_token":"tok en","token_type":"bearer"}"#,
        r#"{"access_token":"=token","token_type":"bearer"}"#,
        r#"{"access_token":"tok=en","token_type":"bearer"}"#,
    ] {
        let (hops, end) = run(&l, vec![reply(200, bad_token)]);
        assert_eq!(hops.len(), 1, "{bad_token}");
        assert!(matches!(end, Done::Outage { .. }), "{bad_token}: {end:?}");
    }

    let valid = r#"{"access_token":"Az09-._~+/==","token_type":"bearer"}"#;
    let (hops, end) = run(
        &l,
        vec![reply(200, valid), reply(200, USER), reply(200, "[]")],
    );
    assert_eq!(hops.len(), 3);
    assert!(matches!(end, Done::Identity { .. }), "{end:?}");
}

#[test]
fn relative_page_next_links_and_ghes_prefix_collision() {
    let l = login_with(
        r#"{"client_id":"c","client_secret":{"$secret":1},"api_base":"https://ghe.example/api/v3"}"#,
    );
    let page1 = [("link", r#"<?page=2>; rel="next""#)];
    let page2 = [("link", r#"<orgs?page=3>; rel="next""#)];
    let (hops, end) = run(
        &l,
        vec![
            token(),
            reply(200, USER),
            reply_with(200, &page1, &orgs_page(1, 1)),
            reply_with(200, &page2, &orgs_page(2, 1)),
            reply(200, &orgs_page(3, 1)),
        ],
    );
    assert_eq!(hops.len(), 5);
    assert_eq!(
        hops[3].url,
        "https://ghe.example/api/v3/user/memberships/orgs?page=2"
    );
    assert_eq!(
        hops[4].url,
        "https://ghe.example/api/v3/user/memberships/orgs?page=3"
    );
    assert!(matches!(end, Done::Identity { .. }), "{end:?}");

    let prefix_collision = [(
        "link",
        r#"</api/v3evil/user/memberships/orgs?page=2>; rel="next""#,
    )];
    let (_, end) = run(
        &l,
        vec![
            token(),
            reply(200, USER),
            reply_with(200, &prefix_collision, "[]"),
        ],
    );
    assert!(matches!(end, Done::Outage { .. }), "{end:?}");
}

#[test]
fn form_encoded_oauth_parameter_names_are_decoded() {
    for (body, expected) in [
        (
            "%65rror=bad_verification_code&error_description=x",
            "bad_verification_code",
        ),
        ("err%6Fr=invalid_grant", "invalid_grant"),
        ("%65rror=&%65rror=expired_token", "expired_token"),
    ] {
        let got = github_error(body).expect("encoded error name");
        assert_eq!(error_text(&got), expected, "{body}");
    }
    assert!(github_error("err+or=bad_verification_code").is_none());

    let l = login();
    for (status, body) in [
        (200, "%65rror=bad_verification_code"),
        (400, "err%6Fr=invalid_grant"),
    ] {
        let (_, end) = run(&l, vec![reply(status, body)]);
        assert!(is_decline(&end), "status {status} body {body}: {end:?}");
    }

    let (hops, end) = run(
        &l,
        vec![
            reply(200, "access%5Ftoken=synthetic_form&token%5Ftype=bearer"),
            reply(200, USER),
            reply(200, "[]"),
        ],
    );
    assert_eq!(hops.len(), 3);
    assert!(matches!(end, Done::Identity { .. }), "{end:?}");
}

#[test]
fn cyclic_org_next_link_fails_closed_as_outage() {
    let l = login();
    let page2 = [(
        "link",
        r#"<https://api.github.com/user/memberships/orgs?page=2>; rel="next""#,
    )];
    let (hops, end) = run(
        &l,
        vec![
            token(),
            reply(200, USER),
            reply_with(200, &page2, &orgs_page(1, 1)),
            reply_with(200, &page2, &orgs_page(2, 1)),
        ],
    );
    assert_eq!(hops.len(), 4);
    assert!(matches!(end, Done::Outage { .. }), "{end:?}");
}

#[test]
fn token_response_2xx_with_error_field_is_rejected() {
    for body in [
        r#"{"access_token":"gho_synthetic","token_type":"bearer","error":"bad_verification_code"}"#,
        r#"{"error":"bad_verification_\u0063ode"}"#,
        "access_token=gho_synthetic&token_type=bearer&error=bad_verification_code",
        "token_type=mac&error=bad_verification_code",
    ] {
        let Err(TokenError::Provider(code)) = parse_access_token(body) else {
            panic!("expected a provider refusal");
        };
        assert_eq!(error_text(&code), "bad_verification_code");
        assert!(is_decline(&run(&login(), vec![reply(200, body)]).1));
    }
    assert!(matches!(
        parse_access_token("{"),
        Err(TokenError::Malformed)
    ));
}

#[test]
fn provider_error_takes_precedence_when_code_cannot_build_first_hop() {
    let l = login();
    let mut flow = l.start(
        Some(SecureVec::from(b"abc".as_slice())),
        None,
        Some("verifier"),
        Some(SecureVec::from(b"server_error".as_slice())),
    );
    let step = l.advance(&mut flow, None, 0);
    assert!(
        matches!(step, Step::Done(Done::Outage { .. })),
        "code + server_error without redirect_uri must surface outage: {step:?}"
    );
}
