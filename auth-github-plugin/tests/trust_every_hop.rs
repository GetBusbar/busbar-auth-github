// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's trust handle (`ca_cert_pem`) rides every FETCH hop of a sign-in: the token exchange, `/user`, and
//! each `/user/memberships/orgs` page. Core reads the handle out of each NEED record, so a hop that dropped it would silently
//! fall back to the default roots (the GHES operator's private CA would stop being the only trust anchor). The
//! NEED records core receives are captured and their `trust` field read byte for byte.

mod golden;

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::need::op;
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{need_res, AuthCall};

const CALLBACK: &str = "https://app.example/auth/callback";
const GHES: &[u8] = br#"{"client_id":"cid","client_secret":{"$secret":1},"api_base":"https://ghe.example/api/v3","authorize_base":"https://ghe.example","token_base":"https://ghe.example","ca_cert_pem":{"$trust":2}}"#;
const BARE: &[u8] = br#"{"client_id":"cid","client_secret":{"$secret":1}}"#;
const TOKEN: &str = r#"{"access_token":"test-access-0001","token_type":"bearer"}"#;
const USER: &str = r#"{"id":42,"login":"octocat","name":"The Octocat"}"#;
const ORGS: &str = r#"[{"state":"active","organization":{"id":7,"login":"acme"}}]"#;
const PAGE2: &str = r#"[{"state":"active","organization":{"id":9,"login":"beta"}}]"#;
const GHES_NEXT: &str = r#"<https://ghe.example/api/v3/user/memberships/orgs?page=2>; rel="next""#;
const BARE_NEXT: &str = r#"<https://api.github.com/user/memberships/orgs?page=2>; rel="next""#;
/// `NeedRec`: op u32, flags u32, a u64, b u64, secret u32, trust u32, lens [u32; 4], after the 8-byte record head.
const HEAD: usize = 8;
const TRUST_AT: usize = HEAD + 28;

fn complete() -> AuthCall {
    let state = [&[1u8, 43][..], &[b'x'; 43][..]].concat();
    let mut r = Reply::new();
    r.put_text(atag::L_REDIRECT_URI, CALLBACK)
        .expect("a record");
    r.put_text(atag::L_STATE_KEY, "state-key-1")
        .expect("a record");
    r.put_text(atag::L_CALLBACK_QUERY, "code=abc123&state=state-key-1")
        .expect("a record");
    r.put(atag::L_STATE, &state).expect("a record");
    AuthCall::Login(aw::LOGIN_COMPLETE, r.as_bytes().to_vec())
}

/// Every FETCH NEED the sign-in sends, as the trust handle it carried; the fake GitHub answers `answers` in order.
fn fetch_trusts(settings: &[u8], answers: Vec<Vec<u8>>) -> Vec<u32> {
    let mut answers = answers.into_iter();
    let mut trusts = Vec::new();
    let mut script = |need: &[u8]| {
        let word = |at: usize| {
            need.get(at..at + 4)
                .map(|b| u32::from_ne_bytes(b.try_into().expect("four bytes")))
        };
        if word(HEAD) == Some(op::FETCH) {
            trusts.push(word(TRUST_AT).expect("a NEED record carries its trust handle"));
        }
        answers.next().unwrap_or_default()
    };
    let _ = golden::auth(
        &busbar_auth_github::PLUGIN,
        settings,
        &[complete()],
        &mut script,
    );
    trusts
}

/// Token, `/user`, an org page whose `Link` names `next` (on the settings' API origin), then a last org page.
fn answers(next: &str) -> Vec<Vec<u8>> {
    let ok = |body: &str, headers: &[(&str, &[u8])]| {
        need_res(op::FETCH, 0, 200, body.as_bytes(), headers)
    };
    vec![
        need_res(op::SECRET, 0, 0, b"shh", &[]),
        ok(TOKEN, &[]),
        ok(USER, &[]),
        ok(ORGS, &[("link", next.as_bytes())]),
        ok(PAGE2, &[]),
    ]
}

#[test]
fn the_trust_handle_rides_every_fetch_hop_of_a_sign_in() {
    let trusts = fetch_trusts(GHES, answers(GHES_NEXT));
    assert_eq!(
        trusts,
        vec![2, 2, 2, 2],
        "token, /user, org page 1 and org page 2 all carry the configured handle"
    );
}

#[test]
fn without_a_trust_handle_no_hop_names_one() {
    let trusts = fetch_trusts(BARE, answers(BARE_NEXT));
    assert_eq!(
        trusts,
        vec![0, 0, 0, 0],
        "token, /user, org page 1 and org page 2 all carry no trust handle"
    );
}
