// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every login step with its FETCH and SECRET NEEDs: BEGIN, COMPLETE, each refusal,
//! decline and outage) is based on CI job 284367 at d4becc4df66a519e6c8011a157efaf618cf55ce3,
//! updated for required client secrets and active organization memberships. A changed byte fails here
//! with the transcript. The recorder's host draws 0x5a for every random byte, so PKCE and STATE are fixed.

mod golden;

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{need_res, AuthCall};

const CALLBACK: &str = "https://app.example/auth/callback";

/// The STATE BEGIN answers under the recorder's host: version 1, 43, the base64url of 32 bytes of 0x5a.
fn state() -> Vec<u8> {
    [&[1, 43][..], b64url_encode(&[0x5a; 32]).as_bytes()].concat()
}

fn begin(scope: Option<&str>, connect: bool, redirect: bool) -> AuthCall {
    let mut r = Reply::new();
    if redirect {
        r.put_text(atag::L_REDIRECT_URI, CALLBACK)
            .expect("a record");
    }
    r.put_text(atag::L_STATE_KEY, "state-key-1")
        .expect("a record");
    if let Some(scope) = scope {
        r.put_text(atag::L_SCOPE, scope).expect("a record");
    }
    if connect {
        r.put_text(atag::L_CONNECT, "upstream").expect("a record");
    }
    AuthCall::Login(aw::LOGIN_BEGIN, r.as_bytes().to_vec())
}

fn complete(query: Option<&str>, state: Option<&[u8]>) -> AuthCall {
    let mut r = Reply::new();
    r.put_text(atag::L_REDIRECT_URI, CALLBACK)
        .expect("a record");
    r.put_text(atag::L_STATE_KEY, "state-key-1")
        .expect("a record");
    if let Some(query) = query {
        r.put_text(atag::L_CALLBACK_QUERY, query).expect("a record");
    }
    if let Some(state) = state {
        r.put(atag::L_STATE, state).expect("a record");
    }
    AuthCall::Login(aw::LOGIN_COMPLETE, r.as_bytes().to_vec())
}

fn fetch(status: u64, body: &str, headers: &[(&str, &[u8])]) -> Vec<u8> {
    need_res(op::FETCH, 0, status, body.as_bytes(), headers)
}

fn secret(value: &str) -> Vec<u8> {
    need_res(op::SECRET, 0, 0, value.as_bytes(), &[])
}

/// A NEED answerer that replays `script`, one answer per NEED step.
fn script(answers: Vec<Vec<u8>>) -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut answers = answers.into_iter();
    move |_| answers.next().unwrap_or_default()
}

// The provider's access token is an opaque placeholder, not a credential shape (the plugin forwards it verbatim).
const TOKEN: &str =
    r#"{"access_token":"test-access-0001","token_type":"bearer","scope":"read:org"}"#;
const USER: &str = r#"{"id":42,"login":"octocat","name":"The Octocat"}"#;
const ORGS: &str = r#"[{"state":"active","organization":{"id":7,"login":"acme"}},{"state":"active","organization":{"id":9,"login":"beta"}}]"#;

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_auth_github::PLUGIN;
    const SECRET_CFG: &[u8] =
        br#"{"client_id":"cid","client_secret":{"$secret":1},"scopes":["read:user","read:org"]}"#;
    const DEFAULT_CFG: &[u8] = br#"{"client_id":"cid","client_secret":{"$secret":1}}"#;
    const NO_ORGS: &[u8] =
        br#"{"client_id":"cid","fetch_orgs":false,"client_secret":{"$secret":1}}"#;
    const GHES: &[u8] = br#"{"client_id":"cid","client_secret":{"$secret":1},"api_base":"https://ghe.example/api/v3","authorize_base":"https://ghe.example","token_base":"https://ghe.example","ca_cert_pem":{"$trust":2}}"#;
    let state = state();
    let ok = Some("code=abc123&state=state-key-1");
    let link = "<https://api.github.com/user/memberships/orgs?page=2>; rel=\"next\"".to_string();
    let mut wire = golden::auth(
        plugin,
        SECRET_CFG,
        &[
            begin(None, false, true),
            begin(Some("read:org user:email"), false, true),
            begin(None, true, true),
            begin(None, false, false),
            AuthCall::Login(aw::LOGIN_CREDENTIAL, Vec::new()),
            AuthCall::Login(9, Vec::new()),
            complete(ok, None),
            complete(ok, Some(&[1, 43, b'x'])),
            complete(None, Some(&state)),
            complete(Some("error=access_denied"), Some(&state)),
            complete(Some("error=access_denied&code=a"), Some(&state)),
        ],
        // 1.5.5 core dispatches any callback carrying a code, even with an error beside it.
        // Current adapter preserves that precedence; the token endpoint still judges the code.
        script(vec![
            secret("shh"),
            fetch(400, r#"{"error":"invalid_grant"}"#, &[]),
        ]),
    );
    // The full login: client secret, token, user, orgs.
    wire += &golden::auth(
        plugin,
        SECRET_CFG,
        &[complete(ok, Some(&state))],
        script(vec![
            secret("shh"),
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
            fetch(200, ORGS, &[]),
        ]),
    );
    // A second org page.
    wire += &golden::auth(
        plugin,
        DEFAULT_CFG,
        &[complete(ok, Some(&state))],
        script(vec![
            secret("shh"),
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
            fetch(200, ORGS, &[("link", link.as_bytes())]),
            fetch(
                200,
                r#"[{"state":"active","organization":{"id":11,"login":"gamma"}}]"#,
                &[],
            ),
        ]),
    );
    wire += &golden::auth(
        plugin,
        NO_ORGS,
        &[complete(ok, Some(&state))],
        script(vec![
            secret("shh"),
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
        ]),
    );
    wire += &golden::auth(
        plugin,
        GHES,
        &[begin(None, false, true), complete(ok, Some(&state))],
        script(vec![
            secret("shh"),
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
            fetch(200, ORGS, &[]),
        ]),
    );
    // Declines and outages at each hop.
    for mut answers in [
        vec![fetch(401, r#"{"error":"bad_verification_code"}"#, &[])],
        vec![fetch(200, r#"{"error":"bad_verification_code"}"#, &[])],
        vec![fetch(503, "down", &[("retry-after", b"30")])],
        vec![fetch(403, "limited", &[("retry-after", b"120")])],
        vec![fetch(200, TOKEN, &[]), fetch(200, "{}", &[])],
        vec![fetch(200, TOKEN, &[]), fetch(404, "", &[])],
        vec![
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
            fetch(200, "nope", &[]),
        ],
        vec![
            fetch(200, TOKEN, &[]),
            fetch(200, USER, &[]),
            fetch(200, ORGS, &[("link", b"garbage")]),
        ],
        vec![need_res(op::FETCH, need_status::DENIED, 0, b"", &[])],
        vec![need_res(op::FETCH, need_status::LIMIT, 0, b"", &[])],
    ] {
        answers.insert(0, secret("shh"));
        wire += &golden::auth(
            plugin,
            DEFAULT_CFG,
            &[complete(ok, Some(&state))],
            script(answers),
        );
    }
    wire += &golden::auth(
        plugin,
        SECRET_CFG,
        &[complete(ok, Some(&state))],
        script(vec![need_res(op::SECRET, need_status::DENIED, 0, b"", &[])]),
    );
    wire += &golden::auth(
        plugin,
        SECRET_CFG,
        &[complete(ok, Some(&state))],
        script(vec![need_res(op::SECRET, 0, 0, &[0xff], &[])]),
    );
    for refused in [
        br#"{}"#.as_slice(),
        br#"{"client_id":"cid","client_secret":{"$secret":1},"extra":1}"#,
        br#"{"client_id":"cid","client_secret":{"$secret":1},"api_base":"http://plain.example"}"#,
        br#"{"client_id":"","client_secret":{"$secret":1}}"#,
        br#"[]"#,
    ] {
        wire += &golden::auth(plugin, refused, &[], |_| Vec::new());
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

/// Unpadded base64url.
fn b64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}
