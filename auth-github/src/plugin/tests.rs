// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::types::Status;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::{call_cx, FakeNeeds, LoginAnswer, LoginIn, PortError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// An instance with no client secret: the token hop needs nothing before its FETCH.
const SETTINGS: &[u8] = br#"{"client_id":"client"}"#;
const REDIRECT: &str = "https://client.example/callback";
const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
/// The pair core still sends (`L_CODE_CHALLENGE` at BEGIN, `L_CODE_VERIFIER` at COMPLETE), a genuine S256
/// pair (RFC 7636 Appendix B), so a plugin that used either would pass every check but these.
const CORE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CORE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// SHA-256 (FIPS 180-4): the test's own oracle for S256. The plugin holds no hash (it asks the host's
/// `digest`), so the check that its challenge is S256 of its verifier must not ask that same host. Pinned
/// to FIPS 180-4's "abc" and RFC 7636 Appendix B in `the_sha256_oracle_matches_its_vectors`.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bits = u64::try_from(data.len())
        .expect("a test message length")
        .wrapping_mul(8);
    let mut message = Vec::from(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    for block in message.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (k, wt) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wt);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (word, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *word = word.wrapping_add(add);
        }
    }
    let mut out = [0_u8; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_be_bytes();
    }
    out
}

/// S256 of `verifier` (RFC 7636 §4.2), by the test's own oracle.
fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()))
}

/// The first value of query parameter `name` in `url`.
fn query_value(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.into_owned())
}

/// A STATE in this plugin's [`STATE_V1`] layout around `verifier`.
fn v1_state(verifier: &[u8]) -> Vec<u8> {
    let mut state = vec![
        STATE_V1,
        u8::try_from(verifier.len()).expect("a short verifier"),
    ];
    state.extend_from_slice(verifier);
    state
}

#[test]
fn the_sha256_oracle_matches_its_vectors() {
    let abc = sha256(b"abc");
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(abc, expected);
    assert_eq!(s256(CORE_VERIFIER), CORE_CHALLENGE);
}

/// (a) BEGIN's challenge is the plugin's own, never the `L_CODE_CHALLENGE` core sent, and is S256 of the
/// verifier its STATE keeps; (b) COMPLETE's token exchange sends that STATE verifier even though core also
/// sends a different `L_CODE_VERIFIER`, so the challenge is S256 of the verifier GitHub receives.
#[test]
fn begin_mints_its_own_pkce_pair_and_complete_sends_the_verifier_from_state() {
    let sent: Arc<Mutex<SecureVec>> = Arc::default();
    let mut needs = FakeNeeds::new();
    let gate = {
        let sent = Arc::clone(&sent);
        needs.park_fetch("POST", TOKEN_URL, move |request| {
            sent.lock()
                .expect("the form slot")
                .extend_from_slice(request.body);
        })
    };
    let h = Harness::admit(&PLUGIN, needs).expect("GitHub admission");
    let port = h.open_auth("github", SETTINGS).expect("GitHub open");

    let mut states = Vec::new();
    for _ in 0..2 {
        let begun = h.block_on(port.login(
            call_cx(Duration::from_secs(10)),
            LoginIn::Begin {
                return_to: "/",
                redirect_uri: REDIRECT,
                state_key: "core-state-key",
                nonce: "core-nonce",
                connect: None,
                scope: None,
            },
        ));
        let Ok(LoginAnswer::Redirect { url, state }) = begun else {
            panic!("BEGIN answers a redirect");
        };
        let challenge = query_value(&url, "code_challenge").expect("the URL carries a challenge");
        assert_ne!(
            challenge, CORE_CHALLENGE,
            "the challenge is the plugin's, never core's"
        );
        assert_eq!(
            query_value(&url, "code_challenge_method").as_deref(),
            Some("S256")
        );
        assert_eq!(
            query_value(&url, "state").as_deref(),
            Some("core-state-key")
        );
        let verifier = state_verifier(Some(state.as_slice())).expect("STATE keeps the verifier");
        assert_eq!(verifier.len(), 43, "RFC 7636 §4.1: 32 octets, base64url");
        assert_ne!(verifier, CORE_VERIFIER);
        assert_eq!(
            challenge,
            s256(verifier),
            "the challenge is S256 of the STATE's verifier"
        );
        states.push((challenge, state));
    }
    assert_ne!(
        states[0].1.as_slice(),
        states[1].1.as_slice(),
        "each BEGIN draws a fresh verifier"
    );

    let (challenge, state) = &states[0];
    h.cancel_at_fetch(
        &gate,
        port.login(
            call_cx(Duration::from_secs(10)),
            LoginIn::Complete {
                callback_query: "code=callback-code&state=core-state-key",
                state: state.as_slice(),
                redirect_uri: REDIRECT,
                nonce: "core-nonce",
                connect: None,
            },
        ),
    );
    assert!(gate.entered() && gate.cancelled());
    let form = sent.lock().expect("the form slot");
    let sent_verifier = url::form_urlencoded::parse(form.as_slice())
        .find(|(name, _)| name == "code_verifier")
        .map(|(_, value)| value.into_owned())
        .expect("the token exchange sends a code_verifier");
    assert_eq!(
        Some(sent_verifier.as_str()),
        state_verifier(Some(state.as_slice())).ok(),
        "the verifier sent is the STATE's"
    );
    assert_ne!(
        sent_verifier, CORE_VERIFIER,
        "core's verifier is never sent"
    );
    assert_eq!(
        *challenge,
        s256(&sent_verifier),
        "the challenge BEGIN sent is S256 of the verifier GitHub receives"
    );
}

/// (c) A STATE that carries no verifier this plugin minted is REFUSED `SECURITY_CHECK` before any hop,
/// whatever core's `L_CODE_VERIFIER` or the callback says.
#[test]
fn a_state_without_the_plugins_verifier_is_refused_security_check() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("GitHub admission");
    let port = h.open_auth("github", SETTINGS).expect("GitHub open");
    let verifier = CORE_VERIFIER.as_bytes();
    let mut version_2 = v1_state(verifier);
    version_2[0] = 2;
    let mut trailing = v1_state(verifier);
    trailing.push(b'A');
    let mut plus = v1_state(verifier);
    plus[10] = b'+';
    let mut padded = v1_state(verifier);
    padded[44] = b'=';
    let short = v1_state(&verifier[..42]);
    let cases: [(&[u8], &str); 9] = [
        (b"", "code=callback-code"),
        (b"", "error=access_denied"),
        (&[STATE_V1], "code=callback-code"),
        (&[STATE_V1, VERIFIER_LEN], "code=callback-code"),
        (version_2.as_slice(), "code=callback-code"),
        (short.as_slice(), "code=callback-code"),
        (trailing.as_slice(), "code=callback-code"),
        (plus.as_slice(), "code=callback-code"),
        (padded.as_slice(), "code=callback-code"),
    ];
    for (state, callback_query) in cases {
        let answer = h.block_on(port.login(
            call_cx(Duration::from_secs(10)),
            LoginIn::Complete {
                callback_query,
                state,
                redirect_uri: REDIRECT,
                nonce: "core-nonce",
                connect: None,
            },
        ));
        match answer {
            Err(PortError::Refused { code, .. }) => assert_eq!(code, auth::SECURITY_CHECK),
            _ => panic!("a STATE without the plugin's verifier is REFUSED SECURITY_CHECK"),
        }
    }
    assert!(
        h.needs().seen().is_empty(),
        "no hop is sent for a refused STATE"
    );
}

#[test]
fn the_state_layout_reads_back_only_its_own_verifier() {
    let state = v1_state(CORE_VERIFIER.as_bytes());
    assert_eq!(state.len(), 45);
    assert_eq!(
        state_verifier(Some(state.as_slice())).ok(),
        Some(CORE_VERIFIER)
    );
    for bad in [
        None,
        Some(&b""[..]),
        Some(&state[..44]),
        Some(&[STATE_V1, VERIFIER_LEN][..]),
    ] {
        let fail = state_verifier(bad).expect_err("refused");
        assert_eq!(fail.status(), Status::REFUSED);
        assert_eq!(fail.code(), auth::SECURITY_CHECK);
    }
}

#[test]
fn a_fetch_limit_is_an_unavailable_failure() {
    let denied = fetch_failed(NeedErr::Denied);
    assert_eq!(
        (denied.status(), denied.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );

    let timeout = fetch_failed(NeedErr::Timeout);
    assert_eq!(
        (timeout.status(), timeout.code()),
        (Status::FAILED, failed::F_TIMEOUT)
    );

    let limit = fetch_failed(NeedErr::Limit);
    assert_eq!(
        (limit.status(), limit.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

fn hop(code: &str, verifier: &str) -> HopSpec {
    let (cfg, _) = settings::read(br#"{"client_id":"client"}"#).expect("settings");
    crate::build_token_exchange(
        &cfg,
        SecureVec::from(code.as_bytes()),
        "https://client.example/callback",
        verifier,
    )
}

#[test]
fn token_form_is_guarded_and_matches_the_existing_url_encoder() {
    let large = "a +%".repeat(4096);
    for value in ["plain", "a +%&=\r\n", "雪☃", "", large.as_str()] {
        let hop = hop(value, value);
        let body: SecureVec = token_form(&hop, Some(value.as_bytes())).expect("form");
        let mut expected = url::form_urlencoded::Serializer::new(String::new());
        expected.append_pair("client_id", "client");
        expected.append_pair("code", value);
        expected.append_pair("redirect_uri", "https://client.example/callback");
        expected.append_pair("code_verifier", value);
        expected.append_pair("client_secret", value);
        assert_eq!(body.as_slice(), expected.finish().as_bytes());
        for (_, field) in &hop.form {
            let _: &SecureVec = field;
        }
    }
}

#[test]
fn invalid_client_secret_fails_without_changing_the_hop() {
    let hop = hop("callback-code", "pkce-verifier");
    let fail = token_form(&hop, Some(&[0xff])).expect_err("client secret is not UTF-8");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    let body = token_form(&hop, None).expect("form without secret");
    assert!(body
        .as_slice()
        .windows(b"code=callback-code".len())
        .any(|v| v == b"code=callback-code"));
    assert!(!body
        .as_slice()
        .windows(b"client_secret".len())
        .any(|v| v == b"client_secret"));
}

#[test]
fn missing_configured_secret_fails_login_before_fetch() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("GitHub admission");
    let config = br#"{"client_id":"client","client_secret":{"env":"GITHUB_CLIENT_SECRET"}}"#;
    let port = h.open_auth("github", config).expect("GitHub open");
    let begun = h.block_on(port.login(
        call_cx(Duration::from_secs(10)),
        LoginIn::Begin {
            return_to: "/",
            redirect_uri: REDIRECT,
            state_key: "core-state-key",
            nonce: "core-nonce",
            connect: None,
            scope: None,
        },
    ));
    let Ok(LoginAnswer::Redirect { state, .. }) = begun else {
        panic!("BEGIN answers a redirect");
    };
    let answer = h.block_on(port.login(
        call_cx(Duration::from_secs(10)),
        LoginIn::Complete {
            callback_query: "code=callback-code&state=core-state-key",
            state: state.as_slice(),
            redirect_uri: REDIRECT,
            nonce: "core-nonce",
            connect: None,
        },
    ));
    match answer {
        Err(PortError::Failed { code, .. }) => assert_eq!(code, failed::F_UNAVAILABLE),
        _ => panic!("a missing configured secret is FAILED F_UNAVAILABLE"),
    }
    assert!(h.needs().seen().is_empty());
}

/// A login driven through the plugin to its end: BEGIN carries core's requested scope after the configured
/// ones; COMPLETE answers the subject, the user and org grants and the `name` claim core reads; a hop the IdP
/// cannot answer is FAILED `F_UNAVAILABLE` carrying its Retry-After and status as facts.
#[test]
fn a_login_through_the_plugin_answers_the_identity_and_an_outage_its_facts() {
    const API: &str = "https://api.github.com";
    const DOMAIN: &str = "github-v2:aHR0cHM6Ly9hcGkuZ2l0aHViLmNvbQ";
    let mut needs = FakeNeeds::new();
    needs
        .fetch(
            "POST",
            TOKEN_URL,
            200,
            &[],
            br#"{"access_token":"synthetic_tok","token_type":"bearer"}"#,
        )
        .fetch(
            "GET",
            &format!("{API}/user"),
            200,
            &[],
            br#"{"login":"octocat","id":583231,"name":"The Octocat"}"#,
        )
        .fetch(
            "GET",
            &format!("{API}/user/orgs?per_page=100"),
            200,
            &[],
            br#"[{"login":"github","id":3}]"#,
        )
        .fetch("POST", TOKEN_URL, 503, &[("retry-after", &b"30"[..])], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("GitHub admission");
    let port = h.open_auth("github", SETTINGS).expect("GitHub open");
    let begun = h.block_on(port.login(
        call_cx(Duration::from_secs(10)),
        LoginIn::Begin {
            return_to: "/",
            redirect_uri: REDIRECT,
            state_key: "core-state-key",
            nonce: "core-nonce",
            connect: None,
            scope: Some("repo read:org"),
        },
    ));
    let Ok(LoginAnswer::Redirect { url, state }) = begun else {
        panic!("BEGIN answers a redirect");
    };
    assert_eq!(
        query_value(&url, "scope").as_deref(),
        Some("read:org read:user repo"),
        "core's requested scope follows the configured ones, each once"
    );
    let complete = || {
        h.block_on(port.login(
            call_cx(Duration::from_secs(10)),
            LoginIn::Complete {
                callback_query: "code=callback-code&state=core-state-key",
                state: state.as_slice(),
                redirect_uri: REDIRECT,
                nonce: "core-nonce",
                connect: None,
            },
        ))
    };
    let Ok(LoginAnswer::Identity(identity)) = complete() else {
        panic!("COMPLETE answers the identity");
    };
    assert_eq!(identity.subject(), format!("{DOMAIN}:user:583231"));
    assert_eq!(
        identity.groups().collect::<Vec<_>>(),
        [format!("{DOMAIN}:user:583231"), format!("{DOMAIN}:org:3")]
    );
    assert_eq!(
        identity.claims().collect::<Vec<_>>(),
        [("name", &b"The Octocat"[..])]
    );
    match complete() {
        Err(PortError::Failed {
            code,
            retry_after_s,
            backend_status,
            ..
        }) => {
            assert_eq!(code, failed::F_UNAVAILABLE);
            assert_eq!((retry_after_s, backend_status), (Some(30), Some(503)));
        }
        _ => panic!("a 503 token hop is FAILED F_UNAVAILABLE with its facts"),
    }
}

#[test]
fn callback_decoding_preserves_url_lossy_utf8_and_first_code_rules() {
    for query in [
        "?code=a+b%2Bc&code=ignored",
        "code=%FF%C3%A9",
        "c%6Fde=x&error=declined",
        "code",
        "code=%E2%82",
        "code=%GG",
        "error=access%5Fdenied&error=ignored",
    ] {
        let (actual, error) = callback_code(query);
        let mut expected = None;
        let mut expected_error = None;
        for (name, value) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            match name.as_ref() {
                "code" if expected.is_none() => expected = Some(value.into_owned()),
                "error" if expected_error.is_none() => expected_error = Some(value.into_owned()),
                _ => {}
            }
        }
        assert_eq!(
            actual.as_ref().map(SecureVec::as_slice),
            expected.as_deref().map(str::as_bytes)
        );
        assert_eq!(
            error.as_ref().map(SecureVec::as_slice),
            expected_error.as_deref().map(str::as_bytes)
        );
    }
}

#[test]
fn hop_fields_are_held_in_the_shared_secure_owner() {
    // SecureVec is the ABI's one wipe-on-drop byte owner (busbar_plugin_sdk::secure); every form
    // value of an in-flight hop must be one.
    fn shared_secure_owner(_: &SecureVec) {}
    let hop = hop("callback-code", "pkce-verifier");
    for (_, value) in &hop.form {
        shared_secure_owner(value);
    }
}
