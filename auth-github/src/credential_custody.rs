// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Real token decoder compatibility and shared custody regressions.

use super::*;

#[test]
fn json_token_corpus_preserves_the_previous_typed_decoder() {
    #[derive(Deserialize)]
    struct Previous {
        access_token: Option<String>,
        token_type: Option<String>,
    }
    fn previous(body: &str) -> Option<String> {
        let wire: Previous = sonic_rs::from_str(body).ok()?;
        if wire
            .token_type
            .as_deref()
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return None;
        }
        wire.access_token.filter(|t| !t.is_empty())
    }
    let mut corpus = vec![
        r#"{}"#.to_string(),
        r#"{"access_token":null}"#.to_string(),
        r#"{"access_token":""}"#.to_string(),
        r#"{"access_token":"token","token_type":null}"#.to_string(),
        r#"{"access_token":"token","token_type":"BeArEr"}"#.to_string(),
        r#"{"access_token":"token","token_type":"mac"}"#.to_string(),
        r#"{"access_token":"token","token_type":0}"#.to_string(),
        r#"{"access_token":null,"access_token":"token"}"#.to_string(),
        r#"{"access_token":"token","access\u005ftoken":null}"#.to_string(),
        r#"{"access_token":"token","token_type":null,"token_type":"bearer"}"#.to_string(),
        r#"{"access\u005ftoken":"a\u0062\n\ud83d\ude04"}"#.to_string(),
        r#"{"access_token":"token","ignored":{},"ignored":[1,true,null]}"#.to_string(),
        r#"{"access_token":"token","ignored":"bad\q"}"#.to_string(),
        r#"{"access_token":"token"} {}"#.to_string(),
    ];
    for depth in [1, 127, 128, 129, 256, 1024] {
        corpus.push(format!(
            r#"{{"access_token":"token","ignored":{}0{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        ));
        corpus.push(format!(
            r#"{{"access_token":"token","ignored":{}"bad\q"{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        ));
    }
    for body in corpus {
        let got = parse_access_token(&body);
        let expected = previous(&body);
        assert_eq!(
            got.as_ref().map(SecureVec::as_slice),
            expected.as_deref().map(str::as_bytes)
        );
    }
}

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(target_os = "linux")]
fn text_canary(proof: &busbar_plugin_test::canary_scan::WipeProof) -> SecureVec {
    use busbar_plugin_test::canary_scan::CANARY_LEN;
    let allocator = std::env::var("_RJEM_MALLOC_CONF").expect("Q24 allocator configuration");
    for setting in ["dirty_decay_ms:-1", "muzzy_decay_ms:-1"] {
        let key = setting.split(':').next().expect("setting key");
        assert_eq!(
            allocator
                .split(',')
                .rev()
                .find(|s| s.split(':').next() == Some(key)),
            Some(setting)
        );
    }
    let mut text = SecureVec::zeroed(CANARY_LEN);
    proof.write_canary(&mut text);
    text
}

#[cfg(target_os = "linux")]
#[test]
fn real_token_decoder_wipes_escaped_success_and_refusal_scratch() {
    use busbar_plugin_test::canary_scan::WipeProof;
    use std::io::Write;
    for (suffix, accepted) in [
        (br#""}"#.as_slice(), true),
        (br#"","token_type":"mac"}"#, false),
        (br#"","token_type":false}"#, false),
        (br#"","ignored":"bad\q"}"#, false),
    ] {
        let proof = WipeProof::new_text();
        let token = text_canary(&proof);
        let mut document = SecureVec::new();
        document.extend_from_slice(br#"{"ignored":""#);
        document.extend_from_slice(&token);
        document.extend_from_slice(br#"","access_token":""#);
        for byte in token.as_slice() {
            write!(&mut document, "\\u{byte:04x}").expect("guarded escaped fixture");
        }
        document.extend_from_slice(suffix);
        let parsed = parse_access_token(std::str::from_utf8(&document).expect("ASCII JSON"));
        assert_eq!(parsed.is_some(), accepted);
        if let Some(parsed) = &parsed {
            assert!(
                parsed.as_slice() == token.as_slice(),
                "decoded token differs"
            );
        }
        drop(parsed);
        drop(document);
        drop(token);
        proof.assert_absent("actual GitHub token decode scratch and final owner");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cancelling_actual_github_token_fetch_wipes_callback_and_form_owners() {
    use busbar_plugin_abi::host_side::caller::CallStack;
    use busbar_plugin_test::canary_scan::WipeProof;
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::{CallCx, FakeNeeds, LoginIn};
    use std::time::Duration;

    let proof = WipeProof::new_text();
    let secret = text_canary(&proof);
    let mut query = SecureVec::from(&b"code="[..]);
    query.extend_from_slice(&secret);
    // The verifier is the plugin's own, read back from STATE (`plugin::STATE_V1`): the 32-character canary
    // padded to the 43 base64url characters a minted verifier has.
    let mut verifier = SecureVec::from(&secret[..]);
    verifier.extend_from_slice(b"AAAAAAAAAAA");
    let mut state = SecureVec::from(&[plugin::STATE_V1, plugin::VERIFIER_LEN][..]);
    state.extend_from_slice(&verifier);
    let mut expected = SecureVec::from(&b"client_id=client&code="[..]);
    expected.extend_from_slice(&secret);
    expected
        .extend_from_slice(b"&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_verifier=");
    expected.extend_from_slice(&verifier);
    expected.extend_from_slice(b"&client_secret=");
    expected.extend_from_slice(&secret);
    let mut needs = FakeNeeds::new();
    needs.secret("/client_secret", &secret);
    let gate = needs.park_fetch(
        "POST",
        "https://github.com/login/oauth/access_token",
        move |request| {
            assert!(
                request.body == expected.as_slice(),
                "borrowed GitHub token form differs"
            );
            let content_type = request
                .headers
                .filter_map(|header| header.ok().and_then(|header| header.pair().ok()))
                .any(|(name, value)| {
                    name == "content-type" && value == b"application/x-www-form-urlencoded"
                });
            assert!(content_type, "token hop declares its form encoding");
        },
    );
    let h = Harness::admit(&PLUGIN, needs).expect("GitHub admission");
    let port = h
        .open_auth(
            "github",
            br#"{"client_id":"client","client_secret":{"env":"CLIENT_SECRET"}}"#,
        )
        .expect("GitHub open");
    h.cancel_at_fetch(
        &gate,
        port.login(
            CallCx {
                deadline: std::time::Instant::now() + Duration::from_secs(10),
                request_id: 1,
                stack: CallStack::default(),
                mono_ns: 0,
            },
            LoginIn::Complete {
                callback_query: std::str::from_utf8(&query).expect("ASCII callback"),
                state: &state,
                redirect_uri: "https://client.example/callback",
                // Core's verifier is never read: the one sent is the STATE's.
                code_verifier: "core-minted-verifier-not-sent",
                nonce: "",
                connect: None,
            },
        ),
    );
    assert!(gate.entered() && gate.cancelled());
    assert_eq!(h.needs().released(), 1);
    drop(port);
    drop(h);
    drop(query);
    drop(state);
    drop(verifier);
    drop(secret);
    drop(gate);
    proof
        .assert_absent("actual GitHub cancelled callback, pending hop, form, SECRET and host mail");
}
