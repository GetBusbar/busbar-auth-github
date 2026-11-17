// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_abi::secure::SecureVec;

fn hop(code: &str, verifier: &str) -> HopSpec {
    let (cfg, _) = settings::read(br#"{"client_id":"client"}"#).expect("settings");
    crate::build_token_exchange(&cfg, code, "https://client.example/callback", verifier)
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
fn invalid_client_secret_refuses_without_changing_the_hop() {
    let hop = hop("callback-code", "pkce-verifier");
    assert!(token_form(&hop, Some(&[0xff])).is_err());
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
fn callback_decoding_preserves_url_lossy_utf8_and_first_code_rules() {
    for query in [
        "?code=a+b%2Bc&code=ignored",
        "code=%FF%C3%A9",
        "c%6Fde=x&error=declined",
        "code",
        "code=%E2%82",
        "code=%GG",
    ] {
        let (actual, error) = callback_code(query);
        let mut expected = None;
        let mut expected_error = false;
        for (name, value) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            match name.as_ref() {
                "code" if expected.is_none() => expected = Some(value.into_owned()),
                "error" => expected_error = true,
                _ => {}
            }
        }
        assert_eq!(
            actual.as_ref().map(SecureVec::as_slice),
            expected.as_deref().map(str::as_bytes)
        );
        assert_eq!(error, expected_error);
    }
}

#[test]
fn hop_fields_are_held_in_the_shared_secure_owner() {
    // SecureVec is the ABI's one wipe-on-drop byte owner (busbar_plugin_abi::secure); every form
    // value of an in-flight hop must be one.
    fn shared_secure_owner(_: &SecureVec) {}
    let hop = hop("callback-code", "pkce-verifier");
    for (_, value) in &hop.form {
        shared_secure_owner(value);
    }
}
