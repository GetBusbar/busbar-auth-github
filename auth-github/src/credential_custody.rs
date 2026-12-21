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
    for depth in [1, 127, 128, 129] {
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
        let got = parse_access_token(&body).ok();
        let expected = previous(&body);
        assert_eq!(
            got.as_ref().map(SecureVec::as_slice),
            expected.as_deref().map(str::as_bytes)
        );
    }
    for depth in [256, 1024] {
        for inner in ["0", r#""bad\q""#] {
            let body = format!(
                r#"{{"access_token":"token","ignored":{}{inner}{}}}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            );
            assert!(parse_access_token(&body).is_err(), "depth={depth}");
        }
    }
}
