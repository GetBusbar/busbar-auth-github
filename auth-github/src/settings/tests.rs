// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The signed settings schema and the real reader (`settings::read`, what `check` and `open` run) agree on
//! representative settings, and the schema's defaults are the reader's.

use super::{decoder_line, read};
use serde::de::{Error as _, Unexpected};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../../settings.schema.json");

fn check(settings: &Value, accepted: bool) {
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("valid settings schema");
    let bytes = serde_json::to_vec(settings).expect("settings JSON");
    assert_eq!(validator.is_valid(settings), accepted, "schema: {settings}");
    assert_eq!(read(&bytes).is_ok(), accepted, "reader: {settings}");
}

fn minimal() -> Value {
    json!({"client_id": "client", "client_secret": {"$secret": 1}})
}

#[test]
fn the_schema_and_the_reader_agree() {
    let minimal = minimal();
    check(&minimal, true);
    check(&json!({"client_id": "client"}), false);
    check(&json!({"client_secret": {"$secret": 1}}), false);
    check(&json!({}), false);
    check(&json!([]), false);
    for (key, value, accepted) in [
        ("client_id", json!(""), false),
        ("client_id", json!(" "), true),
        ("scopes", json!([]), false),
        ("scopes", json!(["user"]), true),
        ("scopes", json!(["read:org"]), true),
        ("scopes", json!(["write:org"]), true),
        ("scopes", json!(["admin:org"]), true),
        ("scopes", json!(["read:user"]), false),
        ("scopes", json!([42]), false),
        ("fetch_orgs", json!(false), true),
        ("fetch_orgs", Value::Null, false),
        ("ca_cert_pem", Value::Null, true),
        ("ca_cert_pem", json!({"$trust": 1}), true),
        ("ca_cert_pem", json!("not PEM"), false),
        ("client_secret", json!({"$secret": 1}), true),
        ("client_secret", json!({"$secret": 0}), false),
        ("client_secret", json!("secret"), false),
        ("client_secret", Value::Null, false),
        ("client_secret", json!([1]), false),
        ("unknown", Value::Null, false),
    ] {
        let mut settings = minimal.clone();
        settings[key] = value;
        check(&settings, accepted);
    }
    let mut login_only = minimal.clone();
    login_only["fetch_orgs"] = json!(false);
    login_only["scopes"] = json!([]);
    check(&login_only, true);
    let (cfg, _) = read(&serde_json::to_vec(&minimal).unwrap()).expect("minimal reads");
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    let props = &schema["properties"];
    assert_eq!(props["scopes"]["default"], json!(cfg.scopes));
    assert_eq!(props["api_base"]["default"], cfg.api_base);
    assert_eq!(props["authorize_base"]["default"], cfg.authorize_base);
    assert_eq!(props["token_base"]["default"], cfg.token_base);
    assert_eq!(props["fetch_orgs"]["default"], cfg.fetch_orgs);
}

#[test]
fn the_schema_and_the_reader_agree_on_scope_tokens() {
    for (scope, accepted) in [
        ("read:user", true),
        ("!#[]~", true),
        ("", false),
        ("read user", false),
        ("read\n", false),
        ("read\"user", false),
        ("read\\user", false),
        ("réad", false),
    ] {
        let mut settings = minimal();
        settings["fetch_orgs"] = json!(false);
        settings["scopes"] = json!([scope]);
        check(&settings, accepted);
    }
}

#[test]
fn schema_and_reader_agree_on_base_authority_and_port() {
    for key in ["api_base", "authorize_base", "token_base"] {
        for (base, accepted) in [
            ("HTTPS://example.com", true),
            ("http://localhost:0", true),
            ("https://ghe.example:65535/api/v3", true),
            ("https://ghe.example:000443", true),
            ("https://[::1]:8443", true),
            ("https://[::1]:65536", false),
            ("https://ghe.example:65536", false),
            ("https://ghe.example:99999/path", false),
            ("https://ghe.example:abc", false),
            ("https://ghe.example:", false),
            ("https://@ghe.example", false),
            ("https:///ghe.example", false),
            ("https:ghe.example/path://other", false),
            (" https://ghe.example", false),
            ("\thttps://ghe.example", false),
            ("https://ghe.example/with space", false),
            ("https://ghe.example\\path", false),
        ] {
            let mut settings = minimal();
            settings[key] = json!(base);
            check(&settings, accepted);
        }
    }
}

#[test]
fn the_schema_and_the_reader_agree_on_handle_bounds() {
    for (key, marker) in [("client_secret", "$secret"), ("ca_cert_pem", "$trust")] {
        for (handle, accepted) in [
            (0, false),
            (1, true),
            (u64::from(u16::MAX) + 1, true),
            (u64::from(u32::MAX), true),
            (u64::from(u32::MAX) + 1, false),
        ] {
            let mut settings = minimal();
            settings[key] = json!({(marker): handle});
            check(&settings, accepted);
        }
    }
}

#[test]
fn an_api_base_that_is_no_identity_domain_is_refused() {
    for base in [
        "https://u:p@api.github.com",
        "https://api.github.com?x=1",
        "https://api.github.com#fragment",
    ] {
        let mut settings = minimal();
        settings["api_base"] = json!(base);
        let bytes = serde_json::to_vec(&settings).expect("settings JSON");
        assert!(read(&bytes).is_err(), "{base}");
    }
}

#[test]
fn oauth_bases_allow_paths_and_reject_credentials_queries_and_fragments() {
    for key in ["authorize_base", "token_base"] {
        for (base, accepted) in [
            ("https://ghe.example/enterprise", true),
            ("https://ghe.example/enterprise?mode=demo", false),
            ("https://ghe.example/enterprise#example", false),
            ("https://u:p@ghe.example", false),
            ("https://u@ghe.example/enterprise", false),
        ] {
            let mut settings = minimal();
            settings[key] = json!(base);
            check(&settings, accepted);
        }
        for bad in [
            "https://svc:hunter2@ghe.example",
            "https://svc@ghe.example/enterprise",
        ] {
            let mut settings = minimal();
            settings[key] = json!(bad);
            check(&settings, false);
            let bytes = serde_json::to_vec(&settings).expect("settings JSON");
            let err = read(&bytes).expect_err("userinfo must be refused");
            assert!(!format!("{err:?}").contains("hunter2"));
        }
    }
}

#[test]
fn the_schema_declares_the_principal_format() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    assert_eq!(schema["x-busbar-principal-format"], "github-v2");
    assert_eq!(
        schema["x-busbar-principal-domain-fields"],
        json!([{"pointer": "/api_base", "required": false}])
    );
}

#[test]
fn a_refusal_names_a_key_and_never_echoes_a_value() {
    let err = read(br#"{"client_id":"c","client_secret":{"$secret":1},"scopes":"swordfish"}"#)
        .expect_err("refused");
    assert!(!format!("{err:?}").contains("swordfish"));
}

#[test]
fn decoder_line_names_only_fields_reported_by_the_decoder() {
    assert_eq!(
        decoder_line(&sonic_rs::Error::missing_field("client_id")),
        "settings: missing field `client_id`"
    );
    assert_eq!(
        decoder_line(&sonic_rs::Error::unknown_field("extra", &["client_id"])),
        "settings: unknown field `extra`"
    );

    for key in ["extra\nkey", "extra\rkey", "extra\tkey"] {
        let line = decoder_line(&sonic_rs::Error::unknown_field(key, &["client_id"]));
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }

    let ordinary = sonic_rs::Error::invalid_type(Unexpected::Str("example text"), &"a boolean");
    for example in [
        "unknown field `example_label`",
        "missing field `example_label`",
    ] {
        let wrong_type = sonic_rs::Error::invalid_type(Unexpected::Str(example), &"a boolean");
        assert_eq!(decoder_line(&wrong_type), decoder_line(&ordinary));
    }
}

#[test]
fn schema_and_reader_reject_hostless_bases() {
    for key in ["api_base", "authorize_base", "token_base"] {
        for base in ["https://", "http://", "https:///", "https://:443"] {
            let mut settings = minimal();
            settings[key] = json!(base);
            check(&settings, false);
        }
    }
}

#[test]
fn schema_and_reader_reject_api_base_with_credentials_query_fragment_or_whitespace() {
    for base in [
        "https://u:p@api.github.com",
        "https://u@api.github.com/api/v3",
        "https://api.github.com?v=1",
        "https://api.github.com#frag",
        "https://api.github.com /v3",
        "https://api.github.com/\t",
        "https://api.github.com/\n",
    ] {
        let mut settings = minimal();
        settings["api_base"] = json!(base);
        check(&settings, false);
    }
}
