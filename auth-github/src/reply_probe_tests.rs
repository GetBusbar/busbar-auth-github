// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The probes answer every reply body as decoding it into a `Value` and reading its members did:
//! the decoder each replaced is kept here as the oracle ([`user_by_value`], [`orgs_by_value`]).

use super::*;
use crate::{parse_org_groups_into, parse_user, plain_login, GhUser, ORGS_PER_PAGE};
use serde_json::Value;

/// `parse_user` as it was: the body decoded as a `Value`.
fn user_by_value(body: &str) -> Option<GhUser> {
    let v: Value = serde_json::from_str(body.trim()).ok()?;
    let login = v
        .get("login")
        .and_then(Value::as_str)
        .filter(|s| plain_login(s))?
        .to_string();
    let id = v.get("id").and_then(Value::as_u64).filter(|id| *id != 0)?;
    // The name filter is the production one (`gh_user`), unchanged: only its input is the probe's.
    let name = v.get("name").and_then(Value::as_str);
    crate::gh_user(Some(&login), Some(id), name)
}

/// `parse_org_groups` as it was: the page decoded as a `Value`.
fn orgs_by_value(body: &str) -> Option<Vec<u64>> {
    let v: Value = serde_json::from_str(body.trim()).ok()?;
    let orgs = v.as_array().filter(|orgs| orgs.len() <= ORGS_PER_PAGE)?;
    let mut groups = Vec::with_capacity(orgs.len());
    for org in orgs {
        org.get("login")
            .and_then(Value::as_str)
            .filter(|s| plain_login(s))?;
        groups.push(
            org.get("id")
                .and_then(Value::as_u64)
                .filter(|id| *id != 0)?,
        );
    }
    Some(groups)
}

fn orgs_now(body: &str) -> Option<Vec<u64>> {
    // Appended after what is already there; left as it was when refused.
    let mut groups = vec![7, 8];
    let page = parse_org_groups_into(body, &mut groups);
    if page.is_none() {
        assert_eq!(groups, vec![7, 8], "{body:?}");
        return None;
    }
    assert_eq!(groups[..2], [7, 8], "{body:?}");
    Some(groups.split_off(2))
}

fn same(body: &str) {
    assert_eq!(parse_user(body), user_by_value(body), "/user {body:?}");
    assert_eq!(orgs_now(body), orgs_by_value(body), "/user/orgs {body:?}");
}

/// The member values every generated document is built from.
const VALUES: &[&str] = &[
    r#""octocat""#,
    r#""o-c_t""#,
    r#""""#,
    r#""bad login""#,
    r#""\u006fcto""#,
    r#""octo\"cat""#,
    r#""\ud800""#,
    r#""\ud83d\ude00""#,
    r#""é""#,
    "1",
    "0",
    "-0",
    "-1",
    "1.0",
    "1e2",
    "1E+2",
    "1e400",
    "-1e400",
    "18446744073709551615",
    "18446744073709551616",
    "9223372036854775808",
    "-9223372036854775809",
    "01",
    "1.",
    "true",
    "null",
    "[]",
    r#"[1,"a"]"#,
    "{}",
    r#"{"login":"a","id":1}"#,
    r#"{"$serde_json::private::Number":"5"}"#,
    r#"{"$serde_json::private::RawValue":"5"}"#,
    r#"{"$serde_json::private::RawValue":"\"octocat\""}"#,
    r#"{"\u0024serde_json::private::Number":"5"}"#,
];

/// The member names.
const NAMES: &[&str] = &[
    "login",
    "id",
    "name",
    r"\u006cogin",
    "i\\u0064",
    "x",
    "$serde_json::private::Number",
    "$serde_json::private::RawValue",
    "\\u0024serde_json::private::RawValue",
];

#[test]
fn every_member_shape_reads_as_the_value_decoder_read_it() {
    // Every object of one or two members, and the same as a one-entry page.
    let mut n = 0;
    for a in NAMES {
        for va in VALUES {
            let one = format!(r#"{{"{a}":{va}}}"#);
            same(&one);
            same(&format!("[{one}]"));
            n += 2;
            for b in NAMES {
                for vb in VALUES {
                    let two = format!(r#"{{"{a}":{va},"{b}":{vb}}}"#);
                    same(&two);
                    same(&format!("[{two}]"));
                    n += 2;
                }
            }
        }
    }
    assert!(n > 180_000, "{n}");
}

#[test]
fn every_full_user_and_entry_reads_as_the_value_decoder_read_it() {
    for login in VALUES {
        for id in VALUES {
            for name in [r#""The Octocat""#, r#""a\u200bb""#, "null", "7", r#""\n""#] {
                let user =
                    format!(r#"{{"login":{login},"id":{id},"name":{name},"plan":{{"x":[1,2]}}}}"#);
                same(&user);
                same(&format!(r#"[{user},{{"login":"b","id":2}}]"#));
                same(&format!(r#"[{{"login":"b","id":2}},{user}]"#));
                // A later duplicate wins.
                same(&format!(
                    r#"{{"login":"first","id":3,"login":{login},"id":{id}}}"#
                ));
            }
        }
    }
}

#[test]
fn hand_shapes_read_as_the_value_decoder_read_them() {
    let deep = |n: usize| {
        format!(
            r#"{{"login":"a","id":1,"x":{}0{}}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    let page = |n: usize| {
        let entries: Vec<String> = (1..=n)
            .map(|i| format!(r#"{{"login":"o{i}","id":{i}}}"#))
            .collect();
        format!("[{}]", entries.join(","))
    };
    let corpus = [
        String::new(),
        " ".to_string(),
        "[]".to_string(),
        " [ ] ".to_string(),
        "{}".to_string(),
        "null".to_string(),
        "5".to_string(),
        "\"octocat\"".to_string(),
        "[1]".to_string(),
        "[[]]".to_string(),
        "[null]".to_string(),
        r#"[{"login":"a","id":1}] trailing"#.to_string(),
        r#"[{"login":"a","id":1},]"#.to_string(),
        r#"[{"login":"a","id":1}"#.to_string(),
        r#"{"login":"a","id":1} x"#.to_string(),
        r#"{"login":"a","id":1,}"#.to_string(),
        r#"[{"login":"a","id":1},{"login":"b","id":0}]"#.to_string(),
        r#"[{"login":"a","id":1},{"login":"b","id":2,"x":1e400}]"#.to_string(),
        r#"[{"login":"a","id":1},{"login":"b c","id":2},{"$serde_json::private::RawValue":"{}"}]"#
            .to_string(),
        r#"[{"$serde_json::private::RawValue":"{\"login\":\"a\",\"id\":1}"}]"#.to_string(),
        r#"{"$serde_json::private::RawValue":"{\"login\":\"a\",\"id\":1}"}"#.to_string(),
        r#"{"\u0024serde_json::private::RawValue":"{\"login\":\"a\",\"id\":1}"}"#.to_string(),
        r#"[{"\u0024serde_json::private::RawValue":"{\"login\":\"a\",\"id\":1}"}]"#.to_string(),
        r#"{"\u0024serde_json::private::Number":"7","login":"a","id":1}"#.to_string(),
        r#"{"x":{"$serde_json::private::RawValue":"not json"},"login":"a","id":1}"#.to_string(),
        r#"{"login":"a","id":1,"s":"\q"}"#.to_string(),
        "{\"login\":\"a\",\"id\":1,\"s\":\"tab\there\"}".to_string(),
        format!(r#"{{"login":"{}","id":1}}"#, "a".repeat(64)),
        format!(r#"{{"login":"{}","id":1}}"#, "a".repeat(65)),
        format!(r#"{{"login":"a","id":1,"name":"{}"}}"#, "é".repeat(300)),
        deep(100),
        deep(127),
        deep(128),
        deep(200),
        page(ORGS_PER_PAGE),
        page(ORGS_PER_PAGE + 1),
        format!("{} ", page(ORGS_PER_PAGE)),
        "\u{feff}[]".to_string(),
        "[]\u{0}".to_string(),
    ];
    for body in &corpus {
        same(body);
    }
}

#[test]
fn an_ordinary_reply_is_read_in_place_and_a_private_key_is_left_to_the_decoder() {
    let user = r#"{"login":"octocat","id":583231,"name":"The Octocat","plan":{"space":976562499}}"#;
    let Ok(Some(m)) = user_members(user) else {
        panic!("the probe answers an ordinary /user");
    };
    assert!(matches!(
        m.login,
        Some(Scalar::Str(std::borrow::Cow::Borrowed("octocat")))
    ));
    assert_eq!(m.id, Some(Scalar::Num(Some(583231))));
    let mut ids = Vec::new();
    assert_eq!(
        org_ids(
            r#"[{"login":"a","id":1},{"login":"b","id":2}]"#,
            100,
            plain_login,
            &mut ids
        ),
        Ok(Some(()))
    );
    assert_eq!(ids, vec![1, 2]);
    for body in [
        r#"{"$serde_json::private::RawValue":"{}"}"#,
        r#"{"login":"a","x":{"$serde_json::private::Number":"1"}}"#,
        r#"{"\u0024serde_json::private::RawValue":"{}"}"#,
    ] {
        assert_eq!(user_members(body), Err(Unsure), "{body}");
    }
    // A refused entry before a private key settles the page: no later key can change it.
    assert_eq!(
        org_ids(
            r#"[{"login":"a b","id":1},{"$serde_json::private::RawValue":"{}"}]"#,
            100,
            plain_login,
            &mut ids
        ),
        Ok(None)
    );
    assert_eq!(ids, vec![1, 2]);
}

fn user_members(body: &str) -> Result<Option<UserMembers<'_>>, Unsure> {
    user(body)
}
