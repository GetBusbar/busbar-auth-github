// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Release-candidate promise tests (rc1 suite): a GitHub sign-in becomes the way developers
//! self-serve a Busbar key. This plugin's half is the sign-in: it sends the developer to GitHub,
//! takes the callback, and turns it into one stable Busbar identity (the principal a key is issued
//! to) or no identity at all. GitHub is a scripted fake: the login is a sans-IO hop machine, so no
//! network is involved.

use super::*;
use crate::settings;

const REDIRECT: &str = "https://busbar.example/auth/token";

fn login() -> GithubLogin {
    let (cfg, domain) =
        settings::read(br#"{"client_id":"Iv1.client","client_secret":{"$secret":1}}"#)
            .expect("the settings are read");
    GithubLogin { cfg, domain }
}

fn reply(status: u16, body: &str) -> Answer {
    Answer {
        status,
        fields: ReplyFields::default(),
        body: SecureVec::from(body.as_bytes()),
    }
}

/// Sign in with the callback code `code` against a fake GitHub that answers `answers` in order.
fn sign_in(l: &GithubLogin, code: &[u8], answers: Vec<Answer>) -> Done {
    let mut flow = l.start(
        Some(SecureVec::from(code)),
        Some(REDIRECT),
        Some("verifier"),
        None,
    );
    let Step::Send(_) = l.advance(&mut flow, None, 1_000) else {
        panic!("the callback's token exchange is the first hop");
    };
    for answer in answers {
        if let Step::Done(end) = l.advance(&mut flow, Some(answer), 1_000) {
            return end;
        }
    }
    panic!("the fake GitHub's answers ran out with the sign-in still sending");
}

fn token() -> Answer {
    reply(
        200,
        r#"{"access_token":"synthetic_tok","token_type":"bearer"}"#,
    )
}

fn developer(login: &str, id: u64) -> String {
    format!(r#"{{"login":"{login}","id":{id},"name":"Dev {login}"}}"#)
}

fn identity(end: Done) -> Principal {
    match end {
        Done::Identity { principal, .. } => principal,
        other => panic!("expected the sign-in to identify the developer, got {other:?}"),
    }
}

#[test]
fn promise_github_signin_sends_the_developer_to_github_to_sign_in() {
    let l = login();
    let url = crate::build_github_authorize_url(
        &l.cfg,
        REDIRECT,
        "state-1",
        "challenge-1",
        std::iter::empty::<&str>(),
    );
    assert!(url.starts_with("https://github.com/login/oauth/authorize?"));
    assert!(url.contains("redirect_uri=https%3A%2F%2Fbusbar.example%2Fauth%2Ftoken"));
    assert!(url.contains("state=state-1"));
}

#[test]
fn promise_github_signin_becomes_a_busbar_identity_for_the_developer() {
    let l = login();
    let orgs = r#"[{"state":"active","organization":{"login":"acme","id":700}}]"#;
    let principal = identity(sign_in(
        &l,
        b"authcode",
        vec![
            token(),
            reply(200, &developer("alice", 1001)),
            reply(200, orgs),
        ],
    ));
    assert!(principal.id.ends_with(":user:1001"), "{}", principal.id);
    assert_eq!(principal.name, "Dev alice");
    let groups: Vec<&str> = principal.groups().collect();
    assert_eq!(groups.len(), 2, "the user grant and the one org grant");
    assert!(groups[0].ends_with(":user:1001"));
    assert!(groups[1].ends_with(":org:700"));
}

#[test]
fn promise_github_signin_gives_each_developer_their_own_stable_identity() {
    let l = login();
    let sign = |login: &str, id: u64| {
        identity(sign_in(
            &l,
            b"authcode",
            vec![token(), reply(200, &developer(login, id)), reply(200, "[]")],
        ))
    };
    let alice = sign("alice", 1001);
    let bob = sign("bob", 1002);
    assert_ne!(alice.id, bob.id, "two developers are two identities");
    // The same developer signing in again, even after renaming their GitHub handle, is the same
    // identity, so the key they self-serve stays theirs.
    assert_eq!(alice.id, sign("alice", 1001).id);
    assert_eq!(alice.id, sign("alice-renamed", 1001).id);
}

#[test]
fn promise_github_signin_that_github_does_not_confirm_identifies_nobody() {
    let l = login();
    // GitHub rejects the callback code.
    let end = sign_in(
        &l,
        b"stale",
        vec![reply(200, r#"{"error":"bad_verification_code"}"#)],
    );
    assert!(matches!(end, Done::Decline(_)), "{end:?}");
    // GitHub issues a token but then refuses it on /user.
    let end = sign_in(&l, b"authcode", vec![token(), reply(401, "")]);
    assert!(matches!(end, Done::Decline(_)), "{end:?}");
}
