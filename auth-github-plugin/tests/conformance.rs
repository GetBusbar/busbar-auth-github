// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **ONE GITHUB LOGIN, BOTH DOORS, ONE TABLE**: the GitHub login plugin's linked + dropped-in
//! conformance, driven through the SDK safe test host (`busbar-plugin-test`): no `unsafe`, no raw
//! frame. Every case runs on the compiled-in door and on the built cdylib (`both`).

#[path = "support/github_image.rs"]
mod github_image;

use busbar_auth_github_plugin::door;
use busbar_contract::abi::auth::{self, BeginLoginIn};
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::mechanism::rendering::RENDERING_MAGIC;
use busbar_plugin_test::{
    both, rendering_of, Auth, Called, ConnTable, Export, Hook, Host, Image, LoadError, Loans,
    Mutant, Opened, Plane, Refused, Secret, StoreV4, Transport,
};

/// The plugin's registry name (what the Statement states).
const NAME: &str = "busbar-auth-github";

/// The library the dropped-in arm loads (`libbusbar_auth_github_plugin.so`).
const LIB: &str = "busbar_auth_github_plugin";

/// The operator config both arms are opened with (the hop bases written out, as `open` requires).
const CFG: &str = r#"{"client_id":"Iv1.conformance","fetch_orgs":true,"token_base":"https://github.com","api_base":"https://api.github.com"}"#;

/// The instance name every image is opened as.
const INSTANCE: &str = "github-conformance";

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// Runs `case` on the linked door, then on the cdylib CI built; the built image must be fresh.
fn both_doors(case: impl Fn(&str, Image<Auth>)) {
    let _fresh = github_image::cdylib();
    both::<Auth>(LIB, door, case);
}

/// The auth door opened with `CFG` on `img`.
fn opened(image: &str, img: Image<Auth>) -> Opened<Auth> {
    host()
        .open(img, INSTANCE, CFG.as_bytes())
        .unwrap_or_else(|e| panic!("{image}: the door opens: {e:?}"))
}

/// One `begin_login` with the caller's own fields (`None`: the field is left absent): the call's
/// outcome and the authorize URL it named (if any).
fn begin_with(
    t: &mut Opened<Auth>,
    redirect_uri: Option<&[u8]>,
    state: Option<&[u8]>,
    code_challenge: Option<&[u8]>,
    scopes: &[&[u8]],
) -> (Outcome, Option<String>) {
    let mut i = Loans::<BeginLoginIn>::new();
    if let Some(v) = redirect_uri {
        i.redirect_uri(v);
    }
    if let Some(v) = state {
        i.state(v);
    }
    if let Some(v) = code_challenge {
        i.code_challenge(v);
    }
    i.scopes(|l| {
        for scope in scopes {
            l.text(*scope);
        }
    });
    match t.call::<{ auth::slot::BEGIN_LOGIN }>(i) {
        Called::Ready(a) => {
            let url = if a.get(|o| u8::from(o.authorize_url.is_absent())) == 1 {
                None
            } else {
                let bytes = a.text(|o| o.authorize_url).unwrap_or_default();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            };
            (a.outcome(), url)
        }
        Called::Pending(p) => {
            p.leak_loans();
            panic!("begin_login never answers SHORT");
        }
    }
}

/// `begin_login` fails closed: a redirect_uri, state or code_challenge that is absent or not
/// UTF-8 is refused with no authorize URL, never defaulted to an empty string (which would drop
/// CSRF and PKCE silently). Both doors.
#[test]
fn begin_login_refuses_a_missing_or_non_utf8_field_through_both_doors() {
    const BAD: &[u8] = b"\xff\xfe";
    both_doors(|image, img| {
        let mut p = opened(image, img);
        let (ok, url) = begin_with(
            &mut p,
            Some(b"https://node.example/auth/token"),
            Some(b"st"),
            Some(b"ch"),
            &[],
        );
        assert_eq!(ok, Outcome::Ready, "{image}: control must succeed: {ok:?}");
        assert!(url.is_some(), "{image}: control names a URL");
        for bad in [None, Some(BAD)] {
            for which in 0..3 {
                let mut f: [Option<&[u8]>; 3] = [
                    Some(b"https://node.example/auth/token"),
                    Some(b"st"),
                    Some(b"ch"),
                ];
                f[which] = bad;
                let (spoken, url) = begin_with(&mut p, f[0], f[1], f[2], &[]);
                assert_eq!(
                    spoken,
                    Outcome::Failed,
                    "{image}: field {which} bad must be refused, got {spoken:?}"
                );
                assert!(
                    url.is_none(),
                    "{image}: field {which} leaked a URL: {url:?}"
                );
            }
        }
    });
}

/// The scopes a host requests in `BeginLoginIn.scopes` reach the authorize URL (merged with the
/// configured ones, de-duplicated); a scope that is not UTF-8 is refused, not skipped. Both doors.
#[test]
fn begin_login_carries_the_requested_scopes_through_both_doors() {
    const BAD: &[u8] = b"\xff\xfe";
    both_doors(|image, img| {
        let mut p = opened(image, img);
        let mut call = |scopes: &[&[u8]]| {
            begin_with(
                &mut p,
                Some(b"https://node.example/auth/token"),
                Some(b"st"),
                Some(b"ch"),
                scopes,
            )
        };
        let (spoken, url) = call(&[b"gist", b"read:user"]);
        let url = url.unwrap_or_default();
        assert_eq!(spoken, Outcome::Ready, "{image}: {spoken:?}");
        let scope = url
            .split('&')
            .find_map(|kv| kv.strip_prefix("scope="))
            .unwrap_or_default()
            .replace("%3A", ":")
            .replace("%20", " ")
            .replace('+', " ");
        let scopes: Vec<&str> = scope.split(' ').collect();
        assert!(
            scopes.contains(&"gist"),
            "{image}: requested scope missing: {url}"
        );
        assert_eq!(
            scopes.iter().filter(|x| **x == "read:user").count(),
            1,
            "{image}: scope not de-duplicated: {url}"
        );
        let (spoken, url) = call(&[b"gist", BAD]);
        assert_ne!(
            spoken,
            Outcome::Ready,
            "{image}: bad scope accepted: {spoken:?}"
        );
        assert!(url.is_none(), "{image}: bad scope leaked a URL: {url:?}");
    });
}

/// The auth door loaded as kind `$k`, linked and dropped in: refused for its kind, not for any
/// other reason.
macro_rules! refused_as_another_kind {
    ($($k:ty),+ $(,)?) => {$(
        let _fresh = github_image::cdylib();
        both::<$k>(LIB, door, |image, img| {
            let refused = host().open(img, INSTANCE, CFG.as_bytes());
            assert!(
                matches!(
                    refused,
                    Err(Refused::Load(LoadError::ManifestKind { .. }))
                ),
                "{image}: {:?}",
                refused.err()
            );
        });
    )+};
}

#[test]
fn an_auth_door_loaded_as_another_kind_is_refused() {
    refused_as_another_kind!(Secret, StoreV4, Hook, Export, Plane, Transport);
}

// A malformed ABI header and failing READY cannot be produced by the conforming GitHub image.
// These doors retain its actual Statement and operations, replacing only the tested field.
#[test]
fn malformed_github_headers_and_a_failing_ready_are_refused() {
    let honest = rendering_of(door).expect("the door renders its Statement");
    for abi in [auth::ABI_VERSION.wrapping_sub(1), auth::ABI_VERSION + 1] {
        let bad = host().open(
            Image::<Auth>::mutant_as(Mutant::of(door).kind_abi(abi), door),
            INSTANCE,
            CFG.as_bytes(),
        );
        assert!(
            matches!(bad, Err(Refused::Load(LoadError::KindAbi { .. }))),
            "{:?}",
            bad.err()
        );
        let packed = host().open(
            Image::<Auth>::mutant(Mutant::of(door).kind_abi(abi)),
            INSTANCE,
            CFG.as_bytes(),
        );
        assert!(
            matches!(packed, Err(Refused::Load(_))),
            "the packer must refuse the malformed ABI"
        );
        let mut stated = honest.clone();
        let at = RENDERING_MAGIC.len() + 8;
        stated[at..at + 4].copy_from_slice(&abi.to_le_bytes());
        let dropped = host().open(
            Image::<Auth>::cdylib_stated(&github_image::cdylib(), &stated),
            INSTANCE,
            CFG.as_bytes(),
        );
        assert!(
            matches!(
                dropped,
                Err(Refused::Load(LoadError::ManifestKindAbi { .. }))
            ),
            "{:?}",
            dropped.err()
        );
    }
    for layout in [0, auth::LAYOUT_FINGERPRINT ^ 1] {
        let bad = host().open(
            Image::<Auth>::mutant_as(Mutant::of(door).layout(layout), door),
            INSTANCE,
            CFG.as_bytes(),
        );
        assert!(
            matches!(bad, Err(Refused::Load(LoadError::KindLayout { .. }))),
            "{:?}",
            bad.err()
        );
        let packed = host().open(
            Image::<Auth>::mutant(Mutant::of(door).layout(layout)),
            INSTANCE,
            CFG.as_bytes(),
        );
        assert!(packed.is_err());
    }
    let restated = host().open(
        Image::<Auth>::mutant_as(Mutant::of(door).version("9.6.0"), door),
        INSTANCE,
        CFG.as_bytes(),
    );
    assert_eq!(
        restated.err(),
        Some(Refused::Load(LoadError::StatementMismatch))
    );
    let before_ready = Mutant::failed_readies();
    let refused = host().open(
        Image::<Auth>::mutant(Mutant::of(door).failing_ready("github test: discovery refused")),
        INSTANCE,
        CFG.as_bytes(),
    );
    assert_eq!(
        refused.err(),
        Some(Refused::Ready(format!(
            "plugin '{NAME}' ready failed: github test: discovery refused"
        )))
    );
    assert_eq!(Mutant::failed_readies() - before_ready, 1);
}

#[test]
fn a_mismatched_statement_is_refused_through_both_doors() {
    let mut bad = rendering_of(door).expect("the door renders its Statement");
    let version = env!("CARGO_PKG_VERSION").as_bytes();
    let at = bad
        .windows(version.len())
        .position(|w| w == version)
        .expect("Statement contains package version");
    bad[at] = b'9';
    busbar_contract::abi::mechanism::rendering::read(&bad)
        .expect("a valid but different Statement");
    // The linked arm states a different Statement than its twin does.
    let linked = host().open(
        Image::<Auth>::mutant_as(Mutant::of(door).version("9.6.0"), door),
        INSTANCE,
        CFG.as_bytes(),
    );
    assert_eq!(
        linked.err(),
        Some(Refused::Load(LoadError::StatementMismatch))
    );
    let dropped = host().open(
        Image::<Auth>::cdylib_stated(&github_image::cdylib(), &bad),
        INSTANCE,
        CFG.as_bytes(),
    );
    assert_eq!(
        dropped.err(),
        Some(Refused::Load(LoadError::StatementMismatch))
    );
}

/// The Statement's needs claim exactly the transports `declares.json` names, and each keeps
/// exactly the reply fields the login reads (`link`, `retry-after`, `x-ratelimit-remaining`,
/// `x-ratelimit-reset`) under `KEEP_NAMED`, as rendered into the image the host reads.
#[test]
fn github_needs_match_its_declares_file_and_keep_the_fields_the_login_reads() {
    let declared: serde_json::Value =
        serde_json::from_str(include_str!("../../auth-github/declares.json")).unwrap();
    let rendered = rendering_of(door).expect("the door renders its Statement");
    let statement = busbar_contract::abi::mechanism::rendering::read(&rendered).unwrap();
    let mut schemes: Vec<_> = statement
        .needs
        .iter()
        .map(|n| n.transport.as_str())
        .collect();
    schemes.sort_by_key(|scheme| *scheme);
    schemes.dedup();
    assert_eq!(
        schemes,
        declared["needs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(statement.needs.len(), 2);
    for need in &statement.needs {
        assert_eq!(
            need.keep_mode,
            busbar_contract::abi::host::conn::connector::KEEP_NAMED
        );
        assert_eq!(
            need.keep_response_headers,
            [
                "link",
                "retry-after",
                "x-ratelimit-remaining",
                "x-ratelimit-reset"
            ]
        );
    }
}

#[test]
fn github_serving_requires_its_connection_table_through_both_doors() {
    let expected = LoadError::NoConnectionTable {
        plugin: NAME.to_owned(),
        needs: 2,
    };
    both_doors(|image, img| {
        let refused = host()
            .conns(ConnTable::NoNeeds)
            .open(img, INSTANCE, CFG.as_bytes());
        assert_eq!(
            refused.err(),
            Some(Refused::Load(expected.clone())),
            "{image}"
        );
    });
    both_doors(|image, img| {
        assert!(
            host().open(img, INSTANCE, CFG.as_bytes()).is_ok(),
            "{image}: probe load remains allowed"
        );
    });
}
