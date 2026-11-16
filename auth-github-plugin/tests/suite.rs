// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `github` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe test host: the
//! generic cases (describe, open, close, the entry guard, zeroize, `check`'s declared endpoints against the
//! fixture's Needs) on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! The login's hop logic (every answer a GitHub hop can give) is tested sans-IO in the logic crate
//! (`auth-github/src/login/tests.rs`): a login is FETCH needs, which the auth suite's verify cases do not drive.
//! This plugin serves no `verify`, so it has no verify cases.

use busbar_auth_github::PLUGIN;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

/// The operator's settings with the client secret as a reference (the suite binds it to a handle).
const SETTINGS: &[u8] =
    br#"{"client_id":"Iv1.client","client_secret":{"env":"GITHUB_CLIENT_SECRET"}}"#;

/// GitHub Enterprise Server: all three bases, an org-less login.
const GHES: &[u8] = br#"{"client_id":"ent","api_base":"https://ghe.corp.example/api/v3","authorize_base":"https://ghe.corp.example","token_base":"https://ghe.corp.example","fetch_orgs":false,"scopes":["read:user"]}"#;

fn needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.secret("/client_secret", b"the-client-secret");
    needs
}

#[test]
fn the_login_plugin_passes_the_auth_suite() {
    suites::auth(&PLUGIN, SETTINGS, needs(), &[]);
}

#[test]
fn a_ghes_instance_passes_the_auth_suite() {
    suites::auth(&PLUGIN, GHES, FakeNeeds::new(), &[]);
}

/// The settings shape 1.5.5 wrote is the canonical one: `open` hands nothing back, on every load path.
#[test]
fn the_1_5_5_settings_are_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        SETTINGS,
        needs(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// Settings in no shape this plugin knows are refused `R_CONFIG` (`open` writes nothing).
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &br#"{}"#[..],
        br#"{"client_id":""}"#,
        br#"{"client_id":"c","unknown":1}"#,
        br#"{"client_id":"c","scopes":["bad scope"]}"#,
        br#"{"client_id":"c","scopes":["read:user"]}"#,
        br#"{"client_id":"c","api_base":"ftp://api.github.com"}"#,
        br#"[1]"#,
        b"null",
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Refused(R_CONFIG),
        );
    }
}
