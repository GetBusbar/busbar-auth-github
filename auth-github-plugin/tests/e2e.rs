// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-SIDE admission test for the GitHub login plugin: core's published `busbar` (`BUSBAR_BIN`)
//! is pointed at a plugins directory holding only this plugin's real `busbar-plugin-pack` archive and
//! a minimal configuration, and `busbar --list-plugins` must admit it: ready, `kind: auth`, with the
//! name and alias this plugin states.
//!
//! This is core's own admission, store-free: `--validate` and a full boot also require a store
//! plugin (core's published binary links none), and a plugin relies only on core, so they are not
//! used here. The full-boot login flow belongs to the QA integration suite (GetBusbar/busbar #217).

/// The actual busbar binaries: core's published `busbar` at `.busbar-ref` (`BUSBAR_BIN`) and its
/// `busbar-plugin-pack` (`BUSBAR_PLUGIN_PACK_BIN`), both exported by plugin CI. Either unset is a
/// FAILURE, never a skip.
fn build_real_binaries() -> (std::path::PathBuf, std::path::PathBuf) {
    let named = |var: &str| {
        let path = std::path::PathBuf::from(std::env::var_os(var).unwrap_or_else(|| {
            panic!("{var} is unset: plugin CI exports the actual busbar binaries at .busbar-ref")
        }));
        assert!(
            path.is_absolute() && path.is_file(),
            "{var} must name an existing absolute binary"
        );
        path
    };
    (named("BUSBAR_BIN"), named("BUSBAR_PLUGIN_PACK_BIN"))
}

#[path = "support/github_image.rs"]
mod github_image;

/// Pack the plugin cdylib into a real archive via the real `busbar-plugin-pack` (alias `github`).
fn pack_plugin(pack_bin: &std::path::Path, so: &std::path::Path, out: &std::path::Path) {
    let status = std::process::Command::new(pack_bin)
        .args([
            "pack",
            "--lib",
            so.to_str().unwrap(),
            "--name",
            "busbar-auth-github",
            "--alias",
            "github",
            "--kind",
            "auth",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "github plugin-side admission test",
            "--license",
            "Apache-2.0",
            "--out",
            out.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .env_remove("BUSBAR_SIGN_KEY")
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
}

/// The test's scratch directory, removed when it drops.
struct Scratch(std::path::PathBuf);

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// THE plugin-side proof: core's own `--list-plugins` admits the real archive of this plugin.
#[test]
fn github_plugin_is_admitted_by_core() {
    let so_path = github_image::cdylib();
    let (busbar_bin, pack_bin) = build_real_binaries();
    let work = Scratch(std::env::temp_dir().join(format!(
        "busbar-github-admit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&work.0).expect("exclusively create the fixture directory");
    let plugins_dir = work.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    pack_plugin(
        &pack_bin,
        &so_path,
        &plugins_dir.join("busbar-auth-github.tar.gz"),
    );
    // core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_unsigned: true\n",
            plugins_dir.display()
        ),
    )
    .unwrap();

    let output = std::process::Command::new(&busbar_bin)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    let row = said
        .lines()
        .find(|line| line.contains("busbar-auth-github.tar.gz"))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"));
    let columns: Vec<&str> = row.split_whitespace().collect();
    assert!(
        columns.contains(&"busbar-auth-github")
            && columns.contains(&"github")
            && columns.contains(&"auth"),
        "core reads the plugin's name, alias and kind: {row}"
    );
    assert!(
        columns.contains(&"ready"),
        "core admits the plugin (status ready): {row}"
    );
}
