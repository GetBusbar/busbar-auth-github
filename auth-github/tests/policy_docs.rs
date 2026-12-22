// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that the dependency policy prose agrees with the manifests it describes.

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `.busbar-ref` holds a tag name in the tree; the only commit pin is Cargo.lock. The `RENDERED by` header paragraphs
/// belong to `busbar-release plugin heal`, so no claim listed here is one of theirs.
#[test]
fn the_docs_do_not_call_the_engine_tag_a_commit() {
    let mut stale = Vec::new();
    for rel in ["CONTRIBUTING.md", "Cargo.toml", "auth-github/Cargo.toml"] {
        let text = read(rel);
        for claim in [
            "commit in `.busbar-ref`",
            "use the pin in `.busbar-ref`",
            "pinned by git rev",
        ] {
            if text.contains(claim) {
                stale.push(format!("{rel}: {claim}"));
            }
        }
    }
    assert!(stale.is_empty(), "{stale:#?}");
}

/// The tree holds the tag in `.busbar-ref`; CI replaces it with the commit Cargo.lock resolved the tag to.
/// The prose names the tag in both cases.
#[test]
fn contributing_names_the_engine_tag() {
    let lock = read("Cargo.lock");
    let commit = lock
        .split_once("?tag=engine-green#")
        .and_then(|(_, rest)| rest.split('"').next())
        .expect("Cargo.lock resolves the engine-green tag");
    assert!(
        commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit()),
        "Cargo.lock pins no full commit: {commit}"
    );
    let file = read(".busbar-ref");
    let pin = file.trim();
    assert!(
        pin == "engine-green" || pin == commit,
        ".busbar-ref holds {pin}, neither engine-green nor the locked commit {commit}"
    );
    assert!(
        read("CONTRIBUTING.md").contains("`engine-green`"),
        "CONTRIBUTING.md does not name `engine-green`"
    );
}

#[test]
fn the_ed25519_ruling_names_the_workspace_major() {
    let manifest = read("Cargo.toml");
    let major = manifest
        .lines()
        .find_map(|l| l.strip_prefix("ed25519-dalek = { version = \""))
        .and_then(|v| v.split(['.', '"']).next())
        .expect("the workspace table has an ed25519-dalek row");
    let deny = read("deny.toml");
    let ruled: Vec<&str> = deny
        .split("ed25519-dalek ")
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .filter(|digits| !digits.is_empty())
        .collect();
    assert!(!ruled.is_empty(), "deny.toml states no ed25519-dalek major");
    assert!(
        ruled.iter().all(|m| *m == major),
        "the workspace declares ed25519-dalek {major}; deny.toml says {ruled:?}"
    );
}
