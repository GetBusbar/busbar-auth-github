// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that plugin source files do not reference raw `busbar_plugin_sdk` wire modules or types directly.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for i in 0..toks.len() {
        if toks[i].1 == Tok::Word(ROOT.into()) && toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path)
        {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        }
    }
    found
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, found)
            } else {
                at + 1
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut hashes = 0;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if chars.next_if_eq(&'"').is_some() {
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    if word == "r" && hashes == 1 {
                        // Leave the identifier itself for the next iteration.
                        continue;
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

/// Scans in-memory sources as one crate; the files are named `f0.rs`, `f1.rs` and so on.
fn named(files: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (i, src) in files.iter().enumerate() {
        for (line, sdk_path) in scan(src) {
            found.push(format!("f{i}.rs:{line}: names `{sdk_path}`"));
        }
    }
    found
}

#[test]
fn raw_identifiers_do_not_hide_sdk_paths() {
    let src = r##"let r#type = r#"busbar_plugin_sdk::ffi"#;
use busbar_plugin_sdk::records;
let _ = br#"busbar_plugin_sdk::wire"#;
use r#busbar_plugin_sdk::r#bridge;"##;
    assert_eq!(
        scan(src),
        [
            (2, "busbar_plugin_sdk::records".to_owned()),
            (4, "busbar_plugin_sdk::bridge".to_owned()),
        ]
    );
}

#[test]
fn the_scan_finds_a_wire_path_however_it_is_named() {
    let cases: &[&[&str]] = &[
        &["use busbar_plugin_sdk::records::tag;"],
        &["use ::busbar_plugin_sdk::bridge;"],
        &["use busbar_plugin_sdk::{fail::Fail, secret::tag};"],
        &["fn f() { let _ = busbar_plugin_sdk::Status::Ok; }"],
        &["use busbar_plugin_sdk::*;"],
        &["use busbar_plugin_sdk::{fail::Fail, *};"],
        &["use busbar_plugin_sdk::need::*;"],
        &["use busbar_plugin_sdk as sdk; use sdk::ffi::X;"],
        &["use busbar_plugin_sdk::{self as sdk}; fn f() -> sdk::Status { todo!() }"],
        &["use busbar_plugin_sdk::auth as aw; fn f() { let _ = aw::tag::X; }"],
        &["use busbar_plugin_sdk::auth; fn f() { let _ = auth::tag::X; }"],
        &["use busbar_plugin_sdk::need::{self}; fn f(_: need::ChainBytes) {}"],
        &["extern crate busbar_plugin_sdk as sdk; use sdk::records;"],
        &["use busbar_plugin_sdk as sdk; use sdk as again; use again::ffi;"],
        &[
            "pub use busbar_plugin_sdk as sdk;",
            "use crate::sdk::{wire};",
        ],
        &["use r#busbar_plugin_sdk as r#sdk; use r#sdk::r#records;"],
        &[r#"const S: &str = r"\"; use busbar_plugin_sdk::records::tag;"#],
        &[r#"const S: &[u8] = br"\"; use busbar_plugin_sdk::records::tag;"#],
        &[r#"const S: &CStr = cr"\"; use busbar_plugin_sdk::records::tag;"#],
    ];
    let missed: Vec<_> = cases
        .iter()
        .filter(|files| named(files).is_empty())
        .collect();
    assert!(missed.is_empty(), "not found: {missed:#?}");
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
