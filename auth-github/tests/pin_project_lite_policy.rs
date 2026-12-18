//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

/// Cargo supplies valid SemVer. Against a stable floor we only need the numeric core and
/// whether it is a prerelease. Build metadata has no precedence, even when it contains '-'.
fn meets_floor(version: &str) -> bool {
    let version = version.split_once('+').map_or(version, |(v, _)| v);
    let (core, stable) = version
        .split_once('-')
        .map_or((version, true), |(v, _)| (v, false));
    let mut parts = core.split('.').map(str::parse::<u64>);
    let (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    (major, minor, patch, stable) >= (0, 2, 19, true)
}

#[test]
fn stable_floor_respects_prerelease_and_build_precedence() {
    for version in ["0.2.18", "0.2.19-rc.1", "0.2.19-alpha+build", "0.2"] {
        assert!(!meets_floor(version), "{version}");
    }
    for version in ["0.2.19", "0.2.19+build-1", "0.2.20-rc.1", "1.0.0"] {
        assert!(meets_floor(version), "{version}");
    }
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"pin-project-lite\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert!(
                meets_floor(version),
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
