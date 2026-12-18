# Contributing to busbar-auth-github

Thanks for your interest in improving `busbar-auth-github`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `auth-github/` holds the plugin's logic and `auth-github-plugin/` is the thin `cdylib` that packages it as a droppable `kind: auth` plugin. busbar itself is a git dependency
named by the tag in `.busbar-ref` (`engine-green`); the commit it resolved to is pinned only in
`Cargo.lock`, which `--locked` builds hold. Re-resolving the lock follows the tag.
The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the engine named by the tag in `.busbar-ref`. It runs formatting,
strict Clippy, dependency checks and this repository's ordinary Rust tests. CI builds the
plugin's cdylib and exposes its absolute path as `BUSBAR_PLUGIN_CDYLIB`. The auth and migration conformance cases (`testing/conformance/cases.toml`) run in CI through
`busbar-plugin-conformance` (the busbar-release runner, crate `crates/busbar-release-plugin-conformance`) against the built image.

Keep product assertions in this repository. Retain negative cases that distinguish a refused input
or failed operation from success. Conformance suites in `testing/conformance/suites.tsv` invoke the
CI-generated `.busbar-kind-suite` script against the built plugin image.
Configure any real service backends and existing test-only features in this repository's registry
entry. Test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Release trust file

`release/allowed_signers` is a byte copy of the engine's file, and the publish gate refuses a release
while it differs from the owner's trust file by even one byte. Never edit it here alone, comments
included; it changes everywhere at once. One key is enrolled today, `busbar-release-2026a`, under the
`busbar-release` and `git` namespaces, so the header's "EMPTY UNTIL THE KEY CEREMONY" is out of date.
No other key verifies, including the backup key the header mentions. If the enrolled key is lost, no
release can be signed until the owner adds a replacement key to the trust file and to every copy.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-auth-github-plugin --lib
cargo test --release --workspace --locked
```

The README's Development section describes the unit tests and conformance suite. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
