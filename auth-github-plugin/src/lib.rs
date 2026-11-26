// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The GitHub OAuth plugin exports the logic crate's `PLUGIN` header as its only symbol,
//! `busbar_plugin`, and exposes REDIRECT login through plugin ABI 3. It resolves the client secret
//! through a host-provided handle and uses FETCH for the token exchange and the `/user` and
//! `/user/orgs` requests.
//!
//! Hosted sign-in needs a provider `browser_login` block, `authorize_base`, and top-level
//! `public_url` and `auth.signing_key` settings.
//! Hosted sign-in requires a compatible host that serves native login, protects the plugin's
//! verifier-bearing STATE server-side, and returns it for the matching callback.
//!
//! This crate cannot `forbid(unsafe_code)`: `export!`'s one `#[unsafe(no_mangle)]` attribute is the only
//! `unsafe` token a plugin crate carries. The logic crate holds no `unsafe` and exports nothing, so a build that
//! links it carries no symbol.

#![deny(missing_docs)]

busbar_plugin_abi::export!(busbar_auth_github::PLUGIN);
