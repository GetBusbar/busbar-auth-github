// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **GitHub-OAuth login module as a droppable busbar plugin**: the logic crate's `PLUGIN` header,
//! exported as this image's ONE symbol, `busbar_plugin` (`export!`). Build it, drop the packed tarball into
//! the engine's plugins folder, name `github` in `auth.chain` with a `browser_login` block, and configure the
//! module's settings. The plugin holds its client secret as a handle core's custody answers and runs the token
//! exchange and the `/user` and `/user/orgs` reads over FETCH needs.
//!
//! This crate cannot `forbid(unsafe_code)`: `export!`'s one `#[unsafe(no_mangle)]` attribute is the only
//! `unsafe` token a plugin crate carries. The logic crate holds no `unsafe` and exports nothing, so a build that
//! links it carries no symbol.

#![deny(missing_docs)]

busbar_plugin_abi::export!(busbar_auth_github::PLUGIN);
