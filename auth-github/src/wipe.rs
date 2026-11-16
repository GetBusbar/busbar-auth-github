// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bytes that are wiped when they drop: the access token, a reply body that carries it, the form that carries
//! the client secret. (The workspace bans `zeroize::Zeroizing`; this holds its buffer whole and never grows it.)

use zeroize::Zeroize;

/// Secret bytes, zeroed on drop. Built once from a buffer the caller sized; never grown.
pub(crate) struct Wiped(Vec<u8>);

impl Wiped {
    /// Hold `bytes`.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text; a body that is not UTF-8 reads as empty (every parser then fails closed).
    pub(crate) fn text(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// `prefix` then the bytes, in one buffer sized once (the `Authorization` value).
    pub(crate) fn prefixed(&self, prefix: &[u8]) -> Self {
        let mut out = Vec::with_capacity(prefix.len() + self.0.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&self.0);
        Self(out)
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Wiped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wiped(..)")
    }
}
