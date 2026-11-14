//! The one sanctioned cold module: text built only for an answer that is already a refusal or an
//! error. Every fn is out of line and holds no loop.

/// A reply body that is not UTF-8, re-encoded lossily (U+FFFD for the bad bytes).
#[cold]
#[inline(never)]
pub(crate) fn lossy_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The text of a `Link` field that cannot be read: the replacement character.
#[cold]
#[inline(never)]
pub(crate) fn unreadable_link() -> String {
    String::from('\u{fffd}')
}

/// An owned copy of a fixed header name or value, for the field list of one hop.
#[cold]
#[inline(never)]
pub(crate) fn field_bytes(text: &[u8]) -> Vec<u8> {
    text.to_vec()
}
