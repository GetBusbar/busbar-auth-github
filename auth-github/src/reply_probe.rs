// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REPLY PROBES: the members of a `/user` reply and of a `/user/orgs` page the login reads,
//! taken in one walk of the body without building its `serde_json::Value` document (a 100-entry
//! org page is ~100 KiB and was ~2,800 allocations as a document).
//!
//! Each probe answers what decoding the body as a [`serde_json::Value`] and reading those members
//! would: every value is visited through the same `deserialize_any` the `Value` decoder uses (so
//! numbers, strings, escapes, nesting depth and trailing bytes are judged by `serde_json` exactly as
//! there), a repeated member is the last one, and a number is read as `Value::as_u64` reads it
//! (with `arbitrary_precision` too, where it arrives as `serde_json`'s private number map). The map
//! keys the `Value` decoder treats specially by content (the private number and raw-value tokens)
//! are left to that decoder when the BODY names them: the probe answers [`Unsure`], and the caller
//! decodes the `Value` as before.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

/// The map keys `serde_json`'s `Value` decoder classifies by content.
const PRIVATE_KEYS: [&str; 2] = [
    "$serde_json::private::Number",
    "$serde_json::private::RawValue",
];

/// The probe cannot answer as the `Value` decoder would (the body names a private key): decode
/// the `Value`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unsure;

/// What a probe walk carries down: the body's addresses (a private key borrowed from inside them is
/// the body's own) and where an [`Unsure`] is recorded (a walk stopped by an error is otherwise a
/// document the `Value` decoder refuses, or one whose answer is already `None`).
#[derive(Clone, Copy)]
struct Ctx<'u> {
    lo: usize,
    hi: usize,
    unsure: &'u Cell<bool>,
}

impl Ctx<'_> {
    fn inside(self, s: &str) -> bool {
        (self.lo..self.hi).contains(&(s.as_ptr() as usize))
    }
}

/// Walk `body` (already trimmed) with `seed`: `Ok(answer)`, `Ok(None)` when `serde_json` refuses
/// the body or the seed found the answer is none, `Err(Unsure)` when it is the `Value` decoder's.
fn probe<'de, T, S>(body: &'de str, unsure: &Cell<bool>, seed: S) -> Result<Option<T>, Unsure>
where
    S: DeserializeSeed<'de, Value = Option<T>>,
{
    let mut de = serde_json::Deserializer::from_str(body);
    let found = seed.deserialize(&mut de);
    if unsure.get() {
        return Err(Unsure);
    }
    match found {
        Ok(found) if de.end().is_ok() => Ok(found),
        _ => Ok(None),
    }
}

fn ctx<'u>(body: &str, unsure: &'u Cell<bool>) -> Ctx<'u> {
    let lo = body.as_ptr() as usize;
    Ctx {
        lo,
        hi: lo + body.len(),
        unsure,
    }
}

/// The `/user` members the login reads, each the last of its name.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct UserMembers<'de> {
    pub login: Option<Scalar<'de>>,
    pub id: Option<Scalar<'de>>,
    pub name: Option<Scalar<'de>>,
}

/// A `/user` body's `login`, `id` and `name` members: `Ok(None)` when the body is no JSON object
/// (or `serde_json` refuses it); a number's map (`arbitrary_precision`) has none of them.
pub(crate) fn user(body: &str) -> Result<Option<UserMembers<'_>>, Unsure> {
    let unsure = Cell::new(false);
    let c = ctx(body, &unsure);
    probe(body, &unsure, UserSeed(c))
}

/// A `/user/orgs` page's org ids, appended to `into` (every entry an object whose last `login`
/// passes `login_ok` and whose last `id` is a positive integer, at most `max` entries): `Ok(None)`
/// when the page is refused. On `Ok(None)` and `Err(Unsure)` `into` is left as it was.
pub(crate) fn org_ids(
    body: &str,
    max: usize,
    login_ok: fn(&str) -> bool,
    into: &mut Vec<u64>,
) -> Result<Option<()>, Unsure> {
    let unsure = Cell::new(false);
    let c = ctx(body, &unsure);
    let mark = into.len();
    let found = probe(
        body,
        &unsure,
        OrgsSeed {
            c,
            max,
            login_ok,
            into: &mut *into,
        },
    );
    if !matches!(found, Ok(Some(()))) {
        into.truncate(mark);
    }
    found
}

/// One member value as the login reads it.
#[derive(Debug, PartialEq)]
pub(crate) enum Scalar<'de> {
    /// A string.
    Str(Cow<'de, str>),
    /// A number, as `Value::as_u64` reads it.
    Num(Option<u64>),
    /// Anything else (walked, unread).
    Other,
}

impl Scalar<'_> {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Scalar::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Scalar::Num(n) => *n,
            _ => None,
        }
    }
}

/// A map key: which of `names` it is, `None` for another. A private key the body itself names
/// (borrowed from inside it, or decoded from escapes) is the `Value` decoder's: [`Unsure`]. One
/// from outside it is `serde_json`'s own (an arbitrary-precision number's map): `Marker`.
struct Key<'u, 'n> {
    c: Ctx<'u>,
    names: &'n [&'static str],
}

#[derive(Clone, Copy, PartialEq)]
enum KeyIs {
    Name(usize),
    Marker,
    Other,
}

impl<'de> DeserializeSeed<'de> for Key<'_, '_> {
    type Value = KeyIs;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<KeyIs, D::Error> {
        de.deserialize_str(self)
    }
}

impl Key<'_, '_> {
    fn named(&self, s: &str) -> KeyIs {
        self.names
            .iter()
            .position(|n| *n == s)
            .map_or(KeyIs::Other, KeyIs::Name)
    }
    fn unsure<E: serde::de::Error>(&self) -> E {
        self.c.unsure.set(true);
        E::custom("left to the Value decoder")
    }
}

impl<'de> Visitor<'de> for Key<'_, '_> {
    type Value = KeyIs;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map key")
    }
    fn visit_borrowed_str<E: serde::de::Error>(self, s: &'de str) -> Result<KeyIs, E> {
        if PRIVATE_KEYS.contains(&s) {
            if self.c.inside(s) {
                return Err(self.unsure());
            }
            return Ok(KeyIs::Marker);
        }
        Ok(self.named(s))
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<KeyIs, E> {
        if PRIVATE_KEYS.contains(&s) {
            return Err(self.unsure());
        }
        Ok(self.named(s))
    }
    fn visit_string<E: serde::de::Error>(self, s: String) -> Result<KeyIs, E> {
        self.visit_str(&s)
    }
}

/// Any value, walked as the `Value` decoder visits it, nothing kept.
#[derive(Clone, Copy)]
struct Walk<'u>(Ctx<'u>);

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_borrowed_str<E>(self, _: &'de str) -> Result<(), E> {
        Ok(())
    }
    fn visit_string<E>(self, _: String) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map
            .next_key_seed(Key {
                c: self.0,
                names: &[],
            })?
            .is_some()
        {
            map.next_value_seed(self)?;
        }
        Ok(())
    }
}

/// One member value, kept as a [`Scalar`] (a string borrowed when it has no escapes).
struct Take<'u>(Ctx<'u>);

impl<'de> DeserializeSeed<'de> for Take<'_> {
    type Value = Scalar<'de>;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Scalar<'de>, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Take<'_> {
    type Value = Scalar<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_borrowed_str<E>(self, s: &'de str) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Str(Cow::Borrowed(s)))
    }
    fn visit_str<E>(self, s: &str) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Str(Cow::Owned(s.to_owned())))
    }
    fn visit_string<E>(self, s: String) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Str(Cow::Owned(s)))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Num(Some(n)))
    }
    // `Value` keeps a non-negative i64 as a positive integer; a negative one has no u64.
    fn visit_i64<E>(self, n: i64) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Num(u64::try_from(n).ok()))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Num(None))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Other)
    }
    fn visit_unit<E>(self) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Other)
    }
    fn visit_none<E>(self) -> Result<Scalar<'de>, E> {
        Ok(Scalar::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Scalar<'de>, A::Error> {
        Walk(self.0).visit_seq(seq).map(|()| Scalar::Other)
    }
    /// An object, or (`arbitrary_precision`) `serde_json`'s number map: its one member is the
    /// number's text, read as the `Value` decoder's `as_u64` reads it (`str::parse`).
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Scalar<'de>, A::Error> {
        let key = Key {
            c: self.0,
            names: &[],
        };
        match map.next_key_seed(key)? {
            None => return Ok(Scalar::Other),
            Some(KeyIs::Marker) => {
                let text: String = map.next_value()?;
                let n = Scalar::Num(text.parse::<u64>().ok());
                // The number map has the one member; anything after it is walked as any map's.
                Walk(self.0).visit_map(map)?;
                return Ok(n);
            }
            Some(_) => map.next_value_seed(Walk(self.0))?,
        }
        Walk(self.0).visit_map(map).map(|()| Scalar::Other)
    }
}

/// The members `names` of one object, each the last of its name. A number map
/// (`arbitrary_precision`) names none of them, as the number it is has no members.
fn members<'de, A: MapAccess<'de>, const N: usize>(
    c: Ctx<'_>,
    names: &[&'static str; N],
    mut map: A,
) -> Result<[Option<Scalar<'de>>; N], A::Error> {
    let mut found: [Option<Scalar<'de>>; N] = std::array::from_fn(|_| None);
    while let Some(key) = map.next_key_seed(Key { c, names })? {
        match key {
            KeyIs::Name(i) => found[i] = Some(map.next_value_seed(Take(c))?),
            KeyIs::Marker | KeyIs::Other => map.next_value_seed(Walk(c))?,
        }
    }
    Ok(found)
}

/// The top-level `/user` value.
struct UserSeed<'u>(Ctx<'u>);

const USER_NAMES: [&str; 3] = ["login", "id", "name"];

impl<'de> DeserializeSeed<'de> for UserSeed<'_> {
    type Value = Option<UserMembers<'de>>;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

/// Every non-object top level: walked (a document `serde_json` refuses stays refused), no user.
macro_rules! walked_none {
    () => {
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_borrowed_str<E>(self, _: &'de str) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_string<E>(self, _: String) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
    };
}

impl<'de> Visitor<'de> for UserSeed<'_> {
    type Value = Option<UserMembers<'de>>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    walked_none!();
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        Walk(self.0).visit_seq(seq).map(|()| None)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let [login, id, name] = members(self.0, &USER_NAMES, map)?;
        Ok(Some(UserMembers { login, id, name }))
    }
}

/// The top-level `/user/orgs` value.
struct OrgsSeed<'u, 'v> {
    c: Ctx<'u>,
    max: usize,
    login_ok: fn(&str) -> bool,
    into: &'v mut Vec<u64>,
}

const ORG_NAMES: [&str; 2] = ["login", "id"];

impl<'de> DeserializeSeed<'de> for OrgsSeed<'_, '_> {
    type Value = Option<()>;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for OrgsSeed<'_, '_> {
    type Value = Option<()>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    walked_none!();
    /// A non-array top level (a number map included) is no page: walked, refused.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        Walk(self.c).visit_map(map).map(|()| None)
    }
    /// Each entry is judged as it ends. The answer is `None` as soon as one entry is refused or the
    /// page passes `max`, whatever follows, so the walk stops there (an error the caller reads as
    /// the refused page, unless a private key left it to the decoder first).
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut n = 0usize;
        while let Some(id) = seq.next_element_seed(OrgSeed {
            c: self.c,
            login_ok: self.login_ok,
        })? {
            n += 1;
            match id {
                Some(id) if n <= self.max => self.into.push(id),
                _ => return Err(A::Error::custom("the page is refused")),
            }
        }
        Ok(Some(()))
    }
}

/// One `/user/orgs` entry: its positive `id` when it is an object whose `login` passes.
struct OrgSeed<'u> {
    c: Ctx<'u>,
    login_ok: fn(&str) -> bool,
}

impl<'de> DeserializeSeed<'de> for OrgSeed<'_> {
    type Value = Option<u64>;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for OrgSeed<'_> {
    type Value = Option<u64>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    walked_none!();
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        Walk(self.c).visit_seq(seq).map(|()| None)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        let [login, id] = members(self.c, &ORG_NAMES, map)?;
        if !login
            .as_ref()
            .and_then(Scalar::as_str)
            .is_some_and(self.login_ok)
        {
            return Ok(None);
        }
        Ok(id.as_ref().and_then(Scalar::as_u64).filter(|id| *id != 0))
    }
}

#[cfg(test)]
#[path = "reply_probe_tests.rs"]
mod tests;
