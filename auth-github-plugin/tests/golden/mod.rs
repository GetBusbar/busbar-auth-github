// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire golden test recorder for an auth plugin image with deterministic host crypto (`Fixed`).

use std::fmt::Write as _;

use busbar_plugin_sdk::auth as aw;
use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::{alg, Host};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::types::{Call, Status};

/// Deterministic host crypto: digests/MACs truncate or zero-pad `key || data`; random fills 0x5a.
struct Fixed;

fn fixed(len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = parts.concat();
    out.resize(len, 0);
    out
}

fn out_len(alg_id: u32) -> Option<usize> {
    match alg_id {
        alg::SHA256 | alg::HMAC_SHA256 | alg::PBKDF2_HMAC_SHA256 => Some(32),
        alg::SHA384 | alg::HMAC_SHA384 => Some(48),
        alg::SHA512 | alg::HMAC_SHA512 => Some(64),
        alg::SHA1 | alg::HMAC_SHA1 => Some(20),
        alg::MD5 => Some(16),
        _ => None,
    }
}

impl HostCrypto for Fixed {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        match out_len(r.alg) {
            Some(n) => {
                let bytes = fixed(n, &[r.key, r.data]);
                CryptoOut::written(n, |o| {
                    o.copy_from_slice(&bytes);
                    Ok(())
                })
            }
            None if (alg::VERIFY_RS256..alg::SIGN_RS256).contains(&r.alg) => {
                CryptoOut::written(0, |_| if r.aux == r.data { Ok(()) } else { Err(1) })
            }
            None => CryptoOut::written(r.data.len(), |o| {
                o.copy_from_slice(r.data);
                Ok(())
            }),
        }
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        out.fill(0x5a);
        Ok(())
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        let mut all = vec![key];
        all.extend_from_slice(parts);
        let mut out = [0; 32];
        out.copy_from_slice(&fixed(32, &all));
        Ok(out)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<Fixed>();

const MAX_OUT: usize = 16 << 20;

/// Entry owner slot for `entry::guard_fixed` so host `random`/`crypto` serve calls and reclaim arena memory on exit.
const SLOT: u32 = 1;

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn cross(
    log: &mut String,
    label: &str,
    entry_index: u8,
    f: impl FnOnce(&mut OutLease) -> Status,
) -> Vec<u8> {
    let mut block = vec![0; MAX_OUT];
    let (status, bytes) = entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran");
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// Zero out the per-run heap address in `open` INSTANCE records so transcripts are deterministic.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    if label != "open" && !label.starts_with("open.") {
        return bytes;
    }
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}
pub enum AuthCall {
    Login(u32, Vec<u8>),
}

pub fn auth(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    calls: &[AuthCall],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", ENTRY_DESCRIBE, |lease| {
        image.describe(&HOST, lease)
    });
    let open = |label: &str, flags, log: &mut String, answer: &mut dyn FnMut(&[u8]) -> Vec<u8>| {
        let (mut inst, mut chain) = (None, None);
        let mut need = cross(log, label, ENTRY_OPEN, |lease| {
            match image.open::<aw::Marker>(&HOST, settings.to_vec(), flags, lease) {
                OpenAnswer::Done(status, opened) => {
                    inst = opened;
                    status
                }
                OpenAnswer::Chain(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(
                log,
                &format!("{label}.{step}"),
                ENTRY_RESUME,
                |lease| match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, opened) => {
                        done = true;
                        inst = opened;
                        status
                    }
                },
            );
            if done {
                chain = None;
            }
        }
        inst
    };
    open("check", OPEN_DRY_RUN, &mut log, &mut answer);
    let inst = open("open", 0, &mut log, &mut answer);
    let Some(inst) = inst else { return log };
    for (n, call) in calls.iter().enumerate() {
        let AuthCall::Login(step, request) = call;
        let (label, slot) = ("login", aw::slot::login);
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request.clone());
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), method(slot), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
                aw::pack::login(0, *step, b.get(at), |c| f(c))
            };
            match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for i in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(
                &mut log,
                &format!("{label}.{n}.{i}"),
                ENTRY_RESUME,
                |lease| match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                },
            );
            if done {
                chain = None;
            }
        }
    }
    log
}

/// Build one 8-byte-padded native-endian `NEED_RES` record; non-zero status omits payload.
pub fn need_res(op: u32, status: u32, a: u64, data0: &[u8], pairs1: &[(&str, &[u8])]) -> Vec<u8> {
    let ok = status == 0;
    let mut data1 = Vec::new();
    for (name, value) in pairs1.iter().filter(|_| ok) {
        let body = 8 + name.len() + value.len();
        data1.extend_from_slice(&tag::PAIR.to_ne_bytes());
        data1.extend_from_slice(&[0, 0]);
        data1.extend_from_slice(&(body as u32).to_ne_bytes());
        data1.extend_from_slice(&(name.len() as u32).to_ne_bytes());
        data1.extend_from_slice(&[0; 4]);
        data1.extend_from_slice(name.as_bytes());
        data1.extend_from_slice(value);
        data1.resize(data1.len().next_multiple_of(8), 0);
    }
    let (a, data0) = if ok { (a, data0) } else { (0, &[][..]) };
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(&data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}
