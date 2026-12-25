// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::types::Status;

/// RFC 7636 Appendix B test vector.
const CORE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn v1_state(verifier: &[u8]) -> Vec<u8> {
    let mut state = vec![
        STATE_V1,
        u8::try_from(verifier.len()).expect("a short verifier"),
    ];
    state.extend_from_slice(verifier);
    state
}

#[test]
fn the_state_layout_reads_back_only_its_own_verifier() {
    let state = v1_state(CORE_VERIFIER.as_bytes());
    assert_eq!(state.len(), 45);
    assert_eq!(
        state_verifier(Some(state.as_slice())).ok(),
        Some(CORE_VERIFIER)
    );
    for bad in [
        None,
        Some(&b""[..]),
        Some(&state[..44]),
        Some(&[STATE_V1, VERIFIER_LEN][..]),
    ] {
        let fail = state_verifier(bad).expect_err("refused");
        assert_eq!(fail.status(), Status::REFUSED);
        assert_eq!(fail.code(), busbar_plugin_sdk::auth::SECURITY_CHECK);
    }
}

#[test]
fn a_fetch_limit_is_an_unavailable_failure() {
    let denied = fetch_failed(NeedErr::Denied);
    assert_eq!(
        (denied.status(), denied.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );

    let timeout = fetch_failed(NeedErr::Timeout);
    assert_eq!(
        (timeout.status(), timeout.code()),
        (Status::FAILED, failed::F_TIMEOUT)
    );

    let limit = fetch_failed(NeedErr::Limit);
    assert_eq!(
        (limit.status(), limit.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

fn hop(code: &str, verifier: &str) -> HopSpec {
    let (cfg, _) = settings::read(br#"{"client_id":"client","client_secret":{"$secret":1}}"#)
        .expect("settings");
    crate::build_token_exchange(
        &cfg,
        SecureVec::from(code.as_bytes()),
        "https://client.example/callback",
        verifier,
    )
}

#[test]
fn token_form_is_guarded_and_matches_the_existing_url_encoder() {
    let large = "a +%".repeat(4096);
    for value in ["plain", "a +%&=\r\n", "雪☃", large.as_str()] {
        let hop = hop(value, value);
        let body: SecureVec = token_form(&hop, value.as_bytes()).expect("form");
        let mut expected = url::form_urlencoded::Serializer::new(String::new());
        expected.append_pair("client_id", "client");
        expected.append_pair("code", value);
        expected.append_pair("redirect_uri", "https://client.example/callback");
        expected.append_pair("code_verifier", value);
        expected.append_pair("client_secret", value);
        assert_eq!(body.as_slice(), expected.finish().as_bytes());
        for (_, field) in &hop.form {
            let _: &SecureVec = field;
        }
    }
}

#[test]
fn invalid_client_secret_fails_without_changing_the_hop() {
    let hop = hop("callback-code", "pkce-verifier");
    for secret in [&[0xff][..], &[]] {
        let fail = token_form(&hop, secret).expect_err("a nonempty UTF-8 secret is required");
        assert_eq!(fail.status(), Status::FAILED);
        assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    }
    let body = token_form(&hop, b"bound").expect("valid client secret");
    assert!(body
        .as_slice()
        .windows(b"code=callback-code".len())
        .any(|v| v == b"code=callback-code"));
    assert!(body.as_slice().ends_with(b"&client_secret=bound"));
}

#[test]
fn callback_decoding_preserves_url_lossy_utf8_and_first_code_rules() {
    for query in [
        "?code=a+b%2Bc&code=ignored",
        "code=%FF%C3%A9",
        "c%6Fde=x&error=declined",
        "code",
        "code=%E2%82",
        "code=%GG",
        "error=access%5Fdenied&error=ignored",
    ] {
        let (actual, error) = callback_code(query);
        let mut expected = None;
        let mut expected_error = None;
        for (name, value) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            match name.as_ref() {
                "code" if expected.is_none() => expected = Some(value.into_owned()),
                "error" if expected_error.is_none() => expected_error = Some(value.into_owned()),
                _ => {}
            }
        }
        assert_eq!(
            actual.as_ref().map(SecureVec::as_slice),
            expected.as_deref().map(str::as_bytes)
        );
        assert_eq!(
            error.as_ref().map(SecureVec::as_slice),
            expected_error.as_deref().map(str::as_bytes)
        );
    }
}

#[test]
fn hop_fields_are_held_in_the_shared_secure_owner() {
    // SecureVec is the ABI's one wipe-on-drop byte owner (busbar_plugin_sdk::secure); every form
    // value of an in-flight hop must be one.
    fn shared_secure_owner(_: &SecureVec) {}
    let hop = hop("callback-code", "pkce-verifier");
    for (_, value) in &hop.form {
        shared_secure_owner(value);
    }
}

#[test]
fn token_form_reserves_only_the_encoded_credentials() {
    for value in ["plain", "a +%&=\r\n", "雪☃"] {
        let hop = hop(value, value);
        let body = token_form(&hop, value.as_bytes()).expect("form");
        assert_eq!(
            body.capacity(),
            body.len(),
            "credential custody must not zero unused worst-case escape capacity"
        );
    }
}

#[test]
fn hop_headers_stay_inline_for_oauth_hops_and_spill_above_four() {
    let token_hop = hop("callback-code", "pkce-verifier");
    let token_headers = HopHeaders::build(true, None, token_hop.headers);
    assert_eq!(token_headers.spill.capacity(), 0);
    assert_eq!(
        token_headers.as_slice(),
        &[
            (
                "content-type",
                b"application/x-www-form-urlencoded".as_slice()
            ),
            ("accept", b"application/json".as_slice()),
        ]
    );

    let rest_hop = crate::rest_get("https://api.github.com/user".to_string());
    let rest_headers = HopHeaders::build(false, Some(b"Bearer tok"), rest_hop.headers);
    assert_eq!(rest_headers.spill.capacity(), 0);
    assert_eq!(
        rest_headers.as_slice(),
        &[
            ("authorization", b"Bearer tok".as_slice()),
            ("user-agent", b"busbar".as_slice()),
            ("accept", b"application/vnd.github+json".as_slice()),
        ]
    );

    // Exact 4-entry inline boundary: body + auth + 2 static REST headers.
    let at_cap = HopHeaders::build(true, Some(b"Bearer tok"), crate::REST_HEADERS);
    assert_eq!(at_cap.spill.capacity(), 0);
    assert_eq!(
        at_cap.as_slice(),
        &[
            (
                "content-type",
                b"application/x-www-form-urlencoded".as_slice()
            ),
            ("authorization", b"Bearer tok".as_slice()),
            ("user-agent", b"busbar".as_slice()),
            ("accept", b"application/vnd.github+json".as_slice()),
        ]
    );

    let empty = HopHeaders::build(false, None, &[]);
    assert_eq!(empty.spill.capacity(), 0);
    assert!(empty.as_slice().is_empty());

    // Spill fallback above 4 entries preserves exact order.
    const EXTRA: &[(&str, &str)] = &[("a", "1"), ("b", "2"), ("c", "3")];
    let spilled = HopHeaders::build(true, Some(b"Bearer tok"), EXTRA);
    assert!(!spilled.spill.is_empty());
    assert_eq!(
        spilled.as_slice(),
        &[
            (
                "content-type",
                b"application/x-www-form-urlencoded".as_slice()
            ),
            ("authorization", b"Bearer tok".as_slice()),
            ("a", b"1".as_slice()),
            ("b", b"2".as_slice()),
            ("c", b"3".as_slice()),
        ]
    );
}

struct LogHost {
    logs: std::cell::RefCell<Vec<(u32, String)>>,
}

impl LogHost {
    fn new() -> Self {
        Self {
            logs: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl HostExt for LogHost {
    fn now_ns(&self) -> u64 {
        0
    }
    fn now_s(&self) -> u64 {
        0
    }
    fn mono_ns(&self) -> u64 {
        0
    }
    fn random<const N: usize>(&self) -> Result<[u8; N], busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn random_vec(&self, _len: usize) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn random_into(&self, _buf: &mut [u8]) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn digest_into(
        &self,
        _h: Hash,
        _data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hmac_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _data: &[u8],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hmac_parts_into(
        &self,
        _h: Hash,
        _key: &[u8],
        _parts: &[&[u8]],
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn pbkdf2_sha256_into(
        &self,
        _password: &[u8],
        _salt: &[u8],
        _iterations: u32,
        _out: &mut Digest,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn hash_stream(
        &self,
        _h: Hash,
    ) -> Result<busbar_plugin_sdk::host::HashStream<'_>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn verify(
        &self,
        _sig: busbar_plugin_sdk::host::Sig,
        _key: busbar_plugin_sdk::host::Key<'_>,
        _msg: &[u8],
        _signature: &[u8],
    ) -> Result<bool, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn sign(
        &self,
        _alg: busbar_plugin_sdk::host::SignAlg,
        _pkcs8: &[u8],
        _msg: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_seal(
        &self,
        _key: &[u8],
        _aad: &[u8],
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_open(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
    ) -> Result<busbar_plugin_sdk::host::Plaintext, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_seal_explicit_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _plaintext: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aead_open_into(
        &self,
        _key: &[u8],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _sealed: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn aes_ctr_into(
        &self,
        _key: &[u8],
        _iv: &[u8; 16],
        _data: &[u8],
        _out: &mut Vec<u8>,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn rsa_oaep_sha1_encrypt(
        &self,
        _public: busbar_plugin_sdk::host::Key<'_>,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, busbar_plugin_sdk::host::CryptoErr> {
        Err(busbar_plugin_sdk::host::CryptoErr::Unavailable)
    }
    fn log(&self, level: u32, msg: &str) {
        self.logs.borrow_mut().push((level, msg.to_owned()));
    }
    fn log_error(&self, _level: u32, _error: u16, _msg: &str) {}
    fn log_enabled(&self, _level: u32) -> bool {
        true
    }
    fn deployment_id(&self) -> Option<busbar_plugin_sdk::host::DeploymentId> {
        None
    }
    fn service(
        &self,
        _id: u64,
        _call: &busbar_plugin_sdk::types::Call<'_>,
        _answer: &mut [u8],
    ) -> (busbar_plugin_sdk::types::Status, usize) {
        (busbar_plugin_sdk::types::Status::FAULT, 0)
    }
    fn child<'a>(
        &self,
        _payload: &'a [u8],
    ) -> busbar_plugin_sdk::need::need::NeedFut<'a, busbar_plugin_sdk::host::ChildAnswer> {
        unimplemented!()
    }
}

#[test]
fn truncated_org_list_logs_a_warning_and_non_truncated_stays_silent() {
    let host = LogHost::new();
    warn_if_truncated(&host, false);
    assert!(host.logs.borrow().is_empty());

    warn_if_truncated(&host, true);
    let logs = host.logs.borrow();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, level::WARN);
    assert!(logs[0].1.contains("org list is truncated"), "{}", logs[0].1);
}

#[cfg(feature = "golden")]
mod complete_entry {
    use super::*;
    use busbar_plugin_sdk::auth::{self as aw, tag as atag};
    use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Started};
    use busbar_plugin_sdk::ffi::image::Admitted;
    use busbar_plugin_sdk::ffi::Host;
    use busbar_plugin_sdk::host_side::answer::Answer;
    use busbar_plugin_sdk::host_side::entry;
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
    use busbar_plugin_sdk::host_side::watch::ENTRY_OPEN;
    use busbar_plugin_sdk::records::{Reply, Writer};
    use busbar_plugin_sdk::types::Call;

    struct NoCrypto;
    impl HostCrypto for NoCrypto {
        fn crypto(_: &Req<'_>) -> CryptoOut {
            CryptoOut::written(0, |_| Err(1))
        }
        fn random(_: &mut [u8]) -> Result<(), u32> {
            Err(1)
        }
        fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
            Err(1)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    static HOST: Host = host::<NoCrypto>();
    const SLOT: u32 = 1;
    const MAX_OUT: usize = 64 * 1024;

    fn run_complete(request: &[u8]) -> (Status, u32) {
        let image = Admitted::linked(&PLUGIN).expect("linked image");
        let mut block = vec![0; MAX_OUT];
        let (open_status, inst) =
            entry::guard_fixed(SLOT, ENTRY_OPEN, &mut block, |lease: &mut OutLease<'_>| {
                match image.open::<aw::Marker>(
                    &HOST,
                    br#"{"client_id":"client","client_secret":{"$secret":1}}"#.to_vec(),
                    0,
                    lease,
                ) {
                    OpenAnswer::Done(status, opened) => (status, opened),
                    OpenAnswer::Chain(_) => panic!("unexpected open chain"),
                }
            })
            .expect("open entry guard");
        assert_eq!(open_status, Status::OK);
        let inst = inst.expect("opened instance");

        let slot = aw::slot::login;
        let entry_index = u8::try_from(slot).expect("slot fits in u8");
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request.to_vec());
        let (status, bytes) = entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
                aw::pack::login(0, aw::LOGIN_COMPLETE, b.get(at), |c| f(c))
            };
            let status = match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(_) => panic!("expected immediate refusal or failure, got NEED"),
            };
            (status, lease.with_answer(<[u8]>::to_vec))
        })
        .expect("login entry guard");
        let answer = Answer::parse(status, &bytes).expect("valid answer envelope");
        let (code, _) = answer.fail().expect("expected FAIL record");
        (status, code)
    }

    #[test]
    fn complete_with_empty_code_and_server_error_returns_outage_not_decline() {
        let state = v1_state(CORE_VERIFIER.as_bytes());
        let mut req = Reply::new();
        req.put_text(atag::L_REDIRECT_URI, "https://client.example/callback")
            .expect("redirect_uri");
        req.put_text(atag::L_STATE_KEY, "state-key")
            .expect("state_key");
        req.put_text(atag::L_CALLBACK_QUERY, "?code=&error=server_error")
            .expect("callback_query");
        req.put(atag::L_STATE, &state).expect("state");

        let (status, code) = run_complete(req.as_bytes());
        assert_eq!(status, Status::FAILED);
        assert_eq!(code, failed::F_UNAVAILABLE);
    }

    #[test]
    fn complete_with_code_and_server_error_without_redirect_uri_returns_outage() {
        let state = v1_state(CORE_VERIFIER.as_bytes());
        let mut req = Reply::new();
        req.put_text(atag::L_CALLBACK_QUERY, "?code=abc&error=server_error")
            .expect("callback_query");
        req.put(atag::L_STATE, &state).expect("state");

        let (status, code) = run_complete(req.as_bytes());
        assert_eq!(status, Status::FAILED);
        assert_eq!(code, failed::F_UNAVAILABLE);
    }

    #[test]
    fn complete_with_l_connect_returns_unsupported() {
        let state = v1_state(CORE_VERIFIER.as_bytes());
        let mut req = Reply::new();
        req.put_text(atag::L_REDIRECT_URI, "https://client.example/callback")
            .expect("redirect_uri");
        req.put_text(atag::L_STATE_KEY, "state-key")
            .expect("state_key");
        req.put_text(atag::L_CALLBACK_QUERY, "code=abc&state=state-key")
            .expect("callback_query");
        req.put(atag::L_STATE, &state).expect("state");
        req.put_text(atag::L_CONNECT, "upstream").expect("connect");

        let (status, code) = run_complete(req.as_bytes());
        assert_eq!(status, Status::REFUSED);
        assert_eq!(code, refused::R_UNSUPPORTED);
    }
}
