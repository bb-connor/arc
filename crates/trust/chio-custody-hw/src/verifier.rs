//! WebAuthn assertion verifier.
//!
//! [`PasskeyVerifier`] wraps the `webauthn-rs` 0.6 relying-party surface so
//! the rest of the chio workspace can verify a passkey assertion through a
//! single fail-closed entry point. The verifier keeps the underlying
//! [`Webauthn`] instance opaque; callers do not get to bypass the wrapper.
//!
//! # Trust contract
//!
//! `verify_assertion(challenge_state, assertion)` returns
//! `Ok(VerifiedAssertion)` only if `webauthn-rs` accepts the assertion under
//! the configured relying-party id, origin, and previously-issued
//! [`PasskeyAuthentication`] state. Every error path returns a typed
//! [`CustodyError`] whose `urn()` is the
//! `urn:chio:error:custody:assertion-rejected` row in
//! `spec/errors/registry.yaml`.
//!
//! # Replay resistance
//!
//! The verifier owns a per-credential nonce store keyed on
//! `(credential_id, challenge)`, where the challenge is the WebAuthn
//! challenge bound into the assertion's `clientDataJSON`. After
//! `webauthn-rs` accepts the assertion, the verifier records the
//! `(credential_id, challenge)` pair; presenting the SAME assertion a
//! second time fails closed with [`CustodyError::ReplayDetected`]. This
//! defends against assertion replay even when an attacker captures a
//! valid assertion in flight, complementing the issuer-side nonce store
//! (the two stores guard different boundaries: the verifier guards the
//! WebAuthn ceremony, the issuer guards capability minting).
//!
//! The store is injectable so a clustered deployment can replace the
//! default in-memory store with a durable / shared one; a fresh verifier
//! ships with an [`InMemoryPasskeyNonceStore`] so replay resistance is on
//! by default. The recorded retention bound is the verifier clock plus a
//! conservative window (see [`PasskeyVerifier::verify_assertion`]).

#[cfg(feature = "passkey")]
use std::sync::Arc;

#[cfg(feature = "passkey")]
use crate::error::CustodyError;
#[cfg(feature = "passkey")]
use crate::nonce_store::{
    InMemoryPasskeyNonceStore, PasskeyNonceStore, RecordOutcome, DEFAULT_CLOCK_SKEW_SECONDS,
};
#[cfg(feature = "passkey")]
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, Url, Webauthn};
#[cfg(feature = "passkey")]
use webauthn_rs::WebauthnBuilder;

/// Output of a successful assertion verification.
///
/// The shape carries only the bytes that downstream code needs to mint a
/// capability: the WebAuthn credential id (base64url-encoded) and the
/// user-verification bit the relying party observed. The full
/// `webauthn-rs` `AuthenticationResult` is intentionally not re-exported so
/// callers cannot accidentally couple to upstream churn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    /// Base64url-encoded WebAuthn credential id. Stable across assertions.
    pub credential_id_b64: String,
    /// True if the authenticator reported a user verification (PIN, biometric, ...) check.
    pub user_verified: bool,
}

/// Verifier-side replay retention window, in seconds.
///
/// A WebAuthn challenge is single-use within one authentication ceremony.
/// `webauthn-rs` pins a five-minute authenticator timeout
/// (`DEFAULT_AUTHENTICATOR_TIMEOUT`), so a recorded `(credential_id,
/// challenge)` pair only needs to be retained long enough to cover a late
/// replay of a ceremony that could still have been accepted. We retain
/// for the five-minute ceremony window plus the standard clock-skew
/// tolerance, which is bounded and matches the capability lifetime the
/// issuer side already uses. Beyond this window the underlying challenge
/// is dead at the WebAuthn layer, so a stale record can be GC'd.
#[cfg(feature = "passkey")]
pub const VERIFIER_REPLAY_RETENTION_SECONDS: i64 = 300;

/// Thin wrapper over a `webauthn-rs` relying-party instance plus a
/// per-credential replay nonce store.
///
/// The verifier is reusable across requests. Per-assertion challenge state
/// (the [`PasskeyAuthentication`] handed back by
/// `start_passkey_authentication`) is the caller's responsibility to
/// persist across the issuer round trip; the verifier additionally keeps a
/// nonce store so a replayed assertion is rejected even if the caller's
/// challenge state was reused.
#[cfg(feature = "passkey")]
pub struct PasskeyVerifier {
    inner: Webauthn,
    nonce_store: Arc<dyn PasskeyNonceStore>,
    replay_retention_seconds: i64,
}

#[cfg(feature = "passkey")]
impl PasskeyVerifier {
    /// Build a verifier from a relying-party id and origin, wiring the
    /// default in-memory replay nonce store.
    ///
    /// Errors fall through unchanged from `WebauthnBuilder::build`. Misuse
    /// at this construction step is fail-closed: an invalid origin or RPID
    /// returns `Err(CustodyError::Encoding)` (mapped to
    /// `urn:chio:error:custody:internal-encoding`) rather than producing a
    /// verifier that silently accepts mismatched assertions. The URN is
    /// distinct from `assertion-rejected` so callers do not retry the
    /// ceremony on a server-side configuration bug.
    pub fn new(rp_id: &str, rp_origin: &Url) -> Result<Self, CustodyError> {
        Self::with_nonce_store(rp_id, rp_origin, Arc::new(InMemoryPasskeyNonceStore::new()))
    }

    /// Build a verifier with an injected [`PasskeyNonceStore`].
    ///
    /// Use this to share a durable / distributed replay store across a
    /// cluster of verifier instances so a replay is detected regardless of
    /// which node observed the original assertion.
    pub fn with_nonce_store(
        rp_id: &str,
        rp_origin: &Url,
        nonce_store: Arc<dyn PasskeyNonceStore>,
    ) -> Result<Self, CustodyError> {
        let builder = WebauthnBuilder::new(rp_id, rp_origin)
            .map_err(|err| CustodyError::Encoding(format!("WebauthnBuilder::new failed: {err}")))?;
        let inner = builder.build().map_err(|err| {
            CustodyError::Encoding(format!("WebauthnBuilder::build failed: {err}"))
        })?;
        Ok(Self {
            inner,
            nonce_store,
            replay_retention_seconds: VERIFIER_REPLAY_RETENTION_SECONDS,
        })
    }

    /// Verify a WebAuthn assertion against pre-issued challenge state and
    /// reject replays.
    ///
    /// `now_unix_seconds` is the verifier clock; it sets the retention
    /// bound for the recorded `(credential_id, challenge)` pair
    /// (`now + VERIFIER_REPLAY_RETENTION_SECONDS + clock_skew`). Passing
    /// the verifier clock (rather than reading the system clock inside the
    /// verifier) keeps the replay window deterministic under test and lets
    /// a deployment pin a single authoritative clock source.
    ///
    /// Fail-closed paths:
    /// - any structural failure (malformed CBOR, missing fields, wrong
    ///   origin, signature mismatch, counter regression) returns
    ///   [`CustodyError::AssertionRejected`]
    ///   (`urn:chio:error:custody:assertion-rejected`);
    /// - a `(credential_id, challenge)` pair already recorded returns
    ///   [`CustodyError::ReplayDetected`]
    ///   (`urn:chio:error:custody:replay-detected`). The replay check runs
    ///   AFTER `webauthn-rs` accepts the assertion so only genuine,
    ///   cryptographically-valid assertions ever advance the nonce store.
    pub fn verify_assertion(
        &self,
        state: &PasskeyAuthentication,
        assertion: &PublicKeyCredential,
        now_unix_seconds: i64,
    ) -> Result<VerifiedAssertion, CustodyError> {
        // Recover the challenge bound into the assertion BEFORE handing it
        // to webauthn-rs so the replay key is derived from the same bytes
        // the authenticator signed over. webauthn-rs independently checks
        // the challenge against `state`; this extraction is only for the
        // replay key, not a substitute for that check.
        let challenge_b64url = challenge_from_assertion(assertion)?;

        let result = self
            .inner
            .finish_passkey_authentication(assertion, state)
            .map_err(|err| CustodyError::AssertionRejected(format!("{err:?}")))?;

        // The credential id is intentionally serialised as base64url string
        // form so downstream capability minting and the revocation
        // oracle key on a stable transport-friendly identifier.
        let cred_id = result.cred_id();
        let credential_id_b64 = base64_url_no_pad(cred_id.as_slice());

        // Replay resistance. Record the (credential_id, challenge) pair;
        // a duplicate is a replayed assertion and is denied fail-closed.
        // The retention bound covers the WebAuthn ceremony window.
        let retain_until = now_unix_seconds
            .saturating_add(self.replay_retention_seconds)
            .saturating_add(DEFAULT_CLOCK_SKEW_SECONDS);
        match self.nonce_store.record_if_fresh(
            &credential_id_b64,
            &challenge_b64url,
            retain_until,
        )? {
            RecordOutcome::Fresh => {}
            RecordOutcome::Replayed => {
                return Err(CustodyError::ReplayDetected {
                    credential_id: credential_id_b64,
                });
            }
        }

        Ok(VerifiedAssertion {
            credential_id_b64,
            user_verified: result.user_verified(),
        })
    }
}

/// Extract the base64url-no-pad WebAuthn challenge from an assertion's
/// `clientDataJSON`.
///
/// The challenge is the replay key. Failure to recover it is treated as
/// an assertion rejection (fail-closed): an assertion whose client data is
/// not parseable JSON, or is missing the `challenge` member, is not a
/// well-formed WebAuthn assertion and must not advance the replay store
/// nor be accepted.
#[cfg(feature = "passkey")]
fn challenge_from_assertion(assertion: &PublicKeyCredential) -> Result<String, CustodyError> {
    use serde::Deserialize;

    /// Minimal projection of `CollectedClientData`: we only need the
    /// challenge. Deserialising a narrow struct keeps the replay key
    /// independent of upstream `clientDataJSON` extensions.
    #[derive(Deserialize)]
    struct ClientDataChallenge {
        challenge: String,
    }

    let raw = assertion.response.client_data_json.as_slice();
    if raw.is_empty() {
        return Err(CustodyError::AssertionRejected(
            "assertion clientDataJSON is empty".into(),
        ));
    }
    let parsed: ClientDataChallenge =
        chio_core_types::canonical::UntrustedJsonText::from_wire(raw, 64 * 1024)?
            .decode_external()?;
    if parsed.challenge.is_empty() {
        return Err(CustodyError::AssertionRejected(
            "assertion clientDataJSON challenge is empty".into(),
        ));
    }
    Ok(parsed.challenge)
}

/// Encode bytes as RFC 4648 §5 base64url without padding.
///
/// Uses `base64ct`'s constant-time encoder; padding is stripped because the
/// WebAuthn spec encodes credential ids without padding.
#[cfg(feature = "passkey")]
fn base64_url_no_pad(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

#[cfg(all(test, feature = "passkey"))]
mod tests {
    use super::*;

    fn parse_origin(s: &str) -> Url {
        match Url::parse(s) {
            Ok(u) => u,
            Err(err) => panic!("test fixture origin {s} must parse: {err}"),
        }
    }

    #[test]
    fn rejects_invalid_origin_at_construction() {
        // An RPID that does not match the origin host is rejected by
        // webauthn-rs at build() time. We surface that as an Encoding error
        // (fail-closed; do not produce a verifier that silently accepts).
        // The URN is `internal-encoding`, not `assertion-rejected`, because
        // a server-side configuration bug should not advise the caller to
        // retry the ceremony with a fresh challenge.
        let origin = parse_origin("https://example.com");
        let res = PasskeyVerifier::new("other.test", &origin);
        assert!(res.is_err(), "RPID/origin mismatch must fail-closed");
        if let Err(err) = res {
            assert_eq!(err.urn(), crate::error::URN_INTERNAL_ENCODING);
        }
    }

    #[test]
    fn base64_url_no_pad_roundtrip_known_vector() {
        // RFC 4648 §10 base64url vector: bytes [0x14, 0xfb, 0x9c, 0x03] -> "FPucAw"
        // (no padding because output length is a multiple of 4 chars).
        let encoded = base64_url_no_pad(&[0x14, 0xfb, 0x9c, 0x03]);
        assert_eq!(encoded, "FPucAw");
    }

    #[test]
    fn verifier_constructs_with_valid_rpid_origin() {
        let origin = parse_origin("https://example.test");
        let v = PasskeyVerifier::new("example.test", &origin);
        assert!(v.is_ok(), "valid rpid/origin pair must build");
    }

    /// Build a `PublicKeyCredential` from a clientDataJSON document by
    /// deserialising the assertion wire shape. The authenticator data and
    /// signature are placeholders: these tests exercise only the
    /// challenge-extraction and replay-keying logic, which runs off the
    /// clientDataJSON, not the signature.
    fn assertion_with_client_data(client_data_json: &str) -> PublicKeyCredential {
        use base64ct::{Base64UrlUnpadded, Encoding};
        let cdj_b64 = Base64UrlUnpadded::encode_string(client_data_json.as_bytes());
        let json = format!(
            r#"{{
                "id": "Y3JlZA",
                "rawId": "Y3JlZA",
                "type": "public-key",
                "response": {{
                    "authenticatorData": "AA",
                    "clientDataJSON": "{cdj_b64}",
                    "signature": "AA"
                }}
            }}"#
        );
        match serde_json::from_str(&json) {
            Ok(c) => c,
            Err(e) => panic!("assertion fixture must deserialise: {e}"),
        }
    }

    #[test]
    fn challenge_extraction_recovers_webauthn_challenge() {
        let cred = assertion_with_client_data(
            r#"{"type":"webauthn.get","challenge":"Q0hBTExFTkdF","origin":"https://example.test"}"#,
        );
        let challenge = match challenge_from_assertion(&cred) {
            Ok(c) => c,
            Err(e) => panic!("challenge extraction must succeed: {e}"),
        };
        assert_eq!(challenge, "Q0hBTExFTkdF");
    }

    #[test]
    fn challenge_extraction_fails_closed_on_malformed_client_data() {
        let cred = assertion_with_client_data("not json at all");
        let res = challenge_from_assertion(&cred);
        let err = match res {
            Ok(_) => panic!("malformed clientDataJSON must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(err, CustodyError::Input(_)));
        assert_eq!(
            err.urn(),
            "urn:chio:error:attest:signed-json-canonicalization"
        );
    }

    #[test]
    fn challenge_extraction_fails_closed_when_challenge_missing() {
        let cred = assertion_with_client_data(
            r#"{"type":"webauthn.get","origin":"https://example.test"}"#,
        );
        let res = challenge_from_assertion(&cred);
        assert!(
            matches!(res, Err(CustodyError::Input(_))),
            "a clientDataJSON without a challenge must be rejected"
        );
    }

    #[test]
    fn challenge_extraction_fails_closed_on_empty_challenge() {
        let cred = assertion_with_client_data(
            r#"{"type":"webauthn.get","challenge":"","origin":"https://example.test"}"#,
        );
        assert!(matches!(
            challenge_from_assertion(&cred),
            Err(CustodyError::AssertionRejected(_))
        ));
    }

    #[test]
    fn verifier_replay_key_rejects_duplicate_credential_challenge_pair() {
        // The verifier records (credential_id, challenge) after a
        // successful assertion. This test pins the exact keying the
        // verifier uses against the nonce store: the SAME pair recorded
        // twice is a replay. (The full verify_assertion path additionally
        // requires a cryptographically-valid assertion, exercised by
        // `soft_authenticator_es256_assertion_is_accepted`; here we isolate
        // the replay-keying contract.)
        let store = InMemoryPasskeyNonceStore::new();
        let cred = "Y3JlZA";
        let challenge = "Q0hBTExFTkdF";
        let retain_until = 1_000 + VERIFIER_REPLAY_RETENTION_SECONDS + DEFAULT_CLOCK_SKEW_SECONDS;
        match store.record_if_fresh(cred, challenge, retain_until) {
            Ok(RecordOutcome::Fresh) => {}
            other => panic!("first observation must be fresh: {other:?}"),
        }
        match store.record_if_fresh(cred, challenge, retain_until) {
            Ok(RecordOutcome::Replayed) => {}
            other => panic!("second observation of the same pair must be a replay: {other:?}"),
        }
    }

    #[test]
    fn original_client_data_rejects_hidden_duplicate_fields_and_lossy_numbers() {
        for raw in [
            r#"{"challenge":"nonce","extension":{"role":"secret-sentinel","role":"admin"}}"#,
            r#"{"challenge":"nonce","extension":9007199254740993}"#,
        ] {
            let assertion = assertion_with_client_data(raw);
            let error = match challenge_from_assertion(&assertion) {
                Ok(_) => panic!("original client data must be strict"),
                Err(error) => error,
            };
            assert!(matches!(error, CustodyError::Input(_)));
            assert!(!format!("{error} {error:?}").contains("secret-sentinel"));
        }
    }

    #[test]
    fn public_key_credential_wire_shape_survives_bump() {
        let raw =
            r#"{"type":"webauthn.get","challenge":"Q0hBTExFTkdF","origin":"https://example.test"}"#;
        let cred = assertion_with_client_data(raw);
        assert_eq!(cred.response.client_data_json.as_slice(), raw.as_bytes());
    }

    // Software ES256 authenticator. The registration and assertion messages
    // are built byte by byte from the WebAuthn formats and signed with
    // `p256`, so the authenticator is independent of the library under test
    // and no `danger-*` feature of `webauthn-rs` is needed.

    const SOFT_RP_ID: &str = "example.test";
    const SOFT_ORIGIN: &str = "https://example.test";
    const SOFT_CREDENTIAL_ID: [u8; 16] = *b"chio-soft-cred-1";
    // Fixed P-256 private scalar, test only.
    const SOFT_KEY_SCALAR: [u8; 32] = [0x11; 32];
    // User present | user verified.
    const FLAGS_UP_UV: u8 = 0x05;
    // User present | user verified | attested credential data.
    const FLAGS_UP_UV_AT: u8 = 0x45;

    struct SoftAssertion {
        state: PasskeyAuthentication,
        credential: PublicKeyCredential,
        signature_der: Vec<u8>,
        auth_data: Vec<u8>,
        client_data_json: String,
    }

    fn b64u(bytes: &[u8]) -> String {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(bytes)
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes).into()
    }

    fn soft_signing_key() -> p256::ecdsa::SigningKey {
        match p256::ecdsa::SigningKey::from_slice(&SOFT_KEY_SCALAR) {
            Ok(key) => key,
            Err(err) => panic!("soft authenticator scalar must be a valid P-256 key: {err}"),
        }
    }

    fn challenge_b64u<T: serde::Serialize>(options: &T) -> String {
        let value = match serde_json::to_value(options) {
            Ok(v) => v,
            Err(err) => panic!("challenge options must serialise: {err}"),
        };
        match value["publicKey"]["challenge"].as_str() {
            Some(c) => c.to_string(),
            None => panic!("challenge options carry no publicKey.challenge string: {value}"),
        }
    }

    fn client_data_json(kind: &str, challenge_b64u: &str) -> String {
        format!(
            r#"{{"type":"{kind}","challenge":"{challenge_b64u}","origin":"{SOFT_ORIGIN}","crossOrigin":false}}"#
        )
    }

    /// COSE EC2 ES256 public key, 77 bytes of canonical CBOR.
    fn soft_cose_key(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        let point = key.verifying_key().to_encoded_point(false);
        let (x, y) = match (point.x(), point.y()) {
            (Some(x), Some(y)) => (x, y),
            _ => panic!("uncompressed P-256 point must carry both coordinates"),
        };
        let mut out = Vec::with_capacity(77);
        out.push(0xA5); // map, 5 pairs
        out.extend_from_slice(&[0x01, 0x02]); // kty = EC2
        out.extend_from_slice(&[0x03, 0x26]); // alg = ES256 (-7)
        out.extend_from_slice(&[0x20, 0x01]); // crv = P-256
        out.extend_from_slice(&[0x21, 0x58, 0x20]); // x, bstr(32)
        out.extend_from_slice(x);
        out.extend_from_slice(&[0x22, 0x58, 0x20]); // y, bstr(32)
        out.extend_from_slice(y);
        assert_eq!(out.len(), 77);
        out
    }

    fn soft_registration_auth_data(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        let mut out = Vec::with_capacity(148);
        out.extend_from_slice(&sha256(SOFT_RP_ID.as_bytes()));
        out.push(FLAGS_UP_UV_AT);
        out.extend_from_slice(&0u32.to_be_bytes()); // signature counter
        out.extend_from_slice(&[0u8; 16]); // AAGUID
        out.extend_from_slice(&16u16.to_be_bytes()); // credential id length
        out.extend_from_slice(&SOFT_CREDENTIAL_ID);
        out.extend_from_slice(&soft_cose_key(key));
        assert_eq!(out.len(), 148);
        out
    }

    /// "none" attestation object: `{"fmt": "none", "attStmt": {}, "authData": <bytes>}`.
    fn soft_attestation_object(auth_data: &[u8]) -> Vec<u8> {
        let len = match u8::try_from(auth_data.len()) {
            Ok(len) => len,
            Err(_) => panic!("registration authData must fit a one-byte CBOR length"),
        };
        let mut out = vec![0xA3]; // map, 3 pairs
        out.extend_from_slice(&[0x63, b'f', b'm', b't']);
        out.extend_from_slice(&[0x64, b'n', b'o', b'n', b'e']);
        out.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't']);
        out.push(0xA0); // empty map
        out.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
        out.extend_from_slice(&[0x58, len]);
        out.extend_from_slice(auth_data);
        out
    }

    /// Assertion authData: rpIdHash, flags, counter zero (no counter).
    fn soft_assertion_auth_data() -> [u8; 37] {
        let mut out = [0u8; 37];
        out[..32].copy_from_slice(&sha256(SOFT_RP_ID.as_bytes()));
        out[32] = FLAGS_UP_UV;
        out
    }

    fn soft_register(verifier: &PasskeyVerifier) -> webauthn_rs::prelude::Passkey {
        let (ccr, reg_state) = match verifier.inner.start_passkey_registration(
            webauthn_rs::prelude::Uuid::from_bytes([7u8; 16]),
            "soft-user",
            "Soft User",
            None,
        ) {
            Ok(pair) => pair,
            Err(err) => panic!("start_passkey_registration must succeed: {err:?}"),
        };
        let cdj = client_data_json("webauthn.create", &challenge_b64u(&ccr));
        let attestation_object =
            soft_attestation_object(&soft_registration_auth_data(&soft_signing_key()));
        let json = serde_json::json!({
            "id": b64u(&SOFT_CREDENTIAL_ID),
            "rawId": b64u(&SOFT_CREDENTIAL_ID),
            "type": "public-key",
            "response": {
                "attestationObject": b64u(&attestation_object),
                "clientDataJSON": b64u(cdj.as_bytes()),
            },
            "extensions": {},
        });
        let reg: webauthn_rs::prelude::RegisterPublicKeyCredential =
            match serde_json::from_value(json) {
                Ok(r) => r,
                Err(err) => panic!("registration fixture must deserialise: {err}"),
            };
        match verifier.inner.finish_passkey_registration(&reg, &reg_state) {
            Ok(passkey) => passkey,
            Err(err) => {
                panic!("finish_passkey_registration must accept the soft credential: {err:?}")
            }
        }
    }

    fn assertion_from_parts(
        auth_data: &[u8],
        client_data_json: &str,
        signature_der: &[u8],
    ) -> PublicKeyCredential {
        let json = serde_json::json!({
            "id": b64u(&SOFT_CREDENTIAL_ID),
            "rawId": b64u(&SOFT_CREDENTIAL_ID),
            "type": "public-key",
            "response": {
                "authenticatorData": b64u(auth_data),
                "clientDataJSON": b64u(client_data_json.as_bytes()),
                "signature": b64u(signature_der),
            },
        });
        match serde_json::from_value(json) {
            Ok(c) => c,
            Err(err) => panic!("assertion fixture must deserialise: {err}"),
        }
    }

    fn soft_assert(
        verifier: &PasskeyVerifier,
        passkey: &webauthn_rs::prelude::Passkey,
    ) -> SoftAssertion {
        use p256::ecdsa::signature::Signer;

        let (rcr, state) = match verifier
            .inner
            .start_passkey_authentication(std::slice::from_ref(passkey))
        {
            Ok(pair) => pair,
            Err(err) => panic!("start_passkey_authentication must succeed: {err:?}"),
        };
        let client_data_json = client_data_json("webauthn.get", &challenge_b64u(&rcr));
        let auth_data = soft_assertion_auth_data().to_vec();
        let mut message = auth_data.clone();
        message.extend_from_slice(&sha256(client_data_json.as_bytes()));
        let signature: p256::ecdsa::Signature = soft_signing_key().sign(&message);
        let signature_der = signature.to_der().as_bytes().to_vec();
        let credential = assertion_from_parts(&auth_data, &client_data_json, &signature_der);
        SoftAssertion {
            state,
            credential,
            signature_der,
            auth_data,
            client_data_json,
        }
    }

    fn soft_verifier() -> PasskeyVerifier {
        match PasskeyVerifier::new(SOFT_RP_ID, &parse_origin(SOFT_ORIGIN)) {
            Ok(v) => v,
            Err(err) => panic!("soft verifier must build: {err}"),
        }
    }

    #[test]
    fn soft_authenticator_es256_assertion_is_accepted() {
        let verifier = soft_verifier();
        let passkey = soft_register(&verifier);
        let soft = soft_assert(&verifier, &passkey);

        match verifier.verify_assertion(&soft.state, &soft.credential, 1_000) {
            Ok(v) => {
                assert_eq!(v.credential_id_b64, b64u(&SOFT_CREDENTIAL_ID));
                assert!(v.user_verified, "UV flag was set by the soft authenticator");
            }
            Err(err) => panic!("valid ES256 assertion must be accepted: {err:?}"),
        }

        // The replay store advanced only because the first call was a real
        // acceptance; presenting the same assertion again is a replay.
        match verifier.verify_assertion(&soft.state, &soft.credential, 1_000) {
            Err(CustodyError::ReplayDetected { .. }) => {}
            other => panic!("second presentation must be a replay: {other:?}"),
        }
    }

    #[test]
    fn soft_authenticator_assertion_with_flipped_signature_bit_is_rejected() {
        let verifier = soft_verifier();
        let passkey = soft_register(&verifier);
        let soft = soft_assert(&verifier, &passkey);

        // Flip the low bit of `s`. The DER framing stays valid, so the
        // rejection comes from the signature check, not from parsing.
        let mut tampered_sig = soft.signature_der.clone();
        match tampered_sig.last_mut() {
            Some(byte) => *byte ^= 0x01,
            None => panic!("DER signature must not be empty"),
        }
        let tampered = assertion_from_parts(&soft.auth_data, &soft.client_data_json, &tampered_sig);

        match verifier.verify_assertion(&soft.state, &tampered, 1_000) {
            Err(CustodyError::AssertionRejected(_)) => {}
            other => panic!("flipped signature bit must be rejected: {other:?}"),
        }

        // The untampered assertion still verifies under the same state: the
        // rejection was caused by the flipped bit alone, and a rejected
        // assertion did not advance the replay store.
        match verifier.verify_assertion(&soft.state, &soft.credential, 1_000) {
            Ok(_) => {}
            Err(err) => panic!("untampered assertion must still be accepted: {err:?}"),
        }
    }
}
