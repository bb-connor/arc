//! The signing wrapper every Chio signature covers.
//!
//! ```text
//! wrapper = "chio.signing-wrapper.v2" || 0x00     (24 bytes)
//!        || SHA-512(utf8(schema_id))                (64 bytes)
//!        || SHA-512(canonical_body)                 (64 bytes)
//! ```
//!
//! SHA-512 is used here and nowhere else in the suite; every identifier and
//! digest outside the wrapper is SHA-256.

use alloc::string::ToString;

use sha2::{Digest, Sha512};

use crate::canonical::{CanonicalBytes, CanonicalJsonWitness};
use crate::error::{Error, Result};
use crate::signed_artifact::registered_wrapper_schema;

/// Domain tag that opens every wrapper; byte 23 is `0x00`.
pub const SIGNING_WRAPPER_PREFIX: &[u8; 24] = b"chio.signing-wrapper.v2\0";

/// Length of the wrapper in bytes.
pub const SIGNING_WRAPPER_LEN: usize = 152;

/// Version-free opening of every wrapper prefix. No exempt input may begin
/// with it, whatever its version.
const WRAPPER_FAMILY_PREFIX: &[u8] = b"chio.signing-wrapper.";

/// Opening of a DSSE pre-authentication encoding.
const DSSE_PAE_PREFIX: &[u8] = b"DSSEv1 ";

const PREFIX_LEN: usize = SIGNING_WRAPPER_PREFIX.len();
const DIGEST_LEN: usize = 64;
const SCHEMA_DIGEST_END: usize = PREFIX_LEN + DIGEST_LEN;

const _: () = assert!(SIGNING_WRAPPER_LEN == PREFIX_LEN + 2 * DIGEST_LEN);

/// Never returned: a wrapper always holds its schema digest. It backs the
/// unreachable branch of [`SigningWrapper::schema_digest`] without a panic.
static NO_SCHEMA_DIGEST: [u8; DIGEST_LEN] = [0; DIGEST_LEN];

/// The 152 bytes every Chio signature covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningWrapper([u8; SIGNING_WRAPPER_LEN]);

impl SigningWrapper {
    /// Refuses `schema_id` unless `registered_wrapper_schema(schema_id)` holds.
    pub fn new(
        schema_id: &str,
        canonical_body: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<Self> {
        if !registered_wrapper_schema(schema_id) {
            return Err(Error::UnregisteredSchemaId(schema_id.to_string()));
        }
        let wrapper = Self(assemble_wrapper(
            Sha512::digest(schema_id.as_bytes()).into(),
            Sha512::digest(canonical_body.as_bytes()).into(),
        ));
        #[cfg(feature = "wrapper-capture")]
        capture::stage(&wrapper.0, schema_id, canonical_body.as_bytes());
        Ok(wrapper)
    }

    /// Record the staged body of a wrapper a seal verified over, through the
    /// same capture a signing input uses. Seals are made outside the
    /// [`super::Signer`] path, so [`super::verify_seal`], which every sealer
    /// and verifier calls, is where a sealed body is recorded. Without the
    /// capture feature this does nothing.
    #[inline(always)]
    pub(crate) fn capture_sealed(&self) {
        #[cfg(feature = "wrapper-capture")]
        capture::commit(&self.0);
    }

    /// Accepts exactly 152 bytes that open with [`SIGNING_WRAPPER_PREFIX`]:
    /// the form a signer or verifier receives across a process or storage
    /// boundary. A version-1 wrapper is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let wrapper: [u8; SIGNING_WRAPPER_LEN] = bytes.try_into().map_err(|_| {
            Error::InvalidSignature("signing wrapper must be 152 bytes".to_string())
        })?;
        if !wrapper.starts_with(SIGNING_WRAPPER_PREFIX) {
            return Err(Error::InvalidSignature(
                "signing wrapper prefix mismatch".to_string(),
            ));
        }
        Ok(Self(wrapper))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNING_WRAPPER_LEN] {
        &self.0
    }

    /// SHA-512 of the schema id: bytes 24..88. A role-bound signer checks it
    /// against the schemas its role may sign.
    #[must_use]
    pub fn schema_digest(&self) -> &[u8; DIGEST_LEN] {
        self.0[PREFIX_LEN..SCHEMA_DIGEST_END]
            .first_chunk::<DIGEST_LEN>()
            .unwrap_or(&NO_SCHEMA_DIGEST)
    }
}

#[cfg(kani)]
impl SigningWrapper {
    /// Model constructor over precomputed digests; proofs cannot execute
    /// canonicalization or hashing.
    #[must_use]
    pub fn from_digests(schema_digest: [u8; DIGEST_LEN], body_digest: [u8; DIGEST_LEN]) -> Self {
        Self(assemble_wrapper(schema_digest, body_digest))
    }
}

/// Lays out the prefix, the schema digest and the body digest.
#[must_use]
pub fn assemble_wrapper(
    schema_digest: [u8; DIGEST_LEN],
    body_digest: [u8; DIGEST_LEN],
) -> [u8; SIGNING_WRAPPER_LEN] {
    let mut out = [0u8; SIGNING_WRAPPER_LEN];
    out[..PREFIX_LEN].copy_from_slice(SIGNING_WRAPPER_PREFIX);
    out[PREFIX_LEN..SCHEMA_DIGEST_END].copy_from_slice(&schema_digest);
    out[SCHEMA_DIGEST_END..].copy_from_slice(&body_digest);
    out
}

/// External formats whose signing bytes a standard fixes. Closed list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExemptFormat {
    /// RFC 7515 JWS signing input, including JWTs and SD-JWT.
    JwsSigningInput,
    /// DSSE pre-authentication encoding.
    DssePae,
}

/// The only input a signer accepts: a wrapper, or bytes of a named exempt format.
#[derive(Clone, Copy, Debug)]
pub struct SigningMessage<'a>(SigningMessageInner<'a>);

#[derive(Clone, Copy, Debug)]
enum SigningMessageInner<'a> {
    Wrapper(&'a SigningWrapper),
    Exempt(ExemptFormat, &'a [u8]),
}

impl<'a> SigningMessage<'a> {
    /// Bytes whose layout `format` fixes. Only the sites the exemption gate
    /// allowlists construct this.
    ///
    /// Refuses input that opens with the wrapper prefix, a JWS signing input
    /// that is not two non-empty base64url runs joined by exactly one `.`,
    /// and a DSSE PAE that does not open with `DSSEv1 `.
    pub fn exempt(format: ExemptFormat, bytes: &'a [u8]) -> Result<Self> {
        check_exempt_shape(format, bytes)?;
        Ok(Self(SigningMessageInner::Exempt(format, bytes)))
    }

    /// Signing input over `wrapper`; with `wrapper-capture`, records the
    /// body the wrapper was built from, so only signed bodies are recorded.
    #[must_use]
    pub(crate) fn wrapper(wrapper: &'a SigningWrapper) -> Self {
        #[cfg(feature = "wrapper-capture")]
        capture::commit(&wrapper.0);
        Self(SigningMessageInner::Wrapper(wrapper))
    }

    /// Model message over a wrapper built from precomputed digests.
    #[cfg(kani)]
    #[must_use]
    pub fn of_wrapper(wrapper: &'a SigningWrapper) -> Self {
        Self(SigningMessageInner::Wrapper(wrapper))
    }

    /// The bytes the signature covers.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self.0 {
            SigningMessageInner::Wrapper(wrapper) => wrapper.as_bytes(),
            SigningMessageInner::Exempt(_, bytes) => bytes,
        }
    }

    /// The exempt format, or `None` for a wrapper.
    #[must_use]
    pub fn exempt_format(&self) -> Option<ExemptFormat> {
        match self.0 {
            SigningMessageInner::Wrapper(_) => None,
            SigningMessageInner::Exempt(format, _) => Some(format),
        }
    }

    /// The wrapper's schema digest, or `None` for an exempt message.
    #[must_use]
    pub fn wrapper_schema_digest(&self) -> Option<&'a [u8; DIGEST_LEN]> {
        match self.0 {
            SigningMessageInner::Wrapper(wrapper) => Some(wrapper.schema_digest()),
            SigningMessageInner::Exempt(..) => None,
        }
    }
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The run-time shape check every exempt message passes, at signing and at
/// verification.
pub(super) fn check_exempt_shape(format: ExemptFormat, bytes: &[u8]) -> Result<()> {
    if bytes.starts_with(WRAPPER_FAMILY_PREFIX) {
        return Err(Error::ExemptFormatRejected(
            "exempt input opens with the signing-wrapper prefix",
        ));
    }
    match format {
        ExemptFormat::JwsSigningInput => {
            let mut runs = bytes.split(|byte| *byte == b'.');
            match (runs.next(), runs.next(), runs.next()) {
                (Some(header), Some(payload), None)
                    if !header.is_empty()
                        && !payload.is_empty()
                        && header.iter().copied().all(is_base64url)
                        && payload.iter().copied().all(is_base64url) =>
                {
                    Ok(())
                }
                _ => Err(Error::ExemptFormatRejected(
                    "JWS signing input must be two base64url runs joined by one '.'",
                )),
            }
        }
        ExemptFormat::DssePae => {
            if bytes.starts_with(DSSE_PAE_PREFIX) {
                Ok(())
            } else {
                Err(Error::ExemptFormatRejected(
                    "DSSE PAE must open with \"DSSEv1 \"",
                ))
            }
        }
    }
}

/// Test-run capture of wrapped bodies for schema example generation. Off by
/// default; no production build enables `wrapper-capture`.
#[cfg(feature = "wrapper-capture")]
#[path = "wrapper_capture.rs"]
mod capture;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test fixtures deliberately fail on violated setup invariants."
)]
mod tests {
    use super::*;
    use crate::receipt::body::CHIO_RECEIPT_SCHEMA;

    fn empty_body() -> CanonicalBytes<CanonicalJsonWitness> {
        CanonicalBytes::from_serializable(&serde_json::json!({})).unwrap()
    }

    #[test]
    fn wrapper_is_152_bytes_with_nul_at_23() {
        let wrapper = SigningWrapper::new(CHIO_RECEIPT_SCHEMA, &empty_body()).unwrap();
        assert_eq!(wrapper.as_bytes().len(), 152);
        assert_eq!(wrapper.as_bytes()[23], 0);
        assert_eq!(&wrapper.as_bytes()[..24], SIGNING_WRAPPER_PREFIX);
        assert_eq!(
            wrapper.schema_digest(),
            &<[u8; 64]>::from(Sha512::digest(CHIO_RECEIPT_SCHEMA.as_bytes()))
        );
        assert_eq!(
            SigningMessage::wrapper(&wrapper).wrapper_schema_digest(),
            Some(wrapper.schema_digest())
        );
    }

    #[test]
    fn wrapper_matches_the_reference_bytes() {
        // Expected bytes, with SCHEMA = b"chio.receipt.v1" (CHIO_RECEIPT_SCHEMA):
        // python3 -I -c 'import hashlib;p=b"chio.signing-wrapper.v2\0";print((p+hashlib.sha512(SCHEMA).digest()+hashlib.sha512(b"{}").digest()).hex())'
        assert_eq!(CHIO_RECEIPT_SCHEMA, "chio.receipt.v1");
        let wrapper = SigningWrapper::new(CHIO_RECEIPT_SCHEMA, &empty_body()).unwrap();
        assert_eq!(
            hex::encode(wrapper.as_bytes()),
            REFERENCE_RECEIPT_WRAPPER_OVER_EMPTY_OBJECT
        );
    }

    const REFERENCE_RECEIPT_WRAPPER_OVER_EMPTY_OBJECT: &str = concat!(
        "6368696f2e7369676e696e672d777261707065722e763200",
        "332ddd95fa16383461438ef28763d4e2b074aa0048758fb1aff53f9ca540949b",
        "5b538da2d4e43e325e10145221111edfc31bde4ef54d02f28ed363dddcf8837d",
        "27c74670adb75075fad058d5ceaf7b20c4e7786c83bae8a32f626f9782af34c9",
        "a33c2046ef60fd2a7878d378e29fec851806bbd9a67878f3a9f1cda4830763fd",
    );

    #[test]
    fn v1_wrapper_bytes_are_refused() {
        // The version-1 prefix: the v2 prefix with its version digit set to 1.
        let mut v1_prefix = *SIGNING_WRAPPER_PREFIX;
        v1_prefix[22] = b'1';
        let mut v1 = [0u8; 88];
        v1[..24].copy_from_slice(&v1_prefix);
        assert!(SigningWrapper::from_bytes(&v1).is_err());
        let mut v1_long = [0u8; SIGNING_WRAPPER_LEN];
        v1_long[..24].copy_from_slice(&v1_prefix);
        assert!(SigningWrapper::from_bytes(&v1_long).is_err());
        let v2 = SigningWrapper::new(CHIO_RECEIPT_SCHEMA, &empty_body()).unwrap();
        assert_eq!(SigningWrapper::from_bytes(v2.as_bytes()).unwrap(), v2);
    }

    #[test]
    fn exempt_refuses_wrapper_prefixed_input() {
        let v2 = SigningWrapper::new(CHIO_RECEIPT_SCHEMA, &empty_body()).unwrap();
        for format in [ExemptFormat::JwsSigningInput, ExemptFormat::DssePae] {
            assert!(matches!(
                SigningMessage::exempt(format, v2.as_bytes()),
                Err(Error::ExemptFormatRejected(_))
            ));
            assert!(SigningMessage::exempt(format, b"chio.signing-wrapper.v9.e30").is_err());
        }
    }

    #[test]
    fn exempt_jws_requires_exactly_one_dot() {
        let jws = ExemptFormat::JwsSigningInput;
        assert!(SigningMessage::exempt(jws, b"eyJhbGciOiJNTC1EU0EtODcifQ.e30").is_ok());
        for bad in [
            &b""[..],
            b"e30",
            b".e30",
            b"e30.",
            b"e30.e30.e30",
            b"e30..e30",
            b"e30.e3=",
            b"e30.e3+",
            b"e30.e 30",
        ] {
            assert!(
                matches!(
                    SigningMessage::exempt(jws, bad),
                    Err(Error::ExemptFormatRejected(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn exempt_pae_requires_the_dsse_prefix() {
        let pae = ExemptFormat::DssePae;
        assert!(SigningMessage::exempt(pae, b"DSSEv1 4 type 2 {}").is_ok());
        for bad in [
            &b""[..],
            b"DSSEv1",
            b"dssev1 4 type 2 {}",
            b" DSSEv1 4 type 2 {}",
        ] {
            assert!(
                matches!(
                    SigningMessage::exempt(pae, bad),
                    Err(Error::ExemptFormatRejected(_))
                ),
                "{bad:?}"
            );
        }
    }
}
