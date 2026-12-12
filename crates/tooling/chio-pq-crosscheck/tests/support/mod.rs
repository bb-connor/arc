//! Shared support for the cross-check tests.
//!
//! Each test binary includes this module with `mod support;` and uses only a
//! part of it, so unused items are allowed here.

#![allow(dead_code)]

pub mod backends;
pub mod kat;

use std::fmt::Display;

/// Stack size for every thread that runs the portable ML-DSA or SLH-DSA code.
/// The default 2 MiB test thread overflows on the portable ML-DSA verifier
/// (lead decision D3, `a0-results.md` row 23).
pub const BIG_STACK: usize = 4 * 1024 * 1024;

/// Run `f` on a thread with a 4 MiB stack and return its result. A panic in
/// `f` is re-raised on the calling thread, so the test fails with its message.
pub fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = match std::thread::Builder::new().stack_size(BIG_STACK).spawn(f) {
        Ok(handle) => handle,
        Err(error) => panic!("cannot spawn a {BIG_STACK}-byte test thread: {error}"),
    };
    match handle.join() {
        Ok(value) => value,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Every library this crate cross-checks for ML-DSA-87.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// `fips204`, the dev-only oracle.
    Fips204,
    /// RustCrypto `ml-dsa`, the portable implementation the suite ships.
    MlDsa,
    /// The vendored `aws-lc-rs` fork. Native targets only.
    #[cfg(not(target_arch = "wasm32"))]
    AwsLc,
}

impl Backend {
    /// All ML-DSA-87 backends built for this target.
    #[cfg(not(target_arch = "wasm32"))]
    pub const ALL: &'static [Backend] = &[Backend::Fips204, Backend::MlDsa, Backend::AwsLc];
    /// All ML-DSA-87 backends built for this target.
    #[cfg(target_arch = "wasm32")]
    pub const ALL: &'static [Backend] = &[Backend::Fips204, Backend::MlDsa];

    pub fn name(self) -> &'static str {
        match self {
            Backend::Fips204 => "fips204",
            Backend::MlDsa => "ml-dsa",
            #[cfg(not(target_arch = "wasm32"))]
            Backend::AwsLc => "aws-lc-rs",
        }
    }

    /// Whether the backend can verify under a non-empty context. aws-lc-rs
    /// exposes the empty context only.
    pub fn takes_context(self) -> bool {
        match self {
            Backend::Fips204 | Backend::MlDsa => true,
            #[cfg(not(target_arch = "wasm32"))]
            Backend::AwsLc => false,
        }
    }

    pub fn public_key_from_seed(self, seed: &[u8; 32]) -> Vec<u8> {
        match self {
            Backend::Fips204 => backends::fips204_backend::public_key_from_seed(seed),
            Backend::MlDsa => backends::ml_dsa_backend::public_key_from_seed(seed),
            #[cfg(not(target_arch = "wasm32"))]
            Backend::AwsLc => backends::aws_lc_backend::public_key_from_seed(seed),
        }
    }

    pub fn sign_hedged(self, seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        match self {
            Backend::Fips204 => backends::fips204_backend::sign_hedged(seed, message),
            Backend::MlDsa => backends::ml_dsa_backend::sign_hedged(seed, message),
            #[cfg(not(target_arch = "wasm32"))]
            Backend::AwsLc => backends::aws_lc_backend::sign_hedged(seed, message),
        }
    }

    pub fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        match self {
            Backend::Fips204 => {
                backends::fips204_backend::verify(public_key, message, context, signature)
            }
            Backend::MlDsa => {
                backends::ml_dsa_backend::verify(public_key, message, context, signature)
            }
            #[cfg(not(target_arch = "wasm32"))]
            Backend::AwsLc => {
                backends::aws_lc_backend::verify(public_key, message, context, signature)
            }
        }
    }
}

/// Unwrap a test value or fail the test with `what` and the error. The
/// workspace denies `unwrap` and `expect`, test code included.
pub fn ok<T, E: Display>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error}"),
    }
}

/// Unwrap an option or fail the test with `what`.
pub fn some<T>(value: Option<T>, what: &str) -> T {
    match value {
        Some(value) => value,
        None => panic!("{what}: missing"),
    }
}

/// Copy a slice into a fixed-size array or fail the test with `what`.
pub fn array<const N: usize>(bytes: &[u8], what: &str) -> [u8; N] {
    match <[u8; N]>::try_from(bytes) {
        Ok(array) => array,
        Err(_) => panic!("{what}: expected {N} bytes, got {}", bytes.len()),
    }
}

/// Lowercase hex sha256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
