//! Writes `vectors/lmots_sha256_n32_w4.json`, the LM-OTS vectors the
//! contract tests read:
//!
//! ```text
//! cargo run -p chio-lms --example write_vectors -- crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json
//! ```
//!
//! One case comes from RFC 8554 Appendix F, Test Case 2 (`sig[0]`), with `k`
//! computed by Algorithm 4b. Eight cases come from this crate's own signing
//! path: a fixed master secret, a `ReleaseKeyContext` per case, a
//! `MemoryStateStore`, and `OneTimeSigner`. Every input is a SHA-256 of a
//! fixed label, so the output is deterministic. `tests/vectors_file.rs`
//! checks that the committed file equals this output.

use std::error::Error;

use chio_lms::{
    public_key_candidate, LmotsIdentifier, MasterSecret, MemoryStateStore, OneTimeSigner,
    ReleaseKeyContext, ReleasePurpose,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema id of the vector file.
pub const SCHEMA: &str = "chio.lms.lmots-vectors.v1";

/// The fields of `vectors/rfc8554_test_case_2_sig0.json` a vector case
/// needs. `tests/rfc8554.rs` reads and checks the whole file.
#[derive(Deserialize)]
struct RfcInput {
    identifier: String,
    q: u32,
    message: String,
    signature: String,
}

/// The vector file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorFile {
    pub schema: String,
    pub cases: Vec<VectorCase>,
}

/// One case. `context_info` is present for the cases this crate derived.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorCase {
    pub source: String,
    pub identifier: String,
    pub q: u32,
    pub k: String,
    pub message: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_info: Option<String>,
}

/// The committed RFC 8554 transcription.
pub const RFC_CASE_JSON: &str = include_str!("../vectors/rfc8554_test_case_2_sig0.json");

fn sha256(label: &str, index: usize) -> [u8; 32] {
    Sha256::digest(format!("{label}{index}").as_bytes()).into()
}

fn first20(bytes: [u8; 32]) -> [u8; 20] {
    let mut out = [0_u8; 20];
    for (slot, byte) in out.iter_mut().zip(bytes) {
        *slot = byte;
    }
    out
}

/// The context of generated case `index`.
#[must_use]
pub fn generated_context(index: usize) -> ReleaseKeyContext {
    ReleaseKeyContext {
        purpose: if index.is_multiple_of(2) {
            ReleasePurpose::Escrow
        } else {
            ReleasePurpose::Bond
        },
        chain_id: sha256("chio-lms vector chain_id ", index),
        contract: first20(sha256("chio-lms vector contract ", index)),
        subject: sha256("chio-lms vector subject ", index),
        party: first20(sha256("chio-lms vector party ", index)),
        nonce: sha256("chio-lms vector nonce ", index),
    }
}

/// The master secret of the generated cases.
///
/// # Errors
///
/// If the master secret cannot be built.
pub fn generated_master() -> Result<MasterSecret, Box<dyn Error>> {
    let bytes: [u8; 32] = Sha256::digest(b"chio-lms vector master").into();
    Ok(MasterSecret::from_bytes(bytes)?)
}

fn rfc_case() -> Result<VectorCase, Box<dyn Error>> {
    let rfc: RfcInput = serde_json::from_str(RFC_CASE_JSON)?;
    let identifier = <[u8; 16]>::try_from(hex::decode(&rfc.identifier)?)
        .map_err(|_| "RFC identifier must be 16 bytes")?;
    let message = hex::decode(&rfc.message)?;
    let signature = hex::decode(&rfc.signature)?;
    let k = public_key_candidate(
        &LmotsIdentifier::from_bytes(identifier),
        rfc.q,
        &message,
        &signature,
    )?;
    Ok(VectorCase {
        source: "rfc8554".to_owned(),
        identifier: rfc.identifier,
        q: rfc.q,
        k: hex::encode(k),
        message: rfc.message,
        signature: rfc.signature,
        context_info: None,
    })
}

/// The whole vector file, as written.
///
/// # Errors
///
/// If the RFC transcription does not parse, or signing fails.
pub fn vector_document() -> Result<String, Box<dyn Error>> {
    let master = generated_master()?;
    let store = MemoryStateStore::new(&master);
    let signer = OneTimeSigner::new(&master, &store)?;

    let mut cases = vec![rfc_case()?];
    for index in 0..8 {
        let context = generated_context(index);
        let message = sha256("chio-lms message ", index);
        let public_key = signer.issue(&context)?;
        let signature = signer.sign(&context, &message)?;
        cases.push(VectorCase {
            source: "chio-lms".to_owned(),
            identifier: hex::encode(public_key.identifier().as_bytes()),
            q: public_key.q(),
            k: hex::encode(public_key.k()),
            message: hex::encode(message),
            signature: hex::encode(signature.as_bytes()),
            context_info: Some(hex::encode(context.to_info())),
        });
    }
    let file = VectorFile {
        schema: SCHEMA.to_owned(),
        cases,
    };
    let mut out = serde_json::to_string_pretty(&file)?;
    out.push('\n');
    Ok(out)
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: write_vectors <output.json>")?;
    std::fs::write(path, vector_document()?)?;
    Ok(())
}
