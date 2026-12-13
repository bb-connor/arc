//! libFuzzer entry-point module for `chio-did`.
//!
//! Gated behind the `fuzz` Cargo feature so it only compiles into the
//! standalone `chio-fuzz` workspace at `../../fuzz`. The production build of
//! `chio-did` never pulls in `arbitrary`, never exposes these symbols, and
//! never gets recompiled with libFuzzer instrumentation.
//!
//! The single entry point [`fuzz_did_resolve`] consumes arbitrary bytes and
//! drives them through the trust-boundary surfaces in `chio-did`:
//!
//! 1. [`DidChio::from_str`] - the `did:chio:<key id hex>` parser.
//! 2. [`DidChio::resolve`] - resolution of a parsed DID through an empty
//!    [`KeySet`] and through a one-key [`KeySet`]. Exactly the held key's DID
//!    must resolve in the latter, with the held key's bytes.
//! 3. [`DidChio`] via [`serde_json::from_slice`] - the text-form
//!    deserializer used wherever a DID arrives inside a JSON artifact.
//! 4. [`DidService::new`] - the [`url::Url`] validation path.
//! 5. [`DidDocument`] via [`serde_json::from_slice`] - Chio's reader for the
//!    `JsonWebKey` / `AKP` document. A document it accepts must serialize
//!    and read back to itself. The held key's document, built through
//!    [`crate::BoundDid::document`], must read back too.
//!
//! Every path is fail-closed: invalid input must surface as an `Err(_)`,
//! never a panic, abort, or undefined behaviour. No network resolution is
//! invoked, and no other DID method is exposed by this crate, so there is no
//! off-host resolver surface to drive.

use std::str::FromStr;
use std::sync::OnceLock;

use chio_core_types::crypto::{KeySet, PublicKey};
use chio_core_types::Keypair;

use crate::{DidChio, DidDocument, DidError, DidService, ResolveOptions};

/// The one key the fuzz key set holds, and that set, built once per
/// process.
fn held_key_and_set() -> &'static (PublicKey, KeySet) {
    static HELD: OnceLock<(PublicKey, KeySet)> = OnceLock::new();
    HELD.get_or_init(|| {
        let key = Keypair::from_seed(&[0x42; 32]).public_key();
        let Ok(set) = KeySet::from_untrusted_keys([key.clone()]) else {
            panic!("the one-key fixture must build");
        };
        (key, set)
    })
}

/// Drive arbitrary bytes through the `chio-did` trust-boundary surface.
///
/// # Panics
///
/// When either set disagrees with the requested id, the held key fails to
/// produce its document, or an accepted document does not read back to itself.
pub fn fuzz_did_resolve(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(did) = DidChio::from_str(text) {
            assert_resolution(&did);
        }
        // Service-endpoint URL validator. Constant id and type so the only
        // varying input is the URL bytes under test.
        let _ = DidService::new("did:chio:fuzz#endpoint", "ChioFuzzService", text);
    }
    // Text-form deserializer. Operates on the raw byte slice so non-UTF-8
    // inputs still drive `serde_json`'s UTF-8 validation path.
    if let Ok(did) = serde_json::from_slice::<DidChio>(data) {
        assert_resolution(&did);
    }
    // Document reader.
    if let Ok(document) = serde_json::from_slice::<DidDocument>(data) {
        assert_resolution(document.did());
        assert_reads_back(&document);
    }
}

fn assert_resolution(did: &DidChio) {
    assert_eq!(did.resolve(&KeySet::default()), Err(DidError::Unresolved));
    let (held, one_key) = held_key_and_set();
    let result = did.resolve(one_key);
    if did.key_id() != &held.id() {
        assert_eq!(result, Err(DidError::Unresolved));
        return;
    }
    let Ok(bound) = result else {
        panic!("the held DID must resolve");
    };
    assert_eq!(bound.did(), did);
    assert_eq!(bound.public_key().id(), held.id());
    assert_eq!(bound.public_key().as_bytes(), held.as_bytes());
    let Ok(document) = bound.document(&ResolveOptions::default()) else {
        panic!("the held DID must produce a document");
    };
    assert_eq!(document.did(), did);
    assert_reads_back(&document);
}

fn assert_reads_back(document: &DidDocument) {
    let text = serde_json::to_vec(document);
    assert!(text.is_ok(), "an accepted document did not serialize");
    if let Ok(text) = text {
        let read = serde_json::from_slice::<DidDocument>(&text);
        assert!(
            matches!(&read, Ok(read) if read == document),
            "a document did not read back to itself"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_entry_point_survives_resolvable_and_malformed_inputs() {
        let held = DidChio::for_public_key(&held_key_and_set().0).to_string();
        let held_json = format!("\"{held}\"");
        let (_, one_key) = held_key_and_set();
        let held_document = serde_json::to_string(
            &DidChio::from_str(&held)
                .unwrap()
                .resolve(one_key)
                .unwrap()
                .document(&ResolveOptions::default())
                .unwrap(),
        )
        .unwrap();
        let unknown =
            DidChio::for_public_key(&Keypair::from_seed(&[1; 32]).public_key()).to_string();
        let inputs: [&[u8]; 9] = [
            held.as_bytes(),
            held_json.as_bytes(),
            held_document.as_bytes(),
            unknown.as_bytes(),
            b"did:chio:",
            b"did:key:z6Mk",
            b"https://trust.example.com/receipts",
            &[0xff, 0xfe, 0x00],
            b"",
        ];
        for input in inputs {
            fuzz_did_resolve(input);
        }
    }
}
