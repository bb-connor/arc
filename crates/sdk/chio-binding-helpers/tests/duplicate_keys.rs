//! Duplicate refusal and numeric contracts at JSON entry points.

#[path = "support/abi2.rs"]
mod abi2;

use chio_binding_helpers::{
    attach_signature, canonicalize_json_str, parse_capability_json, parse_receipt_json,
    parse_signed_manifest_json, sign_json, signing_input, verify_json, ErrorCode, Result,
};

use chio_core::crypto::{kat::KatSigner, AuthorityRole, DisjointRoleKeys, RoleSigner, Signer};
use std::sync::Arc;

const INVALID_INPUT: &str = "urn:chio:error:attest:signed-json-invalid-input";
const ROLE: AuthorityRole = AuthorityRole::Receipt;

fn signer() -> RoleSigner {
    RoleSigner::new(ROLE, Arc::new(KatSigner::from_seed(&[1; 32])))
}

const SCHEMA_ID: &str = "chio.receipt.v1";

fn assert_refused<T: std::fmt::Debug>(result: Result<T>) {
    let error = result
        .err()
        .unwrap_or_else(|| panic!("invalid input accepted"));
    assert_eq!(error.code(), ErrorCode::UntrustedInput);
    assert_eq!(error.to_string(), INVALID_INPUT);
}

#[test]
fn abi2_receipt_wrapper_requires_the_expected_role_and_pin() -> Result<()> {
    use abi2::{BODY, ROLE, SCHEMA};
    use chio_binding_helpers::trusted_keys;
    use sha2::{Digest, Sha512};

    let case = abi2::receipt_wrapper()?;
    let id = case.pin.id();
    let other = case.unrelated.id();
    assert_ne!(id, other);
    assert_eq!(case.signed.key_id, id.to_hex());
    assert_eq!(case.signed.schema_id, SCHEMA);
    assert_eq!(case.signed.canonical_json, BODY);
    let mut expected = b"chio.signing-wrapper.v2\0".to_vec();
    expected.extend_from_slice(&Sha512::digest(b"chio.receipt.v1"));
    expected.extend_from_slice(&Sha512::digest(b"[]"));
    assert_eq!(signing_input(SCHEMA, BODY)?.as_slice(), expected);

    let keys = [(id, case.pin), (other, case.unrelated)];
    let trusted = trusted_keys(&keys, &[(ROLE, id)])?;
    let signature = &case.signed.signature;
    verify_json(SCHEMA, BODY, ROLE, &id, &trusted, signature)?;
    assert_eq!(
        attach_signature(SCHEMA, BODY, ROLE, &id, &trusted, signature)?,
        case.signed
    );
    for assignment in [(ROLE, other), (AuthorityRole::Manifest, id)] {
        let policy = trusted_keys(&keys, &[assignment])?;
        for body in [BODY, "{}"] {
            let Err(error) = verify_json(SCHEMA, body, ROLE, &id, &policy, signature) else {
                panic!("accepted an unpinned signer")
            };
            assert_eq!(error.code(), ErrorCode::UnresolvedSigner);
            assert_eq!(error.to_string(), "unresolved signer");
        }
    }
    assert_eq!(
        verify_json(SCHEMA, "{}", ROLE, &id, &trusted, signature)
            .err()
            .map(|error| error.code()),
        Some(ErrorCode::SignatureRejected)
    );
    Ok(())
}

#[test]
fn json_entry_points_refuse_a_repeated_key() -> Result<()> {
    let repeated = r#"{"a":{"b":1,"b":2}}"#;

    assert_eq!(
        canonicalize_json_str(r#"{"a":{"b":1}}"#)?,
        r#"{"a":{"b":1}}"#
    );
    assert_refused(canonicalize_json_str(repeated));

    let signer = signer();
    let key = signer.public_key()?;
    let id = key.id();
    let pins = DisjointRoleKeys::from_pins([(ROLE, key)])?;
    assert_refused(parse_receipt_json(repeated));
    let signed = sign_json(SCHEMA_ID, r#"{"a":{"b":2}}"#, &signer)?;
    assert_refused(signing_input(SCHEMA_ID, repeated));
    assert_refused(sign_json(SCHEMA_ID, repeated, &signer));
    assert_refused(attach_signature(
        SCHEMA_ID,
        repeated,
        ROLE,
        &id,
        &pins,
        &signed.signature,
    ));
    verify_json(
        SCHEMA_ID,
        r#"{"a":{"b":2}}"#,
        ROLE,
        &id,
        &pins,
        &signed.signature,
    )?;
    assert_refused(verify_json(
        SCHEMA_ID,
        repeated,
        ROLE,
        &id,
        &pins,
        &signed.signature,
    ));

    assert_refused(parse_capability_json(repeated));
    assert_refused(parse_signed_manifest_json(repeated));
    assert_refused(parse_capability_json(r#"{"id":"cap","id":"cap"}"#));
    assert_refused(parse_signed_manifest_json(
        r#"{"manifest":{},"manifest":{}}"#,
    ));
    Ok(())
}

#[test]
fn canonical_helpers_normalize_numbers_and_signed_readers_refuse_them() -> Result<()> {
    let exponent = r#"{"a":{"b":2e0}}"#;
    let integer = r#"{"a":{"b":2}}"#;
    assert_eq!(canonicalize_json_str(exponent)?, integer);
    let signer = signer();
    let key = signer.public_key()?;
    let id = key.id();
    let pins = DisjointRoleKeys::from_pins([(ROLE, key)])?;
    let signed = sign_json(SCHEMA_ID, integer, &signer)?;
    assert_eq!(signed.canonical_json, integer);
    let spaced = r#" { "a": { "b": 2 } } "#;
    assert_eq!(
        signing_input(SCHEMA_ID, spaced)?,
        signing_input(SCHEMA_ID, integer)?
    );
    for text in [integer, spaced] {
        verify_json(SCHEMA_ID, text, ROLE, &id, &pins, &signed.signature)?;
        let attached = attach_signature(SCHEMA_ID, text, ROLE, &id, &pins, &signed.signature)?;
        assert_eq!(attached, signed);
    }
    // Signing and verification accept only lossless I-JSON, even when
    // the unsigned document helper can normalize the spelling.
    for text in [
        exponent,
        r#"{"a":{"b":9007199254740992}}"#,
        r#"{"a":{"b":0.123456789012345678901}}"#,
    ] {
        assert_refused(signing_input(SCHEMA_ID, text));
        assert_refused(sign_json(SCHEMA_ID, text, &signer));
        assert_refused(attach_signature(
            SCHEMA_ID,
            text,
            ROLE,
            &id,
            &pins,
            &signed.signature,
        ));
        assert_refused(verify_json(
            SCHEMA_ID,
            text,
            ROLE,
            &id,
            &pins,
            &signed.signature,
        ));
    }
    assert_refused(parse_receipt_json(exponent));
    assert_refused(parse_capability_json(r#"{"issued_at":1e0}"#));
    assert_refused(parse_signed_manifest_json(r#"{"version":1e0}"#));
    Ok(())
}

#[test]
fn json_entry_points_refuse_input_over_the_bound() -> Result<()> {
    fn too_large<T>(result: Result<T>) {
        let Err(error) = result else {
            panic!("oversized input accepted")
        };
        assert_eq!(error.code(), ErrorCode::UntrustedInput);
        assert_eq!(
            error.to_string(),
            "urn:chio:error:attest:signed-json-too-large"
        );
    }

    // A multibyte final string distinguishes the byte bound from a character limit.
    let body = r#"{"name":"λ"}"#;
    let bounded = format!("{body}{}", " ".repeat(1024 * 1024 - body.len()));
    let signer = signer();
    let key = signer.public_key()?;
    let id = key.id();
    let pins = DisjointRoleKeys::from_pins([(ROLE, key)])?;
    assert_eq!(canonicalize_json_str(&bounded)?, body);
    assert_eq!(
        signing_input(SCHEMA_ID, &bounded)?,
        signing_input(SCHEMA_ID, body)?
    );
    let signed = sign_json(SCHEMA_ID, &bounded, &signer)?;
    let signature = &signed.signature;
    verify_json(SCHEMA_ID, &bounded, ROLE, &id, &pins, signature)?;
    assert_eq!(
        attach_signature(SCHEMA_ID, &bounded, ROLE, &id, &pins, signature)?,
        signed
    );
    let oversized = bounded + " ";
    too_large(signing_input(SCHEMA_ID, &oversized));
    too_large(sign_json(SCHEMA_ID, &oversized, &signer));
    too_large(attach_signature(
        SCHEMA_ID, &oversized, ROLE, &id, &pins, signature,
    ));
    too_large(verify_json(
        SCHEMA_ID, &oversized, ROLE, &id, &pins, signature,
    ));
    too_large(parse_capability_json(&oversized));
    too_large(parse_signed_manifest_json(&oversized));
    too_large(parse_receipt_json(&oversized));
    too_large(canonicalize_json_str(&oversized));
    too_large(canonicalize_json_str(&" ".repeat(1024 * 1024 + 1)));
    Ok(())
}
