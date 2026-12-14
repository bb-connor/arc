//! Recovery authority vectors shared with the Python and TypeScript bindings.
use chio_core_types::{canonical_json_bytes, recovery::*};
use chio_security_types::recovery::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[path = "../../../tooling/chio-spec-validate/src/utf8_bytes.rs"]
mod utf8_bytes;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const POSITIVE: &str = include_str!("../../../../spec/vectors/recovery/v1/authority-positive.json");
const CORPUS: &str = include_str!("../../../../spec/vectors/recovery/v1/authority-contracts.json");
#[derive(Deserialize)]
struct Corpus {
    format_version: u8,
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    name: String,
    contract: String,
    valid: bool,
    schema_valid: bool,
    wire: String,
}
fn typed<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> bool {
    decode_contract::<T>(bytes).is_ok()
}
fn accepts(kind: &str, bytes: &[u8]) -> bool {
    match kind {
        "action" => typed::<ActionIntentV1>(bytes),
        "requirements" => typed::<AuthorizationRequirementsV1>(bytes),
        "grant_binding" => typed::<RecoveryGrantBindingV1>(bytes),
        "approval_intent" => typed::<ApprovalIntentV1>(bytes),
        "command" => typed::<RecoveryCommandV1>(bytes),
        "support_issue_input" => typed::<RecoverySupportIssueInputV1>(bytes),
        "provider_body" => typed::<RecoveryProviderFinalityV1>(bytes),
        "grant" => decode_contract::<SignedRecoveryGrant>(bytes).is_ok_and(|grant| {
            grant
                .verify_integrity_embedded_key()
                .is_ok_and(|valid| valid)
        }),
        "coverage" => {
            decode_contract::<SignedAuthorityCoverageAttestationV1>(bytes).is_ok_and(|proof| {
                proof
                    .verify_integrity_embedded_key()
                    .is_ok_and(|valid| valid)
            })
        }
        "provider_finality" => decode_contract::<SignedRecoveryProviderFinalityV1>(bytes)
            .is_ok_and(|proof| {
                proof
                    .verify_integrity_embedded_key()
                    .is_ok_and(|valid| valid)
            }),
        _ => typed::<Value>(bytes),
    }
}
fn schema_name(kind: &str) -> &str {
    match kind {
        "action" => "action-intent",
        "requirements" => "authorization-requirements",
        "grant_binding" => "grant-binding",
        "approval_intent" => "approval-intent",
        "grant" => "signed-recovery-grant",
        "coverage" => "signed-authority-coverage",
        "provider_finality" => "signed-provider-finality",
        "provider_body" => "provider-finality",
        name => name,
    }
}
#[test]
#[ignore = "pq-cutover-wave-8: spec/vectors/recovery/v1/authority-contracts.json"]
fn recovery_shared_closed_wire_and_signature_corpus() -> Result {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-wire/v1");
    let mut registry = jsonschema::Registry::new();
    let mut schemas = std::collections::BTreeMap::new();
    for group in std::fs::read_dir(&root)? {
        let group = group?;
        if !group.file_type()?.is_dir() {
            continue;
        }
        for path in std::fs::read_dir(group.path())? {
            let path = path?.path();
            if !path.to_string_lossy().ends_with(".schema.json") {
                continue;
            }
            let value: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
            let Some(id) = value["$id"].as_str().map(str::to_owned) else {
                continue;
            };
            registry = registry.add(&id, value.clone())?;
            let file_id = format!(
                "https://chio.world/schemas/chio-wire/v1/{}",
                path.strip_prefix(&root)?.to_string_lossy()
            );
            if id != file_id {
                registry = registry.add(&file_id, value.clone())?;
            }
            schemas.insert(
                path.file_name()
                    .ok_or("schema filename")?
                    .to_string_lossy()
                    .into_owned(),
                value,
            );
        }
    }
    let registry = registry.prepare()?;
    let corpus: Corpus = serde_json::from_str(CORPUS)?;
    assert_eq!(corpus.format_version, 1);
    for vector in corpus.vectors {
        let schema = &schemas[&format!(
            "{}.schema.json",
            schema_name(&vector.contract).replace('_', "-")
        )];
        let validator = jsonschema::options()
            .with_keyword("x-maxUtf8Bytes", utf8_bytes::keyword)
            .with_registry(&registry)
            .build(schema)?;
        let shape = validator.is_valid(&serde_json::from_str::<Value>(&vector.wire)?);
        assert_eq!(shape, vector.schema_valid, "shape: {}", vector.name);
        assert_eq!(
            shape && accepts(&vector.contract, vector.wire.as_bytes()),
            vector.valid,
            "typed/crypto: {}",
            vector.name
        );
    }
    Ok(())
}
#[test]
#[ignore = "pq-cutover-wave-8: spec/vectors/recovery/v1/authority-positive.json"]
fn disclosure_grants_select_their_shape_by_kind() -> Result {
    let positive: Value = serde_json::from_str(POSITIVE)?;
    let action: ActionIntentV1 = serde_json::from_value(positive["action"].clone())?;
    let preview: Vec<Value> = serde_json::from_str(
        positive["review_document"]["canonical_preview"]
            .as_str()
            .ok_or("native review preview")?,
    )?;
    assert_eq!(
        preview.first().ok_or("native review action")?["origin"],
        serde_json::to_value(&action.origin)?
    );
    let signed: SignedRecoveryGrant = serde_json::from_value(positive["grant"].clone())?;
    assert!(signed.verify_integrity_embedded_key()?);
    let key = chio_core_types::Keypair::from_seed(&[143; 32]);
    let declassification =
        chio_core_types::SignedDeclassificationGrant::sign(signed.body().claims.clone(), &key)?;
    let bytes = canonical_json_bytes(&declassification)?;
    let selected: SignedDisclosureGrant = decode_contract(&bytes)?;
    assert!(selected.declassification().is_some());
    assert!(selected.recovery().is_none());
    assert_eq!(bytes, canonical_json_bytes(&selected)?);
    let recovery: SignedDisclosureGrant = signed.clone().into();
    assert_eq!(
        decode_contract::<SignedDisclosureGrant>(&canonical_json_bytes(&recovery)?)?,
        recovery
    );
    assert_eq!(
        positive["request"]["declassification_grant"],
        serde_json::to_value(&recovery)?
    );
    assert!(
        serde_json::from_value::<chio_core_types::SignedDeclassificationGrant>(
            serde_json::to_value(&recovery)?
        )
        .is_err()
    );
    for value in [
        serde_json::json!({"kind":null,"grant":signed}),
        serde_json::json!({"grant":signed}),
        serde_json::json!({"kind":"recovery","grant":null}),
        serde_json::json!({"kind":"unknown","grant":signed}),
    ] {
        assert!(decode_contract::<SignedDisclosureGrant>(&canonical_json_bytes(&value)?).is_err());
    }
    let mut swapped = serde_json::to_value(&signed)?;
    swapped["signature"] = serde_json::to_value(declassification.signature())?;
    let swapped: SignedRecoveryGrant = serde_json::from_value(swapped)?;
    assert!(!swapped.verify_integrity_embedded_key()?);
    let proof: SignedAuthorityCoverageAttestationV1 =
        serde_json::from_value(positive["coverage"][0].clone())?;
    assert!(proof.verify_integrity_embedded_key()?);
    assert!(proof.verify_signature(proof.authority_key())?);
    assert!(matches!(
        proof.verify_signature(
            &chio_core_types::crypto::Keypair::from_seed(&[0x5a; 32]).public_key()
        ),
        Err(chio_core_types::Error::SignerKeyMismatch)
    ));
    assert!(matches!(
        chio_core_types::crypto::verify_wrapped(
            proof.authority_key(),
            chio_core_types::recovery::CHIO_RECOVERY_GRANT_SCHEMA,
            proof.body(),
            proof.signature(),
        ),
        Err(chio_core_types::Error::SignatureRejected)
    ));
    assert!(!format!("{signed:?}").contains("private-canary"));
    Ok(())
}

#[test]
#[ignore = "pq-cutover-wave-8: spec/vectors/recovery/v1/authority-positive.json"]
fn recovery_grant_refuses_the_declassification_grant_shape() -> Result {
    let positive: Value = serde_json::from_str(POSITIVE)?;
    let signed: SignedRecoveryGrant = serde_json::from_value(positive["grant"].clone())?;
    let key = chio_core_types::Keypair::from_seed(&[143; 32]);
    let declassification =
        chio_core_types::SignedDeclassificationGrant::sign(signed.body().claims.clone(), &key)?;
    let refused = decode_contract::<SignedRecoveryGrant>(&canonical_json_bytes(&declassification)?);
    assert_eq!(refused.err(), Some(ContractError::Malformed));
    Ok(())
}

#[test]
fn action_intents_require_a_closed_native_origin() -> Result {
    let positive: Value = serde_json::from_str(POSITIVE)?;
    let action: ActionIntentV1 = serde_json::from_value(positive["action"].clone())?;
    let wire = canonical_json_bytes(&action)?;
    assert_eq!(decode_contract::<ActionIntentV1>(&wire)?, action);
    for mutation in 0..5 {
        let mut value = serde_json::to_value(&action)?;
        match mutation {
            0 => value["origin"]["operation"]["operation_version"] = 0.into(),
            1 => value["origin"]["request_id"] = "foreign whitespace".into(),
            2 => value["origin"]["claimed_authority"] = true.into(),
            3 => value["origin"] = Value::Null,
            _ => {
                value
                    .as_object_mut()
                    .ok_or("action object")?
                    .remove("origin");
            }
        }
        assert_eq!(
            decode_contract::<ActionIntentV1>(&canonical_json_bytes(&value)?).err(),
            Some(ContractError::Malformed)
        );
    }
    Ok(())
}

fn coverage_body() -> Result<AuthorityCoverageAttestationV1> {
    let fixture: Value = serde_json::from_str(POSITIVE)?;
    let Some([proof]) = fixture["coverage"].as_array().map(Vec::as_slice) else {
        return Err("expected exactly one coverage proof".into());
    };
    Ok(serde_json::from_value(proof["body"].clone())?)
}

#[test]
fn coverage_rejects_missing_extra_or_ambiguous_refs() -> Result {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair};
    use chio_security_types::flow::PrincipalId;
    let body = coverage_body()?;
    let key = Keypair::from_seed(&[142; 32]);
    let id = key.public_key().id();
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::FlowRecovery, key.public_key())])?;
    let sign = |body| SignedAuthorityCoverageAttestationV1::sign(body, &key);
    let first = sign(body.clone())?;
    let mut other = body.clone();
    other.issuer_id = IssuerId::new("other")?;
    other.principal = PrincipalId::new("second")?;
    let second = sign(other.clone())?;
    let proofs = [first, second];
    let refs = [
        CoverageBodyRef::verify(&proofs[1], id, &pins)?,
        CoverageBodyRef::verify(&proofs[0], id, &pins)?,
    ];
    let digest = authority_coverage_digest(&proofs, &refs)?;
    let reversed = [proofs[1].clone(), proofs[0].clone()];
    assert_eq!(digest, authority_coverage_digest(&reversed, &refs)?);
    assert!(authority_coverage_digest(&[], &[]).is_err());
    assert!(authority_coverage_digest(&proofs, &refs[..1]).is_err());
    assert!(authority_coverage_digest(&proofs[..1], &refs).is_err());

    // Keep the body and signer fixed but present the signature over the other body.
    let mut swapped = serde_json::to_value(&proofs[0])?;
    swapped["signature"] = serde_json::to_value(proofs[1].signature())?;
    let invalid = [serde_json::from_value(swapped)?, proofs[1].clone()];
    assert!(CoverageBodyRef::verify(&invalid[0], id, &pins).is_err());
    assert!(authority_coverage_digest(&invalid, &refs).is_err());

    let resigned = [sign(body.clone())?, proofs[1].clone()];
    let fresh = [
        CoverageBodyRef::verify(&resigned[0], id, &pins)?,
        CoverageBodyRef::verify(&resigned[1], id, &pins)?,
    ];
    assert_eq!(digest, authority_coverage_digest(&resigned, &fresh)?);

    let mut same_issuer = other.clone();
    same_issuer.issuer_id = body.issuer_id.clone();
    let mut same_principal = other;
    same_principal.principal = body.principal.clone();
    for collision in [same_issuer, same_principal, body] {
        let pair = [proofs[0].clone(), sign(collision)?];
        let checked = [
            CoverageBodyRef::verify(&pair[0], id, &pins)?,
            CoverageBodyRef::verify(&pair[1], id, &pins)?,
        ];
        assert!(authority_coverage_digest(&pair, &checked).is_err());
    }
    Ok(())
}

#[test]
fn coverage_digest_binds_signer_and_body() -> Result {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair};
    use sha2::{Digest, Sha256};

    let first = Keypair::from_seed(&[142; 32]);
    let second = Keypair::from_seed(&[143; 32]);
    let role = AuthorityRole::FlowRecovery;
    let pins =
        DisjointRoleKeys::from_pins([(role, first.public_key()), (role, second.public_key())])?;
    let digest_for = |body, key: &Keypair| -> Result<CoverageDigest> {
        let proof = SignedAuthorityCoverageAttestationV1::sign(body, key)?;
        let checked = CoverageBodyRef::verify(&proof, key.public_key().id(), &pins)?;
        Ok(authority_coverage_digest(
            std::slice::from_ref(&proof),
            &[checked],
        )?)
    };

    let mut body = coverage_body()?;
    body.challenge = ChallengeId::new("challenge-a")?;
    let digest = digest_for(body.clone(), &first)?;
    let unsigned = canonical_json_bytes(&serde_json::json!([{
        "body": &body,
        "signer_id": first.public_key().id().to_hex()
    }]))?;
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"chio.recovery.authority-coverage.v2\0")
        .chain_update(&unsigned)
        .finalize()
        .into();
    assert_eq!(digest.as_bytes(), &expected);
    assert_ne!(digest, digest_for(body.clone(), &second)?);
    body.challenge = ChallengeId::new("challenge-b")?;
    assert_ne!(digest, digest_for(body, &first)?);
    Ok(())
}

#[test]
fn coverage_order_uses_principal_before_issuer() -> Result {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair};
    use chio_security_types::flow::PrincipalId;
    use sha2::{Digest, Sha256};

    let alice = Keypair::from_seed(&[144; 32]);
    let bob = Keypair::from_seed(&[145; 32]);
    let role = AuthorityRole::FlowRecovery;
    let pins = DisjointRoleKeys::from_pins([(role, alice.public_key()), (role, bob.public_key())])?;
    let mut a = coverage_body()?;
    a.principal = PrincipalId::new("alice")?;
    a.issuer_id = IssuerId::new("issuer-z")?;
    let mut b = a.clone();
    b.principal = PrincipalId::new("bob")?;
    b.issuer_id = IssuerId::new("issuer-a")?;
    let first = alice.public_key().id();
    let second = bob.public_key().id();
    // Independent of both input orders. Sorting by issuer gives the opposite array.
    let bytes = canonical_json_bytes(&serde_json::json!([
        {"body": &a, "signer_id": first.to_hex()},
        {"body": &b, "signer_id": second.to_hex()}
    ]))?;
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"chio.recovery.authority-coverage.v2\0")
        .chain_update(bytes)
        .finalize()
        .into();
    let proofs = [
        SignedAuthorityCoverageAttestationV1::sign(b, &bob)?,
        SignedAuthorityCoverageAttestationV1::sign(a, &alice)?,
    ];
    let mut refs = [
        CoverageBodyRef::verify(&proofs[0], second, &pins)?,
        CoverageBodyRef::verify(&proofs[1], first, &pins)?,
    ];
    assert_eq!(
        authority_coverage_digest(&proofs, &refs)?.as_bytes(),
        &expected
    );
    refs.reverse();
    assert_eq!(
        authority_coverage_digest(&proofs, &refs)?.as_bytes(),
        &expected
    );
    assert!(CoverageBodyRef::verify(&proofs[0], first, &pins).is_err());
    let wrong = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, bob.public_key())])?;
    assert!(CoverageBodyRef::verify(&proofs[0], second, &wrong).is_err());
    Ok(())
}

#[test]
fn coverage_caps_unique_verified_proofs_at_the_recovery_limit() -> Result {
    use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair};
    use chio_security_types::flow::PrincipalId;

    let key = Keypair::from_seed(&[146; 32]);
    let pins = DisjointRoleKeys::from_pins([(AuthorityRole::FlowRecovery, key.public_key())])?;
    let template = coverage_body()?;
    let limit = MAX_RECOVERY_APPROVAL_ATTESTATIONS;
    let mut proofs = Vec::new();
    for index in 0..=limit {
        let mut body = template.clone();
        body.issuer_id = IssuerId::new(&format!("issuer-{index}"))?;
        body.principal = PrincipalId::new(format!("principal-{index}"))?;
        proofs.push(SignedAuthorityCoverageAttestationV1::sign(body, &key)?);
    }
    let refs = proofs
        .iter()
        .map(|proof| CoverageBodyRef::verify(proof, key.public_key().id(), &pins))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    authority_coverage_digest(&proofs[..limit], &refs[..limit])?;
    assert!(authority_coverage_digest(&proofs, &refs).is_err());
    Ok(())
}
