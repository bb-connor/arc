//! Coverage portion of the authored positive. Also exercised directly by
//! chio-flow tests, without introducing a generator dependency on the verifier.
use chio_core_types::{
    recovery::{
        authority_coverage_digest, CoverageBodyRef, RecoveryDigestDomain,
        SignedAuthorityCoverageAttestationV1 as Proof,
    },
    AuthorityRole, CanonicalBytes, DisjointRoleKeys, Keypair,
};
use serde_json::{json, Value};

pub(super) const COVERAGE_SEED: [u8; 32] = [142; 32];
// The common Flow case evaluates one millisecond after the authored approval.
const REVIEW_TIME_MS: u64 = 1_791_246_330_024;

pub(super) fn sign_coverage(positive: &mut Value) -> Result<(), String> {
    // The authored case assigns exactly the restricted compartment to reviewer.
    // Never derive assignments or pins from the old signed envelopes.
    let approval = &positive["approval_intent"];
    let requirements = &positive["requirements"];
    let action = &positive["action"];
    let Some([envelope]) = positive["coverage"].as_array().map(Vec::as_slice) else {
        return Err("expected exactly one reviewer attestation".into());
    };
    let body = &envelope["body"];
    // The only release is the restricted compartment. Check the two labels
    // independently of the obligations declared by the author and reviewer.
    let source = json!({"kind":"known","owners":{},"compartments":["restricted"]});
    let target = json!({"kind":"known","owners":{},"compartments":[]});
    let obligations = json!([{"kind":"compartment_release","compartment":"restricted"}]);
    if approval["reviewer"] != "reviewer"
        || body["issuer_id"] != "reviewer"
        || body["principal"] != "reviewer"
        || requirements["source_label"] != source
        || requirements["admitted_target"] != target
        || body["obligations"] != obligations
        || requirements["obligations"] != obligations
        || body["source_basis"] != action["basis"]
        || action["authorization_requirements"] != *requirements
        || requirements["issuer_scope"].is_null()
        || action["authority_scope"] != requirements["issuer_scope"]
        || action["scope"] != requirements["scope"]
        || body["expires_at_unix_ms"] != requirements["validity_ceiling_unix_ms"]
        || ["scope", "recipient", "purpose"]
            .iter()
            .any(|&k| approval[k].is_null() || approval[k] != requirements[k])
        || [
            "scope",
            "approval_intent",
            "challenge",
            "action_intent",
            "authorization_requirements",
            "obligations",
            "issued_at_unix_ms",
            "expires_at_unix_ms",
        ]
        .iter()
        .any(|&k| body[k].is_null() || body[k] != approval[k])
    {
        return Err("unexpected reviewer assignment or coverage binding".into());
    }
    // The checks above bind this interval to both approval and the requirements ceiling.
    if !matches!(
        (body["issued_at_unix_ms"].as_u64(), body["expires_at_unix_ms"].as_u64()),
        (Some(start), Some(end)) if (start..end).contains(&REVIEW_TIME_MS)
    ) {
        return Err("review time outside the authored coverage interval".into());
    }
    for (input, domain, field) in [
        (action, RecoveryDigestDomain::ActionIntent, "action_intent"),
        (
            requirements,
            RecoveryDigestDomain::AuthorizationRequirements,
            "authorization_requirements",
        ),
    ] {
        let canonical = CanonicalBytes::new(input).map_err(|e| e.to_string())?;
        if approval[field] != json!(domain.digest(&canonical).as_bytes()) {
            return Err(format!("incorrect {field} digest"));
        }
    }

    let signer = Keypair::from_seed(&COVERAGE_SEED);
    let proof = Proof::sign(
        serde_json::from_value(body.clone()).map_err(|e| e.to_string())?,
        &signer,
    )
    .map_err(|e| e.to_string())?;
    let digest = checked_digest(&proof)?;
    positive["coverage"] = serde_json::to_value([proof]).map_err(|e| e.to_string())?;
    positive["grant"]["body"]["recovery"]["coverage_digest"] = json!(digest);
    Ok(())
}

fn checked_digest(proof: &Proof) -> Result<[u8; 32], String> {
    let pin = Keypair::from_seed(&COVERAGE_SEED).public_key();
    let id = pin.id();
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::FlowRecovery, pin)])
        .map_err(|e| e.to_string())?;
    let reference = CoverageBodyRef::verify(proof, id, &keys).map_err(|e| e.to_string())?;
    let digest = authority_coverage_digest(std::slice::from_ref(proof), &[reference])
        .map_err(|e| e.to_string())?;
    Ok(*digest.as_bytes())
}

#[cfg(test)]
#[test]
fn bad_coverage_proof_cannot_count() -> Result<(), String> {
    let mut positive: Value = serde_json::from_str(include_str!(
        "../../../spec/vectors/recovery/v1/authority-positive.json"
    ))
    .map_err(|e| e.to_string())?;
    sign_coverage(&mut positive)?;
    let proof: Proof =
        serde_json::from_value(positive["coverage"][0].clone()).map_err(|e| e.to_string())?;
    let foreign = Proof::sign(proof.body().clone(), &Keypair::from_seed(&[143; 32]))
        .map_err(|e| e.to_string())?;
    assert!(checked_digest(&foreign).is_err());
    let mut changed = positive["coverage"][0].clone();
    changed["signature"] = json!(foreign.signature());
    let swapped: Proof = serde_json::from_value(changed).map_err(|e| e.to_string())?;
    assert_eq!(proof.body(), swapped.body());
    assert_eq!(proof.authority_key().id(), swapped.authority_key().id());
    assert!(checked_digest(&swapped).is_err());
    Ok(())
}
