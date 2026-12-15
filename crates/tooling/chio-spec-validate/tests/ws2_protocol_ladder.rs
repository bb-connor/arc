use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use chio_core_types::crypto::{
    sign_wrapped, AuthorityRole, DisjointRoleKeys, KeyId, Keypair, RoleKeyResolver, RoleSigner,
    Signature, SIGNATURE_LEN,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SIGNED_SCHEMAS: [&str; 6] = [
    "chio.credit.receivable-iou-envelope.v1",
    "chio.factor.assignment-acknowledgement.v1",
    "chio.factor.assignment-agreement.v1",
    "chio.factor.assignment-bind-authorization.v1",
    "chio.factor.assignment-not-applied.v1",
    "chio.obligation.status-proof.v1",
];

const UNSIGNED_SCHEMAS: [&str; 4] = [
    "chio.factor.assignment-offer.v1",
    "chio.factor.discount-quote.v1",
    "chio.factor.normalized-assignment-request.v1",
    "chio.factor.receivable-claim.v1",
];

fn spec(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../../spec/{name}"))
}

fn section<'a>(text: &'a str, start: &str, end: &str) -> TestResult<&'a str> {
    let section = text
        .split_once(start)
        .map(|(_, section)| section)
        .ok_or_else(|| io::Error::other(format!("missing section start: {start}")))?;
    section
        .split_once(end)
        .map(|(section, _)| section)
        .ok_or_else(|| io::Error::other(format!("missing section end: {end}")).into())
}

fn schema_bullets(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter_map(|line| line.strip_prefix("- `")?.strip_suffix('`'))
        .collect()
}

fn ladder_json(text: &str, key: &str, value: &str) -> TestResult<Value> {
    for block in text.split("```json").skip(1) {
        let Some((block, _)) = block.split_once("```") else {
            continue;
        };
        let parsed: Value = serde_json::from_str(block.trim())?;
        if parsed.get(key).and_then(Value::as_str) == Some(value) {
            return Ok(parsed);
        }
    }
    Err(io::Error::other(format!("missing ladder JSON where {key} is {value}")).into())
}

#[test]
fn protocol_names_the_exact_signed_and_unsigned_factoring_surfaces() -> TestResult {
    let protocol = std::fs::read_to_string(spec("PROTOCOL.md"))?;
    let factoring = section(
        &protocol,
        "The receivables-factoring contract registers",
        "Verified-outcome pricing registers",
    )?;
    let signed = section(
        factoring,
        "six signed artifact schemas:",
        "Their registry kinds",
    )?;
    let unsigned = section(
        factoring,
        "The following factoring schemas are unsigned canonical projections:",
        "They become evidence only",
    )?;

    assert_eq!(schema_bullets(signed), SIGNED_SCHEMAS.into_iter().collect());
    assert_eq!(
        schema_bullets(unsigned),
        UNSIGNED_SCHEMAS.into_iter().collect()
    );
    assert!(factoring.contains("MUST reject every unknown schema version"));
    assert!(factoring.contains("MUST NOT downgrade, reinterpret, or fall back"));
    for schema in [
        "chio.credit.iou-envelope.v1",
        "chio.credit.iou-envelope.v9",
        "chio.factor.assignment-agreement.v9",
    ] {
        assert!(!schema_bullets(signed).contains(schema));
    }
    Ok(())
}

#[test]
fn financial_ladder_pins_governed_actions_and_refuses_unknown_classes() -> TestResult {
    let path = spec("CHIO_LADDER.md");
    let ladder = std::fs::read_to_string(&path)?;
    let schema = ladder_json(
        &ladder,
        "$id",
        "chio.federation.governance-ladder-manifest.v1",
    )?;
    let mut manifest = ladder_json(
        &ladder,
        "manifest_id",
        "treasury.financial.ladder.2026-05-04",
    )?;
    let actions = manifest["action_classes"]
        .as_array()
        .ok_or_else(|| io::Error::other("financial ladder action_classes must be an array"))?;
    let matches: Vec<_> = actions
        .iter()
        .filter(|action| action["id"] == "factor.assignment_bind")
        .collect();
    let expected = json!({
        "id": "factor.assignment_bind",
        "title": "Receivable assignment binding",
        "mode": "receipt_backed",
        "destructive": true,
        "cross_org_visibility": "federated",
        "evidence_required": ["trust_activation", "workflow_receipt"],
        "co_sign": "bilateral_required",
        "consistency_model": "totally-ordered",
        "consistency_anchor": "hash-chain"
    });
    let refusal = json!("refuse");
    assert_eq!(matches, vec![&expected]);
    let fiscal_matches: Vec<_> = actions
        .iter()
        .filter(|action| action["id"] == "fiscal.amendment_activate")
        .collect();
    let expected_fiscal = json!({
        "id": "fiscal.amendment_activate",
        "title": "Fiscal amendment activation",
        "mode": "receipt_backed",
        "destructive": true,
        "cross_org_visibility": "private",
        "evidence_required": ["operator_report", "workflow_receipt", "external"],
        "co_sign": "none",
        "consistency_model": "totally-ordered",
        "consistency_anchor": "external-checkpoint"
    });
    assert_eq!(fiscal_matches, vec![&expected_fiscal]);
    assert_eq!(
        manifest.pointer("/ladder_refusal_policy/on_unknown_class"),
        Some(&refusal)
    );
    assert!(actions
        .iter()
        .all(|action| action["id"] != "factor.assignment_bind.v9"));

    let signer = Keypair::from_seed(&[7; 32]).public_key().id();
    let value = Signature::from_bytes(&[0x42; SIGNATURE_LEN])?.to_text();
    manifest["signature"] = json!({
        "signer": signer.to_hex(),
        "value": value
    });
    chio_spec_validate::validate_value(&path, &schema, &path, &manifest)?;
    let signature = &manifest["signature"];
    assert_eq!(
        signature["signer"]
            .as_str()
            .map(KeyId::from_hex)
            .transpose()?,
        Some(signer)
    );
    assert_eq!(
        signature["value"]
            .as_str()
            .map(Signature::from_text)
            .transpose()?
            .as_ref()
            .map(Signature::to_text),
        Some(value)
    );

    let mut with_alg = manifest.clone();
    with_alg["signature"]["alg"] = json!("ml-dsa-87");
    assert!(chio_spec_validate::validate_value(&path, &schema, &path, &with_alg).is_err());
    let mut classical = manifest.clone();
    classical["signature"] = json!({
        "signer_key": "00",
        "alg": "ed25519",
        "value": "00"
    });
    assert!(chio_spec_validate::validate_value(&path, &schema, &path, &classical).is_err());

    manifest["schema"] = json!("chio.federation.governance-ladder-manifest.v9");
    assert!(chio_spec_validate::validate_value(&path, &schema, &path, &manifest).is_err());
    Ok(())
}

/// The manifest body a signature covers: the manifest without `signature`.
fn unsigned_body(manifest: &Value) -> TestResult<Value> {
    let mut body = manifest.clone();
    body.as_object_mut()
        .ok_or_else(|| io::Error::other("ladder manifest must be an object"))?
        .remove("signature");
    Ok(body)
}

/// Verify a signed manifest the way a relying party does: resolve the
/// `signer` KeyId only from GovernanceAuthority pins, then verify the
/// wrapper over the body without `signature` under its `schema` id.
fn verify_manifest(manifest: &Value, pins: &DisjointRoleKeys) -> TestResult {
    let schema_id = manifest["schema"]
        .as_str()
        .ok_or_else(|| io::Error::other("ladder manifest must name its schema"))?;
    let signer = manifest
        .pointer("/signature/signer")
        .and_then(Value::as_str)
        .map(KeyId::from_hex)
        .transpose()?
        .ok_or_else(|| io::Error::other("ladder manifest must name its signer"))?;
    let signature = manifest
        .pointer("/signature/value")
        .and_then(Value::as_str)
        .map(Signature::from_text)
        .transpose()?
        .ok_or_else(|| io::Error::other("ladder manifest must carry a signature"))?;
    let pinned = pins
        .resolve(AuthorityRole::GovernanceAuthority, &signer)
        .ok_or_else(|| io::Error::other("ladder signer is not a pinned governance authority"))?;
    pins.verify_single_role(
        AuthorityRole::GovernanceAuthority,
        &pinned,
        schema_id,
        &unsigned_body(manifest)?,
        &signature,
    )?;
    Ok(())
}

#[test]
fn financial_ladder_manifest_signs_and_verifies_under_governance_authority() -> TestResult {
    let path = spec("CHIO_LADDER.md");
    let ladder = std::fs::read_to_string(&path)?;
    let schema = ladder_json(
        &ladder,
        "$id",
        "chio.federation.governance-ladder-manifest.v1",
    )?;
    let body = unsigned_body(&ladder_json(
        &ladder,
        "manifest_id",
        "treasury.financial.ladder.2026-05-04",
    )?)?;
    let schema_id = body["schema"]
        .as_str()
        .ok_or_else(|| io::Error::other("ladder manifest must name its schema"))?;
    assert_eq!(schema_id, "chio.federation.governance-ladder-manifest.v1");

    let governance = Keypair::from_seed(&[7; 32]);
    let signer = RoleSigner::new(
        AuthorityRole::GovernanceAuthority,
        Arc::new(governance.clone()),
    );
    let (outcome, _) = sign_wrapped(&signer, schema_id, &body)?;
    assert_eq!(outcome.public_key, governance.public_key());
    let mut manifest = body.clone();
    manifest["signature"] = json!({
        "signer": outcome.public_key.id().to_hex(),
        "value": outcome.signature.to_text()
    });
    chio_spec_validate::validate_value(&path, &schema, &path, &manifest)?;

    let pins = DisjointRoleKeys::from_pins([(
        AuthorityRole::GovernanceAuthority,
        governance.public_key(),
    )])?;
    verify_manifest(&manifest, &pins)?;

    // A changed governed action no longer verifies.
    let mut tampered = manifest.clone();
    tampered["ladder_refusal_policy"]["on_unknown_class"] = json!("allow");
    assert!(verify_manifest(&tampered, &pins).is_err());

    // The same key pinned under another role is not a governance authority.
    let capability_pins =
        DisjointRoleKeys::from_pins([(AuthorityRole::Capability, governance.public_key())])?;
    assert!(verify_manifest(&manifest, &capability_pins).is_err());

    // An unpinned signer is refused.
    let stranger = Keypair::from_seed(&[8; 32]);
    let stranger_signer = RoleSigner::new(AuthorityRole::GovernanceAuthority, Arc::new(stranger));
    let (stranger_outcome, _) = sign_wrapped(&stranger_signer, schema_id, &body)?;
    let mut unpinned = body.clone();
    unpinned["signature"] = json!({
        "signer": stranger_outcome.public_key.id().to_hex(),
        "value": stranger_outcome.signature.to_text()
    });
    assert!(verify_manifest(&unpinned, &pins).is_err());

    // Only the GovernanceAuthority role may sign the ladder schema.
    let capability_signer = RoleSigner::new(AuthorityRole::Capability, Arc::new(governance));
    assert!(sign_wrapped(&capability_signer, schema_id, &body).is_err());
    Ok(())
}
