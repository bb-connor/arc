//! Signer and corpus builder for the recovery authority vectors.
//!
//! `authority-positive.json` holds the authored positive contracts. Every
//! signature in it is derived from the fixed test signers, and
//! `authority-contracts.json` is derived from those positives by fixed
//! structural, signature, canonical-form and UTF-8 bound mutations.

use std::fs;

mod coverage;
use chio_core_types::crypto::Keypair;
use chio_core_types::recovery::{
    RecoveryGrantBody, SignedRecoveryGrant, SignedRecoveryProviderFinalityV1,
};
use chio_core_types::SignedDeclassificationGrant;
use serde::Serialize;
use serde_json::{json, Map, Value};

use super::{display_path, workspace_root, XtaskError};

const POSITIVE_PATH: &str = "spec/vectors/recovery/v1/authority-positive.json";
const CORPUS_PATH: &str = "spec/vectors/recovery/v1/authority-contracts.json";
const AUTHORITY_SEED: [u8; 32] = [143; 32];
const UNSAFE_INTEGER: &str = "9007199254740992";

/// Contracts whose positives carry a `version` member, with the member's path.
const VERSIONED: [(&str, &[&str]); 9] = [
    ("action", &["version"]),
    ("requirements", &["version"]),
    ("approval_intent", &["version"]),
    ("grant", &["body", "version"]),
    ("command", &["version"]),
    ("provider_finality", &["body", "version"]),
    ("coverage", &["body", "version"]),
    ("grant_binding", &["version"]),
    ("provider_body", &["version"]),
];
const UNVERSIONED: [&str; 5] = [
    "support_issue_effect",
    "support_issue_input",
    "command_response",
    "command_result",
    "review_document",
];
const SIGNED: [&str; 3] = ["grant", "coverage", "provider_finality"];

/// Decoded UTF-8 ceilings: (name, contract, field path, ceiling in bytes).
const UTF8_BOUNDS: [(&str, &str, &[&str], usize); 9] = [
    ("title", "support_issue_input", &["title"], 256),
    ("body", "support_issue_input", &["body"], 16_384),
    ("resource", "support_issue_effect", &["resource"], 2_048),
    ("provider", "provider_body", &["provider"], 256),
    ("account", "provider_body", &["account"], 256),
    ("capability", "action", &["capability_id"], 256),
    ("recipient", "requirements", &["recipient"], 256),
    ("purpose", "requirements", &["purpose"], 256),
    (
        "compartment",
        "requirements",
        &["source_label", "compartments", "0"],
        256,
    ),
];

pub fn run(check_only: bool) -> Result<(), XtaskError> {
    let root = workspace_root()?;
    let positive_path = root.join(POSITIVE_PATH);
    let corpus_path = root.join(CORPUS_PATH);
    let existing_positive = read(&positive_path)?;
    let existing_corpus = read(&corpus_path)?;
    let mut positive: Value = serde_json::from_str(&existing_positive)
        .map_err(|err| XtaskError::Json(display_path(&positive_path), err))?;
    sign_positive(&mut positive)?;
    let generated_positive = canonical_text(&positive)?;
    let mut generated_corpus = serde_json::to_string_pretty(&json!({
        "format_version": 1,
        "vectors": corpus(&positive)?,
    }))
    .map_err(|err| XtaskError::Json(CORPUS_PATH.to_owned(), err))?;
    generated_corpus.push('\n');

    if check_only {
        for (path, existing, generated) in [
            (&positive_path, &existing_positive, &generated_positive),
            (&corpus_path, &existing_corpus, &generated_corpus),
        ] {
            if existing != generated {
                return Err(XtaskError::Drift(format!(
                    "{} is stale; rerun `cargo xtask gen recovery-authority-vectors`",
                    display_path(path)
                )));
            }
        }
        println!("recovery authority vectors in sync");
        return Ok(());
    }
    for (path, generated) in [
        (&positive_path, &generated_positive),
        (&corpus_path, &generated_corpus),
    ] {
        fs::write(path, generated).map_err(|err| XtaskError::Io(display_path(path), err))?;
        println!("wrote {}", display_path(path));
    }
    Ok(())
}

fn read(path: &std::path::Path) -> Result<String, XtaskError> {
    fs::read_to_string(path).map_err(|err| XtaskError::Io(display_path(path), err))
}

fn drift(detail: impl std::fmt::Display) -> XtaskError {
    XtaskError::Drift(format!("recovery authority vectors: {detail}"))
}

fn sign_positive(positive: &mut Value) -> Result<(), XtaskError> {
    let authority = Keypair::from_seed(&AUTHORITY_SEED);
    coverage::sign_coverage(positive).map_err(drift)?;

    let grant_body: RecoveryGrantBody = typed(&positive["grant"]["body"])?;
    let grant = SignedRecoveryGrant::sign(grant_body, &authority).map_err(drift)?;
    positive["grant"] = to_value(&grant)?;
    positive["request"]["declassification_grant"] =
        json!({ "kind": "recovery", "grant": positive["grant"].clone() });

    let finality = SignedRecoveryProviderFinalityV1::sign(
        typed(&positive["provider_finality"]["body"])?,
        &authority,
    )
    .map_err(drift)?;
    positive["provider_finality"] = to_value(&finality)?;
    Ok(())
}

fn typed<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, XtaskError> {
    serde_json::from_value(value.clone()).map_err(drift)
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, XtaskError> {
    serde_json::to_value(value).map_err(drift)
}

fn canonical_text(value: &Value) -> Result<String, XtaskError> {
    let bytes = chio_core_types::canonical_json_bytes(value).map_err(drift)?;
    String::from_utf8(bytes).map_err(drift)
}

fn sample(positive: &Value, contract: &str) -> Result<Value, XtaskError> {
    let value = match contract {
        "coverage" => &positive["coverage"][0],
        "grant_binding" => &positive["grant"]["body"]["recovery"],
        "provider_body" => &positive["provider_finality"]["body"],
        other => &positive[other],
    };
    if value.is_null() {
        return Err(drift(format!("no positive {contract}")));
    }
    Ok(value.clone())
}

fn member<'a>(value: &'a mut Value, path: &[&str]) -> Result<&'a mut Value, XtaskError> {
    path.iter().try_fold(value, |node, key| match node {
        Value::Object(map) => map
            .get_mut(*key)
            .ok_or_else(|| drift(format!("missing member {key}"))),
        Value::Array(items) => key
            .parse::<usize>()
            .ok()
            .and_then(|index| items.get_mut(index))
            .ok_or_else(|| drift(format!("missing element {key}"))),
        _ => Err(drift(format!("cannot descend into {key}"))),
    })
}

fn object(value: &mut Value) -> Result<&mut Map<String, Value>, XtaskError> {
    value
        .as_object_mut()
        .ok_or_else(|| drift("expected an object"))
}

fn replace_once(text: &str, from: &str, to: &str) -> Result<String, XtaskError> {
    if text.matches(from).count() != 1 {
        return Err(drift(format!("expected exactly one {from}")));
    }
    Ok(text.replacen(from, to, 1))
}

fn with_unsafe_integer(text: &str, member: &str, value: &Value) -> Result<String, XtaskError> {
    replace_once(
        text,
        &format!("\"{member}\":{value}"),
        &format!("\"{member}\":{UNSAFE_INTEGER}"),
    )
}

struct Corpus(Vec<Value>);

impl Corpus {
    fn wire(&mut self, name: &str, contract: &str, valid: bool, schema_valid: bool, wire: String) {
        self.0.push(json!({
            "name": name,
            "contract": contract,
            "valid": valid,
            "schema_valid": schema_valid,
            "wire": wire,
        }));
    }

    fn value(
        &mut self,
        name: &str,
        contract: &str,
        valid: bool,
        schema_valid: bool,
        value: &Value,
    ) -> Result<(), XtaskError> {
        self.wire(name, contract, valid, schema_valid, canonical_text(value)?);
        Ok(())
    }

    fn refused(&mut self, name: &str, contract: &str, value: &Value) -> Result<(), XtaskError> {
        self.value(name, contract, false, false, value)
    }
}

/// Make a single signature fault. Reject malformed or untrusted positives
/// before emitting a case that claims to exercise cryptographic rejection.
fn invalid_signature(contract: &str, base: &Value) -> Result<Value, XtaskError> {
    use chio_core_types::crypto::{ensure_schema_role, AuthorityRole, PublicKey, Signature};
    use chio_core_types::recovery::{
        SignedAuthorityCoverageAttestationV1, CHIO_RECOVERY_AUTHORITY_COVERAGE_SCHEMA,
        CHIO_RECOVERY_GRANT_SCHEMA, CHIO_RECOVERY_PROVIDER_FINALITY_SCHEMA,
    };

    fn mutate<T: Serialize + serde::de::DeserializeOwned>(
        base: &Value,
        schema: &str,
        seed: &[u8; 32],
        verify: fn(&T, &PublicKey) -> chio_core_types::error::Result<bool>,
    ) -> Result<Value, XtaskError> {
        ensure_schema_role(schema, AuthorityRole::FlowRecovery).map_err(drift)?;
        let pinned = Keypair::from_seed(seed).public_key();
        let positive: T = typed(base)?;
        if to_value(&positive)? != *base
            || base["authority_key"] != to_value(&pinned)?
            || !verify(&positive, &pinned).map_err(drift)?
        {
            return Err(drift(format!("invalid positive for {schema}")));
        }

        // Alter one challenge bit, retaining the label and canonical encoding.
        let signature: Signature = typed(&base["signature"])?;
        let mut bytes = *signature.as_bytes();
        bytes[0] ^= 1;
        let mut changed = base.clone();
        changed["signature"] = to_value(&Signature::from_bytes(&bytes).map_err(drift)?)?;
        let negative: T = typed(&changed)?;
        // The typed verifier maps only SignatureRejected to Ok(false).
        // A parse, binding or validation error is not a signature negative.
        if to_value(&negative)? != changed || verify(&negative, &pinned).map_err(drift)? {
            return Err(drift(format!("expected signature rejection for {schema}")));
        }
        Ok(changed)
    }

    match contract {
        "grant" => mutate(
            base,
            CHIO_RECOVERY_GRANT_SCHEMA,
            &AUTHORITY_SEED,
            SignedRecoveryGrant::verify_signature,
        ),
        "coverage" => mutate(
            base,
            CHIO_RECOVERY_AUTHORITY_COVERAGE_SCHEMA,
            &[142; 32],
            SignedAuthorityCoverageAttestationV1::verify_signature,
        ),
        "provider_finality" => mutate(
            base,
            CHIO_RECOVERY_PROVIDER_FINALITY_SCHEMA,
            &AUTHORITY_SEED,
            SignedRecoveryProviderFinalityV1::verify_signature,
        ),
        _ => Err(drift("unknown signed recovery contract")),
    }
}

fn corpus(positive: &Value) -> Result<Vec<Value>, XtaskError> {
    let mut corpus = Corpus(Vec::new());
    let canary = Value::String("protected-canary".to_owned());

    for (contract, version) in VERSIONED {
        let base = sample(positive, contract)?;
        corpus.value(&format!("{contract}-positive"), contract, true, true, &base)?;
        for (label, replacement) in [("null", Value::Null), ("99", Value::from(99))] {
            let mut value = base.clone();
            *member(&mut value, version)? = replacement;
            corpus.refused(&format!("{contract}-version-{label}"), contract, &value)?;
        }
        let mut value = base;
        object(&mut value)?.insert("unexpected".to_owned(), canary.clone());
        corpus.refused(&format!("{contract}-unknown-field"), contract, &value)?;
    }
    for contract in UNVERSIONED {
        let base = sample(positive, contract)?;
        corpus.value(&format!("{contract}-positive"), contract, true, true, &base)?;
        let mut value = base;
        object(&mut value)?.insert("unexpected".to_owned(), canary.clone());
        corpus.refused(&format!("{contract}-unknown-field"), contract, &value)?;
    }

    let binding = sample(positive, "grant_binding")?;
    let mut fields = binding.clone();
    for field in object(&mut fields)?.keys() {
        let mut missing = binding.clone();
        object(&mut missing)?.remove(field);
        corpus.refused(
            &format!("grant_binding-missing-{field}"),
            "grant_binding",
            &missing,
        )?;
        let mut null = binding.clone();
        object(&mut null)?.insert(field.clone(), Value::Null);
        corpus.refused(
            &format!("grant_binding-null-{field}"),
            "grant_binding",
            &null,
        )?;
    }

    for contract in SIGNED {
        let base = sample(positive, contract)?;
        let forged = invalid_signature(contract, &base)?;
        corpus.value(
            &format!("{contract}-invalid-signature"),
            contract,
            false,
            true,
            &forged,
        )?;
        let mut unknown = base;
        unknown["algorithm"] = Value::String("unknown".to_owned());
        corpus.refused(&format!("{contract}-unknown-algorithm"), contract, &unknown)?;
    }

    let grant = sample(positive, "grant")?;
    let mut unbound = grant.clone();
    object(member(&mut unbound, &["body"])?)?.remove("recovery");
    corpus.refused("grant-missing-binding", "grant", &unbound)?;
    let claims = typed(&grant["body"]["claims"])?;
    let declassification =
        SignedDeclassificationGrant::sign(claims, &Keypair::from_seed(&AUTHORITY_SEED))
            .map_err(drift)?;
    corpus.refused(
        "grant-declassification-shape",
        "grant",
        &to_value(&declassification)?,
    )?;

    let command = canonical_text(&sample(positive, "command")?)?;
    let revision = sample(positive, "command")?["command"]["expected_revision"].clone();
    corpus.wire(
        "command-unsafe-integer",
        "command",
        false,
        false,
        with_unsafe_integer(&command, "expected_revision", &revision)?,
    );
    let binding_text = canonical_text(&binding)?;
    let epoch = binding["isolation_epoch"].clone();
    corpus.wire(
        "grant_binding-unsafe-integer",
        "grant_binding",
        false,
        false,
        with_unsafe_integer(&binding_text, "isolation_epoch", &epoch)?,
    );
    corpus.wire(
        "grant_binding-duplicate-key",
        "grant_binding",
        false,
        true,
        replace_once(
            &binding_text,
            "\"version\":1",
            "\"version\":1,\"version\":1",
        )?,
    );
    corpus.wire(
        "command-noncanonical",
        "command",
        false,
        true,
        serde_json::to_string_pretty(&sample(positive, "command")?).map_err(drift)?,
    );

    origin_vectors(&mut corpus, positive)?;
    utf8_vectors(&mut corpus, positive)?;
    Ok(corpus.0)
}

fn origin_vectors(corpus: &mut Corpus, positive: &Value) -> Result<(), XtaskError> {
    let action = sample(positive, "action")?;
    let origin = action["origin"].clone();
    let mutations: [(&str, &[&str], Option<Value>); 12] = [
        ("origin-missing", &[], None),
        ("origin-null", &["origin"], Some(Value::Null)),
        ("origin-empty", &["origin"], Some(json!({}))),
        ("origin-array", &["origin"], Some(json!([origin.clone()]))),
        ("origin-missing-operation", &["origin", "operation"], None),
        ("origin-missing-request_id", &["origin", "request_id"], None),
        ("origin-missing-closure", &["origin", "closure"], None),
        (
            "origin-operation-version-zero",
            &["origin", "operation", "operation_version"],
            Some(Value::from(0)),
        ),
        (
            "origin-closure-newline",
            &["origin", "closure"],
            Some(Value::String("closure\n".to_owned())),
        ),
        (
            "origin-request-id-newline",
            &["origin", "request_id"],
            Some(Value::String("request\n".to_owned())),
        ),
        (
            "origin-unknown-member",
            &["origin", "claimed_authority"],
            Some(Value::Bool(true)),
        ),
        (
            "origin-operation-unknown-member",
            &["origin", "operation", "other"],
            Some(Value::Bool(true)),
        ),
    ];
    for (name, path, replacement) in mutations {
        let mut value = action.clone();
        match (path.split_last(), replacement) {
            (None, _) => {
                object(&mut value)?.remove("origin");
            }
            (Some((last, parent)), Some(replacement)) => {
                object(member(&mut value, parent)?)?.insert((*last).to_owned(), replacement);
            }
            (Some((last, parent)), None) => {
                object(member(&mut value, parent)?)?.remove(*last);
            }
        }
        corpus.refused(name, "action", &value)?;
    }

    let text = canonical_text(&action)?;
    let version = origin["operation"]["operation_version"].clone();
    let version_token = format!("\"operation_version\":{version}");
    corpus.wire(
        "origin-operation-version-unsafe",
        "action",
        false,
        false,
        with_unsafe_integer(&text, "operation_version", &version)?,
    );
    for (name, token) in [
        ("origin-operation-version-float-token", "1.0"),
        ("origin-operation-version-exponent-token", "1e0"),
    ] {
        corpus.wire(
            name,
            "action",
            false,
            true,
            replace_once(
                &text,
                &version_token,
                &format!("\"operation_version\":{token}"),
            )?,
        );
    }
    let closure = origin["closure"]
        .as_str()
        .ok_or_else(|| drift("origin closure is not a string"))?;
    let closure_member = format!("\"closure\":\"{closure}\"");
    corpus.wire(
        "origin-duplicate",
        "action",
        false,
        true,
        replace_once(&text, "\"origin\":{", "\"origin\":null,\"origin\":{")?,
    );
    corpus.wire(
        "origin-duplicate-closure",
        "action",
        false,
        true,
        replace_once(
            &text,
            &closure_member,
            &format!("{closure_member},\"closure\":\"substituted-closure\""),
        )?,
    );
    corpus.wire(
        "action-noncanonical",
        "action",
        false,
        true,
        serde_json::to_string_pretty(&action).map_err(drift)?,
    );
    Ok(())
}

fn utf8_vectors(corpus: &mut Corpus, positive: &Value) -> Result<(), XtaskError> {
    for (name, contract, path, ceiling) in UTF8_BOUNDS {
        for (label, characters, valid) in [
            ("exact", ceiling / 2, true),
            ("oversized", ceiling / 2 + 1, false),
        ] {
            let mut value = sample(positive, contract)?;
            *member(&mut value, path)? = Value::String("\u{e9}".repeat(characters));
            let name = format!("utf8-{name}-{label}");
            corpus.value(&name, contract, valid, valid, &value)?;
        }
    }
    for (label, characters, valid) in [("exact", 128, true), ("oversized", 129, false)] {
        let wide = "\u{e9}".repeat(characters);
        for (name, owners) in [
            ("owner", json!({ wide.clone(): [wide.clone()] })),
            ("reader", json!({ "owner": ["owner", wide.clone()] })),
        ] {
            let mut value = sample(positive, "requirements")?;
            value["source_label"] = json!({
                "kind": "known",
                "owners": owners,
                "compartments": [],
            });
            let name = format!("utf8-{name}-{label}");
            corpus.value(&name, "requirements", valid, valid, &value)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::{
        recovery::{
            authority_coverage_digest, CoverageBodyRef, RecoveryDigestDomain,
            SignedAuthorityCoverageAttestationV1 as Proof,
        },
        AuthorityRole, CanonicalBytes, DisjointRoleKeys,
    };

    type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn authored_case() -> Check<Value> {
        Ok(serde_json::from_str(include_str!(
            "../../spec/vectors/recovery/v1/authority-positive.json"
        ))?)
    }

    fn checked<'a>(proof: &'a Proof, signer: &Keypair) -> Check<CoverageBodyRef<'a>> {
        let pin = signer.public_key();
        let id = pin.id();
        let pins = DisjointRoleKeys::from_pins([(AuthorityRole::FlowRecovery, pin)])?;
        Ok(CoverageBodyRef::verify(proof, id, &pins)?)
    }

    // Keep negative controls internally consistent so stale context hashes
    // cannot account for a label or interval refusal.
    fn rebind_requirements(case: &mut Value) -> Check {
        case["action"]["authorization_requirements"] = case["requirements"].clone();
        for (input, field, domain) in [
            (
                "requirements",
                "authorization_requirements",
                RecoveryDigestDomain::AuthorizationRequirements,
            ),
            (
                "action",
                "action_intent",
                RecoveryDigestDomain::ActionIntent,
            ),
        ] {
            let canonical = CanonicalBytes::new(&case[input])?;
            let digest = json!(domain.digest(&canonical).as_bytes());
            case["approval_intent"][field] = digest.clone();
            case["coverage"][0]["body"][field] = digest;
        }
        Ok(())
    }

    #[test]
    fn coverage_digest_survives_resigning() -> Check {
        let mut positive = authored_case()?;
        let reviewer = Keypair::from_seed(&[142; 32]);
        let body = positive["coverage"][0]["body"].clone();
        coverage::sign_coverage(&mut positive)?;
        let first = positive.clone();
        coverage::sign_coverage(&mut positive)?;
        for case in [&first, &positive] {
            let proof: Proof = serde_json::from_value(case["coverage"][0].clone())?;
            assert_eq!(serde_json::to_value(proof.body())?, body);
            let reference = checked(&proof, &reviewer)?;
            let digest = authority_coverage_digest(std::slice::from_ref(&proof), &[reference])?;
            assert_eq!(
                case["grant"]["body"]["recovery"]["coverage_digest"],
                json!(digest.as_bytes())
            );
        }
        assert_eq!(
            first["grant"]["body"]["recovery"]["coverage_digest"],
            positive["grant"]["body"]["recovery"]["coverage_digest"]
        );
        Ok(())
    }

    #[test]
    fn coverage_refuses_fixture_assignment_and_binding_drift() -> Check {
        let positive = authored_case()?;
        for field in [
            "principal",
            "issuer_id",
            "challenge",
            "source_basis",
            "obligations",
            "issued_at_unix_ms",
            "expires_at_unix_ms",
        ] {
            let mut changed = positive.clone();
            changed["coverage"][0]["body"][field] = Value::Null;
            assert!(coverage::sign_coverage(&mut changed).is_err(), "{field}");
        }
        for bundle in [
            json!([]),
            json!([positive["coverage"][0], positive["coverage"][0]]),
        ] {
            let mut changed = positive.clone();
            changed["coverage"] = bundle;
            assert!(coverage::sign_coverage(&mut changed).is_err());
        }
        for field in ["source_label", "admitted_target"] {
            let mut changed = positive.clone();
            let replacement = if field == "source_label" {
                "admitted_target"
            } else {
                "source_label"
            };
            changed["requirements"][field] = positive["requirements"][replacement].clone();
            rebind_requirements(&mut changed)?;
            assert_eq!(
                coverage::sign_coverage(&mut changed),
                Err("unexpected reviewer assignment or coverage binding".into())
            );
        }
        let mut changed = positive;
        changed["approval_intent"]["reviewer"] = json!("another");
        assert!(coverage::sign_coverage(&mut changed).is_err());
        Ok(())
    }

    #[test]
    fn coverage_requires_a_live_interval_at_review() -> Check {
        let positive = authored_case()?;
        let review = positive["approval_intent"]["issued_at_unix_ms"]
            .as_u64()
            .and_then(|start| start.checked_add(1))
            .ok_or("invalid authored review time")?;
        for (field, instant) in [
            (
                "issued_at_unix_ms",
                review.checked_add(1).ok_or("review time overflow")?,
            ),
            ("expires_at_unix_ms", review),
        ] {
            let mut changed = positive.clone();
            changed["approval_intent"][field] = json!(instant);
            changed["coverage"][0]["body"][field] = json!(instant);
            if field == "expires_at_unix_ms" {
                changed["requirements"]["validity_ceiling_unix_ms"] = json!(instant);
                rebind_requirements(&mut changed)?;
            }
            assert_eq!(
                coverage::sign_coverage(&mut changed),
                Err("review time outside the authored coverage interval".into())
            );
        }
        Ok(())
    }

    #[test]
    fn coverage_digest_binds_signer_and_body() -> Check {
        let mut positive = authored_case()?;
        coverage::sign_coverage(&mut positive)?;
        let reviewer = Keypair::from_seed(&[142; 32]);
        let other = Keypair::from_seed(&AUTHORITY_SEED);
        let proof: Proof = serde_json::from_value(positive["coverage"][0].clone())?;
        let expected = authority_coverage_digest(
            std::slice::from_ref(&proof),
            &[checked(&proof, &reviewer)?],
        )?;
        let foreign = Proof::sign(proof.body().clone(), &other)?;
        assert!(checked(&foreign, &reviewer).is_err());
        let mut body = serde_json::to_value(proof.body())?;
        body["issued_at_unix_ms"] = json!(proof.body().issued_at_unix_ms.get() + 1);
        let changed = Proof::sign(serde_json::from_value(body)?, &reviewer)?;
        for (different, signer) in [(&foreign, &other), (&changed, &reviewer)] {
            let digest = authority_coverage_digest(
                std::slice::from_ref(different),
                &[checked(different, signer)?],
            )?;
            assert_ne!(digest, expected);
        }
        Ok(())
    }

    #[test]
    fn coverage_rejects_ambiguous_missing_extra_duplicate_and_wrong_domain() -> Check {
        let mut positive = authored_case()?;
        coverage::sign_coverage(&mut positive)?;
        let reviewer = Keypair::from_seed(&[142; 32]);
        let proof: Proof = serde_json::from_value(positive["coverage"][0].clone())?;
        let mut other = serde_json::to_value(proof.body())?;
        other["principal"] = json!("another");
        other["issuer_id"] = json!("other-issuer");
        let second = Proof::sign(serde_json::from_value(other)?, &reviewer)?;
        let presented = [proof.clone(), second];
        let refs = [
            checked(&presented[0], &reviewer)?,
            checked(&presented[1], &reviewer)?,
        ];
        authority_coverage_digest(&presented, &refs)?;
        let singleton = std::slice::from_ref(&proof);
        assert!(authority_coverage_digest(&presented, &refs[..1]).is_err());
        assert!(authority_coverage_digest(singleton, &refs).is_err());
        assert!(authority_coverage_digest(singleton, &refs[1..]).is_err());
        for field in [None, Some("issuer_id"), Some("principal")] {
            let mut body = serde_json::to_value(proof.body())?;
            if let Some(field) = field {
                body[field] = json!("another");
            }
            let pair = [
                proof.clone(),
                Proof::sign(serde_json::from_value(body)?, &reviewer)?,
            ];
            let refs = [checked(&pair[0], &reviewer)?, checked(&pair[1], &reviewer)?];
            assert!(authority_coverage_digest(&pair, &refs).is_err());
        }
        assert_eq!(
            RecoveryDigestDomain::AuthorityCoverage.prefix(),
            b"chio.recovery.authority-coverage.v2\0"
        );
        // Both supplied hashes agree. Only checking the domain against the action catches this.
        let action = CanonicalBytes::new(&positive["action"])?;
        let wrong = json!(RecoveryDigestDomain::AuthorityCoverage
            .digest(&action)
            .as_bytes());
        positive["approval_intent"]["action_intent"] = wrong.clone();
        positive["coverage"][0]["body"]["action_intent"] = wrong;
        assert_eq!(
            coverage::sign_coverage(&mut positive),
            Err("incorrect action_intent digest".into())
        );
        Ok(())
    }

    fn signed_case() -> Check<Value> {
        let mut positive = authored_case()?;
        sign_positive(&mut positive).map_err(|e| e.to_string())?;
        Ok(positive)
    }

    fn verified_by(contract: &str, value: &Value, authority: &Keypair) -> Check<bool> {
        let pin = authority.public_key();
        Ok(match contract {
            "grant" => serde_json::from_value::<SignedRecoveryGrant>(value.clone())?
                .verify_signature(&pin)?,
            "coverage" => serde_json::from_value::<Proof>(value.clone())?.verify_signature(&pin)?,
            "provider_finality" => {
                serde_json::from_value::<SignedRecoveryProviderFinalityV1>(value.clone())?
                    .verify_signature(&pin)?
            }
            _ => return Err("unexpected signed contract".into()),
        })
    }

    #[test]
    fn invalid_signature_is_a_single_canonical_signature_fault() -> Check {
        use chio_core_types::crypto::Signature;

        let positive = signed_case()?;
        let reviewer = Keypair::from_seed(&[142; 32]);
        let authority = Keypair::from_seed(&AUTHORITY_SEED);
        for contract in SIGNED {
            let signer = if contract == "coverage" {
                &reviewer
            } else {
                &authority
            };
            let base = sample(&positive, contract).map_err(|e| e.to_string())?;
            assert!(verified_by(contract, &base, signer)?);
            let mut negative = invalid_signature(contract, &base).map_err(|e| e.to_string())?;
            let text = negative["signature"].as_str().ok_or("missing signature")?;
            assert!(text.starts_with("sig1."));
            let changed = Signature::from_text(text)?;
            assert_eq!(changed.to_text(), text);
            let original: Signature = serde_json::from_value(base["signature"].clone())?;
            let mut expected = *original.as_bytes();
            expected[0] ^= 1;
            assert!(changed.as_bytes() == &expected);
            assert!(!verified_by(contract, &negative, signer)?);
            assert!(matches!(
                invalid_signature(contract, &negative),
                Err(XtaskError::Drift(_))
            ));
            negative["signature"] = base["signature"].clone();
            assert_eq!(negative, base);
        }
        Ok(())
    }

    #[test]
    fn invalid_signature_refuses_wrong_authority_and_malformed_positives() -> Check {
        let positive = signed_case()?;
        for contract in SIGNED {
            let base = sample(&positive, contract).map_err(|e| e.to_string())?;
            // Exchange reviewer and authority. Each foreign envelope is valid under its own pin.
            let other = Keypair::from_seed(if contract == "coverage" {
                &AUTHORITY_SEED
            } else {
                &[142; 32]
            });
            let body = base["body"].clone();
            let foreign = match contract {
                "grant" => serde_json::to_value(SignedRecoveryGrant::sign(
                    serde_json::from_value(body)?,
                    &other,
                )?)?,
                "coverage" => {
                    serde_json::to_value(Proof::sign(serde_json::from_value(body)?, &other)?)?
                }
                "provider_finality" => serde_json::to_value(
                    SignedRecoveryProviderFinalityV1::sign(serde_json::from_value(body)?, &other)?,
                )?,
                _ => return Err("unexpected signed contract".into()),
            };
            assert!(verified_by(contract, &foreign, &other)?);
            let refused = |value: &Value| {
                assert!(matches!(
                    invalid_signature(contract, value),
                    Err(XtaskError::Drift(_))
                ));
            };
            refused(&foreign);
            let text = base["signature"].as_str().ok_or("missing signature")?;
            for signature in [
                Value::Null,
                json!("0".repeat(text.len())),
                json!(format!("{text}=")),
            ] {
                let mut malformed = base.clone();
                malformed["signature"] = signature;
                refused(&malformed);
            }
            let mut extended = base;
            extended["algorithm"] = json!("unknown");
            refused(&extended);
        }
        Ok(())
    }
}
