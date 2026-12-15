use super::*;
use crate::test_keys;
use chio_core::crypto::AuthorityRole;
use chio_core::receipt::body::ChioReceiptBody;
use chio_core::receipt::decision::{Decision, ToolCallAction};
use chio_core::receipt::kinds::TrustLevel;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scoring(seeds: &[u8]) -> Result<ReputationConfig, Box<dyn std::error::Error>> {
    Ok(ReputationConfig::default()
        .with_trusted_kernel_keys(seeds.iter().map(|seed| test_keys::public_key(*seed)))
        .map_err(|error| format!("scoring pins: {error:?}"))?)
}

fn signed_receipt(
    seed: u8,
    label: &str,
    signed_subject: Option<KeyId>,
    attributed_subject: Option<KeyId>,
) -> chio_core::error::Result<ChioReceipt> {
    let body = ChioReceiptBody {
        id: label.to_string(),
        timestamp: 1_700_000_000,
        capability_id: "passport-test".into(),
        tool_server: "fixture".into(),
        tool_name: "read".into(),
        action: ToolCallAction::from_parameters(serde_json::json!({"label": label}))?,
        receipt_kind: Default::default(),
        boundary_class: Default::default(),
        observation_outcome: None,
        tool_origin: Default::default(),
        redaction_mode: Default::default(),
        actor_chain: Vec::new(),
        decision: Some(Decision::Allow),
        content_hash: chio_core::sha256_hex(label.as_bytes()),
        policy_hash: chio_core::sha256_hex(b"passport-test-policy"),
        evidence: Vec::new(),
        metadata: attributed_subject.map(|subject| {
            serde_json::json!({
                "attribution": {
                    "subject_key": subject.to_string(),
                    "issuer_key": "fixture",
                    "delegation_depth": 0,
                }
            })
        }),
        trust_level: TrustLevel::Mediated,
        tenant_id: None,
        signer: test_keys::key_id(seed),
        subject: signed_subject,
    };
    ChioReceipt::sign(body, &test_keys::role_signer(seed, AuthorityRole::Receipt))
}

fn unverified(result: Result<(), CliError>) -> bool {
    matches!(result, Err(error) if error.to_string().contains(
        "UnverifiedReceiptInSignedArtifact: passport receipt failed verification"
    ))
}

#[test]
fn one_invalid_receipt_rejects_the_whole_passport_corpus() -> TestResult {
    let scoring = scoring(&[31, 32])?;
    let first = signed_receipt(31, "first", None, None)?;
    let last = signed_receipt(32, "last", None, None)?;
    verified_passport_receipts(&[first.clone(), last.clone()], &scoring)?;
    assert!(unverified(verified_passport_receipts(
        std::slice::from_ref(&first),
        &ReputationConfig::default()
    )));

    let foreign = signed_receipt(33, "foreign", None, None)?;
    assert!(foreign.verify_signature(&test_keys::public_key(33))?);
    let mut substituted = signed_receipt(32, "substituted", None, None)?;
    assert!(substituted.verify_signature(&test_keys::public_key(32))?);
    substituted.signature = signed_receipt(31, "signature-source", None, None)?.signature;
    let mut renamed = signed_receipt(31, "renamed", None, None)?;
    assert!(renamed.verify_signature(&test_keys::public_key(31))?);
    renamed.id = chio_core::sha256_hex(b"different receipt id");

    for (case, bad) in [
        ("unlisted signer", foreign),
        ("substituted signature", substituted),
        ("changed receipt id", renamed),
    ] {
        let receipts = [first.clone(), bad, last.clone()];
        assert!(
            unverified(verified_passport_receipts(&receipts, &scoring)),
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn passport_scoring_rejects_partial_or_conflicting_subjects() -> TestResult {
    let subject = test_keys::key_id(40);
    let other = test_keys::key_id(41);
    let scoring = scoring(&[31])?;
    let until = 1_700_000_001;
    let mut corpus = LocalReputationCorpus::default();
    assert!(matches!(
        passport_scorecard(&subject, until, &corpus, &scoring),
        Err(error) if error.to_string().contains("no receipts found for subject")
    ));
    corpus
        .receipts
        .push(signed_receipt(31, "local", None, Some(subject))?);
    corpus
        .receipts
        .push(signed_receipt(31, "bound", Some(subject), Some(subject))?);
    let score = passport_scorecard(&subject, until, &corpus, &scoring)?;
    assert_eq!(score.history_depth.receipt_count, 2);
    assert_eq!(score.subject_key, subject.to_string());

    for (label, bound, attribution, expected) in [
        (
            "conflicting signed subject",
            Some(other),
            Some(subject),
            "passport receipt has a different signed subject",
        ),
        (
            "conflicting attribution",
            Some(subject),
            Some(other),
            "passport scoring excluded one or more selected receipts",
        ),
        (
            "unattributed",
            None,
            None,
            "passport scoring excluded one or more selected receipts",
        ),
    ] {
        let receipt = signed_receipt(31, label, bound, attribution)?;
        assert!(receipt.verify_signature(&test_keys::public_key(31))?);
        corpus.receipts.push(receipt);
        assert!(
            matches!(
                passport_scorecard(&subject, until, &corpus, &scoring),
                Err(error) if error.to_string().contains(expected)
            ),
            "{label}"
        );
        assert!(corpus.receipts.pop().is_some());
    }
    Ok(())
}
