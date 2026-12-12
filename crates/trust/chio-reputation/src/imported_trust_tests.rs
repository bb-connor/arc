use super::*;

fn sample_provenance() -> ImportedReputationProvenance {
    ImportedReputationProvenance {
        share_id: "share-1".to_string(),
        issuer: "operator-alpha".to_string(),
        partner: "operator-beta".to_string(),
        signer_public_key: "ed25519:issuer-alpha".to_string(),
        imported_at: 200,
        exported_at: 100,
        require_proofs: true,
        tool_receipts: 2,
        capability_lineage: 1,
    }
}

#[test]
fn imported_signal_exposes_first_class_identity_and_mode() {
    let signal = build_imported_reputation_signal(
        "subject-1",
        sample_provenance(),
        &LocalReputationCorpus::default(),
        300,
        &ReputationConfig::default(),
        &ImportedTrustPolicy::default(),
    );

    assert!(signal.accepted);
    assert_eq!(signal.issuer_identity.issuer, "operator-alpha");
    assert_eq!(
        signal.issuer_identity.signer_public_key,
        "ed25519:issuer-alpha"
    );
    assert_eq!(signal.trust_mode, ImportedTrustMode::BilateralEvidenceShare);
}

#[test]
fn imported_signal_rejects_disallowed_signer_identity() {
    let policy = ImportedTrustPolicy {
        allowed_signer_public_keys: vec!["ed25519:other-signer".to_string()],
        ..ImportedTrustPolicy::default()
    };

    let signal = build_imported_reputation_signal(
        "subject-1",
        sample_provenance(),
        &LocalReputationCorpus::default(),
        300,
        &ReputationConfig::default(),
        &policy,
    );

    assert!(!signal.accepted);
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("signer")));
}

#[test]
fn imported_signal_rejects_ambiguous_identity_material() {
    let mut provenance = sample_provenance();
    provenance.share_id = " ".to_string();
    provenance.issuer = " operator-alpha".to_string();
    provenance.partner = "operator-beta ".to_string();
    provenance.signer_public_key = " ed25519:issuer-alpha".to_string();

    let signal = build_imported_reputation_signal(
        "subject-1",
        provenance,
        &LocalReputationCorpus::default(),
        300,
        &ReputationConfig::default(),
        &ImportedTrustPolicy::default(),
    );

    assert!(!signal.accepted);
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("share id")));
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("issuer identity")));
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("partner boundary identity")));
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("signer identity")));
}

#[test]
fn imported_signal_rejects_network_cleared_requirement_for_bilateral_share() {
    let policy = ImportedTrustPolicy {
        required_trust_mode: ImportedTrustMode::NetworkCleared,
        ..ImportedTrustPolicy::default()
    };

    let signal = build_imported_reputation_signal(
        "subject-1",
        sample_provenance(),
        &LocalReputationCorpus::default(),
        300,
        &ReputationConfig::default(),
        &policy,
    );

    assert!(!signal.accepted);
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("network_cleared")));
}

#[test]
fn imported_signal_rejects_non_monotonic_import_timestamps() {
    let mut provenance = sample_provenance();
    provenance.imported_at = provenance.exported_at.saturating_sub(1);

    let signal = build_imported_reputation_signal(
        "subject-1",
        provenance,
        &LocalReputationCorpus::default(),
        300,
        &ReputationConfig::default(),
        &ImportedTrustPolicy::default(),
    );

    assert!(!signal.accepted);
    assert!(signal
        .reasons
        .iter()
        .any(|reason| reason.contains("not monotonic")));
}
