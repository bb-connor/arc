//! The package writer accepts only Receipt signers, independently of verifier trust files.

use std::{fs, sync::Arc};

use chio_bundle_verify::package::{
    manifest_sha256, payload_sha256, sign_envelope, verify_inventory, write_package,
    PackageContents, ENVELOPE_FILE, MANIFEST_FILE,
};
use chio_bundle_verify::BundleVerifyErrorKind;
use chio_core_types::canonical::canonical_json_bytes;
use chio_core_types::crypto::{
    AuthorityRole::{self, Checkpoint, Receipt},
    DisjointRoleKeys, KeyId, Keypair, PublicKey, RoleKeyResolver, RoleSigner,
};
use chio_core_types::hashing::sha256_hex;
use chio_core_types::receipt::checkpoint::CheckpointTransparencySummary;
use chio_core_types::receipt::evidence::{
    EvidenceAuditClaims, EvidenceChildReceiptScope, EvidenceExportBundle, EvidenceExportManifest,
    EvidenceExportQuery, EvidencePackageEnvelope, EvidencePackagePayload, EvidencePublicationState,
    EvidenceRetentionMetadata, EvidenceTransparencyClaims, EVIDENCE_EXPORT_COMMITMENT_SCHEMA,
    EVIDENCE_TRANSPARENCY_CLAIMS_SCHEMA,
};
use chio_core_types::Error;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn signer(role: AuthorityRole, seed: u8) -> (RoleSigner, PublicKey) {
    let pair = Arc::new(Keypair::from_seed(&[seed; 32]));
    let public = pair.public_key();
    (RoleSigner::new(role, pair), public)
}

fn empty_bundle() -> EvidenceExportBundle {
    EvidenceExportBundle {
        query: EvidenceExportQuery::admin_all(),
        tool_receipts: vec![],
        child_receipts: vec![],
        child_receipt_scope: EvidenceChildReceiptScope::FullQueryWindow,
        checkpoints: vec![],
        capability_lineage: vec![],
        inclusion_proofs: vec![],
        uncheckpointed_receipts: vec![],
        retention: EvidenceRetentionMetadata {
            live_db_size_bytes: None,
            oldest_live_receipt_timestamp: None,
        },
    }
}

fn empty_transparency() -> CheckpointTransparencySummary {
    CheckpointTransparencySummary {
        publications: Vec::new(),
        witnesses: Vec::new(),
        consistency_proofs: Vec::new(),
        equivocations: Vec::new(),
    }
}

fn empty_contents<'a>(
    bundle: &'a EvidenceExportBundle,
    transparency: &'a CheckpointTransparencySummary,
) -> PackageContents<'a> {
    PackageContents {
        bundle,
        transparency,
        claim_boundary: EvidenceTransparencyClaims {
            schema: EVIDENCE_TRANSPARENCY_CLAIMS_SCHEMA.to_owned(),
            publication_state: EvidencePublicationState::TransparencyPreview,
            trust_anchor: None,
            audit: EvidenceAuditClaims {
                checkpoint_logs: Vec::new(),
                signed_checkpoints: 0,
                checkpoint_publications: 0,
                checkpoint_witnesses: 0,
                checkpoint_consistency_proofs: 0,
                inclusion_proofs: 0,
                capability_lineage_records: 0,
            },
            transparency_preview: Vec::new(),
        },
        readme: "Empty evidence package for the writer test.\n",
        policy: None,
        federation_policy: None,
        exported_at: 1_767_225_600,
    }
}

fn empty_export(
) -> Result<(EvidenceExportManifest, EvidenceExportBundle), Box<dyn std::error::Error>> {
    let output = tempfile::tempdir()?;
    let bundle = empty_bundle();
    let (receipt, _) = signer(Receipt, 40);
    let manifest = write_package(
        output.path(),
        empty_contents(&bundle, &empty_transparency()),
        &receipt,
    )?;
    Ok((manifest, bundle))
}

#[test]
fn wrong_role_writes_no_package_files() -> Outcome {
    let output = tempfile::tempdir()?;
    let bundle = empty_bundle();
    let transparency = empty_transparency();
    let (checkpoint, _) = signer(Checkpoint, 42);
    let error = match write_package(
        output.path(),
        empty_contents(&bundle, &transparency),
        &checkpoint,
    ) {
        Err(error) => error,
        Ok(_) => return Err("checkpoint signer wrote an export".into()),
    };
    assert_eq!(error.kind(), BundleVerifyErrorKind::EnvelopeInvalid);
    assert_eq!(fs::read_dir(output.path())?.count(), 0);
    Ok(())
}

#[test]
fn written_package_uses_the_requested_receipt_signer() -> Outcome {
    let output = tempfile::tempdir()?;
    let bundle = empty_bundle();
    let transparency = empty_transparency();
    let (receipt, public) = signer(Receipt, 41);
    let expected_id = public.id();
    let keys = DisjointRoleKeys::from_pins([(Receipt, public)])?;
    let manifest = write_package(
        output.path(),
        empty_contents(&bundle, &transparency),
        &receipt,
    )?;
    verify_inventory(&manifest)?;
    let saved: EvidenceExportManifest =
        serde_json::from_slice(&fs::read(output.path().join(MANIFEST_FILE))?)?;
    assert_eq!(saved, manifest);
    for file in &saved.files {
        let bytes = fs::read(output.path().join(&file.path))?;
        assert_eq!(file.bytes, u64::try_from(bytes.len())?);
        assert_eq!(file.sha256, sha256_hex(&bytes));
    }
    let envelope: EvidencePackageEnvelope =
        serde_json::from_slice(&fs::read(output.path().join(ENVELOPE_FILE))?)?;
    let verified = envelope.verify(&keys)?;
    assert_eq!(verified.signer(), &expected_id);
    assert_eq!(verified.body().manifest_sha256, manifest_sha256(&saved)?);
    assert_eq!(
        verified.body().payload_sha256,
        payload_sha256(&bundle, Some(&transparency), None)?
    );
    Ok(())
}

#[test]
fn receipt_envelope_commits_to_both_canonical_digests() -> Outcome {
    let (mut manifest, mut bundle) = empty_export()?;
    let (receipt, public) = signer(Receipt, 41);
    let expected_id = public.id();
    let keys = DisjointRoleKeys::from_pins([(Receipt, public)])?;
    let signed = sign_envelope(&manifest, &bundle, None, None, &receipt)?;
    let verified = signed.clone().verify(&keys)?;
    assert_eq!(verified.signer(), &expected_id);
    let commitment = verified.body();
    assert_eq!(commitment.schema, EVIDENCE_EXPORT_COMMITMENT_SCHEMA);
    assert_eq!(commitment.manifest_sha256, manifest_sha256(&manifest)?);
    assert_eq!(
        commitment.payload_sha256,
        payload_sha256(&bundle, None, None)?
    );
    assert_eq!(
        commitment.manifest_sha256,
        sha256_hex(&canonical_json_bytes(&manifest)?)
    );
    let payload = EvidencePackagePayload {
        bundle: &bundle,
        transparency: None,
        federation_policy: None,
    };
    assert_eq!(
        commitment.payload_sha256,
        sha256_hex(&canonical_json_bytes(&payload)?)
    );
    let repeated = sign_envelope(&manifest, &bundle, None, None, &receipt)?.verify(&keys)?;
    assert_eq!(verified.body_ref(), repeated.body_ref());

    manifest.exported_at += 1;
    let mut changed = signed.clone();
    changed.body.manifest_sha256 = manifest_sha256(&manifest)?;
    assert!(matches!(
        changed.verify(&keys),
        Err(Error::SignatureRejected)
    ));
    bundle.retention.live_db_size_bytes = Some(1);
    let mut changed = signed;
    changed.body.payload_sha256 = payload_sha256(&bundle, None, None)?;
    assert!(matches!(
        changed.verify(&keys),
        Err(Error::SignatureRejected)
    ));
    Ok(())
}

#[test]
fn export_envelope_signed_by_checkpoint_role_is_refused() -> Outcome {
    let (manifest, bundle) = empty_export()?;
    let (checkpoint, _) = signer(Checkpoint, 42);
    let error = match sign_envelope(&manifest, &bundle, None, None, &checkpoint) {
        Err(error) => error,
        Ok(_) => return Err("checkpoint signer issued a receipt export".into()),
    };
    assert_eq!(error.kind(), BundleVerifyErrorKind::EnvelopeInvalid);
    let refusal = Error::RoleRefusedSchema { role: Checkpoint };
    assert_eq!(
        error.message(),
        format!("cannot sign the export envelope: {refusal}")
    );
    Ok(())
}

#[test]
fn export_envelope_requires_the_enrolled_receipt_key() -> Outcome {
    struct WrongKey(PublicKey);
    impl RoleKeyResolver for WrongKey {
        fn resolve(&self, role: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
            assert_eq!(role, Receipt);
            Some(self.0.clone())
        }
    }

    let (manifest, bundle) = empty_export()?;
    let (receipt, public) = signer(Receipt, 41);
    let (other, wrong) = signer(Receipt, 43);
    let signed = sign_envelope(&manifest, &bundle, None, None, &receipt)?;
    let misplaced =
        DisjointRoleKeys::from_pins([(Checkpoint, public.clone()), (Receipt, wrong.clone())])?;
    assert!(matches!(
        signed.clone().verify(&misplaced),
        Err(Error::UnresolvedSigner { role: Receipt })
    ));
    assert!(matches!(
        signed.clone().verify(&WrongKey(wrong.clone())),
        Err(Error::SignerKeyMismatch)
    ));

    let keys = DisjointRoleKeys::from_pins([(Receipt, public), (Receipt, wrong)])?;
    let alternate = sign_envelope(&manifest, &bundle, None, None, &other)?;
    let verified = signed.clone().verify(&keys)?;
    assert_ne!(
        verified.body_ref(),
        alternate.clone().verify(&keys)?.body_ref()
    );
    let mut swapped = signed;
    swapped.signature = alternate.signature;
    assert_eq!(swapped.body_ref()?, verified.body_ref());
    assert!(matches!(
        swapped.verify(&keys),
        Err(Error::SignatureRejected)
    ));
    Ok(())
}
