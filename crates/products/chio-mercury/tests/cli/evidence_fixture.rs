//! Shared evidence fixture with operator role custody. The Receipt and
//! Checkpoint signers are distinct, and trust files pin both.

use std::sync::{Arc, OnceLock};

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey, RoleSigner, Signer};
use chio_kernel::receipt_store::{ReceiptTrustSource, TrustedKernelKeys};

use super::*;

pub(super) const CAPABILITY_SEED: u8 = 57;
pub(super) const SUBJECT_SEED: u8 = 56;
pub(super) const RECEIPT_SEED: u8 = 58;
pub(super) const CHECKPOINT_SEED: u8 = 60;

pub(super) fn pin(seed: u8) -> PublicKey {
    Keypair::from_seed(&[seed; 32]).public_key()
}

pub(super) fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(Keypair::from_seed(&[seed; 32])))
}

pub(super) fn receipt_trust() -> ReceiptTrustSource {
    let enrolled = DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, pin(RECEIPT_SEED)),
        (AuthorityRole::Checkpoint, pin(CHECKPOINT_SEED)),
    ])
    .expect("disjoint pins");
    ReceiptTrustSource::fixed(
        TrustedKernelKeys::new([pin(RECEIPT_SEED)], &enrolled).expect("receipt trust"),
    )
}

/// A private seed directory and its separate public registration, shared by
/// every CLI invocation that signs a run.
pub(super) fn custody_args() -> [std::ffi::OsString; 4] {
    static CUSTODY: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    let (seed_dir, pins) = CUSTODY.get_or_init(|| {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let root = unique_path("chio-mercury-custody", "");
        let seed_dir = root.join("seeds");
        fs::create_dir_all(&seed_dir).expect("seed dir");
        fs::set_permissions(&seed_dir, fs::Permissions::from_mode(0o700)).expect("seed dir mode");
        for (role, seed) in [
            ("capability", CAPABILITY_SEED),
            ("receipt", RECEIPT_SEED),
            ("checkpoint", CHECKPOINT_SEED),
        ] {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(seed_dir.join(format!("{role}.seed")))
                .expect("seed file");
            std::io::Write::write_all(
                &mut file,
                format!("chio-seed.v1 {role} {}\n", hex_seed(seed)).as_bytes(),
            )
            .expect("write seed");
        }
        let pins = root.join("pins.json");
        let registration = serde_json::json!({
            "capability": pin(CAPABILITY_SEED),
            "subject": pin(SUBJECT_SEED),
            "receipt": pin(RECEIPT_SEED),
            "checkpoint": pin(CHECKPOINT_SEED),
        });
        fs::write(&pins, registration.to_string()).expect("write pins");
        (seed_dir, pins)
    });
    [
        "--role-seed-dir".into(),
        seed_dir.clone().into_os_string(),
        "--authority-pins".into(),
        pins.clone().into_os_string(),
    ]
}

fn hex_seed(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

/// The Mercury binary with operator custody attached.
pub(super) fn mercury_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mercury"));
    command.current_dir(workspace_root()).args(custody_args());
    command
}

pub(super) fn mercury_receipt_with_ts(
    id: &str,
    capability_id: &str,
    timestamp: u64,
    signer: &RoleSigner,
) -> ChioReceipt {
    let mut mercury_metadata = sample_mercury_receipt_metadata();
    mercury_metadata.bundle_refs =
        vec![
            MercuryBundleReference::from_manifest(&sample_mercury_bundle_manifest())
                .expect("bundle reference"),
        ];
    let metadata = mercury_metadata
        .into_receipt_metadata_value()
        .expect("mercury metadata value");
    ChioReceipt::sign(
        ChioReceiptBody {
            id: id.to_string(),
            timestamp,
            capability_id: capability_id.to_string(),
            tool_server: "mercury".to_string(),
            tool_name: "release_control".to_string(),
            action: ToolCallAction::from_parameters(serde_json::json!({
                "workflowId": mercury_metadata.business_ids.workflow_id,
                "eventId": mercury_metadata.chronology.event_id,
                "decisionType": mercury_metadata.decision_context.decision_type.as_str(),
                "stage": mercury_metadata.chronology.stage,
                "toolName": "release_control",
            }))
            .expect("action"),
            decision: Some(Decision::Allow),
            receipt_kind: Default::default(),
            boundary_class: Default::default(),
            observation_outcome: None,
            tool_origin: Default::default(),
            redaction_mode: Default::default(),
            actor_chain: Vec::new(),
            content_hash: "content-1".to_string(),
            policy_hash: "policy-1".to_string(),
            evidence: Vec::new(),
            metadata: Some(metadata),
            trust_level: chio_core::receipt::kinds::TrustLevel::default(),
            tenant_id: None,
            signer: signer.public_key().expect("signer key").id(),
            subject: None,
        },
        signer,
    )
    .expect("sign mercury receipt")
}

pub(super) fn export_fixture_package(receipt_db_path: &Path, output_dir: &Path) {
    evidence_export::cmd_evidence_export(
        output_dir,
        None,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        false,
        Some(receipt_db_path),
        None,
        None,
        evidence_export::EvidenceExportAuthorities {
            signer: Arc::new(role_signer(AuthorityRole::Receipt, RECEIPT_SEED)),
            signer_pin: &pin(RECEIPT_SEED),
            receipt_trust: &receipt_trust(),
            checkpoint_keys: &[pin(CHECKPOINT_SEED)],
        },
    )
    .expect("export evidence fixture package");
}

/// A `chio.verifier-trust.v1` file pinning one kernel's Receipt and
/// Checkpoint keys.
pub(super) fn kernel_trust_file(receipt: &PublicKey, checkpoint: &PublicKey) -> PathBuf {
    let path = unique_path("chio-mercury-verifier-trust", ".json");
    let trust = serde_json::json!({
        "schema": "chio.verifier-trust.v1",
        "kernels": [{"receipt": receipt, "checkpoint": checkpoint}],
        "exchange_keys": [],
        "root_policy_keys": [],
    });
    fs::write(
        &path,
        serde_json::to_vec(&trust).expect("encode trust file"),
    )
    .expect("write trust file");
    path
}

/// The operator's trust file for the registered custody.
pub(super) fn operator_trust_file() -> PathBuf {
    kernel_trust_file(&pin(RECEIPT_SEED), &pin(CHECKPOINT_SEED))
}
