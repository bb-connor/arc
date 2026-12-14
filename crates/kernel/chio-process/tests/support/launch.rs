//! Synthetic container launches for the host route and recovery tests.

use std::sync::Arc;

use chio_cage_plan::CageEnforcementState;
use chio_core_types::receipt::body::ChioReceipt;
use chio_core_types::{
    canonical_json_bytes, sha256_hex, AuthorityRole, Keypair, PublicKey, RoleSigner,
};
use chio_process::{
    ContainerLaunchRecord, ProcessError, ProcessRuntime, ProcessState, SignedContainerLaunchRecord,
    CONTAINER_LAUNCH_RECORD_SCHEMA,
};
use serde_json::{json, Value};

use crate::support;

// Pin the test host's Receipt authority independently of both signed artifacts.
fn expected_receipt() -> PublicKey {
    Keypair::from_seed(&[83; 32]).public_key()
}

pub(super) fn assert_receipt_integrity(receipt: &ChioReceipt) -> support::Result {
    assert!(receipt.verify_signature(&expected_receipt())?);
    assert!(receipt.action.verify_hash()?);
    Ok(())
}

pub(super) struct WorkerLaunch {
    container_id: String,
    attempt: u32,
    signed: SignedContainerLaunchRecord,
}

impl WorkerLaunch {
    pub(super) fn new(attempt: u32, id: char) -> Result<Self, ProcessError> {
        let container_id = std::iter::repeat_n(id, 64).collect::<String>();
        let record = ContainerLaunchRecord {
            schema: CONTAINER_LAUNCH_RECORD_SCHEMA.to_owned(),
            process_id: "root".to_owned(),
            attempt,
            image_id: format!("sha256:{}", "1".repeat(64)),
            container_id: container_id.clone(),
            engine_identity: "test-engine".to_owned(),
            profile_digest: "2".repeat(64),
            inspected_config_digest: Some("3".repeat(64)),
            state: CageEnforcementState::FullyEnforced,
            started_at: Some("2026-01-01T00:00:00Z".to_owned()),
            failed_at_unix_ms: None,
            failure_class: None,
        };
        let signer = RoleSigner::new(AuthorityRole::Receipt, Arc::new(support::receipt_key()));
        let signed = SignedContainerLaunchRecord::sign(record, &signer, &expected_receipt())?;
        Ok(Self {
            container_id,
            attempt,
            signed,
        })
    }

    pub(super) fn bind(&self, runtime: &ProcessRuntime) -> Result<(), ProcessError> {
        assert_eq!(runtime.process("root")?.state, ProcessState::Running);
        runtime.bind_worker_profile(
            "root",
            &self.container_id,
            self.attempt,
            &self.signed,
            &expected_receipt(),
        )
    }

    pub(super) fn expected_profile(&self) -> Result<Value, ProcessError> {
        let record = self.signed.verify(&expected_receipt())?;
        assert_eq!(record.process_id, "root");
        assert_eq!(record.container_id, self.container_id);
        assert_eq!(record.attempt, self.attempt);
        assert_eq!(record.state, CageEnforcementState::FullyEnforced);
        // Recovery can reconstruct the original body even when its signature changes.
        let mut input = b"chio.process.container-launch.body-digest.v1\0".to_vec();
        input.extend_from_slice(&canonical_json_bytes(record)?);
        Ok(json!({
            "kind": "container",
            "launch_ref": {
                "record_id": self.container_id,
                "record_sha256": sha256_hex(&input),
            },
            "launch_attempt": self.attempt,
        }))
    }
}
