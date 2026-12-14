mod trust;
use std::sync::atomic::{AtomicUsize, Ordering};

use chio_core_types::{crypto::Keypair, receipt::lineage::SignedExportEnvelope};

use super::*;
use crate::schema::*;
use crate::store::RuntimeAdmissionStore;
use crate::InMemoryRuntimeAdmissionStore;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn operator_signer(key: &Keypair) -> chio_core_types::crypto::RoleSigner {
    chio_core_types::crypto::RoleSigner::new(
        chio_core_types::crypto::AuthorityRole::OperatorConfig,
        std::sync::Arc::new(key.clone()),
    )
}
#[derive(Default)]
struct CallbackCountingStore {
    inner: InMemoryRuntimeAdmissionStore,
    calls: AtomicUsize,
}

impl RuntimeAdmissionStore for CallbackCountingStore {
    fn commit_runtime_admission_authority(
        &self,
        _: &crate::RuntimeAdmissionAuthorityCommit,
    ) -> Result<(), ChioRuntimeError> {
        Err(ChioRuntimeError::Rejected {
            code: "treaty_epoch_unavailable",
            detail: "runtime backend does not support atomic treaty authority".into(),
        })
    }

    fn verify_retained_runtime_treaty_authorization(
        &self,
        _: &crate::RuntimeTreatyAuthorizationBinding,
    ) -> Result<(), ChioRuntimeError> {
        Err(ChioRuntimeError::Rejected {
            code: "treaty_epoch_unavailable",
            detail: "runtime backend does not support retained treaty authorization".into(),
        })
    }

    fn bundle(&self, id: &str) -> Result<Option<RuntimeAdmissionBundle>, ChioRuntimeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.bundle(id)
    }

    fn runtime_trust_floor(
        &self,
        verifier: &str,
        key: &str,
    ) -> Result<Option<RuntimeTrustFloorEntry>, ChioRuntimeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.runtime_trust_floor(verifier, key)
    }

    fn record_runtime_trust_floor(
        &self,
        entry: RuntimeTrustFloorEntry,
    ) -> Result<(), ChioRuntimeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.record_runtime_trust_floor(entry)
    }

    fn validate_and_record_runtime_trust_floor(
        &self,
        entry: RuntimeTrustFloorEntry,
        previous_hash_sha256: Option<&str>,
    ) -> Result<(), ChioRuntimeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        RuntimeAdmissionStore::validate_and_record_runtime_trust_floor(
            &self.inner,
            entry,
            previous_hash_sha256,
        )
    }
}

fn prepare_owned(store: &dyn RuntimeAdmissionStore) -> TestResult<PreparedRuntimeAdmission> {
    match prepare(store, false)? {
        RuntimeAdmissionPreparation::Prepared(prepared) => Ok(prepared),
        RuntimeAdmissionPreparation::Rejected(report) => {
            Err(std::io::Error::other(format!("preparation rejected: {report:?}")).into())
        }
    }
}

fn prepare(
    store: &dyn RuntimeAdmissionStore,
    destructive: bool,
) -> TestResult<RuntimeAdmissionPreparation> {
    let signer = Keypair::generate();
    let profile = RuntimeAdmissionProfile {
        schema: CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA.to_string(),
        profile_id: "profile-preparation".to_string(),
        local_kernel_id: "kernel-local".to_string(),
        verifier_id: "verifier-preparation".to_string(),
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 3_000,
    };
    let binding = RuntimeRequestBinding {
        request_id: "request-preparation".to_string(),
        capability_id: "capability-preparation".to_string(),
        server_id: "server-preparation".to_string(),
        tool_name: if destructive { "mutate" } else { "read" }.to_string(),
        tool_args_sha256: "a".repeat(64),
        origin_kernel_id: None,
        host_kernel_id: profile.local_kernel_id.clone(),
    };
    let bundle = RuntimeAdmissionBundle {
        schema: CHIO_RUNTIME_ADMISSION_BUNDLE_SCHEMA.to_string(),
        admission_id: "admission-preparation".to_string(),
        binding: binding.clone(),
        workflow_id: "workflow-preparation".to_string(),
        workflow_grant_id: "grant-preparation".to_string(),
        step_index: 0,
        destructive,
        lease_id: destructive.then(|| "lease-preparation".to_string()),
        governance_receipt_id: destructive.then(|| "governance-preparation".to_string()),
        trust_bundle_sha256: "b".repeat(64),
        verification_context_sha256: "c".repeat(64),
    };
    let trust = SignedExportEnvelope::sign(
        RuntimeVerifierTrustBundle {
            schema: CHIO_RUNTIME_VERIFIER_TRUST_BUNDLE_SCHEMA.to_string(),
            verifier_id: profile.verifier_id.clone(),
            key_id: "key-preparation".to_string(),
            version: 1,
            previous_hash_sha256: None,
            trust_bundle_sha256: bundle.trust_bundle_sha256.clone(),
            verification_context_sha256: bundle.verification_context_sha256.clone(),
            revocation_checkpoint_sha256: "d".repeat(64),
            revocation_authority_roots: vec!["revocation-authority".to_string()],
            issued_at_unix_ms: profile.issued_at_unix_ms,
            expires_at_unix_ms: profile.expires_at_unix_ms,
        },
        &operator_signer(&signer),
    )?;
    let keys = [RuntimeTrustedVerifierKey {
        verifier_id: profile.verifier_id.clone(),
        key_id: trust.body.key_id.clone(),
        public_key: signer.public_key(),
        valid_from_unix_ms: profile.issued_at_unix_ms,
        valid_until_unix_ms: profile.expires_at_unix_ms,
        status: "active".to_string(),
    }];
    Ok(prepare_runtime_admission_from_bundle(
        RuntimeAdmissionInput {
            profile: &profile,
            store,
            admission_id: "admission-preparation",
            request: &binding,
            action_class_id: None,
            runtime_trust_input: Some(&trust),
            trusted_verifier_keys: &keys,
            now_unix_ms: 2_000,
        },
        Some(bundle),
    )?)
}

#[test]
fn supplied_bundle_preparation_and_drop_do_not_call_store() -> TestResult {
    let store = CallbackCountingStore::default();
    let prepared = prepare_owned(&store)?;
    assert!(prepared.trust_floor_update.is_some());
    assert!(prepared.checks.iter().all(|check| {
        check.code != "destructive.lease_reserved" && check.code != "runtime_trust.floor"
    }));
    assert_eq!(store.calls.load(Ordering::SeqCst), 0);
    drop(prepared);
    assert_eq!(store.calls.load(Ordering::SeqCst), 0);
    assert!(store
        .inner
        .runtime_trust_floor("verifier-preparation", "key-preparation")?
        .is_none());
    Ok(())
}

#[test]
fn destructive_admission_without_a_gate_is_refused() -> TestResult {
    let store = CallbackCountingStore::default();
    let RuntimeAdmissionPreparation::Rejected(report) = prepare(&store, true)? else {
        return Err(std::io::Error::other("destructive admission was prepared").into());
    };
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("destructive_admission_gate_unavailable")
    );
    assert_eq!(
        report.receipt_metadata["chio_runtime"]["failure_code"],
        "destructive_admission_gate_unavailable"
    );
    assert_eq!(store.calls.load(Ordering::SeqCst), 0);
    assert!(store
        .inner
        .runtime_trust_floor("verifier-preparation", "key-preparation")?
        .is_none());
    Ok(())
}

#[test]
fn commit_uses_owned_inputs_after_preparation_locals_are_dropped() -> TestResult {
    let store = CallbackCountingStore::default();
    let prepared = prepare_owned(&store)?;
    let report = prepared.commit_operation_owned(&store, None)?;
    assert!(report.accepted);
    assert_eq!(report.admission_id, "admission-preparation");
    assert_eq!(report.receipt_metadata["chio_runtime"]["accepted"], true);
    assert_eq!(store.calls.load(Ordering::SeqCst), 1);
    let floor = store
        .inner
        .runtime_trust_floor("verifier-preparation", "key-preparation")?
        .ok_or_else(|| std::io::Error::other("committed trust floor missing"))?;
    assert_eq!(floor.highest_version, 1);
    Ok(())
}

#[test]
fn commit_rechecks_trust_floor_advanced_after_preparation() -> TestResult {
    let store = CallbackCountingStore::default();
    let prepared = prepare_owned(&store)?;
    let mut advanced = prepared
        .trust_floor_update
        .as_ref()
        .ok_or_else(|| std::io::Error::other("prepared trust floor missing"))?
        .0
        .clone();
    advanced.highest_version = 2;
    advanced.latest_bundle_sha256 = "e".repeat(64);
    store.inner.record_runtime_trust_floor(advanced.clone())?;

    let report = prepared.commit_operation_owned(&store, None)?;
    assert!(!report.accepted);
    assert_eq!(
        report.failure_code.as_deref(),
        Some("runtime_trust_rollback")
    );
    assert_eq!(store.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .inner
            .runtime_trust_floor("verifier-preparation", "key-preparation")?,
        Some(advanced)
    );
    Ok(())
}
