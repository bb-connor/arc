use std::sync::Arc;

use chio_control_plane::{load_role_seed, SeedBinding};
use chio_core::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_core::receipt::body::{ChioReceipt, ChioReceiptBody};
use chio_core::receipt::kinds::{
    BoundaryClass, ObservationOutcome, ReceiptKind, ToolOrigin, TrustLevel,
};
use chio_kernel::receipt_store::ReceiptTrustSource;
use chio_kernel::ChioKernel;
use chio_process::{ContainerLaunchRecord, SignedContainerLaunchRecord};
use chio_store_sqlite::SqliteReceiptStore;

use super::{enrollment, error, Host, Lease, ReceiptEnrollment};
use crate::CliError;

/// Keep the original host lock until the signer, kernel and writer have dropped.
/// An export can move the host record into its payload without losing custody.
pub(in super::super) struct HostReceiptSigner {
    signer: RoleSigner,
    pin: PublicKey,
    runtime_id: String,
    policy_hash: String,
    enrollment: Arc<ReceiptEnrollment>,
    kernel: Arc<ChioKernel>,
    receipts: Arc<SqliteReceiptStore>,
    lease: Arc<Lease>,
}

fn unavailable() -> CliError {
    error("host requires the current enrolled Receipt signer")
}

impl Host {
    pub(in super::super) fn require_receipt_source(
        &self,
        trust: &ReceiptTrustSource,
    ) -> Result<(), CliError> {
        trust
            .require_current(self.receipt_enrollment.selected())
            .map_err(error)
    }

    pub(in super::super) fn receipt_signer(&self) -> Result<HostReceiptSigner, CliError> {
        let id = self.receipt_key_id()?;
        let selected = self.receipt_enrollment.selected();
        self.receipts.require_current_receipt_trust(selected)?;
        let pin = selected
            .keys()
            .find(|key| key.id() == id)
            .cloned()
            .ok_or_else(unavailable)?;
        let path = self.lease.directory.path().join(enrollment::SEED);
        let signer = load_role_seed(&path, SeedBinding::Role(AuthorityRole::Receipt))?
            .role_signer(AuthorityRole::Receipt)?;
        let authority = HostReceiptSigner {
            signer,
            pin,
            runtime_id: self.runtime.runtime_id().to_owned(),
            policy_hash: self.record.runtime_policy_hash.clone(),
            enrollment: Arc::clone(&self.receipt_enrollment),
            kernel: Arc::clone(&self.kernel),
            receipts: Arc::clone(&self.receipts),
            lease: Arc::clone(&self.lease),
        };
        authority.require_current()?;
        Ok(authority)
    }
}

impl HostReceiptSigner {
    pub(in super::super) fn pin(&self) -> &PublicKey {
        &self.pin
    }

    pub(in super::super) fn require_current(&self) -> Result<(), CliError> {
        self.lease.require_lock()?;
        self.enrollment
            .require_files(&self.lease.directory, false)?;
        require_signer(&self.signer, &self.pin)?;
        self.lease.require_lock()?;
        self.require_enrollment()
    }

    fn require_enrollment(&self) -> Result<(), CliError> {
        self.enrollment
            .require_key(self.kernel.key_id(AuthorityRole::Receipt))?;
        self.receipts
            .require_current_receipt_trust(self.enrollment.selected())?;
        Ok(())
    }

    /// Hold only across the synchronous final write. Drop before invoking
    /// callbacks, rechecking trust, releasing a worker or awaiting anything.
    pub(in super::super) fn hold_current(&self) -> Result<impl Drop + '_, CliError> {
        self.require_current()?;
        self.enrollment.hold_publication()
    }

    pub(in super::super) fn sign_launch(
        &self,
        record: ContainerLaunchRecord,
    ) -> Result<SignedContainerLaunchRecord, CliError> {
        self.require_current()?;
        let signed =
            SignedContainerLaunchRecord::sign(record, &self.signer, &self.pin).map_err(error)?;
        signed.verify(&self.pin).map_err(error)?;
        self.require_current()?;
        Ok(signed)
    }

    pub(in super::super) fn sign_evidence(
        &self,
        body: ChioReceiptBody,
    ) -> Result<ChioReceipt, CliError> {
        self.require_enrollment()?;
        validate_observation(&body, &self.pin, &self.runtime_id, &self.policy_hash)?;
        self.require_current()?;
        let signed = ChioReceipt::sign(body, &self.signer).map_err(error)?;
        verify_receipt(&signed, &self.pin)?;
        self.require_current()?;
        Ok(signed)
    }
}

fn require_signer(signer: &RoleSigner, pin: &PublicKey) -> Result<(), CliError> {
    if signer.role() != AuthorityRole::Receipt {
        return Err(unavailable());
    }
    let key = signer.public_key().map_err(|_| unavailable())?;
    if key.id() != pin.id() || key.as_bytes() != pin.as_bytes() {
        return Err(unavailable());
    }
    Ok(())
}

fn invalid() -> CliError {
    error("invalid process host observation or provisioning receipt")
}

fn verify_receipt(receipt: &ChioReceipt, pin: &PublicKey) -> Result<(), CliError> {
    // verify_signature recomputes the canonical body ID without rebinding a nonce.
    if !receipt.verify_signature(pin).map_err(error)?
        || !receipt.action.verify_hash().map_err(error)?
    {
        return Err(invalid());
    }
    Ok(())
}

fn trace(body: &ChioReceiptBody) -> bool {
    body.receipt_kind == ReceiptKind::TraceObservation
        && body.boundary_class == BoundaryClass::DetectOnly
        && body.observation_outcome == Some(ObservationOutcome::Observed)
        && body.tool_origin == ToolOrigin::ChioInternal
        && body.trust_level == TrustLevel::Verified
        && body.decision.is_none()
        && body.tool_server == "chio-process-host"
        && body.content_hash == body.action.parameter_hash
}

fn validate_observation(
    body: &ChioReceiptBody,
    pin: &PublicKey,
    runtime_id: &str,
    policy_hash: &str,
) -> Result<(), CliError> {
    // Each exporter starts with the signed bootstrap body and clears its ID.
    // Accepting a supplied ID would bind a new caller-controlled signing nonce.
    let parameters = &body.action.parameters;
    if !body.id.is_empty()
        || body.signer != pin.id()
        || !trace(body)
        || body.policy_hash != policy_hash
        || runtime_id.is_empty()
        || parameters["runtime_id"].as_str() != Some(runtime_id)
    {
        return Err(invalid());
    }
    let schema = parameters["schema"].as_str().ok_or_else(invalid)?;
    let observed = match (body.tool_name.as_str(), schema) {
        (
            "attest_retained_call",
            "chio.process.call-observation.v1" | "chio.process.broker-call-observation.v1",
        )
        | ("attest_worker_outcomes", "chio.process.worker-outcomes.v1") => parameters
            ["observed_at_unix_ms"]
            .as_u64()
            .filter(|ms| (1..(1_u64 << 53)).contains(ms)),
        ("attest_completed_fanout", "chio.process.completed-fanout.v1") => {
            parameters["authority"]["nowUnixMs"].as_u64()
        }
        _ => return Err(invalid()),
    };
    if observed.map(|ms| ms / 1000) != Some(body.timestamp)
        || !body.action.verify_hash().map_err(error)?
    {
        return Err(invalid());
    }
    let bootstrap: ChioReceipt =
        crate::input::project(parameters["bootstrap"].clone()).map_err(|_| invalid())?;
    verify_receipt(&bootstrap, pin)?;
    let provisioned = bootstrap.tool_name == "provision_swarm"
        || (schema == "chio.process.broker-call-observation.v1"
            && bootstrap.tool_name == "provision_process_host");
    if !provisioned
        || !trace(&bootstrap.body())
        || bootstrap.action.parameters["runtime_id"].as_str() != Some(runtime_id)
        || body.timestamp < bootstrap.timestamp
        || body.capability_id != bootstrap.capability_id
        || body.policy_hash != bootstrap.policy_hash
        || body.subject != bootstrap.subject
        || body.tenant_id != bootstrap.tenant_id
        || body.redaction_mode != bootstrap.redaction_mode
        || body.actor_chain != bootstrap.actor_chain
        || body.evidence != bootstrap.evidence
        || body.metadata != bootstrap.metadata
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
#[path = "evidence_signer/tests.rs"]
mod tests;
