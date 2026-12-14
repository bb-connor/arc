//! EVM settlement instruction readiness and operator binding checks. Chio
//! holds no chain account key: the RPC node or wallet signs transactions.

use chio_core::credit::{
    CapitalExecutionInstructionArtifact, TrustedCapitalAuthority,
    CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
};
use chio_core::crypto::{ensure_schema_role, AuthorityRole, KeyId, PublicKey, RoleKeyResolver};
use chio_core::receipt::lineage::VerifiedExport;

use super::*;

pub(super) fn ensure_instruction_ready(
    config: &SettlementChainConfig,
    instruction: &SignedCapitalExecutionInstruction,
    beneficiary_address: &str,
    keys: &dyn RoleKeyResolver,
    authority: &TrustedCapitalAuthority,
) -> Result<VerifiedExport<CapitalExecutionInstructionArtifact>, SettlementError> {
    if !config.trusted_capital_issuers.contains(&instruction.signer) {
        return Err(SettlementError::Verification(
            "capital instruction issuer is not trusted for this chain".to_string(),
        ));
    }
    if authority
        .keys()
        .iter()
        .any(|key| key.id() == instruction.signer)
    {
        return Err(SettlementError::Verification(
            "capital instruction issuer must be distinct from capital authority principals"
                .to_string(),
        ));
    }
    let verified = ensure_schema_role(
        CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,
        AuthorityRole::Capability,
    )
    .and_then(|()| instruction.clone().verify(keys))
    .map_err(|error| SettlementError::Verification(error.to_string()))?;
    let body = verified.body();
    if body.schema != CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA {
        return Err(SettlementError::InvalidDispatch(
            "unexpected capital instruction schema".to_string(),
        ));
    }
    authority
        .verify_chain(&body.authority_chain)
        .map_err(|error| SettlementError::Verification(error.to_string()))?;
    if body.action != CapitalExecutionInstructionAction::TransferFunds {
        return Err(SettlementError::InvalidDispatch(
            "only transfer_funds is supported by the official settlement runtime".to_string(),
        ));
    }
    if body.rail.kind != CapitalExecutionRailKind::Web3 {
        return Err(SettlementError::InvalidDispatch(
            "capital instruction rail.kind must be web3".to_string(),
        ));
    }
    if body.rail.jurisdiction.as_deref() != Some(config.chain_id.as_str()) {
        return Err(SettlementError::InvalidDispatch(format!(
            "capital instruction jurisdiction {:?} does not match {}",
            body.rail.jurisdiction, config.chain_id
        )));
    }
    if body.amount.is_none() {
        return Err(SettlementError::InvalidDispatch(
            "capital instruction amount is required".to_string(),
        ));
    }
    let governed_receipt_id = body.governed_receipt_id.as_deref().ok_or_else(|| {
        SettlementError::InvalidDispatch(
            "capital instruction governed_receipt_id is required".to_string(),
        )
    })?;
    if governed_receipt_id.trim().is_empty() {
        return Err(SettlementError::InvalidDispatch(
            "capital instruction governed_receipt_id cannot be empty".to_string(),
        ));
    }
    let completion_flow_row_id = body.completion_flow_row_id.as_deref().ok_or_else(|| {
        SettlementError::InvalidDispatch(
            "capital instruction completion_flow_row_id is required".to_string(),
        )
    })?;
    ensure_settlement_completion_flow_binding(completion_flow_row_id, governed_receipt_id)
        .map_err(|error| SettlementError::InvalidDispatch(error.to_string()))?;
    if !body.support_boundary.automatic_dispatch_supported {
        return Err(SettlementError::InvalidDispatch(
            "capital instruction must explicitly enable automatic dispatch".to_string(),
        ));
    }
    let destination = body
        .rail
        .destination_account_ref
        .as_deref()
        .ok_or_else(|| {
            SettlementError::InvalidDispatch(
                "capital instruction destination_account_ref is required".to_string(),
            )
        })?;
    let destination_address =
        parse_address(destination, "capital instruction destination_account_ref")?;
    let beneficiary_address = parse_address(beneficiary_address, "beneficiary_address")?;
    if destination_address != beneficiary_address {
        return Err(SettlementError::InvalidDispatch(
            "beneficiary address must match capital instruction destination_account_ref"
                .to_string(),
        ));
    }
    Ok(verified)
}

/// The configured operator is narrower than the resolver's set of all Subjects.
pub(super) struct PinnedSettlementBinding<'a> {
    config: &'a SettlementChainConfig,
    binding: &'a SignedWeb3IdentityBinding,
    keys: &'a (dyn RoleKeyResolver + Sync),
}

/// Reject substitution before any signature work. Defer Subject resolution until
/// the instruction or bond has passed its independent issuer checks.
pub(super) fn pin_settlement_binding<'a>(
    config: &'a SettlementChainConfig,
    binding: &'a SignedWeb3IdentityBinding,
    keys: &'a (dyn RoleKeyResolver + Sync),
) -> Result<PinnedSettlementBinding<'a>, SettlementError> {
    // Configuration validation keeps the operator distinct from every issuer.
    config.validate_authorities()?;
    if binding.certificate.chio_key != config.operator_key_id {
        return Err(SettlementError::InvalidBinding(
            "binding does not match the configured settlement operator".to_string(),
        ));
    }
    Ok(PinnedSettlementBinding {
        config,
        binding,
        keys,
    })
}

impl RoleKeyResolver for PinnedSettlementBinding<'_> {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        if role != AuthorityRole::Subject || *id != self.config.operator_key_id {
            return None;
        }
        self.keys.resolve(role, id).filter(|key| key.id() == *id)
    }
}

pub(super) fn ensure_settlement_binding(
    pinned: PinnedSettlementBinding<'_>,
    purpose: Web3KeyBindingPurpose,
) -> Result<KeyId, SettlementError> {
    let config = pinned.config;
    let binding = pinned.binding;
    let operator_id = config.operator_key_id;
    verify_web3_identity_binding(binding, &operator_id, &pinned)
        .map_err(|error| SettlementError::InvalidBinding(error.to_string()))?;
    if !binding.certificate.purpose.contains(&purpose) {
        return Err(SettlementError::InvalidBinding(format!(
            "binding does not include {:?} purpose",
            purpose
        )));
    }
    if !binding
        .certificate
        .chain_scope
        .iter()
        .any(|chain| chain == &config.chain_id)
    {
        return Err(SettlementError::InvalidBinding(format!(
            "binding does not cover {}",
            config.chain_id
        )));
    }
    let binding_settlement_address = parse_address(
        &binding.certificate.settlement_address,
        "binding settlement address",
    )?;
    let config_operator_address =
        parse_address(&config.operator_address, "config.operator_address")?;
    if binding_settlement_address != config_operator_address {
        return Err(SettlementError::InvalidBinding(
            "binding settlement address does not match the configured operator".to_string(),
        ));
    }
    Ok(operator_id)
}
