//! Ordinary native receipt custody. A discharge binding is only a comparison
//! target. Verification, authenticated subject possession and final grant
//! selection belong to the independent permit issuer.

use super::{DischargeBinding, PreparedPostEffect};
use crate::kernel::effect_obligation::PostEffectInputs;
use crate::kernel::evaluation::receipt_permit::NativeAllowPermit;
use crate::kernel::PreExecutionBudgetMutation;
use crate::KernelError;
use chio_core_types::receipt::{body::ChioReceiptBody, decision::Decision};

#[cfg(test)]
mod tests;

pub(super) enum NativeAllowCustody {
    Open,
    Ready(Box<NativeAllowPermit>),
    Held {
        _original: Option<Box<NativeAllowPermit>>,
    },
    Transferred,
}

fn refused() -> KernelError {
    KernelError::ReceiptSigningFailed("ordinary native receipt admission unavailable".into())
}

impl PreparedPostEffect {
    /// Compare a successful native dispatch with the original freeze before
    /// the effect begins. Only an ordinary, fully reserved owner may accept it.
    pub(in crate::kernel) fn ordinary_binding(&self) -> Result<&DischargeBinding, KernelError> {
        if !matches!(self.native_allow, NativeAllowCustody::Open) || !self.is_ordinary() {
            return Err(refused());
        }
        Ok(&self.binding)
    }

    fn is_ordinary(&self) -> bool {
        self.binding.operation_id.is_none()
            && self.slot.is_some()
            && self.fault.is_some()
            && self.binding.namespace.len() == 64
            && self
                .binding
                .namespace
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    /// Attach once to the existing owner moved into PostEffectInputs. Never
    /// accept a replacement, including after a failed or consumed attempt.
    pub(in crate::kernel) fn bind_native_allow(
        &mut self,
        permit: NativeAllowPermit,
    ) -> Result<(), KernelError> {
        if !matches!(self.native_allow, NativeAllowCustody::Open) {
            self.hold_native_allow();
            return Err(refused());
        }
        if !self.is_ordinary() || !permit.matches(&self.binding) {
            self.native_allow = NativeAllowCustody::Held {
                _original: Some(Box::new(permit)),
            };
            return Err(refused());
        }
        self.native_allow = NativeAllowCustody::Ready(Box::new(permit));
        Ok(())
    }

    /// Withhold verified non-Allow outcomes and retain their provenance with
    /// the live owner. A held owner can never be promoted to an Allow.
    pub(in crate::kernel) fn hold_native_allow(&mut self) {
        let held = NativeAllowCustody::Held { _original: None };
        self.native_allow = match std::mem::replace(&mut self.native_allow, held) {
            NativeAllowCustody::Open => NativeAllowCustody::Held { _original: None },
            NativeAllowCustody::Ready(permit) => NativeAllowCustody::Held {
                _original: Some(permit),
            },
            closed => closed,
        };
    }
}

impl PostEffectInputs<'_> {
    /// Transfer only after final output guards, settlement and revocation
    /// checks. The backend alone consumes the permit projection and checks
    /// the full grant and security binding. Compare the authenticated identity
    /// before releasing the permit to the backend.
    pub(in crate::kernel) fn take_native_allow(
        &mut self,
        body: &ChioReceiptBody,
    ) -> Result<NativeAllowPermit, KernelError> {
        let prepared = &mut self.prepared;
        let binding = &prepared.binding;
        let budget_index = match &self.budget {
            PreExecutionBudgetMutation::None => None,
            PreExecutionBudgetMutation::Invocation { grant_index } => Some(*grant_index),
            PreExecutionBudgetMutation::InvocationHold(charge)
            | PreExecutionBudgetMutation::Charge(charge) => Some(charge.grant_index),
        };
        if self.admission.is_some()
            || self.return_context.is_some()
            || !prepared.is_ordinary()
            || binding.grant_index != self.matched_grant_index
            || budget_index.is_some_and(|index| index != binding.grant_index)
            || binding.request_id != self.request.request_id
            || binding.capability_id != self.request.capability.id
            || binding.server_id != self.request.server_id
            || binding.tool_name != self.request.tool_name
            || body.action.parameters != self.request.arguments
            || body.timestamp != prepared.evaluation_timestamp
            || !binding.matches_unsigned_allow(body)
            || !matches!(&prepared.native_allow, NativeAllowCustody::Ready(permit) if permit.matches(binding) && permit.matches_identity(body))
        {
            prepared.hold_native_allow();
            return Err(refused());
        }
        match std::mem::replace(&mut prepared.native_allow, NativeAllowCustody::Transferred) {
            NativeAllowCustody::Ready(permit) => Ok(*permit),
            closed => {
                prepared.native_allow = closed;
                Err(refused())
            }
        }
    }
}

// Require an absent or complete, internally consistent fresh charge before
// moving the permit. The native signer separately binds both projections to
// the independently verified capability. This is not a settlement decision.
fn matches_charge(metadata: &serde_json::Value, index: u32, depth: u32, issuer: &str) -> bool {
    use chio_core_types::receipt::metadata::{FinancialBlock, FINANCIAL_METADATA_KEY};
    let Some(financial) = metadata.get(FINANCIAL_METADATA_KEY) else {
        return true;
    };
    if !financial.is_object() {
        return false;
    }
    let Ok(Some(FinancialBlock::Charged(charge))) = FinancialBlock::from_metadata(Some(metadata))
    else {
        return false;
    };
    charge.grant_index == index
        && charge.delegation_depth == depth
        && charge.root_budget_holder == issuer
        && charge.currency.len() == 3
        && charge.currency.bytes().all(|b| b.is_ascii_uppercase())
}

impl DischargeBinding {
    /// Additional pre-signing checks. The terminal validator still checks
    /// the signed receipt before append and supports other terminal outcomes.
    fn matches_unsigned_allow(&self, body: &ChioReceiptBody) -> bool {
        let Some(metadata) = &body.metadata else {
            return false;
        };
        let Ok(index) = u32::try_from(self.grant_index) else {
            return false;
        };
        let Some(subject) = body.subject else {
            return false;
        };
        let Some(attribution) = metadata
            .get("attribution")
            .and_then(serde_json::Value::as_object)
        else {
            return false;
        };
        let Some(issuer) = attribution
            .get("issuer_key")
            .and_then(serde_json::Value::as_str)
            .filter(|id| chio_core_types::crypto::KeyId::from_hex(id).is_ok())
        else {
            return false;
        };
        let Some(depth) = attribution
            .get("delegation_depth")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            return false;
        };
        if attribution.len() != 4
            || attribution
                .get("grant_index")
                .and_then(serde_json::Value::as_u64)
                != Some(u64::from(index))
            || attribution
                .get("subject_key")
                .and_then(serde_json::Value::as_str)
                != Some(subject.to_hex().as_str())
            || !matches_charge(metadata, index, depth, issuer)
        {
            return false;
        }
        let text = |pointer| {
            metadata
                .pointer(pointer)
                .and_then(serde_json::Value::as_str)
        };
        self.operation_id.is_none()
            && metadata.get("admission_operation").is_none()
            && metadata.get("protocol_admission").is_none()
            && body.receipt_kind == chio_core::receipt::kinds::ReceiptKind::MediatedDecision
            && body.decision == Some(Decision::Allow)
            && body.capability_id == self.capability_id
            && body.tool_server == self.server_id
            && body.tool_name == self.tool_name
            && body.policy_hash == self.policy_hash
            && body.action.parameter_hash == self.parameter_hash
            && body.action.verify_hash().unwrap_or(false)
            && text("/receipt_context/request_id") == Some(self.request_id.as_str())
            && text("/receipt_context/evaluation_id") == Some(self.evaluation_id.as_str())
            && text("/receipt_context/request_namespace_digest") == Some(self.namespace.as_str())
    }
}
