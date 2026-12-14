//! Local mediated reservations and the plain local evaluation scope.

use crate::kernel::{ChioKernel, KernelError};
use crate::ToolCallRequest;

mod local;
pub(in crate::kernel) use local::LocalToolCalls;

impl ChioKernel {
    /// Begin a new, standalone local reservation. This is a mint-only boundary.
    /// No caller selects an authority, tenant or signer, and no presented nonce
    /// can turn this into a resume or dispatch operation.
    pub fn reserve_local_mediated_call(
        &self,
        request: &ToolCallRequest,
    ) -> Result<crate::ToolCallResponse, KernelError> {
        self.require_local_mediated_scope(&request.request_id)?;
        self.authorize_tool_call_reserving_blocking_with_metadata(request, None)
    }
}

fn plain_evaluation_scope(
    server: &str,
    tool: &str,
    max_invocations: Option<u32>,
) -> chio_core_types::capability::scope::ChioScope {
    use chio_core_types::capability::scope::{ChioScope, Operation, ToolGrant};

    ChioScope {
        grants: vec![ToolGrant {
            server_id: server.into(),
            tool_name: tool.into(),
            operations: vec![Operation::Invoke],
            constraints: vec![],
            max_invocations,
            max_cost_per_invocation: None,
            max_total_cost: None,
            dpop_required: None,
        }],
        ..ChioScope::default()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::kernel::authorities::{KernelAuthorities, LocalRootSeed};
    use crate::kernel::{
        KernelConfig, DEFAULT_MAX_STREAM_DURATION_SECS, DEFAULT_MAX_STREAM_TOTAL_BYTES,
    };
    use chio_core_types::capability::attenuation::scope_hash;
    use chio_core_types::capability::scope::ChioScope;
    use chio_core_types::crypto::AuthorityRole;
    use std::sync::Arc;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    pub(super) fn kernel_for_policy(policy: Option<&ChioScope>) -> TestResult<ChioKernel> {
        let roles = KernelAuthorities::derive_local(&LocalRootSeed::new([61; 32]))?;
        let mut roots = std::collections::BTreeMap::new();
        if let Some(policy) = policy {
            let issuer = roles
                .key_id(AuthorityRole::Capability)
                .ok_or(KernelError::UntrustedIssuer)?;
            roots.insert(issuer, scope_hash(policy)?);
        }
        Ok(ChioKernel::new_with_clock(
            KernelConfig {
                authorities: Arc::new(roles),
                verify_only_keys: Default::default(),
                capability_issuers: Default::default(),
                capability_trust_roots: roots,
                max_delegation_depth: 5,
                policy_hash: chio_core::sha256_hex(b"original-evaluation-test"),
                allow_sampling: false,
                allow_sampling_tool_use: false,
                allow_elicitation: false,
                max_stream_duration_secs: DEFAULT_MAX_STREAM_DURATION_SECS,
                max_stream_total_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
                require_web3_evidence: false,
                allow_ephemeral_receipt_log: true,
                allow_ephemeral_revocation_store: true,
                checkpoint_batch_size: 0,
                retention_config: None,
                memory_budget: crate::MemoryBudgetConfig::defaults(),
                deadlines: crate::HotPathDeadlineConfig::default(),
            },
            chio_test_support::clock::clock(),
        )?)
    }
}
