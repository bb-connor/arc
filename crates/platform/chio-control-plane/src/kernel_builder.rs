//! Install one explicitly selected authority allocation and its verification policy.
use std::collections::BTreeMap;
use std::sync::Arc;

use chio_core::capability::attenuation::ScopeHash;
use chio_core::crypto::{AuthorityRole, KeyId, KeySet};
use chio_kernel::admission_operation::{AdmissionOperationError, AdmissionReceiptPersistence};
use chio_kernel::{ChioKernel, KernelAuthorities, KernelBuildError, KernelConfig};

use crate::{policy, security, LoadedThresholdApprovalResolver};

/// One host-selected installation. The host must check the enrolled head and
/// role bindings before construction. Possession of an issuer key or scope
/// alone cannot add a trusted issuer.
pub struct KernelAuthorityInputs {
    pub authorities: Arc<KernelAuthorities>,
    pub verify_only_keys: BTreeMap<AuthorityRole, KeySet>,
    pub capability_issuers: KeySet,
    pub capability_trust_roots: BTreeMap<KeyId, ScopeHash>,
}

/// Construction fails before the host can publish a partially configured kernel.
#[derive(Debug, thiserror::Error)]
pub enum KernelStartupError {
    #[error(transparent)]
    Build(#[from] KernelBuildError),
    #[error(transparent)]
    Admission(#[from] AdmissionOperationError),
}

/// Construct the policy runtime from one installation and the system clock.
pub fn build_kernel(
    loaded_policy: policy::LoadedPolicy,
    inputs: KernelAuthorityInputs,
) -> Result<ChioKernel, KernelStartupError> {
    build_kernel_with_clock(
        loaded_policy,
        inputs,
        Arc::new(chio_security_types::clock::SystemClock),
    )
}

/// Build a kernel using the same clock as the enclosing service authority owners.
pub fn build_kernel_with_clock(
    loaded_policy: policy::LoadedPolicy,
    inputs: KernelAuthorityInputs,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> Result<ChioKernel, KernelStartupError> {
    build_kernel_components(loaded_policy, inputs, None, clock)
}

/// Build a kernel with the complete fail-closed active-defense adapter set.
///
/// The runtime is checked before any kernel is returned. Security guards are
/// installed before the default and configured guards, the raw-output
/// tripwire runs before existing post-invocation hooks, and the flow join runs
/// after them against the final representation.
pub fn build_kernel_with_active_defense(
    loaded_policy: policy::LoadedPolicy,
    inputs: KernelAuthorityInputs,
    runtime: security::ActiveDefenseRuntime,
) -> Result<ChioKernel, security::ActiveDefenseInstallError> {
    runtime.ensure_ready()?;
    let mut kernel = build_kernel_components(
        loaded_policy,
        inputs,
        Some(&runtime),
        runtime.authority_clock(),
    )?;
    runtime.install_dispatch_and_issuance(&mut kernel)?;
    Ok(kernel)
}

fn build_kernel_components(
    loaded_policy: policy::LoadedPolicy,
    inputs: KernelAuthorityInputs,
    active_defense: Option<&security::ActiveDefenseRuntime>,
    clock: Arc<dyn chio_security_types::clock::Clock>,
) -> Result<ChioKernel, KernelStartupError> {
    let policy::LoadedPolicy {
        identity,
        kernel: kernel_policy,
        guard_pipeline,
        post_invocation_pipeline: policy_post_invocation_pipeline,
        runtime_assurance_policy,
        threshold_approval,
        ..
    } = loaded_policy;

    // A policy can also be assembled in memory. Refuse unsafe modes before
    // constructing any kernel state, even when the file validator was skipped.
    let persistence = if kernel_policy.allow_ephemeral_receipt_log {
        AdmissionReceiptPersistence::Ephemeral
    } else {
        AdmissionReceiptPersistence::Durable
    };
    let mode = kernel_policy
        .durable_admission_mode
        .validate_configuration(
            kernel_policy.allow_unsafe_durable_admission_off,
            persistence,
        )?;

    let config = KernelConfig {
        authorities: inputs.authorities,
        verify_only_keys: inputs.verify_only_keys,
        capability_issuers: inputs.capability_issuers,
        capability_trust_roots: inputs.capability_trust_roots,
        max_delegation_depth: kernel_policy.delegation_depth_limit,
        policy_hash: identity.runtime_hash,
        allow_sampling: kernel_policy.allow_sampling,
        allow_sampling_tool_use: kernel_policy.allow_sampling_tool_use,
        allow_elicitation: kernel_policy.allow_elicitation,
        max_stream_duration_secs: chio_kernel::DEFAULT_MAX_STREAM_DURATION_SECS,
        max_stream_total_bytes: chio_kernel::DEFAULT_MAX_STREAM_TOTAL_BYTES,
        require_web3_evidence: kernel_policy.require_web3_evidence,
        allow_ephemeral_receipt_log: kernel_policy.allow_ephemeral_receipt_log,
        allow_ephemeral_revocation_store: kernel_policy.allow_ephemeral_revocation_store,
        checkpoint_batch_size: kernel_policy.checkpoint_batch_size,
        retention_config: None,
        memory_budget: chio_kernel::MemoryBudgetConfig::defaults(),
        deadlines: chio_kernel::HotPathDeadlineConfig::default(),
    };

    let mut kernel = ChioKernel::new_with_clock(config, clock)?;
    if kernel_policy.require_swarm_admission {
        kernel.require_swarm_admission();
    }
    kernel.configure_durable_admission(mode, kernel_policy.allow_unsafe_durable_admission_off)?;

    if let Some(runtime) = active_defense {
        runtime.install_pre_invocation(&mut kernel);
    }

    let default_guard_profile = chio_guards::default_runtime_guard_profile();
    if !default_guard_profile.pre_invocation_guards.is_empty() {
        tracing::info!(
            guard_count = default_guard_profile.pre_invocation_guards.len(),
            "registering default runtime guard profile"
        );
        for guard in default_guard_profile.pre_invocation_guards {
            kernel.add_guard(guard);
        }
    }

    if !guard_pipeline.is_empty() {
        tracing::info!(
            guard_count = guard_pipeline.len(),
            "registering guard pipeline"
        );
        kernel.add_guard(Box::new(guard_pipeline));
    }

    let mut post_invocation_pipeline = active_defense
        .map_or_else(chio_kernel::PostInvocationPipeline::new, |runtime| {
            runtime.raw_output_pipeline()
        });
    post_invocation_pipeline.append(policy_post_invocation_pipeline);
    post_invocation_pipeline.append(default_guard_profile.post_invocation_pipeline);
    if let Some(runtime) = active_defense {
        runtime.append_flow_post_invocation(&mut post_invocation_pipeline);
    }

    if !post_invocation_pipeline.is_empty() {
        tracing::info!(
            hook_count = post_invocation_pipeline.len(),
            "registering post-invocation pipeline"
        );
        kernel.set_post_invocation_pipeline(post_invocation_pipeline);
    }

    if let Some(attestation_trust_policy) =
        runtime_assurance_policy.and_then(|policy| policy.attestation_trust_policy)
    {
        kernel.set_attestation_trust_policy(attestation_trust_policy);
    }

    if let Some(requirement) = threshold_approval {
        kernel.set_threshold_approval_requirement_resolver(Arc::new(
            LoadedThresholdApprovalResolver(requirement),
        ));
    }

    Ok(kernel)
}

#[cfg(test)]
pub(crate) mod tests;
