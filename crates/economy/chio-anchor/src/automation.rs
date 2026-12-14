use chio_core::hashing::sha256;
use serde::{Deserialize, Serialize};

use crate::{AnchorError, EvmAnchorTarget, PreparedEvmRootPublication};

pub const CHIO_ANCHOR_AUTOMATION_JOB_SCHEMA: &str = "chio.anchor-automation-job.v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnchorAutomationTriggerKind {
    Cron,
    Log,
    CustomLogic,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AnchorAutomationExecutionOutcome {
    Executed,
    DuplicateSuppressed,
    DelayedButSafe,
    ManualOverrideRequired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorAutomationJob {
    pub schema: String,
    pub job_id: String,
    pub trigger_kind: AnchorAutomationTriggerKind,
    pub chain_id: String,
    pub cron_expression: String,
    pub checkpoint_seq: u64,
    pub contract_address: String,
    pub state_fingerprint: String,
    pub replay_window_secs: u64,
    pub publication: PreparedEvmRootPublication,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AnchorAutomationExecution {
    pub job_id: String,
    pub fired_at: u64,
    pub executed_at: u64,
    pub observed_checkpoint_seq: u64,
    pub observed_state_fingerprint: String,
    pub duplicate_suppressed: bool,
    pub operator_override_used: bool,
    pub outcome: AnchorAutomationExecutionOutcome,
}

pub fn build_anchor_publication_job(
    target: &EvmAnchorTarget,
    cron_expression: &str,
    replay_window_secs: u64,
    publication: PreparedEvmRootPublication,
) -> Result<AnchorAutomationJob, AnchorError> {
    if cron_expression.trim().is_empty() {
        return Err(AnchorError::InvalidInput(
            "anchor automation cron expression is required".to_string(),
        ));
    }
    if replay_window_secs == 0 {
        return Err(AnchorError::InvalidInput(
            "anchor automation replay window must be non-zero".to_string(),
        ));
    }

    // The job is bound to the configured target, not to whatever the
    // publication names. Any sender may submit; the anchor id binds the
    // operator key id, checkpoint sequence, root and tree size.
    if publication.chain_id != target.chain_id
        || publication.contract_address != target.contract_address
        || publication.operator_key_id != target.operator_key_id
        || publication.publisher_address != target.publisher_address
    {
        return Err(AnchorError::InvalidInput(format!(
            "anchor publication for checkpoint {} does not match the configured target {}",
            publication.checkpoint_seq, target.chain_id
        )));
    }

    let state_fingerprint = sha256(
        format!(
            "{}:{}:{}:{}:{}",
            publication.chain_id,
            publication.checkpoint_seq,
            publication.merkle_root,
            publication.anchor_id,
            publication.publisher_address
        )
        .as_bytes(),
    )
    .to_hex_prefixed();

    Ok(AnchorAutomationJob {
        schema: CHIO_ANCHOR_AUTOMATION_JOB_SCHEMA.to_string(),
        job_id: format!(
            "chio-anchor-{}-{}",
            target.chain_id.replace(':', "-"),
            publication.checkpoint_seq
        ),
        trigger_kind: AnchorAutomationTriggerKind::Cron,
        chain_id: target.chain_id.clone(),
        cron_expression: cron_expression.to_string(),
        checkpoint_seq: publication.checkpoint_seq,
        contract_address: publication.contract_address.clone(),
        state_fingerprint,
        replay_window_secs,
        publication,
    })
}

pub fn assess_anchor_automation_execution(
    job: &AnchorAutomationJob,
    execution: &AnchorAutomationExecution,
) -> Result<(), AnchorError> {
    if job.job_id != execution.job_id {
        return Err(AnchorError::Verification(format!(
            "anchor automation execution {} does not match job {}",
            execution.job_id, job.job_id
        )));
    }
    if execution.executed_at < execution.fired_at {
        return Err(AnchorError::Verification(
            "anchor automation execution cannot complete before it fired".to_string(),
        ));
    }
    if execution.observed_checkpoint_seq != job.checkpoint_seq {
        return Err(AnchorError::Verification(format!(
            "anchor automation observed checkpoint {} does not match expected {}",
            execution.observed_checkpoint_seq, job.checkpoint_seq
        )));
    }
    if execution.observed_state_fingerprint != job.state_fingerprint {
        return Err(AnchorError::Verification(
            "anchor automation state fingerprint drifted from the scheduled publication"
                .to_string(),
        ));
    }
    let delay = execution.executed_at.saturating_sub(execution.fired_at);
    if delay > job.replay_window_secs
        && execution.outcome != AnchorAutomationExecutionOutcome::DelayedButSafe
    {
        return Err(AnchorError::Verification(format!(
            "anchor automation delay {} exceeds replay window {} without explicit delayed-safe outcome",
            delay, job.replay_window_secs
        )));
    }
    if execution.duplicate_suppressed
        && execution.outcome != AnchorAutomationExecutionOutcome::DuplicateSuppressed
    {
        return Err(AnchorError::Verification(
            "duplicate suppression must be reported explicitly".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::test_fixture::{
        fixture_keys, operator_pins, sample_binding, sample_checkpoint, CONTRACT_ADDRESS,
    };
    use crate::{
        assess_anchor_automation_execution, build_anchor_publication_job, prepare_root_publication,
        AnchorAutomationExecution, AnchorAutomationExecutionOutcome, EvmAnchorTarget,
        PreparedEvmRootPublication,
    };

    use chio_test_support::prelude::*;

    /// Any sender may submit; the job only pins what is submitted.
    const PERMISSIONLESS_SENDER: &str = "0x3000000000000000000000000000000000000003";

    fn sample_target() -> EvmAnchorTarget {
        EvmAnchorTarget {
            chain_id: "eip155:8453".to_string(),
            rpc_url: "http://127.0.0.1:8545".to_string(),
            contract_address: CONTRACT_ADDRESS.to_string(),
            operator_key_id: operator_pins().subject,
            publisher_address: PERMISSIONLESS_SENDER.to_string(),
        }
    }

    fn sample_publication(target: &EvmAnchorTarget) -> PreparedEvmRootPublication {
        prepare_root_publication(
            target,
            &sample_checkpoint(),
            &sample_binding(),
            &operator_pins(),
            &fixture_keys(),
        )
        .test_unwrap()
    }

    #[test]
    fn permissionless_sender_job_is_bound_to_the_intended_checkpoint() {
        let target = sample_target();
        let publication = sample_publication(&target);
        let checkpoint = sample_checkpoint();

        let job = build_anchor_publication_job(&target, "0 */6 * * *", 900, publication.clone())
            .test_unwrap();

        assert_eq!(job.schema, "chio.anchor-automation-job.v1");
        assert_eq!(job.checkpoint_seq, checkpoint.body.checkpoint_seq);
        assert_eq!(job.publication.anchor_id, publication.anchor_id);
        assert_eq!(job.publication.operator_key_id, operator_pins().subject);

        // A publication for another operator key cannot ride this target.
        let mut foreign = publication.clone();
        foreign.operator_key_id = operator_pins().receipt;
        assert!(build_anchor_publication_job(&target, "0 */6 * * *", 900, foreign).is_err());

        // Nor one aimed at another registry.
        let mut redirected = publication;
        redirected.contract_address = "0x1000000000000000000000000000000000000009".to_string();
        assert!(build_anchor_publication_job(&target, "0 */6 * * *", 900, redirected).is_err());
    }

    #[test]
    fn validates_anchor_automation_execution() {
        let target = sample_target();
        let publication = sample_publication(&target);
        let job =
            build_anchor_publication_job(&target, "0 */6 * * *", 900, publication).test_unwrap();
        let execution = AnchorAutomationExecution {
            job_id: job.job_id.clone(),
            fired_at: 1_744_000_000,
            executed_at: 1_744_000_030,
            observed_checkpoint_seq: job.checkpoint_seq,
            observed_state_fingerprint: job.state_fingerprint.clone(),
            duplicate_suppressed: false,
            operator_override_used: false,
            outcome: AnchorAutomationExecutionOutcome::Executed,
        };

        assess_anchor_automation_execution(&job, &execution).test_unwrap();

        let mut drifted = execution;
        drifted.observed_state_fingerprint = "drifted".to_string();
        assert!(assess_anchor_automation_execution(&job, &drifted).is_err());
    }
}
