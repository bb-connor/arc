//! Skill and Workflow Authority for Chio.
//!
//! This crate extends the Chio capability model with multi-step skill
//! composition. A *skill* is an ordered sequence of tool invocations with
//! declared I/O contracts, dependency relationships, and budget envelopes.
//!
//! # Core concepts
//!
//! - [`SkillGrant`] -- extends capability model for ordered tool sequences
//! - [`SkillManifest`] -- describes tool dependencies, I/O contracts, budget
//! - [`WorkflowExecutionResult`] -- local trace with steps, costs and timing
//! - [`WorkflowReceipt`] -- separate signed evidence used by existing buyers
//! - [`WorkflowAuthority`] -- validates each step against declared scope and budget
//!
//! # Example
//!
//! ```
//! use chio_workflow::{SkillGrant, SkillManifest, SkillStep, WorkflowAuthority};
//! use chio_workflow::authority::StepExecutionRecordInput;
//! use chio_workflow::receipt::{StepOutcome, WorkflowOutcome};
//!
//! let step = SkillStep {
//!     index: 0, server_id: "catalog".into(), tool_name: "lookup".into(),
//!     label: None, input_contract: None, output_contract: None,
//!     budget_limit: None, retryable: false, max_retries: None,
//! };
//! let manifest = SkillManifest::new("lookup".into(), "1".into(),
//!     "Lookup".into(), vec![step.clone()]);
//! let grant = SkillGrant::new("lookup".into(), "1".into(),
//!     vec!["catalog:lookup".into()]);
//! let authority = WorkflowAuthority::new();
//! let mut execution = authority.begin(&manifest, &grant,
//!     "agent-demo".into(), "cap-demo".into(), None)?;
//! authority.validate_step(&execution, &step, &grant)?;
//! authority.record_step(&mut execution, &step, StepExecutionRecordInput {
//!     outcome: StepOutcome::Success, duration_ms: 1, cost: None,
//!     tool_receipt_id: None, output_hash: None,
//! })?;
//! let result = authority.finalize(execution)?;
//! assert_eq!(result.outcome, WorkflowOutcome::Completed);
//! assert_eq!(result.successful_steps(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod authority;
pub mod delegation;
pub mod grant;
pub mod manifest;
pub mod receipt;

pub mod preflight {
    pub use chio_workflow_preflight::*;
}

pub use authority::{WorkflowAuthority, WorkflowError, WorkflowExecution, WorkflowExecutionResult};
pub use grant::SkillGrant;
pub use manifest::{IoContract, SkillManifest, SkillStep};
pub use preflight::{
    evaluate_workflow_preflight, WorkflowPreflightError, WorkflowPreflightPlan,
    WorkflowPreflightReport, WorkflowPreflightVerdict,
};
pub use receipt::{
    StepRecord, VendorSignatureRequirement, WorkflowReceipt, WorkflowReceiptBody,
    WorkflowReceiptError, WorkflowVendorSignature,
};
