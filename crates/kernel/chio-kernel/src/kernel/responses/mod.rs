use chio_core::{
    receipt::kinds::BoundaryClass, receipt::kinds::ReceiptKind, receipt::kinds::RedactionMode,
    receipt::kinds::ToolOrigin,
};
use chio_log_redact::redacted;

use super::*;

mod allow_responses;
mod deny_responses;
mod finalization;
mod pending_responses;
mod prepared_response;
mod receipt_persistence;
mod response_authority;
mod terminal_responses;

pub(crate) use allow_responses::{AllowResponseNonce, PreflightNonceSource, ReservedHoldStamp};
pub(in crate::kernel) use allow_responses::{FindingLineageAttempt, FindingWriteAuthority};
pub(in crate::kernel) use deny_responses::DenialApproval;
pub(in crate::kernel) use finalization::PrepareToolOutputCostContext;
pub(in crate::kernel) use prepared_response::PreparedResponse;
pub(in crate::kernel) use response_authority::ResponseAuthority;

#[derive(Clone, Copy)]
pub(in crate::kernel) enum ReceiptRecordMode {
    WithFederation,
    LocalOnly,
}
