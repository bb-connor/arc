#[derive(Debug, thiserror::Error)]
pub enum ChioPackageError {
    #[error(transparent)]
    Input(#[from] chio_core_types::canonical::UntrustedJsonError),
    #[error("canonical JSON failed: {0}")]
    Canonical(String),
    #[error("package schema is unsupported: {0}")]
    UnsupportedSchema(String),
    #[error("unsupported proof claim: {0}")]
    UnsupportedClaim(String),
    #[error("workflow verification failed: {0}")]
    Workflow(String),
    #[error("workflow kernel signature failed: {0}")]
    WorkflowKernelSignature(chio_core_types::Error),
    #[error("governance verification failed: {0}")]
    Governance(String),
    #[error("federation verification failed: {0}")]
    Federation(String),
    #[error("verifier trust bundle failed: {0}")]
    TrustBundle(String),
    #[error("workflow intersection failed: {0}")]
    WorkflowIntersection(String),
    #[error("lease scope binding failed: {0}")]
    LeaseScopeBinding(String),
    #[error("verification context failed: {0}")]
    VerificationContext(String),
    #[error("package data is inconsistent: {0}")]
    Inconsistent(String),
    #[error("JSON operation failed: {0}")]
    Json(String),
}
