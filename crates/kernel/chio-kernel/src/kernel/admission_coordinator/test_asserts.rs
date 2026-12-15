//! Exact refusal assertions shared by the coordinator's recovery tests.

use crate::admission_operation::{AdmissionOperationStoreError, AdmissionRecoveryError};
use crate::KernelError;

/// Recovery refused the evidence with a fenced store mutation.
#[track_caller]
pub(super) fn assert_fenced<T>(result: Result<T, KernelError>) {
    let error = result.err();
    assert!(
        matches!(&error, Some(KernelError::AdmissionRecovery(failure))
        if matches!(
            failure.as_ref(),
            AdmissionRecoveryError::Store(AdmissionOperationStoreError::Fenced)
        )),
        "{error:?}"
    );
}
