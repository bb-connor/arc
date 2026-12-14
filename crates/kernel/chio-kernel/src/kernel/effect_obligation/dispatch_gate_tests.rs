use super::{require_dispatch_receipt_path, ClientDenialCode, DispatchMode, KernelError};

#[test]
fn ordinary_kernel_dispatch_requires_a_native_receipt_producer() {
    let result = require_dispatch_receipt_path(&DispatchMode::Kernel, None);
    assert!(matches!(
        &result,
        Err(KernelError::ReceiptSigningFailed(reason))
            if reason == "ordinary native receipt admission unavailable"
    ));
    assert!(matches!(
        result,
        Err(error) if error.client_denial_code() == ClientDenialCode::KernelUnavailable
    ));
}

#[test]
fn caller_preparation_does_not_require_a_local_effect_receipt() {
    for mode in [DispatchMode::ReserveForCaller, DispatchMode::CallerStart] {
        assert!(require_dispatch_receipt_path(&mode, None).is_ok());
    }
}
