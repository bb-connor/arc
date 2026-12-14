use super::{
    committed_recovery_internal, committed_resume_internal, try_automatic_recovery_gate,
    KernelError, RecordId, ResponseApprovalRequirement,
};
use std::sync::{mpsc, Mutex, TryLockError};
use std::time::Duration;

#[test]
fn fresh_dispatch_excludes_automatic_recovery_without_waiting() {
    let gate = Mutex::new(());
    let fresh = gate.try_lock().unwrap_or_else(|_| panic!("fresh gate"));
    std::thread::scope(|scope| {
        let (send, recv) = mpsc::channel();
        let shared = &gate;
        scope.spawn(move || {
            let result =
                try_automatic_recovery_gate(&ResponseApprovalRequirement::Automatic, shared)
                    .map_err(committed_recovery_internal);
            let _ = send.send(matches!(result, Err(KernelError::Internal(_))));
        });
        // Release even on timeout so that a blocking-lock regression fails
        // without stranding the scoped worker.
        let outcome = recv.recv_timeout(Duration::from_secs(5));
        drop(fresh);
        assert_eq!(outcome, Ok(true));
    });

    let retry = try_automatic_recovery_gate(&ResponseApprovalRequirement::Automatic, &gate);
    assert!(matches!(retry, Ok(Some(_))));
}

#[test]
fn automatic_recovery_keeps_the_installed_gate_until_exit() {
    let gate = Mutex::new(());
    let approval = ResponseApprovalRequirement::Automatic;
    let Ok(Some(held)) = try_automatic_recovery_gate(&approval, &gate) else {
        panic!("idle automatic dispatch gate");
    };
    assert!(matches!(gate.try_lock(), Err(TryLockError::WouldBlock)));
    // An executor callback may reenter through either host recovery step.
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate).map_err(committed_resume_internal),
        Err(KernelError::Internal(_))
    ));
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate).map_err(committed_recovery_internal),
        Err(KernelError::Internal(_))
    ));
    drop(held);
    assert!(gate.try_lock().is_ok());
}

#[test]
fn governed_readback_leaves_its_callers_gate_unchanged() {
    let gate = Mutex::new(());
    let approval = ResponseApprovalRequirement::Governed {
        policy_id: RecordId::new("governed-recovery").unwrap_or_else(|_| panic!("policy id")),
    };
    let held = gate.try_lock().unwrap_or_else(|_| panic!("held gate"));
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate),
        Ok(None)
    ));
    assert!(matches!(gate.try_lock(), Err(TryLockError::WouldBlock)));
    drop(held);
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate),
        Ok(None)
    ));
}

#[cfg(panic = "unwind")]
#[test]
fn poisoned_automatic_gate_remains_unavailable() {
    let gate = Mutex::new(());
    let _ = std::panic::catch_unwind(|| {
        let _held = gate.try_lock().unwrap_or_else(|_| panic!("initial gate"));
        panic!("poison the dispatch gate");
    });
    assert!(gate.is_poisoned());
    let approval = ResponseApprovalRequirement::Automatic;
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate).map_err(committed_recovery_internal),
        Err(KernelError::Internal(_))
    ));
    assert!(matches!(
        try_automatic_recovery_gate(&approval, &gate).map_err(committed_resume_internal),
        Err(KernelError::Internal(_))
    ));
    assert!(gate.is_poisoned());
}
