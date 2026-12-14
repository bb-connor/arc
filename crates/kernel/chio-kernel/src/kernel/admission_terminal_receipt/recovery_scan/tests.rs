use super::*;

#[test]
fn retained_and_paged_failures_refuse_together_with_only_the_first_detail(
) -> Result<(), KernelError> {
    Failures::default().finish()?;
    let mut failures = Failures::default();
    failures.record("retained", KernelError::Internal("first".into()))?;
    failures.record("paged", KernelError::Internal("later".into()))?;
    match failures.finish() {
        Err(KernelError::Internal(reason)) => assert_eq!(reason,
            format!("one or more terminal receipt outboxes remain unfinished: 2 failed, first operation retained: {}", KernelError::Internal("first".into()))),
        _ => panic!("missing bounded failure"),
    }
    Ok(())
}

#[test]
fn failure_count_cannot_wrap() {
    let mut failures = Failures {
        count: usize::MAX,
        first: None,
    };
    assert!(failures
        .record("id", KernelError::Internal("fault".into()))
        .is_err());
    assert_eq!(failures.count, usize::MAX);
}
