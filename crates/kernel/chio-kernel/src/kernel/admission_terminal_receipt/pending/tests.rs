use super::*;

type Outcome = Result<(), KernelError>;

#[track_caller]
fn rejected<T>(result: Result<T, KernelError>, expected: &str) {
    match result {
        Err(KernelError::Internal(reason)) => assert_eq!(reason, expected),
        _ => panic!("expected internal rejection: {expected}"),
    }
}

#[test]
fn pending_slots_can_cross_dispatch_boundaries() {
    fn require_send_sync<T: Send + Sync>() {}
    require_send_sync::<TerminalSlot>();
    require_send_sync::<PendingTerminals>();
}

#[test]
fn exact_claim_only_and_unfilled_drop_releases_capacity() -> Outcome {
    let table = Table::<u8>::default();
    let owner = table.reserve("op")?;
    rejected(
        table.reserve("op"),
        "terminal receipt operation already reserved",
    );
    rejected(table.get("op"), "terminal receipt original unavailable");
    rejected(
        table.acknowledge("op", &Arc::new(1)),
        "terminal receipt original mismatch",
    );
    let other = table.reserve("other")?;
    rejected(
        owner.retain("other", Arc::new(1)),
        "terminal receipt operation mismatch",
    );
    rejected(table.get("other"), "terminal receipt original unavailable");
    rejected(table.get("op"), "terminal receipt original unavailable");
    drop(other);
    drop(owner);
    let replacement = table.reserve("op")?;
    let original = Arc::new(1);
    replacement.retain("op", Arc::clone(&original))?;
    assert!(Arc::ptr_eq(&table.get("op")?, &original));
    Ok(())
}

#[test]
fn retained_owner_survives_drop_and_ack_requires_the_same_allocation() -> Outcome {
    let table = Table::<u8>::default();
    let owner = table.reserve("op")?;
    let original = Arc::new(7);
    owner.retain("op", Arc::clone(&original))?;
    rejected(
        owner.retain("op", Arc::clone(&original)),
        "terminal receipt slot is stale or already filled",
    );
    rejected(
        owner.retain("op", Arc::new(8)),
        "terminal receipt slot is stale or already filled",
    );
    drop(owner);
    rejected(
        table.reserve("op"),
        "terminal receipt operation already reserved",
    );
    rejected(
        table.acknowledge("missing", &original),
        "terminal receipt original mismatch",
    );
    rejected(
        table.acknowledge("op", &Arc::new(7)),
        "terminal receipt original mismatch",
    );
    let readback = table.get("op")?;
    assert!(Arc::ptr_eq(&readback, &original));
    table.acknowledge("op", &readback)?;
    rejected(table.get("op"), "terminal receipt original unavailable");
    rejected(
        table.acknowledge("op", &original),
        "terminal receipt original mismatch",
    );
    Ok(())
}

#[test]
fn old_slot_and_ack_cannot_act_on_a_reused_operation_id() -> Outcome {
    let table = Table::<u8>::default();
    let old = table.reserve("op")?;
    let first = Arc::new(7);
    old.retain("op", Arc::clone(&first))?;
    table.acknowledge("op", &first)?;

    let current = table.reserve("op")?;
    rejected(
        old.retain("op", Arc::clone(&first)),
        "terminal receipt slot is stale or already filled",
    );
    drop(old);
    rejected(
        table.reserve("op"),
        "terminal receipt operation already reserved",
    );
    let second = Arc::new(7);
    current.retain("op", Arc::clone(&second))?;
    rejected(
        table.acknowledge("op", &first),
        "terminal receipt original mismatch",
    );
    assert!(Arc::ptr_eq(&table.get("op")?, &second));
    Ok(())
}

#[test]
fn mixed_ready_and_reserved_entries_share_one_exact_cap() -> Outcome {
    let table = Table::<usize>::default();
    let mut unfilled = Vec::new();
    for i in 0..MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION {
        let name = i.to_string();
        let owner = table.reserve(&name)?;
        if i % 2 == 0 {
            owner.retain(&name, Arc::new(i))?;
        } else {
            unfilled.push(owner);
        }
    }
    rejected(
        table.reserve("full"),
        "pending terminal receipt capacity exhausted",
    );
    let first = table.get("0")?;
    table.acknowledge("0", &first)?;
    let _after_ack = table.reserve("after-ack")?;
    rejected(
        table.reserve("full"),
        "pending terminal receipt capacity exhausted",
    );
    drop(unfilled.pop());
    let _after_drop = table.reserve("after-drop")?;
    rejected(
        table.reserve("full"),
        "pending terminal receipt capacity exhausted",
    );
    Ok(())
}

#[test]
fn a_slot_does_not_keep_an_old_kernel_or_its_payloads_alive() -> Outcome {
    let first = Table::<u8>::default();
    let second = Table::<u8>::default();
    let late = first.reserve("late")?;
    let retained = first.reserve("op")?;
    let payload = Arc::new(3);
    let observed = Arc::downgrade(&payload);
    retained.retain("op", payload)?;
    rejected(second.get("op"), "terminal receipt original unavailable");
    let _second_owner = second.reserve("op")?;
    drop(first);
    assert!(observed.upgrade().is_none());
    rejected(
        late.retain("late", Arc::new(3)),
        "terminal receipt owner unavailable",
    );
    rejected(
        second.reserve("op"),
        "terminal receipt operation already reserved",
    );
    Ok(())
}

#[test]
fn keys_are_bounded_before_copying_and_match_exact_bytes() -> Outcome {
    let table = Table::<u8>::default();
    rejected(table.reserve(""), "invalid terminal receipt operation ID");
    rejected(
        table.reserve(&"a".repeat(MAX_ADMISSION_IDENTIFIER_BYTES + 1)),
        "invalid terminal receipt operation ID",
    );
    let id = "a".repeat(MAX_ADMISSION_IDENTIFIER_BYTES);
    let owner = table.reserve(&id)?;
    rejected(
        owner.retain(&id.to_uppercase(), Arc::new(7)),
        "terminal receipt operation mismatch",
    );
    owner.retain(&id, Arc::new(7))?;
    assert_eq!(*table.get(&id)?, 7);
    Ok(())
}

#[test]
fn rejected_payloads_drop_outside_the_table_lock() -> Outcome {
    struct Probe(Weak<Mutex<Entries<Probe>>>);
    impl Drop for Probe {
        fn drop(&mut self) {
            if let Some(entries) = self.0.upgrade() {
                assert!(entries.try_lock().is_ok());
            }
        }
    }

    let table = Table::<Probe>::default();
    let owner = table.reserve("op")?;
    let payload = || Arc::new(Probe(Arc::downgrade(&table.0)));
    owner.retain("op", payload())?;
    rejected(
        owner.retain("op", payload()),
        "terminal receipt slot is stale or already filled",
    );
    table.acknowledge("op", &table.get("op")?)?;
    Ok(())
}
