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

#[test]
fn retained_snapshot_is_sorted_and_contains_only_filled_slots() -> Outcome {
    let table = Table::<u8>::default();
    let last = table.reserve("z")?;
    let empty = table.reserve("m")?;
    let first = table.reserve("a")?;
    assert!(table.retained()?.is_empty());
    let a = Arc::new(1);
    let z = Arc::new(2);
    last.retain("z", Arc::clone(&z))?;
    first.retain("a", Arc::clone(&a))?;

    let snapshot = table.retained()?;
    let [(a_id, a_original), (z_id, z_original)] = snapshot.as_slice() else {
        panic!("expected only the two retained originals");
    };
    assert!(Arc::ptr_eq(a_id, &first.id));
    assert!(Arc::ptr_eq(z_id, &last.id));
    assert!(Arc::ptr_eq(a_original, &a));
    assert!(Arc::ptr_eq(z_original, &z));
    assert!(table.still_retained(a_id, &a)?);
    assert!(!table.still_retained(z_id, &a)?);
    assert!(!table.still_retained("m", &a)?);
    empty.retain("m", Arc::new(3))?;
    assert_eq!(snapshot.len(), 2);
    assert_eq!(table.retained()?.len(), 3);
    Ok(())
}

#[test]
fn concurrent_ack_and_replacement_invalidate_the_snapshotted_original() -> Outcome {
    let table = Table::<u8>::default();
    table.reserve("op")?.retain("op", Arc::new(7))?;
    let snapshot = table.retained()?;
    let [(operation_id, original)] = snapshot.as_slice() else {
        panic!("expected a single retained receipt");
    };
    assert!(table.0.try_lock().is_ok());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert!(table.acknowledge(operation_id, original).is_ok());
        });
    });
    assert!(!table.still_retained(operation_id, original)?);
    assert!(table.retained()?.is_empty());

    let replacement = table.reserve(operation_id)?;
    assert!(!table.still_retained(operation_id, original)?);
    let next = Arc::new(**original);
    replacement.retain(operation_id, Arc::clone(&next))?;
    assert!(!table.still_retained(operation_id, original)?);
    rejected(
        table.acknowledge(operation_id, original),
        "terminal receipt original mismatch",
    );
    assert!(table.still_retained(operation_id, &next)?);
    Ok(())
}

#[test]
fn retained_snapshot_at_capacity_preserves_every_owner_without_evicting() -> Outcome {
    let table = Table::<usize>::default();
    let limit = MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION;
    for i in (0..limit).rev() {
        let id = i.to_string();
        table.reserve(&id)?.retain(&id, Arc::new(i))?;
    }
    let snapshot = table.retained()?;
    assert_eq!(snapshot.len(), limit);
    assert!(snapshot.windows(2).all(|pair| pair[0].0 < pair[1].0));
    for (id, original) in &snapshot {
        assert!(table.still_retained(id, original)?);
        assert_eq!(id.as_ref(), original.to_string());
    }
    rejected(
        table.reserve("overflow"),
        "pending terminal receipt capacity exhausted",
    );
    Ok(())
}

#[test]
fn poisoned_table_is_not_an_empty_snapshot_or_an_absent_original() -> Outcome {
    let table = Table::<u8>::default();
    let original = Arc::new(7);
    table.reserve("op")?.retain("op", Arc::clone(&original))?;
    let _ = std::panic::catch_unwind(|| {
        let Ok(_held) = table.0.lock() else { return };
        panic!("poison the pending terminal receipt lock");
    });
    assert!(table.0.is_poisoned());
    rejected(
        table.confirm("op", &original, ()),
        "pending terminal receipt lock poisoned",
    );
    rejected(
        table.confirmed("op"),
        "pending terminal receipt lock poisoned",
    );
    rejected(table.retained(), "pending terminal receipt lock poisoned");
    rejected(
        table.still_retained("op", &original),
        "pending terminal receipt lock poisoned",
    );
    Ok(())
}

#[test]
fn only_the_exact_pending_original_can_confirm_a_read_only_proof() -> Outcome {
    let table = Table::<u8, u16>::default();
    let slot = table.reserve("op")?;
    let original = Arc::new(3);
    assert!(table.confirmed("op")?.is_none());
    rejected(
        table.confirm("op", &original, 10),
        "terminal receipt original mismatch",
    );
    slot.retain("op", Arc::clone(&original))?;
    rejected(
        table.confirm("other", &original, 11),
        "terminal receipt original mismatch",
    );
    rejected(
        table.confirm("op", &Arc::new(3), 12),
        "terminal receipt original mismatch",
    );
    assert!(table.confirmed("op")?.is_none());
    assert!(table.still_retained("op", &original)?);

    let weak = Arc::downgrade(&original);
    table.confirm("op", &original, 13)?;
    rejected(
        table.confirm("op", &original, 14),
        "terminal receipt original mismatch",
    );
    rejected(
        slot.retain("op", Arc::clone(&original)),
        "terminal receipt slot is stale or already filled",
    );
    drop(original);
    assert!(weak.upgrade().is_none());
    assert!(table.retained()?.is_empty());
    rejected(table.get("op"), "terminal receipt original unavailable");
    rejected(
        table.reserve("op"),
        "terminal receipt operation already reserved",
    );
    assert_eq!(table.confirmed("op")?.as_deref(), Some(&13));
    assert!(table.confirmed("other")?.is_none());
    Ok(())
}

#[test]
fn confirmations_have_an_independent_fifo_limit_and_reads_do_not_extend_it() -> Outcome {
    let table = Table::<usize, usize>::default();
    let limit = MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION;
    let oldest = Arc::new(0);
    let old_owner = table.reserve("oldest")?;
    old_owner.retain("oldest", Arc::clone(&oldest))?;
    table.confirm("oldest", &oldest, 0)?;
    for i in 1..limit {
        let id = i.to_string();
        let original = Arc::new(i);
        table.reserve(&id)?.retain(&id, Arc::clone(&original))?;
        table.confirm(&id, &original, i)?;
    }
    let mut live = Vec::new();
    for i in 0..limit {
        let id = format!("pending-{i}");
        live.push(table.reserve(&id)?);
    }
    rejected(
        table.reserve("overflow"),
        "pending terminal receipt capacity exhausted",
    );
    assert_eq!(table.confirmed("oldest")?.as_deref(), Some(&0));
    let slot = live
        .pop()
        .ok_or_else(|| KernelError::Internal("missing live slot".into()))?;
    let fresh = Arc::new(limit);
    slot.retain(&slot.id, Arc::clone(&fresh))?;
    table.confirm(&slot.id, &fresh, limit)?;
    assert!(table.confirmed("oldest")?.is_none());
    assert_eq!(table.confirmed("1")?.as_deref(), Some(&1));
    assert_eq!(table.confirmed(&slot.id)?.as_deref(), Some(&limit));

    let current = table.reserve("oldest")?;
    drop(old_owner);
    let replacement = Arc::new(0);
    current.retain("oldest", Arc::clone(&replacement))?;
    rejected(
        table.confirm("oldest", &oldest, 15),
        "terminal receipt original mismatch",
    );
    assert!(table.still_retained("oldest", &replacement)?);
    assert_eq!(table.confirmed("1")?.as_deref(), Some(&1));
    let snapshot = table.retained()?;
    let [(id, retained)] = snapshot.as_slice() else {
        panic!("expected only the replacement among reserved slots and confirmations");
    };
    assert_eq!(id.as_ref(), "oldest");
    assert!(Arc::ptr_eq(retained, &replacement));
    table.confirm("oldest", &replacement, 16)?;
    assert_eq!(table.confirmed("oldest")?.as_deref(), Some(&16));
    assert!(table.confirmed("1")?.is_none());
    Ok(())
}

#[test]
fn competing_confirmations_publish_one_immutable_proof() -> Outcome {
    let table = Table::<u8, u8>::default();
    let original = Arc::new(1);
    table.reserve("op")?.retain("op", Arc::clone(&original))?;
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            barrier.wait();
            table.confirm("op", &original, 1)
        });
        barrier.wait();
        let local = table.confirm("op", &original, 2);
        let Ok(remote) = worker.join() else {
            panic!("confirmation worker panicked")
        };
        let (winner, loser) = match (local, remote) {
            (Ok(()), other) => (2, other),
            (other, Ok(())) => (1, other),
            _ => panic!("both confirmations failed"),
        };
        rejected(loser, "terminal receipt original mismatch");
        assert_eq!(table.confirmed("op")?.as_deref(), Some(&winner));
        rejected(
            table.reserve("op"),
            "terminal receipt operation already reserved",
        );
        Ok(())
    })
}

#[test]
fn rejected_and_evicted_proofs_drop_after_unlocking() -> Outcome {
    struct Probe(Weak<Mutex<Entries<u8, Probe>>>);
    impl Drop for Probe {
        fn drop(&mut self) {
            if let Some(entries) = self.0.upgrade() {
                assert!(entries.try_lock().is_ok());
            }
        }
    }

    let table = Table::<u8, Probe>::default();
    let proof = || Probe(Arc::downgrade(&table.0));
    let original = Arc::new(1);
    rejected(
        table.confirm("missing", &original, proof()),
        "terminal receipt original mismatch",
    );
    for i in 0..=MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION {
        let id = i.to_string();
        table.reserve(&id)?.retain(&id, Arc::clone(&original))?;
        table.confirm(&id, &original, proof())?;
    }
    assert!(table.confirmed("0")?.is_none());
    Ok(())
}

#[test]
fn identical_delivery_converges_without_a_second_transition() -> Outcome {
    let table = Table::<u8, u8>::default();
    let owner = table.reserve("op")?;
    let original = Arc::new(7);
    rejected(table.observe("op"), "terminal receipt original unavailable");
    owner.retain("op", Arc::clone(&original))?;
    assert!(
        matches!(table.observe("op")?, Observation::Retained(value) if Arc::ptr_eq(&value, &original))
    );
    assert!(table.confirm_once("op", &original, 10, u8::eq)?);
    let prior = table
        .confirmed("op")?
        .ok_or_else(|| KernelError::Internal("missing proof".into()))?;
    assert!(!table.confirm_once("op", &original, 10, |old, new| {
        assert!(table.0.try_lock().is_ok());
        old == new
    })?);

    rejected(
        table.confirm_once("op", &original, 11, u8::eq),
        "terminal receipt original mismatch",
    );
    assert!(
        matches!(table.observe("op")?,Observation::Confirmed(proof) if Arc::ptr_eq(&prior,&proof))
    );
    assert_eq!(lock(&table.0)?.order.len(), 1);
    Ok(())
}

#[test]
fn simultaneous_exact_confirmers_count_one_transition() -> Outcome {
    let table = Table::<u8, u8>::default();
    let owner = table.reserve("op")?;
    let original = Arc::new(1);
    owner.retain("op", Arc::clone(&original))?;
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|scope| -> Outcome {
        let second = scope.spawn(|| {
            gate.wait();
            table.confirm_once("op", &original, 9, u8::eq)
        });
        gate.wait();
        let first = table.confirm_once("op", &original, 9, u8::eq)?;
        let Ok(other) = second.join() else {
            panic!("confirmation worker panicked")
        };
        assert_ne!(first, other?);
        Ok(())
    })?;
    assert_eq!(table.confirmed("op")?.as_deref(), Some(&9));
    Ok(())
}
