//! Local work contracts under one resource owner's authority.
//!
//! Trusted configuration supplies the root. Contract checks enforce budget,
//! reader and effect bounds without authenticating observers. A valid slot or
//! accepted output grants no right to dispatch work. The kernel still owns
//! capability validation, cost accounting and replay protection.
//!
//! The former permit readers and dispatch entry points are absent.
//!
//! ```compile_fail,E0432
//! use chio_workflow::delegation::verify_dispatch_permit;
//! ```
//!
//! ```compile_fail,E0432
//! use chio_workflow::delegation::transition::verify_historical_permit;
//! ```
//!
//! ```compile_fail,E0432
//! use chio_workflow::delegation::transition::claim;
//! ```
//!
//! ```compile_fail,E0432
//! use chio_workflow::delegation::transition::seal;
//! ```

pub mod transition;
mod types;

pub use types::*;

#[derive(Debug, thiserror::Error)]
pub enum DelegationError {
    #[error("invalid work contract: {0}")]
    Invalid(String),
    #[error("holder is not an authorized reader")]
    Authority,
    #[error("work exceeds allocation bounds")]
    Bounds,
    #[error("allocation identity conflicts with durable state")]
    Conflict,
    #[error("work allocation expired")]
    Expired,
    #[error("result does not meet the agreed acceptance predicate")]
    Rejected,
}

pub type Result<T> = std::result::Result<T, DelegationError>;

#[cfg(test)]
mod tests {
    use super::transition::{
        allocation_digest, create_root, RootOutcome, SlotState, MAX_CHILDREN_PER_SLOT,
        MAX_SLOTS_PER_ROOT,
    };
    use super::*;
    use chio_core::crypto::{
        ensure_schema_role, registered_wrapper_schema_role, AuthorityRole, KeyId,
    };
    use serde_json::json;

    fn slot() -> WorkSlot {
        let holder = KeyId::from_bytes([0xab; 32]);
        WorkSlot {
            id: "root".into(),
            holder,
            contract: WorkContract {
                effects: [Effect {
                    server: "catalog".into(),
                    tool: "lookup".into(),
                }]
                .into(),
                readers: [holder.to_hex(), "Observer:reports/team_2".into()].into(),
                max_units: 100,
                currency: "USD".into(),
                expires_at: 500,
                depth: 2,
                acceptance: Acceptance {
                    clauses: vec![
                        Clause::Equals {
                            pointer: "/verified".into(),
                            value: json!(true),
                        },
                        Clause::IntegerRange {
                            pointer: "/score".into(),
                            min: 7,
                            max: 10,
                        },
                    ],
                },
            },
        }
    }

    fn root() -> SlotState {
        match create_root(slot(), None).unwrap() {
            RootOutcome::Insert(state) => *state,
            RootOutcome::Existing => unreachable!("no prior root"),
        }
    }

    fn child() -> WorkSlot {
        let mut child = slot();
        child.id = "child".into();
        child.contract.readers.remove("Observer:reports/team_2");
        child.contract.max_units = 40;
        child.contract.depth = 1;
        child.contract.expires_at = 400;
        child
    }

    #[test]
    fn retired_work_schemas_are_refused_for_every_role() {
        for id in [
            "chio.work-subdivision.v1",
            "chio.work-offer.v1",
            "chio.work-selection.v1",
            "chio.work-dispatch-permit.v1",
        ] {
            assert_eq!(registered_wrapper_schema_role(id), None);
            for role in AuthorityRole::ALL {
                assert!(
                    matches!(
                        ensure_schema_role(id, role),
                        Err(chio_core::Error::RoleRefusedSchema { role: refused }) if refused == role
                    ),
                    "{role} should refuse {id}"
                );
            }
        }
    }

    #[test]
    fn slot_requires_a_canonical_holder_among_its_readers() {
        let mut work = slot();
        work.validate().unwrap();
        let key = work.holder.to_hex();
        let mut wire = serde_json::to_value(&work).unwrap();
        assert_eq!(wire.get("holder"), Some(&json!(key)));
        assert_eq!(
            serde_json::from_value::<WorkSlot>(wire.clone()).unwrap(),
            work
        );
        *wire.get_mut("holder").unwrap() = json!(key.to_uppercase());
        assert!(serde_json::from_value::<WorkSlot>(wire).is_err());
        for alias in [key.to_uppercase(), format!("0x{key}"), format!("0X{key}")] {
            work.contract.readers.insert(alias.clone());
            assert!(matches!(work.validate(), Err(DelegationError::Invalid(_))));
            work.contract.readers.remove(&alias);
        }
        work.contract.readers.remove(&key);
        assert!(matches!(
            create_root(work, None),
            Err(DelegationError::Authority)
        ));
    }

    #[test]
    fn slot_rejects_extra_dispatch_and_selection_fields() {
        for name in ["selection", "permit", "dispatched", "signature"] {
            let mut wire = serde_json::to_value(slot()).unwrap();
            wire.as_object_mut()
                .unwrap()
                .insert(name.to_string(), json!(null));
            assert!(serde_json::from_value::<WorkSlot>(wire).is_err());
        }
    }

    #[test]
    fn local_contract_enforces_reader_effect_and_unit_limits() {
        let mut work = slot();
        work.contract
            .readers
            .extend((2..256).map(|n| format!("observer:{n}")));
        work.contract.effects.extend((1..64).map(|n| Effect {
            server: "catalog".into(),
            tool: format!("lookup-{n}"),
        }));
        work.contract.max_units = MAX_UNITS;
        work.validate().unwrap();
        work.contract.max_units += 1;
        assert!(work.validate().is_err());
        work.contract.max_units = MAX_UNITS;
        work.contract.readers.insert("overflow".into());
        assert!(work.validate().is_err());
        work.contract.readers.remove("overflow");
        work.contract.effects.insert(Effect {
            server: "other".into(),
            tool: "lookup".into(),
        });
        assert!(work.validate().is_err());
    }

    #[test]
    fn child_bounds_reject_wider_readers_effects_and_grant_limits() {
        let parent = root();
        let check = |work: WorkSlot| {
            work.validate().unwrap();
            assert!(matches!(
                parent.validate_child_bounds(&work, 0, 1, 1),
                Err(DelegationError::Bounds)
            ));
        };
        let mut work = child();
        work.contract
            .readers
            .insert("Observer:reports/team_3".into());
        check(work);
        let mut work = child();
        work.contract.effects.insert(Effect {
            server: "catalog".into(),
            tool: "write".into(),
        });
        check(work);
        let mut work = child();
        work.contract.max_units = 101;
        check(work);
        let mut work = child();
        work.contract.currency = "EUR".into();
        check(work);
        let mut work = child();
        work.contract.expires_at = 501;
        check(work);
        let mut work = child();
        work.contract.depth = 2;
        check(work);
    }

    #[test]
    fn child_bounds_check_cumulative_budget_expiry_and_capacity_without_mutation() {
        let mut parent = root();
        parent.allocated = 60;
        let original = parent.clone();
        parent
            .validate_child_bounds(
                &child(),
                MAX_CHILDREN_PER_SLOT - 1,
                MAX_SLOTS_PER_ROOT - 1,
                399,
            )
            .unwrap();
        assert!(matches!(
            parent.validate_child_bounds(&child(), 0, 1, 400),
            Err(DelegationError::Expired)
        ));
        assert!(matches!(
            parent.validate_child_bounds(
                &child(),
                MAX_CHILDREN_PER_SLOT,
                MAX_SLOTS_PER_ROOT - 1,
                1
            ),
            Err(DelegationError::Bounds)
        ));
        assert!(matches!(
            parent.validate_child_bounds(&child(), 0, MAX_SLOTS_PER_ROOT, 1),
            Err(DelegationError::Bounds)
        ));
        assert_eq!(parent, original);
        parent.allocated += 1;
        assert!(matches!(
            parent.validate_child_bounds(&child(), 1, 2, 1),
            Err(DelegationError::Bounds)
        ));
    }

    #[test]
    fn root_replay_and_digest_require_valid_consistent_state() {
        let mut state = root();
        let namespace = "ab".repeat(32);
        let digest = allocation_digest(&namespace, &state, &state).unwrap();
        assert_eq!(
            digest,
            binding_digest(&(
                "chio.work-allocation.v1",
                &namespace,
                &state.slot,
                &state.slot
            ))
            .unwrap()
        );
        assert_ne!(
            digest,
            allocation_digest(&"cd".repeat(32), &state, &state).unwrap()
        );
        state.allocated = 100;
        assert!(matches!(
            create_root(slot(), Some(&state)),
            Ok(RootOutcome::Existing)
        ));
        assert_eq!(
            digest,
            allocation_digest(&namespace, &state, &state).unwrap()
        );
        let mut different = root();
        different.slot.contract.max_units = 200;
        assert!(matches!(
            create_root(different.slot.clone(), Some(&state)),
            Err(DelegationError::Conflict)
        ));
        assert!(allocation_digest(&namespace, &state, &different).is_err());
        state.allocated = 101;
        assert!(create_root(slot(), Some(&state)).is_err());
        assert!(allocation_digest(&namespace, &state, &state).is_err());
    }

    #[test]
    fn local_acceptance_requires_every_predicate() {
        let mut acceptance = slot().contract.acceptance;
        acceptance
            .check(&json!({"verified": true, "score": 7}))
            .unwrap();
        acceptance
            .check(&json!({"verified": true, "score": 10}))
            .unwrap();
        for result in [
            json!({"score": 7}),
            json!({"verified": false, "score": 7}),
            json!({"verified": true, "score": 11}),
            json!({"verified": true, "score": "7"}),
        ] {
            assert!(matches!(
                acceptance.check(&result),
                Err(DelegationError::Rejected)
            ));
        }
        acceptance.clauses.push(Clause::Equals {
            pointer: "/invalid~2".into(),
            value: json!(true),
        });
        assert!(acceptance.validate().is_err());
    }
}
