use super::*;

// A pre-existing store can classify reservations and expose cancellation by
// ID without supporting the atomic exact-set operation.
struct LegacyStore;

impl ApprovalStore for LegacyStore {
    fn authority_profile(&self) -> ApprovalStoreProfile {
        ApprovalStoreProfile::SingleNodeDurable
    }

    fn supports_classified_approval_reservations(&self) -> bool {
        true
    }

    fn get_approval_reservation(
        &self,
        _: &str,
    ) -> Result<Option<ApprovalReservation>, ApprovalStoreError> {
        panic!("default exact cancellation attempted read-before-write")
    }

    fn cancel_approval_reservation(
        &self,
        _: &str,
    ) -> Result<ApprovalReservation, ApprovalStoreError> {
        panic!("default exact cancellation fell back to operation ID alone")
    }

    fn store_pending(&self, _: &ApprovalRequest) -> Result<(), ApprovalStoreError> {
        unreachable!()
    }
    fn get_pending(&self, _: &str) -> Result<Option<ApprovalRequest>, ApprovalStoreError> {
        unreachable!()
    }
    fn list_pending(&self, _: &ApprovalFilter) -> Result<Vec<ApprovalRequest>, ApprovalStoreError> {
        unreachable!()
    }
    fn resolve(&self, _: &str, _: &ApprovalDecision) -> Result<(), ApprovalStoreError> {
        unreachable!()
    }
    fn count_approved(&self, _: &str, _: &str) -> Result<u64, ApprovalStoreError> {
        unreachable!()
    }
    fn is_consumed(&self, _: &str, _: &str) -> Result<bool, ApprovalStoreError> {
        unreachable!()
    }
    fn get_resolution(&self, _: &str) -> Result<Option<ResolvedApproval>, ApprovalStoreError> {
        unreachable!()
    }
}

#[test]
fn unclassified_store_refuses_exact_cancellation_by_default() {
    let memory = InMemoryApprovalStore::new();
    let set = ApprovalSetReservationInput::new(
        "1".repeat(64),
        vec![ApprovalReservationMember::new("token".into(), "2".repeat(64)).unwrap()],
        123,
    )
    .unwrap();
    for store in [&memory as &dyn ApprovalStore, &LegacyStore] {
        assert!(!store.supports_classified_approval_cancellation());
        assert!(matches!(
            store.cancel_exact_approval_reservation(&"3".repeat(64), &set),
            Err(ApprovalStoreError::Backend(_))
        ));
    }
}
