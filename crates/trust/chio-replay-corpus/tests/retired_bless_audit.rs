use chio_core::crypto::{ensure_schema_role, AuthorityRole};

#[test]
fn retired_bless_audit_schema_is_refused() {
    for role in AuthorityRole::ALL {
        assert!(
            ensure_schema_role("chio.tee-bless-audit.v1", role).is_err(),
            "{role:?} may not sign the retired bless audit"
        );
    }
}
