use super::*;

fn namespace_digest(
    kernel: &ChioKernel,
    snapshot: &crate::kernel::authorities::KernelAuthoritySnapshot,
    tenant: Option<&str>,
) -> Result<String, KernelError> {
    Ok(kernel
        .authenticated_receipt_namespace(snapshot, tenant)?
        .digest()
        .as_str()
        .to_owned())
}

#[test]
fn identical_request_ids_do_not_merge_authenticated_namespaces() {
    let kernel = make_kernel(make_config());
    let snapshot = kernel.authority_snapshot();
    let local = kernel
        .local_system_receipt_namespace(&snapshot)
        .unwrap()
        .digest()
        .as_str()
        .to_owned();
    let tenant_a = {
        let _scope =
            kernel.scope_receipt_tenant_id_for_request("shared-id", Some("tenant-a".into()));
        namespace_digest(
            &kernel,
            &snapshot,
            kernel
                .receipt_tenant_id_for_request(Some("shared-id"))
                .as_deref(),
        )
        .unwrap()
    };
    let tenant_b = {
        let _scope =
            kernel.scope_receipt_tenant_id_for_request("shared-id", Some("tenant-b".into()));
        namespace_digest(
            &kernel,
            &snapshot,
            kernel
                .receipt_tenant_id_for_request(Some("shared-id"))
                .as_deref(),
        )
        .unwrap()
    };
    assert!(kernel
        .receipt_tenant_id_for_request(Some("shared-id"))
        .is_none());
    assert_ne!(tenant_a, tenant_b);
    assert_ne!(local, tenant_a);
    assert_ne!(local, tenant_b);
    assert_eq!(
        kernel
            .local_system_receipt_namespace(&snapshot)
            .unwrap()
            .digest()
            .as_str(),
        local
    );
}

#[test]
fn namespace_is_stable_across_requests_for_the_same_authority() {
    let config = make_config();
    let mut second_config = make_config();
    second_config.authorities = config.authorities.clone();
    let first = make_kernel(config);
    let second = make_kernel(second_config);
    let first_snapshot = first.authority_snapshot();
    let second_snapshot = second.authority_snapshot();
    let _first_scope =
        first.scope_receipt_tenant_id_for_request("first-request", Some("tenant-a".into()));
    let _second_scope =
        second.scope_receipt_tenant_id_for_request("second-request", Some("tenant-a".into()));
    assert_eq!(
        first
            .local_system_receipt_namespace(&first_snapshot)
            .unwrap(),
        second
            .local_system_receipt_namespace(&second_snapshot)
            .unwrap()
    );
    assert_eq!(
        namespace_digest(
            &first,
            &first_snapshot,
            first
                .receipt_tenant_id_for_request(Some("first-request"))
                .as_deref()
        )
        .unwrap(),
        namespace_digest(
            &second,
            &second_snapshot,
            second
                .receipt_tenant_id_for_request(Some("second-request"))
                .as_deref()
        )
        .unwrap()
    );
}

#[test]
fn missing_or_reserved_tenant_never_selects_local_system() {
    let kernel = make_kernel(make_config());
    let snapshot = kernel.authority_snapshot();
    let missing = kernel.receipt_tenant_id_for_request(Some("unknown-request"));
    assert!(matches!(
        namespace_digest(&kernel, &snapshot, missing.as_deref()),
        Err(KernelError::DurableAdmission(reason)) if reason == "authenticated receipt tenant is missing"
    ));
    for tenant in [
        "",
        " padded",
        crate::admission_operation::LOCAL_SYSTEM_TENANT_ID,
    ] {
        assert!(kernel
            .authenticated_receipt_namespace(&snapshot, Some(tenant))
            .is_err());
    }
    assert!(kernel.local_system_receipt_namespace(&snapshot).is_ok());
}
