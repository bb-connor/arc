use super::*;
use chio_core_types::capability::caveat::{
    CapabilitySecurityBinding, CAPABILITY_SECURITY_BINDING_SCHEMA,
};

type Change = (&'static str, fn(&mut CapabilitySecurityBinding));

const INVOCATION_CHANGES: [Change; 3] = [
    ("tenant", |b| b.tenant_id = "tenant-b".into()),
    ("principal", |b| {
        b.principal_id = Keypair::from_seed(&[40; 32]).public_key().id().to_hex()
    }),
    ("server", |b| b.server_id = "server-b".into()),
];

fn context(f: &Fixture) -> CapabilitySecurityBinding {
    CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: TENANT.into(),
        lineage_id: "lineage-a".into(),
        session_id: "session-a".into(),
        principal_id: f.subject.to_hex(),
        isolation_epoch_id: "epoch-a".into(),
        context_generation: 1,
        workload_id: "workload-a".into(),
        server_id: SERVER.into(),
        workload_signer_public_key: Keypair::from_seed(&[41; 32]).public_key().to_text(),
    }
}

fn verified_bound(
    f: &Fixture,
    signed: &CapabilitySecurityBinding,
) -> TestResult<VerifiedCapability> {
    let token = CapabilityToken::sign_with_security_binding(
        f.token_body(),
        signed.clone(),
        &capability_signer(&f.issuer),
    )?;
    assert_eq!(token.security_binding()?.as_ref(), Some(signed));
    f.verify(&token)
}

fn refused(
    f: &Fixture,
    verified: VerifiedCapability,
    projected: Option<CapabilitySecurityBinding>,
    case: &str,
) -> TestResult {
    let mut binding = f.binding(verified)?;
    binding.security_binding = projected;
    let before = f.calls();
    assert!(
        matches!(
            f.sign(binding, f.body()?),
            Err(ReceiptSigningError::AdmissionMismatch)
        ),
        "{case}"
    );
    assert_eq!(f.calls(), before, "{case}");
    Ok(())
}

#[test]
fn native_dispatch_compares_verified_bodies_including_signed_caveats() -> TestResult {
    let f = Fixture::new()?;
    let original = context(&f);
    let first = verified_bound(&f, &original)?;
    let second = verified_bound(&f, &original)?;
    assert!(first.same_verified_body(&second));
    let mut changed = original;
    changed.context_generation += 1;
    let other = verified_bound(&f, &changed)?;
    assert_eq!(first.id(), other.id());
    assert_eq!(first.subject(), other.subject());
    assert_eq!(first.issuer(), other.issuer());
    assert!(!first.same_verified_body(&other));
    assert!(!first.same_verified_body(&f.verified()?));
    Ok(())
}

#[test]
fn native_receipt_requires_the_complete_signed_security_binding() -> TestResult {
    let f = Fixture::new()?;
    let signed = context(&f);
    let verified = verified_bound(&f, &signed)?;
    let mut binding = f.binding(verified.clone())?;
    binding.security_binding = Some(signed.clone());
    let receipt = f
        .sign(binding, f.body()?)
        .map_err(|err| format!("exact security binding refused: {err:?}"))?;
    assert_eq!(f.calls(), 1);
    assert_eq!(receipt.subject, Some(f.subject));
    assert!(receipt.verify_signature(&f.receipt_key)?);

    refused(&f, verified.clone(), None, "omitted binding")?;
    refused(&f, f.verified()?, Some(signed.clone()), "invented binding")?;

    // Keep each replacement well formed so validation alone cannot catch it.
    let substitutions: [Change; 6] = [
        ("lineage", |b| b.lineage_id = "lineage-b".into()),
        ("session", |b| b.session_id = "session-b".into()),
        ("epoch", |b| b.isolation_epoch_id = "epoch-b".into()),
        ("generation", |b| b.context_generation += 1),
        ("workload", |b| b.workload_id = "workload-b".into()),
        ("workload signer", |b| {
            b.workload_signer_public_key = Keypair::from_seed(&[42; 32]).public_key().to_text()
        }),
    ];
    for (case, change) in substitutions.into_iter().chain(INVOCATION_CHANGES) {
        let mut projected = signed.clone();
        change(&mut projected);
        projected.validate()?;
        refused(&f, verified.clone(), Some(projected), case)?;
    }
    Ok(())
}

#[test]
fn matching_signed_context_must_also_match_the_native_invocation() -> TestResult {
    let f = Fixture::new()?;
    let original = context(&f);
    for (case, change) in INVOCATION_CHANGES {
        let mut changed = original.clone();
        change(&mut changed);
        // The host projection agrees with the freshly authenticated caveat.
        // The invocation's tenant, subject and server remain unchanged.
        let verified = verified_bound(&f, &changed)?;
        refused(&f, verified, Some(changed), case)?;
    }
    Ok(())
}
