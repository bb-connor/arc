use super::*;
use chio_core_types::crypto::{DisjointRoleKeys, Keypair};
use chio_kernel::receipt_store::ReceiptTrustController;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample(pin: &PublicKey) -> Identity {
    (
        pin.clone(),
        zeroize::Zeroizing::new(pin.to_text().into_bytes()),
    )
}

fn pin(byte: u8) -> PublicKey {
    Keypair::from_seed(&[byte; 32]).public_key()
}

fn trusted(keys: &[PublicKey]) -> Result<TrustedKernelKeys, Box<dyn std::error::Error>> {
    let roles = DisjointRoleKeys::from_pins(
        keys.iter()
            .cloned()
            .map(|key| (AuthorityRole::Receipt, key)),
    )?;
    Ok(TrustedKernelKeys::new(keys.iter().cloned(), &roles)?)
}

#[test]
fn initialization_admits_only_the_custody_pair_and_optional_lock() {
    for names in [vec![SEED, BINDING], vec![BINDING, LOCK, SEED]] {
        assert!(check_initial(names.into_iter().map(OsString::from).map(Ok)).is_ok());
    }
    for names in [
        vec![],
        vec![LOCK],
        vec![SEED],
        vec![BINDING],
        vec![SEED, SEED, BINDING],
        vec![SEED, BINDING, LOCK, LOCK],
        vec![SEED, BINDING, "authority.db"],
        vec![SEED, BINDING, "host.json"],
        vec![SEED, BINDING, ".old"],
    ] {
        assert!(check_initial(names.into_iter().map(OsString::from).map(Ok)).is_err());
    }
    let interrupted = [
        Ok(SEED.into()),
        Ok(BINDING.into()),
        Err(std::io::Error::other("read failed")),
    ];
    assert!(check_initial(interrupted.into_iter()).is_err());
}

#[test]
fn host_custody_never_enrolls_itself() -> TestResult {
    let a = pin(84);
    let b = pin(85);
    let keys = trusted(std::slice::from_ref(&a))?;
    let expected = a.to_text();
    let bytes = expected.as_bytes();
    check_pair(&keys, &a, bytes)?;
    assert!(check_pair(&keys, &b, b.to_text().as_bytes()).is_err());
    assert!(check_pair(&keys, &b, bytes).is_err());
    assert!(check_pair(&keys, &a, b.to_text().as_bytes()).is_err());
    assert!(check_pair(&keys, &a, format!("{expected}\n").as_bytes()).is_err());
    assert!(check_pair(&keys, &a, &bytes[1..]).is_err());
    Ok(())
}

#[test]
fn host_startup_refuses_replacement_even_when_both_keys_are_enrolled() -> TestResult {
    let a = pin(84);
    let b = pin(85);
    let keys = trusted(&[a.clone(), b.clone()])?;
    let (publisher, trust) = ReceiptTrustController::new(keys.clone());
    let enrollment = ReceiptEnrollment::select(&trust, || Ok(sample(&a)))?;
    enrollment.require_key(Some(a.id()))?;
    assert!(enrollment.require_key(None).is_err());
    assert!(enrollment.require_key(Some(b.id())).is_err());
    assert!(enrollment.recheck(|| Ok(sample(&b))).is_err());
    assert!(enrollment.recheck(|| Err(error("missing"))).is_err());
    publisher.replace(keys)?;
    assert!(enrollment.recheck(|| Ok(sample(&a))).is_err());
    assert!(enrollment.hold_publication().is_err());
    let fresh = ReceiptEnrollment::select(&trust, || Ok(sample(&a)))?;
    fresh.recheck(|| Ok(sample(&a)))?;
    drop(fresh.hold_publication()?);
    publisher.withdraw()?;
    assert!(fresh.hold_publication().is_err());
    assert!(ReceiptEnrollment::select(&trust, || Ok(sample(&a))).is_err());
    Ok(())
}

#[test]
fn host_startup_rechecks_publication_after_each_custody_read() -> TestResult {
    let a = pin(84);
    let keys = trusted(std::slice::from_ref(&a))?;
    let (publisher, trust) = ReceiptTrustController::new(keys.clone());
    let replace = || {
        publisher.replace(keys.clone()).map_err(error)?;
        Ok(sample(&a))
    };
    assert!(ReceiptEnrollment::select(&trust, replace).is_err());
    let fresh = ReceiptEnrollment::select(&trust, || Ok(sample(&a)))?;
    assert!(fresh.recheck(replace).is_err());
    Ok(())
}
