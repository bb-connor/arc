//! Managed issuer verdicts. The kernel's portable path trusts only its own
//! Capability slot, so the managed lifecycle is checked here at the store
//! boundary that a managed profile consults before activation.
use super::*;

struct Fixture {
    _root: tempfile::TempDir,
    clock: Arc<AuthorityClock>,
    host: TestAuthorityHost,
    source: SqliteCapabilityAuthority,
    issuer: PublicKey,
}

const ISSUED_AT: u64 = 100;

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let root = private_root()?;
        let clock = clock();
        let host = TestAuthorityHost::new(51, ISSUED_AT)?;
        let source = super::issuer(&host, &root.path().join("issuer.db"), clock.clone())?;
        source.initialize_replication(&host.enrollment().anchor().stream_id)?;
        let issuer = source.status()?.public_key;
        clock.0.store(101, Ordering::SeqCst);
        let rotated =
            source.rotate_with_verification_deadline(110, host.successor_with_deadline(110)?)?;
        host.activate_successor(&rotated)?;
        clock.0.store(105, Ordering::SeqCst);
        source.check_issuer_lifecycle(&issuer, ISSUED_AT, 105)?;
        Ok(Self {
            _root: root,
            clock,
            host,
            source,
            issuer,
        })
    }

    fn assert_denied(&self, issued_at: u64, now: u64) {
        assert!(matches!(
            self.source
                .check_issuer_lifecycle(&self.issuer, issued_at, now),
            Err(KernelError::UntrustedIssuer)
        ));
    }
}

#[test]
fn kg2_portable_denies_post_rotation_issuance_during_verification_grace() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.assert_denied(102, 105);
    Ok(())
}

#[test]
fn kg2_portable_static_pin_cannot_override_retirement_or_revocation() -> TestResult {
    let fixture = Fixture::new()?;
    retire(&fixture.host, &fixture.source, &fixture.issuer)?;
    fixture.assert_denied(ISSUED_AT, 105);
    revoke(&fixture.host, &fixture.source, &fixture.issuer)?;
    fixture.assert_denied(ISSUED_AT, 105);
    Ok(())
}

#[test]
fn kg2_portable_static_pin_cannot_extend_exact_verification_deadline() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.clock.0.store(110, Ordering::SeqCst);
    fixture.assert_denied(ISSUED_AT, 110);
    Ok(())
}

#[test]
fn kg2_portable_denies_when_managed_authority_clock_fails() -> TestResult {
    let fixture = Fixture::new()?;
    fixture.clock.0.store(u64::MAX, Ordering::SeqCst);
    assert!(matches!(
        fixture
            .source
            .check_issuer_lifecycle(&fixture.issuer, ISSUED_AT, 105),
        Err(KernelError::CapabilityIssuanceFailed(_))
    ));
    Ok(())
}
