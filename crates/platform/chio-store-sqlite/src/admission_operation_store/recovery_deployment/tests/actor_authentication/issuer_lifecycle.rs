//! Managed issuer lifecycle for recovery operators. The kernel no longer
//! accepts a managed CapabilityAuthority, so these checks run at the store
//! boundary a managed profile consults before admitting an operator.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chio_kernel::authority::replication::AuthorityEnvelopeClockPolicy;
use chio_kernel::{CapabilityAuthority, KernelError};
use chio_security_types::clock::{Clock, ClockError, ClockReading, FixedClock};

use crate::authority::test_support::TestAuthorityHost;
use crate::SqliteCapabilityAuthority;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct IssuerClock(AtomicU64);

impl Clock for IssuerClock {
    fn read(&self) -> Result<ClockReading, ClockError> {
        let seconds = self.0.load(Ordering::SeqCst);
        if seconds == u64::MAX {
            return Err(ClockError::Unavailable);
        }
        FixedClock::new(seconds).read()
    }
}

struct Managed {
    _directory: tempfile::TempDir,
    clock: Arc<IssuerClock>,
    host: TestAuthorityHost,
    authority: SqliteCapabilityAuthority,
}

fn managed_authority() -> Result<Managed, Box<dyn std::error::Error>> {
    let directory = chio_test_support::private_tempdir()?;
    let clock = Arc::new(IssuerClock(AtomicU64::new(100)));
    let host = TestAuthorityHost::new(61, 100)?;
    let authority = SqliteCapabilityAuthority::provision(
        directory.path().join("capability-authority.db"),
        clock.clone(),
        AuthorityEnvelopeClockPolicy::default(),
        host.enrollment(),
        Some(host.signers()),
    )?;
    authority.initialize_replication(&host.enrollment().anchor().stream_id)?;
    Ok(Managed {
        _directory: directory,
        clock,
        host,
        authority,
    })
}

#[test]
fn managed_issuer_lifecycle_denies_retired_revoked_and_expired_operators() -> TestResult {
    for terminal in ["retired", "revoked", "verification-deadline"] {
        let managed = managed_authority()?;
        let (authority, host) = (&managed.authority, &managed.host);
        let old = authority.status()?.public_key;
        authority.check_issuer_lifecycle(&old, 100, 100)?;
        managed.clock.0.store(101, Ordering::SeqCst);
        let rotated =
            authority.rotate_with_verification_deadline(103, host.successor_with_deadline(103)?)?;
        host.activate_successor(&rotated)?;
        let now = match terminal {
            "retired" => {
                let status =
                    authority.retire_issuer(&old.id(), host.retirement_successor(&old.id())?)?;
                host.activate_successor(&status)?;
                101
            }
            "revoked" => {
                let status =
                    authority.revoke_issuer(&old.id(), host.revocation_successor(&old.id())?)?;
                host.activate_successor(&status)?;
                101
            }
            "verification-deadline" => {
                managed.clock.0.store(103, Ordering::SeqCst);
                103
            }
            _ => return Err("unknown issuer lifecycle control".into()),
        };
        assert!(
            matches!(
                authority.check_issuer_lifecycle(&old, 100, now),
                Err(KernelError::UntrustedIssuer)
            ),
            "{terminal}"
        );
        authority.check_issuer_lifecycle(&rotated.public_key, 101, now)?;
    }
    Ok(())
}

#[test]
fn issuer_backend_failure_remains_an_operational_refusal() -> TestResult {
    let managed = managed_authority()?;
    let issuer = managed.authority.status()?.public_key;
    managed.clock.0.store(u64::MAX, Ordering::SeqCst);
    let result = managed.authority.check_issuer_lifecycle(&issuer, 100, 100);
    assert!(
        matches!(&result, Err(KernelError::CapabilityIssuanceFailed(_))),
        "{result:?}"
    );
    Ok(())
}
