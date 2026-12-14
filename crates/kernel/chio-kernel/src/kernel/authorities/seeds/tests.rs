use super::*;
use std::cell::RefCell;

struct Custody {
    reads: RefCell<Vec<AuthorityRole>>,
    missing: Option<AuthorityRole>,
    broken: Option<AuthorityRole>,
    swapped: bool,
    duplicate: bool,
}

impl Custody {
    fn ready() -> Self {
        Self {
            reads: RefCell::new(Vec::new()),
            missing: None,
            broken: None,
            swapped: false,
            duplicate: false,
        }
    }
}

impl AuthoritySeedSource<RoleSigner> for Custody {
    fn seed(&self, role: AuthorityRole) -> Result<Option<RoleSigner>, SeedSourceError> {
        self.reads.borrow_mut().push(role);
        if self.missing == Some(role) {
            return Ok(None);
        }
        if self.broken == Some(role) {
            return Err(SeedSourceError);
        }
        let byte = if self.duplicate {
            1
        } else {
            u8::try_from(self.reads.borrow().len()).map_err(|_| SeedSourceError)?
        };
        let binding = if self.swapped && role == AuthorityRole::Receipt {
            AuthorityRole::Capability
        } else {
            role
        };
        Ok(Some(RoleSigner::new(
            binding,
            Arc::new(Keypair::from_seed(&[byte; 32])),
        )))
    }
}

#[test]
fn existing_role_signers_are_read_once_and_only_for_the_selected_profile(
) -> Result<(), KernelAuthoritiesError> {
    use AuthorityRole::*;
    let source = Custody::ready();
    KernelAuthorities::from_role_seeds(&source, AuthorityProfile::Local)?;
    assert_eq!(*source.reads.borrow(), [Receipt, Dispatch, Capability]);
    let all = Custody::ready();
    KernelAuthorities::from_role_seeds(&all, AuthorityProfile::All)?;
    assert_eq!(
        *all.reads.borrow(),
        [
            Receipt,
            Dispatch,
            Capability,
            Checkpoint,
            FindingPool,
            ExemptDsse
        ]
    );
    Ok(())
}

#[test]
fn missing_and_failed_role_seeds_stop_at_the_first_unavailable_slot() {
    use AuthorityRole::*;
    let absent = Custody {
        missing: Some(Dispatch),
        ..Custody::ready()
    };
    assert!(matches!(
        KernelAuthorities::from_role_seeds(&absent, AuthorityProfile::Local),
        Err(KernelAuthoritiesError::MissingSeed { role: Dispatch })
    ));
    assert_eq!(*absent.reads.borrow(), [Receipt, Dispatch]);

    let bad = Custody {
        broken: Some(Dispatch),
        ..Custody::ready()
    };
    assert!(matches!(
        KernelAuthorities::from_role_seeds(&bad, AuthorityProfile::Local),
        Err(KernelAuthoritiesError::SeedSource { role: Dispatch })
    ));
    assert_eq!(*bad.reads.borrow(), [Receipt, Dispatch]);
}

#[test]
fn bound_sources_cannot_reassign_or_share_an_installed_key() {
    use AuthorityRole::*;
    let wrong = Custody {
        swapped: true,
        ..Custody::ready()
    };
    assert!(matches!(
        KernelAuthorities::from_role_seeds(&wrong, AuthorityProfile::Local),
        Err(KernelAuthoritiesError::SlotRoleMismatch {
            slot: Receipt,
            role: Capability
        })
    ));
    assert_eq!(*wrong.reads.borrow(), [Receipt]);
    let duplicate = Custody {
        duplicate: true,
        ..Custody::ready()
    };
    assert!(matches!(
        KernelAuthorities::from_role_seeds(&duplicate, AuthorityProfile::Local),
        Err(KernelAuthoritiesError::KeyInTwoRoles {
            first: Receipt,
            second: Dispatch
        })
    ));
}
