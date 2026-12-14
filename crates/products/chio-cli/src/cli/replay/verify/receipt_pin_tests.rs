use super::{
    resolve_receipt_pin, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey, RoleKeyResolver,
};
use chio_core::crypto::PUBLIC_KEY_LEN;
use std::cell::Cell;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct ObservedKeys {
    keys: DisjointRoleKeys,
    calls: Cell<usize>,
    expected_id: KeyId,
}

impl RoleKeyResolver for ObservedKeys {
    fn resolve(&self, role: AuthorityRole, id: &KeyId) -> Option<PublicKey> {
        assert_eq!(role, AuthorityRole::Receipt);
        assert_eq!(id, &self.expected_id);
        self.calls.set(self.calls.get() + 1);
        self.keys.resolve(role, id)
    }
}

#[test]
fn only_the_named_receipt_key_is_resolved() -> TestResult {
    let pin = PublicKey::from_bytes(&[0x37; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[0x94; PUBLIC_KEY_LEN])?;
    let keys = ObservedKeys {
        keys: DisjointRoleKeys::from_pins([
            (AuthorityRole::Receipt, other),
            (AuthorityRole::Receipt, pin.clone()),
        ])?,
        calls: Cell::new(0),
        expected_id: pin.id(),
    };
    let resolved = resolve_receipt_pin(&keys, &pin.id())?;
    assert_eq!(keys.calls.get(), 1);
    assert_eq!(resolved.id(), pin.id());
    assert_eq!(resolved.as_bytes(), pin.as_bytes());
    Ok(())
}

#[test]
fn absent_unknown_and_wrong_role_pins_have_the_same_refusal() -> TestResult {
    let claimed = PublicKey::from_bytes(&[0x37; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[0x94; PUBLIC_KEY_LEN])?;
    for pins in [
        vec![],
        vec![(AuthorityRole::Receipt, other)],
        vec![(AuthorityRole::Checkpoint, claimed.clone())],
    ] {
        let keys = ObservedKeys {
            keys: DisjointRoleKeys::from_pins(pins)?,
            calls: Cell::new(0),
            expected_id: claimed.id(),
        };
        assert!(matches!(
            resolve_receipt_pin(&keys, &claimed.id()),
            Err(chio_core::Error::UnresolvedSigner {
                role: AuthorityRole::Receipt
            })
        ));
        assert_eq!(keys.calls.get(), 1);
    }
    Ok(())
}

#[test]
fn a_resolver_returning_another_key_is_refused() -> TestResult {
    struct WrongKey(PublicKey);
    impl RoleKeyResolver for WrongKey {
        fn resolve(&self, _role: AuthorityRole, _id: &KeyId) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }
    let claimed = PublicKey::from_bytes(&[0x37; PUBLIC_KEY_LEN])?;
    let other = PublicKey::from_bytes(&[0x94; PUBLIC_KEY_LEN])?;
    assert!(matches!(
        resolve_receipt_pin(&WrongKey(other), &claimed.id()),
        Err(chio_core::Error::SignerKeyMismatch)
    ));
    Ok(())
}
