use chio_core::{
    crypto::{
        ensure_schema_role, AuthorityRole, DisjointRoleKeys, KeyId, KeySet, PublicKey,
        RoleKeyResolver,
    },
    Error,
};

/// Intersect the checked side table with independent operation policy.
/// Every configured pin must have key bytes. Unpinned entries confer no trust.
pub fn trusted_keys(
    keys: &[(KeyId, PublicKey)],
    pins: &[(AuthorityRole, KeyId)],
) -> crate::Result<DisjointRoleKeys> {
    let table = KeySet::from_untrusted_entries(keys.iter().cloned())?;
    if pins.is_empty() {
        return Err(Error::InvalidKeyId("empty trust policy".into()).into());
    }
    let mut trusted = Vec::with_capacity(pins.len());
    for &(role, id) in pins {
        let key = table.get(&id).ok_or(Error::UnresolvedSigner { role })?;
        trusted.push((role, key.clone()));
    }
    Ok(DisjointRoleKeys::from_pins(trusted)?)
}

pub(crate) fn resolve(
    schema: &str,
    role: AuthorityRole,
    id: &KeyId,
    resolver: &dyn RoleKeyResolver,
) -> crate::Result<PublicKey> {
    ensure_schema_role(schema, role)?;
    let key = resolver
        .resolve(role, id)
        .ok_or(Error::UnresolvedSigner { role })?;
    if key.id() != *id {
        return Err(Error::SignerKeyMismatch.into());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use chio_core::{
        crypto::{
            AuthorityRole::{Manifest, Receipt},
            Keypair,
        },
        receipt::body::CHIO_RECEIPT_SCHEMA,
    };
    use std::cell::Cell;

    fn refused<T>(result: crate::Result<T>, expected: ErrorCode) {
        assert_eq!(result.err().map(|error| error.code()), Some(expected));
    }

    #[test]
    fn schema_precedes_lookup_and_resolved_key_must_match() {
        struct SubstitutingResolver {
            calls: Cell<usize>,
            other: PublicKey,
        }
        impl RoleKeyResolver for SubstitutingResolver {
            fn resolve(&self, _: AuthorityRole, _: &KeyId) -> Option<PublicKey> {
                self.calls.set(self.calls.get() + 1);
                Some(self.other.clone())
            }
        }

        let expected = Keypair::from_seed(&[71; 32]).public_key().id();
        let resolver = SubstitutingResolver {
            calls: Cell::new(0),
            other: Keypair::from_seed(&[72; 32]).public_key(),
        };
        refused(
            resolve(CHIO_RECEIPT_SCHEMA, Manifest, &expected, &resolver),
            ErrorCode::RoleRefusedSchema,
        );
        assert_eq!(resolver.calls.get(), 0);
        refused(
            resolve(CHIO_RECEIPT_SCHEMA, Receipt, &expected, &resolver),
            ErrorCode::SignerKeyMismatch,
        );
        assert_eq!(resolver.calls.get(), 1);
    }

    #[test]
    fn a_pin_cannot_be_shared_across_roles() {
        let key = Keypair::from_seed(&[73; 32]).public_key();
        let id = key.id();
        refused(
            trusted_keys(&[(id, key)], &[(Receipt, id), (Manifest, id)]),
            ErrorCode::InvalidKeyId,
        );
    }

    #[test]
    fn unpinned_entries_are_checked_but_never_promoted() -> crate::Result<()> {
        let pinned = Keypair::from_seed(&[74; 32]).public_key();
        let extra = Keypair::from_seed(&[75; 32]).public_key();
        let pins = [(Receipt, pinned.id())];
        let keys = [(pinned.id(), pinned.clone()), (extra.id(), extra.clone())];
        let policy = trusted_keys(&keys, &pins)?;
        let key = resolve(CHIO_RECEIPT_SCHEMA, Receipt, &pinned.id(), &policy)?;
        assert_eq!(key.as_bytes(), pinned.as_bytes());
        refused(
            resolve(CHIO_RECEIPT_SCHEMA, Receipt, &extra.id(), &policy),
            ErrorCode::UnresolvedSigner,
        );
        assert!(policy.resolve(Manifest, &extra.id()).is_none());
        refused(
            trusted_keys(
                &[(pinned.id(), pinned.clone()), (extra.id(), pinned)],
                &pins,
            ),
            ErrorCode::InvalidKeyId,
        );
        Ok(())
    }
}
