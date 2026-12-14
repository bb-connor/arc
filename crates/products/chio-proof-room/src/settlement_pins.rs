//! Public settlement verifier key pins, one role per purpose.
//!
//! Both `chio-proof-room` and `chio proof verify` read the same operator
//! configuration. This module turns the parsed keys into the `KeyId` sets the
//! settlement verifier checks and the one `DisjointRoleKeys` resolver it
//! resolves them through.

use std::collections::BTreeSet;

use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, KeyId, PublicKey};

/// One operator's subject, receipt and checkpoint keys.
pub type OperatorKeys = (PublicKey, PublicKey, PublicKey);

/// Parsed operator pins, before role checks.
pub struct PublicSettlementPins {
    /// `Capability` keys that sign capital instruments.
    pub capital_signers: Vec<PublicKey>,
    /// Capital authority principals.
    pub capital_authority: Vec<PublicKey>,
    /// `Checkpoint` keys that sign anchor checkpoints.
    pub anchor_kernels: Vec<PublicKey>,
    /// `Subject` keys of beneficiary identities.
    pub beneficiaries: Vec<PublicKey>,
    /// Web3 operators.
    pub operators: Vec<OperatorKeys>,
}

/// Role-checked settlement key trust.
pub struct PublicSettlementKeyTrust {
    pub capital_signers: BTreeSet<KeyId>,
    pub capital_authority: chio_web3::credit::TrustedCapitalAuthority,
    pub anchor_kernels: BTreeSet<KeyId>,
    pub beneficiaries: BTreeSet<KeyId>,
    pub operators: Vec<chio_web3::anchors::Web3OperatorPins>,
    pub role_keys: DisjointRoleKeys,
}

impl PublicSettlementPins {
    /// Refuse a key pinned under two roles. The same key pinned twice under
    /// one role counts once.
    pub fn resolve(self) -> Result<PublicSettlementKeyTrust, String> {
        let capital_authority =
            chio_web3::credit::TrustedCapitalAuthority::new(self.capital_authority)
                .map_err(|error| format!("public settlement capital authority refused: {error}"))?;
        let mut pins = BTreeSet::new();
        pins.extend(
            self.capital_signers
                .iter()
                .map(|key| (AuthorityRole::Capability, key.clone())),
        );
        pins.extend(
            self.anchor_kernels
                .iter()
                .map(|key| (AuthorityRole::Checkpoint, key.clone())),
        );
        pins.extend(
            self.beneficiaries
                .iter()
                .map(|key| (AuthorityRole::Subject, key.clone())),
        );
        for (subject, receipt, checkpoint) in &self.operators {
            pins.insert((AuthorityRole::Subject, subject.clone()));
            pins.insert((AuthorityRole::Receipt, receipt.clone()));
            pins.insert((AuthorityRole::Checkpoint, checkpoint.clone()));
        }
        let role_keys = DisjointRoleKeys::from_pins(pins)
            .map_err(|error| format!("public settlement role pins refused: {error}"))?;
        let key_ids = |keys: &[PublicKey]| keys.iter().map(PublicKey::id).collect::<BTreeSet<_>>();
        Ok(PublicSettlementKeyTrust {
            capital_signers: key_ids(&self.capital_signers),
            capital_authority,
            anchor_kernels: key_ids(&self.anchor_kernels),
            beneficiaries: key_ids(&self.beneficiaries),
            operators: self
                .operators
                .iter()
                .map(
                    |(subject, receipt, checkpoint)| chio_web3::anchors::Web3OperatorPins {
                        subject: subject.id(),
                        receipt: receipt.id(),
                        checkpoint: checkpoint.id(),
                    },
                )
                .collect(),
            role_keys,
        })
    }
}

/// Parse comma-separated operator tuples, each `subject;receipt;checkpoint`
/// in `pk1.` text. `source` names the input in errors.
pub fn parse_operators(source: &str, text: &str) -> Result<Vec<OperatorKeys>, String> {
    if text.trim().is_empty() {
        return Err(format!("{source} must pin public settlement operators"));
    }
    text.split(',')
        .map(|tuple| {
            let keys = tuple
                .split(';')
                .map(|key| {
                    PublicKey::from_text(key.trim())
                        .map_err(|error| format!("{source} contains invalid public key: {error}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            match <[PublicKey; 3]>::try_from(keys) {
                Ok([subject, receipt, checkpoint]) => Ok((subject, receipt, checkpoint)),
                Err(_) => Err(format!(
                    "{source} entries must be subject;receipt;checkpoint public keys"
                )),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::crypto::Keypair;

    fn key(seed: u8) -> PublicKey {
        Keypair::from_seed(&[seed; 32]).public_key()
    }

    fn pins() -> PublicSettlementPins {
        PublicSettlementPins {
            capital_signers: vec![key(1)],
            capital_authority: vec![key(2)],
            anchor_kernels: vec![key(3)],
            beneficiaries: vec![key(4)],
            operators: vec![(key(4), key(5), key(3))],
        }
    }

    #[test]
    fn resolves_each_key_under_its_role() -> Result<(), String> {
        let trust = pins().resolve()?;
        assert!(trust.capital_signers.contains(&key(1).id()));
        assert!(trust.anchor_kernels.contains(&key(3).id()));
        assert_eq!(trust.operators.len(), 1);
        use chio_core_types::crypto::RoleKeyResolver;
        assert!(trust
            .role_keys
            .resolve(AuthorityRole::Checkpoint, &key(3).id())
            .is_some());
        assert!(trust
            .role_keys
            .resolve(AuthorityRole::Receipt, &key(3).id())
            .is_none());
        Ok(())
    }

    #[test]
    fn refuses_a_key_under_two_roles() {
        let mut pins = pins();
        pins.beneficiaries.push(key(1));
        assert!(pins.resolve().is_err());
    }

    #[test]
    fn parses_operator_tuples() -> Result<(), String> {
        let text = format!(
            "{};{};{}",
            key(4).to_text(),
            key(5).to_text(),
            key(3).to_text()
        );
        let operators = parse_operators("OPS", &text)?;
        assert_eq!(operators, vec![(key(4), key(5), key(3))]);
        assert!(
            parse_operators("OPS", &format!("{};{}", key(4).to_text(), key(5).to_text())).is_err()
        );
        assert!(parse_operators("OPS", " ").is_err());
        Ok(())
    }
}
