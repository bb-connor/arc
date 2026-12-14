//! The caller never selects the quorum size. The threshold is quorumN on
//! the wire and the number of seats is quorumM.
use super::action::*;
use super::{wire, Digest32, QuorumAuthorizationDomain, QuorumAuthorizationError};
use serde_json::json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumSize {
    threshold: u16,
    members: u16,
}

impl QuorumSize {
    pub const fn threshold(self) -> u16 {
        self.threshold
    }
    pub const fn members(self) -> u16 {
        self.members
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumRegistration {
    pub domain: QuorumAuthorizationDomain,
    pub ladder_action_class: &'static str,
    pub size: QuorumSize,
    pub quorum_scope: &'static str,
    pub action_preimage_schema: &'static str,
}

impl QuorumRegistration {
    pub fn ladder_contract_digest(&self) -> Result<Digest32, QuorumAuthorizationError> {
        use QuorumAuthorizationDomain::*;
        let workflow = &["trust_activation", "workflow_receipt", "anchor_epoch"][..];
        let passport = &["trust_activation", "passport_presentation", "anchor_epoch"][..];
        let (title, evidence) = match self.domain {
            SettleCommitment => ("SettlementCommitment dispatch", workflow),
            ClearingRoundFinalize => ("Clearing round finalization", workflow),
            ChannelClose => ("Escrow channel close", workflow),
            PouncerRevokeCredential => ("Pouncer RevokeCredential (cross-issuer)", passport),
            GovernanceCaseEnforceSanction => (
                "Sanction enforcement against operator",
                &[
                    "trust_activation",
                    "registry_search",
                    "operator_report",
                    "anchor_epoch",
                ][..],
            ),
            CredentialsPassportRevoke => ("Passport revocation", passport),
            RosterRotate => (
                "Quorum roster rotation",
                &["trust_activation", "registry_search", "anchor_epoch"][..],
            ),
        };
        let mut entry = json!({
            "id": self.ladder_action_class,
            "title": title,
            "mode": "receipt_backed",
            "destructive": true,
            "cross_org_visibility": "federated",
            "evidence_required": evidence,
            "co_sign": "n_of_m",
            "co_sign_quorum": { "n": self.size.threshold, "m": self.size.members, "scope": self.quorum_scope },
            "consistency_model": "quorum-required",
            "consistency_anchor": "quorum-certificate"
        });
        if self.domain == CredentialsPassportRevoke {
            entry
                .as_object_mut()
                .ok_or(QuorumAuthorizationError::ContractMismatch("ladder entry"))?
                .insert(
                    "aliases".into(),
                    json!([{"domain":"cybersec", "id":"pouncer.revoke_credential"}]),
                );
        }
        Ok(Digest32::hash(&wire::canonical(&entry)?))
    }
}

// The same declarations generate both the enumerated list and the exhaustive
// match. A new domain without a registration cannot compile.
macro_rules! registry {
    ($(($domain:ident, $class:literal, $t:literal, $n:literal, $schema:ident)),+ $(,)?) => {
        pub const fn quorum_registration(domain: QuorumAuthorizationDomain) -> &'static QuorumRegistration {
            match domain {
                $(QuorumAuthorizationDomain::$domain => &QuorumRegistration {
                    domain: QuorumAuthorizationDomain::$domain,
                    ladder_action_class: $class, size: QuorumSize { threshold: $t, members: $n },
                    quorum_scope: "treaty", action_preimage_schema: $schema,
                },)+
            }
        }
        pub fn registered_quorum_actions() -> &'static [QuorumRegistration] {
            const ROWS: &[QuorumRegistration] = &[$(*quorum_registration(QuorumAuthorizationDomain::$domain)),+];
            ROWS
        }
    };
}
registry! {
    (SettleCommitment, "settle.commitment", 2, 3, CHIO_QUORUM_SETTLE_COMMITMENT_ACTION_SCHEMA),
    (ClearingRoundFinalize, "clearing.round_finalize", 2, 3, CHIO_QUORUM_CLEARING_ROUND_FINALIZE_ACTION_SCHEMA),
    (ChannelClose, "channel.close", 2, 3, CHIO_QUORUM_CHANNEL_CLOSE_ACTION_SCHEMA),
    (PouncerRevokeCredential, "pouncer.revoke_credential", 2, 3, CHIO_QUORUM_POUNCER_REVOKE_CREDENTIAL_ACTION_SCHEMA),
    (GovernanceCaseEnforceSanction, "governance.case_enforce_sanction", 3, 5, CHIO_QUORUM_GOVERNANCE_CASE_ENFORCE_SANCTION_ACTION_SCHEMA),
    (CredentialsPassportRevoke, "credentials.passport_revoke", 2, 3, CHIO_QUORUM_CREDENTIALS_PASSPORT_REVOKE_ACTION_SCHEMA),
    (RosterRotate, "governance.roster_rotate", 3, 5, CHIO_QUORUM_ROSTER_ROTATE_ACTION_SCHEMA),
}

#[test]
fn every_registered_quorum_is_a_strict_majority() {
    let rows = registered_quorum_actions();
    assert_eq!(rows.len(), 7);
    let mut counts = (0, 0);
    for row in rows {
        let QuorumSize {
            threshold: t,
            members: n,
        } = row.size;
        assert!(2 <= t && t <= n && n <= 255 && t > n / 2);
        counts.0 += usize::from((t, n) == (2, 3));
        counts.1 += usize::from((t, n) == (3, 5));
        assert_eq!(quorum_registration(row.domain), row);
    }
    assert_eq!(counts, (5, 2));
}
