use std::sync::Arc;

use chio_core::canonical::canonical_json_bytes;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedTransactionIntent,
};
use chio_core::crypto::{AuthorityRole, KeyId, RoleKeyResolver};
use chio_core::Error as CoreError;
use chio_security_types::clock::{AuthorityDeadline, Clock, ClockError, UnixMillis};

use crate::{ApprovalBinding, SettlementError};

mod replay;
pub use replay::{ApprovalReplayOutcome, ApprovalReplayStore, InMemoryApprovalReplayStore};

const MAX_BINDING_BYTES: usize = 4096;
const MAX_APPROVAL_TTL_SECONDS: u64 = 3600;

/// Authority selected by the caller independently of the presented approval.
/// Both identities must be enrolled for the Subject role in this resolver.
pub struct ApprovalWitnessPins<'a> {
    pub expected_approver: &'a KeyId,
    pub expected_subject: &'a KeyId,
    pub keys: &'a dyn RoleKeyResolver,
}

pub struct VerifiedApproval {
    binding: ApprovalBinding,
    request_id: String,
    intent_hash: String,
    expires_at_unix_ms: u64,
    deadline: AuthorityDeadline,
    clock: Arc<dyn Clock>,
    replay: Arc<dyn ApprovalReplayStore>,
}

impl std::fmt::Debug for VerifiedApproval {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedApproval")
            .finish_non_exhaustive()
    }
}

impl VerifiedApproval {
    pub(crate) fn binding(&self) -> &ApprovalBinding {
        &self.binding
    }

    pub(crate) fn check_time(&mut self) -> Result<(), SettlementError> {
        self.deadline
            .remaining(self.clock.read().map_err(clock_error)?)
            .map_err(clock_error)?;
        Ok(())
    }

    pub(crate) fn consume(mut self) -> Result<(), SettlementError> {
        let now = self.clock.read().map_err(clock_error)?;
        self.deadline.remaining(now).map_err(clock_error)?;
        match self.replay.record_if_fresh(
            &self.request_id,
            &self.intent_hash,
            self.expires_at_unix_ms,
            now.unix_millis().get(),
        )? {
            ApprovalReplayOutcome::Fresh => Ok(()),
            ApprovalReplayOutcome::Replayed => Err(refused("settlement approval already consumed")),
        }
    }
}

pub fn verify_governed_approval(
    token: &GovernedApprovalToken,
    intent: &GovernedTransactionIntent,
    pins: &ApprovalWitnessPins<'_>,
    expected_request_id: &str,
    clock: Arc<dyn Clock>,
    replay: Arc<dyn ApprovalReplayStore>,
) -> Result<VerifiedApproval, SettlementError> {
    if token.approver != *pins.expected_approver {
        return Err(refused("settlement approval approver mismatch"));
    }
    if token.subject != *pins.expected_subject {
        return Err(refused("settlement approval subject mismatch"));
    }
    // One vote cannot prove a quorum. This lane has no retained requirement
    // or independently pinned policy authority with which to verify a proposal.
    if token.threshold_proposal_hash.is_some() {
        return Err(refused("settlement requires a standalone approval"));
    }
    let observed = clock.read().map_err(clock_error)?;
    match token.verify_signature_at(
        pins.expected_approver,
        observed.unix_millis().as_secs(),
        pins.keys,
    ) {
        Ok(true) => {}
        Ok(false) => return Err(refused("settlement approval signature invalid")),
        Err(CoreError::SignerKeyMismatch | CoreError::UnresolvedSigner { .. }) => {
            return Err(refused("settlement approval approver not trusted"));
        }
        Err(CoreError::RoleRefusedSchema { .. }) => {
            return Err(refused("settlement approval role mismatch"));
        }
        Err(CoreError::CapabilityNotYetValid { .. } | CoreError::CapabilityExpired { .. })
            if token.issued_at >= token.expires_at =>
        {
            return Err(clock_error(ClockError::InvalidWindow));
        }
        Err(CoreError::CapabilityNotYetValid { .. }) => {
            return Err(clock_error(ClockError::NotYetValid))
        }
        Err(CoreError::CapabilityExpired { .. }) => return Err(clock_error(ClockError::Expired)),
        Err(_) => return Err(refused("settlement approval signature malformed")),
    }
    // The token authenticates the approver. Independently require enrollment
    // of the holder named by the caller's original settlement context.
    if pins
        .keys
        .resolve(AuthorityRole::Subject, pins.expected_subject)
        .is_none_or(|key| key.id() != *pins.expected_subject)
    {
        return Err(refused("settlement approval subject not trusted"));
    }
    if token.decision != GovernedApprovalDecision::Approved {
        return Err(refused("settlement approval decision denied"));
    }
    if token.request_id != expected_request_id || !valid_identifier(expected_request_id) {
        return Err(refused("settlement approval request mismatch"));
    }
    let hash = intent
        .binding_hash()
        .map_err(|_| refused("settlement intent encoding failed"))?;
    if hash != token.governed_intent_hash {
        return Err(refused("settlement approval intent mismatch"));
    }
    let lifetime = token
        .expires_at
        .checked_sub(token.issued_at)
        .ok_or_else(|| clock_error(ClockError::InvalidWindow))?;
    if lifetime > MAX_APPROVAL_TTL_SECONDS {
        return Err(refused("settlement approval lifetime exceeds 3600 seconds"));
    }
    let expires_at = UnixMillis::from_secs(token.expires_at).map_err(clock_error)?;
    let deadline = AuthorityDeadline::new(
        UnixMillis::from_secs(token.issued_at).map_err(clock_error)?,
        expires_at,
        observed,
    )
    .map_err(clock_error)?;
    let value = intent
        .context
        .as_ref()
        .and_then(|context| context.get("chioSettlementBinding"))
        .filter(|value| !value.is_null())
        .ok_or_else(|| refused("settlement approval requires a signed settlement binding"))?;
    let bytes =
        canonical_json_bytes(value).map_err(|_| refused("settlement binding encoding failed"))?;
    let binding: ApprovalBinding = crate::input::canonical(&bytes, MAX_BINDING_BYTES)?;
    validate_binding(&binding)?;
    if let Some(maximum) = &intent.max_amount {
        if !maximum
            .currency
            .eq_ignore_ascii_case(&binding.settlement_currency)
        {
            return Err(refused("settlement binding maximum currency mismatch"));
        }
        if binding.amount_minor_units > u128::from(maximum.units) {
            return Err(refused(
                "settlement binding exceeds the signed maximum amount",
            ));
        }
    }
    Ok(VerifiedApproval {
        binding,
        request_id: token.request_id.clone(),
        intent_hash: hash,
        expires_at_unix_ms: expires_at.get(),
        deadline,
        clock,
        replay,
    })
}

fn validate_binding(binding: &ApprovalBinding) -> Result<(), SettlementError> {
    if binding.schema != "chio.settlement-binding.v1" {
        return Err(refused("settlement binding schema mismatch"));
    }
    if binding.chain_id == 0 {
        return Err(refused("settlement binding chain malformed"));
    }
    if binding
        .payee_address
        .parse::<alloy_primitives::Address>()
        .is_err()
    {
        return Err(refused("settlement binding payee malformed"));
    }
    if let Some(contract) = &binding.token_contract {
        if contract.parse::<alloy_primitives::Address>().is_err() {
            return Err(refused("settlement binding token contract malformed"));
        }
    }
    if !valid_identifier(&binding.dispatch_id) {
        return Err(refused("settlement binding dispatch id malformed"));
    }
    if !valid_identifier(&binding.capability_id) {
        return Err(refused("settlement binding capability id malformed"));
    }
    for symbol in [&binding.token_symbol, &binding.settlement_currency] {
        if symbol.is_empty()
            || symbol.len() > 16
            || !symbol.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(refused("settlement binding currency malformed"));
        }
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn refused(reason: &str) -> SettlementError {
    SettlementError::Verification(reason.to_string())
}

fn clock_error(error: ClockError) -> SettlementError {
    refused(error.code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core::capability::governance::{
        GovernedApprovalTokenBody, GovernedTransactionIntentBody,
    };
    use chio_core::crypto::{DisjointRoleKeys, Keypair, RoleSigner, Signer};
    use chio_security_types::clock::FixedClock;
    use chio_test_support::prelude::*;

    const REQUEST: &str = "approval-request";

    struct Fixture {
        approver: RoleSigner,
        subject: Keypair,
        intent: GovernedTransactionIntent,
        replay: Arc<InMemoryApprovalReplayStore>,
    }

    impl Fixture {
        fn new() -> Self {
            let binding = ApprovalBinding {
                schema: "chio.settlement-binding.v1".into(),
                chain_id: 8453,
                payee_address: "0x1111111111111111111111111111111111111111".into(),
                amount_minor_units: 1,
                token_symbol: "USD".into(),
                settlement_currency: "USD".into(),
                token_contract: None,
                dispatch_id: "dispatch".into(),
                capability_id: "capability".into(),
            };
            Self {
                approver: RoleSigner::new(
                    AuthorityRole::Subject,
                    Arc::new(Keypair::from_seed(&[71; 32])),
                ),
                subject: Keypair::from_seed(&[72; 32]),
                intent: GovernedTransactionIntent {
                    id: "approval-intent".into(),
                    server_id: "settlement".into(),
                    tool_name: "prepare".into(),
                    purpose: "approved payment".into(),
                    max_amount: None,
                    commerce: None,
                    metered_billing: None,
                    runtime_attestation: None,
                    call_chain: None,
                    autonomy: None,
                    context: Some(serde_json::json!({"chioSettlementBinding": binding})),
                    body: GovernedTransactionIntentBody::ToolInvocation,
                },
                replay: Arc::new(InMemoryApprovalReplayStore::default()),
            }
        }

        fn body(&self) -> GovernedApprovalTokenBody {
            GovernedApprovalTokenBody {
                id: "approval-token".into(),
                approver: self.approver.public_key().test_unwrap().id(),
                subject: self.subject.public_key().id(),
                governed_intent_hash: self.intent.binding_hash().test_unwrap(),
                request_id: REQUEST.into(),
                threshold_proposal_hash: None,
                issued_at: 90,
                expires_at: 200,
                decision: GovernedApprovalDecision::Approved,
            }
        }

        fn keys(&self, approver: AuthorityRole, subject: AuthorityRole) -> DisjointRoleKeys {
            DisjointRoleKeys::from_pins([
                (approver, self.approver.public_key().test_unwrap()),
                (subject, self.subject.public_key()),
            ])
            .test_unwrap()
        }

        fn verify(
            &self,
            token: &GovernedApprovalToken,
            intent: &GovernedTransactionIntent,
            keys: &dyn RoleKeyResolver,
        ) -> Result<VerifiedApproval, SettlementError> {
            self.verify_for(token, intent, keys, REQUEST)
        }

        fn verify_for(
            &self,
            token: &GovernedApprovalToken,
            intent: &GovernedTransactionIntent,
            keys: &dyn RoleKeyResolver,
            request: &str,
        ) -> Result<VerifiedApproval, SettlementError> {
            let pins = ApprovalWitnessPins {
                expected_approver: &self.approver.public_key().test_unwrap().id(),
                expected_subject: &self.subject.public_key().id(),
                keys,
            };
            verify_governed_approval(
                token,
                intent,
                &pins,
                request,
                Arc::new(FixedClock::new(100)),
                self.replay.clone(),
            )
        }
    }

    fn assert_refused<T>(result: Result<T, SettlementError>, expected: &str) {
        assert!(matches!(result, Err(SettlementError::Verification(reason)) if reason == expected));
    }

    #[test]
    fn governed_approval_from_unpinned_key_id_is_refused() {
        let f = Fixture::new();
        let other = RoleSigner::new(
            AuthorityRole::Subject,
            Arc::new(Keypair::from_seed(&[73; 32])),
        );
        let keys = DisjointRoleKeys::from_pins([
            (
                AuthorityRole::Subject,
                f.approver.public_key().test_unwrap(),
            ),
            (AuthorityRole::Subject, f.subject.public_key()),
            (AuthorityRole::Subject, other.public_key().test_unwrap()),
        ])
        .test_unwrap();
        let mut body = f.body();
        body.approver = other.public_key().test_unwrap().id();
        let token = GovernedApprovalToken::sign(body, &other).test_unwrap();
        assert_refused(
            f.verify(&token, &f.intent, &keys),
            "settlement approval approver mismatch",
        );
        let mut body = f.body();
        body.subject = other.public_key().test_unwrap().id();
        let token = GovernedApprovalToken::sign(body, &f.approver).test_unwrap();
        assert_refused(
            f.verify(&token, &f.intent, &keys),
            "settlement approval subject mismatch",
        );
    }

    #[test]
    fn governed_approval_signed_under_wrong_role_is_refused() {
        let f = Fixture::new();
        let token = GovernedApprovalToken::sign(f.body(), &f.approver).test_unwrap();
        let wrong_approver = f.keys(AuthorityRole::Capability, AuthorityRole::Subject);
        assert_refused(
            f.verify(&token, &f.intent, &wrong_approver),
            "settlement approval approver not trusted",
        );
        let wrong_subject = f.keys(AuthorityRole::Subject, AuthorityRole::Receipt);
        assert_refused(
            f.verify(&token, &f.intent, &wrong_subject),
            "settlement approval subject not trusted",
        );
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        f.verify(&token, &f.intent, &keys)
            .test_unwrap()
            .consume()
            .test_unwrap();
    }

    #[test]
    fn governed_approval_with_tampered_intent_is_refused() {
        let f = Fixture::new();
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        let token = GovernedApprovalToken::sign(f.body(), &f.approver).test_unwrap();
        let mut altered = f.intent.clone();
        let amount = altered
            .context
            .as_mut()
            .and_then(|value| value.pointer_mut("/chioSettlementBinding/amount_minor_units"))
            .test_unwrap();
        *amount = serde_json::json!(2);
        assert_refused(
            f.verify(&token, &altered, &keys),
            "settlement approval intent mismatch",
        );
        f.verify(&token, &f.intent, &keys)
            .test_unwrap()
            .consume()
            .test_unwrap();
    }

    #[test]
    fn governed_approval_replay_is_keyed_by_body_not_signature() {
        let f = Fixture::new();
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        let first = GovernedApprovalToken::sign(f.body(), &f.approver).test_unwrap();
        let second = GovernedApprovalToken::sign(first.body(), &f.approver).test_unwrap();
        assert_eq!(first.body(), second.body());
        assert_ne!(first.signature, second.signature);
        assert_eq!(
            first.artifact_digest().test_unwrap(),
            second.artifact_digest().test_unwrap()
        );
        let original = f.verify(&first, &f.intent, &keys).test_unwrap();
        let repeated = f.verify(&second, &f.intent, &keys).test_unwrap();
        original.consume().test_unwrap();
        assert_refused(repeated.consume(), "settlement approval already consumed");

        // A new token ID does not create another request or change the intent.
        let mut renamed = first.body();
        renamed.id.push_str("-again");
        let third = GovernedApprovalToken::sign(renamed, &f.approver).test_unwrap();
        let repeated = f.verify(&third, &f.intent, &keys).test_unwrap();
        assert_refused(repeated.consume(), "settlement approval already consumed");
    }

    #[test]
    fn standalone_approval_refuses_a_valid_threshold_vote_without_consuming() {
        use chio_core::capability::governance::{
            verify_approvals, ThresholdApprovalProposal, ThresholdApprovalProposalBody,
            THRESHOLD_APPROVAL_PROPOSAL_SCHEMA,
        };
        use chio_core::capability::threshold_approval::{
            ThresholdApprovalRequirement, ThresholdApproverIdentity,
        };

        let f = Fixture::new();
        let policy = RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(Keypair::from_seed(&[76; 32])),
        );
        let policy_key = policy.public_key().test_unwrap();
        let policy_id = policy_key.id();
        let approver = f.approver.public_key().test_unwrap();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::Capability, policy_key),
            (AuthorityRole::Subject, approver.clone()),
            (AuthorityRole::Subject, f.subject.public_key()),
        ])
        .test_unwrap();
        let requirement = ThresholdApprovalRequirement::new(
            "ab".repeat(32),
            1,
            vec![ThresholdApproverIdentity {
                identifier: "reviewer".into(),
                public_key: approver,
            }],
            "approval-directory".into(),
            120,
        )
        .test_unwrap();
        let proposal = ThresholdApprovalProposal::sign(
            ThresholdApprovalProposalBody {
                schema: THRESHOLD_APPROVAL_PROPOSAL_SCHEMA.into(),
                proposal_id: "approval-proposal".into(),
                request_id: REQUEST.into(),
                governed_intent_hash: f.intent.binding_hash().test_unwrap(),
                subject: f.subject.public_key().id(),
                authorizing_capability_digest: "cd".repeat(32),
                policy_hash: requirement.policy_hash().into(),
                threshold: requirement.required(),
                eligible_set_digest: requirement.eligible_set_digest().into(),
                proposal_created_at: 90,
                proposal_deadline: 210,
                policy_authority: policy_id,
            },
            &policy,
        )
        .test_unwrap();
        let mut body = f.body();
        body.threshold_proposal_hash = Some(proposal.proposal_hash().test_unwrap());
        let vote = GovernedApprovalToken::sign(body, &f.approver).test_unwrap();
        let verified = verify_approvals(
            std::slice::from_ref(&vote),
            &proposal,
            &requirement,
            &policy_id,
            &keys,
        )
        .test_unwrap();
        assert_eq!(verified.approver_count(), 1);
        // Even a vote that meets its own policy is not a standalone grant.
        assert_refused(
            f.verify(&vote, &f.intent, &keys),
            "settlement requires a standalone approval",
        );
        let single = GovernedApprovalToken::sign(f.body(), &f.approver).test_unwrap();
        f.verify(&single, &f.intent, &keys)
            .test_unwrap()
            .consume()
            .test_unwrap();
    }

    #[test]
    fn approval_wire_requires_key_ids_for_both_parties() {
        let f = Fixture::new();
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        let original = GovernedApprovalToken::sign(f.body(), &f.approver).test_unwrap();
        let wire = serde_json::to_value(&original).test_unwrap();
        for (field, key) in [
            ("approver", f.approver.public_key().test_unwrap()),
            ("subject", f.subject.public_key()),
        ] {
            let id = key.id().to_hex();
            assert_eq!(
                wire.get(field).and_then(serde_json::Value::as_str),
                Some(id.as_str())
            );
            let mut invalid = wire.clone();
            *invalid.get_mut(field).test_unwrap() = serde_json::Value::String(key.to_text());
            assert!(serde_json::from_value::<GovernedApprovalToken>(invalid).is_err());
        }
        let parsed: GovernedApprovalToken = serde_json::from_value(wire).test_unwrap();
        assert_eq!(parsed, original);
        f.verify(&parsed, &f.intent, &keys)
            .test_unwrap()
            .consume()
            .test_unwrap();
    }

    #[test]
    fn approval_verification_checks_the_trusted_half_open_window() {
        let f = Fixture::new();
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        for (issued_at, expires_at, expected) in [
            (101, 200, ClockError::NotYetValid),
            (90, 100, ClockError::Expired),
            (100, 100, ClockError::InvalidWindow),
        ] {
            let body = GovernedApprovalTokenBody {
                issued_at,
                expires_at,
                ..f.body()
            };
            let token = GovernedApprovalToken::sign(body, &f.approver).test_unwrap();
            assert_refused(f.verify(&token, &f.intent, &keys), expected.code());
        }
        let body = GovernedApprovalTokenBody {
            issued_at: 100,
            expires_at: 101,
            ..f.body()
        };
        let token = GovernedApprovalToken::sign(body, &f.approver).test_unwrap();
        f.verify(&token, &f.intent, &keys)
            .test_unwrap()
            .consume()
            .test_unwrap();
    }

    #[test]
    fn approval_replay_distinguishes_changes_to_either_request_or_intent() {
        let f = Fixture::new();
        let keys = f.keys(AuthorityRole::Subject, AuthorityRole::Subject);
        let mut other = f.intent.clone();
        other.purpose = "different approved purpose".into();
        for (request, intent) in [
            (REQUEST, &f.intent),
            ("other-request", &f.intent),
            (REQUEST, &other),
        ] {
            let body = GovernedApprovalTokenBody {
                request_id: request.into(),
                governed_intent_hash: intent.binding_hash().test_unwrap(),
                ..f.body()
            };
            let token = GovernedApprovalToken::sign(body, &f.approver).test_unwrap();
            f.verify_for(&token, intent, &keys, request)
                .test_unwrap()
                .consume()
                .test_unwrap();
            let repeated = f.verify_for(&token, intent, &keys, request).test_unwrap();
            assert_refused(repeated.consume(), "settlement approval already consumed");
        }
    }
}
