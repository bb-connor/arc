use std::sync::Arc;

use chio_core::canonical::canonical_json_bytes;
use chio_core::capability::governance::{
    GovernedApprovalDecision, GovernedApprovalToken, GovernedTransactionIntent,
    GOVERNED_APPROVAL_TOKEN_SCHEMA,
};
use chio_core::crypto::{
    ensure_schema_role, verify_wrapped, AuthorityRole, KeyId, RoleKeyResolver,
};
use chio_security_types::clock::{AuthorityDeadline, Clock, UnixMillis};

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
    if token.approver.id() != *pins.expected_approver {
        return Err(refused("settlement approval approver mismatch"));
    }
    if token.subject.id() != *pins.expected_subject {
        return Err(refused("settlement approval subject mismatch"));
    }
    let role = AuthorityRole::Subject;
    ensure_schema_role(GOVERNED_APPROVAL_TOKEN_SCHEMA, role)
        .map_err(|_| refused("settlement approval role mismatch"))?;
    // Key equality compares IDs. Check the bytes of each carried key too.
    let resolve = |expected: &KeyId, carried: &[u8]| {
        pins.keys
            .resolve(role, expected)
            .filter(|key| key.id() == *expected && key.as_bytes().as_slice() == carried)
    };
    let approver = resolve(pins.expected_approver, token.approver.as_bytes())
        .ok_or_else(|| refused("settlement approval approver not trusted"))?;
    resolve(pins.expected_subject, token.subject.as_bytes())
        .ok_or_else(|| refused("settlement approval subject not trusted"))?;
    match verify_wrapped(
        &approver,
        GOVERNED_APPROVAL_TOKEN_SCHEMA,
        &token.body(),
        &token.signature,
    ) {
        Ok(()) => {}
        Err(chio_core::Error::SignatureRejected) => {
            return Err(refused("settlement approval signature invalid"));
        }
        Err(_) => return Err(refused("settlement approval signature malformed")),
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
        .ok_or_else(|| clock_error(chio_security_types::clock::ClockError::InvalidWindow))?;
    if lifetime > MAX_APPROVAL_TTL_SECONDS {
        return Err(refused("settlement approval lifetime exceeds 3600 seconds"));
    }
    let expires_at = UnixMillis::from_secs(token.expires_at).map_err(clock_error)?;
    let deadline = AuthorityDeadline::new(
        UnixMillis::from_secs(token.issued_at).map_err(clock_error)?,
        expires_at,
        clock.read().map_err(clock_error)?,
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

fn clock_error(error: chio_security_types::clock::ClockError) -> SettlementError {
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
                approver: self.approver.public_key().test_unwrap(),
                subject: self.subject.public_key(),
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
            let pins = ApprovalWitnessPins {
                expected_approver: &self.approver.public_key().test_unwrap().id(),
                expected_subject: &self.subject.public_key().id(),
                keys,
            };
            verify_governed_approval(
                token,
                intent,
                &pins,
                REQUEST,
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
        body.approver = other.public_key().test_unwrap();
        let token = GovernedApprovalToken::sign(body, &other).test_unwrap();
        assert_refused(
            f.verify(&token, &f.intent, &keys),
            "settlement approval approver mismatch",
        );
        let mut body = f.body();
        body.subject = other.public_key().test_unwrap();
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
}
