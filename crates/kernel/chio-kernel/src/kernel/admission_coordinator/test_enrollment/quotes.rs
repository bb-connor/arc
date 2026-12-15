//! Direct admission only. The budget path decides whether the debit is valid.
use super::*;
use chio_core::capability::governance::{
    GovernedTransactionIntent, GovernedTransactionIntentBody, MeteredSettlementMode,
};

#[derive(Clone, Copy)]
enum Case {
    Five,
    Unsupported,
}

impl Case {
    fn permits(self, id: &str, units: u64, currency: &str) -> bool {
        matches!(
            (self, id, units, currency),
            (Self::Five, "review-payment-quote-five", 5, "USD")
                | (
                    Self::Unsupported,
                    "review-payment-unsupported-quote",
                    100,
                    "USD"
                )
                | (
                    Self::Unsupported,
                    "review-payment-unsupported-quote",
                    5,
                    "EUR"
                )
        )
    }
}

/// Only this module constructs a quote selection. The original verified
/// subject pins the payer in enroll(), and prepare_local() commits the full
/// intent, payer and arguments in the original operation's immutable hash.
#[derive(Clone, Copy)]
pub(super) struct CheckedQuote(Case);

impl CheckedQuote {
    fn check(
        case: Case,
        expected: &GovernedTransactionIntent,
        request: &ToolCallRequest,
        verified: &VerifiedCapability,
    ) -> Result<LocalProfile, KernelError> {
        let mismatch = DurableAdmissionRuntime::authority_mismatch;
        let actual = request.governed_intent.as_ref().ok_or_else(mismatch)?;
        let metered = expected.metered_billing.as_ref().ok_or_else(mismatch)?;
        let quote = &metered.quote;
        let expires = quote.issued_at.checked_add(305).ok_or_else(mismatch)?;
        let selection = Self(case);
        let ceiling_matches = match case {
            Case::Five => expected
                .max_amount
                .as_ref()
                .is_some_and(|limit| limit.units == 10 && limit.currency == "USD"),
            Case::Unsupported => expected.max_amount.as_ref() == Some(&quote.quoted_cost),
        };
        if std::ptr::eq(actual, expected)
            || actual != expected
            || actual.binding_hash().map_err(|_| mismatch())?
                != expected.binding_hash().map_err(|_| mismatch())?
            || !selection.matches(request)
            || expected.id != request.request_id
            || expected.server_id != request.server_id
            || expected.tool_name != request.tool_name
            || expected.purpose != "prepaid invocation"
            || expected.body != GovernedTransactionIntentBody::ToolInvocation
            || !ceiling_matches
            || expected.commerce.is_some()
            || expected.runtime_attestation.is_some()
            || expected.call_chain.is_some()
            || expected.autonomy.is_some()
            || expected.context.is_some()
            || metered.settlement_mode != MeteredSettlementMode::MustPrepay
            || metered.max_billed_units != Some(15)
            || metered.verified_outcome.is_some()
            || quote.quote_id != format!("q-{}", expected.id)
            || quote.provider != "billing.chio"
            || quote.billing_unit != "1k_tokens"
            || quote.quoted_units != 10
            || quote.expires_at != Some(expires)
            || !(quote.issued_at..expires).contains(&verified.evaluated_at())
        {
            return Err(mismatch());
        }
        Ok(LocalProfile::Quoted(selection))
    }

    pub(super) fn matches(self, request: &ToolCallRequest) -> bool {
        request
            .governed_intent
            .as_ref()
            .and_then(|intent| intent.metered_billing.as_ref())
            .is_some_and(|metered| {
                let cost = &metered.quote.quoted_cost;
                self.0
                    .permits(&request.request_id, cost.units, &cost.currency)
            })
    }
}

impl TestAdmissionEnrollment {
    pub(in crate::kernel) fn enroll_quoted_local(
        &self,
        input: EnrollmentInput<'_>,
        verified: &VerifiedCapability,
        expected_intent: &GovernedTransactionIntent,
    ) -> Result<(), KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let profile = CheckedQuote::check(Case::Five, expected_intent, request, verified)?;
        self.enroll(
            kernel,
            snapshot,
            (policy, profile, None),
            request,
            verified,
            subject,
        )
    }

    pub(in crate::kernel) fn enroll_unsupported_quote_local(
        &self,
        input: EnrollmentInput<'_>,
        verified: &VerifiedCapability,
        expected_intent: &GovernedTransactionIntent,
    ) -> Result<(), KernelError> {
        let EnrollmentInput {
            kernel,
            snapshot,
            policy,
            request,
            subject,
        } = input;
        let profile = CheckedQuote::check(Case::Unsupported, expected_intent, request, verified)?;
        self.enroll(
            kernel,
            snapshot,
            (policy, profile, None),
            request,
            verified,
            subject,
        )
    }
}

#[test]
fn positive_and_refusal_quotes_have_disjoint_operation_and_amount_profiles() {
    for (id, units, currency, positive, refusal) in [
        ("review-payment-quote-five", 5, "USD", true, false),
        ("review-payment-unsupported-quote", 100, "USD", false, true),
        ("review-payment-unsupported-quote", 5, "EUR", false, true),
        ("review-payment-unsupported-quote", 5, "USD", false, false),
        ("review-payment-quote-five", 5, "EUR", false, false),
        ("review-payment-quote-five", 100, "USD", false, false),
        ("review-payment-unsupported-quote", 100, "EUR", false, false),
        ("review-payment-prepaid", 5, "USD", false, false),
    ] {
        assert_eq!(Case::Five.permits(id, units, currency), positive);
        assert_eq!(Case::Unsupported.permits(id, units, currency), refusal);
    }
}
