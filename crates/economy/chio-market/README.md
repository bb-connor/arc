# chio-market

`chio-market` defines liability providers, quotes, placements, coverage,
claims, payouts and settlement records. It also provides a policy flow for
hosts that supply fiscal pricing, receipt evidence, trusted verification keys
and a settlement destination.

## Usage

The default coverage limit is 100 times the quoted premium in minor units.
This example computes the limit for a $2.50 premium.

```rust
use chio_market::CoverageLimit;

let coverage = CoverageLimit::default_from_premium(250, "usd");
let amount = coverage.to_monetary();
assert_eq!(amount.units, 25_000);
assert_eq!(amount.currency, "USD");
```

This calculation alone does not bind a policy. Call `quote_and_bind` with a
`PremiumSource` and a `chio_fiscal::FiscalResolver` to price and bind
coverage. To file a claim, pass the policy its evidence, the current time,
a receipt store, a settlement sink and a separately configured key resolver.

```rust
use chio_market::{
    crypto::RoleKeyResolver, BoundPolicy, ClaimDecision, ClaimEvidence,
    ClaimSettlementSink, InsuranceFlowError, ReceiptEvidenceSource,
};

pub fn submit_claim(
    policy: &BoundPolicy,
    evidence: &ClaimEvidence,
    now: u64,
    receipts: &dyn ReceiptEvidenceSource,
    sink: &dyn ClaimSettlementSink,
    keys: &dyn RoleKeyResolver,
) -> Result<ClaimDecision, InsuranceFlowError> {
    policy.file_claim(evidence, now, receipts, sink, keys)
}
```

An approved claim calls the sink. Inspect the returned `ClaimDecision` for
approval or denial and handle submission errors separately.

## Guarantees and limits

- `quote_and_bind` rejects missing identity or scope, zero duration,
  unavailable premium inputs, pricing refusal and expiry overflow.
- `file_claim` checks policy identity, status, time window and currency.
  Every supporting receipt must match its fingerprint and verify under a
  trusted `Receipt` key. The settlement amount cannot exceed coverage.
- For signed market artifacts, verify the outer envelope and validate its
  body. Validators that accept a `RoleKeyResolver` check nested signatures
  under the registered roles for those artifacts.
- Hosts determine whether the evidence supports the incident. They also
  manage provider admission, durable state, duplicate submissions and
  settlement reconciliation. A sink reference alone cannot prove finality.

Provider support defaults to a curated registry with automatic trust
admission, permissionless federation and bound coverage disabled.

## Related

- [Architecture](ARCHITECTURE.md)
- [Commerce evidence and authority](../../../spec/PROTOCOL.md#644-commerce-order-and-settlement-family)
- [Underwriting](../chio-underwriting/README.md)
- [License](../../../LICENSE)
