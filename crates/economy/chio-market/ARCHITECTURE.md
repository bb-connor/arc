# chio-market architecture

## Responsibility and boundary

The crate defines liability-market records and validates their relationships.
It also provides `quote_and_bind` and `BoundPolicy::file_claim` for a host
that supplies pricing inputs, trusted keys, receipt lookup and settlement
submission. The host owns provider discovery, current policy, persistence
and rail execution.

## Market records

| Module | Responsibility |
| --- | --- |
| `provider.rs` | Provider records, jurisdiction policies, coverage classes and support flags. |
| `quote.rs` | Quote requests, responses, terms and delegated pricing authority. |
| `placement.rs` | Placement, bound coverage and automatic binding decisions. |
| `workflow.rs` | Market workflow queries and report rows. |
| `claim.rs` | Claim packages, provider responses, disputes and adjudications. |
| `settlement.rs` | Payout and settlement instructions, receipts, approval roles and reconciliation. |
| `insurance_flow.rs` | Premium binding, receipt verification and claim submission. |
| `error.rs` | Market validation errors and classified errors from host services. |

`LiabilityProviderReport::validate` checks the declared jurisdiction
policies, coverage classes, currencies, quote lifetimes and normalized
jurisdiction uniqueness. `LiabilityProviderSupportBoundary` defaults to a
curated registry. Automatic trust admission, permissionless federation and
bound coverage start disabled. Provider records alone cannot establish
insurer status.

## Signed artifact verification

The host must authenticate the outer signed export and validate its body.
`SignedExportEnvelope::verify` looks up the signing role for the payload
schema and resolves the signer's `KeyId` through the host's
`RoleKeyResolver`. The resolved key must match the ID and verify the
signature. Body validators that consume nested signed records verify each
required child independently.

| Registered role | Market artifacts |
| --- | --- |
| `Capability` | Pricing authority, auto-bind decision, claim adjudication, payout instruction and settlement instruction. |
| `TrustServiceAttestation` | Provider, quote request and response, placement, bound coverage, claim package, response and dispute, payout receipt and settlement receipt. |

An automatic binding decision must link the pricing authority and quote
response to the same signed request. An issued placement must match that
response, and the coverage must match that placement. Statement references
bind the schema, signer ID and canonical body. Re-signing an unchanged
statement with the same key preserves its reference.

For adjudication, `validate_against_roster` additionally checks the named
adjudicator, decision rule and roster anchor against host policy. For
settlement, `validate_with_capital_authority` checks the configured
`TrustedCapitalAuthority` against the settlement approval chain, the
nested capital instruction and any nonempty loss-event approval chain.
A valid signature alone cannot establish these operator permissions.

## Policy and receipt-backed claims

1. `quote_and_bind` obtains `PremiumInputs` from a `PremiumSource` and
   invokes fiscal pricing using the host's `FiscalResolver`. A successful
   quote becomes an active policy. The default coverage is 100 times
   the quoted premium, saturating at `u64::MAX`. Expiry arithmetic is checked.
2. `file_claim` validates claim fields and policy identity. The policy must
   be active at the supplied time, from its effective time up to but
   excluding expiry. The requested currency must match the coverage.
3. The host's `ReceiptEvidenceSource` returns the canonical receipt body,
   claimed digest, signer ID and signature for each receipt ID. The verifier
   bounds the input, recomputes SHA-256 over the bytes, checks the supplied
   digest against the fingerprint, decodes the canonical body, validates
   its semantics and recomputes the receipt ID.
4. The body signer must match the returned signer ID. The caller supplies a
   separate `RoleKeyResolver` for the `Receipt` role. The verifier checks the
   resolved key ID and verifies the wrapped receipt signing body. Missing
   or invalid receipt evidence prevents submission.
5. The payable amount is the smaller of the requested amount and coverage.
   The flow submits a validated request through `ClaimSettlementSink` and
   returns its settlement reference on approval. Receipt lookup failures
   produce classified denials. Sink failures return an error to the host.

The host must establish each receipt's relevance to the incident. The crate
has no retained claim replay ledger or rail client. Hosts coordinate
idempotent submission, durable retention and confirmation of final settlement.

## Verification

`src/tests.rs` and its child modules exercise provider, quote, placement,
claims and settlement records, including independently verified nested
signatures and approval chains. `tests/insurance_flow.rs` uses fiscal
fixtures, in-memory receipt sources and capturing sinks. These fixtures
exercise library decisions without establishing a live insurer relationship
or settlement finality.

[README](README.md)
