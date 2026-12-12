# F2 trust-service-capability: body freeze, tranche 2

This tranche 2 card covers 29 wrapper ids from the trust service. The production calls on main share an authority key. The cutover separates signed facts from decisions and instructions per the final w1b rulings in `role-table-ruled.md`. See `freeze-README.md` for the shared step.

Status: Final per author; not yet reviewed by the steward.

- **T2 rows covered (by id, not by directory):** T2-8 (`market/`, `credit/`, 24 ids), T2-12 (`underwriting/`, 2 ids), T2-11 (`runtime-attestation/`, 2 ids), T2-5 (`kernel/behavioral-feed`, 1 id). This slice cuts across four T2 rows. See section 5 and S-TS2.
- **Waves served:** the freeze must land before wave 3. Wave 3 holds the first verifiers of these ids: `chio-market` checks the embedded artifacts, `chio-credentials` checks the financial bundle, `chio-kernel` builds the behavioral feed body. Wave 5 holds the only signer, `chio-control-plane`. Wave 6 (products) owns `chio-underwriting` and `chio-appraisal` [U wave per crate; freeze-README T2 table].
- **Owning crate (convention 5):** `chio-control-plane` (`TC`). Every production signing call for all 29 ids is in `TC`. The body structs live in `chio-market`, `chio-credit`, `chio-underwriting`, `chio-appraisal` and `chio-kernel`. Their wave cards change the Rust to match (rule 9).
- **Ref:** `origin/main` 2949907fc5. Evidence tags:
  - [V] I read it on that ref.
  - [R] it is in a plan document.
  - [U] I did not read it.

Abbreviations:

| Abbreviation | Path |
|---|---|
| `TC` | `crates/platform/chio-control-plane/src/trust_control` |
| `MK` | `crates/economy/chio-market/src` |
| `CD` | `crates/economy/chio-credit/src` |
| `CAE` | `CD/credit/capital_and_execution` |
| `UW` | `crates/economy/chio-underwriting/src` |
| `AP` | `crates/economy/chio-appraisal/src` |
| `KR` | `crates/kernel/chio-kernel/src/operator_report` |
| `CT` | `crates/core/chio-core-types/src` |
| `CR` | `crates/trust/chio-credentials/src` |
| `SW` | `spec/schemas/chio-wire/v1` |

## 1. Goal

Freeze the 29 bodies so they meet these conditions:

- No body carries a signature, a public key or a hex key.
- No identity anywhere in the chain covers signature bytes.
- Each body is closed with `additionalProperties: false`. Every member has a type and a bound.
- Sign each `SignedExportEnvelope` v2 with the pinned key for the schema’s exact role in section 3.1.1.

The central change is F-1. Fourteen of the 15 market bodies, plus provider-risk-package, capital-instruction and capital-allocation, embed whole signed envelopes of earlier artifacts. The deepest chain is 13 levels with 21 embedded signatures [V schema walk]. These embeds become body-digest references (section 3.1.3). The fallback is in S-TS1.

## 2. Branch

`pq/freeze-f2-trust-service-capability`. Branch it from `project/pq-cutover` after the freeze-README section 4 shared step and after w1a and w1b. Open one PR into `project/pq-cutover`.

## 3. Files and crates

### 3.0 Files touched

Every body schema below is generator-owned [V `spec/schemas/signed-artifact-schemas.json`, one `artifacts` entry per id, none with `envelopeSchemaFile`]. Rule 8 therefore applies. The card edits only:

- the id's `overrides` in `spec/schemas/signed-artifact-schemas.json`;
- its examples under `spec/schemas/signed-artifact-examples/<id>/`.

The schema file itself is rewritten by `gen-signed-artifact-schemas.py`.

| File | Change |
|---|---|
| `spec/schemas/signed-artifact-schemas.json` | Replace the `overrides` of all 29 entries. Each top-level member pointer gets a `$ref` into the defs file below, or an inline closed schema. Delete the existing open overrides (`{"type":"array","items":{"type":"object"}}`) at:<br>- `chio.behavioral-feed.v1` `/receipts`<br>- `chio.credit.scorecard.v1` `/dimensions`<br>- `chio.market.quote-request.v1`, 4 pointers<br>- the other market ids and `credit.exposure-ledger` / `provider-risk-package` [V] |
| `SW/credit/trust-service-defs.v1.schema.json` | **Add.** Hand-owned shared defs (section 3.1.2), not listed under `artifacts`. Location is proposed; see S-TS6. |
| `SW/market/{auto-bind,bound-coverage,claim-adjudication,claim-dispute,claim-package,claim-payout-instruction,claim-payout-receipt,claim-response,claim-settlement-instruction,claim-settlement-receipt,placement,pricing-authority,provider,quote-request,quote-response}.schema.json` | Gen (15 files) |
| `SW/credit/{exposure-ledger,scorecard,bond,facility,loss-lifecycle,provider-risk-package,capital-book,capital-instruction,capital-allocation}.schema.json` | Gen (9 files) |
| `SW/underwriting/{decision,policy-input}.schema.json` | Gen (2 files) |
| `SW/runtime-attestation/{appraisal-report,appraisal-result}.schema.json` | Gen (2 files) |
| `SW/kernel/behavioral-feed.schema.json` | Gen (1 file) |
| `spec/schemas/signed-artifact-examples/<id>/freeze-1.json` (29) and `freeze-2.json` (the 17 ids with optional members or refs) | **Add**, hand-written. Delete the existing `captured-*.json` for these ids: they embed classical envelopes and float scores (freeze-README section 5). |
| `SW/{market,credit,underwriting,runtime-attestation,kernel}/examples/schemas.json` | Add or extend the stem-to-schema map (freeze-README section 4 step 4). `kernel/` is shared with T2-5. |
| `SW/<family>/examples/valid/<stem>-freeze-1.json` (29) | **Add** |
| `SW/<family>/examples/invalid/<stem>-<case>.json` and `invalid-expectations.json` | **Add.** The cases are per id in (g). |
| `scripts/schema-encoding-sites.json` | Remap these sites to `keyId`:<br>- every `signerKey`, `subjectKey`, `issuerKey` and `latestFacility.signerKey` site of these 29 files;<br>- the `signature` sites of the embedded envelopes. The reference form deletes those sites outright. |
| `spec/schemas/registry.json`, `MANIFEST.sha256`, README block | Regenerated, never hand-edited (rule 8) |
| `spec/schemas/COVERAGE.md` | One row per added defs file if S2(b) is ruled |
| `_generated` outputs (Rust, TS, Go, Python) | Regenerated by `cargo xtask codegen` (section 8) |

No Rust is edited by hand in this PR (rule 9). `spec/wire-schemas.lock` does not change because no identifier constant changes.

### 3.1 Shared facts

#### 3.1.1 Envelope

All 29 bodies are signed as `SignedExportEnvelope<T>` [V `CT/receipt/lineage.rs:456-512`]. On main the envelope is:

- `#[serde(rename_all = "camelCase", deny_unknown_fields)]` with members `{body, signer_key: PublicKey, signature}`;
- `sign` at `:481`, `sign_with_backend` at `:492`, and `verify_signature(pinned)`.

Convention 1 replaces it with:

```json
{ "body": <T>, "signer": "<keyId>", "signature": "<signature>" }
```

- `additionalProperties: false`. `signer` is a `$ref` to `crypto-encodings.v1.schema.json#/$defs/keyId` and `signature` to `#/$defs/signature`.
- The signature is wrapper v2 over the canonical body under `T::SCHEMA_ID`.
- Derive the required role from the expected schema id in the table below. Require `ensure_schema_role` and resolve `signer` through the issuing service’s pinned `RoleKeyResolver` for that role. Refuse unknown ids, other roles and keys reused across roles.
- This card adds no envelope schema file. The envelope is shared and is frozen once with `SignedExportEnvelope` (S-TS9).

**Cutover role partition** [R, checked against `4a714068aa`, `signed_artifact/roles.rs`]. The 20 facts here plus the five in `f2-control-plane-registry` sections 3.2 to 3.6 give all 25 TrustServiceAttestation rows. The nine Capability rows here include five money-moving instructions and four decisions. Counts refer to this w1b revision.

| Expected schema id | Required role |
|---|---|
| `chio.behavioral-feed.v1` | `TrustServiceAttestation` |
| `chio.market.quote-request.v1` | `TrustServiceAttestation` |
| `chio.market.quote-response.v1` | `TrustServiceAttestation` |
| `chio.market.pricing-authority.v1` | `Capability` |
| `chio.market.placement.v1` | `TrustServiceAttestation` |
| `chio.market.bound-coverage.v1` | `TrustServiceAttestation` |
| `chio.market.auto-bind.v1` | `Capability` |
| `chio.market.claim-package.v1` | `TrustServiceAttestation` |
| `chio.market.claim-response.v1` | `TrustServiceAttestation` |
| `chio.market.claim-dispute.v1` | `TrustServiceAttestation` |
| `chio.market.claim-adjudication.v1` | `Capability` |
| `chio.market.claim-payout-instruction.v1` | `Capability` |
| `chio.market.claim-payout-receipt.v1` | `TrustServiceAttestation` |
| `chio.market.claim-settlement-instruction.v1` | `Capability` |
| `chio.market.claim-settlement-receipt.v1` | `TrustServiceAttestation` |
| `chio.market.provider.v1` | `TrustServiceAttestation` |
| `chio.credit.exposure-ledger.v1` | `TrustServiceAttestation` |
| `chio.credit.scorecard.v1` | `TrustServiceAttestation` |
| `chio.credit.facility.v1` | `TrustServiceAttestation` |
| `chio.credit.bond.v1` | `TrustServiceAttestation` |
| `chio.credit.loss-lifecycle.v1` | `Capability` |
| `chio.credit.provider-risk-package.v1` | `TrustServiceAttestation` |
| `chio.credit.capital-book.v1` | `TrustServiceAttestation` |
| `chio.credit.capital-instruction.v1` | `Capability` |
| `chio.credit.capital-allocation.v1` | `Capability` |
| `chio.underwriting.policy-input.v1` | `TrustServiceAttestation` |
| `chio.underwriting.decision.v1` | `Capability` |
| `chio.runtime-attestation.appraisal-report.v1` | `TrustServiceAttestation` |
| `chio.runtime-attestation.appraisal-result.v1` | `TrustServiceAttestation` |

Use distinct enrolled seeds from `RoleSeedDirectory`. No fallback from a missing attestation seed to the kernel key. Resolve each referenced artifact under its own role, even when the outer envelope has a different role.

Production signer for all 29 ids on the main baseline only [V]:

- The key comes from `load_behavioral_feed_signing_keypair` (`TC/underwriting_and_support/policy_support.rs:655-683`). It returns `SqliteAuthorityInspection::local_keypair()` (`:676-679`) or `load_existing_authority_keypair` (`:663`).
- Signing calls:
  - `TC/reports.rs:118` (feed), `:129-130` (appraisal report), `:141-142` (appraisal result), `:304`, `:505`, `:517`, `:550`, `:597`;
  - `TC/credit_and_loss.rs:44, 58, 608, 1135`; `TC/credit_and_loss/loss_lifecycle.rs:610`;
  - `TC/capital_and_liability.rs:1297`;
  - `TC/capital_and_liability/liability.rs:53, 109, 191, 247, 343, 499, 526, 538, 568, 589, 610, 632, 655, 676, 705, 727`;
  - `TC/capital_and_liability/liability/providers.rs:12-19`;
  - `TC/underwriting_and_support.rs:992, 1003, 1137, 1173`.

#### 3.1.2 Shared defs (`trust-service-defs.v1.schema.json`)

Integers follow convention 2 and strings follow convention 3. Each def is closed (`additionalProperties: false`). Each array has `maxItems` with its reason.

| Def | Schema | Source on main |
|---|---|---|
| `u53` | `{"type":"integer","minimum":0,"maximum":9007199254740991}` | every `u64` and `usize` below |
| `bps` | `{"type":"integer","minimum":0,"maximum":10000}` | `u16` bps members, `CD/lib.rs:580-582, 778-779` |
| `ident` | string, `minLength` 1, `maxLength` 256 | ids, names, refs |
| `text` | string, `maxLength` 4096 | description, note, narrative, reason, rationale |
| `url` | string, `minLength` 1, `maxLength` 2048 | `providerUrl`, `locator` |
| `currency` | `{"type":"string","pattern":"^[A-Z]{3}$"}` | `validate_currency_code`, `MK/lib.rs:123-135` [V] |
| `monetaryAmount` | `{units: u53, currency: currency}`, both required | `CT/capability/scope.rs:85-92` [V]. Already `deny_unknown_fields`. |
| `sha256Hex` | `{"type":"string","pattern":"^[0-9a-f]{64}$"}` | `latestEvidenceSha256`, `digestSha256`, `evidenceSha256`. These are SHA-256 of evidence, not key ids, so they keep 64 hex. |
| `artifactRef` | `{schema: const, bodyDigest: sha256Hex, signer: keyId}`, all required | **new**, section 3.1.3 |
| `reportQuery` | `{capabilityId?: ident, agentSubject?: agentSubject, toolServer?: ident, toolName?: ident, since?: u53, until?: u53, receiptLimit?: integer 1..200}` | `KR/queries.rs:195-213`; `UW/lib.rs:290-305`. 200 is `MAX_BEHAVIORAL_FEED_RECEIPT_LIMIT` (`KR/constants.rs:8`) and `MAX_UNDERWRITING_RECEIPT_LIMIT` (`UW/lib.rs:69`). `read_context` is `#[serde(skip)]` (`queries.rs:211-212`) and is not on the wire. |
| `exposureQuery` | `reportQuery` plus `decisionLimit?: integer 1..200` | `CD/lib.rs:133` [R]; `MAX_EXPOSURE_LEDGER_*_LIMIT = 200` (`CD/lib.rs:100-101`) |
| `providerRiskQuery` | `exposureQuery` plus `recentLossLimit?: integer 1..25` | `CD/risk_reports.rs:457` [V]; `MAX_CREDIT_PROVIDER_LOSS_LIMIT = 25` (`CD/lib.rs:106`) |
| `capitalBookQuery` | `reportQuery` minus `decisionLimit`, plus `facilityLimit?`, `bondLimit?`, `lossEventLimit?`, each integer 1..100 | `CD/credit/capital_book_query.rs:5-26` [V]; 100 is `CD/lib.rs:102-104` |
| `agentSubject` | `keyId` if S-TS4 rules it a key. Otherwise `ident`. | [U] |
| `capitalExecutionRole` | enum `operator_treasury, external_capital_provider, agent_counterparty, liability_provider, reinsurer, facility_provider, custodian` | `CAE/capital_execution.rs:15-23` [V] |
| `capitalBookRole` | enum `operator_treasury, external_capital_provider, agent_counterparty` | `CAE/capital_book.rs:12-16` |
| `capitalBookSourceKind` | enum `facility_commitment, reserve_book` | `CAE/capital_book.rs:5-8` |
| `capitalExecutionWindow` | `{notBefore: u53, notAfter: u53}`. The Rust check carries `notBefore <= notAfter`, because typify drops conditionals. | `CAE/capital_execution.rs:53-55` |
| `capitalExecutionRail` | `{kind: enum manual, api, ach, wire, ledger, sandbox, web3; railId: ident; custodyProviderId: ident; sourceAccountRef?: ident; destinationAccountRef?: ident; jurisdiction?: ident}` | `:27-35, 60-69` |
| `capitalExecutionObservation` | `{observedAt: u53, externalReferenceId: ident, amount: monetaryAmount}` | `:74-77` |
| `capitalExecutionAuthorityStep` | `{role: capitalExecutionRole, principalId: ident, approvedAt: u53, expiresAt: u53, authorityProofRef: artifactRef (schema const chio.credit.capital-authority-step-proof.v1), note?: text}`. Main embeds `authority_proof: SignedCapitalExecutionAuthorityStepProof`, a whole envelope signed by a `Subject`-role capital authority key. Its body `{schema, role, principalId, approvedAt, expiresAt}` (`CD/credit/capital_execution_authority.rs:5-10`) is not this card's id (role-table-ruled line 313 [R]). | `CD/credit/capital_execution_authority.rs:18-26` [V] |
| `exposureEvidenceRef` | `{kind: enum receipt, settlement_reconciliation, metered_billing_reconciliation, underwriting_decision; referenceId: ident; observedAt?: u53; locator?: url}` | `CD/lib.rs:228-234` |
| `scorecardEvidenceRef` | `{kind: enum receipt, settlement_reconciliation, underwriting_decision, reputation_inspection, compliance_score, exposure_ledger, credit_bond, credit_loss_lifecycle; referenceId; observedAt?; locator?}` | `CD/lib.rs:416-435` |
| `capitalBookEvidenceRef` | `{kind: enum credit_facility, credit_bond, credit_loss_lifecycle, commerce_order, receipt, settlement_reconciliation; referenceId; observedAt?; locator?}` | `CAE/capital_book.rs:32-49` |
| `underwritingEvidenceRef` | `{kind: enum receipt, reputation_inspection, certification_artifact, runtime_assurance_evidence, settlement_reconciliation, metered_billing_reconciliation, shared_evidence_reference; referenceId; observedAt?; digestSha256?: sha256Hex; locator?: url}` | `UW/lib.rs:122-143` |
| `exposureCurrencyPosition` | `{currency; governedMaxExposureUnits, reservedUnits, settledUnits, pendingUnits, failedUnits, provisionalLossUnits, recoveredUnits, quotedPremiumUnits, activeQuotedPremiumUnits: u53}` | `CD/lib.rs:263-273` |
| `exposureSummary` | `{matchingReceipts, returnedReceipts, matchingDecisions, returnedDecisions, activeDecisions, supersededDecisions, actionableReceipts, pendingSettlementReceipts, failedSettlementReceipts: u53; currencies: currency[] (maxItems 64, uniqueItems); mixedCurrencyBook, truncatedReceipts, truncatedDecisions: bool}` | `CD/lib.rs:333-346`. 64 is proposed: ISO 4217 has about 180 codes, and a book holding more than 64 is refused. |
| `scorecardSummary` | `{matchingReceipts, returnedReceipts, matchingDecisions, returnedDecisions: u53; currencies: currency[] (64); mixedCurrencyBook: bool; confidence: enum low, medium, high; band: enum prime, standard, guarded, probationary, restricted; overallScoreBps: bps (**was `overallScore` f64**); anomalyCount: u53; probationary: bool}` | `CD/lib.rs:505-516` |
| `runtimeAssuranceTier`, `attestationVerifierFamily` | `$ref` to the T2-11 defs | `CT/capability/runtime_attestation.rs:17`, `CT/runtime_attestation.rs:25` [U values] |
| `certificationState` | enum `active, superseded, revoked, not_found, unavailable` | `UW/lib.rs:157-163` |
| `complianceEvidence` | `{schema: ident; agentId: ident; score: integer 0..4294967295; generatedAt; totalReceipts; denyReceipts; observedCapabilities; revokedCapabilities: u53; attestationAgeSecs?: u53}` | `UW/lib.rs:275-286`. `score` is `u32`. A tighter bound is [U]. |
| `reputationEvidence` | `{subjectKeyId: keyId (**was `subjectKey` hex String**); effectiveScoreBps: bps (**was `effectiveScore` f64**); probationary: bool; resolvedTier?: ident; importedSignalCount, acceptedImportedSignalCount: u53 (**was `usize`**)}` | `UW/lib.rs:229-237`; `KR/behavioral_analysis.rs:62-70` (same shape) |
| `receiptRowMeta` | `$ref` to the T2-5/T2-6 defs for `Decision`, `SettlementStatus`, `SettlementReconciliationState`, `FinancialBudgetAuthorityReceiptMetadata`, `GovernedTransactionReceiptMetadata`, `GovernedTransactionDiagnostics`, `MeteredBillingEvidenceRecord`, `MeteredBillingReconciliationState`, `EvidenceChildReceiptScope`, `EvidenceExportQuery`, `SharedEvidenceReferenceSummary` | kernel and receipt types [U, not read] |

Market defs (`MK`, all `#[serde(rename_all = "camelCase")]`, none `deny_unknown_fields` [V]):

| Def | Members | Source |
|---|---|---|
| `coverageClass` | enum `tool_execution, data_breach, financial_loss, professional_liability, regulatory_response` | `MK/provider.rs` [V] |
| `evidenceRequirement` | enum `behavioral_feed, underwriting_decision, credit_provider_risk_package, runtime_attestation_appraisal, certification_artifact, credit_bond, authorization_review_pack` | `MK/provider.rs` [V] |
| `providerPolicyReference` | `{providerId, providerRecordId, displayName, jurisdiction: ident; coverageClass; currency; requiredEvidence: evidenceRequirement[] (maxItems 7, uniqueItems: one per enum value); maxCoverageAmount?: monetaryAmount; claimsSupported: bool; quoteTtlSeconds: u53; boundCoverageSupported: bool}` | `MK/quote.rs:34` |
| `liabilityQuoteTerms` | `{quotedCoverageAmount, quotedPremiumAmount: monetaryAmount; quotedDeductibleAmount?: monetaryAmount; expiresAt: u53}` | `MK/quote.rs:220` |
| `claimEvidenceRef` | `{kind: enum bound_coverage, exposure_ledger, credit_bond, credit_loss_lifecycle, receipt, claim_response, claim_dispute; referenceId: ident; observedAt?: u53; locator?: url}` | `MK/claim.rs:30` |
| `settlementRoleBinding` | `{role: capitalExecutionRole; partyId: ident; jurisdiction?: ident; note?: text}` | `MK/settlement.rs:52` |

Shared array bounds:

| Array | maxItems | Reason |
|---|---|---|
| Report row arrays | 200 | The query limit constants above |
| `evidenceRefs` everywhere | 256 | Proposed. No constant on main [V grep of `MAX_*` in `CD`, `MK`, `UW`]. 256 is above every fixture count [U] and caps a body at about 600 KB of refs. |
| `findings` and `anomalies` | 64 | Proposed. Each reason-code enum has at most 14 values (`CD/risk_reports.rs:31-45`) and each code has at most a few occurrences. |
| `authorityChain` | 16 | Proposed. 7 roles, and each role signs at most twice. |
| `instructionDrafts` | 32 | Proposed |
| `receiptIds` | 200 | Matches the receipt limit |

#### 3.1.3 Embedded artifacts become references (F-1)

On main, these members are a whole `SignedExportEnvelope<U>` carrying another artifact's `body`, `signerKey` and `signature`:

- `MK/quote.rs`, `placement.rs`, `claim.rs`, `settlement.rs`;
- `CD/risk_reports.rs:659-660`;
- `authorityProof` in `capitalExecutionAuthorityStep`.

The schema walk counts embedded envelopes per body (count, maximum depth):

| Body | Embedded envelopes | Maximum depth |
|---|---|---|
| quote-request | 4 | 2 |
| quote-response | 5 | 3 |
| pricing-authority | 8 | 3 |
| placement | 6 | 4 |
| auto-bind | 15 | 4 |
| bound-coverage | 7 | 5 |
| claim-package | 11 | 6 |
| claim-response | 12 | 7 |
| claim-dispute | 13 | 8 |
| claim-adjudication | 14 | 9 |
| claim-payout-instruction | 17 | 10 |
| claim-payout-receipt | 18 | 11 |
| claim-settlement-instruction | 20 | 12 |
| claim-settlement-receipt | 21 | 13 |

Source: [V] `tsc/*.json`. The counts include `latestFacility.signerKey` and `authorityProof`.

Frozen form. Each such member is renamed `<name>Ref` and becomes:

```json
{ "schema": "<inner schema id, const>", "bodyDigest": "<64 hex>", "signer": "<keyId>" }
```

- `bodyDigest` is the inner artifact's identity (d): SHA-256(`"chio.<family>.<artifact>.body-digest.v1"` || 0x00 || canonical inner body).
- `signer` is the inner envelope's `signer`.
- The inner signed artifacts travel beside the outer one in an unsigned transport bundle, not inside the signed body. The bundle lives outside convention 1's envelope; the wave card defines it (S-TS9).
- A verifier refuses unless all of these hold for every ref:
  1. It holds an inner envelope whose `schema` equals `ref.schema`.
  2. The envelope verifies under the role that id takes (section 3.1.1 for the 29 ids here, `Subject` for `capital-authority-step-proof`).
  3. The recomputed body digest equals `ref.bodyDigest`.
  4. The envelope `signer` equals `ref.signer`.

  The verifier then uses the parsed inner body that it verified (Review bar 8).

Why: each embed puts about 9.6 KB of `pk1.` and `sig1.` text into the outer body (3460 + 6175 characters, freeze-README rule 2). It also makes the outer wrapper digest and any body digest cover inner signature bytes (rule 5).

`claim-settlement-receipt` would carry about 21 x 9,635 = 202 KB of key and signature text. A digest over the outer body would change with every hedged re-signature of any of the 21 inner artifacts.

#### 3.1.4 Applies to every id

1. **`keys` placement (c):** the body has no `keys` table and holds no public key. The only key reference in the envelope is `signer: keyId`. Key references inside a body are `keyId` (subject) or `artifactRef.signer`.
2. **`schema` member:** `{"const": "<id>"}`. It is kept: the Rust bodies carry it and validate it [V e.g. `MK/claim.rs:61`].
3. **Closed objects:** every body and nested object has `additionalProperties: false`. The Rust body structs gain `#[serde(deny_unknown_fields)]`; on main none has it [V every struct cited]. Optional members keep `skip_serializing_if`. A `null` value is refused: the schema gives no `null` type.
4. **Generated wire type (f):**
   - typify emits `deny_unknown_fields` from `additionalProperties: false`.
   - No frozen body holds a signature after 3.1.3, so a generated body type may derive `Hash`/`Ord`.
   - The envelope holds `signature`. Each `SignedExportEnvelope<T>` alias needs `static_assertions::assert_not_impl_any!(SignedX: Hash, Ord, PartialOrd)`. On main the envelope derives only `PartialEq, Eq` [V `lineage.rs:456`], and the assertion pins that.
   - typify drops `if`/`then`. These Rust checks are not in the schema: `notBefore <= notAfter`, `effectiveFrom < effectiveUntil`, "`quotedTerms` present iff `disposition = quoted`", and "`awardedAmount` present iff outcome is not `provider_upheld`".
5. **Floats:** every `f64` becomes an integer. Each is a finding (F-4). Each is renamed with a `Bps` suffix, scale 0..10000 for a 0..1 value. The scale is S-TS3.
6. **Common negative tests** (N1 to N7). Each runs as a schema invalid example `{path, keyword}` and as a Rust serde test in the owning wave:
   - N1 `<id>_rejects_unknown_member` (`/x`, `additionalProperties`)
   - N2 `<id>_rejects_signer_key_member` (envelope `/signerKey`, `additionalProperties`)
   - N3 `<id>_rejects_wrong_schema_const` (`/schema`, `const`)
   - N4 `<id>_rejects_integer_above_2_pow_53` (`/issuedAt` or `/generatedAt`, `maximum`)
   - N5 `<id>_rejects_overlong_identifier` (first `ident` member, `maxLength`)
   - N6 `<id>_rejects_signature_from_wrong_role` (Rust only; the resolver refuses)
   - N7 `<id>_body_digest_ignores_signature` (Rust only): sign the same body twice with hedging, then assert the identities are equal and the signatures differ.

   For each `artifactRef` member the tests add:
   - R1 `<id>_<member>_ref_rejects_embedded_envelope` (`/<member>Ref/body`, `additionalProperties`)
   - R2 `<id>_<member>_ref_rejects_bad_digest` (`/<member>Ref/bodyDigest`, `pattern`)
   - R3 `<id>_<member>_ref_wrong_schema` (`const`)
   - R4 `<id>_<member>_ref_digest_mismatch_refused` (Rust, verifier)
   - R5 `<id>_<member>_ref_signer_mismatch_refused` (Rust)

   For each float site: F1 `<id>_rejects_float_score` (`/…Bps`, `type`). For each `keyId` site: K1 `<id>_rejects_hex_key_of_wrong_length` and K2 `<id>_rejects_pk1_text_as_key_id` (`pattern`).
7. **Binding members (e)**, defaults for every id unless its subsection says otherwise:
   - *Audience:* absent. Verifiers pin the issuing service and the role for each id. Wrapper v2 binds the schema id, so a body cannot be replayed as another id.
   - *Purpose:* carried by the schema id.
   - *Sequence:* absent. A `supersedes*Id` chain stands in where it exists.
   - *Expiry:* present only where main has it.
   - *Subject KeyId:* present where main has a subject key.

### 3.2 `chio.behavioral-feed.v1`

(a) Role `TrustServiceAttestation`. Body `BehavioralFeedReport`, `KR/behavioral_analysis.rs:130-145`. `SCHEMA_ID` is at `:263` [R]. Signed at `TC/reports.rs:103-118`.

(b) Members:

| Member | Type | Bound | Req | Change from main |
|---|---|---|---|---|
| `schema` | const | | yes | |
| `generatedAt` | integer | u53 | yes | |
| `filters` | `reportQuery` | | yes | Main schema requires only `receiptLimit` and admits nothing else [V `tsc`]. Now every optional member is admitted. |
| `privacy.matchingReceipts`, `.returnedReceipts` | integer | u53 | yes | |
| `privacy.directEvidenceExportSupported`, `.proofsComplete` | boolean | | yes | |
| `privacy.childReceiptScope` | `EvidenceChildReceiptScope` | `$ref` T2-5 | yes | [U] |
| `privacy.exportQuery` | `EvidenceExportQuery` | `$ref` T2-5 | yes | Main schema has only `readBoundary.kind` [V]. [U] |
| `privacy.exportScopeNote` | string | text | no | Missing from the main schema [V] |
| `decisions.{allowCount, denyCount, cancelledCount, incompleteCount}` | integer | u53 | yes | `:18-23` |
| `settlements.{pendingReceipts, settledReceipts, failedReceipts, notApplicableReceipts, actionableReceipts, reconciledReceipts}` | integer | u53 | yes | `:27-34` |
| `governedActions.{governedReceipts, approvalReceipts, approvedReceipts, commerceReceipts, maxAmountReceipts}` | integer | u53 | yes | `:38-44` |
| `meteredBilling.{meteredReceipts, evidenceAttachedReceipts, missingEvidenceReceipts, overQuotedUnitsReceipts, overMaxBilledUnitsReceipts, overQuotedCostReceipts, financialMismatchReceipts, actionableReceipts, reconciledReceipts}` | integer | u53 | yes | `:48-58` |
| `reputation` | `reputationEvidence` | | no | Missing from the main schema [V]. `subjectKey` hex becomes `subjectKeyId`, `effectiveScore` f64 becomes `effectiveScoreBps`, and `usize` becomes u53. |
| `sharedEvidence` | `SharedEvidenceReferenceSummary` | `$ref` T2-5. Main schema: `matchingShares, matchingReferences, matchingLocalReceipts, remoteToolReceipts, remoteLineageRecords, distinctRemoteSubjects, proofRequiredShares` u53, `truncated` bool [V] | yes | |
| `receipts` | array of `behavioralFeedReceiptRow` | maxItems 200 (`MAX_BEHAVIORAL_FEED_RECEIPT_LIMIT`) | yes | Main override `{"items":{"type":"object"}}` is open (rule 3) [V] |

`behavioralFeedReceiptRow` (`:74-104`):

| Member | Type | Req | Change from main |
|---|---|---|---|
| `receiptId`, `capabilityId`, `toolServer`, `toolName` | ident | yes | |
| `timestamp` | u53 | yes | |
| `subjectKeyId` | keyId | no | **was `subjectKey` hex** |
| `issuerKeyId` | keyId | no | **was `issuerKey` hex** |
| `decision` | `Decision` ($ref) | no | |
| `authorized` | bool | yes | Main has `#[serde(default)]`. Now required, so its absence is refused. |
| `settlementStatus`, `reconciliationState` | $ref | yes | |
| `actionRequired` | bool | yes | |
| `costCharged`, `attemptedCost` | u53 | no | |
| `currency` | currency | no | |
| `budgetAuthority`, `governed`, `governedTransactionDiagnostics` | $ref | no | [U] |
| `meteredReconciliation` | `{reconciliationState: $ref; actionRequired, evidenceMissing, exceedsQuotedUnits, exceedsMaxBilledUnits, exceedsQuotedCost, financialMismatch: bool; evidence?: $ref}` | no | `:108-119` |

(c) As 3.1.4.

(d) SHA-256(`"chio.behavioral-feed.body-digest.v1"` || 0x00 || canonical body). The id has no family segment, so the domain has none either.

(e) Subject KeyId: in `reputation.subjectKeyId` when present. The feed is scoped by `filters.agentSubject`, which S-TS4 covers. There is no expiry because the feed is a point-in-time report (S-TS8). The other members are absent per 3.1.4.

(f) As 3.1.4. `BehavioralFeedReport` derives `PartialEq` only [V `:128`].

(g) N1 to N7; F1 at `/reputation/effectiveScoreBps`; K1 and K2 at `/receipts/0/subjectKeyId` and `/receipts/0/issuerKeyId`. Specific tests:
- `behavioral_feed_rejects_201_receipts` (`maxItems`)
- `behavioral_feed_rejects_open_receipt_row` (`/receipts/0/x`, `additionalProperties`)
- `behavioral_feed_requires_authorized` (`/receipts/0`, `required`)

### 3.3 Market ids (15)

All are in `chio-market` [V]:

- `SignedExportPayload` impls: `MK/claim.rs:521-534`, `placement.rs:359-368`, `provider.rs:390`, `quote.rs:672-680`, `settlement.rs`.
- Constants: `MK/lib.rs:37-77`.
- Structs derive `PartialEq` and have no `deny_unknown_fields`.
- Business ids (`lqqr-`, `lqqs-`, `lca-`, `lcp-`, `lprc-` and the rest) are SHA-256 over canonical tuples of body fields (`TC/capital_and_liability/liability.rs:772-1343` [V]). They take no signature bytes and are kept as `ident`.
- Every embed in the "change" column becomes an `artifactRef` (3.1.3).

#### 3.3.1 `chio.market.quote-request.v1` (`MK/quote.rs:145`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema` | const | yes | |
| `quoteRequestId` | ident | yes | |
| `issuedAt` | u53 | yes | |
| `providerPolicy` | `providerPolicyReference` | yes | |
| `requestedCoverageAmount` | monetaryAmount | yes | |
| `requestedEffectiveFrom`, `requestedEffectiveUntil` | u53 | yes | |
| `riskPackageRef` | artifactRef (`chio.credit.provider-risk-package.v1`) | yes | **was `riskPackage`, embedded envelope** |
| `subjectKeyId` | keyId | yes | **new binding member.** It equals the referenced package's `subjectKeyId`, so the subject is bound without dereferencing. The id tuple already uses it (`liability.rs:784`). |
| `notes` | text | no | |

(d) `"chio.market.quote-request.body-digest.v1"` || 0x00. (e) Subject KeyId present (new). No expiry: the effective window is not an artifact expiry. (g) Common, R1 to R5 on `riskPackageRef`, plus `quote_request_subject_mismatch_refused` (Rust).

#### 3.3.2 `chio.market.quote-response.v1` (`MK/quote.rs:302`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `quoteResponseId`, `issuedAt` | as above | yes | |
| `quoteRequestRef` | artifactRef (`quote-request`) | yes | **was embedded** |
| `providerQuoteRef` | ident | yes | |
| `disposition` | enum `quoted, declined` | yes | |
| `supersedesQuoteResponseId` | ident | no | |
| `quotedTerms` | `liabilityQuoteTerms` | no; Rust requires it iff `quoted` | |
| `declineReason` | text | no | |

(d) `"chio.market.quote-response.body-digest.v1"`. (e) Expiry is `quotedTerms.expiresAt`, present when quoted. (g) Common, R1 to R5, plus `quote_response_quoted_without_terms_refused` (Rust, typify drops the conditional).

#### 3.3.3 `chio.market.pricing-authority.v1` (`MK/quote.rs:404`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `authorityId`, `issuedAt` | | yes | |
| `quoteRequestRef` | artifactRef (`quote-request`) | yes | **was embedded** |
| `providerPolicy` | providerPolicyReference | yes | |
| `facilityRef` | artifactRef (`chio.credit.facility.v1`) | yes | **was embedded** |
| `underwritingDecisionRef` | artifactRef (`chio.underwriting.decision.v1`) | yes | **was embedded** |
| `capitalBookRef` | artifactRef (`chio.credit.capital-book.v1`) | yes | **was embedded** |
| `envelope` | `{kind: enum provider_delegate, regulated_role; delegateId: ident; regulatedRole?: ident; authorityChainRef?: ident}` | yes | `MK/quote.rs:107` |
| `maxCoverageAmount`, `maxPremiumAmount` | monetaryAmount | yes | |
| `expiresAt` | u53 | yes | |
| `autoBindEnabled` | bool | yes | |
| `notes` | text | no | |

The member named `envelope` is not a signed envelope. Keep the name; S-TS10 asks whether to rename it.

(d) `"chio.market.pricing-authority.body-digest.v1"`. (e) Expiry present (`expiresAt`). (g) Common, R1 to R5 for each of the 4 refs, plus `pricing_authority_expired_refused` (Rust).

#### 3.3.4 `chio.market.placement.v1` (`MK/placement.rs:18`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `placementId`, `issuedAt` | | yes | |
| `quoteResponseRef` | artifactRef (`quote-response`) | yes | **was embedded** |
| `selectedCoverageAmount`, `selectedPremiumAmount` | monetaryAmount | yes | |
| `effectiveFrom`, `effectiveUntil` | u53 | yes | |
| `placementRef` | ident | no | A business reference, not an `artifactRef`. The name collides with the `<name>Ref` convention; see S-TS10. |
| `notes` | text | no | |

(d) `"chio.market.placement.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.5 `chio.market.bound-coverage.v1` (`MK/placement.rs:118`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `boundCoverageId`, `issuedAt` | | yes | |
| `placementArtifactRef` | artifactRef (`placement`) | yes | **was embedded `placement`.** Renamed to avoid a clash with placement's `placementRef`. |
| `policyNumber` | ident | yes | |
| `carrierReference` | ident | no | |
| `boundAt`, `effectiveFrom`, `effectiveUntil` | u53 | yes | |
| `coverageAmount`, `premiumAmount` | monetaryAmount | yes | |

(d) `"chio.market.bound-coverage.body-digest.v1"`. Parametric `bound_coverage_envelope_digest` (`MK/parametric.rs:336, 930`) hashes the whole signed envelope (F-11, T2-12). (g) Common, R1 to R5.

#### 3.3.6 `chio.market.auto-bind.v1` (`MK/placement.rs:237`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `decisionId`, `issuedAt` | | yes | |
| `authorityRef` | artifactRef (`pricing-authority`) | yes | **was embedded** |
| `quoteResponseRef` | artifactRef (`quote-response`) | yes | **was embedded** |
| `disposition` | enum `auto_bound, manual_review, denied` | yes | |
| `findings` | array of `{code: enum authority_expired, quote_expired, auto_bind_disabled, coverage_exceeds_authority, premium_exceeds_authority, capital_unavailable; description: text}` | yes | maxItems 6, `uniqueItems`. One per code. |
| `placementArtifactRef` | artifactRef (`placement`) | no | **was embedded** |
| `boundCoverageRef` | artifactRef (`bound-coverage`) | no | **was embedded** |

(d) `"chio.market.auto-bind.body-digest.v1"`. (e) Expiry is inherited from `authorityRef`; the Rust check compares it. (g) Common, R1 to R5 for each of the 4 refs.

#### 3.3.7 `chio.market.claim-package.v1` (`MK/claim.rs:61`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `claimId`, `issuedAt` | | yes | |
| `boundCoverageRef` | artifactRef (`bound-coverage`) | yes | **was embedded** |
| `exposureRef` | artifactRef (`chio.credit.exposure-ledger.v1`) | yes | **was embedded** |
| `bondRef` | artifactRef (`chio.credit.bond.v1`) | yes | **was embedded** |
| `lossEventRef` | artifactRef (`chio.credit.loss-lifecycle.v1`) | yes | **was embedded** |
| `claimant` | ident | yes | |
| `claimEventAt` | u53 | yes | |
| `claimAmount` | monetaryAmount | yes | |
| `claimRef` | ident | no | |
| `narrative` | text | yes | |
| `receiptIds` | ident[] | yes | maxItems 200 |
| `evidenceRefs` | claimEvidenceRef[] | yes | maxItems 256 |

(d) `"chio.market.claim-package.body-digest.v1"`. (g) Common, R1 to R5 for each of the 4 refs.

#### 3.3.8 `chio.market.claim-response.v1` (`MK/claim.rs:208`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `claimResponseId`, `issuedAt` | | yes | |
| `claimRef` | artifactRef (`claim-package`) | yes | **was embedded `claim`** |
| `providerResponseRef` | ident | yes | A business id. S-TS10 covers the rename. |
| `disposition` | enum `acknowledged, accepted, denied` | yes | |
| `coveredAmount` | monetaryAmount | no | |
| `responseNote`, `denialReason` | text | no | |
| `evidenceRefs` | claimEvidenceRef[] | yes | maxItems 256 |

(d) `"chio.market.claim-response.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.9 `chio.market.claim-dispute.v1` (`MK/claim.rs:298`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `disputeId`, `issuedAt` | | yes | |
| `providerResponseArtifactRef` | artifactRef (`claim-response`) | yes | **was embedded `providerResponse`** |
| `openedBy` | ident | yes | |
| `reason` | text | yes | |
| `note` | text | no | |
| `evidenceRefs` | claimEvidenceRef[] | yes | 256 |

(d) `"chio.market.claim-dispute.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.10 `chio.market.claim-adjudication.v1` (`MK/claim.rs:355`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `adjudicationId`, `issuedAt` | | yes | |
| `disputeRef` | artifactRef (`claim-dispute`) | yes | **was embedded** |
| `adjudicator` | ident | yes | |
| `outcome` | enum `claim_upheld, provider_upheld, partial_settlement` | yes | |
| `awardedAmount` | monetaryAmount | no | |
| `note` | text | no | |
| `decisionRuleRef`, `rosterAnchorRef` | ident | no | |
| `evidenceRefs` | claimEvidenceRef[] | yes | 256 |

(d) `"chio.market.claim-adjudication.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.11 `chio.market.claim-payout-instruction.v1` (`MK/settlement.rs:104`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `payoutInstructionId`, `issuedAt` | | yes | |
| `adjudicationRef` | artifactRef (`claim-adjudication`) | yes | **was embedded** |
| `capitalInstructionRef` | artifactRef (`chio.credit.capital-instruction.v1`) | yes | **was embedded** |
| `payoutAmount` | monetaryAmount | yes | |
| `note` | text | no | |

(d) `"chio.market.claim-payout-instruction.body-digest.v1"`. (g) Common, R1 to R5 for each of the 2 refs.

#### 3.3.12 `chio.market.claim-payout-receipt.v1` (`MK/settlement.rs:208`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `payoutReceiptId`, `issuedAt` | | yes | |
| `payoutInstructionRef` | artifactRef (`claim-payout-instruction`) | yes | **was embedded** |
| `payoutReceiptRef` | ident | yes | A business id (S-TS10) |
| `reconciliationState` | enum `matched, amount_mismatch` | yes | |
| `observedExecution` | capitalExecutionObservation | yes | |
| `note` | text | no | |

(d) `"chio.market.claim-payout-receipt.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.13 `chio.market.claim-settlement-instruction.v1` (`MK/settlement.rs:298`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `settlementInstructionId`, `issuedAt` | | yes | |
| `payoutReceiptArtifactRef` | artifactRef (`claim-payout-receipt`) | yes | **was embedded `payoutReceipt`** |
| `capitalBookRef` | artifactRef (`chio.credit.capital-book.v1`) | yes | **was embedded** |
| `settlementKind` | enum `recovery_clearing, reinsurance_reimbursement, facility_reimbursement` | yes | |
| `settlementAmount` | monetaryAmount | yes | |
| `topology` | `{payer, payee: settlementRoleBinding; beneficiary?: settlementRoleBinding}` | yes | `MK/settlement.rs:77` |
| `authorityChain` | capitalExecutionAuthorityStep[] | yes | maxItems 16. Each `authorityProof` becomes `authorityProofRef`. |
| `executionWindow` | capitalExecutionWindow | yes | |
| `rail` | capitalExecutionRail | yes | |
| `settlementReference` | ident | no | |
| `note` | text | no | |

(d) `"chio.market.claim-settlement-instruction.body-digest.v1"`. (e) Expiry is `executionWindow.notAfter`. (g) Common, R1 to R5 for each of the 2 refs and for `authorityChain/0/authorityProofRef`.

#### 3.3.14 `chio.market.claim-settlement-receipt.v1` (`MK/settlement.rs:510`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `settlementReceiptId`, `issuedAt` | | yes | |
| `settlementInstructionRef` | artifactRef (`claim-settlement-instruction`) | yes | **was embedded** |
| `settlementReceiptRef` | ident | yes | A business id |
| `reconciliationState` | enum `matched, amount_mismatch, counterparty_mismatch` | yes | |
| `observedExecution` | capitalExecutionObservation | yes | |
| `observedPayerId`, `observedPayeeId` | ident | yes | |
| `note` | text | no | |

(d) `"chio.market.claim-settlement-receipt.body-digest.v1"`. (g) Common, R1 to R5.

#### 3.3.15 `chio.market.provider.v1` (`MK/provider.rs:228`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `providerRecordId`, `issuedAt` | | yes | |
| `lifecycleState` | enum `active, suspended, superseded, retired` | yes | |
| `supersedesProviderRecordId` | ident | no | |
| `report.schema` | ident | yes | |
| `report.providerId`, `report.displayName` | ident | yes | |
| `report.providerType` | enum `admitted_carrier, surplus_line, captive, risk_pool` | yes | |
| `report.providerUrl` | url | no | |
| `report.lifecycleState` | as above | yes | |
| `report.supportBoundary` | `{curatedRegistryOnly, automaticTrustAdmission, permissionlessFederationSupported, boundCoverageSupported: bool}` | yes | `MK/provider.rs:90` |
| `report.policies` | array of `{jurisdiction: ident; coverageClasses: coverageClass[] (5, unique); supportedCurrencies: currency[] (64, unique); requiredEvidence: evidenceRequirement[] (7, unique); maxCoverageAmount?: monetaryAmount; claimsSupported: bool; quoteTtlSeconds: u53; notes?: text}` | yes | maxItems 256, proposed: one per jurisdiction. `:72`. |
| `report.provenance` | `{configuredBy: ident; configuredAt: u53; sourceRef: ident; changeReason?: text}` | yes | `:60` |

(d) `"chio.market.provider.body-digest.v1"`. (e) Sequence: `supersedesProviderRecordId`. There is no expiry; `lifecycleState` governs. (g) Common, plus `provider_rejects_duplicate_coverage_class` (`uniqueItems`).

### 3.4 Credit ids (six TrustServiceAttestation facts and three Capability instructions)

The signing lines are in 3.1.1, and the `SignedExportPayload` impls are at:

- `CD/lib.rs:943-956` (bond, facility, scorecard, exposure-ledger);
- `CD/risk_reports.rs:676-681`;
- `CAE/capital_allocation.rs:121`, `capital_book.rs:166`, `capital_execution.rs:376`.

#### 3.4.1 `chio.credit.exposure-ledger.v1` (`CD/lib.rs:351-359`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `filters` | exposureQuery | yes | `usize` becomes a bounded integer |
| `supportBoundary` | `{governedReceiptsAuthoritative, underwritingDecisionsAuthoritative, settlementReconciliationAuthoritative, crossCurrencyNettingSupported, claimAdjudicationSupported, recoveryLifecycleSupported: bool}` | yes | `:239-245` |
| `summary` | exposureSummary | yes | |
| `positions` | exposureCurrencyPosition[] | yes | 64 (one per currency) |
| `receipts` | array, row `:278-303` below | yes | 200. The main override is open [V]. |
| `decisions` | array, row `:308-328` below | yes | 200. The main override is open. |

Receipt row members:

- `receiptId`, `capabilityId`, `toolServer`, `toolName`: ident.
- `timestamp`: u53.
- `subjectKeyId?`: keyId (**was `subjectKey` hex**). `issuerKeyId?`: keyId (**was `issuerKey` hex**).
- `decision`, `settlementStatus`: $ref.
- `actionRequired`, `meteredActionRequired`: bool.
- `governedMaxAmount?`, `financialAmount?`, `reserveRequiredAmount?`, `provisionalLossAmount?`, `recoveredAmount?`: monetaryAmount.
- `evidenceRefs`: exposureEvidenceRef[] (256).

Decision row members:

- `decisionId`: ident. `issuedAt`: u53.
- `capabilityId?`, `toolServer?`, `toolName?`: ident. `agentSubject?`: agentSubject.
- `outcome`: enum `approve, reduce_ceiling, step_up, deny`.
- `lifecycleState`: enum `active, superseded`.
- `reviewState`: enum `approved, manual_review_required, denied`.
- `riskClass`: enum `baseline, guarded, elevated, critical`.
- `supersedesDecisionId?`: ident. `quotedPremiumAmount?`: monetaryAmount.
- `evidenceRefs`: exposureEvidenceRef[] (256).

(d) `"chio.credit.exposure-ledger.body-digest.v1"`. (e) Subject KeyId per row. No report-level subject; it is scoped by `filters`. (g) Common; K1 and K2 at `/receipts/0/subjectKeyId`; `exposure_ledger_rejects_201_receipts`.

#### 3.4.2 `chio.credit.scorecard.v1` (`CD/lib.rs:521-532`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `filters` | exposureQuery | yes | |
| `supportBoundary` | `{subjectScopedOnly, crossCurrencyNettingSupported, capitalAllocationSupported, facilityPolicySupported: bool}` | yes | `:440-444` |
| `summary` | scorecardSummary | yes | `overallScore` f64 becomes `overallScoreBps` |
| `reputation` | `{effectiveScoreBps: bps; probationary: bool; resolvedTier?: ident; importedSignalCount, acceptedImportedSignalCount: u53}` | yes | `:494-500`. **f64 and `usize` removed.** |
| `positions` | exposureCurrencyPosition[] | yes | 64 |
| `probation` | `{probationary: bool; reasons: enum[10] (sparse_receipt_history, sparse_day_history, low_confidence, pending_settlement_backlog, failed_settlement_backlog, provisional_loss_pressure, mixed_currency_book, low_reputation, imported_trust_dependency, missing_decision_coverage), maxItems 10, unique; receiptCount, spanDays, targetReceiptCount, targetSpanDays: u53}` | yes | `:393-404, 472-479` |
| `dimensions` | array of `{kind: enum reputation_support, settlement_discipline, loss_pressure, exposure_stewardship; scoreBps?: bps; weightBps: bps; description: text; evidenceRefs: scorecardEvidenceRef[] (256)}` | yes | maxItems 4, one per kind. `:460-467`. **`score` and `weight` were f64.** The main override is open. |
| `anomalies` | array of `{code: reason enum above; severity: enum info, warning, critical; description: text; evidenceRefs (256)}` | yes | 64. `:484-489`. |

(d) `"chio.credit.scorecard.body-digest.v1"`. (g) Common; F1 at `/summary/overallScoreBps`, `/reputation/effectiveScoreBps`, `/dimensions/0/weightBps`; `scorecard_rejects_fifth_dimension`.

#### 3.4.3 `chio.credit.facility.v1` (`CD/lib.rs:642-650`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `facilityId`, `issuedAt` | | yes | |
| `expiresAt` | u53 | yes | |
| `lifecycleState` | enum `active, superseded, denied, expired` | yes | |
| `supersedesFacilityId` | ident | no | |
| `report.schema`, `report.generatedAt` | | yes | |
| `report.filters` | exposureQuery | yes | |
| `report.scorecard` | scorecardSummary | yes | float removed |
| `report.disposition` | enum `grant, manual_review, deny` | yes | |
| `report.prerequisites` | `{minimumRuntimeAssuranceTier: runtimeAssuranceTier; runtimeAssuranceMet, certificationRequired, certificationMet, manualReviewRequired: bool}` | yes | `:589-594` |
| `report.supportBoundary` | `{providerNeutralPolicy, crossCurrencyAllocationSupported, bondExecutionSupported: bool}` | yes | `:608-611` |
| `report.terms` | `{creditLimit: monetaryAmount; utilizationCeilingBps, reserveRatioBps, concentrationCapBps: bps; ttlSeconds: u53; capitalSource: enum operator_internal, manual_provider_review}` | no | `:578-584` |
| `report.findings` | array of `{code: enum score_restricted, probationary_score, low_confidence, mixed_currency_book, mixed_runtime_assurance_provenance, missing_runtime_assurance, certification_not_active, failed_settlement_backlog, pending_settlement_backlog, facility_granted; description: text; evidenceRefs: scorecardEvidenceRef[] (256)}` | yes | 64. `:563-574, 599-603`. |

(d) `"chio.credit.facility.body-digest.v1"`. (e) Expiry present (`expiresAt`); sequence via `supersedesFacilityId`. (g) Common; F1 at `/report/scorecard/overallScoreBps`; `facility_rejects_bps_above_10000`.

#### 3.4.4 `chio.credit.bond.v1` (`CD/lib.rs:842-850`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `bondId`, `issuedAt`, `expiresAt` | | yes | |
| `lifecycleState` | enum `active, superseded, released, impaired, expired` | yes | |
| `supersedesBondId` | ident | no | |
| `report.schema`, `report.generatedAt` | | yes | |
| `report.filters` | exposureQuery | yes | |
| `report.exposure` | exposureSummary | yes | |
| `report.scorecard` | scorecardSummary | yes | float removed |
| `report.disposition` | enum `lock, hold, release, impair` | yes | |
| `report.prerequisites` | `{activeFacilityRequired, activeFacilityMet, runtimeAssuranceMet, certificationRequired, certificationMet, currencyCoherent: bool}` | yes | `:785-791` |
| `report.supportBoundary` | `{reserveAccountingAuthoritative, externalEscrowExecutionSupported, autonomyGatingSupported: bool}` | yes | `:805-808` |
| `report.latestFacilityId` | ident | no | |
| `report.terms` | `{facilityId: ident; creditLimit, collateralAmount, reserveRequirementAmount, outstandingExposureAmount: monetaryAmount; reserveRatioBps, coverageRatioBps: bps; capitalSource}` | no | `:772-780`. `coverageRatioBps` is `u16` on main and may exceed 10000. The tighter bound is [U]; it stays 0..65535 unless the steward rules otherwise. |
| `report.findings` | array of `{code: enum active_facility_missing, mixed_currency_book, pending_settlement_backlog, failed_settlement_backlog, provisional_loss_outstanding, reserve_locked, reserve_held, reserve_released, under_collateralized; description; evidenceRefs (256)}` | yes | 64. `:758, 796-800`. |

(d) `"chio.credit.bond.body-digest.v1"`. (e) Expiry present; sequence via `supersedesBondId`. (g) Common; F1 at `/report/scorecard/overallScoreBps`.

#### 3.4.5 `chio.credit.loss-lifecycle.v1` (`CD/risk_reports.rs:173-200`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `eventId`, `issuedAt` | | yes | |
| `bondId` | ident | yes | |
| `eventKind` | enum `delinquency, recovery, reserve_release, reserve_slash, write_off` | yes | |
| `projectedBondLifecycleState` | bond lifecycle enum | yes | |
| `reserveControlSourceId` | ident | no | |
| `authorityChain` | capitalExecutionAuthorityStep[] | yes | 16. **Embedded proofs become refs.** |
| `executionWindow` | capitalExecutionWindow | no | |
| `rail` | capitalExecutionRail | no | |
| `observedExecution` | capitalExecutionObservation | no | |
| `reconciledState` | enum `not_observed, matched` | no | |
| `executionState` | enum `pending_execution, executed` | no | |
| `appealState` | enum `unsupported, open, closed` | no | |
| `appealWindowEndsAt` | u53 | no | |
| `description` | text | no | |
| `report.schema`, `report.generatedAt` | | yes | |
| `report.query` | `{bondId: ident; eventKind; amount?: monetaryAmount}` | yes | `:65` |
| `report.summary` | `{bondId; facilityId?, capabilityId?, toolServer?, toolName?: ident; agentSubject?; currentBondLifecycleState, projectedBondLifecycleState; currentDelinquentAmount?, currentRecoveredAmount?, currentWrittenOffAmount?, currentReleasedReserveAmount?, currentSlashedReserveAmount?, outstandingDelinquentAmount?, releaseableReserveAmount?, eventAmount?: monetaryAmount; reserveControlSourceId?; executionState?; appealState?; appealWindowEndsAt?: u53}` | yes | `:86-123` |
| `report.supportBoundary` | `{immutableLifecycleAuthoritative, bondLifecycleProjectionAuthoritative, externalClaimAdjudicationSupported, automaticCapitalExecutionSupported, reserveControlExecutionSupported, appealWindowSupported: bool}` | yes | `:137-143` |
| `report.findings` | array of `{code: 14-value enum (:31-45); description; evidenceRefs: scorecardEvidenceRef[] (256)}` | yes | 64 |

(d) `"chio.credit.loss-lifecycle.body-digest.v1"`. (g) Common; R1 to R5 on `authorityChain/0/authorityProofRef`.

#### 3.4.6 `chio.credit.provider-risk-package.v1` (`CD/risk_reports.rs:653-671`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `subjectKeyId` | keyId | yes | **was `subjectKey` hex String** (`:656`) |
| `filters` | providerRiskQuery | yes | |
| `supportBoundary` | `{signedExposureAuthoritative, signedScorecardAuthoritative, facilityPolicyAuthoritative, complianceScoreReferenceSupported, externalCapitalReviewSupported, autonomousPricingSupported, liabilityMarketSupported: bool}` | yes | `:612-619` |
| `exposureRef` | artifactRef (`exposure-ledger`) | yes | **was embedded** |
| `scorecardRef` | artifactRef (`scorecard`) | yes | **was embedded** |
| `facilityReport` | as `facility.report` (3.4.3) | yes | float removed |
| `complianceScore` | complianceEvidence | no | |
| `latestFacility` | `{facilityId: ident; issuedAt, expiresAt: u53; disposition; lifecycleState; creditLimit?: monetaryAmount; supersedesFacilityId?: ident; signerKeyId: keyId}` | no | `:638-648`. **`signerKey` hex becomes `signerKeyId`.** S-TS1 option: replace the whole snapshot with `facilityRef`. |
| `runtimeAssurance` | `{governedReceipts, runtimeAssuranceReceipts: u53; highestTier?; latestSchema?: ident; latestVerifierFamily?; latestVerifier?: ident; latestEvidenceSha256?: sha256Hex; observedVerifierFamilies: attestationVerifierFamily[] (unique, size of enum); stale: bool}` | no | `:578-593` |
| `certification` | `{required: bool; state?: certificationState; artifactId?: ident; checkedAt?, publishedAt?: u53}` | yes | `:598-607` |
| `recentLossHistory` | `{summary: {matchingLossEvents, returnedLossEvents, failedSettlementEvents, provisionalLossEvents, recoveredEvents: u53}; entries: array of {receiptId; observedAt; settlementStatus; financialAmount?, provisionalLossAmount?, recoveredAmount?; evidenceRefs: exposureEvidenceRef[] (256)} maxItems 25}` | yes | `:545-573`. 25 is `MAX_CREDIT_PROVIDER_LOSS_LIMIT`. The main override is open. |
| `evidenceRefs` | scorecardEvidenceRef[] | yes | 256 |

(d) `"chio.credit.provider-risk-package.body-digest.v1"`. (e) Subject KeyId present. (g) Common; R1 to R5 on `exposureRef` and `scorecardRef`; K1 and K2 on `subjectKeyId` and `latestFacility/signerKeyId`.

#### 3.4.7 `chio.credit.capital-book.v1` (`CAE/capital_book.rs:153-161`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `query` | capitalBookQuery | yes | |
| `subjectKeyId` | keyId | yes | **was `subjectKey` hex** (`:157`) |
| `supportBoundary` | `{sourceOfFundsAuthoritative, mixedCurrencyNettingSupported, custodyExecutionSupported, automaticCapitalExecutionSupported: bool}` | yes | `:54-58` |
| `summary` | `{matchingReceipts, returnedReceipts, matchingFacilities, returnedFacilities, matchingBonds, returnedBonds, matchingLossEvents, returnedLossEvents: u53; currencies (64); mixedCurrencyBook: bool; fundingSources, ledgerEvents: u53; truncatedReceipts, truncatedFacilities, truncatedBonds, truncatedLossEvents: bool}` | yes | `:132-148` |
| `sources` | array of `{sourceId: ident; kind: capitalBookSourceKind; ownerRole, counterpartyRole: capitalBookRole; counterpartyId: ident; currency; jurisdiction?: ident; capitalSource?; facilityId?, bondId?: ident; committedAmount?, heldAmount?, drawnAmount?, disbursedAmount?, releasedAmount?, repaidAmount?, impairedAmount?: monetaryAmount; description: text}` | yes | maxItems 200: facilities plus bonds, at most 100 each. `:74-103`. |
| `events` | array of `{eventId: ident; kind: enum commit, hold, draw, disburse, release, repay, impair; occurredAt: u53; sourceId; ownerRole, counterpartyRole; counterpartyId; amount: monetaryAmount; facilityId?, bondId?, lossEventId?, receiptId?: ident; description: text; evidenceRefs: capitalBookEvidenceRef[] (256)}` | yes | 1000, proposed. No constant; at most 7 kinds x 100 sources [U]. `:108-127`. |

(d) `"chio.credit.capital-book.body-digest.v1"`. (e) Subject KeyId present. (g) Common; K1 and K2 on `subjectKeyId`.

#### 3.4.8 `chio.credit.capital-instruction.v1` (`CAE/capital_execution.rs:102-133`; schema const `CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `instructionId`, `issuedAt` | | yes | |
| `query` | capitalBookQuery | yes | |
| `subjectKeyId` | keyId | yes | **was `subjectKey` hex** (`:107`) |
| `sourceId` | ident | yes | |
| `sourceKind` | capitalBookSourceKind | yes | |
| `governedReceiptId`, `completionFlowRowId` | ident | no | |
| `action` | enum `lock_reserve, hold_reserve, release_reserve, transfer_funds, cancel_instruction` | yes | |
| `ownerRole`, `counterpartyRole` | capitalExecutionRole | yes | |
| `counterpartyId` | ident | yes | |
| `amount` | monetaryAmount | no | |
| `authorityChain` | capitalExecutionAuthorityStep[] | yes | 16. **Embedded proofs become refs.** |
| `executionWindow` | capitalExecutionWindow | yes | |
| `rail` | capitalExecutionRail | yes | |
| `intendedState` | enum `pending_execution, cancellation_pending` | yes | |
| `reconciledState` | enum `not_observed, matched` | yes | |
| `relatedInstructionId` | ident | no | |
| `observedExecution` | capitalExecutionObservation | no | |
| `supportBoundary` | `{capitalBookAuthoritative, externalExecutionAuthoritative, automaticDispatchSupported, custodyNeutralInstructionSupported: bool}` | yes | `:82-86` |
| `evidenceRefs` | capitalBookEvidenceRef[] | yes | 256 |
| `description` | text | yes | |

(d) `"chio.credit.capital-instruction.body-digest.v1"`. (e) Expiry is `executionWindow.notAfter`; subject KeyId present. (g) Common; R1 to R5 on `authorityChain/0/authorityProofRef`; `capital_instruction_window_inverted_refused` (Rust).

#### 3.4.9 `chio.credit.capital-allocation.v1` (`CAE/capital_allocation.rs:67-116`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `allocationId`, `issuedAt` | | yes | |
| `query` | capitalBookQuery | yes | |
| `subjectKeyId` | keyId | yes | **was `subjectKey` hex** (`:72`) |
| `governedReceiptId`, `intentId`, `capabilityId`, `toolServer`, `toolName` | ident | yes | |
| `approvalTokenId` | ident | no | |
| `requestedAmount` | monetaryAmount | yes | |
| `facilityId`, `bondId`, `sourceId`, `reserveSourceId` | ident | no | |
| `sourceKind` | capitalBookSourceKind | no | |
| `outcome` | enum `allocate, queue, manual_review, deny` | yes | |
| `authorityChain` | capitalExecutionAuthorityStep[] | yes | 16. **Embedded proofs become refs.** |
| `executionWindow` | capitalExecutionWindow | yes | |
| `rail` | capitalExecutionRail | yes | |
| `currentOutstandingAmount`, `projectedOutstandingAmount`, `currentReserveAmount`, `requiredReserveAmount`, `reserveDeltaAmount`, `utilizationCeilingAmount`, `concentrationCapAmount` | monetaryAmount | no | |
| `instructionDrafts` | array of `{sourceId; sourceKind; action; amount: monetaryAmount; description: text}` | yes | maxItems 32. `:28-33`. |
| `supportBoundary` | `{capitalBookAuthoritative, simulationFirstOnly, automaticDispatchSupported, externalExecutionAuthoritative: bool}` | yes | `:47-51` |
| `findings` | array of `{code: enum missing_governed_receipt, ambiguous_governed_receipt, missing_requested_amount, facility_manual_review, facility_denied, manual_capital_source, reserve_book_missing, utilization_ceiling_exceeded, concentration_cap_exceeded; description; evidenceRefs: capitalBookEvidenceRef[] (256)}` | yes | 64. `:14-24, 38-42`. |
| `evidenceRefs` | capitalBookEvidenceRef[] | yes | 256 |
| `description` | text | yes | |

(d) `"chio.credit.capital-allocation.body-digest.v1"`. (e) Expiry is `executionWindow.notAfter`; subject KeyId present. (g) Common; R1 to R5 on the authority proof ref.

### 3.5 Underwriting ids (2)

#### 3.5.1 `chio.underwriting.policy-input.v1` (`UW/lib.rs:362-378`; `SCHEMA_ID` `:438`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `filters` | reportQuery | yes | `:290-305` |
| `taxonomy` | `{version: ident; supportedClasses: enum[4] (baseline, guarded, elevated, critical), maxItems 4, unique; supportedReasons: enum[13] (UW/lib.rs:104-118), maxItems 13, unique}` | yes | `:167-171` |
| `receipts` | `{matchingReceipts, returnedReceipts, allowCount, denyCount, cancelledCount, incompleteCount, governedReceipts, approvalReceipts, approvedReceipts, callChainReceipts, runtimeAssuranceReceipts, pendingSettlementReceipts, failedSettlementReceipts, actionableSettlementReceipts, meteredReceipts, actionableMeteredReceipts, sharedEvidenceReferenceCount, sharedEvidenceProofRequiredCount: u53; receiptRefs: underwritingEvidenceRef[] (200)}` | yes | `:204-225` |
| `reputation` | reputationEvidence | no | `subjectKey` hex becomes `subjectKeyId`; f64 becomes `effectiveScoreBps`; `usize` becomes u53 |
| `certification` | `{toolServerId: ident; state: certificationState; artifactId?, verdict?: ident; checkedAt?, publishedAt?: u53}` | no | `:241-252` |
| `runtimeAssurance` | `{governedReceipts, runtimeAssuranceReceipts: u53; highestTier?; latestSchema?, latestVerifier?: ident; latestVerifierFamily?; latestEvidenceSha256?: sha256Hex; observedVerifierFamilies (unique)}` | no | `:256-271` |
| `complianceScore` | complianceEvidence | no | |
| `signals` | array of `{class: risk class enum; reason: 13-value enum; description: text; evidenceRefs: underwritingEvidenceRef[] (256)}` | yes | 64. `:147-153`. |

(d) `"chio.underwriting.policy-input.body-digest.v1"`. (e) Subject KeyId is in `reputation.subjectKeyId`. (g) Common; F1 at `/reputation/effectiveScoreBps`. There is no verifier on main (role-table-ruled line 228 [R]), so N6 tests the resolver only.

#### 3.5.2 `chio.underwriting.decision.v1` (`UW/decision.rs:264-275`; `SCHEMA_ID` `:950`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `decisionId`, `issuedAt` | | yes | |
| `evaluation.schema`, `evaluation.generatedAt` | | yes | `:197-208` |
| `evaluation.policy` | `{schema, version: ident; minimumReceiptHistory, maximumReceiptAgeSeconds: u53; minimumApproveReputationScoreBps, denyReputationScoreBelowBps: bps; minimumStepUpRuntimeAssuranceTier, minimumApproveRuntimeAssuranceTier; requireActiveToolCertification, requireComplianceScoreReference: bool; reduceCeilingFactorBps: bps}` | yes | `:99-111`. **3 f64 removed.** |
| `evaluation.outcome` | enum `approve, reduce_ceiling, step_up, deny` | yes | |
| `evaluation.riskClass` | risk class enum | yes | |
| `evaluation.suggestedCeilingFactorBps` | bps | no | **was f64** (`:204`) |
| `evaluation.findings` | array of `{class; outcome; reason: enum policy_signal, compliance_score_required, insufficient_receipt_history, stale_receipt_history, reputation_below_approve_threshold, reputation_below_deny_threshold, runtime_assurance_below_approve_tier, runtime_assurance_below_step_up_tier; signalReason?: 13-value enum; description: text; remediation?: enum gather_more_receipt_history, refresh_receipt_evidence, stronger_runtime_assurance, active_certification, settlement_resolution, metered_billing_reconciliation, manual_review; evidenceRefs (256)}` | yes | 64. `:74-95, 182-193`. |
| `evaluation.input` | as policy-input body (3.5.1), inlined | yes | Not a signed artifact on this path, so it stays inline [V `:207` is a plain struct]. |
| `lifecycleState` | enum `active, superseded` | yes | |
| `reviewState` | enum `approved, manual_review_required, denied` | yes | |
| `supersedesDecisionId` | ident | no | |
| `budget` | `{action: enum preserve, reduce, hold, deny; ceilingFactorBps?: bps; rationale: text}` | yes | `:236-241`. **f64 removed.** |
| `premium` | `{state: enum quoted, withheld, not_applicable; basisPoints?: integer 0..4294967295 (u32; tighter bound [U]); quotedAmount?: monetaryAmount; rationale: text}` | yes | `:253-260` |

(d) `"chio.underwriting.decision.body-digest.v1"`. (e) Sequence via `supersedesDecisionId`. The decision has no expiry on main; S-TS8 covers it. (g) Common; F1 at the 5 float sites. Verifier tests at `CR/financial/validation.rs:416, 442`: `financial_bundle_decision_signed_by_subject_role_refused`.

### 3.6 Runtime-attestation ids (2)

#### 3.6.1 `chio.runtime-attestation.appraisal-report.v1` (`AP/types.rs:558-563`; `SCHEMA_ID` `:570`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `generatedAt` | | yes | |
| `appraisal.schema`, `appraisal.adapter` | ident | yes | `:489-510` |
| `appraisal.verifierFamily` | attestationVerifierFamily | yes | |
| `appraisal.evidence` | `{schema, verifier: ident; issuedAt, expiresAt: u53; evidenceSha256: sha256Hex}` | yes | from the main schema [V] |
| `appraisal.verdict`, `appraisal.effectiveTier` | enums ($ref T2-11) | yes | [U values] |
| `appraisal.normalizedAssertions` | object, `propertyNames` ident, values of the closed type T2-11 sets. Main is `BTreeMap<String, Value>`. | no | **Open map.** Rule 3 and S1 apply: listed as open by design, maxProperties 64 proposed. |
| `appraisal.normalizedClaims` | array of `{category, code, confidence, freshness, provenance, value: ident}` | no | 64 |
| `appraisal.vendorClaims` | object `BTreeMap<String, Value>` | no | **Open map** (S1), maxProperties 64 |
| `appraisal.reasonCodes` | enum[] | no | unique |
| `appraisal.reasons` | array of `{code, group, disposition: enums; description: text}` | no | 64. `:168-173`. |
| `appraisal.workloadIdentity` | `{scheme, credentialKind, trustDomain: ident; path: ident; uri: url}` | no | |
| `appraisal.artifact` | `{schema; evidence; verifier: {adapter, verifierFamily}; claims: {normalizedAssertions, normalizedClaims, vendorClaims}; policy: {verdict, effectiveTier, reasonCodes, reasons}; workloadIdentity?}` | no | `:431-439` |
| `policyOutcome` | `{trustPolicyConfigured, accepted: bool; effectiveTier; reason?: text}` | yes | Main schema marks `reason` required, from a capture. Rust decides [U]. |

(d) `"chio.runtime-attestation.appraisal-report.body-digest.v1"`. (e) Expiry is `appraisal.evidence.expiresAt`. (g) Common; `appraisal_report_rejects_65_vendor_claims` (`maxProperties`). The verifier is `chio-finding-verifier/src/verify.rs:1578`: add `appraisal_report_non_capability_signer_refused`.

#### 3.6.2 `chio.runtime-attestation.appraisal-result.v1` (`AP/types.rs:194-202`; `SCHEMA_ID` `:574`)

| Member | Type | Req | Change |
|---|---|---|---|
| `schema`, `resultId` | ident | yes | |
| `exportedAt` | u53 | yes | |
| `issuer` | ident | yes | A name matched against `trusted_issuers` (`AP/appraisal.rs:330-375`). Not a key. |
| `appraisal` | as `appraisal.artifact` above | yes | |
| `exporterPolicyOutcome` | as `policyOutcome` | yes | |
| `subject` | `{runtimeIdentity?: ident; workloadIdentity?}` | yes | `:185-190` |

(d) `"chio.runtime-attestation.appraisal-result.body-digest.v1"`. (e) Audience is absent, but the result is consumed across trust domains. The importer pins by `trusted_signer_keys`, a hex list (`AP/types.rs:242`; `AP/appraisal.rs:581-633`), which becomes `KeyId` in w6/T2-11 (F-12). (g) Common; `appraisal_result_signer_not_in_trusted_key_ids_refused` (Rust, `AP/appraisal.rs:586-633`).

## 4. Plan corrections that apply

- **PC-TS1.** The final role table supersedes D4 for all nine credit ids. Apply section 3.1.1 to both signers and verifiers, including wave 2 consumers.
- **PC-TS2.** Cutover-wave-items lists five digests kept over signed artifacts on purpose (rule 5). Two more digests over signed envelopes of this card's ids are **not** on that list:
  - parametric `bound_coverage_envelope_digest` (`MK/parametric.rs:336, 930`);
  - the financial bundle `artifact_digest` (`CR/financial/validation.rs:344-361`).

  Each must move to the body digest of 3.3.5 and 3.1.3, or be added to the kept list with a reason. The author recommends moving both.
- **PC-TS3.** The freeze-README T2 table assigns the 29 files by directory to four rows. This card assigns them by role and signer. The T2-5, T2-8, T2-11 and T2-12 cards must exclude these 29 files (S-TS2).

## 5. Dependencies and overlaps

| With | What | Needed before merge |
|---|---|---|
| freeze-README section 4 (shared step) | `keyId` and `signature` defs; examples harness | yes |
| w1a, w1b | `KeyId`, `AuthorityRole::Capability`, `AuthorityRole::TrustServiceAttestation`, `RoleKeyResolver`, `tests/role_signer.rs` | yes |
| Convention 1 owner (`SignedExportEnvelope`, `CT/receipt/lineage.rs`; T2-6) | envelope `{body, signer, signature}` | yes. S-TS9. |
| T2-5 (kernel) | `kernel/behavioral-feed.schema.json` lives in its directory; receipt-row defs `$ref`ed (3.1.2) | Overlap. This card owns the one file. |
| T2-8 (settle) | `credit/` and `market/` directories; `capital-authority-step-proof` (`Subject`) is referenced by `authorityProofRef` | Overlap. This card owns 24 files; T2-8 owns the step-proof body. |
| T2-11 | `runtime-attestation/` (2 files); `runtimeAssuranceTier`, `attestationVerifierFamily`, verdict enums | Overlap. This card `$ref`s the T2-11 defs, so T2-11 merges first or both land in one PR. |
| T2-12 | `underwriting/` (2 files); parametric digest (PC-TS2) | Overlap |
| T2-7 (credentials) | `CR/financial/validation.rs` bundle verifier and digest (F-2, F-8) | The follow-up lands in the T2-7 wave |
| Wave cards for `chio-market`, `chio-credit`, `chio-underwriting`, `chio-appraisal`, `chio-kernel`, `chio-control-plane` | Rust follows the frozen schema (rule 9): `deny_unknown_fields`, refs, integer scores, `KeyId` | after the freeze |

## 6. Must not change

- The 29 schema ids, and their artifact kinds in `signed-artifact-schemas.json`.
- Other ids in the same directories:
  - `chio.credit.capital-authority-step-proof.v1`, `facility-bind`, `iou-envelope`, `receivable-iou-envelope` (`Subject`; role-table-ruled line 313);
  - `chio.market.provider-list.v1`, `provider-resolution`, `workflow-list`, `claim-workflow-list` (`MK/lib.rs:39-41, 55, 77`);
  - the `parametric` ids.
- `MANIFEST.sha256` and the generated `registry.json` rows by hand (rule 8).
- `tests/bindings/vectors/security/signed-wire/`, signing-wrapper vectors, and captured examples of other ids (freeze-README section 5).
- Any Rust source (rule 9).
- `role-table-ruled.md`.
- `MonetaryAmount` in `chio-core-types`. The defs copy its shape and do not replace it.

## 7. Tests

Schema invalid examples. Each has a `{path, keyword}` expectation in `<family>/examples/invalid-expectations.json`:

- N1 to N5 for each of the 29 ids (145 files);
- R1 to R3 for each `artifactRef` member: 33 members, 99 files;
- F1 for each float site: 13 sites;
- K1 and K2 for each `keyId` site: 11 sites, 22 files;
- the id-specific cases in the (g) lines above.

Rust tests: these land in the owning wave cards, named here so the freeze pins them.

- N6 and N7 per id.
- R4 and R5 per ref member.
- `assert_not_impl_any!` per envelope alias (3.1.4 item 4):
  - `SignedBehavioralFeed` (`KR/behavioral_analysis.rs:147`);
  - the 15 `Signed*` market aliases (e.g. `MK/settlement.rs:202`);
  - the 9 credit aliases;
  - `SignedUnderwritingDecision`, `SignedUnderwritingPolicyInput`;
  - `SignedRuntimeAttestationAppraisalReport`, `SignedRuntimeAttestationAppraisalResult`.
- `market_embedded_artifact_with_self_asserted_key_refused`. This is the regression for F-2: build a claim package whose `boundCoverage` was signed by a fresh key, and expect refusal.
- `financial_bundle_digest_is_body_digest` (PC-TS2).

w1b `tests/role_signer.rs` role tests, table-driven over the 29 ids:

- `trust_service_ids_require_their_exact_role`: the 20/9 partition in 3.1.1 matches the registry exactly for this slice. For each id, its `RoleSigner` signs and `ensure_schema_role` accepts.
- `trust_service_ids_refuse_every_other_role`: for each id refuse each of the other 39 roles in the closed 40-role target. Also refuse a valid signature under the wrong service pin and the same key registered in both roles.
- `credit_ids_moved_by_d4_refuse_subject`: the 9 credit ids under `Subject` are refused. This is the D4 regression.
- `capital_authority_step_proof_stays_subject`: the referenced proof id is still `Subject`, which guards against over-moving.

## 8. Acceptance evidence

Run the freeze-README section 5 commands in order, on the lane:

```sh
python3 -I scripts/check-schema-encodings.py --write
python3 scripts/gen-signed-artifact-schemas.py
python3 scripts/gen-signed-artifact-schemas.py --check
cargo xtask codegen --lang rust
cargo xtask codegen --lang ts
cargo xtask codegen --lang go
cargo xtask codegen --lang python
bash scripts/check-chio-schema-registry.sh
python3 -I scripts/check-schema-encodings.py --check
python3 scripts/check-schema-examples.py
```

Greps that must print nothing. `F` is the 29 body files of 3.0.

```sh
F="spec/schemas/chio-wire/v1/kernel/behavioral-feed.schema.json $(printf 'spec/schemas/chio-wire/v1/market/%s.schema.json ' auto-bind bound-coverage claim-adjudication claim-dispute claim-package claim-payout-instruction claim-payout-receipt claim-response claim-settlement-instruction claim-settlement-receipt placement pricing-authority provider quote-request quote-response) $(printf 'spec/schemas/chio-wire/v1/credit/%s.schema.json ' exposure-ledger scorecard bond facility loss-lifecycle provider-risk-package capital-book capital-instruction capital-allocation) spec/schemas/chio-wire/v1/underwriting/decision.schema.json spec/schemas/chio-wire/v1/underwriting/policy-input.schema.json spec/schemas/chio-wire/v1/runtime-attestation/appraisal-report.schema.json spec/schemas/chio-wire/v1/runtime-attestation/appraisal-result.schema.json"
git grep -n -E '"(signerKey|subjectKey|issuerKey|signature)"' -- $F        # no embedded envelope, no hex key member
git grep -n -E '"type": ?"number"' -- $F                                   # no float
git grep -n -E '\{128\}|ed25519|p256|"algorithm"' -- $F                   # no classical encoding
git grep -n -E '"additionalProperties": ?true' -- $F                       # closed (open maps use propertyNames)
python3 -c 'import json,sys;d=json.load(open("spec/schemas/signed-artifact-schemas.json"));ids=set(sys.argv[1:]);[print(a["schema"],p) for a in d["artifacts"] if a["schema"] in ids for p,v in a.get("overrides",{}).items() if v.get("items")=={"type":"object"}]' chio.behavioral-feed.v1 $(printf 'chio.market.%s.v1 ' auto-bind bound-coverage claim-adjudication claim-dispute claim-package claim-payout-instruction claim-payout-receipt claim-response claim-settlement-instruction claim-settlement-receipt placement pricing-authority provider quote-request quote-response) $(printf 'chio.credit.%s.v1 ' exposure-ledger scorecard bond facility loss-lifecycle provider-risk-package capital-book capital-instruction capital-allocation) chio.underwriting.decision.v1 chio.underwriting.policy-input.v1 chio.runtime-attestation.appraisal-report.v1 chio.runtime-attestation.appraisal-result.v1   # no open item override
git grep -n -E 'captured-[0-9]+\.json' -- $(printf 'spec/schemas/signed-artifact-examples/%s/ ' chio.market.quote-request.v1)   # captures replaced (repeat per id)
```

One more check: every `type: array` in `F` has `maxItems`, verified by a 6-line jq or python walk in the PR description.

## 9. Unverified

- [U] The kernel and receipt types `$ref`ed for the behavioral-feed rows and privacy block (3.1.2 `receiptRowMeta`); the values of `RuntimeAssuranceTier`, `AttestationVerifierFamily` and the appraisal verdict, tier and reason enums.
- [U] Whether `gen-signed-artifact-schemas.py` passes a `$ref` in an `overrides` value through unchanged (S-TS6). If it does not, the defs are inlined per override.
- [U] Whether `agentSubject` holds a key (S-TS4).
- [U] Score ranges: whether `overall_score`, `effective_score`, `weight` and the ceiling factors lie in 0..1 (S-TS3).
- [U] Tighter bounds for `compliance score` (`u32`), `premium.basisPoints` (`u32`) and `coverageRatioBps` (`u16`).
- [U] The `events` array bound (1000) for capital-book.
- [U] The wave of each body crate (freeze-README T2-8 is itself [U wave]).
- [U] The `SignedExportPayload` impl line for `SignedUnderwritingPolicyInput` and the `chio-kernel` `SCHEMA_ID` at `KR/behavioral_analysis.rs:263`. Taken from the role table and the earlier read, not re-read.

## Findings on main

- **F-1. Signed envelopes nested inside signed bodies** (3.1.3). There are 21 embedded signatures and 13 levels in `claim-settlement-receipt` [V schema walk]. Every identity over an outer body, and the wrapper digest itself, covers the inner signature bytes (rule 5). A re-sign of any inner artifact under hedged ML-DSA changes every outer digest.
- **F-2. Embedded artifacts are verified against their own embedded key.** `verify_signed_artifact` (`MK/lib.rs:137-158`) calls `artifact.verify_signature(&artifact.signer_key)`. It is used at:
  - `MK/claim.rs:86-89, 230, 315, 386`;
  - `MK/settlement.rs:120, 225, 321, 529`.

  Any key can mint a bound coverage, exposure ledger, bond or loss event that passes `chio-market` validation. `CR/financial/validation.rs:416-442` does the same, but binds the key to a completeness attestation signer (`:399-404`). The reference form plus the pinned resolver for each referenced id closes this. Severity: high for any consumer that relies on `validate()` alone.
- **F-3. The generated schemas are shaped by the captured examples.**
  - Optional members absent from captures are refused: behavioral-feed `reputation` and `exportScopeNote`, and every `filters` member except `receiptLimit` [V `tsc`].
  - Arrays not filled in captures are open: the overrides `{"type":"array","items":{"type":"object"}}` on 19 ids [V], for example `behavioral-feed /receipts`, `scorecard /dimensions` and 4 pointers in quote-request.
  - Both break rule 3, in opposite directions.
- **F-4. Floats in signed bodies:**
  - `CreditScorecardSummary.overall_score` (`CD/lib.rs:514`)
  - `CreditScorecardReputationContext.effective_score` (`:495`)
  - `CreditScorecardDimension.score` and `.weight` (`:463-464`)
  - `UnderwritingReputationEvidence.effective_score` (`UW/lib.rs:231`)
  - `BehavioralFeedReputationSummary.effective_score` (`KR/behavioral_analysis.rs:65`)
  - `UnderwritingDecisionPolicy.minimum_approve_reputation_score`, `.deny_reputation_score_below`, `.reduce_ceiling_factor` (`UW/decision.rs:104, 105, 110`)
  - `UnderwritingDecisionReport.suggested_ceiling_factor` (`:204`)
  - `UnderwritingBudgetRecommendation.ceiling_factor` (`:239`)

  That is 11 struct members. Through embedding they appear at up to 11 schema pointers per market body [V]. Canonical JSON of floats is fragile across languages. All become integers.
- **F-5. Hex keys in bodies:**
  - `subject_key` in `CD/risk_reports.rs:656`, `CAE/capital_book.rs:157`, `capital_allocation.rs:72`, `capital_execution.rs:107`, `UW/lib.rs:230` and `KR/behavioral_analysis.rs:63`;
  - `subject_key` and `issuer_key` rows in `CD/lib.rs:283-285` and `KR/behavioral_analysis.rs:79-82`;
  - `CreditProviderFacilitySnapshot.signer_key` (`CD/risk_reports.rs:648`).

  All become `keyId`.
- **F-6. No body struct in scope has `deny_unknown_fields`** [V every struct cited]. Only the envelope (`lineage.rs`) and `MonetaryAmount` (`scope.rs:86`) have it.
- **F-7. `usize` on the wire:** query limits and `imported_signal_count` (`CD/lib.rs:499-500`; `UW/lib.rs:235-236`; `KR/behavioral_analysis.rs:68-69`; `capital_book_query.rs:19-25`). The width is platform-dependent and becomes a bounded integer.
- **F-8. Identity over signature bytes outside this card:**
  - the financial bundle `artifact_digest` is SHA-256 of the whole canonical signed envelope (`CR/financial/validation.rs:344-361, 387-401`);
  - parametric `bound_coverage_envelope_digest` (`MK/parametric.rs:336, 366, 930`).

  Neither is on the kept list (PC-TS2).
- **F-9. A different role's signature inside a `Capability` body.** `CapitalExecutionAuthorityStep.authority_proof` is a `Subject`-role envelope from the capital authority keys (`CD/credit/capital_execution_authority.rs:18-26, 72-110`). It is embedded in capital-instruction, capital-allocation, loss-lifecycle and claim-settlement-instruction. The reference form resolves it.
- **F-10. On main the trust-service key is the kernel authority key.** `load_behavioral_feed_signing_keypair` returns `SqliteAuthorityInspection::local_keypair()` or the authority seed (`TC/underwriting_and_support/policy_support.rs:655-683`). The feed signer's public key also becomes the trusted kernel key for reputation scoring (`TC/reports.rs:113-114`). Commercial market records, credit reports and capability issuance therefore share one key and one role. Wrapper v2 schema binding prevents cross-id substitution. It does not limit the blast radius of a compromise (S-TS5).
- **F-11. A parametric policy binds to a signed bound-coverage envelope digest** (`MK/parametric.rs:930-931`). After hedged re-signing, a policy bound to one envelope rejects an equally valid re-signed envelope of the same body.
- **F-12.** Appraisal import pins issuers by `trusted_signer_keys: Vec<String>` of hex keys (`AP/types.rs:242`; `AP/appraisal.rs:581, 631-633`). It becomes a `KeyId` list.

## For the steward

- **S-TS1. Reference form versus embedding (F-1).**
  - (a) The author recommends the reference form of 3.1.3: `artifactRef` plus an unsigned transport bundle, with the verifier checking digest, schema, signer and role.
  - (b) Keep embedding. Record a rule-5 exception per member with its reason. This accepts about 200 KB bodies and digests that change on every re-sign. Under (b), generated body types then hold signatures, and need `assert_not_impl_any!` with no `Hash`/`Ord`.
  - The same choice applies to `latestFacility` (snapshot plus `signerKeyId`, or `facilityRef`).
- **S-TS2. Ownership overlap.** These 29 files fall in T2-5 (1), T2-8 (24), T2-11 (2) and T2-12 (2). The author recommends that this card owns them and that those rows exclude them (PC-TS3). Otherwise this card becomes input to those four.
- **S-TS3. Float scale.** The author recommends basis points, 0..10000, assuming each value lies in 0..1 [U]. If any score exceeds 1, use milli-units with a stated maximum.
- **S-TS4. `agentSubject`.** If it carries an agent key (hex), it becomes `keyId`. If it is an opaque subject id, it stays `ident`. The author did not read its producer.
- **S-TS5. Resolved.** Use separate keys for `TrustServiceAttestation` and `Capability` per section 3.1.1. Feed signing cannot establish the kernel pin. Test `feed_signer_cannot_replace_trusted_kernel_key`.
- **S-TS6. Defs location and generator support for `$ref` in overrides** [U]. Proposed location: `SW/credit/trust-service-defs.v1.schema.json`.
- **S-TS7. Renames.** `subjectKey` becomes `subjectKeyId`, and `issuerKey` and `signerKey` likewise, so a stale parser fails on the member name and not only on the pattern. Confirm the house naming.
- **S-TS8. Freshness.** The reports (feed, ledger, scorecard, capital book, policy input, decision) have no `expiresAt`. Should the freeze add one as a binding member, or leave freshness to verifier policy? The author recommends leaving it to verifier policy, because it is not on main.
- **S-TS9. Where the shared envelope schema and the transport bundle are frozen.** Convention 1 fixes the envelope. No card named here owns its file, and the bundle (3.1.3) needs a home in the `chio-control-plane` wave card.
- **S-TS10. Member names.** The `<name>Ref` suffix collides with business-reference members on main: `placementRef`, `providerResponseRef`, `payoutReceiptRef`, `settlementReceiptRef`, `claimRef`, `providerQuoteRef`, `authorityChainRef`. This card uses `<name>ArtifactRef` where a name would clash. A uniform suffix (`...Artifact`) may read better. pricing-authority's `envelope` member is not a signed envelope; rename it to `authorityEnvelope`?

## Review bar

1. **Domain separation.** Met. Each id has its own `chio.<family>.<artifact>.body-digest.v1` domain (d), and wrapper v2 binds `T::SCHEMA_ID` (3.1.1). `artifactRef.schema` is a const per member (3.1.3).
2. **Identity over bodies, never signatures.** Met in the frozen form. Every embedded envelope becomes a body-digest ref (3.1.3). Two digests over envelopes outside the card are flagged (PC-TS2, F-8, F-11). `assert_not_impl_any!` is set per envelope alias (3.1.4 item 4).
3. **Hedged signing.** Met. Test N7 per id. No test compares signatures. The capture-based examples are replaced by hand-written `freeze-<n>.json`.
4. **Constant-time comparison and secrets.** n/a: no secret or MAC is in these bodies. Key loading (`policy_support.rs:655-683`) is a wave 5 concern.
5. **Fail-closed.** Met. Closed objects, required members with no defaults (`authorized` loses `#[serde(default)]`), and verifiers that refuse on any ref mismatch (R4, R5) or wrong role (N6).
6. **A negative test for every property.** Met. Section 7: N1 to N7, R1 to R5, F1, K1, K2, the id-specific (g) cases, and the w1b role tests.
7. **Illegal states unrepresentable.** Partly met. Closed enums, `const` schema, `keyId` in place of hex, and integers in place of floats. The conditionals typify drops are listed with the Rust checks that carry them (3.1.4 item 4). Open maps: `normalizedAssertions` and `vendorClaims` (S1).
8. **No TOCTOU.** Met in design. The verifier uses the inner body it verified, matched by digest (3.1.3). It does not re-parse the bundle copy.
9. **Replay, downgrade, confused deputy.**
   - Replay: expiry is present where main has it; reports are point-in-time (S-TS8).
   - Downgrade: no algorithm member exists, and the suite is implied.
   - Confused deputy: F-2 (self-asserted inner key) is closed by the pinned resolver plus `artifactRef.signer`. The shared `Capability` key remains a blast-radius concern (F-10, S-TS5).
