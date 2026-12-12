# W2e: the twelve `crates/economy` leaves on ML-DSA-87, role-resolved and identified by body

Wave 2 owner card for the economy crates that `crate-migration-order.md` assigns to `w2e`. The map sizes it L with 282 hits. This card is over L (section 2), so it is split into four ordered cards, w2e-1 to w2e-4. Each one compiles and tests on its own. Owner: the economy author, one worker per split card.

Evidence tags: **[V]** read by the card author with `git show` or `git grep` on arc `origin/main` at `2949907fc5`, inside one crate folder at a time; **[W]** read on `origin/pq/w1a` at `a8dbaf718b`, the newest stack ref with core-type code (`git branch -r --list 'origin/pq/*'`: `pq/w1a` is the only wave ref; there is no `pq/w1b` yet); **[R]** taken from a card or ruling in this folder, which is named; **[U]** not verified (section 9). Line numbers are `origin/main` numbers. a1a (on its way to main) changes `chio-credit` before this card starts: it deletes `ReceiptCryptoFloor` and `ReceivableIouCryptoFloor` (`git diff --stat origin/main origin/pq/a1a -- crates/economy`: 8 files, 171 lines out [V]). Line numbers in `receivable_iou.rs` and `local_account.rs` shift by that much.

Abbreviations: `E` = `crates/economy`. `LS` = `E/chio-listing/src`, `FI` = `E/chio-fiscal/src`, `FD` = `E/chio-finding/src`, `AP` = `E/chio-appraisal/src`, `OM` = `E/chio-open-market/src`, `CR` = `E/chio-credit/src`, `MK` = `E/chio-market/src`, `W3` = `E/chio-web3/src`, `AU` = `E/chio-autonomy/src`, `FC` = `E/chio-fincred/src`, `UW` = `E/chio-underwriting/src`, `TC` = `crates/platform/chio-control-plane/src/trust_control`.

## 1. Goal

At the end of w2e-4, all twelve crates build and pass their tests on `project/pq-cutover` with the w1a and w1b API. No crate carries a full public key in a signed envelope, verifies an artifact under the key that the artifact carries, hashes signature bytes into an id, digest or dedup key, or names an algorithm. Every verifier takes its expected role and resolves the signer's `KeyId` through a `RoleKeyResolver` (or a `KeySet` for party keys named in a verified body) before it verifies. Every id with a DELETE ruling that this card owns is gone from code and from `IDS_DELETED_PENDING_REMOVAL`. The six market purchase ids are migrated, not deleted. The lead approved this (section 4.2).

## 2. Branch, split and order

Each split card starts from `project/pq-cutover` and merges back into it. The branch names are `pq/w2e-1` to `pq/w2e-4`. The map's crate dependencies force an order that runs through three other wave 2 cards. Rule 2 of the map: a crate migrates only after all its workspace dependencies are migrated.

| Order | Card | Crates | Waits for (owner) | Size |
|---|---|---|---|---|
| 1 | **w2e-1** | `chio-web3-bindings`, `chio-fincred`, `chio-listing` | w1a, w1b (`chio-core-types`); B1 (the envelope change, section 3.1) | M |
| 2 | w2-trust | `chio-governance` needs `chio-listing` | w2e-1 | |
| 3 | **w2e-2** | `chio-fiscal`, `chio-finding`, `chio-appraisal`, `chio-underwriting` | w2e-1 (`chio-listing`); w2-trust (`chio-revocation-oracle`) | L |
| 4 | **w2e-3** | `chio-open-market` | w2e-2 (`chio-finding`, `chio-fiscal`); w2-trust (`chio-governance`, `chio-pheromone`, unless B5 removes that edge) | L |
| 5 | w2d | `chio-federation` needs `chio-open-market` and `chio-listing` | w2e-3 | |
| 6 | **w2e-4** | `chio-credit`, `chio-market`, `chio-web3`, `chio-autonomy` | w2d (`chio-federation`), w2b (`chio-did`), w2e-2 (`chio-appraisal`, `chio-underwriting`, `chio-fiscal`), `chio-security-types` (w1-sweep) | L |

The whole card is on the critical path. `chio-kernel` (w3a-0) depends on `chio-appraisal`, `chio-credit` and `chio-underwriting` (map row 161 [R]). So w3a-0 cannot start until w2e-4 merges. w2d cannot start until w2e-3 merges.

Inside each split card, the commits build in this order. Each commit compiles the crates it touches, and their tests pass. Every commit runs `cargo test -p <crate>` for its crates on the lane.

- **w2e-1:** (1a) `chio-web3-bindings`: no source change. It joins the frontier row with `--lib` only (section 5, back edges). (1b) `chio-fincred`: `PublicKey` members become `KeyId` (`FC/lib.rs:358, 381, 383`). (1c) `chio-listing` mechanical: `&Keypair` becomes `&RoleSigner`, and `verify_signature(&x.signer_key)` becomes role-resolved verification. (1d) `chio-listing`: delete `discovery::search` and its pricing-hint verifier branch. (1e) `chio-listing` outcome identities move from envelope digests to body refs.
- **w2e-2:** (2a) `chio-fiscal` `KeyId` signer set, and `fiscal_signer_key_id` deleted. (2b) `chio-fiscal` body refs, and the charter names its issuer. (2c) `chio-finding` mechanical, with `require_ed25519` deleted. (2d) `chio-finding` body refs. (2e) `chio-appraisal`: delete the descriptor module (three ids), and the remaining verifiers become role-resolved. (2f) `chio-underwriting`: aliases only.
- **w2e-3:** (3a) `chio-open-market` mechanical and authority verifiers. (3b) Purchase chain on the six live ids, with roles. (3c) Body refs in admission and purchase. (3d) Delete `finding_pheromone` (B5; held as its own commit, so it can be dropped if B5 is ruled the other way). (3e) The fiscal adapter self-test no longer signs.
- **w2e-4:** (4a) `chio-credit` envelopes fold into the shared form. (4b) `chio-credit`: clearing moves from FROST to the w2d quorum certificate. (4c) `chio-credit`: signature digests deleted, and trust sets become `KeyId`. (4d) `chio-credit`: delete `chio.obligation.status-proof.v1`. (4e) `chio-market`: delete `parametric`, and the rest become role-resolved. (4f) `chio-web3`: delete oracle and proof-bundle signatures. Preserve their unsigned bodies and the verifier report; binding certificates pinned (row 38). (4g) `chio-autonomy`: aliases deleted.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

Each finding is fixed by the design in 3.1 and 3.3, and section 7 names a negative test for each.

| # | Where [V] | What merely works |
|---|---|---|
| F1 | `FI/fiscal.rs:388-400`, `FI/fiscal.rs:704-706` | `VerifiedFiscalCharter::verify` verifies the charter under the key that the charter carries. Its pinned identity is SHA-256 of the whole signed envelope, signature included. The schedule issuer key is `charter.signed().signer_key`, and the charter body never names that key (`issued_by` is a label, `:207`). So the signing key is bound only through the signature bytes inside the digest. Re-signing the same charter gives a new identity. And the obvious fix, a body-only digest, would let anyone re-sign a pinned charter body and become the schedule issuer. |
| F2 | `FI/lifecycle/support.rs:69-73`; used at `FI/lifecycle/activation.rs:41, 181, 436, 478, 826`, `continuity.rs:507`, `proposal.rs:286, 563`, `readiness.rs:247`, `resolver.rs:244` | `signed_envelope_digest` hashes the whole envelope. It is used as the identity of every lifecycle artifact. It is also used to dedup approvals (`activation.rs:436`), next to a signer-id dedup at `:435`. This is a dedup over signature bytes. |
| F3 | `FI/fiscal.rs:77-87, 255, 810-818` | `fiscal_signer_key_id` matches on `SigningAlgorithm` and hashes Ed25519, P-256 or P-384 bytes by parsing the hex text prefix. Signer uniqueness is a `HashSet` of `to_hex()` strings. |
| F4 | `FD/envelope.rs:24-29`; `FD/admission.rs:44, 115-133`; `OM/finding_admission.rs:407-660`; `FD/audit_epoch.rs:138` | `signed_envelope_sha256` hashes the whole envelope, signature included. The admission, terms, backing and audit epoch pin each other by that value. |
| F5 | `LS/outcome/contract.rs:158, 211, 386, 766`; `LS/outcome/delivery.rs:388, 435, 489` | Outcome `envelope_digest` covers the signature. The delivery checkpoint chain links `predecessor_digest` over it. |
| F6 | `CR/factor/result.rs:1150, 1286`; `CR/receivable_iou.rs:638`; `CR/factor/authorization.rs:877-879, 954-956` | `signature_digest = sha256_hex(signature.to_hex())`, and the seller and buyer signature digests are stored as durable identity. `chio-store-sqlite` keys on them (`crates/platform/chio-store-sqlite/src/admission_operation_store/factor_assignment.rs:1278-1279, 1321-1323, 1389-1395, 1453-1454` [V]). This is identity over signature bytes, by name. |
| F7 | `CR/receivable_iou.rs:93-124`; `CR/local_account.rs:147`; `CR/credit/capital_execution_authority.rs:36, 114`; `CR/factor/claim.rs:71, 123`; `OM/purchase_verification.rs:404`; `W3/settlement_proof.rs:201-210` | Trust sets and principal ids are compared as hex strings of whole keys (`trusted_kernel_key_hexes`, `principal_id = to_hex()`). |
| F8 | `MK/lib.rs:137-155`; `MK/quote.rs:186, 347, 429-466`; `MK/placement.rs:41, 140, 259, 272, 308, 320`; `MK/settlement.rs:124, 328`; `W3/settlement.rs:220-231, 293`; `W3/anchors.rs:510-516, 636-646`; `W3/identity.rs:66-84`; `AP/appraisal.rs:586-592`; `AP/descriptor.rs:49, 111, 165-172`; `LS/util.rs:27-42`; `OM/authority.rs:18-71`; `OM/bidding.rs:483, 535`; `OM/purchase_verification.rs:271-345` | These verifiers verify under the embedded key. They are rows 4 to 14 and 17 to 19 of `scripts/self-key-verify-baseline.tsv`, and 60 classified entries in `scripts/check-self-key-verify.py` (lines 76-118 and 209-226 [V]). `OM/authority.rs` verifies at `:18-71` and checks the trusted list later, in a separate function at `:81-133`. A caller that calls one without the other is not refused. |
| F9 | `FD/envelope.rs:56-60` (17 call sites, listed by `git grep require_ed25519 -- E/chio-finding/src`), `FD/challenge_outcome.rs:439-440`, `FD/validate.rs:249-252, 366-367`; `OM/finding_pheromone.rs:512-513, 674`; `W3/anchors.rs:137-139` | Algorithm and weak-key checks. Each one is a run-time check of a property that the type now carries. |
| F10 | `FD/profile.rs:96-105` | `finding_checkpoint_log_id` derives the kernel log id from `ed25519_bytes()`. It must equal the kernel's derivation, and nothing ties the two together. w2c makes the kernel's id `local-log-<KeyId hex>` (`w2c-kernel-core.md:78, 111, 191` [R]). |
| F11 | `CR/clearing/mod.rs:60-100`, `CR/hook.rs:85-125`, `CR/obligation/credit_facility_bind.rs:390-430`, `CR/factor/authorization.rs:686-720`, `CR/receivable_iou.rs:440-500` | Five more envelope types, each with its own `sign(&Keypair)` and `verify_integrity_embedded_key`, and each carrying a full key. They behave the same as `SignedExportEnvelope`, by copy. |
| F12 | `OM/fiscal_adapter.rs:240-262, 301` | A production runtime self-test (called from `crates/platform/chio-control-plane/src/fiscal_runtime_readiness.rs:82` [V]) signs with a checked-in seed `[41; 32]`. It then trusts that key to check a binding that needs no signature. |
| F13 | `CR/local_account.rs:118-152` | The credit hook verifies the receipt under its embedded kernel key, then checks membership in the trusted set. It fails closed (a8ab section 3 confirms this [R]), and it stays fail-closed. But the order is verify-then-trust, and the set is fixed when the account is built. Correct by construction is to resolve the trusted key first, verify under it, and read the set at evaluation time. |
| F14 | `CR/clearing/finalization.rs:3, 520-550`; `abort.rs:3`; `lifecycle/replay.rs:3` | Clearing finalization binds `EconomicFrostBindingV1.signed_envelope_digest` to the FROST `proof_digest`. That is identity over an aggregate signature (w2d F4 [R]). |
| F15 | `OM/purchase_verification.rs:271-345` | The purchase chain checks each envelope under its own key first, and only then compares that key with the ask, the token or the authorization. It is correct today because every comparison happens. With the role-resolved API the comparisons become the key resolution itself. |

### 3.1 Shared API decisions (every split card uses them)

**The envelope (B1).** `SignedExportEnvelope<T>` (`chio-core-types/src/receipt/lineage.rs:414-453` [W]) becomes `{ body: T, signer: KeyId, signature: Signature }`, with `deny_unknown_fields` kept. `signerKey` is deleted. This is tranche 2 convention 1 as written in `f2-cli-operator-config.md` 3.1 [R]. The API:

```rust
impl<T: SignedExportPayload + Clone> SignedExportEnvelope<T> {
    pub fn sign(body: T, signer: &RoleSigner) -> Result<Self>;      // RoleSigner refuses a schema outside its role (w1b)
    /// Role from the registry for T::SCHEMA_ID; ensure_schema_role; resolve(role, &self.signer);
    /// unknown id refuses before any verification; then verify_wrapped under the resolved key.
    pub fn verify(self, keys: &dyn RoleKeyResolver) -> Result<VerifiedExport<T>>;
    /// For a party key named inside an already verified body (seller, buyer, payer):
    /// the caller passes the expected KeyId and the untrusted side keys.
    pub fn verify_as(self, expected: &KeyId, side_keys: &KeySet) -> Result<VerifiedExport<T>>;
    pub fn body_ref(&self) -> Result<SignedBodyRef>;
}
/// Private fields, no Deserialize, no Clone; built only by verify or verify_as.
pub struct VerifiedExport<T> { body: T, signer: KeyId, body_ref: SignedBodyRef }
/// SHA-256("chio.signed-body-ref.v1\0" || SHA-256(schema id) || signer KeyId || SHA-256(canonical body)).
/// 64 lowercase hex on the wire. Never covers signature bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignedBodyRef([u8; 32]);
```

`verify_signature(&self, pinned: &PublicKey)` is deleted. Nothing in the twelve crates may verify without first resolving a role.

**Why `SignedBodyRef` binds the signer id (F1).** A reference to a signed artifact names the statement (schema and body) and who made it (signer `KeyId`). It never names the signature bytes. Two hedged signings of one body by one key give the same reference. That is the w1a rule. A re-signing by another key gives a different reference. That closes F1 without adding an issuer member to every body. Every `*_envelope_sha256`, `envelope_digest` and `signed_envelope_digest` in the twelve crates becomes a `SignedBodyRef`. The freeze renames each member `*_ref` (B2).

**Party keys.** Bodies name parties by `KeyId` (`seller`, `buyer`, `payer`, `issuer`, `venue`, `collateral_authority` and the rest; F7, and master plan 3: "signed bodies carry key ids" [R]). A full party key travels once. The `keys` side table is unsigned, re-hashed on load through `KeySet::from_untrusted_keys`, and next to the envelope wherever the key is not pinned locally. A party key is trusted only through a verified body that names its `KeyId`, or through a pinned resolver.

**Fail closed.** An empty resolver, an id the resolver does not know, a role mismatch, a side key that hashes to another id, or a duplicate id each refuses with its own error variant. No error path defaults to allow.

### 3.2 Mechanical mapping onto w1a and w1b, and codemods

No codemod exists: `plan/tools/` holds only `crate-map` [V `ls`], and there is no `w3a-0-chio-kernel-mechanical.md`. Map rule 6 requires committed codemods (B3). The mapping below is what the codemod `plan/tools/codemods/w1a-signer-api` must do. Until it exists, the worker applies the rows by hand and lists each file in the PR text.

| On main | After | Notes |
|---|---|---|
| `X::sign(body, &Keypair)`, `sign_with_backend(.., &dyn SigningBackend)` | `X::sign(body, &RoleSigner)` | Every `Signed*::sign` in the twelve crates takes `&RoleSigner`. Keys are never loaded in these crates. The control plane passes signers built from `RoleSeedDirectory` (w8k [R]; lead) |
| `keypair.sign_wrapped(SCHEMA, &canonical)` (`FD/validate.rs:354`, `FD/audit_epoch.rs:109`, `CR/clearing/mod.rs:81`, `CR/factor/authorization.rs:701`, `CR/obligation/credit_facility_bind.rs:408`) | `sign_wrapped_bytes(&role_signer, SCHEMA, &canonical)?` | w1a: `sign_wrapped_bytes` [W `crypto.rs:485`] |
| `sign_wrapped(&backend, ..)` with `B: SigningBackend` (`CR/local_account.rs:50-190`, `CR/receivable_iou.rs:447-460, 645-682`, `FD/validate.rs:363-376`) | `sign_wrapped(&role_signer, ..)`; generic `B` deleted | `LocalCreditAccount` holds an `Arc<RoleSigner>` |
| `x.verify_signature(&x.signer_key)`, `verify_integrity_embedded_key()` | `x.verify(&resolver)` or `x.verify_as(&expected_id, &side_keys)` | F8, F11 |
| `PublicKey` member of a signed body | `KeyId` | F7 |
| `key.to_hex()`, `PublicKey::from_hex` | `key.id()` (identifier), `to_text`/`from_text` (travelling key) | cutover-wave-items, "Callers of the removed `PublicKey` hex" [R] |
| `signature.to_hex()`, `Signature::from_hex` (`FD/validate.rs:356, 376, 399`) | `to_text`/`from_text` (`sig1.`) | |
| `.algorithm()`, `SigningAlgorithm`, `is_weak_ed25519`, `ed25519_bytes` | deleted | F9 |
| `Vec<PublicKey>` trust lists, hex sets | `RoleKeyResolver` (pinned role keys) or `BTreeSet<KeyId>` | |
| `Hash::from_hex` on Merkle and chain hashes | unchanged | not keys |

### 3.3 Per crate

Each block gives (1) the signer, verifier and key sites, (2) roles kept and DELETE rows, (3) the mechanical work, and (4) the semantic changes.

#### chio-web3-bindings (w2e-1, 642 lines)

1. No signer, verifier or key site. The one map hit is `tests/parity.rs:55, 92` (`signature_set`, ABI event signatures) [V].
2. No ids.
3. None. The packaged artifacts (`artifacts/ChioEscrow.json:63, 892`, `ChioIdentityRegistry.json`, `mocks/Mock1271Admin.json`) are regenerated by the contracts cards (c3, c7, c6 package hashes [R]), not here.
4. None. The crate joins the frontier with `--lib` only (section 5).

#### chio-fincred (w2e-1, 470 lines)

1. Types only: `SignedFinancialSourceMemberV1`, `SignedFinancialSourceCheckpointV1` and the completeness attestation are `SignedExportEnvelope` aliases (`FC/lib.rs:321, 372, 402-403`). Key members: `checkpoint_authority_key` (`:358, 383`) and `source_signer_key` (`:381`). The signer and verifier are in `CR/financial_credentials.rs` (below).
2. Roles: the `chio.fincred.*` ids stay under `Subject` [assumed, w1b 3.4].
3. The three key members become `KeyId`.
4. `artifact_digest`, `source_artifact_digest(s)` (`FC/lib.rs:265, 275, 328, 394`) become `SignedBodyRef`.

#### chio-listing (w2e-1, 9,967 lines)

1. Signers: `SignedGenericListing::sign`, `SignedGenericNamespace`, `SignedGenericTrustActivation`, `SignedListingPricingHint` (aliases at `LS/listing.rs:175, 269`, `LS/trust_activation.rs:196`, `LS/discovery.rs:111`). Outcome signers are at `LS/outcome/contract.rs:141, 332, 687`, `delivery.rs:296, 665, 903`, `evidence.rs:188, 380` and `predicate.rs:167`, all with `&Keypair`. Verifiers: `LS/util.rs:27-42` (embedded key, then compared with `namespace_ownership.signer_public_key`), `LS/trust_activation.rs:343` (`trusted_local_operator_signer: &PublicKey`), `LS/discovery.rs:315` (search), and the outcome authenticators (script entries at lines 95-101). Key members: `signer_public_key` (`LS/listing.rs:109`), outcome `anchor_key` and `receiver_key` (`LS/outcome/delivery.rs:53, 58, 107, 112`), and `OutcomeParty.key` (`LS/outcome/mod.rs:81, 89, 110`).
2. Roles kept: `chio.registry.listing.v1` and `chio.marketplace.listing-pricing-hint.v1` under `Subject` (the venue listing key, D5 and the lead ruling). `chio.registry.namespace.v1` and `chio.registry.trust-activation.v1` under `GovernanceAuthority` (`4a714068aa`). `chio.outcome.*` under `Subject` [assumed]. **Deleted code:** `discovery::search` and its pricing-hint verifier branch (`LS/discovery.rs:315` and the rest of `search`), the `discovery` test module that only drives search (`:631-1030`), and `tests/search_compare.rs`. `provider_signing_key` (`:565-569`) goes too if search is its only caller [U]. `bidding.rs` calls it at `OM/bidding.rs:379`; the steward ruled that path live, so the worker moves the helper into `chio-open-market` if `chio-listing` no longer needs it. The id itself stays.
3. Mechanical work per 3.2. `namespace_ownership.signer_public_key` becomes `signer: KeyId`.
4. Semantic changes: `ensure_generic_listing_signed_by_namespace_owner` becomes `verify_listing(listing, side_keys) -> VerifiedExport<GenericListingArtifact>`, through `verify_as(&body.namespace_ownership.signer, side_keys)`. That makes a listing self-consistent, not trusted. Trust comes only from a trust activation verified under the pinned `Capability` resolver whose body names the listing signer's `KeyId` (`evaluate_generic_trust_activation`, `LS/trust_activation.rs:340-365`). Outcome `envelope_digest` and the delivery `predecessor_digest` chain become `SignedBodyRef` (F5). The authenticators already pin their keys (script class PINNED); they move to `verify_as` with the pinned id.

#### chio-fiscal (w2e-2, 7,153 lines)

1. Signers: `FiscalCharterBuilder::sign` (`FI/fiscal.rs:369`), schedule (`:610-622`), approval (`FI/lifecycle/activation.rs:111-129`), activation (`:296-325`), continuity checkpoint (`continuity.rs:413-436`), proposal (`proposal.rs:215-225`), proposal admission (`:480-503`) and readiness (`readiness.rs:188-205`). Verifiers: `VerifiedFiscalCharter::verify` (`FI/fiscal.rs:388`, own key), `verify_schedule_issuer` (`:698-714`), `verify_envelope` (`FI/lifecycle/support.rs:75-90`, own key), and the member and authority comparisons at `activation.rs:155-165, 380-381`, `proposal.rs:95-99, 248-257, 347, 557-558`, `continuity.rs:474-476` and `readiness.rs:240-242`. Key members: `FiscalSigner.public_key` (`:57`), `bootstrap_authority_key` and `anchor_authority_key` (`proposal.rs:32, 37`), `admission_authority.public_key` (`proposal.rs:313`), and `SignedOpenMarketFeeSchedule` (`FI/fee_schedule.rs:118`).
2. Roles: `chio.fiscal.*` under `Subject` [assumed, w1b 3.4]. Each charter signer and the anchor authority sign with their own identity key. The freeze reads them (B8). `chio.registry.market-fee-schedule.v1` is under `OperatorConfig` (D5). No DELETE row.
3. Mechanical work per 3.2. `FiscalSigner` becomes `{ key_id: KeyId }`, with the key in the side table. `fiscal_signer_key_id` and `decode_prefixed_key` are deleted (F3; cutover-wave-items names `FI/fiscal.rs:812` [R]).
4. Semantic changes: every lifecycle digest and the charter digest become `SignedBodyRef` (F1, F2). The genesis policy pins the charter's `SignedBodyRef`, so it pins body and issuer key together. The schedule issuer is the `KeyId` in the pinned ref, never a key taken from an envelope. Approvals are deduplicated by signer `KeyId` only. The second dedup over envelope digests (`activation.rs:436, 826`) is deleted. The charter is verified with `verify_as(&pinned_ref.signer, side_keys)` and then `body_ref == pinned_ref`. A charter that is not pinned is refused. There is no "verify under its own key".

#### chio-finding (w2e-2, 13,182 lines)

1. Signers: `sign_finding` and `sign_finding_with_backend` (`FD/validate.rs:347-380`), and the audit seed witness (`FD/audit_epoch.rs:92-110`). Every other family is a `SignedExportEnvelope` that the control plane signs. Verifiers: `verify_pinned_envelope` (`FD/envelope.rs:37-55`, compares with the pinned key, then verifies), `FD/validate.rs:395-420` (the finding under its own `issuer`), audit seed witness (`FD/audit_epoch.rs:197-215`, embedded; pinned at `:244-245`), and the pinned verifiers at `FD/admission.rs:275`, `audit_report.rs:173`, `audit_round_authorization.rs:69`, `backing.rs:168`, `challenge.rs:691`, `challenge_enforcement.rs:306`, `challenge_outcome.rs:525`, `failed_delivery.rs:150`, `finalized_bond_snapshot.rs:188`, `key_revocation.rs:117, 128`, `profile.rs:340`, `purchase_record.rs:193` and `report.rs:331`. Key members: 25 `PublicKey` fields (list: `git grep -n ': PublicKey' -- E/chio-finding/src`).
2. Roles: Use the integrated 40-role target (39 wrong roles per retained signed id). The purchase rows are present at `c18fb537ed`, the 39-role checkpoint. Lead S-3, 23:43 ET. Pin a FindingPool reservation signer and a distinct independently enrolled Subject purchase-record signer bound to the configured purchase authority. Never infer the latter from buyer identity. Verify both statuses separately and require independent buyer and payer consent. Hold purchase standing until coordinator, profile, challenge and offline verifier agree. Among retained rows, pool allocation is `FindingPool`, status-intent submission is `Revocation`, hosted replication check and worker attested result are `AttestationAuthority`. The six `chio.finding.effect.*` tags stay unsigned. No DELETE row owned here. `FD/finalized_bond_snapshot.rs` follows the bond snapshot freeze item (cutover-wave-items, "Not verified" [R]). Only its `seller` member changes here.
3. Mechanical work per 3.2. `require_ed25519` and its 17 call sites are deleted (F9). `Finding.signature` becomes `sig1.` text, and `Finding.issuer` becomes `KeyId`.
4. Semantic changes: `signed_envelope_sha256` is deleted and replaced by `body_ref()` (F4). Every `*_envelope_sha256` member becomes a `SignedBodyRef`. `verify_pinned_envelope(envelope, pinned)` becomes `verify_as(&pinned_id, side_keys)`, or `verify(&resolver)` where the venue resolver pins the role. `finding_checkpoint_log_id(signer: &KeyId)` returns `format!("local-log-{}", signer.to_hex())` (F10). It is pinned by the test `finding_log_id_equals_the_kernel_core_log_id_for_one_key`, which uses a fixed vector shared with w2c. `compute_finding_id` (`FD/validate.rs:337-343`) already clears the signature and stays as it is.

#### chio-appraisal (w2e-2, 4,768 lines)

1. Signers: `AP/descriptor.rs:46, 108, 162` (descriptor, reference values, trust bundle). Verifiers: `AP/descriptor.rs:49-66, 111-130, 165-172` (own key), `verify_signed_runtime_attestation_record` (`AP/attestation_verification.rs:36-53`, `trusted_authority: &PublicKey`), and `evaluate_imported_runtime_attestation_appraisal` (`AP/appraisal.rs:577-592`: own key, policy check later, `signer_key.to_hex()` at `:581`).
2. Roles kept: `chio.runtime-attestation-evidence.v1` under `AttestationAuthority`. appraisal result and appraisal report under `TrustServiceAttestation` (`4a714068aa`). **DELETE, owned here:** `chio.runtime-attestation.reference-values.v1`, `chio.runtime-attestation.trust-bundle.v1` and `chio.runtime-attestation.verifier-descriptor.v1` (D1, role-table-ruled rows 193-195). Code that goes: all of `AP/descriptor.rs` (three signers, three verifiers and their argument structs), the descriptor and trust-bundle tests in `AP/src/tests.rs` (`:132-150`, `:425-710`), baseline rows 4-6, and the three types and their registry rows in `chio-core-types` (3.5).
3. Mechanical work per 3.2.
4. Semantic changes: the attestation record is verified through the `AttestationAuthority` resolver. The existing refusal when that key equals the appraisal key moves into the resolver test (`chio-finding-verifier/src/verify.rs:638-645` is w4-trust's). The imported appraisal result is verified through the local policy's `Capability` keys before any field is read. The `InvalidSignature` reason code becomes a refusal ordered before schema checks, so a forged result never reaches the policy evaluation.

#### chio-underwriting (w2e-2, 3,161 lines)

1. Aliases only: `SignedUnderwritingDecision` (`UW/decision.rs:277`) and `SignedUnderwritingPolicyInput` (`UW/lib.rs:380`). The verifier is in `chio-credentials` (w3d).
2. Roles: `chio.underwriting.decision.v1` under `Capability` and `chio.underwriting.policy-input.v1` under `TrustServiceAttestation` (`4a714068aa`).
3. Tests only: `UW/decision.rs:1089-1095, 1345-1354`.
4. None.

#### chio-open-market (w2e-3, 16,756 lines)

1. Signers in this crate: `OM/bidding.rs:450` (capability token, seller key), `:465` (ask), `:533` (accepted bid), `OM/recovery.rs:377` (recovery capability), and `OM/fiscal_adapter.rs:303` (self-test, F12). The control plane also signs these ids (below). Verifiers: `OM/authority.rs:18-71` (five artifacts, own key), `:81-133` (trusted list, separate function), `OM/bidding.rs:269-279` (reservation, pinned), `:334-337` (bid under `agent_subject`), `:346-375` (listing and pricing under own key, then compared with the namespace signer), `:483-490` (ask), `:535` (accepted), `OM/purchase_verification.rs:271-345` (F15), `OM/finding_pheromone.rs:586-612, 681-707`, `OM/recovery.rs:219, 291`, and `OM/fiscal_adapter.rs:195-200` (`trusted_local_operator_signers`). Key members: `token_subject` (`bidding.rs:208`), `agent_subject` (`:311`), `PurchaseVerificationAuthorities` (`purchase_verification.rs:100-102`), recovery authorities (`recovery.rs:79-89, 107`), and `finding_audit.rs:133, 372, 393, 972`.
2. **The six market purchase ids are live** (steward correction, then lead approval; role-table-ruled rows 129-133 are reversed; the ruling is recorded at role-table-ruled.md:427-433). Signer, verifier and role for each, from the author's read [V]:

   | Id | Signed by (key) | Where signed | Verified where | Role |
   |---|---|---|---|---|
   | `chio.marketplace.bid-request.v1` | buyer custodial credential `signing_key` | `TC/finding_operator_purchase.rs:814` | `OM/bidding.rs:334-337` (pinned `agent_subject`); `OM/purchase_verification.rs:314-320` (pinned to `ask.token_offer.subject`) | `Subject` |
   | `chio.marketplace.ask-response.v1` | seller custodial key, the same key that mints the capability token (`OM/bidding.rs:450`) | `OM/bidding.rs:465`, via `TC/finding_operator_purchase.rs:833, 1212` (`seller_key()` at `:364-377`) | `OM/bidding.rs:483-490`; `OM/purchase_verification.rs:304-311`; `TC/finding_purchase_coordinator.rs` `reserve` (`:711-743`) | `Capability` |
   | `chio.marketplace.accepted-bid.v1` | buyer custodial credential `signing_key` | `OM/bidding.rs:533` via `accept_finding_purchase` (`TC/finding_operator_purchase.rs:1344-1351`) | `OM/purchase_verification.rs:338-345` (must equal the token subject) | `Subject` |
   | `chio.marketplace.reservation-receipt.v1` | venue purchase authority `keys.purchase` | `TC/finding_purchase_coordinator.rs:1179` | `TC/finding_operator_purchase.rs:1339-1342` (pinned); `OM/bidding.rs:269-279` (pinned `expected_reservation_authority`) | `FindingPool` |
   | `chio.marketplace.listing-pricing-hint.v1` | venue listing key, the same key as the listing | `TC/finding_verified_fix.rs:1239-1258` | `OM/purchase_verification.rs:274-282` (own key today); bound by `pricing_hint_envelope_sha256` (`FD/admission.rs:120`) | `Subject` |
   | `chio.finding.operator-purchase-job.v1` (`FINDING_BUYER_ASK_SIGNATURE_SCHEMA`, registered Subject at `c18fb537ed`) | buyer custodial credential, over the ask body | `TC/finding_purchase_coordinator.rs:76-85` | `TC/finding_purchase_coordinator.rs:87-98` | `Subject` |

   Rows still ruled DELETE in this crate: none. `chio.registry.governance-case.v1`, `chio.registry.governance-charter.v1` and `chio.registry.market-penalty.v1` are under `GovernanceAuthority`. `chio.registry.trust-activation.v1` is under `GovernanceAuthority`. `chio.registry.market-fee-schedule.v1` is under `OperatorConfig` (D4, D5). **Approved cut (B5):** `OM/finding_pheromone.rs` whole, with `chio.finding.current-listing-assertion.v1` (`:35-36`) and `chio.finding.pheromone-indicator.v1` (`:29`). It has no caller outside the crate. The control plane and the CLI were checked [V], and the module's only input is a pheromone deposit, which nothing produces after Q-A. Its tests go with it: `tests/finding_admission/pheromone_carrier.rs` and `pheromone_freshness.rs`.
3. Mechanical work per 3.2.
4. Semantic changes:
   - `OM/authority.rs`: each `verify_signed_*` takes the resolver for its id's role and returns a `VerifiedExport`. The split trusted-list check (`:81-133`) is deleted, because resolution is the check (F8).
   - Purchase chain (F15): `verify_purchase_context_pure` resolves each signer before it verifies:
     - The listing and pricing hint resolve through `verify_as` on the admission's listing signer `KeyId`.
     - The ask resolves through `verify_as(finding.issuer or authorization.seller)` under `Capability`. The token offer issuer must equal it.
     - The bid and the accepted bid resolve through `verify_as(ask.token_offer.subject)` under `Subject`.
     - The reservation resolves through the pinned `FindingPool` resolver at `OM/purchase_verification.rs:102,379`. Reject substituting the Subject record signer, an unverified status or missing consent. Coordinate the split with `TC/finding_purchase_coordinator.rs:1179,1618`.
   - Every `*_digest` link in the chain (`bid_digest`, `ask_digest`, the admission bindings) is a body digest or a `SignedBodyRef`. At `23b56d176c`, the ask body at `OM/bidding.rs:174–188` embeds the signed token. Hashing it at `OM/purchase_verification.rs:341–343` still includes signature bytes. Hold the replacement identity and carrier on the [S-3 evidence proposal](../s3-purchase-evidence-proposal.md). Verify original signatures separately.
   - `payer_key_hex` (`:404`) becomes `payer: KeyId`.
   - Self-test (F12): `verify_fiscal_fee_schedule_binding` splits into `fee_schedule_binding_matches(body, binding, ..)`, which is pure, and the verified wrapper. `self_test_fiscal_open_market_penalty_gate` calls only the pure function. The `[41; 32]` seed and its signature are deleted.
   - `recovery.rs`: the original capability is verified under the resolved issuer, and the receipt under the pinned `Receipt` resolver, through w2c's `VerifiedCapability` and receipt API [R w2c].

#### chio-credit (w2e-4, 35,147 lines)

1. Signers: `CR/clearing/engine.rs:129-165` (round core, statements, intents, transformations, output manifest), `clearing/abort.rs:450-465, 572-583`, `clearing/finalization.rs:403-414`, `credit/capital_execution_authority.rs:44`, `factor/authorization.rs:183-186, 695-707, 760-770`, `factor/result.rs:414-417, 867-869`, `financial_credentials.rs:550-606`, `local_account.rs:190`, `obligation/credit_facility_bind.rs:401-413, 463-495`, `obligation/status.rs:575-578` and `receivable_iou.rs:447-460, 682`. Verifiers: the 33 script entries (lines 78-91, 209-224). They are PINNED or GUARDED, meaning compare, then embedded verify. Plus `local_account.rs:122-152` (F13), `receivable_iou.rs:576-592, 845`, and `financial_credentials/verification.rs:37-65`.
2. Roles: For `chio.credit.*` at `4a714068aa`, `loss-lifecycle`, `capital-instruction` and `capital-allocation` require `Capability`. `exposure-ledger`, `scorecard`, `facility`, `bond`, `provider-risk-package` and `capital-book` require `TrustServiceAttestation`. `capital-authority-step-proof`, `facility-bind`, `iou-envelope` and `receivable-iou-envelope` stay under `Subject` (role-table-ruled section 5 [R]). Check clearing and factor ids individually. In particular, factor assignment acknowledgement and assignment not applied use `Receipt`. **DELETE, owned here:** `chio.obligation.status-proof.v1` (D1, row 137). Code that goes: the signer (`CR/obligation/status.rs:572-581`), the verifier `verify_obligation_status_proof` (`:737-753`) and its types (`:600-720`), the status-proof binding in the assignment result verifier (`CR/factor/result.rs:1378-1381`, the `status_proof` argument), script entry line 90, and `tests/obligation_status.rs` (whole file if it covers only the proof [U]). `chio-store-sqlite` `commit_factor_assignment` (`factor_assignment.rs:649, 1116, 1805`) stops compiling until w5-store-sqlite deletes that path.
3. Mechanical work per 3.2. The five private envelope types (F11) fold into `SignedExportEnvelope` where the body is one signer's statement (`clearing/mod.rs`, `hook.rs` IOU, `receivable_iou.rs`). The co-signed forms (`AssignmentAgreementSignatureV1`, `CreditFacilityBindSignatureV1`) keep their shape as `{ signer: KeyId, signature }` per party, and each party is resolved through the trust context's pinned `KeyId`.
4. Semantic changes:
   - F6: `signature_digest` (`result.rs:1150, 1286`, `receivable_iou.rs:638`) and `seller_signature_digest`/`buyer_signature_digest` (`authorization.rs:877-956`) are deleted. The durable identity is the `SignedBodyRef`, plus the party `KeyId` for each co-signature. `envelope_digest` (`authorization.rs:340`, `result.rs:1149`, `receivable_iou.rs:637`) becomes a `SignedBodyRef`. w5-store-sqlite moves its columns (3.6).
   - F7: `ReceivableIouReceiptTrust` holds a `RoleKeyResolver` for `Receipt` instead of `trusted_kernel_key_hexes`. `principal_id` (`capital_execution_authority.rs:36, 114`) is the principal's `KeyId` hex. The factor claim issuer map (`factor/claim.rs:71, 123`) is keyed by `KeyId`.
   - F13, trusted at query, as in a8ab: `LocalCreditAccount` holds `Arc<dyn RoleKeyResolver>` for `Receipt` and reads it on each `evaluate`. Order: the receipt's `signer: KeyId` (w2c) is resolved, the receipt is verified under the resolved key, then the id and action hash checks run. A kernel removed from the resolver is refused on the next evaluation with no rebuild. The constructor with no trusted set keeps failing closed: the resolver is a required argument, and an empty one refuses every receipt. `receivable_iou.rs` `verify_receipt` follows the same order. "Issuer key differs from kernel key" (`receivable_iou.rs:593`) and "issuer differs from creditor" (`:609-616`) become `KeyId` comparisons and stay.
   - F14: clearing uses w2d's `VerifiedQuorumAuthorization` and `EconomicQuorumBindingV1 { authorization_slot_id, authorization_id, action_digest, signer_set_digest }` [R w2d 3.1, author decision 2]. `frost_binding` and every `chio_federation::frost` import go. Historical verification uses `verify_historical_completed_authorization` [R]. w2d lists these files for "wave 2 economy leaves or later" (w2d 3.7 [R]); this card owns them.
   - Reputation fail-closed: the a8ab note covers `chio-reputation` (w2-trust), not this crate. Nothing in `chio-credit` relaxes it.

#### chio-market (w2e-4, 12,846 lines)

1. Signers in this crate: tests only (`MK/insurance_flow.rs:1016-1044`, the parametric tests). The trust service signs the `chio.market.*` ids. Verifiers: `MK/lib.rs:137-155` (own key), `quote.rs:186, 347, 429-466`, `placement.rs:41, 140, 259, 272, 308, 320`, `settlement.rs:124, 328`, `insurance_flow.rs:795-822` (receipt under `resolved.signer_key`), and the parametric verifiers.
2. Roles: Of the 15 `chio.market.*` ids at `4a714068aa`, `claim-payout-instruction`, `claim-settlement-instruction`, `pricing-authority`, `auto-bind` and `claim-adjudication` require `Capability`. The remaining ten registered rows require `TrustServiceAttestation`. Refuse unknown ids. **DELETE, owned here:** `chio.parametric.policy.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1` and `chio.parametric.evidence-source-checkpoint.v1` (D1, rows 139-142). Code that goes: `MK/parametric.rs` and `MK/parametric/` whole. Every type there hangs off the policy, and nothing outside the crate names `parametric` (checked in control plane, CLI, settle, core, store [V]). Also goes: `MK/tests_parametric_input.rs`, `MK/tests_parametric_replay.rs`, `MK/parametric/claim/payout_tests.rs`, script entries lines 103-109, and the `chio-federation` FROST references that w2d 3.7 lists under `chio-market` `parametric/*.rs` [R].
3. Mechanical work per 3.2.
4. Semantic changes: `verify_signed_artifact` (`MK/lib.rs:137`) requires a `RoleKeyResolver` and verifies each nested artifact in a quote, placement or settlement under its own registered role (F8, baseline rows 9-13). `ResolvedReceiptEvidence.signer_key` becomes `signer: KeyId`, resolved through a `Receipt` resolver read at verification time (trusted at query). A receipt source cannot supply its own key.

#### chio-web3 (w2e-4, 10,293 lines)

1. Signers: `sign_oracle_conversion_evidence` (`W3/anchors.rs:217-226`, test and fixture callers only [R]). Verifiers: `W3/anchors.rs:233-263` (oracle evidence, trusted list), `:505-520` (checkpoint statement under embedded `kernel_key`), `:632-682` (inclusion proof: receipt embedded, binding self-signed), `W3/identity.rs:66-84` (binding under the certificate's own key), `W3/settlement.rs:220-231, 293` (capital instruction and bond under their own keys), and `W3/settlement_proof.rs:67, 110-116, 189-222, 1002-1052` (five trusted sets). Key members: `kernel_key` (`anchors.rs:71, 694`), `chio_public_key` (`identity.rs:21`), the trusted sets (`settlement_proof_types.rs:128-132`), and `signer_key: String` (`:53`).
2. Roles kept: `chio.key-binding-certificate.v1` under `Subject` (w1b 11 [R]). `chio.checkpoint_statement.v1` under `Checkpoint`. The capital instruction uses `Capability` and the bond uses `TrustServiceAttestation`. **Remove signatures and retain the five unsigned bodies:**
   - `chio.oracle-conversion-evidence.v1` (D2, `unsigned-body` at `4a714068aa`): remove `W3/anchors.rs:217-263` (signer and verifier); the branch at `W3/settlement_proof.rs:110-116`; the members `oracle_public_key` and `signature` of the evidence type; `trusted_oracle_keys` (`settlement_proof_types.rs:132`); and the oracle test at `W3/tests.rs:281`. `chio-link` builds the evidence with those members `None` (`chio-link/src/lib.rs:190-191` [R]) and follows in w3e.
   - `chio.web3-settlement-proof-bundle.v1` (D2): retain the body and its schema check at `W3/settlement_proof.rs:1109` [V]. Move the id from pending deletion to `unsigned-body`. Delete the bundle-signature verifier `W3/settlement_proof.rs:185-230`, the `bundle_signature` member, `trusted_bundle_signer_keys` (`:128`) and their tests.
   - `chio.public-settlement-verifier-report.v1` stays `unsigned-body` with its report (`settlement_proof.rs:132-133`).
   - `chio.web3-settlement-dispatch.v1` stays `unsigned-body` (`W3/settlement.rs:96, 155`).
   - `chio.web3-settlement-execution-receipt.v1` stays `unsigned-body` with its existing validation.
3. Mechanical work per 3.2. `require_ed25519`-style check at `anchors.rs:137-139` is deleted.
4. Semantic changes, the "Binding certificates are pinned" item of cutover-wave-items. That item names "the wave 3 card" for `chio-web3`, and the map makes `chio-web3` w2e's (B4):
   - `verify_web3_identity_binding(binding, expected: &KeyId)` compares `certificate.chio_key` with `expected` before it verifies.
   - `verify_anchor_inclusion_proof` and `verify_checkpoint_statement` take the trusted `Checkpoint`/`Receipt` resolvers and the expected operator `KeyId`. Baseline rows 17 and 18 are deleted.
   - `validate_web3_settlement_dispatch` requires `Capability` for the capital instruction and `TrustServiceAttestation` for the bond (row 19).
   - `operator_binding` in `trust_profile.rs:104` compares the `KeyId`.
   - The four remaining trusted sets become `KeyId` sets, and empty sets refuse (`settlement_proof.rs:1046` already refuses).
   - The registry-evidence deletion in the public proof (`settlement*.rs`, `chain.rs`) waits for c7 and stays with the w3e paragraph as a layered item (cutover-wave-items, wave 3 [R]).

#### chio-autonomy (w2e-4, 2,332 lines)

1. No signer or verifier. There are nine `SignedExportEnvelope` aliases (`AU/model.rs:251, 285, 321, 378, 406, 453, 470, 498, 530`) and the test `AU/tests.rs:686-697` (`sign_and_verify`, `signed_artifact_capture_autonomy_artifacts`).
2. **Remove signing only:** the nine ids `chio.autonomous-pricing-input.v1`, `-pricing-authority-envelope.v1`, `-pricing-decision.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.autonomous-execution-decision.v1`, `-rollback-plan.v1`, `-comparison-report.v1` and `-drift-report.v1` (no signer, rows 42-48, 65-66). Code that goes: the nine aliases, the nine `SignedExportPayload` impls, the capture test above, and their signed registry entries (3.5). All nine retain their body tags and validators, so move those pending ids to `unsigned-body`. See `chio-autonomy/src/validation.rs:10,98,220,382,478,552,668,718,772` [V]. `chio-core` re-exports (`crates/core/chio-core/src/lib.rs:81-110` [V]) follow in w3d.
3. None.
4. None.

### 3.4 Deletions owned by this card (summary)

| Id | Card | Code that goes |
|---|---|---|
| `chio.runtime-attestation.reference-values.v1`, `.trust-bundle.v1`, `.verifier-descriptor.v1` | w2e-2 | `AP/descriptor.rs` whole; tests; baseline rows 4-6 |
| `chio.obligation.status-proof.v1` | w2e-4 | `CR/obligation/status.rs:572-581, 600-753`; the status-proof argument in `CR/factor/result.rs:1378-1381`; script line 90 |
| `chio.parametric.policy.v1`, `.contest.v1`, `.payout-intent.v1`, `.evidence-source-checkpoint.v1` | w2e-4 | `MK/parametric.rs`, `MK/parametric/`, three test files; script lines 103-109 |
| `chio.oracle-conversion-evidence.v1` | w2e-4 | `W3/anchors.rs:217-263`; `settlement_proof.rs:110-116`; `trusted_oracle_keys`; evidence key and signature members |
| `chio.web3-settlement-proof-bundle.v1` | w2e-4 (move to `unsigned-body`) | `W3/settlement_proof.rs:185-230`; `bundle_signature`; `trusted_bundle_signer_keys` |
| `chio.public-settlement-verifier-report.v1`, `chio.web3-settlement-dispatch.v1` | w2e-4 | Keep both `unsigned-body` rows and reject signing |
| The nine autonomy ids | w2e-4 | Nine aliases and payload impls; one test. Preserve all nine bodies as `unsigned-body` |
| (code, not an id) `chio-listing` `discovery::search` | w2e-1 | Search, its pricing-hint verifier branch, `tests/search_compare.rs`, script line 94 |
| `chio.finding.current-listing-assertion.v1`, `chio.finding.pheromone-indicator.v1` (proposed, B5) | w2e-3 | `OM/finding_pheromone.rs`; two test files |

Not deleted, by lead ruling: the six market purchase ids (3.3, chio-open-market).

**Step 1, reachability** (`../deleted-id-reachability.md`, rows 29-40, 95-100, 124, 130-132, 162-164 [R]). The worker reads every listed outside site before deleting. The author's read:
- The autonomy, capital-pool, parametric, public-settlement-verifier-report and proof-bundle ids have no outside caller.
- The three `chio.runtime-attestation.*` descriptor ids list sites in `chio-cli`, `chio-control-plane`, `chio-finding-verifier` and `chio-kernel`. These sites use the shared attestation types (`VerifiedRuntimeAttestationRecord`, the trust policy), not the descriptor module. `git grep` for the six descriptor functions and three `Signed*` aliases in those four crates finds nothing outside tests [V]. The module goes, and the shared types stay.
- `chio.obligation.status-proof.v1` has sites in `chio-store-sqlite` `factor_assignment.rs` (w5). That card deletes the store path. The store stops compiling from w2e-4 on, which is expected (3.6).
- `chio.oracle-conversion-evidence.v1` has sites in `chio-link` (`lib.rs:165`, w3e). The evidence type stays and loses its key and signature members. `chio-link` follows.
- `chio.web3-settlement-dispatch.v1` and `-execution-receipt.v1` have about 70 sites in `chio-settle` (w3e). Both registry rows are `unsigned-body`. The types and the unsigned validation stay, so those sites keep compiling.

### 3.5 Outside the twelve crates: shared files

| Path | Change | Owner of the file |
|---|---|---|
| `crates/core/chio-core-types/src/receipt/lineage.rs` | The envelope, `VerifiedExport` and `SignedBodyRef` of 3.1 | B1 (w1a-owned file) |
| `crates/core/chio-core-types/src/signed_artifact/roles.rs` | Use the per-id assignments in 3.3. Remove only deleted payloads. Move the ten surviving pending ids below to `UNSIGNED_BODY_SCHEMAS` | w1b's file; rows land with their split card |
| `.../signed_artifact/schema_specs/core_artifacts.rs`, `ecosystem_artifacts.rs` | Delete signing entries for 3.4. Retain the unsigned rows and their schema files | shared with w2d (FROST rows) |
| `scripts/self-key-verify-baseline.tsv` | Rows 4-14 and 17-19 deleted | shared |
| `scripts/check-self-key-verify.py` | The 60 entries for these crates (lines 76-118, 209-226) deleted as each site goes | shared with w3c |
| `ci-gates/pq-cutover-frontier.toml` | One row per crate, `wave = "w2e-N"`; rows sorted | shared |
| Crate docs | `FD/../README.md:62-66`, `FD/../ARCHITECTURE.md:58` (Ed25519 text), `FI/../ARCHITECTURE.md:56` (signer id hashing); each crate's README describes the role-resolved verifier | this card |

### 3.6 Consumers that stop compiling (expected; outside the frontier)

`chio-control-plane` (w5) uses `bidding`, `purchase_verification`, `recovery`, `fiscal_adapter`, `fee_schedule`, `listing` and `governance` from `chio-open-market` [V `git grep -o 'chio_open_market::[a-z_]*'`]. It also uses `TC/finding_verified_fix.rs:1239`, `TC/finding_purchase_coordinator.rs:76-98, 1179`, and the self-test call at `fiscal_runtime_readiness.rs:82`. `chio-store-sqlite` (w5) uses the factor assignment columns (F6). `chio-settle` (w3e) uses `evidence`, `fee_schedule` and `penalty`. `chio-cli` (w6) uses `purchase_verification` and `fee_schedule`. `chio-link` (w3e) builds the oracle evidence. `chio-core` (w3d) re-exports autonomy. Each owner card follows this card's API. None of them is edited here.

## 4. Plan corrections and rulings that apply

### 4.1 Master plan

- Section 3: `KeyId`, SHA-256 for every digest outside the wrapper, no algorithm field, and "full keys travel once, in a key directory or an unsigned `keys` side table that is re-hashed on load".
- Section 3.1: roles enforced where trust is decided. Every verifier entry point takes the expected role.
- Section 5.1: "two trust modes". Each verifier here pins role keys directly through a `RoleKeyResolver`. The key-directory mode comes with the wave that builds it.
- Section 5.5: no algorithm fields in Chio-native bodies.
- Section 12, row `ws1-core-suite.md`: `generate()` is infallible. These crates never call it outside tests.

### 4.2 Role table and owner rule

- The DELETE rows in 3.4 come from role-table-ruled section 1 and the owner rule ("`crates/economy/*` goes to wave 2, except `chio-settle`" [R]). `chio.economy.anchor-view.v1`, `.state-batch.v1` and `.effect-dispatch-commit.v1` remain live under EconomicAnchor (B2, 23:43 ET). The core owner handles these three separately from fiscal readiness.
- Flow ruling 2, "market purchase flow DELETED whole", is reversed for the finding venue by the lead. The six ids are live with the roles in 3.3. Only `chio-listing` `discovery::search` and its pricing-hint verifier branch go.
- Flow ruling 3: web3 settlement execution survives unsigned.
- Required by the lead: `venue_purchase_key_is_refused_for_capability`, `tampering_with_price_or_good_identity_anywhere_in_the_purchase_chain_is_refused`, and one cross-role refusal per id (section 7). Preprovision buyer and seller custodial keys per process. Use the external enrolled Capability handle for issuance and persist only generation and KeyId atomically, never its seed. These crates only take `&RoleSigner`. The loading is in the control plane (w5, w8k).

### 4.3 `cutover-wave-items.md` entries naming these crates

| Entry | What this card does |
|---|---|
| "Callers of the removed `PublicKey` hex": `chio-fiscal` `src/fiscal.rs:812` | `decode_prefixed_key` deleted (3.3 chio-fiscal) |
| "Binding certificates are pinned" (wave 3, `chio-web3`) | Done here under the ownership rule (B4); tests per row 38 |
| "Also in this wave, in `chio-web3`" (registry evidence in the proof bundle; needs c7) | Not here. Layered on by w3e after c7 (B4) |
| "Not verified": `chio.finding.finalized-bond-snapshot.v1` | Apply T2-8 [B8](f2-bond-snapshot.md) in w2e-2. Bind operator_key_id to pinned operator, verified offer and immutable finalized terms, plus independent seller and observer pins. Require authenticated matching held amount. No zero default or redispatch. |
| "Hedged signing breaks identity hashes" | F1, F2, F4, F5, F6, F14; the grep in section 8 |
| "Body freeze: digests kept": economic `checkpoint_digest` | Lives in `chio-core-types` `economic_continuity`, not here. This card adds no new kept digest |

### 4.4 Body freeze

The freeze tranche 2 rows T2-1 (`chio-economy/`, `chio-wire/v1/economy/`), T2-8 (credit, financial, market, fiscal, commerce) and T2-12 (finding, marketplace, underwriting, parametric) freeze these bodies [R freeze-README 6]. This card follows the frozen schema wherever the two differ (freeze rule 9). It assumes the freeze makes the changes in B2.

## 5. Dependencies and overlaps

**Workspace dependencies and their owners** (map rows [R]). Each one merges before the split card that needs it.

| Crate (split) | Workspace dependencies (owner) |
|---|---|
| `chio-web3-bindings` (w2e-1) | none |
| `chio-fincred`, `chio-listing` (w2e-1) | `chio-core-types` (w1a, w1b) |
| `chio-finding` (w2e-2) | `chio-core-types`; `chio-revocation-oracle` (w2-trust) |
| `chio-fiscal` (w2e-2) | `chio-core-types`; `chio-listing` (w2e-1) |
| `chio-appraisal` (w2e-2) | `chio-core-types`; `chio-fiscal` |
| `chio-underwriting` (w2e-2) | `chio-appraisal`, `chio-core-types`, `chio-fiscal` |
| `chio-open-market` (w2e-3) | `chio-core-types`, `chio-finding`, `chio-fiscal`, `chio-listing`; `chio-governance`, `chio-pheromone` (w2-trust) |
| `chio-credit` (w2e-4) | `chio-appraisal`, `chio-core-types`, `chio-fincred`, `chio-underwriting`; `chio-did` (w2b); `chio-federation` (w2d); `chio-security-types` (w1-sweep) |
| `chio-market` (w2e-4) | `chio-appraisal`, `chio-core-types`, `chio-credit`, `chio-fiscal`, `chio-underwriting` |
| `chio-web3` (w2e-4) | `chio-core-types`, `chio-credit` |
| `chio-autonomy` (w2e-4) | `chio-core-types`, `chio-market`, `chio-web3` |

**Dev-dependency back edges (map rule 4).** The only ones are `chio-web3-bindings` to `chio-core` (w3d) and to `chio-link` (w3e). The crate's only test target is `tests/parity.rs`, and it uses `chio_core`, `chio_link` and `chio_web3` [V]. `cargo test --lib` builds dev-dependencies, so w2e-1 runs `cargo build --lib` and `cargo clippy --lib` only. w3e (the later of the two owners) re-runs `cargo test -p chio-web3-bindings --test parity`. No `cfg` gate and no feature is added. The other dev-dependencies are all migrated in time: `chio-spec-validate`, `chio-test-support` (w1-sweep), `chio-finding` (w2e-2, before `chio-open-market`).

**Other cards.** a1a (floors gone from `chio-credit`) merges first. The freeze rows of 4.4 come before the bodies. w2c's receipt and capability API (`signer: KeyId`, `VerifiedCapability`) is used by `chio-credit`, `chio-open-market` and `chio-market`; w2c merges first. w2d's `quorum_cert` API is used by `chio-credit` clearing.

**Lockfile.** No dependency changes, so `Cargo.lock` is unchanged. The `.rs` file set shrinks (deleted modules), so the coverage pin moves. Per w0 and w9 the cutover branch does not re-pin; w9 does it once [R].

## 6. Must not change

- The economic rules: clearing netting, factor assignment eligibility, IOU minting amounts, fiscal timelocks, thresholds and lifecycle order, finding admission and slash arithmetic, open-market penalties and fee schedules, and the Kani harnesses `CR/formal_economy.rs`, `W3/settlement.rs`, `OM/finding_slash_amount.rs` (`formal/proof-manifest.toml:65, 85-88` [V]).
- Every fail-closed path on main stays fail-closed. That includes `LocalCreditAccount::new` minting nothing (`CR/local_account.rs:57-67`), `receivable_iou` refusing an untrusted kernel, and `settlement_proof.rs:1046` refusing an empty set.
- Body ids that already exclude signatures: `compute_finding_id` (`FD/validate.rs:337-343`), the bid body digest (`OM/purchase_verification.rs:322–325`), `chio_receipt_id`, and `domain_digest(IOU_BODY_DIGEST_DOMAIN, ..)` (`CR/receivable_iou.rs:636`).
- The finding venue's purchase route, its idempotent replay ("the same ask and payer returns the same signed receipt", `TC/finding_purchase_coordinator.rs:700-705`), and the six live ids.
- Unsigned settlement execution records.
- No feature flag, compatibility reader or migration for old envelopes, old digests or stored hex keys.

## 7. Tests

Each test is named, lives in the crate's `tests/` folder unless a path is given, and is a refusal or an invariant. "(per id)" means one test per id, generated by a table-driven test whose cases carry the id in the case name.

**Shared envelope (w2e-1, in `chio-listing/tests/envelope_roles.rs`; the core-types copy goes with B1):**
- `envelope_signed_by_an_unresolved_key_id_is_refused_before_verification` (a counting verifier records no call)
- `envelope_role_mismatch_is_refused` (a key resolved under another role)
- `side_key_that_hashes_to_another_id_is_refused`; `duplicate_side_key_id_is_refused`
- `body_ref_is_equal_for_two_signings_of_one_body_by_one_key` (hedged signing allowed; compares refs, not signatures)
- `body_ref_differs_when_the_same_body_is_signed_by_another_key` (F1)
- `no_identifier_depends_on_signature_bytes` (flip a signature bit: every id, ref and dedup key in the crate is unchanged), one per crate

**chio-listing:** `listing_signed_by_a_key_other_than_the_namespace_signer_is_refused`; `listing_without_a_pinned_trust_activation_is_not_admitted`; `trust_activation_signed_by_a_subject_key_is_refused`; `outcome_delivery_chain_links_by_body_ref` (F5); `pricing_hint_signed_by_a_key_other_than_the_listing_key_is_refused`.

**chio-fiscal:** `charter_resigned_by_an_unpinned_key_is_refused_even_with_an_identical_body` (F1); `schedule_signed_by_a_key_other_than_the_pinned_charter_issuer_is_refused`; `approval_counted_once_per_signer_key_id` (F2); `resigned_approval_by_the_same_signer_does_not_count_twice`; `signer_set_with_a_repeated_key_id_is_refused` (F3); `unpinned_charter_is_refused`.

**chio-finding:** `finding_log_id_equals_the_kernel_core_log_id_for_one_key` (F10); `admission_binds_terms_and_backing_by_body_ref` (F4); `envelope_from_an_unpinned_venue_key_is_refused` (per signed family); `finding_signature_text_must_be_sig1` ; `audit_seed_witness_signed_by_an_unpinned_key_is_refused`.

**chio-appraisal:** `attestation_record_signed_outside_the_attestation_authority_role_is_refused`; `imported_appraisal_with_an_invalid_signature_is_refused_before_policy_evaluation`; `appraisal_result_signed_by_a_subject_key_is_refused`.

**chio-open-market (lead-required names included):**
- `venue_purchase_key_is_refused_for_capability` (a `FindingPool` `RoleSigner` refuses to sign a capability token and an ask response)
- `tampering_with_price_or_good_identity_anywhere_in_the_purchase_chain_is_refused` (proptest over every member of listing, pricing hint, ask, bid, accepted bid and reservation that carries a price, amount, finding id, listing id or token id)
- One cross-role refusal per id: `bid_request_signed_under_capability_is_refused`, `ask_response_signed_under_subject_is_refused`, `accepted_bid_signed_under_capability_is_refused`, `reservation_receipt_signed_under_capability_is_refused`, `listing_pricing_hint_signed_under_capability_is_refused`, `operator_purchase_job_signed_under_finding_pool_is_refused`
- `ask_signed_by_a_key_other_than_the_finding_issuer_or_authorized_seller_is_refused`; `bid_signed_by_a_key_other_than_the_token_subject_is_refused`; `reservation_from_an_unpinned_purchase_authority_is_refused`
- `authority_verifier_refuses_an_artifact_outside_the_trusted_role_set` (F8; per artifact in `authority.rs`)
- `fee_schedule_binding_self_test_signs_nothing` (F12; the self-test runs with no key in scope)
- `recovery_capability_from_an_unresolved_issuer_is_refused`

**chio-credit:**
- `receipt_from_a_kernel_removed_from_the_resolver_is_refused_on_the_next_evaluation` (F13, trusted at query)
- `empty_receipt_resolver_mints_nothing`; `receipt_verified_under_the_resolved_key_not_the_embedded_one`
- `factor_result_identity_is_unchanged_by_resigning` (F6); `assignment_agreement_cosigner_outside_the_pinned_parties_is_refused`; `seller_and_buyer_with_the_same_key_id_are_refused`
- `clearing_finalization_accepts_a_resigned_quorum_certificate_by_the_same_members` (F14); `clearing_finalization_with_a_quorum_certificate_for_another_action_digest_is_refused`
- `credit_scorecard_signed_by_a_subject_key_is_refused` and `credit_bond_signed_by_capability_is_refused`, `capital_instruction_signed_by_trust_service_attestation_is_refused`; `iou_issuer_equal_to_the_kernel_key_id_is_refused` (kept property)

**chio-market:** `nested_quote_artifact_signed_outside_its_registered_role_is_refused` (per nested artifact); `insurance_receipt_from_an_untrusted_kernel_is_refused` (trusted at query).

**chio-web3 (row 38 names, per crate):** `binding_signed_by_an_unpinned_key_is_refused`; `empty_trusted_operator_key_set_is_refused`; `operator_key_id_mismatch_is_refused_before_any_signature_is_verified` (counting verifier records no call); `settlement_dispatch_capital_instruction_signed_outside_capability_is_refused`; `checkpoint_statement_from_an_unresolved_kernel_is_refused`; `oracle_evidence_carries_no_key_or_signature_member` (decode of the old shape is refused, `deny_unknown_fields`).

**Registry (w1b's test file, rows land with each split card):** `every_w2e_deleted_id_is_absent_from_the_registry_and_the_pending_list`; `market_purchase_ids_have_the_lead_roles`.

**Delete** (PR body: `refs #2054 <path>` per file; none matches the `regression_*.rs` guard [V]):
- `crates/economy/chio-listing/tests/search_compare.rs`, and the `discovery.rs` test module (`:631-1030`)
- the descriptor and trust-bundle tests in `crates/economy/chio-appraisal/src/tests.rs`
- `crates/economy/chio-market/src/tests_parametric_input.rs`, `tests_parametric_replay.rs`, `src/parametric/claim/payout_tests.rs`
- `crates/economy/chio-credit/tests/obligation_status.rs` (if proof-only [U])
- the oracle and bundle-signature tests in `crates/economy/chio-web3/src/tests.rs`
- `crates/economy/chio-autonomy/src/tests.rs:686-697`
- B5 only: `crates/economy/chio-open-market/tests/finding_admission/pheromone_carrier.rs`, `pheromone_freshness.rs`
- Ed25519-specific tests found by `git grep -n 'weak_ed25519\|algorithm()' -- <crate>/tests <crate>/src` in each crate

Fixture-bound tests that read signed JSON examples are marked `#[ignore = "pq-cutover-wave-8: <fixture path>"]` or `#[ignore = "pq-cutover-freeze: <schema path>"]`, as in w1a.

## 8. Acceptance evidence

Require a registry test for all five web3 and nine autonomy bodies. At `4a714068aa`, four of the five web3 rows are already unsigned. Confirm the remaining ten transitions (proof bundle and nine autonomy ids) against the chosen base. For each of the fourteen, validate a correct body, reject a mismatched schema, assert exactly one `unsigned-body` row and no signing role or pending-deletion entry, and refuse all signing paths. An unsigned body alone supplies no signer evidence. Preserve independent verification of nested artifacts.

Run by the build lane (ws2) on each split branch. `<crates>` is that card's crate list.

```
cargo test --locked -p <each crate>                              # w2e-1: chio-fincred, chio-listing
cargo build --locked -p chio-web3-bindings --lib                 # w2e-1 only (back edge, section 5)
cargo clippy --locked -p chio-web3-bindings --lib -- -D warnings # w2e-1 only
cargo clippy --locked -p <each crate> --all-targets -- -D warnings
python3 scripts/check-self-key-verify.py
python3 scripts/check-pq-cutover-frontier.py validate
python3 scripts/check-pq-cutover-frontier.py markers
bash scripts/check-regression-tests.sh
./scripts/run-kani-manifest.sh --lane pr --crate chio-open-market   # w2e-3; the credit and web3 harnesses on w2e-4, if the lane runs them on the frontier [U]
```

The ignored count of each `cargo test` equals `git grep -c 'pq-cutover-wave-8\|pq-cutover-freeze' HEAD -- <crate dir>` summed over files.

Must print nothing (grep gate; `<dirs>` is the card's crate folders):

```
git grep -nE 'SigningAlgorithm|SigningBackend|Ed25519|ed25519|is_weak_ed25519|require_ed25519|algorithm\(\)|verify_integrity_embedded_key|sign_with_backend|signer_key\b|to_hex\(\)|PublicKey::from_hex|Signature::from_hex' HEAD -- <dirs>
git grep -nE 'signed_envelope_sha256|signed_envelope_digest|signature_digest|envelope_sha256|fiscal_signer_key_id|decode_prefixed_key|trusted_kernel_key_hexes' HEAD -- <dirs>
git grep -nE 'verify_signature\(' HEAD -- <dirs>
git grep -nE 'Keypair::(generate|from_seed)' HEAD -- <dirs> ':!*tests*' ':!*/tests/*'
git grep -nE 'chio_federation::frost|EconomicFrostBinding' HEAD -- crates/economy/chio-credit          # w2e-4
git grep -nE 'chio\.(runtime-attestation\.(reference-values|trust-bundle|verifier-descriptor)|obligation\.status-proof|parametric\.)' HEAD -- <dirs> crates/core/chio-core-types/src
git grep -nE 'discovery::search|fn search\b' HEAD -- crates/economy/chio-listing                       # w2e-1
git grep -nE 'oracle_public_key|trusted_oracle_keys|trusted_bundle_signer_keys|bundle_signature' HEAD -- crates/economy/chio-web3   # w2e-4
grep -nE 'economy/chio-(listing|fiscal|finding|appraisal|open-market|credit|market|web3|autonomy|fincred|underwriting)/' scripts/self-key-verify-baseline.tsv
git grep -n $'\xe2\x80\x94' HEAD -- <dirs>
```

Must print at least one line each: `git grep -n 'RoleKeyResolver' HEAD -- <dirs>`, `git grep -n 'SignedBodyRef' HEAD -- <dirs>`, `git grep -n 'AuthorityRole::FindingPool' HEAD -- crates/economy/chio-open-market/src` (w2e-3), `git grep -n 'VerifiedQuorumAuthorization' HEAD -- crates/economy/chio-credit/src` (w2e-4).

The frontier workflow's `frontier` job is green with the new crate rows. Each PR text lists every digest, id and dedup site it changed (cutover-wave-items, hedged-signing rule) and the whole-workspace generators it skipped.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Every signed artifact keeps its schema id under wrapper v2. The new hash `chio.signed-body-ref.v1\0` covers the schema digest, the signer id and the body digest, each fixed-length. Existing body domains (`IOU_BODY_DIGEST_DOMAIN`, `AGREEMENT_BODY_DIGEST_DOMAIN`, fiscal `domain_digest`) stay. `AGREEMENT_SIGNATURE_DIGEST_DOMAIN` is deleted with F6. |
| 2 | Identity over bodies | F1, F2, F4, F5, F6, F14 are removed. `SignedBodyRef` has no signature input. `no_identifier_depends_on_signature_bytes` runs per crate. Grep gate 2. |
| 3 | Hedged signing | No test compares two signatures. `body_ref_is_equal_for_two_signings_of_one_body_by_one_key` and `clearing_finalization_accepts_a_resigned_quorum_certificate_by_the_same_members` rely on hedging being allowed. Golden signed bytes appear only in the KAT build (wave 8 fixtures). |
| 4 | Constant time, zeroize, `Debug` | These crates hold no secret after the change. Signers are `&RoleSigner`, and custody stays outside these crates. F12 removes the one checked-in seed in production code. Comparisons are of public ids and digests. Not applicable beyond that. |
| 5 | Fail closed | An unresolved id, role mismatch, bad side key, empty resolver or unpinned charter each refuses with its own error (3.1). Existing fail-closed paths are kept (section 6). |
| 6 | Negative test per property | Section 7: each of F1 to F15, each role, each live market id (cross-role), and each pinning rule. |
| 7 | Illegal states unrepresentable | `VerifiedExport<T>` is built only by `verify`/`verify_as`, with no `Clone` or `Deserialize`. `KeyId` members replace key and hex members. Envelopes cannot carry a key, so "verify under own key" cannot be written. `SignedBodyRef` is a newtype, not a `String`. Still a runtime check, flagged: the role is looked up from the registry by schema id at verify time (w1b design), not fixed by the type parameter. |
| 8 | No TOCTOU | The verified body inside `VerifiedExport` is the value used. The F8 split between `OM/authority.rs` verify and trusted-list check is removed. The trusted set is read once per evaluation in `LocalCreditAccount` (F13). |
| 9 | Replay, downgrade, confused deputy | Downgrade: no algorithm member is left. Confused deputy: role-pinned resolution per id, with a cross-role test per live market id, and `venue_purchase_key_is_refused_for_capability`. Replay: the purchase replay returns the stored receipt (kept). Fiscal approvals count once per `KeyId`. A re-signed charter by another key is a different ref (F1). |

## 9. Unverified and blocked

**Blocked (a ruling or another card is needed; nothing is invented here):**

- **B1. Who changes `SignedExportEnvelope` in `chio-core-types`.** The shape `{body, signer: KeyId, signature}` is tranche 2 convention 1 in `f2-cli-operator-config.md` 3.1, which says it must match `f1-kernel-artifacts`. That card does not mention the envelope [V grep]. Changing it breaks every crate that uses the envelope, including wave 2 crates already on the frontier (`chio-governance` leases, for one). Recommendation: one commit in `chio-core-types` (envelope, `VerifiedExport`, `SignedBodyRef`, and their tests), owned by w1b or as commit 0 of w2e-1. It must merge before any other wave 2 card that uses the envelope joins the frontier. The steward names the owner.
- **B2. Body freeze contents** (T2-1, T2-8, T2-12): `*_envelope_sha256` and `envelope_digest` members renamed `*_ref` and typed `SignedBodyRef`; party key members typed `keyId`; `Finding.signature` as `signature` text; the fiscal signer set as key ids; the deleted members of the oracle evidence and proof bundle; the six market id rows. Until frozen, the worker writes the Rust shape of 3.3 and tells the steward about any difference.
- **B3. No codemod exists** (map rule 6). The mapping in 3.2 is the specification for `plan/tools/codemods/w1a-signer-api`. Who commits it (steward, or the w3a-0 author, who needs the same set) is open.
- **B4. `chio-web3` ownership.** cutover-wave-items names "the wave 3 card" for `chio-web3`'s binding-certificate pinning. The map gives `chio-web3` to w2e, so this card takes the pinning (row 38). The registry-evidence deletion in the public proof needs c7, and it stays a w3e layered item. The steward confirms both.
- **B5. `OM/finding_pheromone.rs` and its two `chio.finding.*` ids.** They are proposed DELETE under Q-A: there is no caller, and the module consumes pheromone deposits that nothing produces after transit is deleted. Deleting it removes `chio-open-market`'s edge to `chio-pheromone`, which lets w2-trust delete that crate if nothing else needs it. Held as commit 3d.
- **B6.** Use section 3.3 per-id assignments. Pin any remaining provisional `Subject` rows to production signers at the freeze. The fiscal anchor authority signs checkpoints and readiness (`FI/lifecycle/continuity.rs:413-436`, `readiness.rs:188-205`) and is a venue key, not a party's own identity key. The freeze reads it row by row, and so does any id here that the freeze moves to another role.

**Not verified:**

- Nothing was compiled. The API in 3.1 is a design.
- Read in full on main: `FI/fiscal.rs` 50-95, 196-400, 690-830; `FI/lifecycle/support.rs` 60-90; `CR/local_account.rs` 40-200; `CR/receivable_iou.rs` 60-130, 570-645; `CR/factor/authorization.rs` 940-960; `CR/clearing/finalization.rs` 520-560; `OM/purchase_verification.rs` 262-350; `OM/fiscal_adapter.rs` 236-262; `W3/settlement.rs` 210-300; `W3/anchors.rs` 495-520, 628-645; `W3/identity.rs` 60-85; `LS/util.rs` 20-45; `LS/trust_activation.rs` 338-365; `AP/appraisal.rs` 570-600; `AP/descriptor.rs` 160-200; `FD/validate.rs` 300-346; `FD/profile.rs` 90-105; `FD/key_revocation.rs` 40-75; `FD/audit_epoch.rs` 180-215; `MK/lib.rs` 130-155; `MK/insurance_flow.rs` 170-185, 795-822; and the control-plane purchase lines cited in 3.3. Everything else was read by grep line, not by body.
- That `provider_signing_key` has no caller other than search and `OM/bidding.rs:379`.
- That `tests/obligation_status.rs` covers only the deleted proof.
- Confirm the production issuer and resolver wiring for every `chio.market.*` verifier in `quote.rs`, `placement.rs` and `settlement.rs`. Enforce the per-id role at each boundary.
- That `cargo test --lib` on `chio-web3-bindings` builds dev-dependencies on this toolchain (it does in stable cargo; not run).
- Whether the Kani lane runs per crate on the frontier.
- Line counts and the "60 entries" count of `check-self-key-verify.py` are from `grep -c` on main [V]. They shift after a1a.
- No em dash in this file (checked with the section 8 pattern).

## Steward review (2026-12-12)
**Accepted:** the four-card split and its order (w2e-1, w2-trust, w2e-2, w2e-3, w2d, w2b, w2e-4, then w3a-0), `SignedBodyRef` binding the signer KeyId, KeyIds in bodies, and the fiscal self-test that signs nothing.

Blocks:
- **B1.** `SignedExportEnvelope` lives in chio-core-types, which the map gives to `w1a`. The envelope change `{body, signer: KeyId, signature}` with `verify(&RoleKeyResolver)` and `verify_as` is a w1a layer (crate ownership rule). It lands with w1a, or as a w1a follow-up commit before w2e-1. It is not in w2e.
- **B2.** w2e waits on tranche 2 (T2-1, T2-8, T2-12), as the card says.
- **B3.** The codemod in section 3.2 is accepted as specified. The w2e-1 worker writes it first and commits it under `xtask`.
- **B4.** The map wins: w2e-4 owns the chio-web3 binding pinning (row 38). cutover-wave-items is corrected.
- **B5.** APPROVED: pheromone is deleted whole (lead ruling), so the `finding_pheromone` deletion is in, not optional. It stays a separate commit for review, and Step 1 applies to its two ids.
- **B6.** Keep only the rows assigned to Subject by the per-id registry under Subject pending tranche 2. Preserve the section 3.3 exceptions. The fiscal anchor authority (a venue key) is checked in T2-12's reading, and if it is a venue key the row is FindingPool. The steward confirms against the frozen row before w2e-2 starts.

**Findings on main.** F1 (a charter re-signable once digests become body-only), F2 and F6 (signature digests used as identity) are closed by construction by `SignedBodyRef` and the digest rule. Each gets its negative test in the w2e card that owns the crate:
- `charter_re_signed_by_another_key_is_a_different_charter`;
- `approval_dedup_ignores_signature_bytes`;
- `credit_record_identity_ignores_signature_bytes`.

F8 is the embedded-key verifier class reported to chio-lead earlier. F12 (seed `[41; 32]`) signs only a self-test, so it is not an authority.
