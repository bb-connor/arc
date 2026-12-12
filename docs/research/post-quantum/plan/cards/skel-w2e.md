# skel-w2e: economy leaves of wave 2 (owner card `w2e`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the twelve crates that `crate-migration-order.md` assigns to `w2e` (wave 2, 12 crates, 282 hits). `cards/README.md` line 167 names the card `w2e-economy-leaves`. Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run.

**Contracts cards (`project/pq-contracts`) that already own parts of these crates.** c1 (`chio-lms`, a new crate in `crates/economy`), c2 (LM-OTS Solidity verifier; artifact copies in `chio-web3-bindings`), c3 (escrow and bond release; `chio-web3-bindings` artifacts and `src/interfaces.rs`), c4 (`chio-web3-release`, a new crate that reads `chio-web3-bindings` types and `chio-web3` identity bindings), c6 (devnet qualification and parity; `chio-web3-bindings` deployments, reports, `tests/parity.rs`), c7 (registries become one directory anchor; `chio-web3-bindings` bindings and constants; text for readers in `chio-web3`). c5 is the `chio-settle` paragraph in `cutover-wave-items.md` lines 81-125; it also names `chio-web3` (line 119) and `chio-finding` (`src/finalized_bond_snapshot.rs`). No contracts card edits `chio-fincred`, `chio-listing`, `chio-fiscal`, `chio-appraisal`, `chio-open-market`, `chio-underwriting`, `chio-credit`, `chio-market` or `chio-autonomy`.

## 1. Crates

Wave 2 for every crate. "Level" and "hits" are the map's columns.

| crate path | purpose (`Cargo.toml` description) | map line, level, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/economy/chio-web3-bindings` | "Alloy bindings and packaged artifacts for the official Chio web3 contract family"; `alloy` 1.8.3 (optional) | 79, 0, 1 | `w2e` | **Contracts cards own most of this crate on `project/pq-contracts`:** c2 (copies `artifacts/lib/ChioLmots.json` and two mocks), c3 (mirrors `artifacts/**`; deletes four `impl From<..ChioMerkleProof>` blocks in `src/interfaces.rs`; adds the frontier row `chio-web3-bindings`, `wave = "c3"`, `cargo check` only, c3 line 176), c7 (`src/interfaces.rs:5-27` registry bindings, `src/lib.rs:20-23, 31-33` constants, README, ARCHITECTURE), c6 (`deployments/local-devnet.json`, `reports/local-devnet-qualification.json`, `tests/parity.rs:145-160`, maybe `src/lib.rs:186-200`), c4 (`chio-web3-release` uses its `IChioEscrow::EscrowTerms`). Also a5 (allowlist row `chain-account-secp256k1`). What they leave to `w2e`: `cargo test` of the crate on the cutover stack (c3 adds `cargo check` only), and its dev-dependency back edges (map lines 267-268: tests need `chio-core` of `w3d` and `chio-link` of `w3e`) |
| `crates/economy/chio-fincred` | "Wire-neutral financial credential contract types" | 99, 2, 0 | `w2e` | a3 (64-hex key sites in `chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json`); w1b line 156 (`chio.fincred.*` under `Subject` [assumed]) |
| `crates/economy/chio-listing` | "Chio generic listing and trust-activation contracts" | 106, 2, 0 | `w2e` | a8o line 117 (consumes a certification by reference); a8o-2 line 87 (`src/tests.rs`, expected no change); f2-control-plane-registry (listing body `src/listing.rs:151-158`, trust activation `src/trust_activation.rs:120-145`, digest `src/util.rs:19-25`, F3 self-verify `src/util.rs:27`) |
| `crates/economy/chio-finding` | "Chio cognition-market finding artifact" | 123, 3, 78 | `w2e` | a1b (delete the test at `tests/finding.rs:453-467`); a3 (`spec/schemas/chio-finding/v1/*` key sites); c7 and the c5 paragraph (`cutover-wave-items.md` line 119: `src/finalized_bond_snapshot.rs` follows the bond snapshot); f2-control-plane-registry F7 (`src/envelope.rs:24-29` `signed_envelope_sha256` hashes the whole envelope); body freeze item `cutover-wave-items.md` lines 158-160 |
| `crates/economy/chio-fiscal` | "Chio governed fiscal charter and schedule contracts" | 124, 3, 11 | `w2e` | a1b (`src/fiscal.rs` match arms 83-85 and `decode_prefixed_key` 810-818; ARCHITECTURE 56-57); f2-control-plane-registry (fee schedule body `src/fee_schedule.rs:67-87`); `cutover-wave-items.md` line 174 (`src/fiscal.rs:812` `to_hex`) |
| `crates/economy/chio-appraisal` | "Chio runtime attestation appraisal artifacts and evaluation" | 132, 4, 4 | `w2e` | f2-control-plane-registry (`chio.runtime-attestation-evidence.v1` verified at `src/attestation_verification.rs:36-53`, role `AttestationAuthority`; appraisal result verified at `src/appraisal.rs:586-592`); RT lines 190-195 |
| `crates/economy/chio-open-market` | "Chio open-market economics and penalty contracts" | 134, 4, 17 | `w2e` | f2-control-plane-registry F3 (`src/authority.rs:11-77` verifies each registry artifact under its own `signer_key`), F4 (`:79-123`, one trusted list for three roles), F7 (`src/finding_pheromone.rs:197`); c3 line 191 (a dependency of `chio-settle`); RT lines 129-133 (marketplace bidding ids) |
| `crates/economy/chio-underwriting` | "Chio underwriting decision, simulation, and appeal artifacts" | 137, 5, 0 | `w2e` | a8o-2 line 161 (`src/decision.rs:589-6xx` maps certification states to Deny); RT lines 227-228 (signers are in `chio-control-plane`) |
| `crates/economy/chio-credit` | "Chio credit, capital, and bonded execution contracts"; deps `frost-ed25519`, `rand_chacha`, `rand_core` | 139, 6, 92 | `w2e` | a1a section `crates/economy/chio-credit` (line 222: `src/receivable_iou.rs` `ReceivableIouCryptoFloor` 57-83 and fields, `src/factor/claim.rs` preimage members, `src/local_account.rs`, `src/lib.rs:44`, three test files, ARCHITECTURE 64, 94); a5 (`frost-ed25519` wrapper); a8ab line 24 (`src/local_account.rs:59-80`, `src/receivable_iou.rs:93` already verify against trusted kernel keys); w2d line 237 (FROST: `clearing/{abort,finalization,lifecycle,lifecycle/*}.rs`, `tests/clearing*.rs`, "wave 2 economy leaves or later"); w2b line 109 (`src/financial_credentials.rs` reads a key out of a DID); w0 (2 Kani harnesses) |
| `crates/economy/chio-market` | "Chio liability-market provider, quote, and claims contracts" | 142, 7, 13 | `w2e` | w2d line 238 (FROST in `parametric/*.rs`); RT lines 114-128 (signers in `chio-control-plane`), 139-142 (parametric ids deleted) |
| `crates/economy/chio-web3` | "Chio web3 settlement, anchoring, and contract-surface artifacts"; `alloy-primitives` | 143, 7, 66 | `w2e` | a3 (key sites in `chio-web3/v1/settlement-proof-bundle.schema.json`); a8d line 81 (`SolanaConfirmed` in `src/trust_profile.rs` left as is); a8u (`src/anchors.rs:632-682`, `src/settlement.rs:387-423`; baseline rows 17 and 18); c1 (crate shape copied for `chio-lms`); c4 line 136 (`chio_public_key` of `SignedWeb3IdentityBinding`); c6 line 149 (doc standards parsed by tests); c7 (`src/anchors.rs:136-151`, `src/settlement.rs:100-137, 434`, `src/chain.rs`, `src/contracts.rs`); `cutover-wave-items.md` lines 64-65 and 119 assign `chio-web3` work to "wave 3" (section 6) |
| `crates/economy/chio-autonomy` | "Chio bounded autonomy pricing, execution, and rollback contracts" | 144, 8, 0 | `w2e` | RT lines 42-48, 65-66 (nine ids deleted, "Type alias only") |

Workspace dependencies (map): `chio-web3-bindings` has none (level 0); the others depend on `chio-core-types`. Inside the card: `chio-fiscal` on `chio-listing`; `chio-finding` on `chio-revocation-oracle` (`w2-trust`); `chio-appraisal` on `chio-fiscal`; `chio-open-market` on `chio-finding`, `chio-fiscal`, `chio-governance` (`w2-trust`), `chio-listing`, `chio-pheromone` (`w2-trust`); `chio-underwriting` on `chio-appraisal`, `chio-fiscal`; `chio-credit` on `chio-appraisal`, `chio-did` (`w2b`), `chio-federation` (`w2d`), `chio-fincred`, `chio-security-types`, `chio-underwriting`; `chio-market` on `chio-appraisal`, `chio-credit`, `chio-fiscal`, `chio-underwriting`; `chio-web3` on `chio-credit`; `chio-autonomy` on `chio-market`, `chio-web3`. `chio-federation` (`w2d`, map line 135) in turn depends on `chio-listing` and `chio-open-market`.

Dev-dependency back edges (map rule 4): `chio-web3-bindings` tests need `chio-core` (`w3d`) and `chio-link` (`w3e`) (map lines 267-268).

Direct crypto dependencies: `chio-credit` (`frost-ed25519`, `rand_chacha`, `rand_core`); `chio-web3-bindings` (`alloy`); `chio-web3` (`alloy-primitives`). No crate names `ed25519-dalek`, `p256`, `ring` or `secp256k1`; Chio signatures go through `chio-core-types` (`Keypair`, `sign_wrapped`, `SignedExportEnvelope`, `SigningBackend`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time (the script of the wave 4 skeletons, with one change: files named `tests_*.rs` or `test_*.rs` count as test, because each is included only from a test module). Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_sec1`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`, `key_id()`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; `verify_*` functions that check no signature (hash, digest, inclusion proof, OTS). "prod" means `src/` (and `build.rs`) outside `#[cfg(test)]` modules and functions and outside test-only files. Production rows are listed one per line and include function definitions as well as call sites; many `verify` rows are validators that call `verify_signature` on a signed envelope, and some are not signature checks at all (the "API or type" column is the matched tokens, not a reading of the types). Test sites are counted per file. Notes marked [R] were read by hand. Extra counts, by `git grep -c` per crate folder: `frost` (case-insensitive; w2d deletes the FROST dependency), `secp256k1|k256|ecrecover|eip712` (EVM), and `CryptoFloor|crypto_floor|hybrid` (a1a).

Extra counts: `frost` 240 (`chio-credit`), 7 (`chio-market`), 0 elsewhere; EVM patterns 25 (`chio-web3-bindings`, compiler metadata) and 6 (`chio-web3`); `CryptoFloor|crypto_floor|hybrid` 59 (`chio-credit`), 1 (`chio-fiscal`), 0 elsewhere.

### `crates/economy/chio-web3-bindings`

Counts: 0 production rows, 2 test rows, 0 production lines naming Sigstore, Rekor or cosign.

Production (non-test) sites: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lib.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 2 | `chio.web3-contract-qualification.local-devnet.v1`, `chio.web3-deployment.local-devnet.v1` |

Read by hand [R]: no production crypto site. The 25 EVM-pattern lines in the folder are Solidity compiler metadata in `artifacts/*.json` and 2 lines in `src/lib.rs`; no signer. `src/lib.rs:191, 198` name the unregistered `chio.web3-deployment.local-devnet.v1` and `chio.web3-contract-qualification.local-devnet.v1`.

### `crates/economy/chio-fincred`

Counts: 9 production rows, 0 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:19` |  | schema | "chio.fincred.credit-scorecard.v1" | `FINANCIAL_CREDENTIAL_SCHEMA_EXPOSURE_HISTORY_V1,FINANCIAL_CREDENTIAL_SCHEMA_SETTLEMENT_RELIABILITY_V1,chio.fincred.credit-scorecard.v1,chio.fincred.exposure-history.v1,chio.fincred.settlement-reliability.v1` |
| `src/lib.rs:21` |  | schema | "chio.fincred.exposure-history.v1" | `FINANCIAL_CREDENTIAL_SCHEMA_SETTLEMENT_RELIABILITY_V1,chio.fincred.exposure-history.v1,chio.fincred.loss-history.v1,chio.fincred.premium-history.v1,chio.fincred.settlement-reliability.v1` |
| `src/lib.rs:23` |  | schema | "chio.fincred.settlement-reliability.v1" | `FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1,chio.fincred.loss-history.v1,chio.fincred.premium-history.v1,chio.fincred.settlement-reliability.v1,chio.fincred.source-completeness-attestation.v1` |
| `src/lib.rs:24` |  | schema | "chio.fincred.premium-history.v1" | `FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1,chio.fincred.loss-history.v1,chio.fincred.premium-history.v1,chio.fincred.source-checkpoint.v1,chio.fincred.source-completeness-attestation.v1` |
| `src/lib.rs:25` |  | schema | "chio.fincred.loss-history.v1" | `FINANCIAL_SOURCE_COMPLETENESS_ATTESTATION_SCHEMA_V1,chio.fincred.loss-history.v1,chio.fincred.source-checkpoint.v1,chio.fincred.source-completeness-attestation.v1,chio.fincred.source-member.v1` |
| `src/lib.rs:27` |  | schema | "chio.fincred.source-completeness-attestation.v1" | `chio.fincred.source-checkpoint.v1,chio.fincred.source-completeness-attestation.v1,chio.fincred.source-member.v1,chio.fincred.verifier-policy.v1` |
| `src/lib.rs:28` |  | schema | "chio.fincred.source-checkpoint.v1" | `chio.fincred.source-checkpoint.v1,chio.fincred.source-member.v1,chio.fincred.verifier-policy.v1` |
| `src/lib.rs:29` |  | schema | "chio.fincred.source-member.v1" | `chio.fincred.source-member.v1,chio.fincred.verifier-policy.v1` |
| `src/lib.rs:30` |  | schema | "chio.fincred.verifier-policy.v1" | `chio.fincred.verifier-policy.v1` |

Read by hand [R]: schema constants only (`src/lib.rs:19-30`); the signers and verifiers of these ids are in other crates (`chio-credit` `src/financial_credentials.rs`, `chio-credentials`).

### `crates/economy/chio-listing`

Counts: 45 production rows, 121 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/discovery.rs:30` |  | schema | _SCHEMA: &str =,"chio.marketplace.listing-pricing-hint.v1" | `chio.marketplace.listing-pricing-hint.v1,chio.marketplace.search.v1` |
| `src/discovery.rs:33` |  | schema | _SCHEMA: &str =,"chio.marketplace.search.v1" | `chio.marketplace.compare.v1,chio.marketplace.search.v1` |
| `src/discovery.rs:36` |  | schema | _SCHEMA: &str =,"chio.marketplace.compare.v1" | `chio.marketplace.compare.v1` |
| `src/discovery.rs:315` | `search` | verify | verify_signature |  |
| `src/listing.rs:13` |  | schema | _SCHEMA: &str =,"chio.registry.namespace.v1" | `chio.registry.listing-report.v1,chio.registry.listing.v1,chio.registry.namespace.v1,chio.registry.search.v1,chio.registry.trust-activation.v1` |
| `src/listing.rs:14` |  | schema | _SCHEMA: &str =,"chio.registry.listing.v1" | `chio.registry.listing-report.v1,chio.registry.listing.v1,chio.registry.search.v1,chio.registry.trust-activation.v1` |
| `src/listing.rs:15` |  | schema | _SCHEMA: &str =,"chio.registry.listing-report.v1" | `chio.registry.listing-report.v1,chio.registry.search.v1,chio.registry.trust-activation.v1` |
| `src/listing.rs:16` |  | schema | _SCHEMA: &str =,"chio.registry.search.v1" | `chio.registry.search.v1,chio.registry.trust-activation.v1` |
| `src/listing.rs:17` |  | schema | _SCHEMA: &str =,"chio.registry.trust-activation.v1" | `chio.registry.trust-activation.v1` |
| `src/outcome/contract.rs:13` |  | schema | _SCHEMA: &str = | `OUTCOME_ELIGIBILITY_SCHEMA,OUTCOME_PRICING_SCHEMA,OUTCOME_SLA_SCHEMA,chio.outcome.eligibility.v1,chio.outcome.pricing.v1,chio.outcome.sla.v1` |
| `src/outcome/contract.rs:14` |  | schema | _SCHEMA: &str = | `OUTCOME_ELIGIBILITY_SCHEMA,OUTCOME_SLA_SCHEMA,chio.outcome.eligibility.v1,chio.outcome.sla.v1` |
| `src/outcome/contract.rs:15` |  | schema | _SCHEMA: &str = | `OUTCOME_ELIGIBILITY_SCHEMA,chio.outcome.eligibility.v1` |
| `src/outcome/contract.rs:143` | `sign` | sign | sign |  |
| `src/outcome/contract.rs:185` | `verify_outcome_pricing` | verify | verify_outcome_pricing |  |
| `src/outcome/contract.rs:201` | `verify_outcome_pricing` | verify | verify_provider_envelope |  |
| `src/outcome/contract.rs:334` | `sign` | sign | sign |  |
| `src/outcome/contract.rs:369` | `verify_outcome_sla` | verify | verify_outcome_sla |  |
| `src/outcome/contract.rs:376` | `verify_outcome_sla` | verify | verify_provider_envelope |  |
| `src/outcome/contract.rs:689` | `sign` | sign | sign |  |
| `src/outcome/contract.rs:754` | `authenticate_outcome_eligibility_at` | verify | verify_signature |  |
| `src/outcome/contract.rs:787` | `verify_provider_envelope` | verify | verify_signature |  |
| `src/outcome/delivery.rs:12` |  | schema | _SCHEMA: &str = | `CHIO_OUTCOME_DELIVERY_ACKNOWLEDGEMENT_V1_SCHEMA,OUTCOME_DELIVERY_ACKNOWLEDGEMENT_SCHEMA,OUTCOME_DELIVERY_CHECKPOINT_SCHEMA,OUTCOME_DELIVERY_NONACCEPTANCE_SCHEMA,chio.outcome.delivery-checkpoint.v1` |
| `src/outcome/delivery.rs:14` |  | schema | _SCHEMA: &str = | `CHIO_OUTCOME_DELIVERY_ACKNOWLEDGEMENT_V1_SCHEMA,CHIO_OUTCOME_DELIVERY_NONACCEPTANCE_V1_SCHEMA,OUTCOME_DELIVERY_ACKNOWLEDGEMENT_SCHEMA,OUTCOME_DELIVERY_NONACCEPTANCE_SCHEMA` |
| `src/outcome/delivery.rs:16` |  | schema | _SCHEMA: &str = | `CHIO_OUTCOME_DELIVERY_NONACCEPTANCE_V1_SCHEMA,OUTCOME_DELIVERY_NONACCEPTANCE_SCHEMA` |
| `src/outcome/delivery.rs:301` | `sign` | sign | sign |  |
| `src/outcome/delivery.rs:424` | `authenticate_outcome_delivery_checkpoint` | verify | verify_signature |  |
| `src/outcome/delivery.rs:670` | `sign` | sign | sign |  |
| `src/outcome/delivery.rs:722` | `authenticate_outcome_delivery_acknowledgement` | verify | verify_signature |  |
| `src/outcome/delivery.rs:908` | `sign` | sign | sign |  |
| `src/outcome/delivery.rs:960` | `authenticate_outcome_delivery_nonacceptance` | verify | verify_signature |  |
| `src/outcome/evidence.rs:11` |  | schema | _SCHEMA: &str = | `OUTCOME_CONTRACTUAL_ZERO_SCHEMA,OUTCOME_OUTPUT_PROVENANCE_SCHEMA,chio.outcome.contractual-zero.v1,chio.outcome.output-provenance.v1` |
| `src/outcome/evidence.rs:13` |  | schema | _SCHEMA: &str = | `OUTCOME_CONTRACTUAL_ZERO_SCHEMA,chio.outcome.contractual-zero.v1` |
| `src/outcome/evidence.rs:193` | `sign` | sign | sign |  |
| `src/outcome/evidence.rs:235` | `authenticate_outcome_output_provenance` | verify | verify_evidence_envelope |  |
| `src/outcome/evidence.rs:385` | `sign` | sign | sign |  |
| `src/outcome/evidence.rs:427` | `authenticate_outcome_contractual_zero` | verify | verify_evidence_envelope |  |
| `src/outcome/evidence.rs:452` | `verify_evidence_envelope` | verify | verify_signature |  |
| `src/outcome/predicate.rs:15` |  | schema | _SCHEMA: &str = | `OUTCOME_PREDICATE_SCHEMA,chio.outcome.predicate.v1` |
| `src/outcome/predicate.rs:169` | `sign` | sign | sign |  |
| `src/outcome/predicate.rs:210` | `verify_outcome_predicate` | verify | verify_outcome_predicate |  |
| `src/outcome/predicate.rs:224` | `verify_outcome_predicate` | verify | verify_signature |  |
| `src/outcome/verdict.rs:13` |  | schema | _SCHEMA: &str =,"chio.outcome.verdict.v1" | `chio.outcome.verdict.v1` |
| `src/trust_activation.rs:378` | `evaluate_generic_trust_activation` | verify | verify_signature |  |
| `src/util.rs:33` | `ensure_generic_listing_signed_by_namespace_owner` | verify | verify_signature |  |
| `src/util.rs:315` | `validate_generic_listing_report` | verify | verify_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/discovery.rs` | test (inline mod) | 4 | 0 | 0 | 7 | 0 | 1 | `chio.certify.check.v1`, `chio.marketplace.listing-pricing-hint.v1` |
| `src/tests.rs` | test | 15 | 0 | 1 | 37 | 0 | 2 | `chio.certify.check.v1`, `chio.registry.listing-report.v1`, `chio.registry.namespace.v0` |
| `tests/outcome.rs` | test | 22 | 9 | 9 | 0 | 0 | 0 |  |
| `tests/search_compare.rs` | test | 3 | 0 | 0 | 9 | 0 | 2 | `chio.certify.check.v1` |

Read by hand [R]: nine `SignedExportEnvelope::sign(body, signer)` constructors in `src/outcome/{contract,delivery,evidence,predicate}.rs` (`chio.outcome.*` ids, section 4). Listing self-verify `src/util.rs:27-42` (`chio.registry.listing.v1`, RT line 178). `src/discovery.rs:315` verifies the pricing hint (deleted id, RT line 132).

### `crates/economy/chio-finding`

Counts: 121 production rows, 207 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/admission.rs:244` | `validate` | verify | verify_admission_id |  |
| `src/admission.rs:248` | `verify_admission_id` | verify | verify_admission_id |  |
| `src/admission.rs:273` | `verify_signed_admission` | verify | verify_signed_admission |  |
| `src/admission.rs:285` | `verify_signed_admission` | verify | verify_pinned_envelope | `FINDING_ADMISSION_SCHEMA_V1` |
| `src/audit_epoch.rs:38` |  | schema | _SCHEMA: &str =,"chio.finding.audit-seed-witness.v1" | `chio.finding.audit-seed-witness.v1` |
| `src/audit_epoch.rs:91` | `sign_audit_seed_witness` | sign | sign_audit_seed_witness |  |
| `src/audit_epoch.rs:109` | `sign_audit_seed_witness` | sign | sign_wrapped | `chio.finding.audit-seed-witness.v1` |
| `src/audit_epoch.rs:189` | `validate` | verify | verify_integrity_embedded_key |  |
| `src/audit_epoch.rs:190` | `validate` | verify | verify_audit_epoch_id |  |
| `src/audit_epoch.rs:197` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/audit_epoch.rs:206` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `chio.finding.audit-seed-witness.v1` |
| `src/audit_epoch.rs:221` | `verify_audit_epoch_id` | verify | verify_audit_epoch_id |  |
| `src/audit_epoch.rs:242` | `verify_signed_audit_epoch` | verify | verify_signed_audit_epoch |  |
| `src/audit_epoch.rs:254` | `verify_signed_audit_epoch` | verify | verify_pinned_envelope | `FINDING_AUDIT_EPOCH_SCHEMA_V1` |
| `src/audit_report.rs:124` | `validate` | verify | verify_audit_report_id |  |
| `src/audit_report.rs:128` | `verify_audit_report_id` | verify | verify_audit_report_id |  |
| `src/audit_report.rs:154` | `verify_audit_report_epoch_binding` | verify | verify_audit_report_epoch_binding |  |
| `src/audit_report.rs:171` | `verify_signed_audit_report` | verify | verify_signed_audit_report |  |
| `src/audit_report.rs:176` | `verify_signed_audit_report` | verify | verify_pinned_envelope | `FINDING_AUDIT_REPORT_SCHEMA_V1` |
| `src/audit_round_authorization.rs:67` | `verify_signed_audit_round_authorization` | verify | verify_signed_audit_round_authorization |  |
| `src/audit_round_authorization.rs:72` | `verify_signed_audit_round_authorization` | verify | verify_pinned_envelope |  |
| `src/authorization.rs:98` | `validate` | verify | verify_authorization_id |  |
| `src/authorization.rs:102` | `verify_authorization_id` | verify | verify_authorization_id |  |
| `src/authorization.rs:127` | `verify_signed_seller_authorization` | verify | verify_signed_seller_authorization |  |
| `src/authorization.rs:131` | `verify_signed_seller_authorization` | verify | verify_pinned_envelope | `FINDING_SELLER_AUTHORIZATION_SCHEMA_V1` |
| `src/backing.rs:139` | `validate` | verify | verify_allocation_id |  |
| `src/backing.rs:143` | `verify_allocation_id` | verify | verify_allocation_id |  |
| `src/backing.rs:166` | `verify_signed_bond_backing` | verify | verify_signed_bond_backing |  |
| `src/backing.rs:174` | `verify_signed_bond_backing` | verify | verify_pinned_envelope | `FINDING_BOND_BACKING_SCHEMA_V1` |
| `src/challenge.rs:576` | `validate` | verify | verify_challenge_id |  |
| `src/challenge.rs:619` | `verify_challenge_id` | verify | verify_challenge_id |  |
| `src/challenge.rs:689` | `verify_signed_challenge` | verify | verify_signed_challenge |  |
| `src/challenge.rs:696` | `verify_signed_challenge` | verify | verify_pinned_envelope |  |
| `src/challenge.rs:699` | `verify_signed_challenge` | verify | verify_pinned_envelope |  |
| `src/challenge_enforcement.rs:46` |  | schema | "chio.finding.effect.seller-impair.v1" | `chio.finding.effect.seller-impair.v1` |
| `src/challenge_enforcement.rs:224` | `validate` | verify | verify_enforcement_id |  |
| `src/challenge_enforcement.rs:278` | `verify_enforcement_id` | verify | verify_enforcement_id |  |
| `src/challenge_enforcement.rs:304` | `verify_signed_challenge_enforcement` | verify | verify_signed_challenge_enforcement |  |
| `src/challenge_enforcement.rs:314` | `verify_signed_challenge_enforcement` | verify | verify_pinned_envelope |  |
| `src/challenge_outcome.rs:439` | `validate` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/challenge_outcome.rs:440` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/challenge_outcome.rs:472` | `validate` | verify | verify_outcome_id |  |
| `src/challenge_outcome.rs:476` | `verify_outcome_id` | verify | verify_outcome_id |  |
| `src/challenge_outcome.rs:506` | `verify_outcome_challenge_binding` | verify | verify_outcome_challenge_binding |  |
| `src/challenge_outcome.rs:523` | `verify_signed_challenge_outcome` | verify | verify_signed_challenge_outcome |  |
| `src/challenge_outcome.rs:533` | `verify_signed_challenge_outcome` | verify | verify_pinned_envelope | `FINDING_CHALLENGE_OUTCOME_SCHEMA_V1` |
| `src/envelope.rs:44` | `verify_pinned_envelope` | verify | verify_wrapped |  |
| `src/envelope.rs:57` | `require_ed25519` | key-encoding | ed25519,SigningAlgorithm::Ed25519,is_weak_ed25519 |  |
| `src/failed_delivery.rs:119` | `validate` | verify | verify_failed_delivery_id |  |
| `src/failed_delivery.rs:123` | `verify_failed_delivery_id` | verify | verify_failed_delivery_id |  |
| `src/failed_delivery.rs:148` | `verify_signed_failed_delivery` | verify | verify_signed_failed_delivery |  |
| `src/failed_delivery.rs:153` | `verify_signed_failed_delivery` | verify | verify_pinned_envelope |  |
| `src/finalized_bond_snapshot.rs:94` | `validate` | hash-for-id | key_hash |  |
| `src/finalized_bond_snapshot.rs:129` | `validate` | hash-for-id | key_hash |  |
| `src/finalized_bond_snapshot.rs:134` | `validate` | verify | verify_snapshot_id |  |
| `src/finalized_bond_snapshot.rs:161` | `verify_snapshot_id` | verify | verify_snapshot_id |  |
| `src/finalized_bond_snapshot.rs:186` | `verify_signed_finalized_bond_snapshot` | verify | verify_signed_finalized_bond_snapshot |  |
| `src/finalized_bond_snapshot.rs:191` | `verify_signed_finalized_bond_snapshot` | verify | verify_pinned_envelope |  |
| `src/key_revocation.rs:115` | `verify_signed_key_revocation` | verify | verify_signed_key_revocation |  |
| `src/key_revocation.rs:120` | `verify_signed_key_revocation` | verify | verify_pinned_envelope |  |
| `src/key_revocation.rs:126` | `verify_signed_authority_status` | verify | verify_signed_authority_status |  |
| `src/key_revocation.rs:131` | `verify_signed_authority_status` | verify | verify_pinned_envelope | `FINDING_AUTHORITY_STATUS_SCHEMA_V1` |
| `src/profile.rs:101` | `finding_checkpoint_log_id` | key-encoding | ed25519,ed25519_bytes |  |
| `src/profile.rs:311` | `validate` | verify | verify_profile_id |  |
| `src/profile.rs:315` | `verify_profile_id` | verify | verify_profile_id |  |
| `src/profile.rs:338` | `verify_signed_profile` | verify | verify_signed_profile |  |
| `src/profile.rs:346` | `verify_signed_profile` | verify | verify_pinned_envelope | `FINDING_CHALLENGE_VERIFIER_PROFILE_SCHEMA_V1` |
| `src/purchase_context.rs:25` |  | schema | _SCHEMA: &str =,"chio.finding.purchase-context.v1" | `chio.finding.purchase-context.v1` |
| `src/purchase_record.rs:113` | `validate` | verify | verify_purchase_key |  |
| `src/purchase_record.rs:117` | `verify_purchase_key` | verify | verify_purchase_key |  |
| `src/purchase_record.rs:191` | `verify_signed_purchase_record` | verify | verify_signed_purchase_record |  |
| `src/purchase_record.rs:196` | `verify_signed_purchase_record` | verify | verify_pinned_envelope | `FINDING_PURCHASE_RECORD_SCHEMA_V1` |
| `src/recipe.rs:24` |  | schema | "chio.finding.replay-recipe-input.v1" | `chio.finding.replay-recipe-input.v1` |
| `src/recovery_context.rs:15` |  | schema | "chio.finding.recovery-context.v1" | `chio.finding.recovery-context.v1` |
| `src/replay_observation.rs:23` |  | schema | "chio.finding.replay-observation.v1" | `chio.finding.replay-observation.v1` |
| `src/report.rs:294` | `validate` | verify | verify_report_id |  |
| `src/report.rs:307` | `verify_report_id` | verify | verify_report_id |  |
| `src/report.rs:329` | `verify_signed_verifier_report` | verify | verify_signed_verifier_report |  |
| `src/report.rs:337` | `verify_signed_verifier_report` | verify | verify_pinned_envelope | `FINDING_VERIFIER_REPORT_SCHEMA_V1` |
| `src/status.rs:14` |  | hash-for-id | key_hash |  |
| `src/status.rs:37` |  | schema | "chio.finding-status-operator-authorization.v1" | `chio.finding-status-operator-authorization.v1,chio.finding.status-proof-input.v1` |
| `src/status.rs:40` |  | schema | "chio.finding.status-proof-input.v1" | `chio.finding.status-proof-input.v1` |
| `src/status.rs:93` | `require_status_identifier` | hash-for-id | key_hash |  |
| `src/status.rs:220` | `validate` | hash-for-id | key_hash |  |
| `src/status.rs:221` | `validate` | hash-for-id | key_hash |  |
| `src/status.rs:256` | `validate` | verify | verify_status_epoch_id |  |
| `src/status.rs:260` | `verify_status_epoch_id` | verify | verify_status_epoch_id |  |
| `src/status.rs:363` | `build_status_non_inclusion_proof_input` | verify | verify_finding_status_non_inclusion |  |
| `src/status.rs:395` | `build_status_inclusion_proof_input` | verify | verify_finding_status_inclusion |  |
| `src/status.rs:419` | `verify_signed_status_epoch` | verify | verify_signed_status_epoch |  |
| `src/status.rs:451` | `verify_signed_status_epoch` | verify | verify_pinned_envelope |  |
| `src/status.rs:482` | `verify_status_proof_input` | verify | verify_status_proof_input |  |
| `src/status.rs:490` | `verify_status_proof_input` | verify | verify_signed_status_epoch |  |
| `src/status.rs:501` | `verify_status_proof_input` | verify | verify_freshness |  |
| `src/status.rs:509` | `verify_status_proof_input` | hash-for-id | key_hash |  |
| `src/status.rs:520` | `verify_status_proof_input` | hash-for-id | key_hash |  |
| `src/status.rs:524` | `verify_status_proof_input` | verify | verify_finding_status_non_inclusion |  |
| `src/status.rs:533` | `verify_status_proof_input` | hash-for-id | key_hash |  |
| `src/status.rs:540` | `verify_status_proof_input` | verify | verify_finding_status_inclusion |  |
| `src/status.rs:611` | `verify_freshness` | verify | verify_freshness |  |
| `src/terms.rs:207` | `validate` | verify | verify_terms_id |  |
| `src/terms.rs:211` | `verify_terms_id` | verify | verify_terms_id |  |
| `src/terms.rs:233` | `verify_signed_market_terms` | verify | verify_signed_market_terms |  |
| `src/terms.rs:235` | `verify_signed_market_terms` | verify | verify_pinned_envelope | `FINDING_MARKET_TERMS_SCHEMA_V1` |
| `src/validate.rs:249` | `validate` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/validate.rs:252` | `validate` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/validate.rs:321` | `validate` | verify | verify_finding_id |  |
| `src/validate.rs:325` | `verify_finding_id` | verify | verify_finding_id |  |
| `src/validate.rs:347` | `sign_finding` | sign | Keypair,sign_finding |  |
| `src/validate.rs:354` | `sign_finding` | sign | sign_wrapped | `FINDING_SCHEMA_V1` |
| `src/validate.rs:356` | `sign_finding` | key-encoding | signature.to_hex |  |
| `src/validate.rs:361` | `sign_finding_with_backend` | sign | sign_finding_with_backend |  |
| `src/validate.rs:366` | `sign_finding_with_backend` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/validate.rs:367` | `sign_finding_with_backend` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/validate.rs:375` | `sign_finding_with_backend` | sign | sign_wrapped | `FINDING_SCHEMA_V1` |
| `src/validate.rs:376` | `sign_finding_with_backend` | key-encoding | signature.to_hex |  |
| `src/validate.rs:394` | `verify_finding_signature` | verify | verify_finding_signature |  |
| `src/validate.rs:399` | `verify_finding_signature` | key-encoding | Signature,Signature::from_hex | `FINDING_SCHEMA_V1` |
| `src/validate.rs:402` | `verify_finding_signature` | verify | verify_wrapped | `FINDING_SCHEMA_V1` |
| `src/validate.rs:426` | `verify_finding` | verify | verify_finding |  |
| `src/validate.rs:428` | `verify_finding` | verify | verify_finding_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/challenge_families/audit.rs` | test | 5 | 9 | 0 | 0 | 0 | 2 | `chio.finding.replay-observation.v9`, `chio.registry.market-penalty.v9` |
| `tests/challenge_families/challenge.rs` | test | 5 | 4 | 0 | 0 | 0 | 1 | `chio.finding.challenge.v9` |
| `tests/challenge_families/helpers.rs` | test | 2 | 0 | 1 | 0 | 0 | 3 | `chio.registry.market-penalty.v1` |
| `tests/challenge_families/outcome.rs` | test | 8 | 5 | 0 | 0 | 0 | 0 |  |
| `tests/challenge_families/schema.rs` | test | 12 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/challenge_families/settlement.rs` | test | 6 | 5 | 0 | 0 | 0 | 0 |  |
| `tests/finding.rs` | test | 8 | 9 | 4 | 27 | 1 | 1 | `chio.finding.v999` |
| `tests/market_families.rs` | test | 13 | 13 | 1 | 0 | 0 | 2 | `chio.finding.replay-recipe-input.v9`, `chio.mediated_spend.v1` |
| `tests/market_schemas.rs` | test | 0 | 7 | 1 | 0 | 0 | 7 | `chio.finding.admission.v999`, `chio.finding.bond-backing.v999`, `chio.finding.challenge-verifier-profile.v999`, `chio.finding.market-terms.v999`, `chio.finding.replay-recipe-input.v999`, `chio.finding.seller-authorization.v999`, `chio.finding.verifier-report.v999` |
| `tests/purchase_families.rs` | test | 6 | 6 | 1 | 0 | 0 | 5 | `chio.finding.failed-delivery.v9`, `chio.finding.purchase-context.v9`, `chio.finding.purchase-record.v9`, `chio.finding.v1` |
| `tests/recovery_context.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.finding.purchase-context.v1` |
| `tests/status_artifacts.rs` | test | 4 | 16 | 3 | 0 | 0 | 3 | `chio.revocation.epoch-root.v1` |

Read by hand [R]:
- `sign_finding(finding, keypair: &Keypair)` and `sign_finding_with_backend` (`src/validate.rs:347-376`, `FINDING_SCHEMA_V1` = `chio_core_types::CHIO_FINDING_V1_SCHEMA`, `src/types.rs:11`); `verify_finding_signature` `:399`.
- `sign_audit_seed_witness` (`src/audit_epoch.rs:91-109`, `chio.finding.audit-seed-witness.v1`).
- Ed25519-only checks: `src/validate.rs:249-252`, `src/challenge_outcome.rs:439-440`, `src/envelope.rs:57` (`require_ed25519`), `src/validate.rs:366-367`; `src/profile.rs:101` (`finding_checkpoint_log_id` uses `ed25519_bytes`).
- `src/envelope.rs:24-29` `signed_envelope_sha256` hashes the whole envelope, signature included (finding F7 of f2-control-plane-registry; the hedged-signing rule, `cutover-wave-items.md` line 196).

### `crates/economy/chio-fiscal`

Counts: 86 production rows, 148 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/fee_schedule.rs:8` |  | schema | _SCHEMA: &str =,"chio.registry.market-fee-schedule.v1" | `chio.registry.market-fee-schedule.v1` |
| `src/fiscal.rs:12` |  | schema | _SCHEMA: &str =,"chio.fiscal.charter.v1" | `chio.fiscal.charter.id.v1,chio.fiscal.charter.v1,chio.fiscal.schedule.id.v1,chio.fiscal.schedule.v1` |
| `src/fiscal.rs:13` |  | schema | _SCHEMA: &str =,"chio.fiscal.schedule.v1" | `chio.fiscal.charter.id.v1,chio.fiscal.schedule.id.v1,chio.fiscal.schedule.v1` |
| `src/fiscal.rs:14` |  | schema | "chio.fiscal.charter.id.v1" | `chio.fiscal.charter.id.v1,chio.fiscal.schedule.id.v1` |
| `src/fiscal.rs:15` |  | schema | "chio.fiscal.schedule.id.v1" | `chio.fiscal.schedule.id.v1` |
| `src/fiscal.rs:79` | `fiscal_signer_key_id` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/fiscal.rs:80` | `fiscal_signer_key_id` | key-encoding | ed25519,ed25519_bytes |  |
| `src/fiscal.rs:255` | `validate` | key-encoding | _key.to_hex |  |
| `src/fiscal.rs:370` | `sign` | sign | sign |  |
| `src/fiscal.rs:389` | `verify` | verify | verify_signature |  |
| `src/fiscal.rs:408` | `from_canonical_bytes` | verify | verify |  |
| `src/fiscal.rs:612` | `sign` | sign | sign |  |
| `src/fiscal.rs:616` | `sign_rotation_replacement` | sign | sign_rotation_replacement |  |
| `src/fiscal.rs:622` | `sign_rotation_replacement` | sign | sign |  |
| `src/fiscal.rs:642` | `verify` | verify | verify_schedule_lineage |  |
| `src/fiscal.rs:646` | `verify_rotation_replacement` | verify | verify_rotation_replacement |  |
| `src/fiscal.rs:652` | `verify_rotation_replacement` | verify | verify_schedule_lineage |  |
| `src/fiscal.rs:660` | `finish_verification` | verify | verify_schedule_issuer |  |
| `src/fiscal.rs:676` | `from_canonical_bytes` | verify | verify |  |
| `src/fiscal.rs:697` | `verify_schedule_issuer` | verify | verify_schedule_issuer |  |
| `src/fiscal.rs:709` | `verify_schedule_issuer` | verify | verify_signature |  |
| `src/fiscal.rs:717` | `verify_schedule_lineage` | verify | verify_schedule_lineage |  |
| `src/lifecycle/activation.rs:23` |  | schema | _SCHEMA: &str =,"chio.fiscal.approval.v1" | `chio.fiscal.activation.id.v1,chio.fiscal.activation.v1,chio.fiscal.approval-set.digest.v1,chio.fiscal.approval.id.v1,chio.fiscal.approval.v1` |
| `src/lifecycle/activation.rs:24` |  | schema | _SCHEMA: &str =,"chio.fiscal.activation.v1" | `chio.fiscal.activation.id.v1,chio.fiscal.activation.v1,chio.fiscal.approval-set.digest.v1,chio.fiscal.approval.id.v1` |
| `src/lifecycle/activation.rs:25` |  | schema | "chio.fiscal.approval.id.v1" | `chio.fiscal.activation.id.v1,chio.fiscal.approval-set.digest.v1,chio.fiscal.approval.id.v1` |
| `src/lifecycle/activation.rs:26` |  | schema | "chio.fiscal.activation.id.v1" | `chio.fiscal.activation.id.v1,chio.fiscal.approval-set.digest.v1` |
| `src/lifecycle/activation.rs:27` |  | schema | "chio.fiscal.approval-set.digest.v1" | `chio.fiscal.approval-set.digest.v1` |
| `src/lifecycle/activation.rs:129` | `sign` | sign | sign |  |
| `src/lifecycle/activation.rs:180` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/activation.rs:325` | `sign` | sign | sign |  |
| `src/lifecycle/activation.rs:372` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/activation.rs:385` | `verify` | verify | verify |  |
| `src/lifecycle/activation.rs:428` | `verify` | verify | verify |  |
| `src/lifecycle/activation.rs:449` | `verify` | verify | verify_activation_target |  |
| `src/lifecycle/activation.rs:646` | `verify_head` | verify | verify_head |  |
| `src/lifecycle/activation.rs:698` | `verify_activation_target` | verify | verify_activation_target |  |
| `src/lifecycle/activation.rs:714` | `verify_activation_target` | verify | verify |  |
| `src/lifecycle/activation.rs:735` | `verify_activation_target` | verify | verify |  |
| `src/lifecycle/activation.rs:751` | `verify_activation_target` | verify | verify_rotation_replacement |  |
| `src/lifecycle/activation.rs:759` | `verify_rotation_replacement` | verify | verify_rotation_replacement |  |
| `src/lifecycle/activation.rs:765` | `verify_rotation_replacement` | verify | verify_schedule_issuer |  |
| `src/lifecycle/activation.rs:766` | `verify_rotation_replacement` | verify | verify_envelope |  |
| `src/lifecycle/continuity.rs:25` |  | schema | _SCHEMA: &str =,"chio.fiscal.continuity-checkpoint.v1" | `chio.fiscal.continuity-advance-proof.v1,chio.fiscal.continuity-checkpoint.id.v1,chio.fiscal.continuity-checkpoint.v1` |
| `src/lifecycle/continuity.rs:26` |  | schema | "chio.fiscal.continuity-checkpoint.id.v1" | `chio.fiscal.continuity-advance-proof.v1,chio.fiscal.continuity-checkpoint.id.v1` |
| `src/lifecycle/continuity.rs:27` |  | schema | _SCHEMA: &str =,"chio.fiscal.continuity-advance-proof.v1" | `chio.fiscal.continuity-advance-proof.v1` |
| `src/lifecycle/continuity.rs:211` | `new` | verify | verify |  |
| `src/lifecycle/continuity.rs:235` | `resolve` | verify | verify |  |
| `src/lifecycle/continuity.rs:247` | `resolve_digest` | verify | verify |  |
| `src/lifecycle/continuity.rs:436` | `sign` | sign | sign |  |
| `src/lifecycle/continuity.rs:506` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/continuity.rs:518` | `from_canonical_bytes` | verify | verify |  |
| `src/lifecycle/continuity.rs:618` | `verify` | verify | verify |  |
| `src/lifecycle/continuity.rs:686` | `verify` | verify | verify_activation_readiness |  |
| `src/lifecycle/continuity.rs:749` | `verify` | verify | verify_activation_readiness |  |
| `src/lifecycle/continuity.rs:880` | `reverify` | verify | verify |  |
| `src/lifecycle/continuity.rs:954` | `verify_activation_readiness` | verify | verify_activation_readiness |  |
| `src/lifecycle/continuity.rs:1040` | `commit_fiscal_continuity_advance` | verify | verify_fiscal_continuity_acknowledgement |  |
| `src/lifecycle/continuity.rs:1053` | `recover_fiscal_continuity_advance` | verify | verify_fiscal_continuity_acknowledgement |  |
| `src/lifecycle/continuity.rs:1056` | `verify_fiscal_continuity_acknowledgement` | verify | verify_fiscal_continuity_acknowledgement |  |
| `src/lifecycle/continuity.rs:1062` | `verify_fiscal_continuity_acknowledgement` | verify | verify |  |
| `src/lifecycle/continuity.rs:1088` | `read_verified_fiscal_checkpoint` | verify | verify |  |
| `src/lifecycle/proposal.rs:17` |  | schema | _SCHEMA: &str =,"chio.fiscal.genesis-policy.v1" | `chio.fiscal.genesis-policy.id.v1,chio.fiscal.genesis-policy.v1,chio.fiscal.proposal-admission.v1,chio.fiscal.proposal.id.v1,chio.fiscal.proposal.v1` |
| `src/lifecycle/proposal.rs:18` |  | schema | _SCHEMA: &str =,"chio.fiscal.proposal.v1" | `chio.fiscal.genesis-policy.id.v1,chio.fiscal.proposal-admission.id.v1,chio.fiscal.proposal-admission.v1,chio.fiscal.proposal.id.v1,chio.fiscal.proposal.v1` |
| `src/lifecycle/proposal.rs:19` |  | schema | _SCHEMA: &str =,"chio.fiscal.proposal-admission.v1" | `chio.fiscal.genesis-policy.id.v1,chio.fiscal.proposal-admission.id.v1,chio.fiscal.proposal-admission.v1,chio.fiscal.proposal.id.v1` |
| `src/lifecycle/proposal.rs:20` |  | schema | "chio.fiscal.genesis-policy.id.v1" | `chio.fiscal.genesis-policy.id.v1,chio.fiscal.proposal-admission.id.v1,chio.fiscal.proposal.id.v1` |
| `src/lifecycle/proposal.rs:21` |  | schema | "chio.fiscal.proposal.id.v1" | `chio.fiscal.proposal-admission.id.v1,chio.fiscal.proposal.id.v1` |
| `src/lifecycle/proposal.rs:22` |  | schema | "chio.fiscal.proposal-admission.id.v1" | `chio.fiscal.proposal-admission.id.v1` |
| `src/lifecycle/proposal.rs:225` | `sign` | sign | sign |  |
| `src/lifecycle/proposal.rs:260` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/proposal.rs:263` | `verify` | verify | verify |  |
| `src/lifecycle/proposal.rs:270` | `verify` | verify | verify |  |
| `src/lifecycle/proposal.rs:503` | `sign` | sign | sign |  |
| `src/lifecycle/proposal.rs:562` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/readiness.rs:13` |  | schema | _SCHEMA: &str =,"chio.fiscal.consumer-readiness.v1" | `chio.fiscal.consumer-readiness.id.v1,chio.fiscal.consumer-readiness.v1,chio.fiscal.runtime-adapter-registry.v1` |
| `src/lifecycle/readiness.rs:14` |  | schema | "chio.fiscal.consumer-readiness.id.v1" | `chio.fiscal.consumer-readiness.id.v1,chio.fiscal.runtime-adapter-registry.v1` |
| `src/lifecycle/readiness.rs:15` |  | schema | _SCHEMA: &str =,"chio.fiscal.runtime-adapter-registry.v1" | `chio.fiscal.runtime-adapter-registry.v1` |
| `src/lifecycle/readiness.rs:205` | `sign` | sign | sign |  |
| `src/lifecycle/readiness.rs:246` | `verify` | verify | verify_envelope |  |
| `src/lifecycle/readiness.rs:262` | `from_canonical_bytes` | verify | verify |  |
| `src/lifecycle/resolver.rs:240` | `resolve` | verify | verify_head |  |
| `src/lifecycle/resolver.rs:254` | `resolve` | verify | verify_schedule_chain |  |
| `src/lifecycle/resolver.rs:270` | `verify_schedule_chain` | verify | verify_schedule_chain |  |
| `src/lifecycle/resolver.rs:282` | `verify_schedule_chain` | verify | verify_head |  |
| `src/lifecycle/resolver.rs:288` | `verify_schedule_chain` | verify | verify_schedule_issuer |  |
| `src/lifecycle/resolver.rs:289` | `verify_schedule_chain` | verify | verify_envelope |  |
| `src/lifecycle/support.rs:80` | `verify_envelope` | verify | verify_signature |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/lifecycle_tests.rs` | test | 48 | 55 | 1 | 0 | 0 | 2 | `chio.fiscal.runtime.v1` |
| `src/lifecycle_tests/anchor_port.rs` | test | 2 | 3 | 0 | 0 | 0 | 0 |  |
| `src/tests.rs` | test | 14 | 22 | 1 | 0 | 2 | 2 | `chio.fiscal.charter.v9`, `chio.fiscal.schedule.v9` |

Read by hand [R]: `Signed*::sign(body, keypair)` for charter (`src/fiscal.rs:370`), schedule (`:612`, rotation `:616-622`), approval, activation, continuity checkpoint, proposal, proposal admission and runtime readiness (`src/lifecycle/*.rs`). `fiscal_signer_key_id` (`src/fiscal.rs:79-80`) uses `SigningAlgorithm::Ed25519` and `ed25519_bytes`; `:255` deduplicates signers by `to_hex()`; `:812` `to_hex` (`cutover-wave-items.md` line 174); a1b deletes the match arms at 83-85 and `decode_prefixed_key` 810-818.

### `crates/economy/chio-appraisal`

Counts: 45 production rows, 72 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/appraisal.rs:581` | `evaluate_imported_runtime_attestation_appraisal` | key-encoding | _key.to_hex |  |
| `src/appraisal.rs:589` | `evaluate_imported_runtime_attestation_appraisal` | verify | verify_signature |  |
| `src/attestation_verification.rs:17` | `verify_runtime_attestation_record` | verify | verify_runtime_attestation_record |  |
| `src/attestation_verification.rs:36` | `verify_signed_runtime_attestation_record` | verify | verify_signed_runtime_attestation_record |  |
| `src/attestation_verification.rs:46` | `verify_signed_runtime_attestation_record` | verify | verify_signature |  |
| `src/attestation_verification.rs:63` | `build_runtime_attestation_record` | verify | verify_runtime_attestation_policy_outcome |  |
| `src/attestation_verification.rs:94` | `verify_runtime_attestation_policy_outcome` | verify | verify_runtime_attestation_policy_outcome |  |
| `src/descriptor.rs:46` | `create_signed_runtime_attestation_verifier_descriptor` | sign | sign |  |
| `src/descriptor.rs:49` | `verify_signed_runtime_attestation_verifier_descriptor` | verify | verify_signed_runtime_attestation_verifier_descriptor |  |
| `src/descriptor.rs:66` | `verify_signed_runtime_attestation_verifier_descriptor` | verify | verify_signature |  |
| `src/descriptor.rs:108` | `create_signed_runtime_attestation_reference_value_set` | sign | sign |  |
| `src/descriptor.rs:111` | `verify_signed_runtime_attestation_reference_value_set` | verify | verify_signed_runtime_attestation_reference_value_set |  |
| `src/descriptor.rs:128` | `verify_signed_runtime_attestation_reference_value_set` | verify | verify_signature |  |
| `src/descriptor.rs:162` | `create_signed_runtime_attestation_trust_bundle` | sign | sign |  |
| `src/descriptor.rs:165` | `verify_signed_runtime_attestation_trust_bundle` | verify | verify_signed_runtime_attestation_trust_bundle |  |
| `src/descriptor.rs:170` | `verify_signed_runtime_attestation_trust_bundle` | verify | verify_signature |  |
| `src/types.rs:16` |  | schema | _SCHEMA: &str =,"chio.runtime-attestation.azure-maa.jwt.v1" | `ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA,GOOGLE_CONFIDENTIAL_VM_ATTESTATION_SCHEMA,chio.runtime-attestation.aws-nitro-attestation.v1,chio.runtime-attestation.azure-maa.jwt.v1,chio.runtime-attestation.google-confidential-vm.jwt.v1` |
| `src/types.rs:17` |  | schema | _SCHEMA: &str =,"chio.runtime-attestation.aws-nitro-attestation.v1" | `ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA,GOOGLE_CONFIDENTIAL_VM_ATTESTATION_SCHEMA,chio.runtime-attestation.aws-nitro-attestation.v1,chio.runtime-attestation.enterprise-verifier.json.v1,chio.runtime-attestation.google-confidential-vm.jwt.v1` |
| `src/types.rs:18` |  | schema | _SCHEMA: &str = | `ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA,GOOGLE_CONFIDENTIAL_VM_ATTESTATION_SCHEMA,chio.runtime-attestation.enterprise-verifier.json.v1,chio.runtime-attestation.google-confidential-vm.jwt.v1` |
| `src/types.rs:19` |  | schema | "chio.runtime-attestation.google-confidential-vm.jwt.v1" | `ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA,chio.runtime-attestation.enterprise-verifier.json.v1,chio.runtime-attestation.google-confidential-vm.jwt.v1` |
| `src/types.rs:20` |  | schema | _SCHEMA: &str = | `ENTERPRISE_VERIFIER_ATTESTATION_SCHEMA,chio.runtime-attestation.enterprise-verifier.json.v1` |
| `src/types.rs:21` |  | schema | "chio.runtime-attestation.enterprise-verifier.json.v1" | `chio.runtime-attestation.enterprise-verifier.json.v1` |
| `src/types.rs:27` |  | schema | _SCHEMA: &str =,"chio.runtime-attestation.appraisal.v1" | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA,chio.runtime-attestation.appraisal-artifact.v1,chio.runtime-attestation.appraisal-report.v1,chio.runtime-attestation.appraisal.v1` |
| `src/types.rs:28` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA,chio.runtime-attestation.appraisal-artifact.v1,chio.runtime-attestation.appraisal-report.v1` |
| `src/types.rs:29` |  | schema | "chio.runtime-attestation.appraisal-artifact.v1" | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA,chio.runtime-attestation.appraisal-artifact-inventory.v1,chio.runtime-attestation.appraisal-artifact.v1,chio.runtime-attestation.appraisal-report.v1` |
| `src/types.rs:30` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_REPORT_SCHEMA,RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA,chio.runtime-attestation.appraisal-artifact-inventory.v1,chio.runtime-attestation.appraisal-report.v1` |
| `src/types.rs:31` |  | schema | "chio.runtime-attestation.appraisal-report.v1" | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA,RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA,chio.runtime-attestation.appraisal-artifact-inventory.v1,chio.runtime-attestation.appraisal-report.v1,chio.runtime-attestation.normalized-claim-vocabulary.v1` |
| `src/types.rs:32` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_ARTIFACT_INVENTORY_SCHEMA,RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA,RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA,chio.runtime-attestation.appraisal-artifact-inventory.v1,chio.runtime-attestation.normalized-claim-vocabulary.v1` |
| `src/types.rs:33` |  | schema | "chio.runtime-attestation.appraisal-artifact-inventory.v1" | `RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA,RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA,chio.runtime-attestation.appraisal-artifact-inventory.v1,chio.runtime-attestation.normalized-claim-vocabulary.v1,chio.runtime-attestation.reason-taxonomy.v1` |
| `src/types.rs:34` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,RUNTIME_ATTESTATION_NORMALIZED_CLAIM_VOCABULARY_SCHEMA,RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA,chio.runtime-attestation.normalized-claim-vocabulary.v1,chio.runtime-attestation.reason-taxonomy.v1` |
| `src/types.rs:35` |  | schema | "chio.runtime-attestation.normalized-claim-vocabulary.v1" | `RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA,chio.runtime-attestation.appraisal-result.v1,chio.runtime-attestation.normalized-claim-vocabulary.v1,chio.runtime-attestation.reason-taxonomy.v1` |
| `src/types.rs:36` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_IMPORT_REPORT_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,RUNTIME_ATTESTATION_REASON_TAXONOMY_SCHEMA,chio.runtime-attestation.appraisal-result.v1,chio.runtime-attestation.reason-taxonomy.v1` |
| `src/types.rs:37` |  | schema | "chio.runtime-attestation.reason-taxonomy.v1" | `RUNTIME_ATTESTATION_APPRAISAL_IMPORT_REPORT_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,chio.runtime-attestation.appraisal-import-report.v1,chio.runtime-attestation.appraisal-result.v1,chio.runtime-attestation.reason-taxonomy.v1` |
| `src/types.rs:38` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_IMPORT_REPORT_SCHEMA,RUNTIME_ATTESTATION_APPRAISAL_RESULT_SCHEMA,RUNTIME_ATTESTATION_VERIFIER_DESCRIPTOR_SCHEMA,chio.runtime-attestation.appraisal-import-report.v1,chio.runtime-attestation.appraisal-result.v1` |
| `src/types.rs:39` |  | schema | "chio.runtime-attestation.appraisal-result.v1" | `RUNTIME_ATTESTATION_APPRAISAL_IMPORT_REPORT_SCHEMA,RUNTIME_ATTESTATION_VERIFIER_DESCRIPTOR_SCHEMA,chio.runtime-attestation.appraisal-import-report.v1,chio.runtime-attestation.appraisal-result.v1,chio.runtime-attestation.verifier-descriptor.v1` |
| `src/types.rs:40` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_APPRAISAL_IMPORT_REPORT_SCHEMA,RUNTIME_ATTESTATION_REFERENCE_VALUE_SET_SCHEMA,RUNTIME_ATTESTATION_VERIFIER_DESCRIPTOR_SCHEMA,chio.runtime-attestation.appraisal-import-report.v1,chio.runtime-attestation.verifier-descriptor.v1` |
| `src/types.rs:41` |  | schema | "chio.runtime-attestation.appraisal-import-report.v1" | `RUNTIME_ATTESTATION_REFERENCE_VALUE_SET_SCHEMA,RUNTIME_ATTESTATION_VERIFIER_DESCRIPTOR_SCHEMA,chio.runtime-attestation.appraisal-import-report.v1,chio.runtime-attestation.reference-values.v1,chio.runtime-attestation.verifier-descriptor.v1` |
| `src/types.rs:42` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_REFERENCE_VALUE_SET_SCHEMA,RUNTIME_ATTESTATION_TRUST_BUNDLE_SCHEMA,RUNTIME_ATTESTATION_VERIFIER_DESCRIPTOR_SCHEMA,chio.runtime-attestation.reference-values.v1,chio.runtime-attestation.verifier-descriptor.v1` |
| `src/types.rs:43` |  | schema | "chio.runtime-attestation.verifier-descriptor.v1" | `RUNTIME_ATTESTATION_REFERENCE_VALUE_SET_SCHEMA,RUNTIME_ATTESTATION_TRUST_BUNDLE_SCHEMA,chio.runtime-attestation.reference-values.v1,chio.runtime-attestation.trust-bundle.v1,chio.runtime-attestation.verifier-descriptor.v1` |
| `src/types.rs:44` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_REFERENCE_VALUE_SET_SCHEMA,RUNTIME_ATTESTATION_TRUST_BUNDLE_SCHEMA,chio.runtime-attestation.reference-values.v1,chio.runtime-attestation.trust-bundle.v1` |
| `src/types.rs:45` |  | schema | "chio.runtime-attestation.reference-values.v1" | `RUNTIME_ATTESTATION_TRUST_BUNDLE_SCHEMA,chio.runtime-attestation.reference-values.v1,chio.runtime-attestation.trust-bundle.v1` |
| `src/types.rs:46` |  | schema | _SCHEMA: &str = | `RUNTIME_ATTESTATION_TRUST_BUNDLE_SCHEMA,chio.runtime-attestation.trust-bundle.v1` |
| `src/types.rs:47` |  | schema | "chio.runtime-attestation.trust-bundle.v1" | `chio.runtime-attestation.trust-bundle.v1` |
| `src/validate.rs:245` | `validate_runtime_attestation_trust_bundle` | verify | verify_signed_runtime_attestation_verifier_descriptor |  |
| `src/validate.rs:260` | `validate_runtime_attestation_trust_bundle` | verify | verify_signed_runtime_attestation_reference_value_set |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 15 | 12 | 0 | 16 | 3 | 8 | `chio.runtime-attestation.azure-maa.jwt.v1`, `chio.runtime-attestation.other-result.v1`, `chio.runtime-attestation.other.v1`, `chio.runtime-attestation.reference-values.v0`, `chio.runtime-attestation.trust-bundle.v0`, `chio.runtime-attestation.unknown.v1`, `chio.runtime-attestation.verifier-descriptor.v0` |
| `src/tests/authentication.rs` | test | 5 | 9 | 0 | 4 | 0 | 0 |  |

Read by hand [R]: `src/descriptor.rs:46, 108, 162` sign the verifier descriptor, reference-value set and trust bundle (all three ids deleted, RT lines 193-195); `src/appraisal.rs:581-592` verifies an imported appraisal result against a trusted signer by `to_hex()`; `src/attestation_verification.rs:36-53` verifies `chio.runtime-attestation-evidence.v1` (RT line 190, `AttestationAuthority`).

### `crates/economy/chio-open-market`

Counts: 103 production rows, 471 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/authority.rs:11` | `verify_signed_listing` | verify | verify_signed_listing |  |
| `src/authority.rs:18` | `verify_signed_activation` | verify | verify_signed_activation |  |
| `src/authority.rs:23` | `verify_signed_activation` | verify | verify_signature |  |
| `src/authority.rs:31` | `verify_signed_charter` | verify | verify_signed_charter |  |
| `src/authority.rs:36` | `verify_signed_charter` | verify | verify_signature |  |
| `src/authority.rs:44` | `verify_signed_case` | verify | verify_signed_case |  |
| `src/authority.rs:47` | `verify_signed_case` | verify | verify_signature |  |
| `src/authority.rs:55` | `verify_signed_fee_schedule` | verify | verify_signed_fee_schedule |  |
| `src/authority.rs:60` | `verify_signed_fee_schedule` | verify | verify_signature |  |
| `src/authority.rs:68` | `verify_signed_penalty` | verify | verify_signed_penalty |  |
| `src/authority.rs:71` | `verify_signed_penalty` | verify | verify_signature |  |
| `src/bidding.rs:33` |  | schema | _SCHEMA: &str =,"chio.marketplace.bid-request.v1" | `chio.marketplace.ask-response.v1,chio.marketplace.bid-request.v1` |
| `src/bidding.rs:36` |  | schema | _SCHEMA: &str =,"chio.marketplace.ask-response.v1" | `chio.marketplace.accepted-bid.v1,chio.marketplace.ask-response.v1` |
| `src/bidding.rs:39` |  | schema | _SCHEMA: &str =,"chio.marketplace.accepted-bid.v1" | `chio.marketplace.accepted-bid.v1,chio.marketplace.reservation-receipt.v1` |
| `src/bidding.rs:42` |  | schema | _SCHEMA: &str =,"chio.marketplace.reservation-receipt.v1" | `chio.marketplace.reservation-receipt.v1` |
| `src/bidding.rs:277` | `from_signed` | verify | verify_signature |  |
| `src/bidding.rs:337` | `bid` | verify | verify_signature |  |
| `src/bidding.rs:346` | `bid` | verify | verify_signature |  |
| `src/bidding.rs:353` | `bid` | verify | verify_signature |  |
| `src/bidding.rs:450` | `bid` | sign | sign |  |
| `src/bidding.rs:465` | `bid` | sign | sign |  |
| `src/bidding.rs:483` | `accept` | verify | verify_signature |  |
| `src/bidding.rs:490` | `accept` | verify | verify_integrity_embedded_key |  |
| `src/bidding.rs:533` | `accept` | sign | sign |  |
| `src/bidding.rs:535` | `accept` | verify | verify_signature |  |
| `src/evaluation.rs:99` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_listing |  |
| `src/evaluation.rs:108` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_fee_schedule |  |
| `src/evaluation.rs:118` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_activation |  |
| `src/evaluation.rs:128` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_charter |  |
| `src/evaluation.rs:137` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_case |  |
| `src/evaluation.rs:146` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_penalty |  |
| `src/evaluation.rs:156` | `evaluate_open_market_penalty_with_trusted_signers` | verify | verify_signed_penalty |  |
| `src/finding_admission.rs:370` | `verify_finding_admission` | verify | verify_finding_admission |  |
| `src/finding_admission.rs:374` | `verify_finding_admission` | verify | verify_finding_admission_inner |  |
| `src/finding_admission.rs:381` | `verify_finding_admission_for_activation` | verify | verify_finding_admission_for_activation |  |
| `src/finding_admission.rs:385` | `verify_finding_admission_for_activation` | verify | verify_finding_admission_inner |  |
| `src/finding_admission.rs:399` | `verify_finding_admission_inner` | verify | verify_finding_admission_inner |  |
| `src/finding_admission.rs:404` | `verify_finding_admission_inner` | verify | verify_signed_admission |  |
| `src/finding_admission.rs:412` | `verify_finding_admission_inner` | verify | verify_signed_seller_authorization |  |
| `src/finding_admission.rs:462` | `verify_finding_admission_inner` | verify | verify_signed_market_terms |  |
| `src/finding_admission.rs:482` | `verify_finding_admission_inner` | verify | verify_signed_bond_backing |  |
| `src/finding_admission.rs:545` | `verify_finding_admission_inner` | verify | verify_trusted_fee_schedule |  |
| `src/finding_admission.rs:713` | `verify_admitted_finding` | verify | verify_admitted_finding |  |
| `src/finding_admission.rs:717` | `verify_admitted_finding` | verify | verify_finding |  |
| `src/finding_admission.rs:752` | `bid_with_finding_purchase` | verify | verify_admitted_finding |  |
| `src/finding_admission.rs:816` | `accept_finding_purchase` | verify | verify_admitted_finding |  |
| `src/finding_audit.rs:45` |  | schema | "chio.finding.audit-selection.weighted-draw.v1" | `chio.finding.audit-selection.weighted-draw.v1` |
| `src/finding_audit.rs:434` | `verify_audit_report` | verify | verify_audit_report |  |
| `src/finding_audit.rs:470` | `verify_audit_report` | verify | verify_signed_audit_epoch |  |
| `src/finding_audit.rs:476` | `verify_audit_report` | verify | verify_signed_audit_report |  |
| `src/finding_audit.rs:486` | `verify_audit_report` | verify | verify_signed_authority_status |  |
| `src/finding_audit.rs:515` | `verify_audit_report` | verify | verify_signed_authority_status |  |
| `src/finding_audit.rs:548` | `verify_audit_report` | verify | verify_signed_audit_round_authorization |  |
| `src/finding_audit.rs:587` | `verify_audit_report` | verify | verify_signed_authority_status |  |
| `src/finding_audit.rs:727` | `verify_audit_report` | verify | verify_signed_challenge |  |
| `src/finding_audit.rs:809` | `verify_audit_report` | verify | verify_signed_challenge_outcome |  |
| `src/finding_audit.rs:823` | `verify_audit_report` | verify | verify_signed_authority_status |  |
| `src/finding_audit.rs:902` | `verify_audit_report` | verify | verify_outcome_challenge_binding |  |
| `src/finding_pheromone.rs:29` |  | schema | "chio.finding.pheromone-indicator.v1" | `chio.finding.pheromone-indicator.v1` |
| `src/finding_pheromone.rs:36` |  | schema | "chio.finding.current-listing-assertion.v1" | `chio.finding.current-listing-assertion.v1` |
| `src/finding_pheromone.rs:196` | `admit_and_resolve_finding_pheromone_hint` | verify | verify_finding_admission |  |
| `src/finding_pheromone.rs:329` | `validate_finding_carrier` | hash-for-id | key_hash |  |
| `src/finding_pheromone.rs:357` | `validate_finding_carrier` | hash-for-id | key_hash |  |
| `src/finding_pheromone.rs:512` | `validate_convention` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/finding_pheromone.rs:513` | `validate_convention` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/finding_pheromone.rs:612` | `validate_current_listing` | verify | verify_signature |  |
| `src/finding_pheromone.rs:674` | `validate_current_listing` | key-encoding | ed25519,is_weak_ed25519 |  |
| `src/finding_pheromone.rs:681` | `validate_current_listing` | verify | verify_signature |  |
| `src/finding_pheromone.rs:707` | `validate_current_listing` | verify | verify_signature |  |
| `src/fiscal_adapter.rs:107` | `authorize_fiscal_open_market_fee_schedule` | verify | verify_trusted_fee_schedule |  |
| `src/fiscal_adapter.rs:115` | `authorize_fiscal_open_market_fee_schedule` | verify | verify_fiscal_fee_schedule_binding |  |
| `src/fiscal_adapter.rs:175` | `verify_fiscal_fee_schedule_binding` | verify | verify_fiscal_fee_schedule_binding |  |
| `src/fiscal_adapter.rs:182` | `verify_fiscal_fee_schedule_binding` | verify | verify_trusted_fee_schedule |  |
| `src/fiscal_adapter.rs:193` | `verify_trusted_fee_schedule` | verify | verify_trusted_fee_schedule |  |
| `src/fiscal_adapter.rs:197` | `verify_trusted_fee_schedule` | verify | verify_signed_fee_schedule |  |
| `src/fiscal_adapter.rs:230` | `self_test_fiscal_open_market_fee_gate` | verify | verify_fiscal_fee_schedule_binding |  |
| `src/fiscal_adapter.rs:250` | `self_test_fiscal_open_market_penalty_gate` | verify | verify_fiscal_fee_schedule_binding |  |
| `src/fiscal_adapter.rs:301` | `readiness_fee_schedule` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/fiscal_adapter.rs:303` | `readiness_fee_schedule` | sign | sign |  |
| `src/penalty.rs:17` |  | schema | _SCHEMA: &str =,"chio.registry.market-penalty.v1" | `chio.registry.market-penalty.v1` |
| `src/penalty.rs:164` | `validate` | verify | verify_signed_listing |  |
| `src/penalty.rs:165` | `validate` | verify | verify_signed_fee_schedule |  |
| `src/penalty.rs:166` | `validate` | verify | verify_signed_charter |  |
| `src/penalty.rs:167` | `validate` | verify | verify_signed_case |  |
| `src/penalty.rs:169` | `validate` | verify | verify_signed_activation |  |
| `src/purchase_verification.rs:28` |  | schema | "chio.finding.purchase-intent.v1" | `chio.finding.payment-operation.v1,chio.finding.purchase-intent.v1` |
| `src/purchase_verification.rs:31` |  | schema | "chio.finding.payment-operation.v1" | `chio.finding.payment-operation.v1` |
| `src/purchase_verification.rs:176` | `verify_purchase_context_pure` | verify | verify_purchase_context_pure |  |
| `src/purchase_verification.rs:185` | `verify_purchase_context_pure` | verify | verify_finding |  |
| `src/purchase_verification.rs:209` | `verify_purchase_context_pure` | verify | verify_signed_admission |  |
| `src/purchase_verification.rs:271` | `verify_purchase_context_pure` | verify | verify_signature |  |
| `src/purchase_verification.rs:276` | `verify_purchase_context_pure` | verify | verify_signature |  |
| `src/purchase_verification.rs:291` | `verify_purchase_context_pure` | verify | verify_signed_seller_authorization |  |
| `src/purchase_verification.rs:304` | `verify_purchase_context_pure` | verify | verify_signature |  |
| `src/purchase_verification.rs:318` | `verify_purchase_context_pure` | verify | verify_signature |  |
| `src/purchase_verification.rs:338` | `verify_purchase_context_pure` | verify | verify_signature |  |
| `src/purchase_verification.rs:404` | `verify_purchase_context_pure` | key-encoding | subject.to_hex |  |
| `src/recovery.rs:195` | `verify_finding_recovery_context` | verify | verify_finding_recovery_context |  |
| `src/recovery.rs:219` | `verify_finding_recovery_context` | verify | verify_integrity_embedded_key |  |
| `src/recovery.rs:251` | `verify_finding_recovery_context` | verify | verify_purchase_context_pure |  |
| `src/recovery.rs:270` | `verify_finding_recovery_context` | verify | verify_signed_purchase_record |  |
| `src/recovery.rs:291` | `verify_finding_recovery_context` | verify | verify_integrity_embedded_key |  |
| `src/recovery.rs:377` | `mint_verified_finding_recovery_grant` | sign | sign |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/bidding/tests.rs` | test | 6 | 4 | 0 | 41 | 0 | 1 | `chio.certify.check.v1` |
| `src/recovery.rs` | test (inline mod) | 0 | 1 | 8 | 0 | 0 | 0 |  |
| `src/tests.rs` | test | 16 | 3 | 15 | 0 | 0 | 1 | `chio.certify.check.v1` |
| `tests/bidding.rs` | test | 9 | 2 | 0 | 49 | 0 | 1 | `chio.certify.check.v1` |
| `tests/cognition_market_flow.rs` | test | 6 | 1 | 1 | 4 | 0 | 1 | `chio.certify.check.v1` |
| `tests/finding_admission.rs` | test | 23 | 42 | 1 | 0 | 1 | 7 | `chio.certify.check.v1`, `chio.fiscal.runtime.v1` |
| `tests/finding_admission/fee_schedule_lifecycle.rs` | test | 1 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/finding_admission/pheromone_carrier.rs` | test | 0 | 0 | 1 | 0 | 1 | 0 |  |
| `tests/finding_admission/pheromone_freshness.rs` | test | 2 | 0 | 1 | 0 | 2 | 0 |  |
| `tests/finding_admission/purchase_mint.rs` | test | 11 | 5 | 0 | 0 | 0 | 0 |  |
| `tests/finding_admission/review_round_regressions.rs` | test | 9 | 8 | 0 | 0 | 0 | 0 | `chio.marketplace.reservation-receipt.v1` |
| `tests/finding_audit.rs` | test | 92 | 50 | 12 | 0 | 0 | 2 | `chio.finding.audit-selection.stratified.v9` |
| `tests/purchase_verification.rs` | test | 16 | 15 | 1 | 0 | 1 | 2 | `chio.certify.check.v1`, `chio.finding.purchase-context.v9` |

Read by hand [R]:
- `src/bidding.rs:450-465` (`bid`: `CapabilityToken::sign` and `SignedAskResponse::sign` with `context.issuer_keypair`), `:533` (`accept`: `SignedAcceptedBid::sign`). RT lines 129-133 class these as DELETE (D1); section 6.
- `src/recovery.rs:377` `mint_verified_finding_recovery_grant` signs a `CapabilityToken`.
- `src/fiscal_adapter.rs:264-305` `readiness_fee_schedule` signs a fee schedule with `Keypair::from_seed(&[41; 32])` (`:301`); it is called from `pub fn self_test_fiscal_open_market_schedule_adapter` (`:210-211`) and `:224, 241`, outside `#[cfg(test)]`.
- `src/authority.rs:11-123` verifies listing, activation, charter, case, fee schedule and penalty under each artifact's own `signer_key`, then checks the signer against trusted lists (F3, F4).

### `crates/economy/chio-underwriting`

Counts: 10 production rows, 7 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:58` |  | schema | _SCHEMA: &str =,"chio.underwriting.policy-input.v1" | `UNDERWRITING_COMPLIANCE_EVIDENCE_SCHEMA,chio.underwriting.compliance-evidence.v1,chio.underwriting.decision-policy.v1,chio.underwriting.policy-input.v1,chio.underwriting.taxonomy.v1` |
| `src/lib.rs:59` |  | schema | _SCHEMA: &str = | `UNDERWRITING_COMPLIANCE_EVIDENCE_SCHEMA,chio.underwriting.compliance-evidence.v1,chio.underwriting.decision-policy.v1,chio.underwriting.taxonomy.v1` |
| `src/lib.rs:60` |  | schema | "chio.underwriting.compliance-evidence.v1" | `chio.underwriting.compliance-evidence.v1,chio.underwriting.decision-policy.default.v1,chio.underwriting.decision-policy.v1,chio.underwriting.taxonomy.v1` |
| `src/lib.rs:61` |  | schema | "chio.underwriting.taxonomy.v1" | `chio.underwriting.decision-policy.default.v1,chio.underwriting.decision-policy.v1,chio.underwriting.decision-report.v1,chio.underwriting.taxonomy.v1` |
| `src/lib.rs:62` |  | schema | _SCHEMA: &str =,"chio.underwriting.decision-policy.v1" | `chio.underwriting.decision-policy.default.v1,chio.underwriting.decision-policy.v1,chio.underwriting.decision-report.v1,chio.underwriting.simulation-report.v1` |
| `src/lib.rs:64` |  | schema | "chio.underwriting.decision-policy.default.v1" | `chio.underwriting.appeal.v1,chio.underwriting.decision-policy.default.v1,chio.underwriting.decision-report.v1,chio.underwriting.decision.v1,chio.underwriting.simulation-report.v1` |
| `src/lib.rs:65` |  | schema | _SCHEMA: &str =,"chio.underwriting.decision-report.v1" | `chio.underwriting.appeal.v1,chio.underwriting.decision-report.v1,chio.underwriting.decision.v1,chio.underwriting.simulation-report.v1` |
| `src/lib.rs:66` |  | schema | _SCHEMA: &str =,"chio.underwriting.simulation-report.v1" | `chio.underwriting.appeal.v1,chio.underwriting.decision.v1,chio.underwriting.simulation-report.v1` |
| `src/lib.rs:67` |  | schema | _SCHEMA: &str =,"chio.underwriting.decision.v1" | `chio.underwriting.appeal.v1,chio.underwriting.decision.v1` |
| `src/lib.rs:68` |  | schema | _SCHEMA: &str =,"chio.underwriting.appeal.v1" | `chio.underwriting.appeal.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/decision.rs` | test (inline mod) | 2 | 2 | 1 | 1 | 0 | 1 | `chio.runtime-attestation.azure-maa.jwt.v1` |

Read by hand [R]: schema constants only (`src/lib.rs:58-68`); signers of `chio.underwriting.decision.v1` and `.policy-input.v1` are in `chio-control-plane` (RT lines 227-228).

### `crates/economy/chio-credit`

Counts: 276 production rows, 377 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/clearing/abort.rs:417` | `prepare_clearing_zero_dispatch_proof` | verify | verify_dispatch_statuses | `CLEARING_ZERO_DISPATCH_PROOF_SCHEMA` |
| `src/clearing/abort.rs:447` | `sign_clearing_zero_dispatch_proof` | sign | sign_clearing_zero_dispatch_proof |  |
| `src/clearing/abort.rs:465` | `sign_clearing_zero_dispatch_proof` | sign | sign |  |
| `src/clearing/abort.rs:468` | `verify_clearing_zero_dispatch_proof` | verify | verify_clearing_zero_dispatch_proof |  |
| `src/clearing/abort.rs:482` | `verify_clearing_zero_dispatch_proof` | verify | verify_dispatch_statuses |  |
| `src/clearing/abort.rs:500` | `verify_clearing_zero_dispatch_proof` | verify | verify_integrity_embedded_key |  |
| `src/clearing/abort.rs:538` | `prepare_clearing_round_abort` | verify | verify_abort_burn |  |
| `src/clearing/abort.rs:569` | `sign_clearing_round_abort` | sign | sign_clearing_round_abort |  |
| `src/clearing/abort.rs:583` | `sign_clearing_round_abort` | sign | sign |  |
| `src/clearing/abort.rs:586` | `verify_clearing_round_abort` | verify | verify_clearing_round_abort |  |
| `src/clearing/abort.rs:608` | `verify_clearing_round_abort` | verify | verify_abort_burn |  |
| `src/clearing/abort.rs:626` | `verify_clearing_round_abort` | verify | verify_integrity_embedded_key |  |
| `src/clearing/abort.rs:642` | `verify_clearing_round_finalization_burn` | verify | verify_clearing_round_finalization_burn |  |
| `src/clearing/abort.rs:693` | `zero_dispatch_context` | verify | verify_signed_netting_round |  |
| `src/clearing/abort.rs:726` | `verify_dispatch_statuses` | verify | verify_dispatch_statuses |  |
| `src/clearing/abort.rs:771` | `verify_abort_burn` | verify | verify_abort_burn |  |
| `src/clearing/abort.rs:804` | `verify_abort_burn` | verify | verify_integrity_embedded_key |  |
| `src/clearing/abort.rs:808` | `verify_abort_burn` | verify | verify_clearing_round_finalization_burn |  |
| `src/clearing/engine.rs:113` | `verify_netting_round` | verify | verify_netting_round |  |
| `src/clearing/engine.rs:125` | `sign_netting_round` | sign | sign_netting_round |  |
| `src/clearing/engine.rs:132` | `sign_netting_round` | verify | verify_netting_round |  |
| `src/clearing/engine.rs:140` | `sign_netting_round` | sign | sign |  |
| `src/clearing/engine.rs:145` | `sign_netting_round` | sign | sign |  |
| `src/clearing/engine.rs:151` | `sign_netting_round` | sign | sign |  |
| `src/clearing/engine.rs:157` | `sign_netting_round` | sign | sign |  |
| `src/clearing/engine.rs:159` | `sign_netting_round` | sign | sign |  |
| `src/clearing/engine.rs:166` | `verify_signed_netting_round` | verify | verify_signed_netting_round |  |
| `src/clearing/engine.rs:191` | `verify_signed_netting_round` | verify | verify_netting_round |  |
| `src/clearing/engine.rs:202` | `verified_body` | verify | verify_integrity_embedded_key |  |
| `src/clearing/engine.rs:261` | `validate_participant_snapshot` | verify | verify_integrity_embedded_key |  |
| `src/clearing/engine.rs:343` | `validate_participant_acknowledgements` | verify | verify_integrity_embedded_key |  |
| `src/clearing/engine.rs:365` | `validate_input_manifest` | verify | verify_integrity_embedded_key |  |
| `src/clearing/finalization.rs:240` | `verify_clearing_participant_acceptances` | verify | verify_clearing_participant_acceptances |  |
| `src/clearing/finalization.rs:253` | `verify_clearing_participant_acceptances` | verify | verify_signed_netting_round |  |
| `src/clearing/finalization.rs:314` | `verify_clearing_participant_acceptances` | verify | verify_integrity_embedded_key |  |
| `src/clearing/finalization.rs:400` | `sign_clearing_round_finalization` | sign | sign_clearing_round_finalization |  |
| `src/clearing/finalization.rs:414` | `sign_clearing_round_finalization` | sign | sign |  |
| `src/clearing/finalization.rs:417` | `verify_clearing_round_finalization` | verify | verify_clearing_round_finalization |  |
| `src/clearing/finalization.rs:424` | `verify_clearing_round_finalization` | verify | verify_clearing_round_finalization_envelope |  |
| `src/clearing/finalization.rs:426` | `verify_clearing_round_finalization` | verify | verify_clearing_round_finalization_frost |  |
| `src/clearing/finalization.rs:434` |  | verify | verify_historical_clearing_round_finalization |  |
| `src/clearing/finalization.rs:441` | `verify_historical_clearing_round_finalization` | verify | verify_clearing_round_finalization_envelope |  |
| `src/clearing/finalization.rs:447` | `verify_historical_clearing_round_finalization` | verify | verify_action_preimage |  |
| `src/clearing/finalization.rs:465` | `verify_clearing_round_finalization_envelope` | verify | verify_clearing_round_finalization_envelope |  |
| `src/clearing/finalization.rs:502` | `verify_clearing_round_finalization_envelope` | verify | verify_integrity_embedded_key |  |
| `src/clearing/finalization.rs:509` | `verify_clearing_round_finalization_frost` | verify | verify_clearing_round_finalization_frost |  |
| `src/clearing/finalization.rs:521` | `verify_clearing_round_finalization_frost` | verify | verify_action_preimage |  |
| `src/clearing/lifecycle.rs:31` |  | schema | _SCHEMA: &str =,"chio.clearing.round-lifecycle.v1" | `chio.clearing.round-lifecycle.v1,chio.clearing.round-transition-proof.v1` |
| `src/clearing/lifecycle.rs:32` |  | schema | _SCHEMA: &str =,"chio.clearing.round-transition-proof.v1" | `chio.clearing.round-transition-proof.v1` |
| `src/clearing/lifecycle.rs:1291` | `verify_transition` | verify | verify_transition |  |
| `src/clearing/lifecycle.rs:1301` | `verify_batch` | verify | verify_batch |  |
| `src/clearing/lifecycle.rs:1319` | `verify_batch` | verify | verify |  |
| `src/clearing/lifecycle.rs:1329` | `verify_batch` | verify | verify_projection |  |
| `src/clearing/lifecycle.rs:1595` | `verify_projection` | verify | verify_projection |  |
| `src/clearing/lifecycle.rs:1676` | `verify_projection` | verify | verify_dispatch_projection |  |
| `src/clearing/lifecycle.rs:1684` | `verify_projection` | verify | verify_reconciliation_projection |  |
| `src/clearing/lifecycle/dispatch.rs:16` | `compose_clearing_dispatch_transition` | verify | verify_dispatch_slot_binding |  |
| `src/clearing/lifecycle/dispatch.rs:86` |  | verify | verify_dispatch_slot_binding |  |
| `src/clearing/lifecycle/dispatch.rs:159` |  | verify | verify_dispatch_projection |  |
| `src/clearing/lifecycle/reconciliation.rs:8` |  | schema | _SCHEMA: &str = | `CLEARING_SETTLEMENT_RECONCILIATION_SCHEMA,chio.clearing.settlement-reconciliation.v1` |
| `src/clearing/lifecycle/reconciliation.rs:9` |  | schema | "chio.clearing.settlement-reconciliation.v1" | `chio.clearing.settlement-reconciliation.v1` |
| `src/clearing/lifecycle/reconciliation.rs:140` | `verify_outcome` | verify | verify_outcome |  |
| `src/clearing/lifecycle/reconciliation.rs:157` | `compose_clearing_reconciliation_transition` | verify | verify_reconciliation |  |
| `src/clearing/lifecycle/reconciliation.rs:217` |  | verify | verify_reconciliation |  |
| `src/clearing/lifecycle/reconciliation.rs:232` | `verify_reconciliation` | verify | verify_integrity_embedded_key |  |
| `src/clearing/lifecycle/reconciliation.rs:244` | `verify_reconciliation` | verify | verify_integrity_embedded_key |  |
| `src/clearing/lifecycle/reconciliation.rs:300` | `verify_reconciliation` | verify | verify_outcome |  |
| `src/clearing/lifecycle/reconciliation.rs:376` |  | verify | verify_reconciliation_projection |  |
| `src/clearing/lifecycle/replay.rs:12` |  | schema | "chio.clearing.lifecycle-replay.v1" | `chio.clearing.lifecycle-replay.v1` |
| `src/clearing/lifecycle/replay.rs:13` |  | schema | "chio.clearing.lifecycle-replay.v1" | `chio.clearing.lifecycle-replay.v1` |
| `src/clearing/lifecycle/replay.rs:388` | `verify_clearing_lifecycle_replay` | verify | verify_clearing_lifecycle_replay |  |
| `src/clearing/lifecycle/replay.rs:396` | `verify_clearing_lifecycle_replay` | verify | verify_clearing_lifecycle_replay_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:407` | `verify_clearing_lifecycle_replay_with_outcome` | verify | verify_clearing_lifecycle_replay_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:427` | `verify_clearing_lifecycle_replay_with_outcome` | verify | verify_replay_authority |  |
| `src/clearing/lifecycle/replay.rs:435` | `verify_clearing_lifecycle_replay_with_outcome` | verify | verify_projection |  |
| `src/clearing/lifecycle/replay.rs:445` | `verify_clearing_lifecycle_replay_authority` | verify | verify_clearing_lifecycle_replay_authority |  |
| `src/clearing/lifecycle/replay.rs:452` | `verify_clearing_lifecycle_replay_authority` | verify | verify_clearing_lifecycle_replay_authority_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:462` | `verify_clearing_lifecycle_replay_authority_with_outcome` | verify | verify_clearing_lifecycle_replay_authority_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:471` | `verify_clearing_lifecycle_replay_authority_with_outcome` | verify | verify_clearing_lifecycle_replay_authority_verification_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:484` | `verify_clearing_lifecycle_replay_authority_verification_with_outcome` | verify | verify_clearing_lifecycle_replay_authority_verification_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:492` | `verify_clearing_lifecycle_replay_authority_verification_with_outcome` | verify | verify_replay_authority |  |
| `src/clearing/lifecycle/replay.rs:502` | `verify_replay_authority` | verify | verify_replay_authority |  |
| `src/clearing/lifecycle/replay.rs:525` | `verify_replay_authority` | verify | verify_proposal |  |
| `src/clearing/lifecycle/replay.rs:530` | `verify_replay_authority` | verify | verify_acceptances_replay |  |
| `src/clearing/lifecycle/replay.rs:531` | `verify_replay_authority` | verify | verify_begin_finalization |  |
| `src/clearing/lifecycle/replay.rs:534` | `verify_replay_authority` | verify | verify_finalization_replay |  |
| `src/clearing/lifecycle/replay.rs:543` | `verify_replay_authority` | verify | verify_dispatch_replay |  |
| `src/clearing/lifecycle/replay.rs:547` | `verify_replay_authority` | verify | verify_reconciliation_replay |  |
| `src/clearing/lifecycle/replay.rs:557` | `verify_replay_authority` | verify | verify_satisfaction_replay |  |
| `src/clearing/lifecycle/replay.rs:561` | `verify_replay_authority` | verify | verify_zero_intent_reconciliation_replay |  |
| `src/clearing/lifecycle/replay.rs:570` | `verify_replay_authority` | verify | verify_abort_replay |  |
| `src/clearing/lifecycle/replay.rs:581` | `verify_replay_authority` | verify | verify_abort_replay |  |
| `src/clearing/lifecycle/replay.rs:638` | `verify_transition` | verify | verify_transition |  |
| `src/clearing/lifecycle/replay.rs:648` | `verify_batch` | verify | verify_batch |  |
| `src/clearing/lifecycle/replay.rs:653` | `verify_batch` | verify | verify_clearing_lifecycle_replay_with_outcome |  |
| `src/clearing/lifecycle/replay.rs:667` | `verify_proposal` | verify | verify_proposal |  |
| `src/clearing/lifecycle/replay.rs:674` | `verify_proposal` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/replay.rs:698` | `verify_dispatch_replay` | verify | verify_dispatch_replay |  |
| `src/clearing/lifecycle/replay.rs:709` | `verify_dispatch_replay` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/replay.rs:719` | `verify_dispatch_replay` | verify | verify_dispatch_slot_binding |  |
| `src/clearing/lifecycle/replay.rs:757` | `verify_reconciliation_replay` | verify | verify_reconciliation_replay |  |
| `src/clearing/lifecycle/replay.rs:768` | `verify_reconciliation_replay` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/replay.rs:779` | `verify_reconciliation_replay` | verify | verify_reconciliation |  |
| `src/clearing/lifecycle/replay.rs:823` | `verify_satisfaction_replay` | verify | verify_satisfaction_replay |  |
| `src/clearing/lifecycle/replay.rs:833` | `verify_satisfaction_replay` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/replay.rs:847` | `verify_satisfaction_replay` | verify | verify_integrity_embedded_key |  |
| `src/clearing/lifecycle/replay.rs:874` | `verify_zero_intent_reconciliation_replay` | verify | verify_zero_intent_reconciliation_replay |  |
| `src/clearing/lifecycle/replay.rs:884` | `verify_zero_intent_reconciliation_replay` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/replay.rs:910` | `verify_zero_intent_reconciliation_replay` | verify | verify_integrity_embedded_key |  |
| `src/clearing/lifecycle/replay.rs:968` | `verify_acceptances_replay` | verify | verify_acceptances_replay |  |
| `src/clearing/lifecycle/replay.rs:974` | `verify_acceptances_replay` | verify | verify_clearing_participant_acceptances |  |
| `src/clearing/lifecycle/replay.rs:986` | `verify_begin_finalization` | verify | verify_begin_finalization |  |
| `src/clearing/lifecycle/replay.rs:1028` | `verify_finalization_replay` | verify | verify_finalization_replay |  |
| `src/clearing/lifecycle/replay.rs:1037` | `verify_finalization_replay` | verify | verify_acceptances_replay |  |
| `src/clearing/lifecycle/replay.rs:1038` | `verify_finalization_replay` | verify | verify_begin_finalization_lineage |  |
| `src/clearing/lifecycle/replay.rs:1045` | `verify_finalization_replay` | verify | verify_historical_completed_authorization |  |
| `src/clearing/lifecycle/replay.rs:1056` | `verify_finalization_replay` | verify | verify_historical_clearing_round_finalization |  |
| `src/clearing/lifecycle/replay.rs:1075` | `verify_begin_finalization_lineage` | verify | verify_begin_finalization_lineage |  |
| `src/clearing/lifecycle/replay.rs:1113` | `verify_abort_replay` | verify | verify_abort_replay |  |
| `src/clearing/lifecycle/replay.rs:1123` | `verify_abort_replay` | verify | verify_clearing_zero_dispatch_proof |  |
| `src/clearing/lifecycle/replay.rs:1134` | `verify_abort_replay` | verify | verify_burned_frost_authorization_slot |  |
| `src/clearing/lifecycle/replay.rs:1141` | `verify_abort_replay` | verify | verify_clearing_round_abort |  |
| `src/clearing/lifecycle/replay.rs:1152` | `verify_abort_replay` | verify | verify_clearing_round_abort |  |
| `src/clearing/lifecycle/satisfaction.rs:3` |  | schema | _SCHEMA: &str =,"chio.clearing.round-satisfaction.v1" | `chio.clearing.round-satisfaction.v1` |
| `src/clearing/lifecycle/satisfaction.rs:153` | `prepare_clearing_round_satisfaction` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/satisfaction.rs:221` | `compose_clearing_satisfaction_transition` | verify | verify_integrity_embedded_key |  |
| `src/clearing/lifecycle/zero_intent.rs:3` |  | schema | _SCHEMA: &str = | `CLEARING_ZERO_INTENT_RECONCILIATION_SCHEMA,chio.clearing.zero-intent-reconciliation.v1` |
| `src/clearing/lifecycle/zero_intent.rs:4` |  | schema | "chio.clearing.zero-intent-reconciliation.v1" | `chio.clearing.zero-intent-reconciliation.v1` |
| `src/clearing/lifecycle/zero_intent.rs:191` | `prepare_clearing_zero_intent_reconciliation` | verify | verify_signed_netting_round |  |
| `src/clearing/lifecycle/zero_intent.rs:271` | `compose_clearing_zero_intent_reconciliation_transition` | verify | verify_integrity_embedded_key |  |
| `src/clearing/mod.rs:23` |  | schema | _SCHEMA: &str =,"chio.clearing.participant-snapshot.v1" | `CLEARING_PARTICIPANT_SNAPSHOT_ACKNOWLEDGEMENT_SCHEMA,chio.clearing.input-manifest.v1,chio.clearing.netting-round-core.v1,chio.clearing.participant-snapshot-acknowledgement.v1,chio.clearing.participant-snapshot.v1` |
| `src/clearing/mod.rs:24` |  | schema | _SCHEMA: &str = | `CLEARING_PARTICIPANT_SNAPSHOT_ACKNOWLEDGEMENT_SCHEMA,chio.clearing.input-manifest.v1,chio.clearing.netting-round-core.v1,chio.clearing.participant-snapshot-acknowledgement.v1,chio.clearing.participant-statement.v1` |
| `src/clearing/mod.rs:25` |  | schema | "chio.clearing.participant-snapshot-acknowledgement.v1" | `chio.clearing.input-manifest.v1,chio.clearing.netting-round-core.v1,chio.clearing.participant-snapshot-acknowledgement.v1,chio.clearing.participant-statement.v1,chio.clearing.settlement-intent.v1` |
| `src/clearing/mod.rs:26` |  | schema | _SCHEMA: &str =,"chio.clearing.input-manifest.v1" | `chio.clearing.atom-transformation.v1,chio.clearing.input-manifest.v1,chio.clearing.netting-round-core.v1,chio.clearing.participant-statement.v1,chio.clearing.settlement-intent.v1` |
| `src/clearing/mod.rs:27` |  | schema | _SCHEMA: &str =,"chio.clearing.netting-round-core.v1" | `chio.clearing.atom-transformation.v1,chio.clearing.netting-round-core.v1,chio.clearing.output-manifest.v1,chio.clearing.participant-statement.v1,chio.clearing.settlement-intent.v1` |
| `src/clearing/mod.rs:28` |  | schema | _SCHEMA: &str =,"chio.clearing.participant-statement.v1" | `chio.clearing.atom-transformation.v1,chio.clearing.output-manifest.v1,chio.clearing.participant-acceptance.v1,chio.clearing.participant-statement.v1,chio.clearing.settlement-intent.v1` |
| `src/clearing/mod.rs:29` |  | schema | _SCHEMA: &str =,"chio.clearing.settlement-intent.v1" | `chio.clearing.atom-transformation.v1,chio.clearing.output-manifest.v1,chio.clearing.participant-acceptance.v1,chio.clearing.round-finalization.v1,chio.clearing.settlement-intent.v1` |
| `src/clearing/mod.rs:30` |  | schema | _SCHEMA: &str =,"chio.clearing.atom-transformation.v1" | `chio.clearing.atom-transformation.v1,chio.clearing.output-manifest.v1,chio.clearing.participant-acceptance.v1,chio.clearing.round-finalization.v1,chio.clearing.zero-dispatch-proof.v1` |
| `src/clearing/mod.rs:31` |  | schema | _SCHEMA: &str =,"chio.clearing.output-manifest.v1" | `chio.clearing.output-manifest.v1,chio.clearing.participant-acceptance.v1,chio.clearing.round-abort.v1,chio.clearing.round-finalization.v1,chio.clearing.zero-dispatch-proof.v1` |
| `src/clearing/mod.rs:32` |  | schema | _SCHEMA: &str =,"chio.clearing.participant-acceptance.v1" | `chio.clearing.participant-acceptance.v1,chio.clearing.round-abort.v1,chio.clearing.round-finalization.v1,chio.clearing.zero-dispatch-proof.v1` |
| `src/clearing/mod.rs:33` |  | schema | _SCHEMA: &str =,"chio.clearing.round-finalization.v1" | `chio.clearing.round-abort.v1,chio.clearing.round-finalization.v1,chio.clearing.zero-dispatch-proof.v1` |
| `src/clearing/mod.rs:34` |  | schema | _SCHEMA: &str =,"chio.clearing.zero-dispatch-proof.v1" | `chio.clearing.round-abort.v1,chio.clearing.zero-dispatch-proof.v1` |
| `src/clearing/mod.rs:35` |  | schema | _SCHEMA: &str =,"chio.clearing.round-abort.v1" | `chio.clearing.round-abort.v1` |
| `src/clearing/mod.rs:81` | `sign` | sign | sign_wrapped |  |
| `src/clearing/mod.rs:92` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key |  |
| `src/clearing/mod.rs:93` | `verify_integrity_embedded_key` | verify | verify_wrapped |  |
| `src/credit/capital_and_execution/bonded_execution.rs:39` | `default` | schema | "chio.credit.bonded-execution-control-policy.default.v1" | `chio.credit.bonded-execution-control-policy.default.v1` |
| `src/credit/capital_execution_authority.rs:36` | `signed` | key-encoding | public_key().to_hex | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA` |
| `src/credit/capital_execution_authority.rs:44` | `signed` | sign | sign |  |
| `src/credit/capital_execution_authority.rs:90` | `verify_step` | verify | verify_step |  |
| `src/credit/capital_execution_authority.rs:109` | `verify_step` | verify | verify_signature |  |
| `src/credit/capital_execution_authority.rs:114` | `verify_step` | key-encoding | _key.to_hex |  |
| `src/credit/capital_execution_authority.rs:128` | `verify_chain` | verify | verify_chain |  |
| `src/credit/capital_execution_authority.rs:134` | `verify_chain` | verify | verify_step |  |
| `src/factor/authorization.rs:186` | `sign` | sign | sign |  |
| `src/factor/authorization.rs:301` | `verify_assignment_bind_authorization` | verify | verify_assignment_bind_authorization |  |
| `src/factor/authorization.rs:326` | `verify_assignment_bind_authorization` | verify | verify_signature |  |
| `src/factor/authorization.rs:701` | `sign` | sign | sign_wrapped | `FACTOR_ASSIGNMENT_AGREEMENT_SCHEMA` |
| `src/factor/authorization.rs:713` | `verify` | verify | verify_wrapped | `FACTOR_ASSIGNMENT_AGREEMENT_SCHEMA` |
| `src/factor/authorization.rs:925` | `verify_assignment_agreement` | verify | verify_assignment_agreement |  |
| `src/factor/authorization.rs:949` | `verify_assignment_agreement` | verify | verify |  |
| `src/factor/claim.rs:189` | `credit_facility_bind_trust` | verify | verify_credit_facility_bind |  |
| `src/factor/claim.rs:372` | `verify_receivable_claim` | verify | verify_receivable_iou |  |
| `src/factor/mod.rs:17` |  | schema | _SCHEMA: &str =,"chio.factor.receivable-claim.v1" | `FACTOR_ASSIGNMENT_ACKNOWLEDGEMENT_SCHEMA,FACTOR_ASSIGNMENT_AGREEMENT_SCHEMA,chio.factor.assignment-agreement.v1,chio.factor.assignment-offer.v1,chio.factor.discount-quote.v1,chio.factor.receivable-claim.v1` |
| `src/factor/mod.rs:19` |  | schema | _SCHEMA: &str =,"chio.factor.discount-quote.v1" | `CHIO_FACTOR_ASSIGNMENT_ACKNOWLEDGEMENT_V1_SCHEMA,CHIO_FACTOR_ASSIGNMENT_NOT_APPLIED_V1_SCHEMA,FACTOR_ASSIGNMENT_ACKNOWLEDGEMENT_SCHEMA,FACTOR_ASSIGNMENT_AGREEMENT_SCHEMA,FACTOR_ASSIGNMENT_NOT_APPLIED_SCHEMA,chio.factor.assignment-agreement.v1,chio.factor.discount-quote.v1` |
| `src/factor/result.rs:417` | `sign` | sign | sign |  |
| `src/factor/result.rs:869` | `sign` | sign | sign |  |
| `src/factor/result.rs:1005` | `verify_assignment_acknowledgement` | verify | verify_assignment_acknowledgement |  |
| `src/factor/result.rs:1030` | `verify_assignment_acknowledgement` | verify | verify_result_authority |  |
| `src/factor/result.rs:1150` | `verify_assignment_acknowledgement` | key-encoding | signature.to_hex |  |
| `src/factor/result.rs:1156` | `verify_assignment_not_applied` | verify | verify_assignment_not_applied |  |
| `src/factor/result.rs:1185` | `verify_assignment_not_applied` | verify | verify_result_authority |  |
| `src/factor/result.rs:1286` | `verify_assignment_not_applied` | key-encoding | signature.to_hex |  |
| `src/factor/result.rs:1381` | `verify_result_authority` | verify | verify_signature |  |
| `src/financial_credentials.rs:36` |  | schema | "chio.fincred.exposure-receipt-member.v1" | `chio.fincred.exposure-decision-member.v1,chio.fincred.exposure-receipt-member.v1` |
| `src/financial_credentials.rs:37` |  | schema | "chio.fincred.exposure-decision-member.v1" | `chio.fincred.exposure-decision-member.v1` |
| `src/financial_credentials.rs:168` | `qualify_financial_source_checkpoint` | verify | verify_signature |  |
| `src/financial_credentials.rs:293` | `prepare_credit_scorecard_financial_source` | verify | verify_signature | `CREDIT_SCORECARD_SCHEMA` |
| `src/financial_credentials.rs:338` | `verify_credit_scorecard_financial_credential_input` | verify | verify_credit_scorecard_financial_credential_input |  |
| `src/financial_credentials.rs:349` | `verify_credit_scorecard_financial_credential_input` | verify | verify_issuance_input |  |
| `src/financial_credentials.rs:356` | `prepare_exposure_history_financial_source` | verify | verify_signature | `EXPOSURE_LEDGER_SCHEMA` |
| `src/financial_credentials.rs:398` | `verify_exposure_history_financial_credential_input` | verify | verify_exposure_history_financial_credential_input |  |
| `src/financial_credentials.rs:408` | `verify_exposure_history_financial_credential_input` | verify | verify_issuance_input |  |
| `src/financial_credentials.rs:446` | `verify_premium_history_financial_credential_input` | verify | verify_premium_history_financial_credential_input |  |
| `src/financial_credentials.rs:456` | `verify_premium_history_financial_credential_input` | verify | verify_issuance_input |  |
| `src/financial_credentials.rs:495` | `verify_loss_history_financial_credential_input` | verify | verify_loss_history_financial_credential_input |  |
| `src/financial_credentials.rs:507` | `verify_loss_history_financial_credential_input` | verify | verify_issuance_input |  |
| `src/financial_credentials.rs:547` | `sign_exposure_receipt_financial_source_member` | sign | sign_exposure_receipt_financial_source_member |  |
| `src/financial_credentials.rs:553` | `sign_exposure_receipt_financial_source_member` | sign | sign_financial_source_member |  |
| `src/financial_credentials.rs:566` | `sign_exposure_decision_financial_source_member` | sign | sign_exposure_decision_financial_source_member |  |
| `src/financial_credentials.rs:572` | `sign_exposure_decision_financial_source_member` | sign | sign_financial_source_member |  |
| `src/financial_credentials.rs:606` | `sign_financial_source_member` | sign | sign | `FINANCIAL_SOURCE_MEMBER_SCHEMA_V1` |
| `src/financial_credentials.rs:623` | `inspect_financial_source_member` | verify | verify_signature | `FINANCIAL_SOURCE_MEMBER_SCHEMA_V1` |
| `src/financial_credentials.rs:759` | `validate_scorecard_exposure_binding` | verify | verify_signature | `EXPOSURE_LEDGER_SCHEMA` |
| `src/financial_credentials.rs:838` | `source_subject_did` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/financial_credentials.rs:840` | `source_subject_did` | key-load | from_public_key |  |
| `src/financial_credentials/disclosure.rs:45` | `validate_financial_source_disclosure` | verify | verify_signature |  |
| `src/financial_credentials/disclosure.rs:72` | `validate_financial_source_disclosure` | verify | verify_signature |  |
| `src/financial_credentials/projection.rs:197` | `ordered_underwriting_decisions` | verify | verify_signature | `UNDERWRITING_DECISION_ARTIFACT_SCHEMA` |
| `src/financial_credentials/projection.rs:232` | `ordered_loss_events` | verify | verify_signature | `CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA,CREDIT_LOSS_LIFECYCLE_REPORT_SCHEMA` |
| `src/financial_credentials/verification.rs:3` |  | verify | verify_issuance_input |  |
| `src/financial_credentials/verification.rs:11` | `verify_issuance_input` | verify | verify_source_completeness_attestation |  |
| `src/financial_credentials/verification.rs:25` |  | verify | verify_source_completeness_attestation |  |
| `src/financial_credentials/verification.rs:57` | `verify_source_completeness_attestation` | verify | verify_signature |  |
| `src/financial_credentials/verification.rs:129` | `verify_source_completeness_attestation` | verify | verify_committed_leaf_proof |  |
| `src/financial_credentials/verification.rs:180` | `verify_source_completeness_attestation` | verify | verify_completeness_boundary |  |
| `src/financial_credentials/verification.rs:189` | `verify_source_completeness_attestation` | verify | verify_completeness_boundary |  |
| `src/financial_credentials/verification.rs:252` | `verify_committed_leaf_proof` | verify | verify_committed_leaf_proof |  |
| `src/financial_credentials/verification.rs:288` | `verify_committed_leaf_proof` | verify | verify |  |
| `src/financial_credentials/verification.rs:294` |  | verify | verify_completeness_boundary |  |
| `src/financial_credentials/verification.rs:317` | `verify_completeness_boundary` | verify | verify_committed_leaf_proof |  |
| `src/hook.rs:23` |  | schema | _SCHEMA: &str =,"chio.credit.iou-envelope.v1" | `chio.credit.iou-envelope.v1` |
| `src/hook.rs:111` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `chio.credit.iou-envelope.v1` |
| `src/hook.rs:112` | `verify_integrity_embedded_key` | verify | verify_wrapped | `chio.credit.iou-envelope.v1` |
| `src/lib.rs:79` |  | schema | _SCHEMA: &str =,"chio.credit.exposure-ledger.v1" | `chio.credit.exposure-ledger.v1,chio.credit.facility-list.v1,chio.credit.facility-report.v1,chio.credit.facility.v1,chio.credit.scorecard.v1` |
| `src/lib.rs:80` |  | schema | _SCHEMA: &str =,"chio.credit.scorecard.v1" | `chio.credit.bond-report.v1,chio.credit.facility-list.v1,chio.credit.facility-report.v1,chio.credit.facility.v1,chio.credit.scorecard.v1` |
| `src/lib.rs:81` |  | schema | _SCHEMA: &str =,"chio.credit.facility-report.v1" | `chio.credit.bond-report.v1,chio.credit.bond.v1,chio.credit.facility-list.v1,chio.credit.facility-report.v1,chio.credit.facility.v1` |
| `src/lib.rs:82` |  | schema | _SCHEMA: &str =,"chio.credit.facility.v1" | `chio.credit.bond-list.v1,chio.credit.bond-report.v1,chio.credit.bond.v1,chio.credit.facility-list.v1,chio.credit.facility.v1` |
| `src/lib.rs:83` |  | schema | _SCHEMA: &str =,"chio.credit.facility-list.v1" | `chio.credit.bond-list.v1,chio.credit.bond-report.v1,chio.credit.bond.v1,chio.credit.facility-list.v1,chio.credit.loss-lifecycle-report.v1` |
| `src/lib.rs:84` |  | schema | _SCHEMA: &str =,"chio.credit.bond-report.v1" | `chio.credit.bond-list.v1,chio.credit.bond-report.v1,chio.credit.bond.v1,chio.credit.loss-lifecycle-report.v1,chio.credit.loss-lifecycle.v1` |
| `src/lib.rs:85` |  | schema | _SCHEMA: &str =,"chio.credit.bond.v1" | `chio.credit.bond-list.v1,chio.credit.bond.v1,chio.credit.loss-lifecycle-list.v1,chio.credit.loss-lifecycle-report.v1,chio.credit.loss-lifecycle.v1` |
| `src/lib.rs:86` |  | schema | _SCHEMA: &str =,"chio.credit.bond-list.v1" | `chio.credit.backtest-report.v1,chio.credit.bond-list.v1,chio.credit.loss-lifecycle-list.v1,chio.credit.loss-lifecycle-report.v1,chio.credit.loss-lifecycle.v1` |
| `src/lib.rs:87` |  | schema | _SCHEMA: &str =,"chio.credit.loss-lifecycle-report.v1" | `chio.credit.backtest-report.v1,chio.credit.loss-lifecycle-list.v1,chio.credit.loss-lifecycle-report.v1,chio.credit.loss-lifecycle.v1,chio.credit.provider-risk-package.v1` |
| `src/lib.rs:88` |  | schema | _SCHEMA: &str =,"chio.credit.loss-lifecycle.v1" | `chio.credit.backtest-report.v1,chio.credit.capital-book.v1,chio.credit.loss-lifecycle-list.v1,chio.credit.loss-lifecycle.v1,chio.credit.provider-risk-package.v1` |
| `src/lib.rs:89` |  | schema | _SCHEMA: &str =,"chio.credit.loss-lifecycle-list.v1" | `CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,chio.credit.backtest-report.v1,chio.credit.capital-book.v1,chio.credit.loss-lifecycle-list.v1,chio.credit.provider-risk-package.v1` |
| `src/lib.rs:90` |  | schema | _SCHEMA: &str =,"chio.credit.backtest-report.v1" | `CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,chio.credit.backtest-report.v1,chio.credit.capital-book.v1,chio.credit.capital-instruction.v1,chio.credit.provider-risk-package.v1` |
| `src/lib.rs:91` |  | schema | _SCHEMA: &str =,"chio.credit.provider-risk-package.v1" | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,chio.credit.capital-book.v1,chio.credit.capital-instruction.v1,chio.credit.provider-risk-package.v1` |
| `src/lib.rs:92` |  | schema | _SCHEMA: &str =,"chio.credit.capital-book.v1" | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,chio.credit.capital-authority-step-proof.v1,chio.credit.capital-book.v1,chio.credit.capital-instruction.v1` |
| `src/lib.rs:93` |  | schema | _SCHEMA: &str = | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,CAPITAL_EXECUTION_INSTRUCTION_ARTIFACT_SCHEMA,chio.credit.capital-allocation.v1,chio.credit.capital-authority-step-proof.v1,chio.credit.capital-instruction.v1` |
| `src/lib.rs:94` |  | schema | "chio.credit.capital-instruction.v1" | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,CREDIT_BONDED_EXECUTION_SIMULATION_REPORT_SCHEMA,chio.credit.capital-allocation.v1,chio.credit.capital-authority-step-proof.v1,chio.credit.capital-instruction.v1` |
| `src/lib.rs:95` |  | schema | _SCHEMA: &str = | `CAPITAL_EXECUTION_AUTHORITY_STEP_PROOF_SCHEMA,CREDIT_BONDED_EXECUTION_SIMULATION_REPORT_SCHEMA,chio.credit.bonded-execution-simulation-report.v1,chio.credit.capital-allocation.v1,chio.credit.capital-authority-step-proof.v1` |
| `src/lib.rs:96` |  | schema | "chio.credit.capital-authority-step-proof.v1" | `CREDIT_BONDED_EXECUTION_SIMULATION_REPORT_SCHEMA,chio.credit.bonded-execution-simulation-report.v1,chio.credit.capital-allocation.v1,chio.credit.capital-authority-step-proof.v1` |
| `src/lib.rs:97` |  | schema | _SCHEMA: &str =,"chio.credit.capital-allocation.v1" | `CREDIT_BONDED_EXECUTION_SIMULATION_REPORT_SCHEMA,chio.credit.bonded-execution-simulation-report.v1,chio.credit.capital-allocation.v1` |
| `src/lib.rs:98` |  | schema | _SCHEMA: &str = | `CREDIT_BONDED_EXECUTION_SIMULATION_REPORT_SCHEMA,chio.credit.bonded-execution-simulation-report.v1` |
| `src/lib.rs:99` |  | schema | "chio.credit.bonded-execution-simulation-report.v1" | `chio.credit.bonded-execution-simulation-report.v1` |
| `src/local_account.rs:122` | `evaluate` | verify | verify_integrity_embedded_key |  |
| `src/local_account.rs:147` | `evaluate` | key-encoding | _key.to_hex |  |
| `src/local_account.rs:190` | `evaluate` | sign | sign_wrapped | `chio.credit.iou-envelope.v1` |
| `src/obligation.rs:14` |  | schema | _SCHEMA: &str =,"chio.obligation.atom.v1" | `chio.obligation.atom.v1,chio.obligation.disposition.v1,chio.obligation.id.v1` |
| `src/obligation.rs:15` |  | schema | _SCHEMA: &str =,"chio.obligation.disposition.v1" | `chio.obligation.disposition.v1,chio.obligation.id.v1` |
| `src/obligation.rs:18` |  | schema | "chio.obligation.id.v1" | `chio.obligation.id.v1` |
| `src/obligation/credit_admission.rs:478` | `resolve` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_admission.rs:701` | `validate_facility_artifact` | verify | verify_signature | `chio.credit.facility-report.v1,chio.credit.facility.v1` |
| `src/obligation/credit_admission.rs:752` | `validate_capability_artifact` | verify | verify_integrity_embedded_key |  |
| `src/obligation/credit_admission.rs:807` | `source_sort_key` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_admission.rs:1125` | `validate` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_admission.rs:1873` | `verify_credit_pre_dispatch_no_effect` | verify | verify_credit_pre_dispatch_no_effect |  |
| `src/obligation/credit_facility_bind.rs:13` |  | schema | _SCHEMA: &str = | `CREDIT_FACILITY_BIND_SCHEMA,chio.credit.facility-bind.v1` |
| `src/obligation/credit_facility_bind.rs:408` | `sign` | sign | sign_wrapped | `CREDIT_FACILITY_BIND_SCHEMA` |
| `src/obligation/credit_facility_bind.rs:419` | `verify` | verify | verify_wrapped | `CREDIT_FACILITY_BIND_SCHEMA` |
| `src/obligation/credit_facility_bind.rs:478` | `sign` | sign | Signature,sign |  |
| `src/obligation/credit_facility_bind.rs:484` | `sign` | sign | Signature,sign |  |
| `src/obligation/credit_facility_bind.rs:490` | `sign` | sign | Signature,sign |  |
| `src/obligation/credit_facility_bind.rs:621` | `new` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_facility_bind.rs:624` | `new` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_facility_bind.rs:627` | `new` | key-encoding | _key.to_hex |  |
| `src/obligation/credit_facility_bind.rs:728` | `verify_credit_facility_bind` | verify | verify_credit_facility_bind |  |
| `src/obligation/credit_facility_bind.rs:753` | `verify_credit_facility_bind` | verify | verify |  |
| `src/obligation/credit_facility_bind.rs:754` | `verify_credit_facility_bind` | verify | verify |  |
| `src/obligation/credit_facility_bind.rs:755` | `verify_credit_facility_bind` | verify | verify |  |
| `src/obligation/status.rs:14` |  | schema | _SCHEMA: &str =,"chio.obligation.settlement-lifecycle.v1" | `OBLIGATION_ASSIGNMENT_OPERATION_SNAPSHOT_SCHEMA,chio.obligation.assignment-cas.v1,chio.obligation.assignment-operation-snapshot.v1,chio.obligation.settlement-lifecycle.v1,chio.obligation.status-proof.v1` |
| `src/obligation/status.rs:15` |  | schema | _SCHEMA: &str =,"chio.obligation.status-proof.v1" | `OBLIGATION_ASSIGNMENT_OPERATION_SNAPSHOT_SCHEMA,chio.obligation.assignment-cas.v1,chio.obligation.assignment-operation-snapshot.v1,chio.obligation.status-proof.v1` |
| `src/obligation/status.rs:578` | `sign` | sign | sign |  |
| `src/obligation/status.rs:636` | `new` | key-encoding | _key.to_hex |  |
| `src/obligation/status.rs:737` | `verify_obligation_status_proof` | verify | verify_obligation_status_proof |  |
| `src/obligation/status.rs:748` | `verify_obligation_status_proof` | verify | verify_signature |  |
| `src/receivable_iou.rs:24` |  | schema | _SCHEMA: &str = | `RECEIVABLE_IOU_ENVELOPE_V1_SCHEMA,chio.credit.receivable-iou-envelope.v1` |
| `src/receivable_iou.rs:455` | `sign_with_backend` | sign | sign_wrapped | `chio.credit.receivable-iou-envelope.v1` |
| `src/receivable_iou.rs:582` | `verify_receivable_iou` | verify | verify_wrapped | `chio.credit.receivable-iou-envelope.v1` |
| `src/receivable_iou.rs:592` | `verify_receivable_iou` | verify | verify_receipt |  |
| `src/receivable_iou.rs:601` | `verify_receivable_iou` | verify | verify_credit_facility_bind |  |
| `src/receivable_iou.rs:638` | `verify_receivable_iou` | key-encoding | signature.to_hex |  |
| `src/receivable_iou.rs:651` | `mint_receivable_iou` | verify | verify_receipt |  |
| `src/receivable_iou.rs:682` | `mint_receivable_iou` | sign | sign_with_backend |  |
| `src/receivable_iou.rs:837` | `verify_receipt` | verify | verify_receipt |  |
| `src/receivable_iou.rs:845` | `verify_receipt` | verify | verify_signature,verify_signature_with_floor |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/credit/capital_and_execution/tests.rs` | test | 7 | 14 | 0 | 13 | 4 | 1 | `chio.runtime-attestation.azure-maa.jwt.v1` |
| `src/financial_credentials/tests.rs` | test | 10 | 5 | 9 | 0 | 1 | 4 | `chio.fincred.source-checkpoint.v9`, `chio.fincred.source-completeness-attestation.v9`, `chio.fincred.source-member.v9`, `chio.runtime-attestation.enterprise.v1` |
| `src/hook.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.credit.iou-envelope.v1` |
| `src/local_account.rs` | test (inline mod) | 1 | 1 | 0 | 9 | 1 | 0 |  |
| `tests/clearing.rs` | test | 25 | 37 | 14 | 0 | 0 | 0 | `chio.clearing.input-manifest.v1`, `chio.clearing.participant-acceptance.v1`, `chio.clearing.participant-snapshot.v1` |
| `tests/clearing/netting_edge_cases.rs` | test | 1 | 0 | 8 | 0 | 0 | 0 |  |
| `tests/clearing/zero_intent.rs` | test | 3 | 4 | 2 | 0 | 0 | 0 |  |
| `tests/clearing_lifecycle.rs` | test | 3 | 19 | 7 | 0 | 0 | 0 | `chio.clearing.settlement-intent.v1` |
| `tests/credit_admission.rs` | test | 3 | 1 | 5 | 0 | 0 | 0 | `chio.credit.facility.v1` |
| `tests/credit_facility_bind.rs` | test | 6 | 1 | 4 | 0 | 0 | 1 | `chio.credit.facility-bind.v9` |
| `tests/factor_authorization.rs` | test | 0 | 18 | 5 | 0 | 0 | 2 | `chio.factor.unknown.v1` |
| `tests/factor_claim.rs` | test | 0 | 14 | 5 | 0 | 0 | 0 |  |
| `tests/factor_claim_support/mod.rs` | test | 2 | 2 | 6 | 0 | 0 | 0 |  |
| `tests/factor_contract.rs` | test | 0 | 0 | 0 | 0 | 0 | 2 | `chio.factor.discount-quote.v9`, `chio.factor.receivable-claim.v9` |
| `tests/factor_results.rs` | test | 1 | 32 | 4 | 0 | 0 | 0 | `chio.factor.assignment-acknowledgement.v9`, `chio.factor.assignment-not-applied.v9` |
| `tests/iou_invariants.rs` | test | 2 | 1 | 0 | 3 | 0 | 0 |  |
| `tests/obligation.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.obligation.id.v1` |
| `tests/obligation_status.rs` | test | 1 | 18 | 4 | 0 | 0 | 1 | `chio.obligation.status-proof.v9` |
| `tests/receivable_iou.rs` | test | 4 | 10 | 0 | 10 | 0 | 1 | `chio.credit.iou-envelope.v9`, `chio.credit.receivable-iou-envelope.v1` |
| `tests/support/credit_admission.rs` | test | 3 | 1 | 2 | 0 | 0 | 0 | `chio.credit.facility.v1` |

Read by hand [R]:
- Clearing signers: `src/clearing/engine.rs:125-159` (`sign_netting_round`), `abort.rs:447-583`, `finalization.rs:400-414`, generic `src/clearing/mod.rs:81` (`keypair.sign_wrapped(T::SCHEMA_ID, ..)`). 240 lines match `frost` in the folder, most in `src/clearing/` (w2d deletes the FROST dependency).
- Capital authority: `src/credit/capital_execution_authority.rs:36-44` signs a step proof with `principal_keypair`, `principal_id` is `to_hex()`; `:114` compares `to_hex()`.
- IOU and receivable IOU: `src/local_account.rs:190` and `src/receivable_iou.rs:455, 682` sign through a `SigningBackend`.
- Facility bind: `src/obligation/credit_facility_bind.rs:408-490` (authority, debtor, creditor signatures).
- Obligation status proof: `src/obligation/status.rs:572-581` (deleted id, RT line 137).
- Floor: 59 lines match `CryptoFloor|crypto_floor|hybrid`; a1a removes `ReceivableIouCryptoFloor` (`src/receivable_iou.rs:57-83`, present at `2949907fc5`).

### `crates/economy/chio-market`

Counts: 116 production rows, 157 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/claim.rs:86` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:87` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:88` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:89` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:230` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:315` | `validate` | verify | verify_signed_artifact |  |
| `src/claim.rs:386` | `validate` | verify | verify_signed_artifact |  |
| `src/insurance_flow.rs:52` |  | schema | "chio.insurance.claim.v1" | `chio.insurance.claim.v1` |
| `src/insurance_flow.rs:770` | `compute_policy_id` | schema | "chio.market.insurance-policy.v1" | `chio.market.insurance-policy.v1` |
| `src/insurance_flow.rs:811` | `receipt_signature_verifies` | verify | verify_wrapped,verify_wrapped_bytes | `chio.receipt.v1` |
| `src/lib.rs:37` |  | schema | _SCHEMA: &str =,"chio.market.provider.v1" | `chio.market.provider-list.v1,chio.market.provider-resolution.v1,chio.market.provider.v1` |
| `src/lib.rs:39` |  | schema | _SCHEMA: &str =,"chio.market.provider-list.v1" | `chio.market.provider-list.v1,chio.market.provider-resolution.v1,chio.market.quote-request.v1` |
| `src/lib.rs:41` |  | schema | _SCHEMA: &str =,"chio.market.provider-resolution.v1" | `chio.market.provider-resolution.v1,chio.market.quote-request.v1,chio.market.quote-response.v1` |
| `src/lib.rs:43` |  | schema | _SCHEMA: &str =,"chio.market.quote-request.v1" | `chio.market.pricing-authority.v1,chio.market.quote-request.v1,chio.market.quote-response.v1` |
| `src/lib.rs:45` |  | schema | _SCHEMA: &str =,"chio.market.quote-response.v1" | `chio.market.placement.v1,chio.market.pricing-authority.v1,chio.market.quote-response.v1` |
| `src/lib.rs:47` |  | schema | _SCHEMA: &str =,"chio.market.pricing-authority.v1" | `chio.market.bound-coverage.v1,chio.market.placement.v1,chio.market.pricing-authority.v1` |
| `src/lib.rs:49` |  | schema | _SCHEMA: &str =,"chio.market.placement.v1" | `chio.market.auto-bind.v1,chio.market.bound-coverage.v1,chio.market.placement.v1` |
| `src/lib.rs:51` |  | schema | _SCHEMA: &str =,"chio.market.bound-coverage.v1" | `chio.market.auto-bind.v1,chio.market.bound-coverage.v1,chio.market.workflow-list.v1` |
| `src/lib.rs:53` |  | schema | _SCHEMA: &str =,"chio.market.auto-bind.v1" | `chio.market.auto-bind.v1,chio.market.claim-package.v1,chio.market.workflow-list.v1` |
| `src/lib.rs:55` |  | schema | _SCHEMA: &str =,"chio.market.workflow-list.v1" | `chio.market.claim-package.v1,chio.market.claim-response.v1,chio.market.workflow-list.v1` |
| `src/lib.rs:57` |  | schema | _SCHEMA: &str =,"chio.market.claim-package.v1" | `chio.market.claim-dispute.v1,chio.market.claim-package.v1,chio.market.claim-response.v1` |
| `src/lib.rs:59` |  | schema | _SCHEMA: &str =,"chio.market.claim-response.v1" | `chio.market.claim-adjudication.v1,chio.market.claim-dispute.v1,chio.market.claim-response.v1` |
| `src/lib.rs:61` |  | schema | _SCHEMA: &str =,"chio.market.claim-dispute.v1" | `LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,chio.market.claim-adjudication.v1,chio.market.claim-dispute.v1` |
| `src/lib.rs:63` |  | schema | _SCHEMA: &str =,"chio.market.claim-adjudication.v1" | `LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,chio.market.claim-adjudication.v1,chio.market.claim-payout-instruction.v1` |
| `src/lib.rs:65` |  | schema | _SCHEMA: &str = | `LIABILITY_CLAIM_PAYOUT_INSTRUCTION_ARTIFACT_SCHEMA,LIABILITY_CLAIM_PAYOUT_RECEIPT_ARTIFACT_SCHEMA,chio.market.claim-payout-instruction.v1,chio.market.claim-payout-receipt.v1` |
| `src/lib.rs:66` |  | schema | "chio.market.claim-payout-instruction.v1" | `LIABILITY_CLAIM_PAYOUT_RECEIPT_ARTIFACT_SCHEMA,chio.market.claim-payout-instruction.v1,chio.market.claim-payout-receipt.v1` |
| `src/lib.rs:68` |  | schema | _SCHEMA: &str = | `LIABILITY_CLAIM_PAYOUT_RECEIPT_ARTIFACT_SCHEMA,LIABILITY_CLAIM_SETTLEMENT_INSTRUCTION_ARTIFACT_SCHEMA,chio.market.claim-payout-receipt.v1,chio.market.claim-settlement-instruction.v1` |
| `src/lib.rs:69` |  | schema | "chio.market.claim-payout-receipt.v1" | `LIABILITY_CLAIM_SETTLEMENT_INSTRUCTION_ARTIFACT_SCHEMA,chio.market.claim-payout-receipt.v1,chio.market.claim-settlement-instruction.v1` |
| `src/lib.rs:71` |  | schema | _SCHEMA: &str = | `LIABILITY_CLAIM_SETTLEMENT_INSTRUCTION_ARTIFACT_SCHEMA,LIABILITY_CLAIM_SETTLEMENT_RECEIPT_ARTIFACT_SCHEMA,chio.market.claim-settlement-instruction.v1,chio.market.claim-settlement-receipt.v1` |
| `src/lib.rs:72` |  | schema | "chio.market.claim-settlement-instruction.v1" | `LIABILITY_CLAIM_SETTLEMENT_RECEIPT_ARTIFACT_SCHEMA,chio.market.claim-settlement-instruction.v1,chio.market.claim-settlement-receipt.v1` |
| `src/lib.rs:74` |  | schema | _SCHEMA: &str = | `LIABILITY_CLAIM_SETTLEMENT_RECEIPT_ARTIFACT_SCHEMA,chio.market.claim-settlement-receipt.v1,chio.market.claim-workflow-list.v1` |
| `src/lib.rs:75` |  | schema | "chio.market.claim-settlement-receipt.v1" | `chio.market.claim-settlement-receipt.v1,chio.market.claim-workflow-list.v1` |
| `src/lib.rs:77` |  | schema | _SCHEMA: &str =,"chio.market.claim-workflow-list.v1" | `chio.market.claim-workflow-list.v1` |
| `src/lib.rs:145` | `verify_signed_artifact` | verify | verify_signature |  |
| `src/parametric.rs:23` |  | schema | _SCHEMA: &str =,"chio.parametric.policy.v1" | `chio.parametric.claim.id.v1,chio.parametric.evidence-range.v1,chio.parametric.policy.v1,chio.parametric.trigger-instance.v1,chio.parametric.trigger-predicate.v1` |
| `src/parametric.rs:24` |  | schema | "chio.parametric.trigger-instance.v1" | `chio.parametric.claim.id.v1,chio.parametric.evidence-range.v1,chio.parametric.trigger-instance.v1,chio.parametric.trigger-predicate.v1` |
| `src/parametric.rs:25` |  | schema | "chio.parametric.claim.id.v1" | `chio.parametric.claim.id.v1,chio.parametric.evidence-range.v1,chio.parametric.trigger-predicate.v1` |
| `src/parametric.rs:26` |  | schema | "chio.parametric.trigger-predicate.v1" | `chio.parametric.evidence-range.v1,chio.parametric.trigger-predicate.v1` |
| `src/parametric.rs:27` |  | schema | "chio.parametric.evidence-range.v1" | `chio.parametric.evidence-range.v1` |
| `src/parametric.rs:484` | `verify` | verify | verify_bound_coverage |  |
| `src/parametric.rs:489` | `verify` | verify | verify_signature |  |
| `src/parametric.rs:494` | `verify` | verify | verify_policy_bindings |  |
| `src/parametric.rs:518` | `from_canonical_bytes` | verify | verify |  |
| `src/parametric.rs:526` | `verify_evidence_corpus` | verify | verify_evidence_corpus |  |
| `src/parametric.rs:533` | `verify_evidence_corpus` | verify | verify |  |
| `src/parametric.rs:884` | `verify_bound_coverage` | verify | verify_bound_coverage | `chio.market.bound-coverage.v1` |
| `src/parametric.rs:894` | `verify_bound_coverage` | verify | verify_signature |  |
| `src/parametric.rs:920` | `verify_policy_bindings` | verify | verify_policy_bindings |  |
| `src/parametric/claim.rs:16` |  | schema | _SCHEMA: &str =,"chio.parametric.claim-record.v1" | `chio.parametric.claim-record.v1,chio.parametric.contest.id.v1,chio.parametric.contest.v1,chio.parametric.payout-binding.v1,chio.parametric.payout-intent.v1` |
| `src/parametric/claim.rs:17` |  | schema | _SCHEMA: &str =,"chio.parametric.contest.v1" | `chio.parametric.contest.id.v1,chio.parametric.contest.v1,chio.parametric.payout-binding.v1,chio.parametric.payout-intent.id.v1,chio.parametric.payout-intent.v1` |
| `src/parametric/claim.rs:18` |  | schema | _SCHEMA: &str =,"chio.parametric.payout-intent.v1" | `chio.parametric.contest.id.v1,chio.parametric.payout-binding.v1,chio.parametric.payout-intent.id.v1,chio.parametric.payout-intent.v1` |
| `src/parametric/claim.rs:19` |  | schema | _SCHEMA: &str =,"chio.parametric.payout-binding.v1" | `chio.parametric.contest.id.v1,chio.parametric.payout-binding.v1,chio.parametric.payout-destination-account.v1,chio.parametric.payout-intent.id.v1` |
| `src/parametric/claim.rs:20` |  | schema | "chio.parametric.contest.id.v1" | `chio.parametric.contest.id.v1,chio.parametric.payout-destination-account.v1,chio.parametric.payout-intent.id.v1` |
| `src/parametric/claim.rs:21` |  | schema | "chio.parametric.payout-intent.id.v1" | `chio.parametric.payout-destination-account.v1,chio.parametric.payout-intent.id.v1,chio.parametric.payout-source-account.v1` |
| `src/parametric/claim.rs:23` |  | schema | "chio.parametric.payout-destination-account.v1" | `PARAMETRIC_PAYOUT_PREPARATION_BINDING_SCHEMA,chio.parametric.payout-destination-account.v1,chio.parametric.payout-preparation-binding.v1,chio.parametric.payout-source-account.v1` |
| `src/parametric/claim.rs:25` |  | schema | "chio.parametric.payout-source-account.v1" | `PARAMETRIC_PAYOUT_PREPARATION_BINDING_SCHEMA,chio.parametric.payout-capital-instruction.id.v1,chio.parametric.payout-preparation-binding.v1,chio.parametric.payout-source-account.v1` |
| `src/parametric/claim.rs:26` |  | schema | _SCHEMA: &str = | `PARAMETRIC_PAYOUT_PREPARATION_BINDING_SCHEMA,chio.parametric.payout-action.v1,chio.parametric.payout-capital-instruction.id.v1,chio.parametric.payout-preparation-binding.v1` |
| `src/parametric/claim.rs:27` |  | schema | "chio.parametric.payout-preparation-binding.v1" | `chio.parametric.payout-action.v1,chio.parametric.payout-capital-instruction.id.v1,chio.parametric.payout-preparation-binding.v1` |
| `src/parametric/claim.rs:29` |  | schema | "chio.parametric.payout-capital-instruction.id.v1" | `chio.parametric.payout-action.v1,chio.parametric.payout-capital-instruction.id.v1,chio.parametric.payout-target-qualification.v1` |
| `src/parametric/claim.rs:30` |  | schema | "chio.parametric.payout-action.v1" | `chio.parametric.payout-action.v1,chio.parametric.payout-effect-idempotency.v1,chio.parametric.payout-target-qualification.v1` |
| `src/parametric/claim.rs:32` |  | schema | "chio.parametric.payout-target-qualification.v1" | `chio.parametric.payout-effect-idempotency.v1,chio.parametric.payout-target-qualification.v1` |
| `src/parametric/claim.rs:34` |  | schema | "chio.parametric.payout-effect-idempotency.v1" | `chio.parametric.payout-effect-idempotency.v1` |
| `src/parametric/claim.rs:256` | `verify_semantic_replay` | verify | verify_semantic_replay |  |
| `src/parametric/claim.rs:657` | `verify` | verify | verify_signature |  |
| `src/parametric/claim.rs:1156` | `validate_pre_reservation` | verify | verify_capital_instruction_trust |  |
| `src/parametric/claim.rs:1165` | `validate_pre_reservation` | verify | verify_signature |  |
| `src/parametric/claim.rs:1237` | `validate_capital_instruction` | verify | verify_signature |  |
| `src/parametric/claim.rs:1370` | `verify_capital_instruction_trust` | verify | verify_capital_instruction_trust |  |
| `src/parametric/claim.rs:1376` | `verify_capital_instruction_trust` | key-encoding | _key.to_hex |  |
| `src/parametric/claim.rs:1377` | `verify_capital_instruction_trust` | key-encoding | _key.to_hex |  |
| `src/parametric/evidence.rs:15` |  | schema | _SCHEMA: &str =,"chio.parametric.evidence-source-checkpoint.v1" | `chio.parametric.evidence-source-checkpoint.v1,chio.parametric.selected-member-root.v1` |
| `src/parametric/evidence.rs:16` |  | schema | "chio.parametric.evidence-source-checkpoint.v1" | `chio.parametric.evidence-source-checkpoint.v1,chio.parametric.selected-member-root.v1` |
| `src/parametric/evidence.rs:17` |  | schema | "chio.parametric.selected-member-root.v1" | `chio.parametric.selected-member-root.v1` |
| `src/parametric/evidence.rs:284` | `verify` | verify | verify |  |
| `src/parametric/evidence.rs:367` | `verify` | verify | verify_source_range |  |
| `src/parametric/evidence.rs:586` | `verify_source_range` | verify | verify_source_range |  |
| `src/parametric/evidence.rs:616` | `verify_source_range` | verify | verify_signature |  |
| `src/parametric/evidence.rs:630` | `verify_source_range` | verify | verify_range_members |  |
| `src/parametric/evidence.rs:676` | `verify_range_members` | verify | verify_range_members |  |
| `src/parametric/evidence.rs:690` | `verify_range_members` | verify | verify_proven_member |  |
| `src/parametric/evidence.rs:707` | `verify_range_members` | verify | verify_boundaries |  |
| `src/parametric/evidence.rs:715` | `verify_boundaries` | verify | verify_boundaries |  |
| `src/parametric/evidence.rs:723` | `verify_boundaries` | verify | verify_proven_member |  |
| `src/parametric/evidence.rs:729` | `verify_boundaries` | verify | verify_proven_member |  |
| `src/parametric/evidence.rs:752` | `verify_boundaries` | verify | verify_empty_boundaries |  |
| `src/parametric/evidence.rs:758` | `verify_empty_boundaries` | verify | verify_empty_boundaries |  |
| `src/parametric/evidence.rs:779` | `verify_proven_member` | verify | verify_proven_member |  |
| `src/parametric/evidence.rs:791` | `verify_proven_member` | verify | verify |  |
| `src/parametric/lifecycle.rs:20` |  | schema | _SCHEMA: &str =,"chio.parametric.claim-opening-state.v1" | `chio.parametric.claim-opening-proof.v1,chio.parametric.claim-opening-state.v1,chio.parametric.fired-trigger-record.v1` |
| `src/parametric/lifecycle.rs:21` |  | schema | _SCHEMA: &str =,"chio.parametric.fired-trigger-record.v1" | `chio.parametric.claim-opening-proof.v1,chio.parametric.fired-trigger-record.v1` |
| `src/parametric/lifecycle.rs:22` |  | schema | "chio.parametric.claim-opening-proof.v1" | `chio.parametric.claim-opening-proof.v1` |
| `src/parametric/lifecycle.rs:79` | `validate` | verify | verify_signature |  |
| `src/parametric/lifecycle.rs:171` | `from_verified` | verify | verify_semantic_replay | `chio.parametric.claim-opening-state.v1` |
| `src/parametric/lifecycle.rs:365` | `prepare_parametric_claim_opening` | verify | verify_semantic_replay |  |
| `src/parametric/lifecycle.rs:369` | `prepare_parametric_claim_opening` | verify | verify_semantic_replay |  |
| `src/parametric/lifecycle.rs:455` | `verify_transition` | verify | verify_transition |  |
| `src/parametric/lifecycle.rs:465` | `verify_batch` | verify | verify_batch |  |
| `src/placement.rs:41` | `validate` | verify | verify_signature |  |
| `src/placement.rs:140` | `validate` | verify | verify_signature |  |
| `src/placement.rs:259` | `validate` | verify | verify_signature |  |
| `src/placement.rs:272` | `validate` | verify | verify_signature |  |
| `src/placement.rs:308` | `validate` | verify | verify_signature |  |
| `src/placement.rs:320` | `validate` | verify | verify_signature |  |
| `src/quote.rs:186` | `validate` | verify | verify_signature |  |
| `src/quote.rs:347` | `validate` | verify | verify_signature |  |
| `src/quote.rs:429` | `validate` | verify | verify_signature |  |
| `src/quote.rs:442` | `validate` | verify | verify_signature |  |
| `src/quote.rs:455` | `validate` | verify | verify_signature |  |
| `src/quote.rs:466` | `validate` | verify | verify_signature |  |
| `src/settlement.rs:120` | `validate` | verify | verify_signed_artifact |  |
| `src/settlement.rs:124` | `validate` | verify | verify_signature |  |
| `src/settlement.rs:225` | `validate` | verify | verify_signed_artifact |  |
| `src/settlement.rs:321` | `validate` | verify | verify_signed_artifact |  |
| `src/settlement.rs:328` | `validate` | verify | verify_signature |  |
| `src/settlement.rs:484` | `validate_with_capital_authority` | verify | verify_chain |  |
| `src/settlement.rs:529` | `validate` | verify | verify_signed_artifact |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/insurance_flow.rs` | test (inline mod) | 4 | 3 | 0 | 8 | 0 | 2 | `chio.fiscal.runtime.v1`, `chio.receipt.fixture.v1`, `chio.receipt.v1` |
| `src/parametric/claim/payout_tests.rs` | test | 10 | 1 | 6 | 0 | 3 | 0 |  |
| `src/tests.rs` | test | 36 | 33 | 15 | 5 | 3 | 3 | `chio.market.bound-coverage.v1`, `chio.market.claim-adjudication.v1`, `chio.market.claim-dispute.v1`, `chio.market.claim-package.v1`, `chio.market.claim-response.v1`, `chio.market.placement.v1`, `chio.market.pricing-authority.v1`, `chio.market.quote-response.v0`, `chio.runtime-attestation.azure-maa.jwt.v1`, `chio.runtime-attestation.enterprise.v1` |
| `src/tests_parametric_input.rs` | test | 2 | 4 | 1 | 0 | 0 | 2 | `chio.parametric.policy.v9` |
| `src/tests_parametric_replay.rs` | test | 0 | 4 | 3 | 0 | 0 | 0 |  |
| `tests/insurance_flow.rs` | test | 1 | 3 | 0 | 1 | 0 | 3 | `chio.fiscal.runtime.v1`, `chio.insurance.claim.v1`, `chio.receipt.fixture.v1`, `chio.receipt.v1` |
| `tests/integration_smoke.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.market.provider.v1` |

Read by hand [R]: no production signer except the receipt row at `src/insurance_flow.rs:811` (`chio.receipt.v1`); the `chio.market.*` signers are in `chio-control-plane` (`TC/capital_and_liability/liability.rs`, RT lines 114-128). `src/parametric/claim.rs:1376-1377` compares trusted keys by `to_hex()`. `src/parametric/lifecycle.rs:5, 414` names `chio.economy.state-batch.v1` (deleted, RT line 78). 7 lines match `frost`.

### `crates/economy/chio-web3`

Counts: 79 production rows, 207 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/anchors.rs:18` |  | schema | _SCHEMA: &str =,"chio.checkpoint_statement.v1" | `chio.anchor-inclusion-proof.v1,chio.anchor.control-state.v1,chio.checkpoint_statement.v1,chio.oracle-conversion-evidence.v1` |
| `src/anchors.rs:19` |  | schema | _SCHEMA: &str =,"chio.anchor-inclusion-proof.v1" | `chio.anchor-inclusion-proof.v1,chio.anchor.control-state.v1,chio.anchor.control-trace.v1,chio.oracle-conversion-evidence.v1` |
| `src/anchors.rs:20` |  | schema | _SCHEMA: &str =,"chio.oracle-conversion-evidence.v1" | `chio.anchor.control-state.v1,chio.anchor.control-trace.v1,chio.oracle-conversion-evidence.v1` |
| `src/anchors.rs:22` |  | schema | _SCHEMA: &str =,"chio.anchor.control-state.v1" | `chio.anchor.control-state.v1,chio.anchor.control-trace.v1` |
| `src/anchors.rs:23` |  | schema | _SCHEMA: &str =,"chio.anchor.control-trace.v1" | `chio.anchor.control-trace.v1` |
| `src/anchors.rs:84` | `deserialize_non_null_option` | hash-for-id | key_hash |  |
| `src/anchors.rs:136` | `expected_operator_key_hash` | hash-for-id | key_hash |  |
| `src/anchors.rs:139` | `expected_operator_key_hash` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/anchors.rs:217` | `sign_oracle_conversion_evidence` | sign | sign_oracle_conversion_evidence |  |
| `src/anchors.rs:226` | `sign_oracle_conversion_evidence` | sign | sign_wrapped | `chio.oracle-conversion-evidence.v1` |
| `src/anchors.rs:237` | `verify_oracle_conversion_evidence_signature` | verify | verify_oracle_conversion_evidence_signature |  |
| `src/anchors.rs:261` | `verify_oracle_conversion_evidence_signature` | verify | verify_wrapped | `chio.oracle-conversion-evidence.v1` |
| `src/anchors.rs:398` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:399` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:401` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:404` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:406` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:415` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:416` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:418` | `validate_anchor_inclusion_proof` | hash-for-id | key_hash |  |
| `src/anchors.rs:505` | `verify_checkpoint_statement` | verify | verify_checkpoint_statement |  |
| `src/anchors.rs:510` | `verify_checkpoint_statement` | verify | verify_wrapped | `chio.checkpoint_statement.v1` |
| `src/anchors.rs:632` | `verify_anchor_inclusion_proof` | verify | verify_anchor_inclusion_proof |  |
| `src/anchors.rs:638` | `verify_anchor_inclusion_proof` | verify | verify_integrity_embedded_key |  |
| `src/anchors.rs:646` | `verify_anchor_inclusion_proof` | verify | verify_checkpoint_statement |  |
| `src/chain.rs:8` |  | schema | _SCHEMA: &str =,"chio.web3-chain-configuration.v1" | `chio.web3-chain-configuration.v1` |
| `src/contracts.rs:8` |  | schema | _SCHEMA: &str =,"chio.web3-contract-package.v1" | `chio.web3-contract-package.v1` |
| `src/identity.rs:7` |  | schema | _SCHEMA: &str =,"chio.key-binding-certificate.v1" | `chio.key-binding-certificate.v1` |
| `src/identity.rs:71` | `verify_web3_identity_binding` | verify | verify_wrapped | `chio.key-binding-certificate.v1` |
| `src/qualification.rs:9` |  | schema | _SCHEMA: &str =,"chio.web3-qualification-matrix.v1" | `chio.web3-qualification-matrix.v1` |
| `src/settlement.rs:4` |  | hash-for-id | key_hash |  |
| `src/settlement.rs:24` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-dispatch.v1" | `chio.link.control-state.v1,chio.link.control-trace.v1,chio.settle.control-state.v1,chio.web3-settlement-dispatch.v1,chio.web3-settlement-execution-receipt.v1` |
| `src/settlement.rs:25` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-execution-receipt.v1" | `chio.link.control-state.v1,chio.link.control-trace.v1,chio.settle.control-state.v1,chio.settle.control-trace.v1,chio.web3-settlement-execution-receipt.v1` |
| `src/settlement.rs:26` |  | schema | _SCHEMA: &str =,"chio.link.control-state.v1" | `chio.link.control-state.v1,chio.link.control-trace.v1,chio.settle.control-state.v1,chio.settle.control-trace.v1` |
| `src/settlement.rs:27` |  | schema | _SCHEMA: &str =,"chio.link.control-trace.v1" | `chio.link.control-trace.v1,chio.settle.control-state.v1,chio.settle.control-trace.v1` |
| `src/settlement.rs:28` |  | schema | _SCHEMA: &str =,"chio.settle.control-state.v1" | `chio.settle.control-state.v1,chio.settle.control-trace.v1` |
| `src/settlement.rs:29` |  | schema | _SCHEMA: &str =,"chio.settle.control-trace.v1" | `chio.settle.control-trace.v1` |
| `src/settlement.rs:90` | `settlement_state_id` | hash-for-id | key_hash |  |
| `src/settlement.rs:107` | `settlement_state_id` | hash-for-id | key_hash |  |
| `src/settlement.rs:181` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:182` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:184` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:186` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:189` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:191` | `validate_web3_settlement_dispatch` | hash-for-id | key_hash |  |
| `src/settlement.rs:222` | `validate_web3_settlement_dispatch` | verify | verify_signature |  |
| `src/settlement.rs:293` | `validate_web3_settlement_dispatch` | verify | verify_signature |  |
| `src/settlement.rs:388` | `validate_web3_settlement_execution_receipt` | verify | verify_anchor_inclusion_proof |  |
| `src/settlement.rs:397` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:399` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:403` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:405` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:410` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:413` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:421` | `validate_web3_settlement_execution_receipt` | hash-for-id | key_hash |  |
| `src/settlement.rs:600` | `validate_identity_registry_evidence` | hash-for-id | key_hash |  |
| `src/settlement.rs:602` | `validate_identity_registry_evidence` | hash-for-id | key_hash |  |
| `src/settlement.rs:606` | `validate_identity_registry_evidence` | hash-for-id | key_hash |  |
| `src/settlement.rs:608` | `validate_identity_registry_evidence` | hash-for-id | key_hash |  |
| `src/settlement.rs:613` | `validate_identity_registry_evidence` | hash-for-id | key_hash |  |
| `src/settlement_proof.rs:19` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-proof-bundle.v1" | `CHIO_PUBLIC_SETTLEMENT_VERIFIER_REPORT_SCHEMA,chio.public-settlement-verifier-report.v1,chio.web3-settlement-dispute.v1,chio.web3-settlement-proof-bundle.v1` |
| `src/settlement_proof.rs:20` |  | schema | _SCHEMA: &str =,"chio.web3-settlement-dispute.v1" | `CHIO_PUBLIC_SETTLEMENT_VERIFIER_REPORT_SCHEMA,chio.public-settlement-verifier-report.v1,chio.web3-settlement-dispute.v1` |
| `src/settlement_proof.rs:21` |  | schema | _SCHEMA: &str = | `CHIO_PUBLIC_SETTLEMENT_VERIFIER_REPORT_SCHEMA,chio.public-settlement-verifier-report.v1` |
| `src/settlement_proof.rs:22` |  | schema | "chio.public-settlement-verifier-report.v1" | `chio.public-settlement-verifier-report.v1` |
| `src/settlement_proof.rs:67` | `verify_public_settlement_proof` | verify | verify_public_settlement_proof |  |
| `src/settlement_proof.rs:111` | `verify_public_settlement_proof` | verify | verify_oracle_conversion_evidence_signature |  |
| `src/settlement_proof.rs:201` | `validate_public_settlement_bundle_signature` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/settlement_proof.rs:216` | `validate_public_settlement_bundle_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/settlement_proof.rs:222` | `validate_public_settlement_bundle_signature` | verify | verify_wrapped | `chio.web3-settlement-proof-bundle.v1` |
| `src/settlement_proof.rs:266` | `validate_public_settlement_receipt_schema` | hash-for-id | key_hash |  |
| `src/settlement_proof.rs:557` | `validate_identity_registry_evidence_binding` | hash-for-id | key_hash |  |
| `src/settlement_proof.rs:606` | `validate_identity_registry_evidence_binding` | hash-for-id | key_hash |  |
| `src/settlement_proof.rs:607` | `validate_identity_registry_evidence_binding` | hash-for-id | key_hash |  |
| `src/settlement_proof_event_validation.rs:18` | `validate_identity_registry_operator_snapshot` | hash-for-id | key_hash |  |
| `src/settlement_proof_event_validation.rs:19` | `validate_identity_registry_operator_snapshot` | hash-for-id | key_hash |  |
| `src/settlement_proof_event_validation.rs:41` | `validate_identity_registry_operator_snapshot` | hash-for-id | key_hash |  |
| `src/settlement_proof_event_validation.rs:75` | `validate_identity_registry_operator_snapshot` | hash-for-id | key_hash |  |
| `src/settlement_proof_types.rs:194` | `has_trust_market_refs` | hash-for-id | key_hash |  |
| `src/trust_profile.rs:9` |  | schema | _SCHEMA: &str =,"chio.web3-trust-profile.v1" | `chio.web3-trust-profile.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/review_thread_tests.rs` | test | 1 | 6 | 0 | 0 | 0 | 4 | `chio.anchor-proof-bundle.v1` |
| `src/settlement_identity_evidence_tests.rs` | test | 0 | 6 | 0 | 0 | 0 | 5 |  |
| `src/settlement_proof_event_tests.rs` | test | 12 | 23 | 0 | 0 | 0 | 0 |  |
| `src/tests.rs` | test | 16 | 68 | 5 | 0 | 8 | 26 | `chio.anchor-inclusion-proof.v1`, `chio.checkpoint_statement.v1`, `chio.key-binding-certificate.v1`, `chio.web3-settlement-proof-bundle.v1` |
| `src/tests/anchor_versioning.rs` | test | 3 | 3 | 0 | 0 | 0 | 4 | `chio.anchor-inclusion-proof.v2`, `chio.checkpoint_statement.v1`, `chio.checkpoint_statement.v2` |
| `src/tests/settlement_finality.rs` | test | 0 | 9 | 0 | 0 | 0 | 0 |  |
| `src/tests/settlement_versioning.rs` | test | 0 | 1 | 0 | 0 | 0 | 6 | `chio.web3-settlement-dispatch.v2`, `chio.web3-settlement-execution-receipt.v2` |
| `tests/integration_smoke.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.web3-trust-profile.v1` |

Read by hand [R]:
- `sign_oracle_conversion_evidence` (`src/anchors.rs:217-226`, deleted id `chio.oracle-conversion-evidence.v1`; callers only tests and the CLI fixture, RT line 138); verifier `src/settlement_proof.rs:110-116`.
- `verify_web3_identity_binding` (`src/identity.rs:67-84`) verifies `chio.key-binding-certificate.v1` under `binding.certificate.chio_public_key`, the key inside the certificate (`cutover-wave-items.md` line 64).
- `validate_public_settlement_bundle_signature` (`src/settlement_proof.rs:197-222`, deleted id `chio.web3-settlement-proof-bundle.v1`).
- `src/anchors.rs:139` `expected_operator_key_hash` requires `SigningAlgorithm::Ed25519`; the 40 `hash-for-id` rows are `key_hash` names (operator key hashes compared with on-chain registries).

### `crates/economy/chio-autonomy`

Counts: 13 production rows, 12 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/model.rs:8` |  | schema | _SCHEMA: &str =,"chio.autonomous-pricing-input.v1" | `CHIO_AUTONOMOUS_PRICING_AUTHORITY_ENVELOPE_SCHEMA,chio.autonomous-pricing-authority-envelope.v1,chio.autonomous-pricing-decision.v1,chio.autonomous-pricing-input.v1,chio.capital-pool-optimization.v1` |
| `src/model.rs:9` |  | schema | _SCHEMA: &str = | `CHIO_AUTONOMOUS_PRICING_AUTHORITY_ENVELOPE_SCHEMA,CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA,chio.autonomous-pricing-authority-envelope.v1,chio.autonomous-pricing-decision.v1,chio.capital-pool-optimization.v1` |
| `src/model.rs:10` |  | schema | "chio.autonomous-pricing-authority-envelope.v1" | `CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA,chio.autonomous-pricing-authority-envelope.v1,chio.autonomous-pricing-decision.v1,chio.capital-pool-optimization.v1,chio.capital-pool-simulation-report.v1` |
| `src/model.rs:11` |  | schema | _SCHEMA: &str =,"chio.autonomous-pricing-decision.v1" | `CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA,chio.autonomous-execution-decision.v1,chio.autonomous-pricing-decision.v1,chio.capital-pool-optimization.v1,chio.capital-pool-simulation-report.v1` |
| `src/model.rs:12` |  | schema | _SCHEMA: &str =,"chio.capital-pool-optimization.v1" | `CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA,chio.autonomous-execution-decision.v1,chio.autonomous-rollback-plan.v1,chio.capital-pool-optimization.v1,chio.capital-pool-simulation-report.v1` |
| `src/model.rs:13` |  | schema | _SCHEMA: &str = | `CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA,chio.autonomous-comparison-report.v1,chio.autonomous-execution-decision.v1,chio.autonomous-rollback-plan.v1,chio.capital-pool-simulation-report.v1` |
| `src/model.rs:14` |  | schema | "chio.capital-pool-simulation-report.v1" | `chio.autonomous-comparison-report.v1,chio.autonomous-drift-report.v1,chio.autonomous-execution-decision.v1,chio.autonomous-rollback-plan.v1,chio.capital-pool-simulation-report.v1` |
| `src/model.rs:15` |  | schema | _SCHEMA: &str =,"chio.autonomous-execution-decision.v1" | `CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA,chio.autonomous-comparison-report.v1,chio.autonomous-drift-report.v1,chio.autonomous-execution-decision.v1,chio.autonomous-rollback-plan.v1` |
| `src/model.rs:16` |  | schema | _SCHEMA: &str =,"chio.autonomous-rollback-plan.v1" | `CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA,chio.autonomous-comparison-report.v1,chio.autonomous-drift-report.v1,chio.autonomous-qualification-matrix.v1,chio.autonomous-rollback-plan.v1` |
| `src/model.rs:17` |  | schema | _SCHEMA: &str =,"chio.autonomous-comparison-report.v1" | `CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA,chio.autonomous-comparison-report.v1,chio.autonomous-drift-report.v1,chio.autonomous-qualification-matrix.v1` |
| `src/model.rs:18` |  | schema | _SCHEMA: &str =,"chio.autonomous-drift-report.v1" | `CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA,chio.autonomous-drift-report.v1,chio.autonomous-qualification-matrix.v1` |
| `src/model.rs:19` |  | schema | _SCHEMA: &str = | `CHIO_AUTONOMOUS_QUALIFICATION_MATRIX_SCHEMA,chio.autonomous-qualification-matrix.v1` |
| `src/model.rs:20` |  | schema | "chio.autonomous-qualification-matrix.v1" | `chio.autonomous-qualification-matrix.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 10 | 1 | 1 | 0 | 0 | 0 |  |

Read by hand [R]: schema constants only (`src/model.rs:8-20`); RT lines 42-48 and 65-66: "Type alias only", no signer.

## 3. `cutover-wave-items.md` entries naming these crates

- Line 8, "**Kani rebuild.**": "The wave 2 card ... own[s] rebuilding the Kani harnesses their crates carry." `chio-credit` carries 2 Kani harnesses (`w0-cutover-frontier.md` line 197).
- Line 64, "**Binding certificates are pinned, never trusted on their own signature**" ("owners are the wave 3 card for `chio-settle` and `chio-web3`, and the wave 4 card for `chio-anchor`"): `verify_web3_identity_binding` (`crates/economy/chio-web3/src/identity.rs:66-84`) verifies under the key inside the certificate. Line 65, "**Wave 3, `chio-web3`**": `verify_anchor_inclusion_proof` (`src/anchors.rs:632-682`; baseline rows 17 and 18), `verify_checkpoint_statement`, `validate_web3_settlement_execution_receipt` (`src/settlement.rs:312`, `:387-423`), `verify_public_settlement_proof` (`src/settlement_proof.rs:67`; five trusted key sets become `KeyId` sets), `operator_binding` of the trust profile (`src/trust_profile.rs:104`). Line 68 (required tests) and line 242: `binding_signed_by_an_unpinned_key_is_refused`; `empty_trusted_operator_key_set_is_refused`; `operator_key_id_mismatch_is_refused_before_any_signature_is_verified`.
- Line 119, c5 paragraph, "**Also in this wave, in `chio-web3`.**": identity-registry and root-registry evidence in `src/settlement.rs` (33 lines), `src/settlement_proof.rs` (87), `src/settlement_proof_types.rs` (17), `src/settlement_proof_event_validation.rs` (13), `src/chain.rs` (10) is deleted; `docs/standards/CHIO_WEB3_CHAIN_CONFIGURATION.json` and `CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` follow; "`chio-finding/src/finalized_bond_snapshot.rs` (2 lines) follows the bond snapshot".
- Lines 158-160, "**Body freeze: finalized bond snapshot**": `chio.finding.finalized-bond-snapshot.v1` carries identity-registry members that c7 deletes; owner the body freeze, consumer the wave 3 `chio-settle` cutover.
- Line 169, "**Callers of the removed `PublicKey` hex and Ed25519 API**"; line 174: "`chio-fiscal`, `src/fiscal.rs:812` (`to_hex`): the same rule." Line 294 (wave 4 findings): other callers exist outside the two named crates; section 2 lists `to_hex`/`ed25519_bytes` rows in `chio-finding`, `chio-credit`, `chio-market`, `chio-open-market`, `chio-appraisal`, `chio-web3` too.
- Line 196, "**Hedged signing breaks identity hashes that include a signature**": rule for every wave. Known site here: `chio-finding/src/envelope.rs:24-29` (F7). `chio-credit/src/factor/result.rs:1150, 1286` and `src/receivable_iou.rs:638` compute `signature_digest` over `signature.to_hex()`.
- Line 47 (CR-9, a freeze question about anchor rows in reputation scoring) and lines 30-32 (CR-6 finding-pool mutation receipt) name `chio-control-plane` and `chio-kernel` files, not these crates.
- No entry names `chio-fincred`, `chio-listing`, `chio-appraisal`, `chio-underwriting`, `chio-market` or `chio-autonomy` (search for each crate name).

## 4. Role-table ids

Ids defined as constants in these crates (or reached through a `chio-core-types` constant) that are in `role-table-registry-dump.txt`, plus RT rows whose sign or verify site is in these crates. Class from `role-table-ruled.md` (RT) or the w1b role rows (`w1b-keyset-roles-seal.md` section 3.4; "[assumed]" is w1b's tag for the economy families, line 156).

| id | class or role | constant or site in these crates | source |
|---|---|---|---|
| `chio.fincred.credit-scorecard.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:19` | w1b line 156 |
| `chio.fincred.exposure-history.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:21` | w1b line 156 |
| `chio.fincred.loss-history.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:25` | w1b line 156 |
| `chio.fincred.premium-history.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:24` | w1b line 156 |
| `chio.fincred.settlement-reliability.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:23` | w1b line 156 |
| `chio.fincred.source-checkpoint.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:28` | w1b line 156 |
| `chio.fincred.source-completeness-attestation.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:27` | w1b line 156 |
| `chio.fincred.source-member.v1` | Subject [assumed] | `chio-fincred/src/lib.rs:29` | w1b line 156 |
| `chio.marketplace.listing-pricing-hint.v1` | LIVE, Subject (venue listing key; lead ruling) | `chio-listing/src/discovery.rs:30` | RT line 132 |
| `chio.outcome.contractual-zero.v1` | Subject [assumed] | `chio-listing/src/outcome/evidence.rs:14` | w1b line 156 |
| `chio.outcome.delivery-acknowledgement.v1` | Subject [assumed] | `chio-listing/src/outcome/delivery.rs:15` | w1b line 156 |
| `chio.outcome.delivery-checkpoint.v1` | Subject [assumed] | `chio-listing/src/outcome/delivery.rs:13` | w1b line 156 |
| `chio.outcome.delivery-nonacceptance.v1` | Subject [assumed] | `chio-listing/src/outcome/delivery.rs:17` | w1b line 156 |
| `chio.outcome.eligibility.v1` | Subject [assumed] | `chio-listing/src/outcome/contract.rs:15` | w1b line 156 |
| `chio.outcome.output-provenance.v1` | Subject [assumed] | `chio-listing/src/outcome/evidence.rs:12` | w1b line 156 |
| `chio.outcome.predicate.v1` | Subject [assumed] | `chio-listing/src/outcome/predicate.rs:15` | w1b line 156 |
| `chio.outcome.pricing.v1` | Subject [assumed] | `chio-listing/src/outcome/contract.rs:13` | w1b line 156 |
| `chio.outcome.sla.v1` | Subject [assumed] | `chio-listing/src/outcome/contract.rs:14` | w1b line 156 |
| `chio.registry.listing.v1` | Subject (D5) | `chio-listing/src/listing.rs:14`; verify `chio-listing/src/util.rs:27-42` | RT line 178 |
| `chio.registry.namespace.v1` | Capability (D4) | `chio-listing/src/listing.rs:13` | RT line 181 |
| `chio.registry.trust-activation.v1` | Capability (D4) | `chio-listing/src/listing.rs:17`; verify `chio-open-market/src/authority.rs:18-23` | RT line 182 |
| `chio.finding-status-operator-authorization.v1` | DELETE (section 9.34) | `chio-finding/src/status.rs:37` | RT line 100 |
| `chio.finding.admission.v1` | Subject [assumed] | `chio-finding/src/admission.rs:27` | w1b line 156 |
| `chio.finding.audit-epoch.v1` | Subject [assumed] | `chio-finding/src/audit_epoch.rs:30` | w1b line 156 |
| `chio.finding.audit-report.v1` | Subject [assumed] | `chio-finding/src/audit_report.rs:26` | w1b line 156 |
| `chio.finding.audit-round-authorization.v1` | Subject [assumed] | `chio-finding/src/audit_round_authorization.rs:20` | w1b line 156 |
| `chio.finding.audit-seed-witness.v1` | Subject [assumed] | `chio-finding/src/audit_epoch.rs:38` | w1b line 156 |
| `chio.finding.authority-status.v1` | Subject [assumed] | `chio-finding/src/key_revocation.rs:35` | w1b line 156 |
| `chio.finding.bond-backing.v1` | Subject [assumed] | `chio-finding/src/backing.rs:24` | w1b line 156 |
| `chio.finding.challenge-enforcement.v1` | Subject [assumed] | `chio-finding/src/challenge_enforcement.rs:38` | w1b line 156 |
| `chio.finding.challenge-outcome.v1` | Subject [assumed] | `chio-finding/src/challenge_outcome.rs:42` | w1b line 156 |
| `chio.finding.challenge-verifier-profile.v1` | Subject [assumed] | `chio-finding/src/profile.rs:25` | w1b line 156 |
| `chio.finding.challenge.v1` | Subject [assumed] | `chio-finding/src/challenge.rs:41` | w1b line 156 |
| `chio.finding.claim-allocation.v1` | Subject [assumed] | `chio-finding/src/hosted.rs:22` | w1b line 156 |
| `chio.finding.failed-delivery.v1` | Subject [assumed] | `chio-finding/src/failed_delivery.rs:28` | w1b line 156 |
| `chio.finding.finalized-bond-snapshot.v1` | Subject [assumed] | `chio-finding/src/finalized_bond_snapshot.rs:26` | w1b line 156 |
| `chio.finding.key-revocation.v1` | Subject [assumed] | `chio-finding/src/key_revocation.rs:30` | w1b line 156 |
| `chio.finding.liability.v1` | Subject [assumed] | `chio-finding/src/hosted.rs:29` | w1b line 156 |
| `chio.finding.market-terms.v1` | Subject [assumed] | `chio-finding/src/terms.rs:23` | w1b line 156 |
| `chio.finding.purchase-record.v1` | Subject [assumed] | `chio-finding/src/purchase_record.rs:30` | w1b line 156 |
| `chio.finding.purchase-result.v1` | Subject [assumed] | `chio-finding/src/hosted.rs:24` | w1b line 156 |
| `chio.finding.seller-authorization.v1` | Subject [assumed] | `chio-finding/src/authorization.rs:18` | w1b line 156 |
| `chio.finding.status-epoch.v1` | Subject [assumed] | `chio-finding/src/status.rs:32` | w1b line 156 |
| `chio.finding.v1` | Subject [assumed] | `chio-finding/src/types.rs:11` | w1b line 156 |
| `chio.finding.verified-fix-submission.v1` | Subject [assumed] | `chio-finding/src/hosted.rs:26` | w1b line 156 |
| `chio.finding.verifier-report.v1` | Subject [assumed] | `chio-finding/src/report.rs:28` | w1b line 156 |
| `chio.finding.voluntary-retraction.v1` | Subject [assumed] | `chio-finding/src/hosted.rs:28` | w1b line 156 |
| `chio.fiscal.activation.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/activation.rs:24` | w1b line 156 |
| `chio.fiscal.approval.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/activation.rs:23` | w1b line 156 |
| `chio.fiscal.charter.v1` | Subject [assumed] | `chio-fiscal/src/fiscal.rs:12` | w1b line 156 |
| `chio.fiscal.consumer-readiness.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/readiness.rs:13` | w1b line 156 |
| `chio.fiscal.continuity-checkpoint.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/continuity.rs:25` | w1b line 156 |
| `chio.fiscal.proposal-admission.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/proposal.rs:19` | w1b line 156 |
| `chio.fiscal.proposal.v1` | Subject [assumed] | `chio-fiscal/src/lifecycle/proposal.rs:18` | w1b line 156 |
| `chio.fiscal.schedule.v1` | Subject [assumed] | `chio-fiscal/src/fiscal.rs:13` | w1b line 156 |
| `chio.registry.market-fee-schedule.v1` | OperatorConfig (D5) | `chio-fiscal/src/fee_schedule.rs:8` | RT line 179 |
| `chio.runtime-attestation.appraisal-report.v1` | Capability (D4) | `chio-appraisal/src/types.rs:31` | RT line 191 |
| `chio.runtime-attestation.appraisal-result.v1` | Capability (D4) | `chio-appraisal/src/types.rs:39` | RT line 192 |
| `chio.runtime-attestation.reference-values.v1` | DELETE (section 9.34) | `chio-appraisal/src/types.rs:45` | RT line 193 |
| `chio.runtime-attestation.trust-bundle.v1` | DELETE (section 9.34) | `chio-appraisal/src/types.rs:47` | RT line 194 |
| `chio.runtime-attestation.verifier-descriptor.v1` | DELETE (section 9.34) | `chio-appraisal/src/types.rs:43` | RT line 195 |
| `chio.finding.current-listing-assertion.v1` | Subject [assumed] | `chio-open-market/src/finding_pheromone.rs:36` | w1b line 156 |
| `chio.marketplace.accepted-bid.v1` | LIVE, Subject (lead ruling) | `chio-open-market/src/bidding.rs:39` | RT line 129 |
| `chio.marketplace.ask-response.v1` | LIVE, Capability (lead ruling) | `chio-open-market/src/bidding.rs:36` | RT line 130 |
| `chio.marketplace.bid-request.v1` | LIVE, Subject (lead ruling) | `chio-open-market/src/bidding.rs:33` | RT line 131 |
| `chio.marketplace.reservation-receipt.v1` | LIVE, FindingPool (lead ruling) | `chio-open-market/src/bidding.rs:42` | RT line 133 |
| `chio.registry.market-penalty.v1` | GovernanceAuthority (D5) | `chio-open-market/src/penalty.rs:17` | RT line 180 |
| `chio.underwriting.decision.v1` | Capability (D4, underwriting) | `chio-underwriting/src/lib.rs:67` | RT line 227 |
| `chio.underwriting.policy-input.v1` | Capability (D4, underwriting) | `chio-underwriting/src/lib.rs:58` | RT line 228 |
| `chio.clearing.atom-transformation.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:30` | w1b line 156 |
| `chio.clearing.input-manifest.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:26` | w1b line 156 |
| `chio.clearing.netting-round-core.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:27` | w1b line 156 |
| `chio.clearing.output-manifest.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:31` | w1b line 156 |
| `chio.clearing.participant-acceptance.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:32` | w1b line 156 |
| `chio.clearing.participant-snapshot-acknowledgement.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:25` | w1b line 156 |
| `chio.clearing.participant-snapshot.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:23` | w1b line 156 |
| `chio.clearing.participant-statement.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:28` | w1b line 156 |
| `chio.clearing.round-abort.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:35` | w1b line 156 |
| `chio.clearing.round-finalization.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:33` | w1b line 156 |
| `chio.clearing.round-satisfaction.v1` | Subject [assumed] | `chio-credit/src/clearing/lifecycle/satisfaction.rs:3` | w1b line 156 |
| `chio.clearing.settlement-intent.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:29` | w1b line 156 |
| `chio.clearing.settlement-reconciliation.v1` | Subject [assumed] | `chio-credit/src/clearing/lifecycle/reconciliation.rs:9` | w1b line 156 |
| `chio.clearing.zero-dispatch-proof.v1` | Subject [assumed] | `chio-credit/src/clearing/mod.rs:34` | w1b line 156 |
| `chio.clearing.zero-intent-reconciliation.v1` | Subject [assumed] | `chio-credit/src/clearing/lifecycle/zero_intent.rs:4` | w1b line 156 |
| `chio.credit.bond.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:85` | RT line 303 |
| `chio.credit.capital-allocation.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:97` | RT line 309 |
| `chio.credit.capital-authority-step-proof.v1` | Subject [assumed]; signer not read (spec 9.35 "Subject ids not read") | `chio-credit/src/lib.rs:96` | w1b line 156 |
| `chio.credit.capital-book.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:92` | RT line 307 |
| `chio.credit.capital-instruction.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:94` | RT line 308 |
| `chio.credit.exposure-ledger.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:79` | RT line 301 |
| `chio.credit.facility-bind.v1` | Subject [assumed]; signer not read (spec 9.35 "Subject ids not read") | `chio-credit/src/obligation/credit_facility_bind.rs:4`, `chio-credit/src/obligation/credit_facility_bind.rs:13` | w1b line 156 |
| `chio.credit.facility.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:82` | RT line 304 |
| `chio.credit.iou-envelope.v1` | Subject [assumed]; signer not read (spec 9.35 "Subject ids not read") | `chio-credit/src/hook.rs:23` | w1b line 156 |
| `chio.credit.loss-lifecycle.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:88` | RT line 305 |
| `chio.credit.provider-risk-package.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:91` | RT line 306 |
| `chio.credit.receivable-iou-envelope.v1` | Subject [assumed]; signer not read (spec 9.35 "Subject ids not read") | `chio-credit/src/lib.rs:47`, `chio-credit/src/receivable_iou.rs:12` | w1b line 156 |
| `chio.credit.scorecard.v1` | Capability (D4, moved from Subject) | `chio-credit/src/lib.rs:80` | RT line 302 |
| `chio.factor.assignment-acknowledgement.v1` | Receipt | `chio-credit/src/factor/mod.rs:6`, `chio-credit/src/factor/mod.rs:22` | w1b line 136 |
| `chio.factor.assignment-agreement.v1` | Subject [assumed] | `chio-credit/src/factor/mod.rs:6`, `chio-credit/src/factor/mod.rs:20` | w1b line 156 |
| `chio.factor.assignment-bind-authorization.v1` | Subject [assumed] | `chio-credit/src/factor/mod.rs:7`, `chio-credit/src/factor/mod.rs:14` | w1b line 156 |
| `chio.factor.assignment-not-applied.v1` | Receipt | `chio-credit/src/factor/mod.rs:8`, `chio-credit/src/factor/mod.rs:23` | w1b line 136 |
| `chio.obligation.status-proof.v1` | DELETE (section 9.34) | `chio-credit/src/obligation/status.rs:15` | RT line 137 |
| `chio.economy.state-batch.v1` | DELETE (section 9.34) | `chio-market/src/parametric/lifecycle.rs:5`, `chio-market/src/parametric/lifecycle.rs:414` | RT line 78 |
| `chio.market.auto-bind.v1` | Capability (D4) | `chio-market/src/lib.rs:53` | RT line 114 |
| `chio.market.bound-coverage.v1` | Capability (D4) | `chio-market/src/lib.rs:51` | RT line 115 |
| `chio.market.claim-adjudication.v1` | Capability (D4) | `chio-market/src/lib.rs:63` | RT line 116 |
| `chio.market.claim-dispute.v1` | Capability (D4) | `chio-market/src/lib.rs:61` | RT line 117 |
| `chio.market.claim-package.v1` | Capability (D4) | `chio-market/src/lib.rs:57` | RT line 118 |
| `chio.market.claim-payout-instruction.v1` | Capability (D4) | `chio-market/src/lib.rs:66` | RT line 119 |
| `chio.market.claim-payout-receipt.v1` | Capability (D4) | `chio-market/src/lib.rs:69` | RT line 120 |
| `chio.market.claim-response.v1` | Capability (D4) | `chio-market/src/lib.rs:59` | RT line 121 |
| `chio.market.claim-settlement-instruction.v1` | Capability (D4) | `chio-market/src/lib.rs:72` | RT line 122 |
| `chio.market.claim-settlement-receipt.v1` | Capability (D4) | `chio-market/src/lib.rs:75` | RT line 123 |
| `chio.market.placement.v1` | Capability (D4) | `chio-market/src/lib.rs:49` | RT line 124 |
| `chio.market.pricing-authority.v1` | Capability (D4) | `chio-market/src/lib.rs:47` | RT line 125 |
| `chio.market.provider.v1` | Capability (D4) | `chio-market/src/lib.rs:37` | RT line 126 |
| `chio.market.quote-request.v1` | Capability (D4) | `chio-market/src/lib.rs:43` | RT line 127 |
| `chio.market.quote-response.v1` | Capability (D4) | `chio-market/src/lib.rs:45` | RT line 128 |
| `chio.parametric.contest.v1` | DELETE (section 9.34) | `chio-market/src/parametric/claim.rs:17` | RT line 139 |
| `chio.parametric.evidence-source-checkpoint.v1` | DELETE (section 9.34) | `chio-market/src/parametric/evidence.rs:15`, `chio-market/src/parametric/evidence.rs:16` | RT line 140 |
| `chio.parametric.payout-intent.v1` | DELETE (section 9.34) | `chio-market/src/parametric/claim.rs:18` | RT line 141 |
| `chio.parametric.policy.v1` | DELETE (section 9.34) | `chio-market/src/parametric.rs:23` | RT line 142 |
| `chio.receipt.v1` | Receipt | `chio-market/src/insurance_flow.rs:42`, `chio-market/src/insurance_flow.rs:813` | w1b line 136 |
| `chio.anchor-inclusion-proof.v1` | DELETE (section 9.34) | `chio-web3/src/anchors.rs:19` | RT line 39 |
| `chio.checkpoint_statement.v1` | Checkpoint | `chio-web3/src/anchors.rs:18` | w1b line 141 |
| `chio.key-binding-certificate.v1` | Subject | `chio-web3/src/identity.rs:7` | w1b line 339 |
| `chio.oracle-conversion-evidence.v1` | DELETE (section 9.34) | `chio-web3/src/anchors.rs:20` | RT line 138 |
| `chio.public-settlement-verifier-report.v1` | DELETE (section 9.34) | `chio-web3/src/settlement_proof.rs:22` | RT line 174 |
| `chio.web3-settlement-dispatch.v1` | DELETE (section 9.34) | `chio-web3/src/settlement.rs:24` | RT line 229 |
| `chio.web3-settlement-execution-receipt.v1` | DELETE (section 9.34) | `chio-web3/src/settlement.rs:25` | RT line 230 |
| `chio.web3-settlement-proof-bundle.v1` | DELETE (section 9.34) | `chio-web3/src/settlement_proof.rs:19` | RT line 231 |
| `chio.autonomous-comparison-report.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:17` | RT line 42 |
| `chio.autonomous-drift-report.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:18` | RT line 43 |
| `chio.autonomous-execution-decision.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:15` | RT line 44 |
| `chio.autonomous-pricing-authority-envelope.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:10` | RT line 45 |
| `chio.autonomous-pricing-decision.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:11` | RT line 46 |
| `chio.autonomous-pricing-input.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:8` | RT line 47 |
| `chio.autonomous-rollback-plan.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:16` | RT line 48 |
| `chio.capital-pool-optimization.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:12` | RT line 65 |
| `chio.capital-pool-simulation-report.v1` | DELETE (section 9.34) | `chio-autonomy/src/model.rs:14` | RT line 66 |
| `chio.runtime-attestation-evidence.v1` | AttestationAuthority | verify `chio-appraisal/src/attestation_verification.rs:36-53` | RT line 190 |
| `chio.registry.governance-case.v1` | GovernanceAuthority (D4) | verify `chio-open-market/src/authority.rs:44-47` (constant in `chio-governance`) | RT line 176 |
| `chio.registry.governance-charter.v1` | GovernanceAuthority (D4) | verify `chio-open-market/src/authority.rs:31-36` (constant in `chio-governance`) | RT line 177 |
| `chio.economy.anchor-view.v1` | DELETE (section 9.34) | `seal` calls in `chio-credit/tests` (RT line 76); verifier in `chio-core-types` | RT line 76 |

Delete (spec `CHIO-PQ-1.md` section 9.34) with code in these crates:
- live (lead ruling): `chio.marketplace.listing-pricing-hint.v1` under Subject. Only `chio-listing`'s `discovery::search` and its pricing-hint verifier branch (`:315`) are deleted.
- delete: `chio.finding-status-operator-authorization.v1` (`chio-finding/src/status.rs:37`). RT line 100 (verifier and envelope field are in `chio-cli` and `chio-transaction-passport`).
- delete: `chio.runtime-attestation.reference-values.v1` (`chio-appraisal/src/types.rs:45`; `src/descriptor.rs:90-111`), `chio.runtime-attestation.trust-bundle.v1` (`types.rs:47`; `descriptor.rs:148-172`), `chio.runtime-attestation.verifier-descriptor.v1` (`types.rs:43`; `descriptor.rs:28-66`). RT lines 193-195.
- delete: `chio.obligation.status-proof.v1` (`chio-credit/src/obligation/status.rs:15`; signer `:572-581`, verifier `:737-753`). RT line 137.
- delete: `chio.economy.anchor-view.v1`: signed only in `chio-credit/tests` (RT line 76); code in `chio-core-types` and `chio-settle`.
- delete: `chio.parametric.contest.v1` (`chio-market/src/parametric/claim.rs:17`; verifier `:644-657`), `chio.parametric.evidence-source-checkpoint.v1` (`src/parametric/evidence.rs:15`; `:608-616`), `chio.parametric.payout-intent.v1` (`claim.rs:18`; `:1144-1165`), `chio.parametric.policy.v1` (`src/parametric.rs:23`; `:478-489`). RT lines 139-142.
- delete: `chio.oracle-conversion-evidence.v1` (`chio-web3/src/anchors.rs:20`; signer `:217-263`; verifier `src/settlement_proof.rs:110-116`). RT line 138.
- delete: `chio.anchor-inclusion-proof.v1` (`chio-web3/src/anchors.rs:19`; built in `chio-anchor`). RT line 39.
- delete: `chio.public-settlement-verifier-report.v1` (`chio-web3/src/settlement_proof.rs:22`, `:132-133`). RT line 174.
- delete: `chio.web3-settlement-dispatch.v1` (`chio-web3/src/settlement.rs:24`, `:96, 155`), `chio.web3-settlement-execution-receipt.v1` (`settlement.rs:25`; built in `chio-settle/src/evm/finalize.rs:60, 97`). RT lines 229-230; the execution record survives unsigned (RT line 421).
- delete: `chio.web3-settlement-proof-bundle.v1` (`chio-web3/src/settlement_proof.rs:19`; verifier `:197-222` and `trusted_bundle_signer_keys`). RT line 231.
- delete: the nine `chio-autonomy` ids (`src/model.rs:8-18`): `chio.autonomous-comparison-report.v1`, `-drift-report`, `-execution-decision`, `-pricing-authority-envelope`, `-pricing-decision`, `-pricing-input`, `-rollback-plan`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`. RT lines 42-48, 65-66.
- Live (lead ruling, after this skeleton's first draft): `chio.marketplace.bid-request.v1` and `chio.marketplace.accepted-bid.v1` (Subject), `chio.marketplace.ask-response.v1` (Capability), `chio.marketplace.reservation-receipt.v1` (FindingPool), signed on the mounted finding purchase route (`POST /v1/findings/{id}/purchase`; `chio-open-market/src/bidding.rs:33-42`).
- `chio-web3/src/review_thread_tests.rs:206` names `chio.anchor-proof-bundle.v1` (deleted; code in `chio-anchor`, `w4-sweep`).

Schema strings in these crates that are not in the registry dump (not registered signed-artifact ids), 108: `chio.fincred.verifier-policy.v1` (`chio-fincred/src/lib.rs:30`), `chio.marketplace.compare.v1` (`chio-listing/src/discovery.rs:36`), `chio.marketplace.search.v1` (`chio-listing/src/discovery.rs:33`), `chio.outcome.verdict.v1` (`chio-listing/src/outcome/verdict.rs:13`), `chio.registry.listing-report.v1` (`chio-listing/src/listing.rs:15`), `chio.registry.search.v1` (`chio-listing/src/listing.rs:16`), `chio.finding.effect.seller-impair.v1` (`chio-finding/src/challenge_enforcement.rs:46`), `chio.finding.purchase-context.v1` (`chio-finding/src/purchase_context.rs:25`), `chio.finding.recovery-context.v1` (`chio-finding/src/recovery_context.rs:15`), `chio.finding.replay-observation.v1` (`chio-finding/src/replay_observation.rs:23`), `chio.finding.replay-recipe-input.v1` (`chio-finding/src/recipe.rs:24`), `chio.finding.status-proof-input.v1` (`chio-finding/src/status.rs:40`), `chio.fiscal.activation.id.v1` (`chio-fiscal/src/lifecycle/activation.rs:26`), `chio.fiscal.approval-set.digest.v1` (`chio-fiscal/src/lifecycle/activation.rs:27`), `chio.fiscal.approval.id.v1` (`chio-fiscal/src/lifecycle/activation.rs:25`), `chio.fiscal.charter.id.v1` (`chio-fiscal/src/fiscal.rs:14`), `chio.fiscal.consumer-readiness.id.v1` (`chio-fiscal/src/lifecycle/readiness.rs:14`), `chio.fiscal.continuity-advance-proof.v1` (`chio-fiscal/src/lifecycle/continuity.rs:27`), `chio.fiscal.continuity-checkpoint.id.v1` (`chio-fiscal/src/lifecycle/continuity.rs:26`), `chio.fiscal.genesis-policy.id.v1` (`chio-fiscal/src/lifecycle/proposal.rs:20`), `chio.fiscal.genesis-policy.v1` (`chio-fiscal/src/lifecycle/proposal.rs:17`), `chio.fiscal.proposal-admission.id.v1` (`chio-fiscal/src/lifecycle/proposal.rs:22`), `chio.fiscal.proposal.id.v1` (`chio-fiscal/src/lifecycle/proposal.rs:21`), `chio.fiscal.runtime-adapter-registry.v1` (`chio-fiscal/src/lifecycle/readiness.rs:15`), `chio.fiscal.schedule.id.v1` (`chio-fiscal/src/fiscal.rs:15`), `chio.runtime-attestation.appraisal-artifact-inventory.v1` (`chio-appraisal/src/types.rs:33`), `chio.runtime-attestation.appraisal-artifact.v1` (`chio-appraisal/src/types.rs:29`), `chio.runtime-attestation.appraisal-import-report.v1` (`chio-appraisal/src/types.rs:41`), `chio.runtime-attestation.appraisal.v1` (`chio-appraisal/src/types.rs:27`), `chio.runtime-attestation.aws-nitro-attestation.v1` (`chio-appraisal/src/types.rs:17`), `chio.runtime-attestation.azure-maa.jwt.v1` (`chio-appraisal/src/types.rs:16`), `chio.runtime-attestation.enterprise-verifier.json.v1` (`chio-appraisal/src/types.rs:21`), `chio.runtime-attestation.google-confidential-vm.jwt.v1` (`chio-appraisal/src/types.rs:19`), `chio.runtime-attestation.normalized-claim-vocabulary.v1` (`chio-appraisal/src/types.rs:35`), `chio.runtime-attestation.reason-taxonomy.v1` (`chio-appraisal/src/types.rs:37`), `chio.finding.audit-selection.weighted-draw.v1` (`chio-open-market/src/finding_audit.rs:45`), `chio.finding.payment-operation.v1` (`chio-open-market/src/purchase_verification.rs:31`), `chio.finding.pheromone-indicator.v1` (`chio-open-market/src/finding_pheromone.rs:29`), `chio.finding.purchase-intent.v1` (`chio-open-market/src/purchase_verification.rs:28`), `chio.underwriting.appeal.v1` (`chio-underwriting/src/lib.rs:68`), `chio.underwriting.compliance-evidence.v1` (`chio-underwriting/src/lib.rs:60`), `chio.underwriting.decision-policy.default.v1` (`chio-underwriting/src/lib.rs:64`), `chio.underwriting.decision-policy.v1` (`chio-underwriting/src/lib.rs:62`), `chio.underwriting.decision-report.v1` (`chio-underwriting/src/lib.rs:65`), `chio.underwriting.simulation-report.v1` (`chio-underwriting/src/lib.rs:66`), `chio.underwriting.taxonomy.v1` (`chio-underwriting/src/lib.rs:61`), `chio.clearing.lifecycle-replay.v1` (`chio-credit/src/clearing/lifecycle/replay.rs:12`, `chio-credit/src/clearing/lifecycle/replay.rs:13`), `chio.clearing.round-lifecycle.v1` (`chio-credit/src/clearing/lifecycle.rs:31`), `chio.clearing.round-transition-proof.v1` (`chio-credit/src/clearing/lifecycle.rs:32`), `chio.credit.backtest-report.v1` (`chio-credit/src/lib.rs:90`), `chio.credit.bond-list.v1` (`chio-credit/src/lib.rs:86`), `chio.credit.bond-report.v1` (`chio-credit/src/lib.rs:84`), `chio.credit.bonded-execution-control-policy.default.v1` (`chio-credit/src/credit/capital_and_execution/bonded_execution.rs:39`), `chio.credit.bonded-execution-simulation-report.v1` (`chio-credit/src/lib.rs:99`), `chio.credit.facility-list.v1` (`chio-credit/src/lib.rs:83`), `chio.credit.facility-report.v1` (`chio-credit/src/lib.rs:81`), `chio.credit.loss-lifecycle-list.v1` (`chio-credit/src/lib.rs:89`), `chio.credit.loss-lifecycle-report.v1` (`chio-credit/src/lib.rs:87`), `chio.factor.assignment-authorization-set.v1` (`chio-credit/src/factor/authorization.rs:1007`), `chio.factor.assignment-offer.v1` (`chio-credit/src/factor/mod.rs:18`), `chio.factor.discount-quote.v1` (`chio-credit/src/factor/mod.rs:19`), `chio.factor.normalized-assignment-request.v1` (`chio-credit/src/factor/mod.rs:16`), `chio.factor.receivable-claim.v1` (`chio-credit/src/factor/mod.rs:17`), `chio.fincred.exposure-decision-member.v1` (`chio-credit/src/financial_credentials.rs:37`), `chio.fincred.exposure-receipt-member.v1` (`chio-credit/src/financial_credentials.rs:36`), `chio.obligation.assignment-cas.v1` (`chio-credit/src/obligation/status.rs:18`), `chio.obligation.assignment-operation-snapshot.v1` (`chio-credit/src/obligation/status.rs:17`), `chio.obligation.atom.v1` (`chio-credit/src/obligation.rs:14`), `chio.obligation.disposition.v1` (`chio-credit/src/obligation.rs:15`), `chio.obligation.id.v1` (`chio-credit/src/obligation.rs:18`), `chio.obligation.settlement-lifecycle.v1` (`chio-credit/src/obligation/status.rs:14`), `chio.insurance.claim.v1` (`chio-market/src/insurance_flow.rs:52`), `chio.market.claim-workflow-list.v1` (`chio-market/src/lib.rs:77`), `chio.market.insurance-policy.v1` (`chio-market/src/insurance_flow.rs:770`), `chio.market.provider-list.v1` (`chio-market/src/lib.rs:39`), `chio.market.provider-resolution.v1` (`chio-market/src/lib.rs:41`), `chio.market.workflow-list.v1` (`chio-market/src/lib.rs:55`), `chio.parametric.claim-opening-proof.v1` (`chio-market/src/parametric/lifecycle.rs:22`), `chio.parametric.claim-opening-state.v1` (`chio-market/src/parametric/lifecycle.rs:20`), `chio.parametric.claim-record.v1` (`chio-market/src/parametric/claim.rs:16`), `chio.parametric.claim.id.v1` (`chio-market/src/parametric.rs:25`), `chio.parametric.contest.id.v1` (`chio-market/src/parametric/claim.rs:20`), `chio.parametric.evidence-range.v1` (`chio-market/src/parametric.rs:27`), `chio.parametric.fired-trigger-record.v1` (`chio-market/src/parametric/lifecycle.rs:21`), `chio.parametric.payout-action.v1` (`chio-market/src/parametric/claim.rs:30`), `chio.parametric.payout-binding.v1` (`chio-market/src/parametric/claim.rs:19`), `chio.parametric.payout-capital-instruction.id.v1` (`chio-market/src/parametric/claim.rs:29`), `chio.parametric.payout-destination-account.v1` (`chio-market/src/parametric/claim.rs:23`), `chio.parametric.payout-effect-idempotency.v1` (`chio-market/src/parametric/claim.rs:34`), `chio.parametric.payout-intent.id.v1` (`chio-market/src/parametric/claim.rs:21`), `chio.parametric.payout-preparation-binding.v1` (`chio-market/src/parametric/claim.rs:27`), `chio.parametric.payout-source-account.v1` (`chio-market/src/parametric/claim.rs:25`), `chio.parametric.payout-target-qualification.v1` (`chio-market/src/parametric/claim.rs:32`), `chio.parametric.selected-member-root.v1` (`chio-market/src/parametric/evidence.rs:17`), `chio.parametric.trigger-instance.v1` (`chio-market/src/parametric.rs:24`), `chio.parametric.trigger-predicate.v1` (`chio-market/src/parametric.rs:26`), `chio.anchor.control-state.v1` (`chio-web3/src/anchors.rs:22`), `chio.anchor.control-trace.v1` (`chio-web3/src/anchors.rs:23`), `chio.link.control-state.v1` (`chio-web3/src/settlement.rs:26`), `chio.link.control-trace.v1` (`chio-web3/src/settlement.rs:27`), `chio.settle.control-state.v1` (`chio-web3/src/settlement.rs:28`), `chio.settle.control-trace.v1` (`chio-web3/src/settlement.rs:29`), `chio.web3-chain-configuration.v1` (`chio-web3/src/chain.rs:8`), `chio.web3-contract-package.v1` (`chio-web3/src/contracts.rs:8`), `chio.web3-qualification-matrix.v1` (`chio-web3/src/qualification.rs:9`), `chio.web3-settlement-dispute.v1` (`chio-web3/src/settlement_proof.rs:20`), `chio.web3-trust-profile.v1` (`chio-web3/src/trust_profile.rs:9`), `chio.autonomous-qualification-matrix.v1` (`chio-autonomy/src/model.rs:20`).

## 5. Doc references

The 272 lines of `deleted-id-doc-references.md` for the deleted ids above (the four marketplace bidding ids are not in that file, which calls them live), grouped by file, with the matching line range of `deleted-id-doc-references.md` in parentheses. Generated files are regenerated by the deleting card; prose outside `spec/PROTOCOL.md` and the IETF draft is chio-docs'.

- `docs/architecture/transparency/GAP-ANALYSIS.md` lines 51: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:23`)
- `docs/architecture/transparency/README.md` lines 214: `chio.anchor-inclusion-proof.v1` (`deleted-id-doc-references.md:28`)
- `docs/security/toolchain/wire-schema-duplicates.md` lines 49, 57, 292, 737, 742, 747, 777, 1037: `chio.anchor-inclusion-proof.v1`, `chio.obligation.status-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.parametric.policy.v1`, `chio.public-settlement-verifier-report.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:39-92`)
- `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json` lines 2, 49: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:95-96`)
- `docs/standards/CHIO_ANCHOR_PROFILE.md` lines 45: `chio.anchor-inclusion-proof.v1` (`deleted-id-doc-references.md:97`)
- `docs/standards/CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json` lines 4, 51: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:99-100`)
- `docs/standards/CHIO_AUTONOMOUS_COMPARISON_REPORT_EXAMPLE.json` lines 2: `chio.autonomous-comparison-report.v1` (`deleted-id-doc-references.md:101`)
- `docs/standards/CHIO_AUTONOMOUS_DRIFT_REPORT_EXAMPLE.json` lines 2, 27, 45: `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-rollback-plan.v1` (`deleted-id-doc-references.md:102-104`)
- `docs/standards/CHIO_AUTONOMOUS_EXECUTION_EXAMPLE.json` lines 2: `chio.autonomous-execution-decision.v1` (`deleted-id-doc-references.md:105`)
- `docs/standards/CHIO_AUTONOMOUS_PRICING_AUTHORITY_ENVELOPE.json` lines 2: `chio.autonomous-pricing-authority-envelope.v1` (`deleted-id-doc-references.md:106`)
- `docs/standards/CHIO_AUTONOMOUS_PRICING_DECISION_EXAMPLE.json` lines 2, 6, 82: `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1` (`deleted-id-doc-references.md:107-109`)
- `docs/standards/CHIO_AUTONOMOUS_PRICING_PROFILE.md` lines 8, 9, 10, 11, 12, 13, 14, 15, 16: `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1` (`deleted-id-doc-references.md:110-118`)
- `docs/standards/CHIO_CAPITAL_POOL_OPTIMIZATION_EXAMPLE.json` lines 2: `chio.capital-pool-optimization.v1` (`deleted-id-doc-references.md:121`)
- `docs/standards/CHIO_CAPITAL_POOL_SIMULATION_EXAMPLE.json` lines 2, 8, 56: `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1` (`deleted-id-doc-references.md:122-124`)
- `docs/standards/CHIO_CCIP_PROFILE.md` lines 19: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:125`)
- `docs/standards/CHIO_PORTABLE_TRUST_PROFILE.md` lines 220: `chio.runtime-attestation.trust-bundle.v1` (`deleted-id-doc-references.md:137`)
- `docs/standards/CHIO_SETTLE_PROFILE.md` lines 44: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:140`)
- `docs/standards/CHIO_WEB3_PROFILE.md` lines 74, 75, 76, 77: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:141-144`)
- `docs/standards/CHIO_WEB3_SETTLEMENT_DISPATCH_EXAMPLE.json` lines 2: `chio.web3-settlement-dispatch.v1` (`deleted-id-doc-references.md:145`)
- `docs/standards/CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` lines 2, 6, 145, 192, 260: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:146-150`)
- `spec/CHIO-PQ-1.md` lines 1236, 1310, 1311, 1312, 1313, 1314, 1318, 1320, 1320, 1321, 1322, 1323, 1323, 1324, 1324, 1325, 1331, 1333, 1333, 1360, 1369: `chio.anchor-inclusion-proof.v1`, `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.finding-status-operator-authorization.v1`, `chio.obligation.status-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`, `chio.public-settlement-verifier-report.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:151-286`)
- `spec/PROTOCOL.md` lines 4578, 5138, 5190, 5191, 5192, 5193, 5232, 5255, 5257, 5262, 5262, 5300, 5301, 5302, 5303, 5304, 5305, 5306, 5307, 5308, 5194, 5233, 5258: `chio.anchor-inclusion-proof.v1`, `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.oracle-conversion-evidence.v1`, `chio.public-settlement-verifier-report.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:325-1299`)
- `spec/schemas/chio-economy/obligation-status-proof.v1.json` lines 38: `chio.obligation.status-proof.v1` (`deleted-id-doc-references.md:380`)
- `spec/schemas/chio-oracle/v1/conversion-evidence.schema.json` lines 25: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:400`)
- `spec/schemas/chio-parametric/v1/defs.schema.json` lines 177: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:401`)
- `spec/schemas/chio-web3/v1/anchor-inclusion-proof.schema.json` lines 15: `chio.anchor-inclusion-proof.v1` (`deleted-id-doc-references.md:445`)
- `spec/schemas/chio-web3/v1/public-settlement-verifier-report.schema.json` lines 23: `chio.public-settlement-verifier-report.v1` (`deleted-id-doc-references.md:447`)
- `spec/schemas/chio-web3/v1/settlement-dispatch.schema.json` lines 26: `chio.web3-settlement-dispatch.v1` (`deleted-id-doc-references.md:448`)
- `spec/schemas/chio-web3/v1/settlement-execution-receipt.schema.json` lines 18: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:449`)
- `spec/schemas/chio-web3/v1/settlement-proof-bundle.schema.json` lines 25, 637, 669: `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:450-452`)
- `spec/schemas/chio-wire/v1/README.md` lines 80, 81, 82, 83, 84, 85, 86, 96, 97, 194, 296, 307, 309, 310, 359, 400: `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.finding-status-operator-authorization.v1`, `chio.obligation.status-proof.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:460-543`)
- `spec/schemas/chio-wire/v1/economy/autonomous-comparison-report.schema.json` lines 64: `chio.autonomous-comparison-report.v1` (`deleted-id-doc-references.md:556`)
- `spec/schemas/chio-wire/v1/economy/autonomous-drift-report.schema.json` lines 217: `chio.autonomous-drift-report.v1` (`deleted-id-doc-references.md:557`)
- `spec/schemas/chio-wire/v1/economy/autonomous-execution-decision.schema.json` lines 111: `chio.autonomous-execution-decision.v1` (`deleted-id-doc-references.md:558`)
- `spec/schemas/chio-wire/v1/economy/autonomous-pricing-authority-envelope.schema.json` lines 131: `chio.autonomous-pricing-authority-envelope.v1` (`deleted-id-doc-references.md:559`)
- `spec/schemas/chio-wire/v1/economy/autonomous-pricing-decision.schema.json` lines 442: `chio.autonomous-pricing-decision.v1` (`deleted-id-doc-references.md:560`)
- `spec/schemas/chio-wire/v1/economy/autonomous-pricing-input.schema.json` lines 108: `chio.autonomous-pricing-input.v1` (`deleted-id-doc-references.md:561`)
- `spec/schemas/chio-wire/v1/economy/autonomous-rollback-plan.schema.json` lines 41: `chio.autonomous-rollback-plan.v1` (`deleted-id-doc-references.md:562`)
- `spec/schemas/chio-wire/v1/economy/capital-pool-optimization.schema.json` lines 105: `chio.capital-pool-optimization.v1` (`deleted-id-doc-references.md:563`)
- `spec/schemas/chio-wire/v1/economy/capital-pool-simulation-report.schema.json` lines 339: `chio.capital-pool-simulation-report.v1` (`deleted-id-doc-references.md:564`)
- `spec/schemas/chio-wire/v1/economy/obligation-status-proof-body.schema.json` lines 4, 94: `chio.obligation.status-proof.v1` (`deleted-id-doc-references.md:571-572`)
- `spec/schemas/chio-wire/v1/parametric/contest.schema.json` lines 55: `chio.parametric.contest.v1` (`deleted-id-doc-references.md:602`)
- `spec/schemas/chio-wire/v1/parametric/parametric-policy-body.schema.json` lines 4, 185: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:604-605`)
- `spec/schemas/chio-wire/v1/parametric/payout-intent.schema.json` lines 631: `chio.parametric.payout-intent.v1` (`deleted-id-doc-references.md:606`)
- `spec/schemas/chio-wire/v1/runtime-attestation/trust-bundle.schema.json` lines 188: `chio.runtime-attestation.trust-bundle.v1` (`deleted-id-doc-references.md:653`)
- `spec/schemas/chio-wire/v1/web3/web3-settlement-proof-bundle-body.schema.json` lines 4, 806: `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:681-682`)
- `spec/schemas/registry.json` lines 14, 1167, 1173, 1179, 1185, 2366, 2372, 2378, 2384, 2390, 2396, 2402, 2468, 2474, 3111, 3768, 3845, 3857, 3863, 4180, 4442: `chio.anchor-inclusion-proof.v1`, `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.finding-status-operator-authorization.v1`, `chio.obligation.status-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`, `chio.public-settlement-verifier-report.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:685-824`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-comparison-report.v1/captured-1.json` lines 16: `chio.autonomous-comparison-report.v1` (`deleted-id-doc-references.md:837`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-drift-report.v1/captured-1.json` lines 17, 54, 61: `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-rollback-plan.v1` (`deleted-id-doc-references.md:838-840`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-execution-decision.v1/captured-1.json` lines 32: `chio.autonomous-execution-decision.v1` (`deleted-id-doc-references.md:841`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-pricing-authority-envelope.v1/captured-1.json` lines 37: `chio.autonomous-pricing-authority-envelope.v1` (`deleted-id-doc-references.md:842`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-pricing-decision.v1/captured-1.json` lines 38, 149, 160: `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1` (`deleted-id-doc-references.md:843-845`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-pricing-input.v1/captured-1.json` lines 56: `chio.autonomous-pricing-input.v1` (`deleted-id-doc-references.md:846`)
- `spec/schemas/signed-artifact-examples/chio.autonomous-rollback-plan.v1/captured-1.json` lines 12: `chio.autonomous-rollback-plan.v1` (`deleted-id-doc-references.md:847`)
- `spec/schemas/signed-artifact-examples/chio.capital-pool-optimization.v1/captured-1.json` lines 38: `chio.capital-pool-optimization.v1` (`deleted-id-doc-references.md:852`)
- `spec/schemas/signed-artifact-examples/chio.capital-pool-simulation-report.v1/captured-1.json` lines 39, 87, 116: `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1` (`deleted-id-doc-references.md:853-855`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-2.json` lines 159, 323: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:860-861`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-3.json` lines 166, 338: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:873-874`)
- `spec/schemas/signed-artifact-examples/chio.obligation.status-proof.v1/captured-1.json` lines 21: `chio.obligation.status-proof.v1` (`deleted-id-doc-references.md:914`)
- `spec/schemas/signed-artifact-examples/chio.obligation.status-proof.v1/captured-2.json` lines 21: `chio.obligation.status-proof.v1` (`deleted-id-doc-references.md:915`)
- `spec/schemas/signed-artifact-examples/chio.oracle-conversion-evidence.v1/captured-1.json` lines 15: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:916`)
- `spec/schemas/signed-artifact-examples/chio.parametric.contest.v1/captured-1.json` lines 15: `chio.parametric.contest.v1` (`deleted-id-doc-references.md:917`)
- `spec/schemas/signed-artifact-examples/chio.parametric.payout-intent.v1/captured-1.json` lines 170: `chio.parametric.payout-intent.v1` (`deleted-id-doc-references.md:919`)
- `spec/schemas/signed-artifact-examples/chio.parametric.policy.v1/captured-1.json` lines 43: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:920`)
- `spec/schemas/signed-artifact-examples/chio.parametric.policy.v1/captured-2.json` lines 42: `chio.parametric.policy.v1` (`deleted-id-doc-references.md:921`)
- `spec/schemas/signed-artifact-examples/chio.runtime-attestation.trust-bundle.v1/captured-1.json` lines 50: `chio.runtime-attestation.trust-bundle.v1` (`deleted-id-doc-references.md:953`)
- `spec/schemas/signed-artifact-examples/chio.runtime-attestation.trust-bundle.v1/captured-2.json` lines 29: `chio.runtime-attestation.trust-bundle.v1` (`deleted-id-doc-references.md:955`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-1.json` lines 157, 272, 327, 416, 445, 447: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:979-984`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-2.json` lines 159, 274, 316, 405, 434, 437: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:985-990`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-3.json` lines 157, 339, 381, 470, 499, 501: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:991-996`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-4.json` lines 127, 242, 284, 373, 402, 404: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:997-1002`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-5.json` lines 178, 293, 335, 424, 453, 455: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1003-1008`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-6.json` lines 139, 254, 296, 384, 412, 414: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1009-1014`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-7.json` lines 157, 272, 300: `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1015-1017`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-8.json` lines 185, 300, 343, 432, 461, 463: `chio.anchor-inclusion-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1018-1023`)
- `spec/schemas/signed-artifact-schemas.json` lines 101, 108, 115, 122, 129, 136, 143, 232, 239, 1653, 3027, 3031, 3115, 3129, 3136, 3140, 3594, 3919, 3923: `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.finding-status-operator-authorization.v1`, `chio.obligation.status-proof.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1032-1144`)
- `spec/wire-schemas.lock` lines 258, 408, 413, 418, 423, 428, 433, 443, 748, 753, 1978, 3673, 3693, 3783, 3833, 3853, 4593, 5153, 5998, 6008, 6013: `chio.anchor-inclusion-proof.v1`, `chio.autonomous-comparison-report.v1`, `chio.autonomous-drift-report.v1`, `chio.autonomous-execution-decision.v1`, `chio.autonomous-pricing-authority-envelope.v1`, `chio.autonomous-pricing-decision.v1`, `chio.autonomous-pricing-input.v1`, `chio.autonomous-rollback-plan.v1`, `chio.capital-pool-optimization.v1`, `chio.capital-pool-simulation-report.v1`, `chio.finding-status-operator-authorization.v1`, `chio.obligation.status-proof.v1`, `chio.oracle-conversion-evidence.v1`, `chio.parametric.contest.v1`, `chio.parametric.payout-intent.v1`, `chio.parametric.policy.v1`, `chio.public-settlement-verifier-report.v1`, `chio.runtime-attestation.trust-bundle.v1`, `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1`, `chio.web3-settlement-proof-bundle.v1` (`deleted-id-doc-references.md:1160-1288`)

## 6. Facts the skeleton could not settle

- **Wave of `chio-web3`.** The map puts `chio-web3` in `w2e` (wave 2, map line 143). `cutover-wave-items.md` line 64 (steward ruling) names "the wave 3 card for `chio-settle` and `chio-web3`" as owner of the binding-pin work, line 65 is headed "Wave 3, `chio-web3`", and the c5 paragraph (line 119) puts the registry-evidence deletion in `chio-web3` "in this wave" (wave 3). Which card does that work is not settled by the files read.
- **Order inside wave 2.** `chio-federation` (`w2d`) depends on `chio-listing` and `chio-open-market` (this card), and `chio-credit` (this card) depends on `chio-federation` (`w2d`). `w2e` cannot land as one step before or after `w2d`; the map does not say how the card is split.
- **Marketplace bidding ids.** RT lines 129-133 class `accepted-bid`, `ask-response`, `bid-request`, `reservation-receipt` as DELETE (D1), and RT line 420 deletes the purchase flow whole. Spec section 9.34 does not list them, `deleted-id-doc-references.md` (header) calls them live, and spec section 9.35 ("Finding-market purchase ids") says `accepted-bid` and `reservation-receipt` are signed on the live purchase route `POST /v1/findings/{id}/purchase` and asks chio-lead to assign roles "after the card w2e read" (owner: chio-lead, card w2e).
- `chio-open-market/src/fiscal_adapter.rs:301` signs with a fixed seed in a `pub` self-test function outside `#[cfg(test)]`. No card names it.
- Signers of `chio.credit.capital-authority-step-proof.v1`, `chio.credit.facility-bind.v1`, `chio.credit.iou-envelope.v1` and `chio.credit.receivable-iou-envelope.v1`: spec section 9.35 ("Subject ids not read") leaves them to the body freeze. Their sign sites are in `chio-credit` (section 2).
- FROST in `chio-credit` (240 lines) and `chio-market` (7): w2d line 237 gives them to "wave 2 economy leaves or later [U]"; what replaces each FROST use was not read.
- Which `chio.finding.*` ids carry a signature: w1b line 156 assigns the family to `Subject` [assumed]; section 4 lists those the crate names; the signers outside `sign_finding` and `sign_audit_seed_witness` were not traced.
- a1a (floors) and a8u (anchor pins) are not merged at `2949907fc5` (`ReceivableIouCryptoFloor` exists; `verify_anchor_inclusion_proof` takes no trusted set per `skel-w4-sweep.md` line 129).
- Test-only sites (section 2 counts; 471 in `chio-open-market`, 377 in `chio-credit`) were not read.
