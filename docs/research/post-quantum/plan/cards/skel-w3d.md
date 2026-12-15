# skel-w3d: `chio-core` and `chio-credentials` (owner card `w3d`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the two crates `crate-migration-order.md` assigns to `w3d` (card table line 32: wave 3, 2 crates, 147 hits, size M). Read with `git show`, `git grep` and `git ls-tree` on `origin/main`, one crate folder at a time. Nothing was built or run. `cards/README.md` line 173 names the card `w3d-core-credentials`.

## 1. Crates

| crate path | purpose | wave, map hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/core/chio-core` | "Core types for the Chio protocol" (`Cargo.toml`); `src/lib.rs:1-13`: re-exports `chio-core-types` and the economy and trust crates under one `chio_core::*` surface | 3, 25 hits (map line 145) | `w3d` | a1a (`Cargo.toml` 37, 44-45, 52-54; `src/lib.rs` 33-34, 178-179; deletes `tests/pq_kats.rs`, `tests/fixtures/pq/mldsa65_kat.json`, `tests/hybrid_canonical_roundtrip.rs`, `tests/golden/hybrid_signature_v1.json`; README 34, ARCHITECTURE 58, 70; a1a lines 61-69, 347-348, 441); a2 line 141 (dead `ed25519-dalek`, left to a1a); w1a line 210 ("Wave 3 fixes `chio-core` re-exports (`src/lib.rs:172-179`)"); w3a steward read D8 (`receipt_body_ref` "lands in the wave 3 `chio-core` work"); w3a section 5 (`chio-core` card must merge before w3a); w2a line 186 (receipt-log archive verification, "`chio-core` wave 3"); freeze-README T2-4, T2-6 (lines 101, 103) |
| `crates/trust/chio-credentials` | "Portable Chio reputation credentials and Agent Passport verification" (`Cargo.toml`) | 3, 122 hits (map line 147) | `w3d` | a1b (`src/portable_sd_jwt.rs` test 670-679, lines 671-675); a8q (`src/registry.rs:26-38`, "no edit", a8q lines 21, 78, 174); f2-control-plane-registry (discovery bodies `src/discovery.rs:67-71, 92-96, 133-137`; findings F1, F2, F8, F9; "wave 3 (`chio-credentials` ...: F1, F2, F9)", line 599); f2-trust-service-capability (financial bundle verifier `src/financial/validation.rs:344-361, 387-401, 416-442`, T2-7, line 848); w2b line 109 (callers that read a key out of a DID: `challenge.rs`, `cross_issuer.rs`, `financial.rs`, `financial/agent_passport.rs`, `financial/authority/*`); w1b line 156 (`Subject` row names `presentation.rs:21-22` and `registry.rs`); skel-w7-fuzz lines 34, 92-94 (`src/fuzz.rs`, owner not named) |

Workspace dependencies (map): `chio-core` depends on `chio-appraisal`, `chio-autonomy`, `chio-core-types`, `chio-credit`, `chio-federation`, `chio-governance`, `chio-listing`, `chio-market`, `chio-open-market`, `chio-underwriting`, `chio-web3`. `chio-credentials` depends on `chio-core`, `chio-credit`, `chio-did`, `chio-fincred`, `chio-reputation`, `chio-revocation-oracle`, `chio-security-types`. Map back edge (rule 4): `chio-web3-bindings` (`w2e`) needs `chio-core` in its tests. w3a section 5: "`chio-credentials` is not a dependency of `chio-kernel` on a1a".

Non-crypto dependencies that matter: `chio-core/Cargo.toml:37` `ed25519-dalek` (no use in `src/` or `benches/`; a1a deletes the line), `:44-45` features `pq` and `pq-kat`, `:52-54` `[[test]] pq_kats` with `required-features = ["pq-kat"]`. `chio-credentials/Cargo.toml`: `rand_core` with `getrandom`, `base64`, `sha2`, features `fuzz` and `dudect` (`tests/dudect/jwt_verify.rs` times `verify_chio_passport_jwt_vc_json`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `SigningAlgorithm::Ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` functions that check no signature (hash, ABI, WIT world, Kani, OTS, Merkle inclusion, manifest surface, provenance chain). "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions, and outside `src/fuzz.rs` (feature `fuzz`) and Kani files. Production rows are listed one per line and include function definitions as well as call sites. Test, fuzz and Kani sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types. Rows marked [R] were read by hand. For these two crates the renderer lists schema-string rows separately from signing rows (section 4 has them by id), and the counts line says so.

### `crates/core/chio-core`

No signer, verifier, key load or key generation in `src/` or `benches/` production code. The crate re-exports the classical API from `chio-core-types` [R]:

- `src/lib.rs:21` `pub use chio_core_types::crypto;`; `:33-34` `#[cfg(feature = "pq")] pub use chio_core_types::pq;`; `:39` `pub use chio_core_types::signed_artifact;`.
- `src/lib.rs:172-176`: `canonical_json_shared_bytes, sha256_hex, sign_shared_wrapped, sign_wrapped, sign_wrapped_for_identity, verify_exempt, verify_wrapped, verify_wrapped_bytes, Ed25519Backend, ExemptFormat, Keypair, PublicKey, SharedCanonicalBytes, Signature, SignedCanonicalPayload, SigningAlgorithm, SigningBackend, SigningMessage, SigningWrapper`.
- `src/lib.rs:178-179`: `#[cfg(feature = "pq")] pub use crypto::{HybridBackend, MlDsa65Backend};`.
- `src/lib.rs:349`: re-exports `verify_anchor_inclusion_proof`, `verify_checkpoint_statement` (from `chio-web3`); `:366` `validate_web3_identity_binding`, `verify_web3_identity_binding`, `SignedWeb3IdentityBinding`; `:290, 303` open-market `*_with_trusted_signers` functions.
- `src/lib.rs:389-402`: `signed_artifact::{built_in_signed_artifact_registry, is_supported_signed_artifact_schema, validate_signed_artifact_schema, SignedArtifactSchemaEntry, KNOWN_SIGNED_ARTIFACT_SCHEMAS, ...}` and 20 `CHIO_*_V1_SCHEMA` constants.
- `src/lib.rs` re-exports 120 `*_SCHEMA` constant names in all (grep of the file); 18 of them resolve to ids in section 9.34 (section 4).

Counts: 0 production signing, verifying or key rows; 15 production schema-string rows; 83 test, fuzz or Kani rows; 0 production lines naming Sigstore, Rekor or cosign.

Production signing, verifying or key rows: none found.

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `benches/core_primitives.rs` | test | 4 | 3 | 4 | 0 | 0 | 1 | `chio.receipt.v1` |
| `src/extension/tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 11 | `chio.checkpoint.v1`, `chio.extension-inventory.v9`, `chio.extension-manifest.v9`, `chio.extension-qualification-matrix.v9`, `chio.official-stack.v9`, `chio.receipt.v1` |
| `src/identity_network/tests.rs` | test | 0 | 0 | 0 | 0 | 0 | 7 | `chio.identity-interop-qualification-matrix.v9`, `chio.oid4vp-verifier-metadata.v1`, `chio.portable-trust-profile.v1`, `chio.public-identity-profile.v9`, `chio.public-verifier-discovery.v1`, `chio.public-wallet-directory-entry.v9`, `chio.public-wallet-routing-manifest.v9` |
| `src/standards.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 3 | `chio.governed-auth-binding.v9`, `chio.portable-claim-catalog.v9`, `chio.portable-identity-binding.v9` |
| `tests/hybrid_canonical_roundtrip.rs` | test | 2 | 1 | 7 | 0 | 6 | 1 | `chio.hybrid-signature.v1` |
| `tests/monetary_types.rs` | test | 1 | 2 | 0 | 2 | 0 | 0 |  |
| `tests/pq_kats.rs` | test | 1 | 0 | 2 | 0 | 0 | 0 |  |
| `tests/property_invariants.rs` | test | 2 | 4 | 4 | 0 | 1 | 0 |  |
| `tests/unknown_fields.rs` | test | 6 | 1 | 0 | 7 | 1 | 0 |  |

The 15 production schema-string rows are constants in `src/extension/mod.rs:23-28`, `src/identity_network/types.rs:5-10` and `src/standards.rs:5-7`; section 4 lists their ids (none is a registry id). The test rows are in files a1a deletes (`tests/hybrid_canonical_roundtrip.rs`, `tests/pq_kats.rs`) and in `benches/core_primitives.rs`, `tests/monetary_types.rs`, `tests/property_invariants.rs`, `tests/unknown_fields.rs` (they sign and verify with `Keypair`).

### `crates/trust/chio-credentials`

Counts: 157 production signing, verifying or key rows; 26 production schema-string rows; 340 test, fuzz or Kani rows; 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/challenge.rs:151` | `issue_reputation_credential_with_enterprise_identity` | key-load | from_public_key |  |
| `src/challenge.rs:153` | `issue_reputation_credential_with_enterprise_identity` | key-load/key-encoding | PublicKey,from_public_key,PublicKey::from_,PublicKey::from_hex |  |
| `src/challenge.rs:172` | `issue_reputation_credential_with_enterprise_identity` | sign | sign_wrapped | `REPUTATION_CREDENTIAL_SCHEMA` |
| `src/challenge.rs:180` | `issue_reputation_credential_with_enterprise_identity` | key-encoding | signature.to_hex |  |
| `src/challenge.rs:185` | `verify_reputation_credential` | verify | verify_reputation_credential |  |
| `src/challenge.rs:200` | `verify_reputation_credential` | key-encoding | public_key().to_hex |  |
| `src/challenge.rs:219` | `verify_reputation_credential` | key-encoding | Signature,Signature::from_hex | `REPUTATION_CREDENTIAL_SCHEMA` |
| `src/challenge.rs:220` | `verify_reputation_credential` | verify | verify_wrapped | `REPUTATION_CREDENTIAL_SCHEMA` |
| `src/challenge.rs:297` | `verify_agent_passport` | verify | verify_agent_passport |  |
| `src/challenge.rs:315` | `verify_agent_passport` | verify | verify_reputation_credential |  |
| `src/challenge.rs:414` | `evaluate_agent_passport` | verify | verify_agent_passport |  |
| `src/challenge.rs:497` | `verify_passport_presentation_challenge` | verify | verify_passport_presentation_challenge |  |
| `src/cross_issuer.rs:145` | `create_signed_cross_issuer_migration` | verify | verify_signed_cross_issuer_migration_body | `CROSS_ISSUER_MIGRATION_SCHEMA` |
| `src/cross_issuer.rs:147` | `create_signed_cross_issuer_migration` | sign | sign_wrapped | `CROSS_ISSUER_MIGRATION_SCHEMA` |
| `src/cross_issuer.rs:151` | `verify_signed_cross_issuer_migration` | verify | verify_signed_cross_issuer_migration |  |
| `src/cross_issuer.rs:155` | `verify_signed_cross_issuer_migration` | verify | verify_signed_cross_issuer_migration_body |  |
| `src/cross_issuer.rs:170` | `verify_signed_cross_issuer_migration` | verify | verify_wrapped | `CROSS_ISSUER_MIGRATION_SCHEMA` |
| `src/cross_issuer.rs:187` | `verify_cross_issuer_portfolio` | verify | verify_cross_issuer_portfolio | `CROSS_ISSUER_PORTFOLIO_SCHEMA` |
| `src/cross_issuer.rs:213` | `verify_cross_issuer_portfolio` | verify | verify_signed_cross_issuer_migration |  |
| `src/cross_issuer.rs:236` | `verify_cross_issuer_portfolio` | verify | verify_agent_passport |  |
| `src/cross_issuer.rs:406` | `verify_signed_cross_issuer_migration_body` | verify | verify_signed_cross_issuer_migration_body | `CROSS_ISSUER_MIGRATION_SCHEMA` |
| `src/discovery.rs:186` | `create_signed_public_issuer_discovery` | verify | verify_signed_public_issuer_discovery_body | `chio.public-issuer-discovery.v1` |
| `src/discovery.rs:187` | `create_signed_public_issuer_discovery` | sign | sign_wrapped | `chio.public-issuer-discovery.v1` |
| `src/discovery.rs:189` | `create_signed_public_issuer_discovery` | verify | verify_signed_public_issuer_discovery |  |
| `src/discovery.rs:193` | `verify_signed_public_issuer_discovery` | verify | verify_signed_public_issuer_discovery |  |
| `src/discovery.rs:196` | `verify_signed_public_issuer_discovery` | verify | verify_signed_public_issuer_discovery_body | `chio.public-issuer-discovery.v1` |
| `src/discovery.rs:197` | `verify_signed_public_issuer_discovery` | verify | verify_wrapped [R: verifies under `document.body.signer_public_key`; f2-control-plane-registry F1] | `chio.public-issuer-discovery.v1` |
| `src/discovery.rs:261` | `create_signed_public_verifier_discovery` | verify | verify_signed_public_verifier_discovery_body | `chio.public-verifier-discovery.v1` |
| `src/discovery.rs:262` | `create_signed_public_verifier_discovery` | sign | sign_wrapped | `chio.public-verifier-discovery.v1` |
| `src/discovery.rs:264` | `create_signed_public_verifier_discovery` | verify | verify_signed_public_verifier_discovery |  |
| `src/discovery.rs:268` | `verify_signed_public_verifier_discovery` | verify | verify_signed_public_verifier_discovery |  |
| `src/discovery.rs:271` | `verify_signed_public_verifier_discovery` | verify | verify_signed_public_verifier_discovery_body | `chio.public-verifier-discovery.v1` |
| `src/discovery.rs:272` | `verify_signed_public_verifier_discovery` | verify | verify_wrapped [R: same, verifier discovery] | `chio.public-verifier-discovery.v1` |
| `src/discovery.rs:327` | `create_signed_public_discovery_transparency` | verify | verify_signed_public_discovery_transparency_body | `chio.public-discovery-transparency.v1` |
| `src/discovery.rs:328` | `create_signed_public_discovery_transparency` | sign | sign_wrapped | `chio.public-discovery-transparency.v1` |
| `src/discovery.rs:330` | `create_signed_public_discovery_transparency` | verify | verify_signed_public_discovery_transparency |  |
| `src/discovery.rs:334` | `verify_signed_public_discovery_transparency` | verify | verify_signed_public_discovery_transparency |  |
| `src/discovery.rs:337` | `verify_signed_public_discovery_transparency` | verify | verify_signed_public_discovery_transparency_body | `chio.public-discovery-transparency.v1` |
| `src/discovery.rs:338` | `verify_signed_public_discovery_transparency` | verify | verify_wrapped [R: same, discovery transparency] | `chio.public-discovery-transparency.v1` |
| `src/discovery.rs:358` | `verify_signed_public_issuer_discovery_body` | verify | verify_signed_public_issuer_discovery_body | `chio.public-issuer-discovery.v1` |
| `src/discovery.rs:393` | `verify_signed_public_verifier_discovery_body` | verify | verify_signed_public_verifier_discovery_body | `chio.public-verifier-discovery.v1` |
| `src/discovery.rs:421` | `verify_signed_public_discovery_transparency_body` | verify | verify_signed_public_discovery_transparency_body | `chio.public-discovery-transparency.v1` |
| `src/financial.rs:298` | `issue_financial_credential` | key-load | from_public_key |  |
| `src/financial.rs:328` | `issue_financial_credential` | sign | sign_wrapped |  |
| `src/financial.rs:350` | `inspect_financial_credential_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/financial.rs:351` | `inspect_financial_credential_signature` | verify | verify_wrapped |  |
| `src/financial.rs:363` | `inspect_financial_credential_signature` | verify | verify_signature |  |
| `src/financial/agent_passport.rs:53` | `issue_financial_passport_source_manifest_with_trust_tier` | key-load | from_public_key |  |
| `src/financial/agent_passport.rs:95` | `issue_financial_passport_source_manifest_with_trust_tier` | sign | sign |  |
| `src/financial/agent_passport.rs:202` | `inspect_financial_passport_source_manifest_signature` | verify | verify_signature |  |
| `src/financial/agent_passport.rs:313` | `create_financial_passport_presentation_challenge` | key-load | from_public_key |  |
| `src/financial/agent_passport.rs:325` | `create_financial_passport_presentation_challenge` | sign | sign |  |
| `src/financial/agent_passport.rs:491` | `validate_presented_financial_agent_passport_contract` | verify | verify |  |
| `src/financial/agent_passport.rs:517` | `respond_to_financial_passport_presentation_challenge` | key-load | from_public_key |  |
| `src/financial/agent_passport.rs:533` | `respond_to_financial_passport_presentation_challenge` | sign | sign_wrapped | `FINANCIAL_PASSPORT_PRESENTATION_RESPONSE_SCHEMA_V1` |
| `src/financial/agent_passport.rs:546` | `respond_to_financial_passport_presentation_challenge` | key-encoding | signature.to_hex |  |
| `src/financial/agent_passport.rs:588` | `inspect_financial_passport_presentation_response` | key-encoding | Signature,Signature::from_hex | `FINANCIAL_PASSPORT_PRESENTATION_RESPONSE_SCHEMA_V1` |
| `src/financial/agent_passport.rs:589` | `inspect_financial_passport_presentation_response` | verify | verify_wrapped | `FINANCIAL_PASSPORT_PRESENTATION_RESPONSE_SCHEMA_V1` |
| `src/financial/agent_passport.rs:625` | `validate_financial_passport_presentation_challenge_contract` | verify | verify_signature |  |
| `src/financial/agent_passport.rs:689` | `validate_manifest_credential` | verify | verify_reputation_credential |  |
| `src/financial/agent_passport.rs:717` | `validate_manifest_credential_shape` | verify | verify_reputation_credential |  |
| `src/financial/authority/evaluation.rs:91` | `evaluate_financial_credentials` | verify | verify_signature |  |
| `src/financial/authority/evaluation.rs:130` | `evaluate_financial_credentials` | key-encoding | Signature,Signature::from_hex |  |
| `src/financial/authority/evaluation.rs:131` | `evaluate_financial_credentials` | verify | verify_wrapped |  |
| `src/financial/authority/evaluation.rs:219` | `verify_entry_activation_decision` | verify | verify_financial_cross_issuer_trust_pack |  |
| `src/financial/authority/evaluation.rs:254` | `verify_entry_activation_decision` | verify | verify_financial_cross_issuer_migration |  |
| `src/financial/authority/lifecycle.rs:309` | `sign_single_passport_lifecycle_snapshot` | sign | sign_single_passport_lifecycle_snapshot |  |
| `src/financial/authority/lifecycle.rs:351` | `sign_single_passport_lifecycle_snapshot` | sign | sign | `chio.financial.cross-issuer.lifecycle-result.v1` |
| `src/financial/authority/lifecycle.rs:371` | `sign_single_passport_lifecycle_snapshot` | sign | sign |  |
| `src/financial/authority/lifecycle.rs:375` | `sign_issuer_lifecycle_generation_pin` | sign | sign_issuer_lifecycle_generation_pin |  |
| `src/financial/authority/lifecycle.rs:401` | `sign_issuer_lifecycle_generation_pin` | sign | sign |  |
| `src/financial/authority/lifecycle.rs:404` | `sign_lifecycle_checkpoint_pin` | sign | sign_lifecycle_checkpoint_pin |  |
| `src/financial/authority/lifecycle.rs:434` | `sign_lifecycle_checkpoint_pin` | sign | sign |  |
| `src/financial/authority/lifecycle.rs:461` | `resolve_cross_issuer_lifecycle` | verify | verify_lifecycle_checkpoint |  |
| `src/financial/authority/lifecycle.rs:465` | `resolve_cross_issuer_lifecycle` | verify | verify_generation_pin |  |
| `src/financial/authority/lifecycle.rs:469` | `resolve_cross_issuer_lifecycle` | verify | verify_lifecycle_result |  |
| `src/financial/authority/lifecycle.rs:492` | `resolve_cross_issuer_lifecycle` | verify | verify_checkpoint_pin |  |
| `src/financial/authority/lifecycle.rs:509` | `verify_lifecycle_checkpoint` | verify | verify_lifecycle_checkpoint |  |
| `src/financial/authority/lifecycle.rs:530` | `verify_lifecycle_checkpoint` | verify | verify_signature |  |
| `src/financial/authority/lifecycle.rs:538` | `verify_generation_pin` | verify | verify_generation_pin |  |
| `src/financial/authority/lifecycle.rs:558` | `verify_generation_pin` | verify | verify_signature |  |
| `src/financial/authority/lifecycle.rs:566` | `verify_lifecycle_result` | verify | verify_lifecycle_result |  |
| `src/financial/authority/lifecycle.rs:595` | `verify_lifecycle_result` | verify | verify |  |
| `src/financial/authority/lifecycle.rs:607` | `verify_lifecycle_result` | verify | verify_signature |  |
| `src/financial/authority/lifecycle.rs:617` | `verify_checkpoint_pin` | verify | verify_checkpoint_pin |  |
| `src/financial/authority/lifecycle.rs:640` | `verify_checkpoint_pin` | verify | verify_signature |  |
| `src/financial/authority/trust/artifacts.rs:47` | `sign_entry_activation_decision` | sign | sign_entry_activation_decision |  |
| `src/financial/authority/trust/artifacts.rs:76` | `sign_entry_activation_decision` | sign | sign |  |
| `src/financial/authority/trust/artifacts.rs:79` | `sign_financial_cross_issuer_trust_pack` | sign | sign_financial_cross_issuer_trust_pack |  |
| `src/financial/authority/trust/artifacts.rs:95` | `sign_financial_cross_issuer_trust_pack` | sign | sign |  |
| `src/financial/authority/trust/artifacts.rs:98` | `verify_financial_cross_issuer_trust_pack` | verify | verify_financial_cross_issuer_trust_pack |  |
| `src/financial/authority/trust/artifacts.rs:114` | `verify_financial_cross_issuer_trust_pack` | verify | verify_signature |  |
| `src/financial/authority/trust/artifacts.rs:120` | `verify_financial_cross_issuer_trust_pack` | verify | verify_activation_decision_signature |  |
| `src/financial/authority/trust/artifacts.rs:135` | `sign_financial_cross_issuer_migration` | sign | sign_financial_cross_issuer_migration |  |
| `src/financial/authority/trust/artifacts.rs:158` | `sign_financial_cross_issuer_migration` | sign | sign |  |
| `src/financial/authority/trust/artifacts.rs:161` | `verify_financial_cross_issuer_migration` | verify | verify_financial_cross_issuer_migration |  |
| `src/financial/authority/trust/artifacts.rs:182` | `verify_financial_cross_issuer_migration` | verify | verify_signature |  |
| `src/financial/authority/trust/artifacts.rs:190` | `verify_activation_decision_signature` | verify | verify_activation_decision_signature |  |
| `src/financial/authority/trust/artifacts.rs:210` | `verify_activation_decision_signature` | verify | verify_signature |  |
| `src/financial/validation.rs:318` | `validate_financial_evidence` | verify | verify_signature |  |
| `src/financial/validation.rs:426` | `validate_bundled_source_signers` | verify | verify_signature [R: `signed.verify_signature(&signed.signer_key)` after comparing `signer` with the completeness attestation `source_signer_key` at :414-419] | `EXPOSURE_LEDGER_SCHEMA` |
| `src/financial/validation.rs:433` | `validate_bundled_source_signers` | verify | verify_signature [R: same pattern, `chio.credit.exposure-ledger.v1`] | `UNDERWRITING_DECISION_ARTIFACT_SCHEMA` |
| `src/financial/validation.rs:442` | `validate_bundled_source_signers` | verify | verify_signature [R: same pattern, `chio.underwriting.decision.v1`] | `CREDIT_LOSS_LIFECYCLE_ARTIFACT_SCHEMA` |
| `src/financial/validation.rs:449` | `validate_bundled_source_signers` | verify | verify_signature [R: same pattern, `chio.credit.loss-lifecycle.v1`] | `FINANCIAL_SOURCE_MEMBER_SCHEMA_V1` |
| `src/financial/validation.rs:456` | `validate_bundled_source_signers` | verify | verify_signature [R: same pattern, `chio.fincred.source-member.v1`] |  |
| `src/financial/validation.rs:516` | `validate_financial_committed_leaf_proof` | verify | verify |  |
| `src/oid4vci.rs:722` | `validate` | verify | verify_agent_passport |  |
| `src/oid4vci.rs:740` | `validate` | verify | verify_chio_passport_sd_jwt_vc |  |
| `src/oid4vci.rs:743` | `validate` | verify | verify_chio_passport_jwt_vc_json |  |
| `src/oid4vci.rs:919` | `build_oid4vci_passport_offer` | verify | verify_agent_passport |  |
| `src/oid4vp.rs:598` | `sign_oid4vp_request_object` | sign | sign_jwt_value |  |
| `src/oid4vp.rs:624` | `verify_signed_oid4vp_request_object` | verify | verify_exempt |  |
| `src/oid4vp.rs:838` | `respond_to_oid4vp_request` | key-load | from_public_key |  |
| `src/oid4vp.rs:845` | `respond_to_oid4vp_request` | key-load | from_public_key |  |
| `src/oid4vp.rs:871` | `respond_to_oid4vp_request` | sign | sign_jwt_value |  |
| `src/oid4vp.rs:964` | `verify_oid4vp_direct_post_response` | verify | verify_chio_passport_sd_jwt_vc |  |
| `src/oid4vp.rs:999` | `verify_oid4vp_direct_post_response` | verify | verify_exempt |  |
| `src/oid4vp.rs:1079` | `sign_jwt_value` | sign | sign_jwt_value |  |
| `src/oid4vp.rs:1093` | `sign_jwt_value` | sign | sign_exempt [R: `sign_exempt`, ExemptFormat JWS signing input] |  |
| `src/policy.rs:19` | `verify_signed_passport_verifier_policy_body` | verify | verify_signed_passport_verifier_policy_body |  |
| `src/portable_jwt_vc.rs:83` | `issue_chio_passport_jwt_vc_json` | key-load | from_public_key |  |
| `src/portable_jwt_vc.rs:96` | `issue_chio_passport_jwt_vc_json` | sign | sign_jwt_value |  |
| `src/portable_jwt_vc.rs:102` | `issue_chio_passport_jwt_vc_json` | key-load | from_public_key |  |
| `src/portable_jwt_vc.rs:106` | `verify_chio_passport_jwt_vc_json` | verify | verify_chio_passport_jwt_vc_json |  |
| `src/portable_jwt_vc.rs:125` | `verify_chio_passport_jwt_vc_json` | verify | verify_exempt |  |
| `src/portable_reputation.rs:551` | `evaluate_portable_reputation` | verify | verify_signature |  |
| `src/portable_reputation.rs:672` | `evaluate_portable_reputation` | verify | verify_signature |  |
| `src/portable_sd_jwt.rs:3` |  | key-gen | OsRng [R: `use rand_core::OsRng`; used at :612 for disclosure salts, not for a key] |  |
| `src/portable_sd_jwt.rs:27` | `from_public_key` | key-load | PublicKey,from_public_key |  |
| `src/portable_sd_jwt.rs:31` | `from_public_key` | key-encoding | ed25519,ed25519_bytes [R: JWK `x` from `ed25519_bytes()`; `crv` fixed to "Ed25519" at :30, checked at :41] |  |
| `src/portable_sd_jwt.rs:64` | `to_public_key` | key-load | PublicKey,PublicKey::from_ |  |
| `src/portable_sd_jwt.rs:106` | `build_portable_jwks` | key-load | from_public_key |  |
| `src/portable_sd_jwt.rs:257` | `build_chio_passport_portable_projection` | verify | verify_agent_passport |  |
| `src/portable_sd_jwt.rs:279` | `issue_chio_passport_sd_jwt_vc` | key-load | from_public_key |  |
| `src/portable_sd_jwt.rs:380` | `issue_chio_passport_sd_jwt_vc` | sign | sign_exempt [R: `sign_exempt`, JWS] |  |
| `src/portable_sd_jwt.rs:394` | `issue_chio_passport_sd_jwt_vc` | key-load | from_public_key |  |
| `src/portable_sd_jwt.rs:398` | `verify_chio_passport_sd_jwt_vc` | verify | verify_chio_passport_sd_jwt_vc |  |
| `src/portable_sd_jwt.rs:426` | `verify_chio_passport_sd_jwt_vc` | verify | verify_exempt |  |
| `src/portable_sd_jwt.rs:612` | `disclosure_entry` | key-gen | OsRng [R: random disclosure salt, not a key] |  |
| `src/presentation.rs:7` | `respond_to_passport_presentation_challenge` | verify | verify_passport_presentation_challenge |  |
| `src/presentation.rs:8` | `respond_to_passport_presentation_challenge` | verify | verify_agent_passport |  |
| `src/presentation.rs:10` | `respond_to_passport_presentation_challenge` | key-load | from_public_key |  |
| `src/presentation.rs:22` | `respond_to_passport_presentation_challenge` | sign | sign_wrapped | `chio.agent-passport-presentation-response.v1` |
| `src/presentation.rs:33` | `respond_to_passport_presentation_challenge` | key-encoding | signature.to_hex |  |
| `src/presentation.rs:38` | `verify_passport_presentation_response` | verify | verify_passport_presentation_response |  |
| `src/presentation.rs:43` | `verify_passport_presentation_response` | verify | verify_passport_presentation_response_with_policy |  |
| `src/presentation.rs:46` | `verify_passport_presentation_response_with_policy` | verify | verify_passport_presentation_response_with_policy |  |
| `src/presentation.rs:56` | `verify_passport_presentation_response_with_policy` | verify | verify_passport_presentation_challenge |  |
| `src/presentation.rs:69` | `verify_passport_presentation_response_with_policy` | verify | verify_agent_passport |  |
| `src/presentation.rs:113` | `verify_passport_presentation_response_with_policy` | key-encoding | Signature,Signature::from_hex | `chio.agent-passport-presentation-response.v1` |
| `src/presentation.rs:114` | `verify_passport_presentation_response_with_policy` | verify | verify_wrapped | `chio.agent-passport-presentation-response.v1` |
| `src/registry.rs:18` | `create_signed_passport_verifier_policy` | verify | verify_signed_passport_verifier_policy_body | `chio.passport-verifier-policy.v1` |
| `src/registry.rs:20` | `create_signed_passport_verifier_policy` | sign | sign_wrapped | `chio.passport-verifier-policy.v1` |
| `src/registry.rs:22` | `create_signed_passport_verifier_policy` | verify | verify_signed_passport_verifier_policy |  |
| `src/registry.rs:26` | `verify_signed_passport_verifier_policy` | verify | verify_signed_passport_verifier_policy |  |
| `src/registry.rs:29` | `verify_signed_passport_verifier_policy` | verify | verify_signed_passport_verifier_policy_body | `chio.passport-verifier-policy.v1` |
| `src/registry.rs:30` | `verify_signed_passport_verifier_policy` | verify | verify_wrapped [R: verifies under `document.body.signer_public_key`; a8q line 21] | `chio.passport-verifier-policy.v1` |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/discovery.rs` | test (inline mod) | 0 | 1 | 0 | 3 | 0 | 0 |  |
| `src/financial/authority/tests.rs` | test | 9 | 3 | 20 | 0 | 0 | 0 |  |
| `src/financial/tests.rs` | test | 3 | 1 | 11 | 0 | 2 | 0 |  |
| `src/fuzz.rs` | fuzz/kani | 0 | 1 | 1 | 0 | 0 | 0 |  |
| `src/jwt_decode.rs` | test (inline mod) | 1 | 1 | 1 | 0 | 0 | 0 |  |
| `src/portable_reputation.rs` | test (inline mod) | 4 | 1 | 0 | 3 | 3 | 0 |  |
| `src/portable_sd_jwt.rs` | test (inline mod) | 0 | 0 | 4 | 0 | 1 | 0 |  |
| `src/tests.rs` | test | 3 | 22 | 103 | 0 | 38 | 0 | `chio.agent-passport-presentation-response.v1`, `chio.agent-passport.v1`, `chio.passport-verifier-policy.v1` |
| `src/tests/passport_credential_digests.rs` | test | 0 | 1 | 7 | 0 | 1 | 0 |  |
| `src/tests/portable_sd_jwt.rs` | test | 1 | 2 | 3 | 0 | 1 | 0 |  |
| `tests/dudect/jwt_verify.rs` | test | 0 | 2 | 1 | 0 | 0 | 0 |  |
| `tests/financial_agent_passport.rs` | test | 0 | 0 | 28 | 0 | 3 | 5 | `chio.agent-passport.presentation.v9`, `chio.agent-passport.v9`, `chio.fincred.unknown.v1` |
| `tests/integration_smoke.rs` | test | 0 | 9 | 20 | 0 | 4 | 4 | `chio.agent-passport-presentation-challenge.v99`, `chio.agent-passport-presentation-response.v99`, `chio.agent-passport.v99`, `chio.passport-verifier-policy.v99` |
| `tests/property_passport.rs` | test | 0 | 5 | 3 | 0 | 1 | 0 |  |
| `tests/schema_negative.rs` | test | 0 | 4 | 5 | 0 | 1 | 5 | `chio.agent-passport-presentation-challenge.v9`, `chio.agent-passport-presentation-response.v9`, `chio.agent-passport.v0`, `chio.agent-passport.v9`, `chio.passport-verifier-policy.v9` |
| `tests/trust_tier.rs` | test | 0 | 0 | 5 | 0 | 1 | 0 |  |

Other facts read by hand [R]:
- `src/lib.rs:48` `const PROOF_TYPE: &str = "Ed25519Signature2020";` (credential proof type string); `src/lib.rs:4` doc "credentials are canonically JSON-signed with Ed25519".
- `src/oid4vci.rs:841, 903` `signature_suite: "Ed25519".to_string()`; `src/oid4vci.rs:555, 599, 633, 653`, `src/portable_jwt_vc.rs:34, 44`, `src/portable_sd_jwt.rs:20-110, 158, 197, 212` use `PortableEd25519Jwk` (OKP JWK, `crv` "Ed25519", `x` = 32 raw key bytes).
- `src/jwt_decode.rs:28` bounds the JWT signature segment at 86 base64url characters and `:58-65` requires exactly 64 decoded bytes before `Signature::from_bytes` (`:79`).
- `src/financial/authority/trust/registry.rs:9-57`: five trust-registry entry types hold `public_key: PublicKey` with `signer_key_id: String` and `signer_key_epoch: u64`.
- `src/passport.rs:493-507`: `SignedPassportVerifierPolicyBody.signer_public_key: PublicKey`, `SignedPassportVerifierPolicy.signature: Signature`.
- `DidChio::from_public_key` builds the issuer DID from the signing key at `src/challenge.rs:151, 153`, `src/financial.rs:298`, `src/financial/agent_passport.rs:53`; `DidChio::from_str` reads DIDs at `challenge.rs:195, 199, 241, 308`, `cross_issuer.rs:201, 425-428`, `financial.rs:246, 349`, `financial/agent_passport.rs:52, 194`. No `KeyResolver` in `src/`.
- `src/fuzz.rs` (feature `fuzz`): fixed issuer seed `FUZZ_ISSUER_SEED` (`:62-64`), verifies with `verify_chio_passport_jwt_vc_json` and `verify_oid4vp_direct_post_response` (skel-w7-fuzz lines 92-94).

## 3. `cutover-wave-items.md` entries naming these crates

- No line names `chio-core` or `chio-credentials` by crate name or path. Entries that apply by wave:
- Line 248, "## DID resolution goes through the status-aware resolver (from w2b, 2026-12-12)" (heading line 246): "Wave 3 wires every production DID resolution through w2a's status-aware resolver, so a revoked or suspended key resolves to nothing. Test in the wiring wave: `did_of_a_revoked_key_does_not_resolve_in_production_wiring`." w2b line 109 lists `chio-credentials` among the callers that read a key out of a DID.
- Lines 169-176, "## Callers of the removed `PublicKey` hex and Ed25519 API": w1a deletes `PublicKey::to_hex` and `ed25519_bytes`. `chio-credentials` calls both (section 2, key-encoding rows, and `src/portable_sd_jwt.rs:31`); the item names only `chio-pheromone` and `chio-fiscal`.
- Lines 196-198, "## Hedged signing breaks identity hashes that include a signature": "Rule for every wave". Candidate sites in `chio-credentials` are in section 6.
- Lines 211-215, "## Generated wire types over signature text derive Hash and Ord": "Body freeze and the wave 3 generator". Not specific to these crates.

From other cards (text that names this card's crates):
- w1a line 210: "**Wave 3** fixes `chio-core` re-exports (`crates/core/chio-core/src/lib.rs:172-179`) and the FFI error code 31 mapping in `chio-binding-helpers` and `chio-bindings-ffi`."
- w3a "Steward read", D8: "`receipt_body_ref` and its domain go in `chio-core-types`, beside the receipt type ... it lands in the wave 3 `chio-core` work. w3a imports it". w3a 3.5 defines `receipt_body_ref(receipt) = SHA-256("chio.kernel.receipt-body-ref.v1\0" ‖ canonical(receipt.body()))` and `chio.kernel.child-receipt-body-ref.v1\0` for `ChildRequestReceipt::body()`.
- w2a line 186: "Receipt-log archive verification (`chio-kernel-core` wave 2, `chio-core` wave 3) consumes `KeyringVerification::require_archive_verified`."
- f2-control-plane-registry line 599: wave 3 `chio-credentials` takes findings F1 (discovery self-verify), F2 (portable reputation issuer is a self-declared string), F9 (floats in signed bodies, `portable_reputation.rs:174, 240`).
- f2-trust-service-capability line 848: "T2-7 (credentials) | `CR/financial/validation.rs` bundle verifier and digest (F-2, F-8)".
- role-table-ruled line 317 (D1 knock-on): `chio.financial-agent-passport-presentation-response.v1` leaves the `Subject` row; producer `CR/financial/agent_passport.rs:507` and inspector `:551` have no caller outside the re-export at `CR/financial.rs:603`.

## 4. Role-table ids

### `chio-core`

No id is signed or verified in `chio-core` code. Ids written as strings in production code: `chio.extension-inventory.v1`, `chio.extension-manifest.v1`, `chio.extension-negotiation.v1`, `chio.extension-qualification-matrix.v1`, `chio.governed-auth-binding.v1`, `chio.identity-interop-qualification-matrix.v1`, `chio.official-stack.v1`, `chio.portable-claim-catalog.v1`, `chio.portable-identity-binding.v1`, `chio.public-identity-profile.v1`, `chio.public-wallet-directory-entry.v1`, `chio.public-wallet-routing-manifest.v1`. None is in `role-table-registry-dump.txt`.

Re-exported constants whose value is a section 9.34 id (constant defined in another crate; `src/lib.rs` line of the re-export). The code belongs to the defining crate's card; `chio-core` loses the re-export:
- delete re-export: `chio.autonomous-comparison-report.v1` (`CHIO_AUTONOMOUS_COMPARISON_REPORT_SCHEMA`, `src/lib.rs:105`)
- delete re-export: `chio.autonomous-drift-report.v1` (`CHIO_AUTONOMOUS_DRIFT_REPORT_SCHEMA`, `src/lib.rs:106`)
- delete re-export: `chio.autonomous-execution-decision.v1` (`CHIO_AUTONOMOUS_EXECUTION_DECISION_SCHEMA`, `src/lib.rs:106`)
- delete re-export: `chio.autonomous-pricing-authority-envelope.v1` (`CHIO_AUTONOMOUS_PRICING_AUTHORITY_ENVELOPE_SCHEMA`, `src/lib.rs:107`)
- delete re-export: `chio.autonomous-pricing-decision.v1` (`CHIO_AUTONOMOUS_PRICING_DECISION_SCHEMA`, `src/lib.rs:107`)
- delete re-export: `chio.autonomous-pricing-input.v1` (`CHIO_AUTONOMOUS_PRICING_INPUT_SCHEMA`, `src/lib.rs:108`)
- delete re-export: `chio.autonomous-rollback-plan.v1` (`CHIO_AUTONOMOUS_ROLLBACK_PLAN_SCHEMA`, `src/lib.rs:109`)
- delete re-export: `chio.capital-pool-optimization.v1` (`CHIO_CAPITAL_POOL_OPTIMIZATION_SCHEMA`, `src/lib.rs:109`)
- delete re-export: `chio.capital-pool-simulation-report.v1` (`CHIO_CAPITAL_POOL_SIMULATION_REPORT_SCHEMA`, `src/lib.rs:110`)
- delete re-export: `chio.anchor-inclusion-proof.v1` (`CHIO_ANCHOR_INCLUSION_PROOF_SCHEMA`, `src/lib.rs:352`)
- delete re-export: `chio.oracle-conversion-evidence.v1` (`CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA`, `src/lib.rs:354`)
- delete re-export: `chio.web3-settlement-dispatch.v1` (`CHIO_WEB3_SETTLEMENT_DISPATCH_SCHEMA`, `src/lib.rs:379`)
- delete re-export: `chio.web3-settlement-execution-receipt.v1` (`CHIO_WEB3_SETTLEMENT_RECEIPT_SCHEMA`, `src/lib.rs:380`)
- delete re-export: `chio.anchor_batch.v1` (`CHIO_ANCHOR_BATCH_V1_SCHEMA`, `src/lib.rs:391`)
- delete re-export: `chio.frost.authorization-slot-checkpoint.v1` (`CHIO_FROST_AUTHORIZATION_SLOT_CHECKPOINT_V1_SCHEMA`, `src/lib.rs:396`)
- delete re-export: `chio.frost.authorization.v1` (`CHIO_FROST_AUTHORIZATION_V1_SCHEMA`, `src/lib.rs:396`)
- delete re-export: `chio.frost.epoch-checkpoint.v1` (`CHIO_FROST_EPOCH_CHECKPOINT_V1_SCHEMA`, `src/lib.rs:397`)
- delete re-export: `chio.frost.roster.v1` (`CHIO_FROST_ROSTER_V1_SCHEMA`, `src/lib.rs:397`)

### `chio-credentials`

| id | role (ruled class, else registry dump) | source | production string sites |
|---|---|---|---|
| `chio.agent-passport-presentation-challenge.v1` | not in registry |  | `src/lib.rs:43` |
| `chio.agent-passport-presentation-response.v1` | subject | registry dump | `src/lib.rs:44` |
| `chio.agent-passport.v1` | not in registry |  | `src/lib.rs:40` |
| `chio.cross-issuer-portfolio.v1` | not in registry |  | `src/lib.rs:45` |
| `chio.financial-agent-passport.credential-ref.v1` | not in registry |  | `src/financial.rs:12` |
| `chio.financial-agent-passport.presentation-challenge-digest.v1` | not in registry |  | `src/financial.rs:18` |
| `chio.financial-agent-passport.presentation-digest.v1` | not in registry |  | `src/financial.rs:16` |
| `chio.financial-agent-passport.presentation.v1` | not in registry |  | `src/financial.rs:5` |
| `chio.financial-agent-passport.source-manifest-id.v1` | not in registry |  | `src/financial.rs:14` |
| `chio.financial-agent-passport.v1` | not in registry |  | `src/financial.rs:1` |
| `chio.financial.cross-issuer.entry-activation-digest.v1` | not in registry |  | `src/financial/authority.rs:15` |
| `chio.financial.cross-issuer.lifecycle-checkpoint-digest.v1` | not in registry |  | `src/financial/authority.rs:19` |
| `chio.financial.cross-issuer.lifecycle-checkpoint-pin-digest.v1` | not in registry |  | `src/financial/authority.rs:23` |
| `chio.financial.cross-issuer.lifecycle-generation-pin-digest.v1` | not in registry |  | `src/financial/authority.rs:21` |
| `chio.financial.cross-issuer.lifecycle-result-digest.v1` | not in registry |  | `src/financial/authority.rs:17` |
| `chio.financial.cross-issuer.migration-digest.v1` | not in registry |  | `src/financial/authority.rs:16` |
| `chio.fincred.credential-id.v1` | not in registry |  | `src/financial.rs:11` |
| `chio.fincred.verified-body-digest.v1` | not in registry |  | `src/financial/authority/evaluation.rs:4` |
| `chio.fincred.verifier-policy-digest.v1` | not in registry |  | `src/financial/authority.rs:14` |
| `chio.passport-verifier-policy.v1` | subject | registry dump | `src/lib.rs:41` |
| `chio.portable-negative-event.v1` | Capability (D4, reputation) | RT line 156 | `src/portable_reputation.rs:100` |
| `chio.portable-reputation-summary.v1` | Capability (D4, reputation) | RT line 157 | `src/portable_reputation.rs:99` |
| `chio.public-discovery-transparency.v1` | Capability (D4, discovery) | RT line 172 | `src/discovery.rs:3` |
| `chio.public-issuer-discovery.v1` | Capability (D4, discovery) | RT line 173 | `src/discovery.rs:1` |
| `chio.public-verifier-discovery.v1` | Capability (D4, discovery) | RT line 175 | `src/discovery.rs:2` |
| `chio.reputation-credential.v1` | Capability (D4, reputation) | RT line 185 | `src/lib.rs:47` |
| `chio.wallet-exchange.v1` | not in registry |  | `src/oid4vp.rs:8` |

Ids verified here whose constant lives in another crate (`src/financial/validation.rs:421-456`, each under the artifact's embedded `signer_key`): `chio.credit.scorecard.v1` (`chio_credit::CREDIT_SCORECARD_SCHEMA`), `chio.credit.exposure-ledger.v1`, `chio.underwriting.decision.v1` (RT line 227, Capability, D4), `chio.credit.loss-lifecycle.v1`, `chio.fincred.source-member.v1` (registry dump `subject`). role-table-ruled section 5 moves `chio.credit.exposure-ledger.v1`, `chio.credit.scorecard.v1`, `chio.credit.loss-lifecycle.v1` from `Subject` to `Capability` (lines 301, 302, 305).

JWS paths with no Chio id (`ExemptJws`, w1b 3.4): `sign_jwt_value` / `sign_exempt` at `src/oid4vp.rs:598, 871, 1079-1093`, `src/portable_jwt_vc.rs:96`, `src/portable_sd_jwt.rs:380`; `verify_exempt` at `src/oid4vp.rs:624, 999`, `src/portable_jwt_vc.rs:125`, `src/portable_sd_jwt.rs:426`.

Deleted ids (section 9.34) with code in this crate:
- delete: `chio.cross-issuer-migration.v1` (`src/lib.rs:46` constant; sign `src/cross_issuer.rs:147`; verify `:151-170`, `:406`; portfolio check `:213`). RT line 68.
- delete: `chio.financial-agent-passport-presentation-challenge.v1` (`src/financial.rs:7`; sign `src/financial/agent_passport.rs:325`; verify `:625`). RT line 90.
- delete: `chio.financial-agent-passport-presentation-response.v1` (`src/financial.rs:9`; sign `src/financial/agent_passport.rs:533`; verify `:589`). RT line 317 (D1 knock-on); registry dump still says `subject`.
- delete: `chio.financial-agent-passport.source-manifest.v1` (`src/financial.rs:3`; sign `src/financial/agent_passport.rs:95`; verify `:202`). RT line 91.
- delete: `chio.financial.cross-issuer-entry-activation-decision.v1` (`src/financial/authority.rs:5`; sign `src/financial/authority/trust/artifacts.rs:47-76`; verify `:190-210`, `src/financial/authority/evaluation.rs:219`). RT line 92.
- delete: `chio.financial.cross-issuer-migration.v1` (`src/financial/authority.rs:6`; sign `trust/artifacts.rs:135-158`; verify `:161-182`, `evaluation.rs:254`). RT line 93.
- delete: `chio.financial.cross-issuer-trust-pack.v1` (`src/financial/authority.rs:3`; sign `trust/artifacts.rs:79-95`; verify `:98-120`). RT line 94.
- delete: `chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1` (`src/financial/authority.rs:12`; sign `src/financial/authority/lifecycle.rs:404-434`; verify `:617-640`). RT line 95.
- delete: `chio.financial.cross-issuer.lifecycle-checkpoint.v1` (`src/financial/authority.rs:7`; sign `lifecycle.rs:309-371`; verify `:509-530`). RT line 96.
- delete: `chio.financial.cross-issuer.lifecycle-generation-pin.v1` (`src/financial/authority.rs:10`; sign `lifecycle.rs:375-401`; verify `:538-558`). RT line 97.
- delete: `chio.financial.cross-issuer.lifecycle-result.v1` (`src/financial/authority.rs:8`; sign `lifecycle.rs:351`; verify `:566-607`). RT line 98.

Digest domain strings in the same files (not registry ids, not in the dump): `chio.financial.cross-issuer.*-digest.v1` (`src/financial/authority.rs:15-23`), `chio.fincred.verifier-policy-digest.v1` (`:14`), `chio.fincred.verified-body-digest.v1` (`evaluation.rs:4`), `chio.financial-agent-passport.*` id and digest strings (`src/financial.rs:1-18`); several serve the deleted flows above.

## 5. Doc references

`chio-core` has no deleted id of its own; the 18 re-exported deleted constants belong to their defining crates' cards. The lines below are for the eleven `chio-credentials` ids above (97 lines):

- `deleted-id-doc-references.md:32`: `docs/reference/CREDENTIAL_INTEROP_GUIDE.md:234:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:33`: `docs/reference/CREDENTIAL_INTEROP_GUIDE.md:235:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:65`: `docs/security/toolchain/wire-schema-duplicates.md:582:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:66`: `docs/security/toolchain/wire-schema-duplicates.md:587:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:138`: `docs/standards/CHIO_PORTABLE_TRUST_PROFILE.md:236:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:139`: `docs/standards/CHIO_PORTABLE_TRUST_PROFILE.md:237:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:194`: `spec/CHIO-PQ-1.md:1285:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:195`: `spec/CHIO-PQ-1.md:1286:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:196`: `spec/CHIO-PQ-1.md:1287:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:197`: `spec/CHIO-PQ-1.md:1288:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:198`: `spec/CHIO-PQ-1.md:1289:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:199`: `spec/CHIO-PQ-1.md:1290:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:200`: `spec/CHIO-PQ-1.md:1291:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:201`: `spec/CHIO-PQ-1.md:1292:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:202`: `spec/CHIO-PQ-1.md:1293:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:203`: `spec/CHIO-PQ-1.md:1294:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:204`: `spec/CHIO-PQ-1.md:1295:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:345`: `spec/PROTOCOL.md:5484:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:346`: `spec/PROTOCOL.md:5485:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:438`: `spec/schemas/chio-trust/v1/financial-agent-passport-source-manifest.schema.json:47:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:439`: `spec/schemas/chio-trust/v1/financial-passport-presentation-challenge.schema.json:24:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:470`: `spec/schemas/chio-wire/v1/README.md:152:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:481`: `spec/schemas/chio-wire/v1/README.md:178:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:482`: `spec/schemas/chio-wire/v1/README.md:179:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:483`: `spec/schemas/chio-wire/v1/README.md:180:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:484`: `spec/schemas/chio-wire/v1/README.md:181:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:485`: `spec/schemas/chio-wire/v1/README.md:182:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:486`: `spec/schemas/chio-wire/v1/README.md:183:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:487`: `spec/schemas/chio-wire/v1/README.md:184:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:488`: `spec/schemas/chio-wire/v1/README.md:185:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:489`: `spec/schemas/chio-wire/v1/README.md:186:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:490`: `spec/schemas/chio-wire/v1/README.md:187:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:573`: `spec/schemas/chio-wire/v1/federation/cross-issuer-migration.schema.json:54:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:578`: `spec/schemas/chio-wire/v1/financial/cross-issuer-entry-activation-decision.schema.json:100:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:579`: `spec/schemas/chio-wire/v1/financial/cross-issuer-lifecycle-checkpoint-pin.schema.json:46:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:580`: `spec/schemas/chio-wire/v1/financial/cross-issuer-lifecycle-checkpoint.schema.json:33:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:581`: `spec/schemas/chio-wire/v1/financial/cross-issuer-lifecycle-generation-pin.schema.json:40:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:582`: `spec/schemas/chio-wire/v1/financial/cross-issuer-lifecycle-result.schema.json:38:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:583`: `spec/schemas/chio-wire/v1/financial/cross-issuer-migration.schema.json:59:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:584`: `spec/schemas/chio-wire/v1/financial/cross-issuer-trust-pack.schema.json:172:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:666`: `spec/schemas/chio-wire/v1/trust/financial-agent-passport-presentation-challenge-body.schema.json:4:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:667`: `spec/schemas/chio-wire/v1/trust/financial-agent-passport-presentation-challenge-body.schema.json:36:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:668`: `spec/schemas/chio-wire/v1/trust/financial-agent-passport-presentation-response.schema.json:812:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:669`: `spec/schemas/chio-wire/v1/trust/financial-agent-passport-source-manifest-body.schema.json:4:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:670`: `spec/schemas/chio-wire/v1/trust/financial-agent-passport-source-manifest-body.schema.json:41:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:749`: `spec/schemas/registry.json:2839:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:760`: `spec/schemas/registry.json:3008:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:761`: `spec/schemas/registry.json:3015:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:762`: `spec/schemas/registry.json:3021:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:763`: `spec/schemas/registry.json:3028:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:764`: `spec/schemas/registry.json:3034:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:765`: `spec/schemas/registry.json:3040:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:766`: `spec/schemas/registry.json:3046:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:767`: `spec/schemas/registry.json:3052:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:768`: `spec/schemas/registry.json:3058:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:769`: `spec/schemas/registry.json:3064:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:853`: `spec/schemas/signed-artifact-examples/chio.cross-issuer-migration.v1/captured-1.json:13:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:882`: `spec/schemas/signed-artifact-examples/chio.financial-agent-passport-presentation-challenge.v1/captured-1.json:7:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:883`: `spec/schemas/signed-artifact-examples/chio.financial-agent-passport-presentation-response.v1/captured-1.json:9:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:884`: `spec/schemas/signed-artifact-examples/chio.financial-agent-passport-presentation-response.v1/captured-1.json:197:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:885`: `spec/schemas/signed-artifact-examples/chio.financial-agent-passport-presentation-response.v1/captured-1.json:205:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:886`: `spec/schemas/signed-artifact-examples/chio.financial-agent-passport.source-manifest.v1/captured-1.json:10:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:887`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer-entry-activation-decision.v1/captured-1.json:26:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:888`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer-migration.v1/captured-1.json:14:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:889`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer-trust-pack.v1/captured-1.json:30:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:890`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer-trust-pack.v1/captured-1.json:45:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:891`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1/captured-1.json:8:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:892`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1/captured-2.json:9:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:893`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-checkpoint.v1/captured-1.json:5:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:894`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-checkpoint.v1/captured-2.json:6:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:895`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-generation-pin.v1/captured-1.json:8:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:896`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-generation-pin.v1/captured-2.json:7:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:897`: `spec/schemas/signed-artifact-examples/chio.financial.cross-issuer.lifecycle-result.v1/captured-1.json:6:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:1039`: `spec/schemas/signed-artifact-schemas.json:710:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:1056`: `spec/schemas/signed-artifact-schemas.json:944:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:1057`: `spec/schemas/signed-artifact-schemas.json:948:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:1058`: `spec/schemas/signed-artifact-schemas.json:952:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:1059`: `spec/schemas/signed-artifact-schemas.json:967:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:1060`: `spec/schemas/signed-artifact-schemas.json:971:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:1061`: `spec/schemas/signed-artifact-schemas.json:975:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:1062`: `spec/schemas/signed-artifact-schemas.json:982:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:1063`: `spec/schemas/signed-artifact-schemas.json:989:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:1064`: `spec/schemas/signed-artifact-schemas.json:996:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:1065`: `spec/schemas/signed-artifact-schemas.json:1003:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:1066`: `spec/schemas/signed-artifact-schemas.json:1010:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:1067`: `spec/schemas/signed-artifact-schemas.json:1017:chio.financial.cross-issuer.lifecycle-result.v1`
- `deleted-id-doc-references.md:1171`: `spec/wire-schemas.lock:1348:chio.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:1192`: `spec/wire-schemas.lock:1858:chio.financial-agent-passport-presentation-challenge.v1`
- `deleted-id-doc-references.md:1193`: `spec/wire-schemas.lock:1863:chio.financial-agent-passport-presentation-response.v1`
- `deleted-id-doc-references.md:1194`: `spec/wire-schemas.lock:1873:chio.financial-agent-passport.source-manifest.v1`
- `deleted-id-doc-references.md:1195`: `spec/wire-schemas.lock:1883:chio.financial.cross-issuer-entry-activation-decision.v1`
- `deleted-id-doc-references.md:1196`: `spec/wire-schemas.lock:1888:chio.financial.cross-issuer-migration.v1`
- `deleted-id-doc-references.md:1197`: `spec/wire-schemas.lock:1893:chio.financial.cross-issuer-trust-pack.v1`
- `deleted-id-doc-references.md:1198`: `spec/wire-schemas.lock:1898:chio.financial.cross-issuer.lifecycle-checkpoint-pin.v1`
- `deleted-id-doc-references.md:1199`: `spec/wire-schemas.lock:1903:chio.financial.cross-issuer.lifecycle-checkpoint.v1`
- `deleted-id-doc-references.md:1200`: `spec/wire-schemas.lock:1908:chio.financial.cross-issuer.lifecycle-generation-pin.v1`
- `deleted-id-doc-references.md:1201`: `spec/wire-schemas.lock:1913:chio.financial.cross-issuer.lifecycle-result.v1`

## 6. Facts the skeleton could not settle

- `chio-core/src/lib.rs` re-exports 120 schema constants; whether each kept id stays re-exported after the freeze is not stated in any card.
- `ed25519-dalek` (`chio-core/Cargo.toml:37`) is unused in `src/`; a1a deletes it on main. Whether a1a has merged at the cutover base was not checked.
- Identity over signed bytes (cutover-wave-items lines 196-198), candidates in `chio-credentials`, not classified: `passport_artifact_id` hashes the whole `AgentPassport` with its signed credentials (`src/challenge.rs:277-279`); `signed_envelope_digest` hashes a whole `SignedExportEnvelope` (`src/financial/authority.rs:38-41`); `source_manifest_digest` over the signed manifest (`src/financial/agent_passport/digest.rs:137`, `src/financial/authority/evaluation.rs:87`); `request_object_hash` over the signed request JWT (`src/oid4vp.rs:716`); the financial bundle `artifact_digest` (f2-trust-service-capability lines 832, 968: `src/financial/validation.rs:344-361`). `credential_digest` (`src/challenge.rs:284-286`) is body-only by its doc.
- Self-verify sites (verify under a key read from the artifact): `src/discovery.rs:193-208, 268-279, 334-345` (f2 F1), `src/registry.rs:26-38` (a8q keeps it as an integrity check), `src/portable_reputation.rs:551, 672` (f2 F2), `src/financial/validation.rs:421-456` (key compared with the completeness attestation first). Which of these w3d changes and which a later wave changes is not stated.
- `chio.agent-passport.v1`, `chio.agent-passport-presentation-challenge.v1` and `chio.cross-issuer-portfolio.v1` are schema strings in `src/lib.rs:40-45` that are not in `role-table-registry-dump.txt`; the challenge is signed (`verify_passport_presentation_challenge`, `src/challenge.rs:497`). Its role is not in role-table-ruled or w1b.
- The registry dump lists `chio.financial-agent-passport-presentation-response.v1` as `subject`; RT line 317 deletes it and section 9.34 lists it. The dump predates the ruling.
- `PortableEd25519Jwk`, `PROOF_TYPE` "Ed25519Signature2020", `signature_suite: "Ed25519"` and the 64-byte JWT signature check name the algorithm in wire text; no card names their ML-DSA replacement for JWS, JWK or VC proof types.
- `src/fuzz.rs` has no owner card (skel-w7-fuzz line 139).
