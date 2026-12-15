# skel-w4-trust: five trust crates of wave 4

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the five crates `crate-migration-order.md` assigns to `w4-trust` (card table line 41: wave 4, 5 crates, 62 hits, size M). Read with `git show`, `git ls-tree` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built, run or checked out.

## 1. Crates

Card `w4-trust`, wave 4. Map hit count 62 (44 + 10 + 0 + 4 + 4).

| crate path | purpose (`Cargo.toml` description) | map line, hits | owning card | written cards that touch it |
|---|---|---|---|---|
| `crates/trust/chio-federation-authority` | "Runtime Chio authority artifact issuer" | 171, 44 | `w4-trust` | `w2d` section 3.5 deletes every FROST file, test and dependency of this crate at wave 2 and says the rest "is not changed here"; `a5` lines 212-213 (frost crates in the report-only allowlist); `a8p-1` line 59 (its tests with empty `required_vendor_signers` only assemble trust bundles). |
| `crates/trust/chio-finding-verifier` | "Chio cognition-market offline finding evidence verifier" | 173, 10 | `w4-trust` | `f2-commerce-finding` lines 275-276 (`chio.finding.verifier-report.v1` at `verify.rs:2027`, `chio.finding.bond-store-snapshot.v1` at `verify.rs:64, 162`); `f2-trust-service-capability` line 812 (adds the test `appraisal_report_non_capability_signer_refused` at the verifier `verify.rs:1578`); `f2-control-plane-registry` line 490 and RT line 190 (alias refusal of the attestation key at `verify.rs:638-645`). |
| `crates/trust/chio-attest-buyer` | "Chio buyer attestation verification boundary" | 188, 0 | `w4-trust` | none found (grep of `cards/*.md` for the crate name; only `ws6-third-party-boundary.md` names it). |
| `crates/trust/chio-attest-loopback` | "Deterministic Chio loopback proof package and runtime harness library" (`publish = false`) | 189, 4 | `w4-trust` | `a8p` (Phase A: drops the `workflow.kernel_signature` check, edits `fixtures/verifier-report.json:10-11`, adds `report_has_no_kernel_signature_check`; leaves `runtime_validation.rs:72` untouched, its line 60); `a8p-1` line 52 (`committed_fixtures_verify` must pass unchanged); `a2` line 149 (does not touch `package.rs:200`); `f2-proof-bundles` lines 200 and 303 (P2: the only caller of `add_vendor_signature` is this harness, with compiled-in seeds, and `chio-cli` depends on it, `Cargo.toml:29`). |
| `crates/trust/chio-finding-challenge` | "Chio cognition-market pure finding challenge evaluator" | 190, 4 | `w4-trust` | none found. |

Workspace dependencies (map): `chio-federation-authority` on `chio-attest-buyer-core`, `chio-core-types`, `chio-federation`, `chio-governance`; `chio-finding-verifier` on `chio-appraisal`, `chio-core-types`, `chio-finding`, `chio-fiscal`, `chio-kernel`, `chio-kernel-core`; `chio-attest-buyer` on `chio-attest-buyer-core`, `chio-core-types`, `chio-runtime-core` (`w4-kernel`); `chio-attest-loopback` on `chio-attest-buyer-core`, `chio-core-types`, `chio-federation`, `chio-federation-authority`, `chio-governance`, `chio-selective-disclosure` (with feature `bbs`, `Cargo.toml:20`), `chio-workflow`; `chio-finding-challenge` on `chio-core-types`, `chio-finding`, `chio-finding-verifier`, `chio-kernel`, `chio-kernel-core`, `chio-open-market`. Inside the card, `chio-attest-loopback` needs `chio-federation-authority` and `chio-finding-challenge` needs `chio-finding-verifier`; `chio-attest-buyer` needs `chio-runtime-core` from `w4-kernel`. No dev-dependency back edge is listed for these five.

What the written cards above do not cover, by crate:
- `chio-federation-authority`: the lease, governance receipt and revocation checkpoint signers (`src/lib.rs:588, 646, 702`), the local signing-keys document with seed hex (`src/lib.rs:70-76, 120-260, 821-860`, `src/input.rs:105-140`), key id checks (`src/lib.rs:889`), and the `to_hex` comparisons in `src/profile.rs:131-138`.
- `chio-finding-verifier`: the receipt and checkpoint verifies under embedded keys with an Ed25519-only check (`src/receipts.rs:28-50`, `src/checkpoints.rs:24-31`), and the report signer (`src/verify.rs:2030-2079`) beyond its id and role.
- `chio-attest-buyer`: all of it (only re-exports and schema constants).
- `chio-attest-loopback`: the fixed seeds (`src/lib.rs:92-98`) and every signer that uses them, the BBS signer (`src/lib.rs:344`), the bilateral DSSE signer (`src/package.rs:200`), and the cutover changes named in `cutover-wave-items.md` line 12.
- `chio-finding-challenge`: all of it (verify calls, including the embedded-signer bid checks at `src/standing.rs:212-214`).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time. Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `seed_hex`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_public_key`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; added because w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`, `issuer_san`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; and `verify_*` names for hash, digest, ABI, WIT or Merkle-only checks. "prod" means `src/` outside `#[cfg(test)]` modules and `#[cfg(test)]` functions and outside `tests/`, `benches/` and `examples/`. Production rows are listed one per line and include function definitions as well as call sites, so one call chain gives several rows. Test, example and bench sites are counted per file. The "API or type" column is the matched tokens, not a reading of the types; text after `;` and rows marked [R] were read by hand. The schema column of a schema row is the literal on that line (a constant whose value is on the next line is named instead). Rows whose only match is a structural check read by hand and found to verify no signature are marked "no signature check [R]"; they stay listed so the call chain is complete.

### `crates/trust/chio-federation-authority`

Counts: 49 production rows, 66 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/frost_ceremony.rs:13` |  | schema | _SCHEMA: &str =,"chio.frost.dkg-package.v1"; deleted by w2d section 3.5 (FROST) | `chio.frost.dkg-package.v1` |
| `src/frost_ceremony.rs:374` | `advance_frost_ceremony` | key-gen | OsRng; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:410` | `complete_frost_ceremony` | verify | verify_frost_ceremony_transcript; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:424` | `complete_frost_ceremony` | verify | verify_context; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:472` | `verify_frost_ceremony_transcript` | verify | verify_frost_ceremony_transcript; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:495` | `verify_frost_ceremony_transcript` | verify | verify_context; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:724` | `validate_config` | key-encoding | SigningAlgorithm::Ed25519; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:729` | `validate_config` | key-encoding | ed25519,is_weak_ed25519; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:745` | `validate_config` | key-encoding | _key.to_hex; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:870` | `validate_package` | key-encoding | Signature,Signature::from_hex; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony.rs:876` | `validate_package` | verify | verify_wrapped; deleted by w2d section 3.5 (FROST) | `chio.frost.dkg-package.v1` |
| `src/frost_ceremony.rs:919` | `authenticated_package` | sign | sign_wrapped; deleted by w2d section 3.5 (FROST) | `chio.frost.dkg-package.v1` |
| `src/frost_ceremony/sealing.rs:12` |  | schema | _SCHEMA: &str =; deleted by w2d section 3.5 (FROST) | `FROST_ROUND2_SCHEMA (value on next line)` |
| `src/frost_ceremony/sealing.rs:199` | `verify` | verify | verify_context; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony/sealing.rs:202` | `verify_context` | verify | verify_context; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony/sealing.rs:240` | `verify_context` | key-encoding | Signature,Signature::from_hex; deleted by w2d section 3.5 (FROST) | `FROST_ROUND2_SCHEMA` |
| `src/frost_ceremony/sealing.rs:242` | `verify_context` | verify | verify_wrapped,verify_wrapped_bytes; deleted by w2d section 3.5 (FROST) | `FROST_ROUND2_SCHEMA` |
| `src/frost_ceremony/sealing.rs:261` | `open` | verify | verify_context; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_ceremony/sealing.rs:338` | `seal` | sign | sign_wrapped; deleted by w2d section 3.5 (FROST) | `FROST_ROUND2_SCHEMA` |
| `src/frost_coordinator.rs:103` | `verify_frost_signature_share` | verify | verify_frost_signature_share; deleted by w2d section 3.5 (FROST) |  |
| `src/frost_signer.rs:190` | `create_frost_signature_share` | sign | sign; deleted by w2d section 3.5 (FROST) |  |
| `src/input.rs:113` | `signing_keys_custody_bytes` | key-load | seed_hex; `signing_keys_custody_bytes`: serializes seed hex into zeroizing canonical bytes [R] |  |
| `src/input.rs:121` | `signing_keys_custody_bytes` | key-load | seed_hex |  |
| `src/input.rs:128` | `project` | key-load | seed_hex |  |
| `src/input.rs:136` | `project` | key-load | seed_hex |  |
| `src/lib.rs:70` |  | schema | _SCHEMA: &str =,"chio.federation.authority-profile.v1" | `chio.federation.authority-profile.v1` |
| `src/lib.rs:71` |  | schema | _SCHEMA: &str =,"chio.federation.issuance-request.v1" | `chio.federation.issuance-request.v1` |
| `src/lib.rs:72` |  | schema | _SCHEMA: &str =,"chio.federation.issuance-bundle.v1" | `chio.federation.issuance-bundle.v1` |
| `src/lib.rs:73` |  | schema | _SCHEMA: &str = | `REVOCATION_PUBLICATION_REQUEST_SCHEMA (value on next line)` |
| `src/lib.rs:74` |  | schema | "chio.federation.revocation-publication-request.v1" | `chio.federation.revocation-publication-request.v1` |
| `src/lib.rs:75` |  | schema | _SCHEMA: &str =,"chio.federation.peer-pins.v1" | `chio.federation.peer-pins.v1` |
| `src/lib.rs:76` |  | schema | _SCHEMA: &str =,"chio.federation.local-signing-keys.v1" | `chio.federation.local-signing-keys.v1` |
| `src/lib.rs:126` |  | key-load | seed_hex |  |
| `src/lib.rs:156` | `duplicate` | key-load | seed_hex |  |
| `src/lib.rs:231` | `fmt` | key-load | seed_hex |  |
| `src/lib.rs:260` | `validate` | key-load | from_seed,seed_hex |  |
| `src/lib.rs:588` | `issue_authority_bundle` | sign | sign; `SignedExportEnvelope::sign(lease_body, &lease_key)`, `chio.capability-lease.v1` (`CAPABILITY_LEASE_SCHEMA_V1`, `chio-governance` `lease.rs:7`) [R] |  |
| `src/lib.rs:646` | `issue_authority_bundle` | sign | sign; `SignedExportEnvelope::sign(receipt_body, &governance_key)`, `chio.governance-receipt.v1` (`chio-governance` `authorization.rs:7`) [R] |  |
| `src/lib.rs:686` | `publish_revocation_checkpoint` | key-load | from_seed,seed_hex; `keypair_from_seed_hex(revocation_authority_seed_hex)`, then `ensure_key_matches_authority` against the profile key [R] |  |
| `src/lib.rs:702` | `publish_revocation_checkpoint` | sign | sign; `SignedExportEnvelope::sign(body, &revocation_key)`, `REVOCATION_CHECKPOINT_SCHEMA` imported at :16 (value `chio.federation.revocation-checkpoint.v1` in `src/tests.rs`) [R] |  |
| `src/lib.rs:821` | `validate_seed_entries` | key-load | from_seed,seed_hex |  |
| `src/lib.rs:855` | `keypair_for_named_seed` | key-load | SigningKey,from_seed,seed_hex; `keypair_for_named_seed`: seed from the local signing-keys document [R] |  |
| `src/lib.rs:858` | `keypair_from_seed_hex` | key-load | Keypair,from_seed,seed_hex |  |
| `src/lib.rs:859` | `keypair_from_seed_hex` | key-load | Keypair,from_seed,Keypair::from_,seed_hex; `Keypair::from_seed_hex` [R] |  |
| `src/lib.rs:889` | `validate_key_id_matches_public_key` | key-load | from_public_key; `Keyid::from_public_key` compared with a configured key id string [R] |  |
| `src/profile.rs:131` | `validate` | key-encoding | _key.to_hex |  |
| `src/profile.rs:134` | `validate` | key-encoding | _key.to_hex |  |
| `src/profile.rs:136` | `validate` | key-encoding | _key.to_hex |  |
| `src/profile.rs:138` | `validate` | key-encoding | _key.to_hex |  |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/frost_ceremony/sealing/tests.rs` | test | 4 | 2 | 8 | 1 | 2 | 0 |  |
| `src/tests.rs` | test | 0 | 0 | 11 | 0 | 0 | 16 | `chio.bbs-projection.workflow.v1`, `chio.capability-lease.v1`, `chio.federation.authority-profile.v1`, `chio.federation.issuance-bundle.v1`, `chio.federation.issuance-request.v1`, `chio.federation.lease-scope-binding.v1`, `chio.federation.local-signing-keys.v1`, `chio.federation.peer-pins.v1`, `chio.federation.revocation-checkpoint.v1`, `chio.federation.revocation-publication-request.v1`, `chio.federation.verification-context.v1`, `chio.federation.verifier-trust-bundle.v1`, `chio.governance-receipt.v1` |
| `tests/frost_ceremony.rs` | test | 0 | 0 | 10 | 0 | 0 | 0 |  |
| `tests/frost_coordinator.rs` | test | 2 | 2 | 3 | 0 | 0 | 0 |  |
| `tests/frost_signer.rs` | test | 1 | 0 | 4 | 0 | 0 | 0 |  |

Rows in `src/frost_ceremony.rs`, `src/frost_ceremony/sealing.rs`, `src/frost_coordinator.rs` and `src/frost_signer.rs` (21 of the 49) are in files that `w2d-federation-quorum-roster.md` section 3.5 deletes at wave 2, with `tests/frost_*.rs` and `src/frost_ceremony/sealing/tests.rs`. The remaining 28 rows (`src/lib.rs`, `src/input.rs`, `src/profile.rs`) are not covered by w2d (its section 3.5: "The rest of `FA` (leases, governance receipts, revocation checkpoints, `profile.rs`, `input.rs`) is not changed here").

### `crates/trust/chio-finding-verifier`

Counts: 56 production rows, 190 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/checkpoints.rs:25` | `has_strict_checkpoint_signature` | verify | verify_wrapped; `verify_wrapped(&checkpoint.body.kernel_key, CHECKPOINT_SCHEMA, ..)` under the embedded key [R] | `chio.checkpoint_statement.v1` |
| `src/checkpoints.rs:98` | `verify_checkpoint_membership` | verify | verify_checkpoint_membership |  |
| `src/checkpoints.rs:105` | `verify_checkpoint_membership` | verify | verify_checkpoint_membership_inner |  |
| `src/checkpoints.rs:119` | `verify_production_checkpoint_membership` | verify | verify_production_checkpoint_membership |  |
| `src/checkpoints.rs:128` | `verify_production_checkpoint_membership` | verify | verify_checkpoint_membership_inner |  |
| `src/checkpoints.rs:142` | `verify_post_finding_checkpoint_membership` | verify | verify_post_finding_checkpoint_membership |  |
| `src/checkpoints.rs:150` | `verify_post_finding_checkpoint_membership` | verify | verify_checkpoint_membership_inner |  |
| `src/checkpoints.rs:161` | `verify_checkpoint_membership_inner` | verify | verify_checkpoint_membership_inner |  |
| `src/checkpoints.rs:178` | `verify_checkpoint_membership_inner` | verify | verify_checkpoint_transparency_records |  |
| `src/checkpoints.rs:224` | `verify_checkpoint_membership_inner` | verify | verify_checkpoint_signer_status |  |
| `src/checkpoints.rs:281` | `verify_checkpoint_membership_inner` | verify | verify; Merkle inclusion `proof.verify` against the signed root; no signature [R] |  |
| `src/checkpoints.rs:295` | `verify_checkpoint_signer_status` | verify | verify_checkpoint_signer_status |  |
| `src/checkpoints.rs:350` | `verify_checkpoint_signer_status` | verify | verify_signed_authority_status |  |
| `src/receipts.rs:28` | `verify_receipt_strict` | verify | verify_receipt_strict; `verify_receipt_strict`: doc says "strictly against its embedded kernel key"; trust is "a separate check at the caller" [R] |  |
| `src/receipts.rs:29` | `verify_receipt_strict` | key-encoding | SigningAlgorithm::Ed25519; refuses any `kernel_key` algorithm other than Ed25519 [R] |  |
| `src/receipts.rs:32` | `verify_receipt_strict` | key-encoding | ed25519,is_weak_ed25519; refuses weak Ed25519 keys [R] |  |
| `src/receipts.rs:45` | `verify_receipt_strict` | verify | verify_wrapped; `verify_wrapped(&receipt.kernel_key, CHIO_RECEIPT_SCHEMA, ..)` under the embedded key [R] | `chio.receipt.v1` |
| `src/verify.rs:64` |  | schema | "chio.finding.bond-store-snapshot.v1" | `chio.finding.bond-store-snapshot.v1` |
| `src/verify.rs:304` | `verify_required_receipt_semantics` | verify | verify_required_receipt_semantics |  |
| `src/verify.rs:328` | `verify_authority_status` | verify | verify_authority_status |  |
| `src/verify.rs:379` | `verify_authority_status` | verify | verify_signed_authority_status |  |
| `src/verify.rs:412` | `verify_status_operator_standing` | verify | verify_status_operator_standing |  |
| `src/verify.rs:418` | `verify_status_operator_standing` | verify | verify_authority_status |  |
| `src/verify.rs:427` | `verify_receipt_signer_status` | verify | verify_receipt_signer_status |  |
| `src/verify.rs:433` | `verify_receipt_signer_status` | verify | verify_authority_status |  |
| `src/verify.rs:436` | `verify_finding_delivery_receipt` | verify | verify_finding_delivery_receipt |  |
| `src/verify.rs:446` | `verify_finding_delivery_receipt` | verify | verify_receipt_strict |  |
| `src/verify.rs:494` | `verify_finding_delivery_receipt` | verify | verify_receipt_signer_status |  |
| `src/verify.rs:501` | `verify_finding_delivery_receipt` | verify | verify_required_receipt_semantics |  |
| `src/verify.rs:574` | `verify_finding_evidence` | verify | verify_finding_evidence |  |
| `src/verify.rs:616` | `verify_finding_evidence` | verify | verify_authority_status |  |
| `src/verify.rs:627` | `verify_finding_evidence` | verify | verify_signed_profile |  |
| `src/verify.rs:676` | `verify_finding_evidence` | verify | verify_finding |  |
| `src/verify.rs:705` | `verify_finding_evidence` | verify | verify_receipt_strict |  |
| `src/verify.rs:709` | `verify_finding_evidence` | verify | verify_required_receipt_semantics |  |
| `src/verify.rs:756` | `verify_finding_evidence` | verify | verify_receipt_signer_status |  |
| `src/verify.rs:791` | `verify_finding_evidence` | verify | verify_finding_delivery_receipt |  |
| `src/verify.rs:845` | `verify_finding_evidence` | verify | verify_post_finding_checkpoint_membership |  |
| `src/verify.rs:874` | `verify_finding_evidence` | verify | verify_production_checkpoint_membership |  |
| `src/verify.rs:884` | `verify_finding_evidence` | verify | verify_post_finding_checkpoint_membership |  |
| `src/verify.rs:1110` | `evaluate_status_liveness` | verify | verify_status_operator_standing |  |
| `src/verify.rs:1129` | `evaluate_status_liveness` | verify | verify_status_proof_input |  |
| `src/verify.rs:1311` | `evaluate_bond_backing` | verify | verify_signed_bond_backing |  |
| `src/verify.rs:1333` | `evaluate_bond_backing` | verify | verify_pinned_envelope |  |
| `src/verify.rs:1393` | `evaluate_bond_backing` | verify | verify_bond_requirement |  |
| `src/verify.rs:1540` | `evaluate_runtime_assurance` | verify | verify_authority_status |  |
| `src/verify.rs:1553` | `evaluate_runtime_assurance` | verify | verify_authority_status |  |
| `src/verify.rs:1566` | `evaluate_runtime_assurance` | verify | verify_pinned_envelope |  |
| `src/verify.rs:1578` | `evaluate_runtime_assurance` | verify | verify_pinned_envelope |  |
| `src/verify.rs:1603` | `evaluate_runtime_assurance` | verify | verify_signed_runtime_attestation_record |  |
| `src/verify.rs:2030` | `sign_finding_verifier_report` | sign | sign_finding_verifier_report; `sign_finding_verifier_report(.., verifier_keypair: &Keypair)`; key must equal the profile `verifier_report_signer.key` (:2044) [R] |  |
| `src/verify.rs:2077` | `sign_finding_verifier_report` | sign | sign; `SignedExportEnvelope::sign(report, verifier_keypair)`, `chio.finding.verifier-report.v1` [R] |  |
| `src/verify/bond.rs:10` | `collateral_authority_failure` | verify | verify_authority_status |  |
| `src/verify/bond.rs:30` |  | verify | verify_bond_requirement |  |
| `src/verify/bond.rs:42` | `verify_bond_requirement` | verify | verify_signed_market_terms |  |
| `src/verify/bond.rs:71` | `verify_bond_requirement` | verify | verify_pinned_envelope |  |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/checkpoints.rs` | test (inline mod) | 1 | 3 | 3 | 0 | 2 | 0 |  |
| `tests/verifier.rs` | test | 31 | 44 | 1 | 0 | 0 | 5 | `chio.checkpoint_statement.v1`, `chio.execution_nonce.v1`, `chio.finding.bond-store-snapshot.v1`, `chio.finding.v1`, `chio.mediated_spend.v1` |
| `tests/verifier/authority_regressions.rs` | test | 18 | 32 | 0 | 0 | 0 | 1 | `chio.unknown_spend.v1` |
| `tests/verifier/bond_regressions.rs` | test | 12 | 2 | 0 | 0 | 0 | 0 |  |
| `tests/verifier/checkpoint_membership_regressions.rs` | test | 1 | 2 | 0 | 0 | 0 | 0 | `chio.checkpoint_statement.v1` |
| `tests/verifier/checkpoint_status_regressions.rs` | test | 3 | 7 | 0 | 0 | 0 | 0 | `chio.checkpoint_statement.v1`, `chio.execution_nonce.v1` |
| `tests/verifier/portable_status.rs` | test | 1 | 8 | 0 | 0 | 0 | 0 |  |
| `tests/verifier/receipt_security_regressions.rs` | test | 5 | 9 | 0 | 0 | 0 | 0 | `chio.execution_nonce.v1` |

### `crates/trust/chio-attest-buyer`

Counts: 31 production rows, 16 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/api.rs:115` | `verify_buyer_attestation_packet` | verify | verify_buyer_attestation_packet; thin re-export over `chio-runtime-core` buyer verifiers; same for every `src/api.rs` row [R] |  |
| `src/api.rs:122` | `verify_buyer_attestation_packet` | verify | verify_buyer_attestation_packet |  |
| `src/api.rs:133` | `verify_buyer_attestation_review_package` | verify | verify_buyer_attestation_review_package |  |
| `src/api.rs:137` | `verify_buyer_attestation_review_package` | verify | verify_buyer_attestation_review_package |  |
| `src/api.rs:145` | `verify_buyer_attestation_review_package_with_trust` | verify | verify_buyer_attestation_review_package_with_trust |  |
| `src/api.rs:154` | `verify_buyer_attestation_review_package_with_trust` | verify | verify_buyer_attestation_review_package_with_trust |  |
| `src/api.rs:163` | `verify_receipt_lineage_bundle` | verify | verify_receipt_lineage_bundle |  |
| `src/api.rs:166` | `verify_receipt_lineage_bundle` | verify | verify_receipt_lineage_bundle |  |
| `src/api.rs:170` | `verify_buyer_attestation_review_package_with_proof_replay_json` | verify | verify_buyer_attestation_review_package_with_proof_replay_json |  |
| `src/api.rs:189` | `verify_buyer_attestation_review_package_with_proof_replay_json` | verify | verify_buyer_attestation_review_package_with_trust |  |
| `src/api.rs:201` | `verify_proof_package_json` | verify | verify_proof_package_json |  |
| `src/api.rs:212` | `verify_proof_package_json` | verify | verify_package_report |  |
| `src/api.rs:246` | `replay_core_verifier` | verify | verify_package_report |  |
| `src/schemas.rs:1` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_PACKET_SCHEMA (value on next line)` |
| `src/schemas.rs:2` |  | schema | "chio.attest.buyer-attestation-packet.v1" | `chio.attest.buyer-attestation-packet.v1` |
| `src/schemas.rs:3` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_REVIEW_PACKAGE_SCHEMA (value on next line)` |
| `src/schemas.rs:4` |  | schema | "chio.attest.buyer-attestation-review-package.v1" | `chio.attest.buyer-attestation-review-package.v1` |
| `src/schemas.rs:5` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_REVIEW_REPORT_SCHEMA (value on next line)` |
| `src/schemas.rs:6` |  | schema | "chio.attest.buyer-attestation-review-report.v1" | `chio.attest.buyer-attestation-review-report.v1` |
| `src/schemas.rs:7` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_VERIFICATION_REPORT_SCHEMA (value on next line)` |
| `src/schemas.rs:8` |  | schema | "chio.attest.buyer-attestation-verification-report.v1" | `chio.attest.buyer-attestation-verification-report.v1` |
| `src/schemas.rs:9` |  | schema | _SCHEMA: &str = | `CHIO_ATTEST_BUYER_ATTESTATION_EXPLANATION_SCHEMA (value on next line)` |
| `src/schemas.rs:10` |  | schema | "chio.attest.buyer-attestation-explanation.v1" | `chio.attest.buyer-attestation-explanation.v1` |
| `src/schemas.rs:11` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_BILATERAL_INVOCATION_SCHEMA (value on next line)` |
| `src/schemas.rs:12` |  | schema | "chio.federation.bilateral-invocation.v1" | `chio.federation.bilateral-invocation.v1` |
| `src/schemas.rs:13` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_CROSS_KERNEL_CONTINUATION_SCHEMA (value on next line)` |
| `src/schemas.rs:14` |  | schema | "chio.federation.cross-kernel-continuation.v1" | `chio.federation.cross-kernel-continuation.v1` |
| `src/schemas.rs:15` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_RECEIPT_LINEAGE_BUNDLE_SCHEMA (value on next line)` |
| `src/schemas.rs:16` |  | schema | "chio.federation.receipt-lineage-bundle.v1" | `chio.federation.receipt-lineage-bundle.v1` |
| `src/schemas.rs:17` |  | schema | _SCHEMA: &str = | `CHIO_FEDERATION_RECEIPT_LINEAGE_STATEMENT_SCHEMA (value on next line)` |
| `src/schemas.rs:18` |  | schema | "chio.federation.receipt-lineage-statement.v1" | `chio.federation.receipt-lineage-statement.v1` |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `tests/buyer_packet.rs` | test | 0 | 2 | 0 | 0 | 0 | 5 | `chio.attest.buyer-attestation-packet.v1`, `chio.attest.buyer-attestation-verification-report.v1`, `chio.federation.cross-boundary-admission-report.v1` |
| `tests/buyer_review.rs` | test | 0 | 2 | 0 | 0 | 0 | 6 | `chio.attest.buyer-attestation-packet.v0`, `chio.attest.buyer-attestation-review-package.v1`, `chio.attest.buyer-attestation-review-report.v1` |
| `tests/runtime_manifest.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.runtime.evidence-manifest.v1` |

Map hits 0: every production row is a `verify_*` function name in `src/api.rs` (wrappers over `chio-runtime-core` and `chio-attest-buyer-core`) or a schema constant in `src/schemas.rs`; the crate names no key or signature type [R].

### `crates/trust/chio-attest-loopback`

Counts: 27 production rows, 30 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/lib.rs:185` | `key_id` | key-load | from_public_key |  |
| `src/lib.rs:344` | `disclosure_proof_for_workflow` | sign | sign_projection; BBS `sign_projection` with a keypair from `generate_bbs_keypair(BBS_KEY_MATERIAL, BBS_KEY_INFO)` (fixed material) [R] |  |
| `src/lib.rs:377` | `authority_profile_document` | key-load | Keypair,from_seed,Keypair::from_; `Keypair::from_seed(&BUYER_SEED)`; fixed seeds `BUYER_SEED` [11; 32], `GOVERNANCE_SEED` [12; 32], `REVOCATION_SEED` [13; 32], `RUNTIME_POLICY_SEED` [42; 32], `VENDOR_A/B/C_SEED` [21..23; 32] at :92-98 [R] |  |
| `src/lib.rs:378` | `authority_profile_document` | key-load | Keypair,from_seed,Keypair::from_ | `AUTHORITY_PROFILE_SCHEMA` |
| `src/lib.rs:379` | `authority_profile_document` | key-load | Keypair,from_seed,Keypair::from_ | `AUTHORITY_PROFILE_SCHEMA` |
| `src/lib.rs:380` | `authority_profile_document` | key-load | Keypair,from_seed,Keypair::from_ | `AUTHORITY_PROFILE_SCHEMA` |
| `src/lib.rs:422` | `authority_signing_keys_document` | key-load | seed_hex |  |
| `src/lib.rs:426` | `authority_signing_keys_document` | key-load | seed_hex |  |
| `src/lib.rs:428` | `authority_signing_keys_document` | key-load | seed_hex |  |
| `src/lib.rs:455` | `authority_issuance_request` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:459` | `authority_issuance_request` | sign | sign; `ChioReceipt::sign(body, &vendor_key)` [R] |  |
| `src/lib.rs:566` | `disclosure_policy` | schema | "chio.bbs-projection.workflow.v1" | `chio.bbs-projection.workflow.v1` |
| `src/lib.rs:681` | `fresh_proof_package_keeping_disclosure` | verify | verify_selective_disclosure_proof |  |
| `src/lib.rs:717` | `runtime_vendor_keypair` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:721` | `runtime_buyer_keypair` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:746` | `resign_workflow_receipt` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/lib.rs:747` | `resign_workflow_receipt` | sign | sign; `WorkflowReceipt::sign(.., &buyer_key)` (buyer key re-sign) [R] |  |
| `src/lib.rs:750` | `resign_workflow_receipt` | key-load | Keypair,from_seed,Keypair::from_; vendor keys for `add_vendor_signature` [R] |  |
| `src/package.rs:11` | `build_proof_package_unchecked` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/package.rs:50` | `build_proof_package_unchecked` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/package.rs:54` | `build_proof_package_unchecked` | sign | sign; `ChioReceipt::sign(receipt_body, &vendor_key)` [R] |  |
| `src/package.rs:133` | `build_proof_package_unchecked` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/package.rs:200` | `build_proof_package_unchecked` | sign | sign_chio_bilateral_dsse_envelope; `sign_chio_bilateral_dsse_envelope(&receipt, &buyer_key, &vendor_key, ..)` (`chio-federation`) [R] |  |
| `src/package.rs:263` | `build_proof_package_unchecked` | sign | sign; `WorkflowReceipt::sign(workflow_body, &buyer_key)`; vendor co-signatures :265-269 [R] |  |
| `src/package.rs:266` | `build_proof_package_unchecked` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/package.rs:297` | `build_proof_package_unchecked` | key-load | Keypair,from_seed,Keypair::from_ |  |
| `src/runtime_validation.rs:72` | `validate_runtime_receipt_for_vendor` | verify | verify_integrity_embedded_key; `receipt.verify_integrity_embedded_key()` after `receipt.kernel_key != expected_public_key` check at :65 [R] |  |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/tests.rs` | test | 7 | 17 | 7 | 0 | 0 | 0 |  |

### `crates/trust/chio-finding-challenge`

Counts: 23 production rows, 44 test, example or bench rows, 0 production lines matching a Sigstore name.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/audit.rs:56` | `require_exact_round` | verify | verify_signed_audit_epoch |  |
| `src/audit.rs:69` | `require_exact_round` | verify | verify_signed_audit_round_authorization |  |
| `src/digest_mismatch.rs:71` | `evaluate_digest_mismatch` | verify | verify_signed_failed_delivery |  |
| `src/digest_mismatch.rs:186` | `evaluate_digest_mismatch` | verify | verify_receipt_strict |  |
| `src/digest_mismatch.rs:216` | `evaluate_digest_mismatch` | verify | verify_checkpoint_membership |  |
| `src/evaluate.rs:69` | `adjudicate` | verify | verify_signed_challenge |  |
| `src/evaluate.rs:94` | `adjudicate` | verify | verify_signed_profile |  |
| `src/evaluate.rs:131` | `adjudicate` | verify | verify_finding |  |
| `src/evaluate.rs:292` | `governance_status_establishes_profile_issuance` | verify | verify_signed_authority_status |  |
| `src/evidence_invalid.rs:162` | `evaluate_evidence_invalid` | verify | verify_checkpoint_membership |  |
| `src/evidence_invalid.rs:176` | `evaluate_evidence_invalid` | verify | verify_receipt_strict |  |
| `src/evidence_invalid.rs:203` | `evaluate_evidence_invalid` | verify | verify_receipt_strict |  |
| `src/receipts.rs:90` | `authority_status_establishes_role` | verify | verify_signed_authority_status |  |
| `src/replay_contradiction.rs:207` | `evaluate_replay_contradiction` | verify | verify_receipt_strict |  |
| `src/replay_contradiction.rs:237` | `evaluate_replay_contradiction` | verify | verify_checkpoint_membership |  |
| `src/revocation.rs:96` | `authenticates` | verify | verify_signed_key_revocation |  |
| `src/revocation.rs:110` | `authenticates` | verify | verify_signed_authority_status |  |
| `src/revocation.rs:115` | `authenticates` | verify | verify_signed_authority_status |  |
| `src/standing.rs:49` | `bind_purchase_record` | verify | verify_signed_purchase_record |  |
| `src/standing.rs:127` | `authenticate_settlement` | verify | verify_receipt_strict |  |
| `src/standing.rs:156` | `authenticate_settlement` | verify | verify_checkpoint_membership |  |
| `src/standing.rs:212` | `authenticate_bid_and_reservation` | verify | verify_signature; `bid.verify_signature(&bid.signer_key)`, `chio.marketplace.bid-request.v1` (`chio-open-market` `bidding.rs:33`), embedded signer [R] | `ACCEPTED_BID_SCHEMA` |
| `src/standing.rs:214` | `authenticate_bid_and_reservation` | verify | verify_signature; `accepted.verify_signature(&accepted.signer_key)`, `chio.marketplace.accepted-bid.v1` (`bidding.rs:39`), embedded signer [R] |  |

Test, example, bench, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/receipts.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 0 | 0 |  |
| `tests/admission.rs` | test | 2 | 3 | 0 | 0 | 0 | 0 |  |
| `tests/digest_mismatch.rs` | test | 5 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/evidence_invalid.rs` | test | 1 | 1 | 0 | 0 | 0 | 0 |  |
| `tests/replay_contradiction.rs` | test | 2 | 0 | 0 | 0 | 0 | 0 |  |
| `tests/support/mod.rs` | test | 25 | 1 | 1 | 0 | 0 | 1 | `chio.mediated_spend.v1` |
| `tests/support/replay.rs` | test | 1 | 0 | 0 | 0 | 0 | 0 |  |

Every production row is a verify call into `chio-finding-verifier`, `chio-finding`, `chio-open-market` or `chio-kernel-core` types (`verify_receipt_strict`, `verify_checkpoint_membership`, `verify_signed_*`); the crate signs nothing in `src` [R, from the API column; the callee bodies were read only for `verify_receipt_strict`].

## 3. `cutover-wave-items.md` entries naming these crates

- Line 12, under the bullet at line 9 "**Workflow receipt carries no kernel signature**" (chio-lead ruling on CR-2, option C): "**The waves that hold the trust crates**: ... `crates/trust/chio-attest-loopback` (`src/lib.rs:746-752`, `src/package.rs:263-268`: stop signing with the buyer key; `src/runtime_validation.rs:72`: delete the embedded-key call); ..."
- Line 13, same bullet: "**Wave 8**: regenerate ... `crates/trust/chio-attest-loopback/fixtures/*.json` ..." (four files on main: `buyer-auditor-proof-package.json`, `verification-context.json`, `verifier-report.json`, `verifier-trust-bundle.json`).
- Line 51, "**Body freeze: a dedicated `ExemptDsse` key for the bilateral signer**": verifier trust bundles (`peers[].publicKey`) must list the dedicated key. `chio-attest-loopback/src/package.rs:200` signs the bilateral DSSE with `BUYER_SEED` and vendor seeds; `chio-federation-authority` assembles verifier trust bundles (`assemble_verifier_trust_bundle`, `src/lib.rs` after :706).
- Line 54, same bullet: the buyer's verifier trust bundle `chio.federation.verifier-trust-bundle.v1` "stays an unsigned operator input and gets no role row; its key text changes to `pk1.` and its fingerprints to `KeyId` at the freeze." The id appears in `chio-federation-authority` tests and in `chio-attest-loopback/fixtures/verifier-trust-bundle.json`.
- Lines 169-176 and 294, callers of the removed `PublicKey` hex API: `chio-federation-authority` calls `to_hex` (`src/profile.rs:131-138`) and `Signature::from_hex` (FROST files); not named in either line.
- Line 196, hedged signing rule: applies to every wave; not checked against these crates.
- No other line names these five crates (checked with `grep -n -i` for each crate name, `verifier-report`, `marketplace`, `revocation-checkpoint`).

## 4. Role-table ids

| id | role | sign site | verify site | source |
|---|---|---|---|---|
| `chio.capability-lease.v1` | `Capability` | `chio-federation-authority/src/lib.rs:588` | none here | registry dump line 42 |
| `chio.governance-receipt.v1` | `GovernanceAuthority` | `chio-federation-authority/src/lib.rs:646` | none here | registry dump line 230 |
| `chio.federation.revocation-checkpoint.v1` | `Revocation` | `chio-federation-authority/src/lib.rs:702` | none here | registry dump line 143 |
| `chio.finding.verifier-report.v1` | `Subject` | `chio-finding-verifier/src/verify.rs:2030-2079` | none here | registry dump line 211; f2-commerce-finding line 275 |
| `chio.finding.bond-store-snapshot.v1` | `Subject` | none | `chio-finding-verifier/src/verify.rs:64` constant; bond checks `:1311-1393` | registry dump line 174 |
| `chio.runtime-attestation.appraisal-report.v1` | `Capability` (D4) | none | `chio-finding-verifier/src/verify.rs:1578` (`verify_pinned_envelope`) | RT line 191 |
| `chio.runtime-attestation-evidence.v1` | `AttestationAuthority` | none | alias refusal `chio-finding-verifier/src/verify.rs:638-645` | RT line 190 |
| `chio.receipt.v1` | `Receipt` | `chio-attest-loopback/src/lib.rs:459`, `src/package.rs:54` (fixed vendor seeds) | `chio-finding-verifier/src/receipts.rs:45` (embedded key); `chio-attest-loopback/src/runtime_validation.rs:72`; `chio-finding-challenge` through `verify_receipt_strict` (`src/digest_mismatch.rs:186`, `evidence_invalid.rs:176, 203`, `replay_contradiction.rs:207`, `standing.rs:127`) | w1b line 136 |
| `chio.checkpoint_statement.v1` | `Checkpoint` | none | `chio-finding-verifier/src/checkpoints.rs:25` (embedded key) | w1b line 141 |
| `chio.workflow-receipt.v1` | `Subject` | `chio-attest-loopback/src/lib.rs:747-753`, `src/package.rs:263-269` (buyer key `WorkflowReceipt::sign` plus vendor co-signatures) | none here | registry dump line 447; `cutover-wave-items.md` line 9 |
| `chio.marketplace.bid-request.v1` | `Subject` | none | `chio-finding-challenge/src/standing.rs:212` (embedded signer) | RT lead change request "Market purchase ids are LIVE" |
| `chio.marketplace.accepted-bid.v1` | `Subject` | none | `chio-finding-challenge/src/standing.rs:214` (embedded signer) | same |
| `chio.marketplace.reservation-receipt.v1` | `FindingPool` | none | `chio-finding-challenge/src/standing.rs:218-221` (`VerifiedReservationReceipt::from_signed` with `purchase_authority.key`) | same |
| bilateral in-toto DSSE statement (no schema id) | `ExemptDsse` | `chio-attest-loopback/src/package.rs:200` | none here | w1b line 376 |

- delete: `chio.frost.dkg-package.v1` (`chio-federation-authority/src/frost_ceremony.rs:13`; sign `:919`, verify `:876`). RT line 103, DELETE (WS3); spec 9.34. Code deleted by w2d section 3.5.
- delete: `chio.frost.dkg-round2-sealed.v1` (`src/frost_ceremony/sealing.rs:12-13, 159`; sign `:338`, verify `:242`; fixture `tests/fixtures/frost-round2-sealed-v1.json`). RT line 104, DELETE (WS3); spec 9.34. Code deleted by w2d section 3.5.
- delete: `chio.attest.selective-disclosure-proof.v1` (`chio-attest-loopback/fixtures/buyer-auditor-proof-package.json:507`; the BBS proof is made at `src/lib.rs:344-350` and checked at `:681`). RT line 41, DELETE (not a wrapper; BBS deleted); spec 9.34.

Other schema strings with no row in either table: in `chio-federation-authority`, `chio.federation.authority-profile.v1`, `.issuance-request.v1`, `.issuance-bundle.v1`, `.revocation-publication-request.v1`, `.peer-pins.v1`, `.local-signing-keys.v1` (`src/lib.rs:70-76`) and the five `chio.frost.*` digest domains; in `chio-attest-buyer`, the four `chio.attest.buyer-attestation-*` ids and three `chio.federation.*` lineage ids (`src/schemas.rs:1-18`); `chio-attest-loopback` `chio.bbs-projection.workflow.v1` (`src/lib.rs:566`); `chio-finding-challenge` `chio.finding.encumbrance.v1` (`src/standing.rs:239`).

## 5. Doc references

`chio-federation-authority` (FROST ids; the code is deleted by w2d, the lines are listed because the ids are named in this crate):

- `deleted-id-doc-references.md:208`: `spec/CHIO-PQ-1.md:1298:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:209`: `spec/CHIO-PQ-1.md:1299:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:390`: `spec/schemas/chio-frost/v1/dkg-round2-sealed.schema.json:24:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:494`: `spec/schemas/chio-wire/v1/README.md:254:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:495`: `spec/schemas/chio-wire/v1/README.md:255:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:586`: `spec/schemas/chio-wire/v1/frost/dkg-package.schema.json:34:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:589`: `spec/schemas/chio-wire/v1/frost/frost-dkg-round2-sealed-body.schema.json:4:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:773`: `spec/schemas/registry.json:3505:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:774`: `spec/schemas/registry.json:3511:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:901`: `spec/schemas/signed-artifact-examples/chio.frost.dkg-package.v1/captured-1.json:7:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:902`: `spec/schemas/signed-artifact-examples/chio.frost.dkg-round2-sealed.v1/captured-1.json:10:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:1072`: `spec/schemas/signed-artifact-schemas.json:2123:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:1073`: `spec/schemas/signed-artifact-schemas.json:2130:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:1074`: `spec/schemas/signed-artifact-schemas.json:2134:chio.frost.dkg-round2-sealed.v1`
- `deleted-id-doc-references.md:1206`: `spec/wire-schemas.lock:2808:chio.frost.dkg-package.v1`
- `deleted-id-doc-references.md:1207`: `spec/wire-schemas.lock:2813:chio.frost.dkg-round2-sealed.v1`

`chio-attest-loopback`, `chio.attest.selective-disclosure-proof.v1` (shared with the selective-disclosure family, `w3-sweep`):

- `deleted-id-doc-references.md:56`: `docs/security/toolchain/wire-schema-duplicates.md:317:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:248`: `spec/CHIO-PQ-1.md:1337:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:367`: `spec/schemas/chio-attest/v1/selective-disclosure-proof.schema.json:21:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:684`: `spec/schemas/registry.json:74:chio.attest.selective-disclosure-proof.v1`
- `deleted-id-doc-references.md:1157`: `spec/wire-schemas.lock:353:chio.attest.selective-disclosure-proof.v1`

`chio-finding-verifier`, `chio-attest-buyer`, `chio-finding-challenge`: none (no deleted id is named in these crates).

## 6. Facts the skeleton could not settle

- w2d section 3.5 deletes the FROST files at wave 2, but the map gives `chio-federation-authority` to `w4-trust` at wave 4. Whether w2d edits a crate owned by a later card, or leaves the deletion to this card, is not stated in the map.
- `chio-attest-loopback` is a library with seeds `[11; 32]` to `[42; 32]` compiled in (`src/lib.rs:92-98`) and `chio-cli` depends on it (`chio-cli/Cargo.toml:29`). `cutover-wave-items.md` line 273 moves fixture generators out of release binaries for `chio proof fixture` (w6-cli, w3x); whether that covers this crate was not checked.
- `chio-attest-loopback` signs a BBS projection (`src/lib.rs:344`) and depends on `chio-selective-disclosure` with feature `bbs`; BBS is deleted by ruling (RT line 41). What replaces the disclosure proof in the loopback package is not stated.
- `chio-finding-verifier/src/receipts.rs:29` refuses every non-Ed25519 kernel key; after w1a the key type has one suite. The trusted-key check "at the caller" was not traced.
- `chio-finding-challenge/src/standing.rs:212-214` verifies the bid request and accepted bid under their own embedded `signer_key`; whether a caller pins the buyer key was not traced.
- Whether a8p and a8p-1 are merged at `2949907fc5` was not checked.
- Production row total for the card: 186 (chio-federation-authority 49, chio-finding-verifier 56, chio-attest-buyer 31, chio-attest-loopback 27, chio-finding-challenge 23).
