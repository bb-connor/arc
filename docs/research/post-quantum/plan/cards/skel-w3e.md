# skel-w3e: chio-link, chio-metering, chio-settle (owner card `w3e`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Scope: the three crates that `crate-migration-order.md` assigns to `w3e` (wave 3, 3 crates, 50 hits). `cards/README.md` line 170 names the card `w3e-settle` ("chio-settle, the EVM signing path; row 1 key stays"; row 1 of the boundary register, `MASTER-PLAN.md` line 294, is "secp256k1 account signatures, including the account that submits `release` and `anchor` transactions"). Read with `git ls-tree`, `git show` and `git grep` on `origin/main`, one crate folder at a time. Nothing was built or run.

## 1. Crates

| crate path | purpose (`Cargo.toml` description) | map line, level, hits | owning card | other cards that touch it |
|---|---|---|---|---|
| `crates/economy/chio-link` | "Oracle runtime for Chio cross-currency budget enforcement"; `alloy-*` 1.8.3 (optional; `alloy-provider` with `reqwest-rustls-tls`) | 148, 10, 0 | `w3e` | a5 (allowlist row `oracle-price-feed` for `secp256k1`); a7e line 233 (reqwest egress through the contract helper); c1 and c3 (name it as a neighbour only); RT line 138 (`chio.oracle-conversion-evidence.v1` built unsigned here, `src/lib.rs:7, 190-191`) |
| `crates/economy/chio-metering` | "Receipt metering and economics for the Chio protocol -- cost attribution, budget enforcement, and billing export" | 150, 10, 0 | `w3e` | none found |
| `crates/economy/chio-settle` | "Settlement runtime for Chio web3 escrow and bond execution"; `secp256k1` 0.31 (`recovery`, `global-context`; optional, feature `web3`, `Cargo.toml:30, 54`), `alloy-primitives`, `alloy-sol-types`, `sha2`, `bs58` (Solana lane) | 151, 10, 50 | `w3e` | **Contracts cards and the c5 paragraph own the release-path rewrite:** c5 (`cutover-wave-items.md` lines 81-125: delete `src/evm/sign.rs:154-231`, the `secp256k1` dependency, eight `prepare_*` functions in `src/evm/prepare.rs`, `DualSign*` types, registry reads; add `prepare_escrow_release`, `prepare_bond_settlement`, claims, the `chio_lms` store wiring), c4 line 169 ("Later card (not written): `chio-settle` deletes `prepare_merkle_release`, ... `evm/sign.rs` and the `secp256k1` dependency"), c3 line 191 (`chio-settle` cannot compile on `project/pq-contracts`), c7 lines 112, 126, 181 (registry readers in `src/config.rs`, `src/channel/funding.rs`, `src/observe.rs`, `src/finding_enforcement/`), c6 line 148 (`--test runtime_devnet` in `scripts/qualify-web3-runtime.sh`). Also a8d (deletes `src/solana.rs`, `bs58`; not merged at `2949907fc5`), a8u (`src/evm/prepare.rs:291-300, 1395-1406, 1440-1464`), a5 (`chain-account-secp256k1`), a7e (reqwest), w2d line 238 (FROST in `channel/*.rs`), w2c line 203 (uses `describe_checkpoint_equivocation`, `build_inclusion_proof`), w3a lines 21, 165 (w3a starts after the wave 3 `chio-settle` row is on the frontier). What they leave to `w3e`: the Chio (non-EVM) signature sites below (channel envelopes, terminal outcome, approval witness, finding enforcement, replay verifiers), the binding pin (`cutover-wave-items.md` line 66), and the crate compiling and tested on the stack |

Workspace dependencies (map): `chio-link` on `chio-core` (`w3d`) and `chio-egress-contract` (`w2-sweep`); `chio-metering` on `chio-core`; `chio-settle` on `chio-core`, `chio-credit`, `chio-finding`, `chio-open-market`, `chio-web3`, `chio-web3-bindings` (all `w2e`), `chio-egress-contract`, `chio-federation` (`w2d`), `chio-security-types`. Dependents: `chio-kernel` (`w3a-0`) depends on `chio-link` and `chio-settle`; `chio-data-guards` (`w4-guards`) on `chio-metering`. Dev-dependency back edges (map rule 4): `chio-settle` tests need `chio-anchor` (`w4-sweep`, map line 265); `chio-web3-bindings` (`w2e`) tests need `chio-link` (map line 268).

## 2. Crypto sites on origin/main

**Method for section 2.** Every `.rs` file of each crate (from `git ls-tree -r`) was read with `git show origin/main:<file>` by a script, one crate folder at a time (the script of the wave 4 skeletons, with one change: files named `tests_*.rs` or `test_*.rs` count as test, because each is included only from a test module). Patterns: sign (`sign_*(`, `.sign(`, `::sign(`, `try_sign(`), verify (`verify_*(`, `.verify(`, `verify_strict`), key-load (`from_seed`, `*seed_file*`, `load_*key`, `VerifyingKey::from*`, `PublicKey::from_*`, `Keypair::from_*`, `from_sec1`), key-gen (`Keypair::generate`, `SigningKey::generate`, `OsRng`), key-encoding (`.to_hex()` on a key or signature, `ed25519_bytes`, `PublicKey::from_hex`, `Signature::from_hex`, `SigningAlgorithm::Ed25519`, `is_weak_ed25519`; w1a deletes `PublicKey::to_hex` and `ed25519_bytes`, `cutover-wave-items.md` lines 169-176), hash-for-id (`fingerprint(`, `key_hash`, `key_id()`), schema (`*_SCHEMA: &str =` and `"chio.<name>.vN"` literals; constants from `chio-core-types` are resolved), and Sigstore names (`sigstore`, `cosign`, `rekor`, `fulcio`, `AttestVerifier`, `ExpectedIdentity`, `VerifiedAttestation`). Dropped: comment lines; lines with "design", "signal", "assign" or "consign"; `verify_*` functions that check no signature (hash, digest, inclusion proof, OTS). "prod" means `src/` (and `build.rs`) outside `#[cfg(test)]` modules and functions and outside test-only files. Production rows are listed one per line and include function definitions as well as call sites; many `verify` rows are validators that call `verify_signature` on a signed envelope, and some are not signature checks at all (the "API or type" column is the matched tokens, not a reading of the types). Test sites are counted per file. Notes marked [R] were read by hand. Extra counts, by `git grep -c` per crate folder: `frost` (case-insensitive; w2d deletes the FROST dependency), `secp256k1|k256|ecrecover|eip712` (EVM), and `CryptoFloor|crypto_floor|hybrid` (a1a).

Extra counts: `frost` 163 (`chio-settle`; `src/channel/rail.rs` 85), 0 in the other two; EVM patterns 31 (`chio-settle`: `src/evm/sign.rs` 8, `prepare.rs` 8, `mod.rs` 3, `decode.rs` 2, `channel/funding.rs` 1, tests), 0 in the other two; `CryptoFloor|crypto_floor|hybrid` 1 (`chio-settle`).

### `crates/economy/chio-link`

Counts: 1 production rows, 0 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/monitor.rs:3` |  | schema | _SCHEMA: &str =,"chio.link.runtime-report.v1" | `chio.link.runtime-report.v1` |

Read by hand [R]: the only matched line is a schema constant. `src/lib.rs:1-7` (crate doc): "Evidence leaves this crate unsigned ([`ExchangeRate::to_conversion_evidence`] sets `oracle_public_key` and `signature` to `None`); signing happens downstream." `src/lib.rs:190-191` sets both to `None`. The crate names `CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA` (`src/lib.rs:17, 165`; deleted id). No EVM signer: the `alloy` dependencies read price feeds.

### `crates/economy/chio-metering`

Counts: 2 production rows, 0 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/cost.rs:11` |  | schema | _SCHEMA: &str =,"chio.cost-metadata.v1" | `chio.cost-metadata.v1` |
| `src/export.rs:13` |  | schema | _SCHEMA: &str =,"chio.billing-export.v1" | `chio.billing-export.v1` |

Read by hand [R]: two unregistered schema constants (`src/cost.rs:11` `chio.cost-metadata.v1`, `src/export.rs:13` `chio.billing-export.v1`); no sign, verify or key site. The map counts 0 hits.

### `crates/economy/chio-settle`

Counts: 298 production rows, 510 test rows, 0 production lines naming Sigstore, Rekor or cosign.

| site | fn | kind | API or type | schema id |
|---|---|---|---|---|
| `src/approval_witness.rs:64` | `verify_governed_approval` | verify | verify_governed_approval |  |
| `src/approval_witness.rs:76` | `verify_governed_approval` | verify | verify_wrapped | `chio.governed-approval-token.v1` |
| `src/approval_witness.rs:152` | `validate_binding` | schema | "chio.settlement-binding.v1" | `chio.settlement-binding.v1` |
| `src/automation.rs:7` |  | schema | _SCHEMA: &str =,"chio.settlement-automation-job.v1" | `chio.settlement-automation-job.v1` |
| `src/automation.rs:78` | `build_settlement_watchdog_job` | hash-for-id | key_hash |  |
| `src/automation.rs:85` | `build_settlement_watchdog_job` | hash-for-id | key_hash |  |
| `src/ccip.rs:9` |  | schema | _SCHEMA: &str =,"chio.ccip-settlement-message.v1" | `chio.ccip-settlement-message.v1` |
| `src/channel/amount.rs:10` |  | schema | _SCHEMA: &str =,"chio.channel.asset-binding.v1" | `chio.channel.asset-binding.v1` |
| `src/channel/amount.rs:84` | `verify_round_trip` | verify | verify_round_trip |  |
| `src/channel/close.rs:17` |  | schema | _SCHEMA: &str =,"chio.channel.close.v1" | `chio.channel.close.v1` |
| `src/channel/close.rs:52` |  | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.close.v1` |
| `src/channel/close.rs:241` | `verify_channel_close` | verify | verify_channel_close |  |
| `src/channel/close.rs:261` | `verify_channel_close` | verify | verify |  |
| `src/channel/close.rs:268` | `verify_channel_close` | verify | verify |  |
| `src/channel/close.rs:320` | `verify_channel_close` | verify | verify_round_trip |  |
| `src/channel/close.rs:386` | `verify_effective_channel_close` | verify | verify_effective_channel_close |  |
| `src/channel/close.rs:402` | `verify_effective_channel_dispute_advance` | verify | verify_effective_channel_dispute_advance |  |
| `src/channel/close.rs:541` | `effective_close_from_authority` | verify | verify_round_trip |  |
| `src/channel/dispute.rs:12` |  | schema | _SCHEMA: &str =,"chio.channel.dispute.v1" | `chio.channel.dispute.v1` |
| `src/channel/dispute.rs:120` | `build_channel_state_chain` | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.dispute.v1` |
| `src/channel/dispute.rs:248` | `verify_channel_dispute` | verify | verify_channel_dispute |  |
| `src/channel/dispute.rs:256` | `verify_channel_dispute` | verify | verify |  |
| `src/channel/funding.rs:11` |  | schema | _SCHEMA: &str =,"chio.channel.funding-evidence.v1" | `chio.channel.funding-evidence.v1` |
| `src/channel/funding.rs:52` | `validate` | hash-for-id | key_hash |  |
| `src/channel/funding.rs:64` | `validate` | hash-for-id | key_hash |  |
| `src/channel/funding.rs:203` | `validate` | hash-for-id | key_hash |  |
| `src/channel/funding.rs:212` | `validate` | hash-for-id | key_hash |  |
| `src/channel/funding.rs:285` | `validate` | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.funding-evidence.v1` |
| `src/channel/funding.rs:321` | `validate` | hash-for-id | key_hash |  |
| `src/channel/funding.rs:421` | `verify_channel_funding_evidence` | verify | verify_channel_funding_evidence |  |
| `src/channel/funding.rs:427` | `verify_channel_funding_evidence` | verify | verify |  |
| `src/channel/lifecycle.rs:10` |  | schema | _SCHEMA: &str =,"chio.channel.lifecycle.v1" | `chio.channel.lifecycle.v1` |
| `src/channel/lifecycle.rs:120` |  | schema | _SCHEMA: &str =,"chio.channel.escrow-reservation.v1" | `chio.channel.escrow-reservation.v1` |
| `src/channel/lifecycle.rs:269` | `verify_channel_lifecycle_snapshot` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/open.rs:17` |  | schema | _SCHEMA: &str =,"chio.channel.dispute-policy.v1" | `chio.channel.dispute-policy.v1,chio.channel.funding-acknowledgement.v1,chio.channel.open-intent.v1,chio.channel.open.v1` |
| `src/channel/open.rs:18` |  | schema | _SCHEMA: &str =,"chio.channel.open-intent.v1" | `chio.channel.funding-acknowledgement.v1,chio.channel.open-intent.v1,chio.channel.open.v1` |
| `src/channel/open.rs:19` |  | schema | _SCHEMA: &str =,"chio.channel.funding-acknowledgement.v1" | `chio.channel.funding-acknowledgement.v1,chio.channel.open.v1` |
| `src/channel/open.rs:20` |  | schema | _SCHEMA: &str =,"chio.channel.open.v1" | `chio.channel.open.v1` |
| `src/channel/open.rs:140` | `tier_for` | hash-for-id | key_hash |  |
| `src/channel/open.rs:145` | `tier_for` | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.open-intent.v1` |
| `src/channel/open.rs:178` | `validate` | hash-for-id | key_hash |  |
| `src/channel/open.rs:179` | `validate` | hash-for-id | key_hash |  |
| `src/channel/open.rs:186` | `validate` | hash-for-id | key_hash |  |
| `src/channel/open.rs:305` | `verify_channel_open_intent` | verify | verify_channel_open_intent |  |
| `src/channel/open.rs:315` | `verify_channel_open_intent` | verify | verify_channel_funding_evidence |  |
| `src/channel/open.rs:321` | `verify_channel_open_intent` | verify | verify_round_trip |  |
| `src/channel/open.rs:353` | `verify_channel_open_intent` | hash-for-id | key_hash |  |
| `src/channel/open.rs:386` | `payer_signature_binding` | verify | verify |  |
| `src/channel/open.rs:399` | `payee_signature_binding` | verify | verify |  |
| `src/channel/open.rs:432` | `payee_signature_binding` | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.funding-acknowledgement.v1` |
| `src/channel/open.rs:478` | `verify_channel_funding_acknowledgement` | verify | verify_channel_funding_acknowledgement |  |
| `src/channel/open.rs:485` | `verify_channel_funding_acknowledgement` | verify | verify |  |
| `src/channel/open.rs:513` | `verify_channel_funding_acknowledgement` | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.open.v1` |
| `src/channel/open.rs:587` | `derive_channel_id` | schema | "chio.channel.id.v1" | `chio.channel.id.v1` |
| `src/channel/open.rs:594` | `verify_channel_open_consent` | verify | verify_channel_open_consent |  |
| `src/channel/open.rs:604` | `verify_channel_open_consent` | verify | verify_channel_funding_acknowledgement |  |
| `src/channel/open.rs:605` | `verify_channel_open_consent` | verify | verify |  |
| `src/channel/open.rs:611` | `verify_channel_open_consent` | verify | verify |  |
| `src/channel/open.rs:675` | `verify_admitted_channel_open` | verify | verify_admitted_channel_open |  |
| `src/channel/open.rs:680` | `verify_admitted_channel_open` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection.rs:27` |  | schema | _SCHEMA: &str =,"chio.channel.terminal-transition-proof.v1" | `chio.channel.terminal-transition-proof.v1` |
| `src/channel/projection.rs:152` | `compose_channel_terminal_transition` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection.rs:402` | `verify_transition` | verify | verify_transition |  |
| `src/channel/projection.rs:412` | `verify_batch` | verify | verify_batch |  |
| `src/channel/projection/cancellation.rs:25` |  | schema | _SCHEMA: &str = | `CHANNEL_PREDISPATCH_CANCELLATION_EVIDENCE_SCHEMA,chio.channel.predispatch-cancellation-evidence.v1` |
| `src/channel/projection/cancellation.rs:26` |  | schema | "chio.channel.predispatch-cancellation-evidence.v1" | `CHANNEL_CANCELLATION_TRANSITION_PROOF_SCHEMA,chio.channel.predispatch-cancellation-evidence.v1` |
| `src/channel/projection/cancellation.rs:30` |  | schema | _SCHEMA: &str = | `CHANNEL_CANCELLATION_TRANSITION_PROOF_SCHEMA,chio.channel.cancellation-transition-proof.v1` |
| `src/channel/projection/cancellation.rs:31` |  | schema | "chio.channel.cancellation-transition-proof.v1" | `chio.channel.cancellation-transition-proof.v1` |
| `src/channel/projection/cancellation.rs:92` | `compose_channel_cancellation_transition` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection/cancellation.rs:367` | `verify_transition` | verify | verify_transition |  |
| `src/channel/projection/cancellation.rs:377` | `verify_batch` | verify | verify_batch |  |
| `src/channel/projection/cancellation.rs:385` | `verify_batch` | verify | verify_batch |  |
| `src/channel/projection/cancellation.rs:443` | `verify_channel_cancellation_advance` | verify | verify_channel_cancellation_advance |  |
| `src/channel/projection/cancellation.rs:449` | `verify_channel_cancellation_advance` | verify | verify_batch |  |
| `src/channel/projection/dispatch.rs:18` |  | schema | _SCHEMA: &str =,"chio.channel.dispatch-transition-proof.v1" | `chio.channel.dispatch-transition-proof.v1` |
| `src/channel/projection/dispatch.rs:55` | `compose_channel_dispatch_transition` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection/dispatch.rs:212` | `verify_channel_dispatch_advance` | verify | verify_channel_dispatch_advance |  |
| `src/channel/projection/dispatch.rs:223` | `verify_channel_dispatch_advance` | verify | verify_batch |  |
| `src/channel/projection/prepared.rs:27` |  | schema | _SCHEMA: &str =,"chio.channel.prepared-reservation.v1" | `chio.channel.prepared-reservation.v1` |
| `src/channel/projection/prepared.rs:32` |  | schema | _SCHEMA: &str = | `CHANNEL_RESERVATION_TRANSITION_PROOF_SCHEMA,chio.channel.reservation-transition-proof.v1` |
| `src/channel/projection/prepared.rs:33` |  | schema | "chio.channel.reservation-transition-proof.v1" | `chio.channel.reservation-transition-proof.v1` |
| `src/channel/projection/prepared.rs:193` | `prepare_channel_reservation` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection/prepared.rs:226` | `verify_channel_prepared_reservation` | verify | verify_channel_prepared_reservation |  |
| `src/channel/projection/prepared.rs:266` | `validate_prepared` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/projection/prepared.rs:297` | `validate_prepared` | verify | verify_round_trip |  |
| `src/channel/projection/prepared.rs:298` | `validate_prepared` | verify | verify_round_trip | `chio.channel.prepared-reservation.v1` |
| `src/channel/rail.rs:49` |  | hash-for-id | key_hash |  |
| `src/channel/rail.rs:110` | `validate` | schema | _SCHEMA: &'static str = | `CHIO_CHANNEL_RELEASE_AUTHORIZATION_V1_SCHEMA,SIGNATURE_SCHEMA` |
| `src/channel/rail.rs:276` | `original_operator_key_hash` | hash-for-id | key_hash |  |
| `src/channel/rail.rs:277` | `original_operator_key_hash` | hash-for-id | key_hash |  |
| `src/channel/rail.rs:457` | `verify_signed_channel_release_authorization` | verify | verify_signed_channel_release_authorization |  |
| `src/channel/rail.rs:473` | `verify_signed_channel_release_authorization` | verify | verify |  |
| `src/channel/rail.rs:513` | `verify_signed_channel_release_authorization` | hash-for-id | key_hash |  |
| `src/channel/rail.rs:521` | `verify_channel_release_authorization` | verify | verify_channel_release_authorization |  |
| `src/channel/rail.rs:528` | `verify_channel_release_authorization` | verify | verify_action_preimage |  |
| `src/channel/rail.rs:531` | `verify_channel_release_authorization` | verify | verify_channel_release_authorization_parts |  |
| `src/channel/rail.rs:552` |  | verify | verify_channel_release_authorization_parts |  |
| `src/channel/rail.rs:674` | `verify_channel_release_authorization_parts` | hash-for-id | key_hash |  |
| `src/channel/rail.rs:699` | `verify_channel_release_preparation_parts` | verify | verify_channel_release_preparation_parts |  |
| `src/channel/rail.rs:714` | `verify_channel_release_preparation_parts` | hash-for-id | key_hash |  |
| `src/channel/replay.rs:32` |  | schema | "chio.channel.transition-replay.v1" | `chio.channel.transition-replay.v1` |
| `src/channel/replay.rs:338` | `for_reservation` | verify | verify_replay_view |  |
| `src/channel/replay.rs:466` | `new` | verify | verify |  |
| `src/channel/replay.rs:503` | `new` | verify | verify_economic_state_batch_advance |  |
| `src/channel/replay.rs:531` | `reconstruct` | verify | verify_replay_view |  |
| `src/channel/replay.rs:532` | `reconstruct` | verify | verify_replay_view |  |
| `src/channel/replay.rs:533` | `reconstruct` | verify | verify_channel_open_intent |  |
| `src/channel/replay.rs:540` | `reconstruct` | verify | verify_channel_open_consent |  |
| `src/channel/replay.rs:547` | `reconstruct` | verify | verify_admitted_channel_open |  |
| `src/channel/replay.rs:553` | `reconstruct` | verify | verify_channel_reservation_proposal |  |
| `src/channel/replay.rs:560` | `reconstruct` | verify | verify_channel_prepared_reservation |  |
| `src/channel/replay.rs:607` | `recompose_projection` | verify | verify_admitted_channel_reservation |  |
| `src/channel/replay.rs:611` | `recompose_projection` | verify | verify_replay_view |  |
| `src/channel/replay.rs:613` | `recompose_projection` | verify | verify_admitted_channel_reservation |  |
| `src/channel/replay.rs:623` | `recompose_projection` | verify | verify_replay_view |  |
| `src/channel/replay.rs:625` | `recompose_projection` | verify | verify_admitted_channel_reservation |  |
| `src/channel/replay.rs:630` | `recompose_projection` | verify | verify_channel_receipt_binding |  |
| `src/channel/replay.rs:637` | `recompose_projection` | verify | verify_channel_terminal_outcome_commitment |  |
| `src/channel/replay.rs:643` | `recompose_projection` | verify | verify_channel_state_transition |  |
| `src/channel/replay.rs:803` | `verify_committed_reservation` | verify | verify_committed_reservation |  |
| `src/channel/replay.rs:815` | `verify_committed_reservation` | verify | verify |  |
| `src/channel/replay.rs:824` | `verify_committed_reservation` | verify | verify_admitted_channel_reservation |  |
| `src/channel/replay.rs:829` | `verify_transition` | verify | verify_transition |  |
| `src/channel/replay.rs:839` | `verify_batch` | verify | verify_batch |  |
| `src/channel/replay.rs:854` | `verify_batch` | verify | verify |  |
| `src/channel/replay.rs:855` | `verify_batch` | verify | verify_signature |  |
| `src/channel/replay.rs:865` | `verify_batch` | verify | verify_batch |  |
| `src/channel/replay.rs:869` | `verify_replay_view` | verify | verify_replay_view |  |
| `src/channel/replay.rs:873` | `verify_replay_view` | verify | verify_economic_state_view |  |
| `src/channel/replay.rs:890` | `replay_prior_state` | verify | verify_retained_signed_channel_state |  |
| `src/channel/replay.rs:952` | `deserialize_optional_canonical_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/channel/reservation.rs:21` |  | schema | _SCHEMA: &str =,"chio.channel.reservation.v1" | `chio.channel.reservation.v1` |
| `src/channel/reservation.rs:50` |  | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.reservation.v1` |
| `src/channel/reservation.rs:189` | `verify_channel_reservation_proposal` | verify | verify_channel_reservation_proposal |  |
| `src/channel/reservation.rs:208` | `verify_channel_reservation_proposal` | verify | verify |  |
| `src/channel/reservation.rs:214` | `verify_channel_reservation_proposal` | verify | verify |  |
| `src/channel/reservation.rs:244` | `verify_channel_reservation_proposal` | verify | verify_round_trip |  |
| `src/channel/reservation.rs:248` | `verify_channel_reservation_proposal` | verify | verify_round_trip |  |
| `src/channel/reservation.rs:327` | `verify_admitted_channel_reservation` | verify | verify_admitted_channel_reservation |  |
| `src/channel/reservation.rs:336` | `verify_admitted_channel_reservation` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/reservation.rs:386` | `verify_admitted_channel_reservation` | verify | verify_channel_lifecycle_snapshot |  |
| `src/channel/signed.rs:41` | `deserialize_canonical_public_key` | key-load/key-encoding | PublicKey,PublicKey::from_,PublicKey::from_hex |  |
| `src/channel/signed.rs:55` | `deserialize_canonical_signature` | key-encoding | Signature,Signature::from_hex |  |
| `src/channel/signed.rs:56` | `deserialize_canonical_signature` | key-encoding | signature.to_hex |  |
| `src/channel/signed.rs:79` | `sign` | sign | sign_wrapped | `SIGNATURE_SCHEMA` |
| `src/channel/signed.rs:110` | `verify` | verify | verify_wrapped | `SIGNATURE_SCHEMA` |
| `src/channel/state.rs:22` |  | schema | _SCHEMA: &str =,"chio.channel.state.v1" | `chio.channel.state.v1` |
| `src/channel/state.rs:84` |  | schema | _SCHEMA: &'static str = | `SIGNATURE_SCHEMA,chio.channel.state.v1` |
| `src/channel/state.rs:340` | `verify_channel_receipt_binding` | verify | verify_channel_receipt_binding |  |
| `src/channel/state.rs:380` | `verify_channel_receipt_binding` | verify | verify_integrity_embedded_key |  |
| `src/channel/state.rs:526` | `verify_channel_state_transition` | verify | verify_channel_state_transition |  |
| `src/channel/state.rs:567` | `verify_channel_state_transition` | verify | verify |  |
| `src/channel/state.rs:582` |  | verify | verify_retained_signed_channel_state |  |
| `src/channel/state.rs:589` | `verify_retained_signed_channel_state` | verify | verify |  |
| `src/channel/state.rs:607` | `verify_retained_signed_channel_state` | verify | verify_round_trip |  |
| `src/channel/terminal.rs:243` | `verify_channel_terminal_advance` | verify | verify_channel_terminal_advance |  |
| `src/channel/terminal_outcome.rs:10` |  | schema | _SCHEMA: &str = | `CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA,chio.channel.terminal-outcome-commitment.v1` |
| `src/channel/terminal_outcome.rs:11` |  | schema | "chio.channel.terminal-outcome-commitment.v1" | `chio.channel.terminal-outcome-commitment.v1` |
| `src/channel/terminal_outcome.rs:73` | `sign` | sign | Keypair,Signature,sign | `CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA` |
| `src/channel/terminal_outcome.rs:75` | `sign` | sign | sign_wrapped | `CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA` |
| `src/channel/terminal_outcome.rs:125` | `verify_integrity_embedded_key` | verify | verify_integrity_embedded_key | `CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA` |
| `src/channel/terminal_outcome.rs:126` | `verify_integrity_embedded_key` | verify | verify_wrapped,verify_wrapped_bytes | `CHANNEL_TERMINAL_OUTCOME_COMMITMENT_SCHEMA` |
| `src/channel/terminal_outcome.rs:168` | `verify_channel_terminal_outcome_commitment` | verify | verify_channel_terminal_outcome_commitment |  |
| `src/channel/terminal_outcome.rs:175` | `verify_channel_terminal_outcome_commitment` | verify | verify_integrity_embedded_key |  |
| `src/channel/terminal_outcome.rs:180` | `verify_channel_terminal_outcome_commitment` | verify | verify_integrity_embedded_key |  |
| `src/evm/prepare.rs:183` | `prepare_web3_escrow_dispatch` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:192` | `prepare_web3_escrow_dispatch` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:232` | `prepare_web3_escrow_dispatch` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:259` | `settlement_operator_key_hash` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:264` | `settlement_operator_key_hash` | key-encoding | SigningAlgorithm::Ed25519 |  |
| `src/evm/prepare.rs:275` | `settlement_operator_key_hash` | key-encoding | ed25519,ed25519_bytes |  |
| `src/evm/prepare.rs:299` | `prepare_merkle_release` | verify | verify_anchor_inclusion_proof |  |
| `src/evm/prepare.rs:393` | `prepare_authorized_channel_merkle_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:403` | `prepare_authorized_channel_merkle_release` | verify | verify_channel_release_preparation_parts |  |
| `src/evm/prepare.rs:472` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:473` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:474` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:476` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:481` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:482` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:483` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:485` | `ensure_escrow_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:704` | `prepare_merkle_release_root_publication` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:737` | `escrow_proof_leaf` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:796` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:797` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:798` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:800` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:805` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:806` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:807` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:809` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:811` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:814` | `ensure_bond_anchor_matches_config` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:874` | `validate_bond_release_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:875` | `validate_bond_release_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:880` | `validate_bond_release_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:910` | `validate_bond_release_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:938` | `validate_bond_impair_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:939` | `validate_bond_impair_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:966` | `validate_bond_impair_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:979` | `validate_bond_impair_matches_call` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1008` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1010` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1011` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1015` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1027` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1029` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1030` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1034` | `validate_bond_snapshot_matches_prepared_root` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1058` | `bond_proof_leaf` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1070` | `bond_proof_leaf` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1156` | `prepare_dual_sign_release` | verify | verify_integrity_embedded_key |  |
| `src/evm/prepare.rs:1170` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1171` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1172` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1188` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1189` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1190` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1192` | `prepare_dual_sign_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1218` | `prepare_dual_sign_release` | sign | sign_digest |  |
| `src/evm/prepare.rs:1289` | `read_identity_operator_record_at_block` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1325` | `prepare_bond_lock` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1328` | `prepare_bond_lock` | verify | verify_signature |  |
| `src/evm/prepare.rs:1357` | `prepare_bond_lock` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1383` | `prepare_bond_lock` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1403` | `prepare_bond_release` | verify | verify_anchor_inclusion_proof |  |
| `src/evm/prepare.rs:1405` | `prepare_bond_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1413` | `prepare_bond_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1428` | `prepare_bond_release` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1461` | `prepare_bond_impair` | verify | verify_anchor_inclusion_proof |  |
| `src/evm/prepare.rs:1463` | `prepare_bond_impair` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1514` | `prepare_bond_impair` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1532` | `prepare_bond_impair` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1564` | `prepare_bond_proof_root_publication` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1565` | `prepare_bond_proof_root_publication` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1567` | `prepare_bond_proof_root_publication` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1577` | `prepare_bond_proof_root_publication` | hash-for-id | key_hash |  |
| `src/evm/prepare.rs:1860` | `read_bond_snapshot` | hash-for-id | key_hash |  |
| `src/evm/sign.rs:11` | `ensure_instruction_ready` | verify | verify_signature |  |
| `src/evm/sign.rs:196` |  | sign | sign_digest |  |
| `src/evm/sign.rs:203` | `sign_digest` | sign | ecdsa,Signature,sign_ecdsa_recoverable |  |
| `src/evm/sign.rs:216` | `signer_address_from_private_key` | key-load | PublicKey,PublicKey::from_ |  |
| `src/finding_enforcement/observation_source.rs:22` |  | schema | _SCHEMA: &str = | `FINDING_BOND_OBSERVATION_REQUEST_SCHEMA,FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA,chio.finding.bond-observation-request.v1,chio.finding.bond-observation-response.v1` |
| `src/finding_enforcement/observation_source.rs:23` |  | schema | "chio.finding.bond-observation-request.v1" | `FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA,chio.finding.bond-observation-request.v1,chio.finding.bond-observation-response.v1` |
| `src/finding_enforcement/observation_source.rs:24` |  | schema | _SCHEMA: &str = | `FINDING_BOND_OBSERVATION_RESPONSE_SCHEMA,chio.finding.bond-observation-response.v1` |
| `src/finding_enforcement/observation_source.rs:25` |  | schema | "chio.finding.bond-observation-response.v1" | `chio.finding.bond-observation-response.v1` |
| `src/finding_enforcement/observation_source.rs:65` | `path` | hash-for-id | key_hash |  |
| `src/finding_enforcement/observation_source.rs:356` | `request_for` | hash-for-id | key_hash |  |
| `src/finding_enforcement/observation_source.rs:385` | `valid_observation` | hash-for-id | key_hash |  |
| `src/finding_enforcement/plan.rs:36` |  | schema | "chio.finding.enforcement-anchor.v1" | `FINDING_ANCHOR_CHECKPOINT_PUBLICATION_SCHEMA_V1,chio.finding.enforcement-anchor.v1` |
| `src/finding_enforcement/plan.rs:41` |  | schema | "chio.finding.anchor-checkpoint-publication.v1" | `chio.finding.anchor-checkpoint-publication.v1` |
| `src/finding_enforcement/plan.rs:167` | `require_enforcement_anchor_binding` | verify | verify_anchor_inclusion_proof |  |
| `src/finding_enforcement/plan.rs:263` | `require_anchor_publisher_lifecycle` | verify | verify_signed_authority_status | `FINDING_AUTHORITY_STATUS_SCHEMA_V1` |
| `src/finding_enforcement/plan.rs:279` | `require_anchor_publisher_lifecycle` | verify | verify_signature |  |
| `src/finding_enforcement/plan.rs:492` | `plan_finding_impairment` | hash-for-id | key_hash |  |
| `src/finding_enforcement/plan.rs:493` | `plan_finding_impairment` | hash-for-id | key_hash |  |
| `src/finding_enforcement/plan.rs:495` | `plan_finding_impairment` | hash-for-id | key_hash |  |
| `src/finding_enforcement/plan.rs:496` | `plan_finding_impairment` | hash-for-id | key_hash |  |
| `src/finding_enforcement/plan.rs:499` | `plan_finding_impairment` | hash-for-id | key_hash |  |
| `src/finding_enforcement/publish.rs:24` |  | schema | _SCHEMA: &str = | `FINDING_IMPAIRMENT_PUBLISHER_REQUEST_SCHEMA,FINDING_IMPAIRMENT_PUBLISHER_RESPONSE_SCHEMA,chio.finding.impairment-publisher-request.v1,chio.finding.impairment-publisher-response.v1` |
| `src/finding_enforcement/publish.rs:25` |  | schema | "chio.finding.impairment-publisher-request.v1" | `FINDING_IMPAIRMENT_PUBLISHER_RESPONSE_SCHEMA,chio.finding.impairment-publisher-request.v1,chio.finding.impairment-publisher-response.v1` |
| `src/finding_enforcement/publish.rs:27` |  | schema | _SCHEMA: &str = | `FINDING_IMPAIRMENT_PUBLISHER_RESPONSE_SCHEMA,chio.finding.impairment-publisher-response.v1` |
| `src/finding_enforcement/publish.rs:28` |  | schema | "chio.finding.impairment-publisher-response.v1" | `chio.finding.impairment-publisher-response.v1` |
| `src/finding_enforcement/verify.rs:289` | `require_signing_key` | key-encoding | ed25519,SigningAlgorithm::Ed25519,is_weak_ed25519 |  |
| `src/finding_enforcement/verify.rs:415` | `verify_finding_enforcement` | verify | verify_finding_enforcement |  |
| `src/finding_enforcement/verify.rs:425` | `verify_finding_enforcement` | verify | verify_finding_enforcement_inner |  |
| `src/finding_enforcement/verify.rs:446` | `verify_finding_collateral_snapshot` | verify | verify_finding_collateral_snapshot |  |
| `src/finding_enforcement/verify.rs:454` | `verify_finding_collateral_snapshot` | verify | verify_signed_finalized_bond_snapshot |  |
| `src/finding_enforcement/verify.rs:461` | `verify_finding_collateral_snapshot` | verify | verify_settlement_observer_lifecycle |  |
| `src/finding_enforcement/verify.rs:488` | `verify_finding_enforcement_for_reconciliation` | verify | verify_finding_enforcement_for_reconciliation |  |
| `src/finding_enforcement/verify.rs:494` | `verify_finding_enforcement_for_reconciliation` | verify | verify_finding_enforcement_inner |  |
| `src/finding_enforcement/verify.rs:505` | `verify_finding_enforcement_inner` | verify | verify_finding_enforcement_inner |  |
| `src/finding_enforcement/verify.rs:520` | `verify_finding_enforcement_inner` | verify | verify_signed_challenge_enforcement |  |
| `src/finding_enforcement/verify.rs:522` | `verify_finding_enforcement_inner` | verify | verify_signed_finalized_bond_snapshot |  |
| `src/finding_enforcement/verify.rs:537` | `verify_finding_enforcement_inner` | verify | verify_settlement_observer_lifecycle |  |
| `src/finding_enforcement/verify.rs:546` | `verify_finding_enforcement_inner` | verify | verify_finalization_dispatch_authority |  |
| `src/finding_enforcement/verify.rs:552` | `verify_finding_enforcement_inner` | verify | verify_penalty_dispatch_authority |  |
| `src/finding_enforcement/verify.rs:642` | `verify_settlement_observer_lifecycle` | verify | verify_settlement_observer_lifecycle |  |
| `src/finding_enforcement/verify.rs:673` | `verify_settlement_observer_lifecycle` | verify | verify_signed_authority_status | `FINDING_AUTHORITY_STATUS_SCHEMA_V1` |
| `src/finding_enforcement/verify.rs:706` | `verify_penalty_dispatch_authority` | verify | verify_penalty_dispatch_authority |  |
| `src/finding_enforcement/verify.rs:729` | `verify_penalty_dispatch_authority` | verify | verify_pinned_envelope |  |
| `src/finding_enforcement/verify.rs:785` | `verify_penalty_dispatch_authority` | verify | verify_signed_authority_status |  |
| `src/finding_enforcement/verify.rs:826` | `verify_finalization_dispatch_authority` | verify | verify_finalization_dispatch_authority |  |
| `src/finding_enforcement/verify.rs:851` | `verify_finalization_dispatch_authority` | verify | verify_signed_authority_status |  |
| `src/finding_enforcement/verify.rs:1095` | `ensure_snapshot_is_not_from_future` | hash-for-id | key_hash |  |
| `src/finding_enforcement/verify.rs:1239` | `recheck_finding_bond_observation` | hash-for-id | key_hash |  |
| `src/finding_enforcement/verify.rs:1240` | `recheck_finding_bond_observation` | hash-for-id | key_hash |  |
| `src/hook.rs:27` |  | schema | _SCHEMA: &str =,"chio.settle.observation.v1" | `chio.settle.observation.v1,chio.settle.outcome.v1` |
| `src/hook.rs:30` |  | schema | _SCHEMA: &str =,"chio.settle.outcome.v1" | `chio.settle.outcome.v1` |
| `src/ops.rs:11` |  | schema | _SCHEMA: &str =,"chio.settle-runtime-report.v1" | `chio.settle-runtime-report.v1` |
| `src/retry.rs:28` |  | schema | _SCHEMA: &str =,"chio.settle.dead-letter.v1" | `chio.settle.dead-letter.v1` |
| `src/solana.rs:96` | `verify_solana_binding_and_receipt` | verify | verify_solana_binding_and_receipt |  |
| `src/solana.rs:132` | `verify_solana_binding_and_receipt` | verify | verify_integrity_embedded_key |  |
| `src/solana.rs:161` | `prepare_solana_settlement` | verify | verify_solana_binding_and_receipt |  |
| `src/solana.rs:198` | `prepare_solana_settlement` | schema | "chio.settle.solana-release.v1" | `chio.settle.solana-release.v1` |
| `src/solana.rs:226` | `prepare_solana_settlement` | key-encoding | ed25519,signature.to_hex |  |
| `src/solana.rs:227` | `prepare_solana_settlement` | key-encoding | _key.to_hex |  |

Test, fuzz and Kani sites (counted per file, not listed line by line):

| file | scope | sign | verify | key-load | key-gen | key-encoding | other | schema ids seen |
|---|---|---|---|---|---|---|---|---|
| `src/automation.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 |  |
| `src/channel/rail.rs` | test (cfg(test) fn) | 0 | 1 | 0 | 0 | 0 | 0 |  |
| `src/channel/terminal_outcome.rs` | test (cfg(test) fn) | 2 | 0 | 0 | 0 | 0 | 0 |  |
| `src/channel/tests/artifacts.rs` | test | 12 | 14 | 4 | 0 | 0 | 1 | `chio.channel.dispute-policy.v1`, `chio.channel.funding-acknowledgement.v1` |
| `src/channel/tests/close_and_rail.rs` | test | 4 | 30 | 4 | 0 | 0 | 3 |  |
| `src/channel/tests/reservation.rs` | test | 6 | 42 | 5 | 0 | 2 | 1 | `chio.channel.prepared-reservation.v9` |
| `src/channel/tests/state_and_dispute.rs` | test | 21 | 41 | 5 | 0 | 0 | 0 | `chio.channel.lifecycle.v1`, `chio.channel.open.v1` |
| `src/channel/tests/support.rs` | test | 13 | 37 | 18 | 0 | 0 | 5 | `chio.channel.dispute-policy.v1`, `chio.channel.funding-acknowledgement.v1`, `chio.channel.funding-evidence.v1`, `chio.economy.state-batch.v1` |
| `src/channel/tests/terminal_projection.rs` | test | 0 | 6 | 1 | 0 | 0 | 0 |  |
| `src/channel/tests/terminal_rejection.rs` | test | 0 | 9 | 3 | 0 | 0 | 0 |  |
| `src/config.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 0 | 1 | `chio.web3-deployment.local-devnet.v1` |
| `src/evm/tests.rs` | test | 7 | 0 | 5 | 0 | 2 | 24 |  |
| `src/evm/tests/dual_sign.rs` | test | 0 | 0 | 0 | 0 | 0 | 3 |  |
| `src/evm/types.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 6 |  |
| `src/finding_enforcement/anchor_publisher_tests.rs` | test | 0 | 0 | 2 | 0 | 0 | 0 |  |
| `src/finding_enforcement/observation_source.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 3 |  |
| `src/finding_enforcement/test_anchor_proof.rs` | test | 2 | 0 | 1 | 0 | 0 | 0 |  |
| `src/finding_enforcement/tests.rs` | test | 1 | 44 | 7 | 0 | 0 | 7 |  |
| `src/hook.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 3 | `chio.settle.observation.v1`, `chio.settle.outcome.v1`, `chio.settle.outcome.v99` |
| `src/observe.rs` | test (inline mod) | 0 | 0 | 1 | 0 | 0 | 1 |  |
| `src/payments.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 1 | `chio.settlement-binding.v1` |
| `src/retry.rs` | test (inline mod) | 0 | 0 | 0 | 0 | 0 | 3 | `chio.settle.dead-letter.v1`, `chio.settle.dead-letter.v99` |
| `src/solana.rs` | test (inline mod) | 2 | 0 | 2 | 0 | 2 | 0 |  |
| `tests/approval_witness.rs` | test | 6 | 13 | 4 | 0 | 0 | 1 | `chio.settlement-binding.v1` |
| `tests/channel_schemas.rs` | test | 13 | 0 | 3 | 0 | 0 | 7 | `chio.channel.close.v1`, `chio.channel.funding-acknowledgement.v1`, `chio.channel.funding-evidence.v1`, `chio.channel.reservation.v1`, `chio.channel.terminal-outcome.v9`, `chio.channel.transition-replay.v9`, `chio.economy.anchor-view.v1` |
| `tests/runtime_devnet.rs` | test | 3 | 0 | 5 | 0 | 2 | 6 |  |
| `tests/support/approval.rs` | test | 1 | 1 | 2 | 0 | 0 | 0 |  |
| `tests/support/dispatch.rs` | test | 1 | 1 | 2 | 0 | 0 | 0 |  |
| `tests/web3_e2e_qualification.rs` | test | 4 | 0 | 4 | 0 | 2 | 8 | `chio.web3-e2e-qualification.v1`, `chio.web3-e2e-scenario.v1` |
| `tests/x402_approval_binding.rs` | test | 0 | 0 | 0 | 0 | 0 | 1 | `chio.settlement-binding.v1` |

Read by hand [R]:
- **EVM (secp256k1, boundary register row 1):** `sign_digest` (`src/evm/sign.rs:196-203`, `secp.sign_ecdsa_recoverable`), `signer_address_from_private_key` (`:216`), `dual_sign_digest` (`:154`, EIP-712); caller `prepare_dual_sign_release` (`src/evm/prepare.rs:1218`) signs with `input.operator_private_key_hex.expose_secret()`. The c5 paragraph deletes `src/evm/sign.rs:154-231` and the dependency.
- **Binding certificate:** `ensure_settlement_binding` (`src/evm/sign.rs:95-132`) calls `chio_web3::verify_web3_identity_binding`, which verifies under the key inside the certificate (`cutover-wave-items.md` line 66). `settlement_operator_key_hash` (`src/evm/prepare.rs:264-275`) requires `SigningAlgorithm::Ed25519` and uses `ed25519_bytes`.
- **Channel envelopes (Chio signatures):** generic `sign` (`src/channel/signed.rs:79`, `keypair.sign_wrapped(T::SIGNATURE_SCHEMA, ..)`); serde helpers parse hex keys and signatures and require canonical hex (`signed.rs:41-56`, `src/channel/replay.rs:952`); `ChannelTerminalOutcomeCommitment::sign(kernel_keypair)` (`src/channel/terminal_outcome.rs:73-75`, `chio.channel.terminal-outcome-commitment.v1`, role `Receipt` by w1b line 136). `src/channel/rail.rs` holds 85 `frost` lines.
- **Replay verifiers of deleted ids:** `verify_economic_state_batch_advance` (`src/channel/replay.rs:503`, `chio.economy.state-batch.v1`) and `verify_economic_state_view` (`:873`, `chio.economy.anchor-view.v1`), both RT D2 deletes (RT lines 76, 78).
- **Execution receipt:** built unsigned (`src/evm/finalize.rs:58-62, 97`, `CHIO_WEB3_SETTLEMENT_RECEIPT_SCHEMA`); RT line 421: it survives unsigned, only the registry row goes.
- **Solana lane (card a8d, not merged):** `src/solana.rs` (`mod solana`, `src/lib.rs:25`); `:226-227` copies the receipt's Ed25519 signature and kernel key as hex.
- `src/finding_enforcement/verify.rs:289` `require_signing_key` accepts only Ed25519; `src/finding_enforcement/plan.rs:161-169` `require_enforcement_anchor_binding` (`cutover-wave-items.md` line 66). `src/approval_witness.rs:76-78` verifies a governed approval token (`chio.governed-approval-token.v1`, `Subject`).
- The 94 `hash-for-id` rows are `operator_key_hash` and `key_hash` uses (key hashes compared with registry and binding evidence).

## 3. `cutover-wave-items.md` entries naming these crates

- Line 64, "**Binding certificates are pinned, never trusted on their own signature**" (steward ruling: "owners are the wave 3 card for `chio-settle` and `chio-web3`"); line 66, "**Wave 3, `chio-settle`**": `ensure_settlement_binding` (`src/evm/sign.rs:95-132`, called from `prepare_web3_escrow_dispatch`, `src/evm/prepare.rs:161`), `prepare_merkle_release` (`prepare.rs:280-300`; deleted by c5), `prepare_bond_release` and `prepare_bond_impair` (`prepare.rs:1395-1406, 1440-1464`; not pinned by `kernel_authority` on main; deleted by c5), `require_enforcement_anchor_binding` (`src/finding_enforcement/plan.rs:161-169`), and the new `prepare_escrow_release` and `prepare_bond_settlement`, which pass the configured operator `KeyId` to c4's verifiers. Line 68 and line 242 (tests, one set per crate): `binding_signed_by_an_unpinned_key_is_refused`; `empty_trusted_operator_key_set_is_refused`; `operator_key_id_mismatch_is_refused_before_any_signature_is_verified`.
- Lines 81-125, "**Wave 3: chio-settle release path (c5 paragraph, from the contracts author)**": line 87 "**chio-settle: one release path, authorised by `chio-web3-release`.**"; line 91 **Delete.** (`src/evm/sign.rs:154-231`, `Cargo.toml:30, 54`, eight `prepare_*` functions, `src/evm/types.rs:151-275`, `src/evm/tests/dual_sign.rs`, registry reads in `src/config.rs`, `src/observe.rs`, `src/channel/funding.rs`, `src/finding_enforcement/observation_source.rs`, `src/finding_enforcement/verify.rs`); line 98 **Add or change.** (`prepare_web3_escrow_dispatch` `:150`, `prepare_escrow_release`, `prepare_escrow_claim`, `prepare_bond_claim`, `prepare_escrow_refund` `:1297`, `prepare_bond_lock` `:1318`, `prepare_bond_settlement`, `prepare_bond_withdraw`, `read_escrow_snapshot` `:1796`, `read_bond_snapshot` `:1831`, `src/channel/rail.rs`, `src/channel/funding.rs`); line 106 "**The one-time store.**" (`chio_lms::SqliteStateStore`, two required settings in `src/config.rs`); line 107 "**Restore runbook hook.**" (`abandon_unsigned` as an operator command, named with the CLI owner in wave 6); line 109 **Tests.** (`tests/runtime_devnet.rs`, `tests/web3_e2e_qualification.rs`); line 114 **Gates** (`git grep -nE 'secp256k1|ecrecover|eip712|Eip712|DualSign|MerkleRelease|singleton_typed_proof|identity_registry|root_registry' -- crates/economy/chio-settle` prints nothing; `cargo test -p chio-settle` incl. `--test runtime_devnet`; `scripts/check-web3-contract-parity.sh`); line 119 (also in this wave, in `chio-web3`; see section 6); lines 121-125 "Not verified".
- Lines 158-160, "**Body freeze: finalized bond snapshot**": owner the body freeze, "with the wave 3 `chio-settle` cutover as the consumer".
- Line 196, "**Hedged signing breaks identity hashes that include a signature**": rule for every wave; not checked here.
- No entry names `chio-link` or `chio-metering` (search for each crate name).

## 4. Role-table ids

Ids defined as constants in these crates (or reached through a `chio-core-types` constant) that are in `role-table-registry-dump.txt`, plus RT rows whose sign or verify site is in these crates. Class from `role-table-ruled.md` (RT) or w1b (`w1b-keyset-roles-seal.md` section 3.4; "[assumed]" is w1b's tag, line 156).

| id | class or role | constant or site in these crates | source |
|---|---|---|---|
| `chio.oracle-conversion-evidence.v1` | DELETE (section 9.34) | `chio-link/src/lib.rs:17` | RT line 138 |
| `chio.channel.close.v1` | Subject [assumed] | `chio-settle/src/channel/close.rs:17` | w1b line 156 |
| `chio.channel.dispute.v1` | Subject [assumed] | `chio-settle/src/channel/dispute.rs:12` | w1b line 156 |
| `chio.channel.funding-acknowledgement.v1` | Subject [assumed] | `chio-settle/src/channel/open.rs:19` | w1b line 156 |
| `chio.channel.funding-evidence.v1` | Subject [assumed] | `chio-settle/src/channel/funding.rs:11` | w1b line 156 |
| `chio.channel.open-intent.v1` | Subject [assumed] | `chio-settle/src/channel/open.rs:18` | w1b line 156 |
| `chio.channel.open.v1` | Subject [assumed] | `chio-settle/src/channel/open.rs:20` | w1b line 156 |
| `chio.channel.release-authorization.v1` | Subject [assumed] | `chio-settle/src/channel/rail.rs:8`, `chio-settle/src/channel/rail.rs:110` | w1b line 156 |
| `chio.channel.reservation.v1` | Subject [assumed] | `chio-settle/src/channel/reservation.rs:21` | w1b line 156 |
| `chio.channel.state.v1` | Subject [assumed] | `chio-settle/src/channel/state.rs:22` | w1b line 156 |
| `chio.channel.terminal-outcome-commitment.v1` | Receipt | `chio-settle/src/channel/terminal_outcome.rs:11` | w1b line 136 |
| `chio.finding.anchor-checkpoint-publication.v1` | Subject [assumed] | `chio-settle/src/finding_enforcement/plan.rs:41` | w1b line 156 |
| `chio.governed-approval-token.v1` | Subject | `chio-settle/src/approval_witness.rs:6`, `chio-settle/src/approval_witness.rs:78` | w1b line 156 |
| `chio.economy.state-batch.v1` | DELETE (section 9.34) | verify via `chio-settle/src/channel/replay.rs:503` | RT line 78 |
| `chio.economy.anchor-view.v1` | DELETE (section 9.34) | verify via `chio-settle/src/channel/replay.rs:873` | RT line 76 |
| `chio.web3-settlement-execution-receipt.v1` | DELETE (section 9.34) | built unsigned `chio-settle/src/evm/finalize.rs:60, 97` | RT line 230 |
| `chio.key-binding-certificate.v1` | Subject | verified through `chio-web3` at `chio-settle/src/evm/sign.rs:100` | w1b line 339 |

Delete (spec `CHIO-PQ-1.md` section 9.34) with code in these crates:
- delete: `chio.oracle-conversion-evidence.v1` (`chio-link/src/lib.rs:7, 17, 165, 190-191`: built unsigned; the signer and verifier are in `chio-web3`, `w2e`). RT line 138.
- delete: `chio.economy.state-batch.v1` (`chio-settle/src/channel/replay.rs:503`, verifier call; signer only in tests, `chio-core-types`). RT line 78.
- delete: `chio.economy.anchor-view.v1` (`chio-settle/src/channel/replay.rs:873`, verifier call; also `tests/channel_schemas.rs:467`). RT line 76.
- delete: `chio.web3-settlement-execution-receipt.v1` (registry row only; the record is built unsigned at `chio-settle/src/evm/finalize.rs:60, 97` and survives, RT line 421). RT line 230.

Schema strings not in the registry dump, 28: `chio.link.runtime-report.v1` (`chio-link/src/monitor.rs:3`), `chio.billing-export.v1` (`chio-metering/src/export.rs:13`), `chio.cost-metadata.v1` (`chio-metering/src/cost.rs:11`), `chio.ccip-settlement-message.v1` (`chio-settle/src/ccip.rs:9`), `chio.channel.asset-binding.v1` (`chio-settle/src/channel/amount.rs:10`), `chio.channel.cancellation-transition-proof.v1` (`chio-settle/src/channel/projection/cancellation.rs:31`), `chio.channel.dispatch-transition-proof.v1` (`chio-settle/src/channel/projection/dispatch.rs:18`), `chio.channel.dispute-policy.v1` (`chio-settle/src/channel/open.rs:17`), `chio.channel.escrow-reservation.v1` (`chio-settle/src/channel/lifecycle.rs:120`), `chio.channel.id.v1` (`chio-settle/src/channel/open.rs:587`), `chio.channel.lifecycle.v1` (`chio-settle/src/channel/lifecycle.rs:10`), `chio.channel.predispatch-cancellation-evidence.v1` (`chio-settle/src/channel/projection/cancellation.rs:26`), `chio.channel.prepared-reservation.v1` (`chio-settle/src/channel/projection/prepared.rs:27`), `chio.channel.reservation-transition-proof.v1` (`chio-settle/src/channel/projection/prepared.rs:33`), `chio.channel.terminal-transition-proof.v1` (`chio-settle/src/channel/projection.rs:27`), `chio.channel.transition-replay.v1` (`chio-settle/src/channel/replay.rs:32`), `chio.finding.bond-observation-request.v1` (`chio-settle/src/finding_enforcement/observation_source.rs:23`), `chio.finding.bond-observation-response.v1` (`chio-settle/src/finding_enforcement/observation_source.rs:25`), `chio.finding.enforcement-anchor.v1` (`chio-settle/src/finding_enforcement/plan.rs:36`), `chio.finding.impairment-publisher-request.v1` (`chio-settle/src/finding_enforcement/publish.rs:25`), `chio.finding.impairment-publisher-response.v1` (`chio-settle/src/finding_enforcement/publish.rs:28`), `chio.settle-runtime-report.v1` (`chio-settle/src/ops.rs:11`), `chio.settle.dead-letter.v1` (`chio-settle/src/retry.rs:28`), `chio.settle.observation.v1` (`chio-settle/src/hook.rs:27`), `chio.settle.outcome.v1` (`chio-settle/src/hook.rs:30`), `chio.settle.solana-release.v1` (`chio-settle/src/solana.rs:198`), `chio.settlement-automation-job.v1` (`chio-settle/src/automation.rs:7`), `chio.settlement-binding.v1` (`chio-settle/src/approval_witness.rs:152`).

## 5. Doc references

The 85 lines of `deleted-id-doc-references.md` for the four deleted ids above, grouped by file, with the matching line range of that file in parentheses. `chio.oracle-conversion-evidence.v1` and `chio.web3-settlement-execution-receipt.v1` also appear in `skel-w2e.md` section 5 (their constants are in `chio-web3`).

- `docs/architecture/transparency/GAP-ANALYSIS.md` lines 51: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:23`)
- `docs/security/toolchain/wire-schema-duplicates.md` lines 49, 742: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:39-73`)
- `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json` lines 49: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:96`)
- `docs/standards/CHIO_ANCHOR_PROOF_BUNDLE_EXAMPLE.json` lines 51: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:100`)
- `docs/standards/CHIO_CCIP_PROFILE.md` lines 19: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:125`)
- `docs/standards/CHIO_SETTLE_PROFILE.md` lines 44: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:140`)
- `docs/standards/CHIO_WEB3_PROFILE.md` lines 75, 77: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:142-144`)
- `docs/standards/CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` lines 2, 192, 260: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:146-150`)
- `spec/CHIO-PQ-1.md` lines 1236, 1311, 1317, 1318: `chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:151-228`)
- `spec/PROTOCOL.md` lines 5191, 5193, 5232, 5257, 5194, 5233, 5258: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:329-1299`)
- `spec/schemas/chio-economy/anchor-view.v1.json` lines 25: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:378`)
- `spec/schemas/chio-economy/state-batch.v1.json` lines 25: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:381`)
- `spec/schemas/chio-oracle/v1/conversion-evidence.schema.json` lines 25: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:400`)
- `spec/schemas/chio-web3/v1/settlement-execution-receipt.schema.json` lines 18: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:449`)
- `spec/schemas/chio-web3/v1/settlement-proof-bundle.schema.json` lines 637: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:451`)
- `spec/schemas/chio-wire/v1/README.md` lines 158, 160: `chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:474-476`)
- `spec/schemas/chio-wire/v1/economy/economy-anchor-view-body.schema.json` lines 4, 1253: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:565-566`)
- `spec/schemas/chio-wire/v1/economy/economy-state-batch-body.schema.json` lines 4, 255: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:569-570`)
- `spec/schemas/registry.json` lines 1173, 1185, 2879, 2893: `chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:716-757`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-1.json` lines 77: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:859`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-2.json` lines 344: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:862`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-3.json` lines 37: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:863`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-4.json` lines 99: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:864`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-5.json` lines 86: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:865`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-6.json` lines 133: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:866`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-7.json` lines 290: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:867`)
- `spec/schemas/signed-artifact-examples/chio.economy.anchor-view.v1/captured-8.json` lines 207: `chio.economy.anchor-view.v1` (`deleted-id-doc-references.md:868`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-1.json` lines 64: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:870`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-2.json` lines 13: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:871`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-3.json` lines 12: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:872`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-4.json` lines 13: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:875`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-5.json` lines 13: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:876`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-6.json` lines 12: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:877`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-7.json` lines 12: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:878`)
- `spec/schemas/signed-artifact-examples/chio.economy.state-batch.v1/captured-8.json` lines 13: `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:879`)
- `spec/schemas/signed-artifact-examples/chio.oracle-conversion-evidence.v1/captured-1.json` lines 15: `chio.oracle-conversion-evidence.v1` (`deleted-id-doc-references.md:916`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-1.json` lines 327, 416, 447: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:981-984`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-2.json` lines 316, 405, 437: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:987-990`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-3.json` lines 381, 470, 501: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:993-996`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-4.json` lines 284, 373, 404: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:999-1002`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-5.json` lines 335, 424, 455: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:1005-1008`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-6.json` lines 296, 384, 414: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:1011-1014`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-7.json` lines 300: `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:1017`)
- `spec/schemas/signed-artifact-examples/chio.web3-settlement-proof-bundle.v1/captured-8.json` lines 343, 432, 463: `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:1020-1023`)
- `spec/schemas/signed-artifact-schemas.json` lines 779, 783, 799, 803: `chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1` (`deleted-id-doc-references.md:1049-1054`)
- `spec/wire-schemas.lock` lines 1453, 1513, 3693, 6008: `chio.economy.anchor-view.v1`, `chio.economy.state-batch.v1`, `chio.oracle-conversion-evidence.v1`, `chio.web3-settlement-execution-receipt.v1` (`deleted-id-doc-references.md:1185-1287`)

## 6. Facts the skeleton could not settle

- **Which wave 3 card does the `chio-web3` work.** `cutover-wave-items.md` lines 64-65 and 119 put binding-pin and registry-evidence work in `chio-web3` "in wave 3", with the `chio-settle` card; the map gives `chio-web3` to `w2e` (wave 2). Not settled.
- **Contracts branch first.** The c5 paragraph "assumes the contracts branch (c1, c2, c3, c4, c7, c6) has merged into the cutover first; if it has not, this paragraph cannot start" (`cutover-wave-items.md` line 85). The merge order of `project/pq-contracts` into `project/pq-cutover` against wave 3 is not in the map.
- **Channel flows with several releases.** `cutover-wave-items.md` line 124: whether any channel flow needs more than one on-chain release per escrow is "a design question for chio-lead before the wave starts".
- **FROST in channels.** 163 `frost` lines in `chio-settle` (w2d line 238: "same [U]"); what replaces each was not read.
- **Key material.** Where `operator_private_key_hex` (EVM) and the channel `Keypair`s come from in production was not traced; c5 leaves the release master secret to "WS2's custody decision".
- Cards a8d (Solana lane) and a8u (anchor pins) are not merged at `2949907fc5`; their files are still present.
- `chio-link` has no signer and is in wave 3 only because it depends on `chio-core` (`w3d`); `chio-metering` has no crypto site at all. Neither is named by any card read.
- Test-only sites (510 rows in `chio-settle`) were not read.
