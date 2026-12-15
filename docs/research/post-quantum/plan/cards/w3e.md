# W3e: `chio-link`, `chio-metering` and `chio-settle` on ML-DSA-87, role-resolved, identified by body, with no Chio-held secp256k1

Wave 3 owner card for the three economy crates that `crate-migration-order.md` assigns to `w3e`. The map sizes it S with 50 hits. That count is wrong: the skeleton scan (`skel-w3e.md`) found 301 production sites, and this author re-read all 301 on `origin/main` (section 3.2). The card is over L, so it is split into four cards, w3e-1 to w3e-4 (section 2). Owner: the economy author, one worker per split card.

Evidence tags: **[V]** read by the card author with `git show` or `git grep` on arc `origin/main` at `2949907fc5`, inside one crate folder at a time. **[R]** taken from a card or ruling in this folder, not re-read in code. **[U]** not verified; the worker checks it before the first commit. a8d (Solana deletion) and a8u (self-key pins) are not merged at `2949907fc5`; their sites are cited as they stand on main.

Abbreviations: `E` = `crates/economy`. `ST` = `E/chio-settle/src`. `CH` = `ST/channel`. `FE` = `ST/finding_enforcement`. `EV` = `ST/evm`. `LK` = `E/chio-link/src`. `MT` = `E/chio-metering/src`. `KN` = `crates/kernel/chio-kernel/src`. `SQ` = `crates/platform/chio-store-sqlite/src`. `TC` = `crates/platform/chio-control-plane/src/trust_control`. `CWI` = `cards/cutover-wave-items.md`. `RTR` = `cards/role-table-ruled.md`. `DIR` = `deleted-id-reachability.md`.

## 1. Goal

At the joint merge, after all four parts, the three crates build and pass their tests on `project/pq-cutover` with the w1a and w1b API and the migrated wave 2 crates. No crate:

- carries a full public key in a signed artifact or a trust struct;
- verifies an artifact under the key that the artifact carries;
- hashes signature bytes into an id, digest, chain link, cache key or dedup key;
- names an algorithm;
- holds a secp256k1 key or produces a secp256k1 or EIP-712 signature.

Every verifier takes its expected role and resolves the signer's `KeyId` through a `RoleKeyResolver`, or checks it against a pinned `KeyId` and a `KeySet` side table. On chain, the operator is named by `operatorKeyId` (`bytes32` `KeyId`), which comes from configuration, never from a presented artifact. Release on chain is LM-OTS through `chio-web3-release` (c4). The only classical signatures left in the crates' trust path are the ones in the boundary register (section 3.5), and the crates hold none of their keys.

## 2. Branch, split and order

`chio-link` and `chio-metering` are leaves of `chio-settle` and merge alone. `chio-settle` builds only as one crate. Its three split cards are reviewed as separate PRs into a joint branch `pq/w3e-settle-joint`, cut from `project/pq-cutover` after w3e-1 merges, in the same way as the a7 joint merge. The joint branch merges into `project/pq-cutover` once, only when w3e-2, w3e-4 and w3e-3 are all approved and the combined tip passes. The `chio-settle` frontier row is added only by that merge. Each split PR keeps `cargo build -p chio-settle --lib` green on the joint branch; no split needs a stub, because each touches only its own modules and the public types it changes.

| Order | Card | Crates and scope | Waits for (owner) | Size | Sites |
|---|---|---|---|---|---|
| 1 | **w3e-1** | `chio-link`, `chio-metering`; the `chio-web3-bindings` back-edge re-run | w1a, w1b; w2e-4 (oracle evidence fields, `chio-core::web3`); w3d-1 (`chio-core`) | S | 3 |
| 2 | **w3e-2** | `chio-settle` outside `channel/` and outside the release path: approval witness, finding enforcement, kernel authority, capital instruction and bond lock verification, hook, retry, ops, ccip, automation, docs; Solana if a8d has not merged | w3e-1; w2e-2 (`chio-finding`), w2e-3 (`chio-open-market`), w2e-4 (`chio-credit`, `chio-web3`), w2d (`chio-federation`), w1-sweep (`chio-security-types`), w2e-1 (`chio-web3-bindings`), `chio-egress-contract` (w2-sweep-1) | M | 62 |
| 3 | **w3e-4** | `chio-settle/src/evm/**`, `config.rs`, `observe.rs`, registry reads, new release functions (c5) | w3e-2, contracts branch (c1, c2, c3, c4, c7, c6) merged into `project/pq-cutover`, w2e-4 B4 layer and B8 freeze | L | 78 plus c5 |
| 4 | **w3e-3** | `chio-settle/src/channel/**` | Migrate after w3e-4, w2d quorum API, w1a economic anchor API (B2) and B3 role layer | L | 158 |

Total `chio-settle` production sites: 62 + 158 + 78 = 298 [V].

Lead order (23:27 ET). Migrate the channel module under D9. Proceed with w3e-4 before w3e-3 after the other dependencies clear. The release path reads channel types through `prepare_authorized_channel_merkle_release` (`EV/prepare.rs:363`), which c5 deletes. Recheck remaining references on the joint tip. Any build failure blocks that split and the joint merge.

Critical path. `chio-kernel` (w3a-0) depends on `chio-link` and `chio-settle` (map rows 148 and 151 [R]; w3a-0 row "chio-link, chio-settle | w3e | BLOCK" [R]). The w3a-0 integration gate waits for the joint merge. w3e-4 waits for the contracts branch. That makes the contracts branch a prerequisite of w3a-0, which the master plan does not say (F9).

Commit order inside each split (each commit compiles what it touches; lane runs `cargo test -p <crate>` for the targets the rule 4 probe allows):

- **w3e-1:** (1a) `chio-metering`: register the two unsigned body ids through w1b (section 3.2). (1b) `chio-link`: drop the two `None` assignments and fix the docs. (1c) after w3d: re-run `cargo test -p chio-web3-bindings --test parity` and every other `chio-web3-bindings` target; clear its deferred-targets ledger row.
- **w3e-2:** (2a) mechanical codemod `w1a-signer-api` [R] over the non-channel, non-EVM files. (2b) `SettlementKernelAuthority` to a Receipt `KeyId` set. (2c) approval witness. (2d) finding enforcement pins, `SignedBodyRef`, checkpoint body digest. (2e) `ensure_instruction_ready` and `prepare_bond_lock` to role-resolved verification. (2f) docs and register seed rows.
- **w3e-3:** see section 3.2 `channel/`; one commit per sub-step in that section.
- **w3e-4:** c5 commit list [R `CWI` 81-125], plus (4x) `ensure_settlement_binding` onto the w2e-4 pinned API with the configured operator `KeyId`.

## 3. Files and crates

### 3.0 Findings on main: works, but not correct by construction

| # | Where [V] | What merely works |
|---|---|---|
| F1 | `CH/validation.rs:10-17` `digest(domain, value)` over the whole struct; used by `SignedChannelOpenIntentV1::digest` (`CH/open.rs:233-236`), `SignedChannelFundingAcknowledgementV1::digest` (`CH/open.rs:471-474`), `SignedChannelOpenV1::digest` (`CH/open.rs:568-571`), `SignedChannelCloseV1::digest` (`CH/close.rs:117-120`), `SignedChannelDisputeV1::digest` (`CH/dispute.rs:163-166`), `ChannelStateChainProofV1::digest` (`CH/dispute.rs:25-32`, holds `Vec<SignedChannelStateV1>`), `SignedChannelFundingEvidenceV1::digest` (`CH/funding.rs:350-353`), `SignedChannelReleaseAuthorizationV1::digest` (`CH/rail.rs:163-166`), `SignedChannelReservationV1::digest` (`CH/reservation.rs:120-123`), `SignedChannelStateV1::digest` (`CH/state.rs:617-620`), `ChannelPreparedReservationV1::digest` (`CH/projection/prepared.rs:130-161`, holds the signed open intent and open) | Each digest covers signature bytes. Under hedged signing, a second valid signature over the same body gives a second id. `derive_channel_id(open_intent_digest, ack_digest)` (`CH/open.rs:575`), `reservation.body.open_digest`, receipt channel metadata (`CH/state.rs:384, 389`) and every transition proof chain off these. Today it works because Ed25519 is deterministic. |
| F2 | `CH/state.rs:350-353` and `CH/terminal_outcome.rs:196-200` | `receipt_digest` is SHA-256 of the canonical whole `ChioReceipt`, signature included. Same class as F1. The kernel computes the same value (`KN/.../tool_outcome/release/terminal.rs:244-257` [R w3a-0]). |
| F3 | `FE/plan.rs:58-64` `finding_anchor_checkpoint_statement_sha256` | Hashes the canonical `Web3CheckpointStatement`, which contains `signature: Signature` (`E/chio-web3/src/anchors.rs:48-72`). The hash goes into the anchored enforcement parameters (`FE/plan.rs:144-158`). |
| F4 | `FE/verify.rs:562-569, 731` `signed_envelope_sha256` | `enforcement_envelope_sha256`, `penalty_envelope_sha256` and `bond_snapshot_envelope_sha256` (`FE/verify.rs:306-337`) are digests over whole signed envelopes. w2e-2 F4 [R] already replaces the producer side with `SignedBodyRef`; this crate is the consumer. |
| F5 | `CH/rail.rs:537` `signed_envelope_digest: frost.proof_digest()` | The release binding identifies the FROST authorization by a digest over the aggregate signature. w2d [R] deletes `proof_digest` and `signed_envelope_digest` from `EconomicQuorumBindingV1`. |
| F6 | `EV/sign.rs:95-132` `ensure_settlement_binding` | Calls `verify_web3_identity_binding(binding)`, which verifies the binding under the certificate's own key, then checks purpose, chain and `settlement_address == config.operator_address`. The Chio key is never pinned. Row 38 [R `CWI` 64-68]. |
| F7 | `EV/prepare.rs:259-278` `settlement_operator_key_hash(binding)` | `operatorKeyHash` sent to chain is `keccak256` of the Ed25519 key carried by the presented binding. The on-chain operator identity therefore comes from the artifact, not from configuration. c3 [R line 183] replaces it with `operatorKeyId`. |
| F8 | `EV/sign.rs:11` `instruction.verify_signature(&instruction.signer_key)`; `EV/prepare.rs:1328` `request.bond.verify_signature(&request.bond.signer_key)` | Embedded-key verification of the capital instruction and the credit bond. Both are in `scripts/self-key-verify-baseline.tsv:15-16` as `SELF-KEY-PIN-ECONOMY`. Each feeds a money decision (escrow dispatch, bond lock). |
| F9 | `KN/kernel/construction.rs:868-877` and `KN/tool_outcome/release/terminal.rs:244-264` at `2949907fc5` | The public setter accepts a caller-supplied `QualifiedChannelTerminalAuthority` with a durable store. The kernel calls `body.sign(kernel_keypair)` at line 255 and verifies at 261. The earlier search for `ChannelSignatureV1::sign` missed this production path. The test-only in-tree authority implementation does not constrain downstream code. The lead superseded deletion with migration (D9). |
| F10 | `CH/terminal_outcome.rs:125-139, 168-194` | `verify_channel_terminal_outcome_commitment` verifies under the embedded `kernel_key` first, then compares it with the trusted key. Verify-then-pin. The order is safe today because the result is not used before the compare, but the review bar wants pin-then-verify. |
| F11 | `CH/reservation.rs:114-118` | `SignedChannelReservationV1` carries `payer_signature` (payer) and `authority_signature` (`ChannelReservationAuthorityV1`, `CH/reservation.rs:149`) under one schema id. One schema id, two signer roles. `ensure_schema_role` cannot express that (B3). |
| F12 | `LK/lib.rs:1-7`, `LK/lib.rs:190-191` | The crate doc says signing happens downstream; nothing signs. Register row 4 says chio-link handles price-feed signatures; it verifies none (no secp256k1, no signature check; Pyth Hermes signatures are not checked, Chainlink is read by RPC). The a5 `oracle-price-feed` seed matches nothing. |
| F13 | `MT/cost.rs:11` `chio.cost-metadata.v1`, `MT/export.rs:13` `chio.billing-export.v1`; `LK/monitor.rs:3` `chio.link.runtime-report.v1`; `ST/hook.rs:27, 30`, `ST/ops.rs:11`, `ST/retry.rs:28`, `ST/ccip.rs:9`, `ST/automation.rs:7`, `FE/publish.rs:24-28`, `FE/observation_source.rs:22-25` | Unsigned schema ids that no registry lists. They carry no signature and need no role, but the w9 gate checks deleted ids only; nothing checks that an unsigned id is declared unsigned (B6). |
| F14 | `ST/channel/tests/close_and_rail.rs:672` | The lib test target names `chio_kernel::admission_operation::StoreMutationFence`, a re-export of `chio_core_types::StoreMutationFence` (`crates/core/chio-core-types/src/lib.rs:176`). That one path makes the whole lib test target need `chio-kernel`, a later wave. |
| F15 | `ST/Cargo.toml` dev-dependencies | `chio-kernel` (w3a-0, which depends on `chio-settle`) is a dev-dependency. The map's back-edge list (line 265) and the deferred-targets ledger list only `chio-anchor`. |
| F16 | `CH/replay.rs:503, 855, 873, 466, 815` | Replay verifies `chio.economy.state-batch.v1` and `chio.economy.anchor-view.v1` signatures under `ChannelTransitionReplayAnchorPinsV1.signer_public_key` (`CH/replay.rs:44-50`). B2 retains both under EconomicAnchor. Replace the supplied public key with an independently pinned KeyId and epoch. |

F1, F2, F3, F5 and F7 break under hedged signing or under the KeyId model; they are fixed in this card. F6 and F8 are row 38 and self-key items fixed in this card. F9, F11 and F16 have migration rulings under B1, B3 and B2 respectively.

### 3.1 Shared API decisions (reused from w2e; nothing new is invented here)

- **Envelope.** `SignedExportEnvelope<T>` is `{body, signer: KeyId, signature}` with `sign(body, &RoleSigner)`, `verify(&dyn RoleKeyResolver) -> VerifiedExport<T>`, `verify_as(&KeyId, &KeySet)` and `body_ref() -> SignedBodyRef` [R w2e 3.1; landed by w1a, B1 there].
- **Body reference.** `SignedBodyRef` = SHA-256(`"chio.signed-body-ref.v1\0"` ‖ SHA-256(schema) ‖ signer `KeyId` ‖ SHA-256(canonical body)). Every field this card renames from `*_envelope_sha256` holds a `SignedBodyRef` hex string and is renamed `*_body_ref`.
- **Co-signed forms.** Each party keeps `{signer: KeyId, signature}`. Identity is the body (which names each party's `KeyId`) plus the ordered party `KeyId`s. Signature bytes never enter it.
- **Codemod.** `w1a-signer-api`, written by the w2e-1 worker [R w2e B3], runs first in w3e-2 and w3e-3.
- **Unsigned bodies.** Settlement dispatch, settlement execution receipt and oracle conversion evidence stay as unsigned bodies (lead flow rulings; `DIR` 189-192 [R]).
- **Pinned operator.** One configured `operator_key_id: KeyId` in `SettlementChainConfig` replaces `operator_address` as the Chio identity check, and is the only source of `operatorKeyId` on chain. `operator_address` stays as the chain account (register row 1).

Channel signatures (w3e-3, [B3 roles and two-wrapper contract](w3e-channel-roles.md)). `ChannelSignatureV1 { signer_id, key_epoch, signer_key: PublicKey, signature }` (`CH/signed.rs:25`) becomes `ChannelSignatureV1 { signer_id, key_epoch, signer: KeyId, signature: Signature }`. The signed payload `ChannelSignaturePayloadV1` names `signer: KeyId` in place of `signer_key`. Each typed slot fixes its schema and role, checks id, epoch and `KeyId` first, then resolves with `RoleKeyResolver` and verifies. Reservation uses the shared unsigned payload and separate domains in B3. Trust structs (`ChannelOpenTrustV1` `CH/open.rs:242`, `ChannelFundingAuthorityV1` `CH/funding.rs:359`, `ChannelReservationAuthorityV1` `CH/reservation.rs:149`, `ChannelReleasePublisherTrustV1` `CH/rail.rs:171`, `ChannelDisputeSubmitterV1` `CH/dispute.rs:171`, `ChannelTransitionReplayAuthorityPinsV1` `CH/replay.rs:83`) hold `KeyId`. This is the w2e co-signed form specialised to the channel's id-plus-epoch party naming.

### 3.2 Per file: every production site and its change

Each line below lists the sites the skeleton found (`function[kind] lines`) and the change. All 301 rows were re-read on `origin/main`; each named symbol is on its cited line [V]. Sites the skeleton missed are marked **(extra)**.

#### `chio-metering` (w3e-1, 2 sites)

- `MT/cost.rs:11` `COST_METADATA_SCHEMA = "chio.cost-metadata.v1"` and `MT/export.rs:13` `BILLING_EXPORT_SCHEMA = "chio.billing-export.v1"`: unsigned. No code change. The ids join the unsigned-schema list (B6). The crate has no crypto, no key and no receipt signature check [V]; `receipt_id` fields (`MT/cost.rs:73`, `MT/export.rs:24`) copy the receipt's body id and are unchanged.

#### `chio-link` (w3e-1, 1 site)

- `LK/lib.rs:165` `schema: CHIO_ORACLE_CONVERSION_EVIDENCE_SCHEMA` in `to_conversion_evidence` (`LK/lib.rs:155-195`): the evidence stays an unsigned body. After w2e-4 deletes `oracle_public_key` and `signature` from `OracleConversionEvidence` [R `DIR` 192], delete `oracle_public_key: None` and `signature: None` (`LK/lib.rs:190-191`).
- **(extra)** `LK/lib.rs:1-7` doc: replace "signing happens downstream" with "the evidence is an unsigned body; trust rests on the provider and the chain read (boundary register rows 2 and 4)".
- **(extra)** `E/chio-link/README.md:32` and `E/chio-link/ARCHITECTURE.md:59, 70` [V]: delete the `assert!(evidence.signature.is_none())` example and the "sets both oracle key and signature to `None`" wording; keep the line that says Pyth signatures are not verified, reworded as a register reference.
- `LK/tests.rs:354` `builds_conversion_evidence`: has no signature assert [V]; unchanged. The new body-only test is in section 7.
- `LK/monitor.rs:3` `chio.link.runtime-report.v1`: unsigned, unregistered (B6).

#### `chio-settle` non-channel, non-release (w3e-2, 62 sites)

- `ST/approval_witness.rs` (3): `verify_governed_approval[verify] 64, 76`. `expected_approver: &PublicKey` and `expected_subject: &PublicKey` become `&KeyId`; verification resolves through a `RoleKeyResolver` under `AuthorityRole::Subject` for `chio.governed-approval-token.v1` [R w1b], after the pinned-`KeyId` compare. Replay stays keyed by `request_id` plus `intent_hash` (body only; already correct). `validate_binding[schema] 152` `chio.settlement-binding.v1`: unsigned context binding, unchanged. Consumers `ST/payments.rs:85, 156` follow the signature; `ST/payments.rs:206` `.to_hex()` is on a SHA-256 value and is unchanged.
- `ST/automation.rs` (3): `[schema] 7` unsigned, unchanged. `build_settlement_watchdog_job[hash-for-id] 78, 85`: the job id text includes `operator_key_hash=`; rename to `operator_key_id=` with the 64-hex `KeyId` (lands in w3e-4 with the dispatch field rename; listed here because the file is w3e-2's).
- `ST/ccip.rs` (1): `[schema] 9` unsigned, unchanged.
- `ST/hook.rs` (2): `[schema] 27, 30` unsigned, unchanged.
- `ST/ops.rs` (1), `ST/retry.rs` (1): `[schema] 11`, `[schema] 28` unsigned, unchanged.
- `FE/observation_source.rs` (7): retain schema ids at 22-25. Change `path` (65), `request_for` (356) and `valid_observation` (385) under B8. Use `operatorKeyId` and body references. Remove registry fields, the old key hash and epoch, and remote active flags. Require an independently observed response matching the request and fresh evidence for every phase. Preserve bearer-token redaction and zeroization.
- `FE/publish.rs` (4): `[schema] 24-28` unsigned, unchanged.
- `FE/plan.rs` (10): `[schema] 36` `chio.finding.enforcement-anchor.v1` unsigned parameter body, unchanged. `[schema] 41` `chio.finding.anchor-checkpoint-publication.v1`: `SignedFindingAnchorCheckpointPublication` is `SignedExportEnvelope<_>` (`FE/plan.rs:43-55`) and follows the w2e envelope; its role is `Subject` at `4a714068aa`, with the control-plane authority-status key pinned (`TC/finding_operator_status.rs:8-18`). `require_enforcement_anchor_binding[verify] 167` (`FE/plan.rs:161-196`) and `require_anchor_publisher_lifecycle[verify] 263, 279` (`FE/plan.rs:210-300`): the compares of `receipt.kernel_key`, `checkpoint_statement.kernel_key` and `certificate.chio_public_key` with `policy.key` become `KeyId` compares made before any signature verification; `publication.signer_key != *status_authority || !verify_signature(...)` (`FE/plan.rs:277-284`) becomes `publication.verify_as(status_authority_key_id, &keys)`. `FindingAnchorPublisherEvidence.status_authority: &PublicKey` (`FE/plan.rs:71-79`) becomes `&KeyId` plus `&KeySet`. `plan_finding_impairment[hash-for-id] 492-499`: `operator_key_hash` becomes `operator_key_id`. **(extra)** `FE/plan.rs:58-64` (F3): `finding_anchor_checkpoint_statement_sha256` hashes the statement body only (the checkpoint statement without `signature`), under a new domain `chio.finding.anchor-checkpoint-statement.v2\0`; the `Web3CheckpointStatement` body type is w2e-4's [R]. **(extra)** `FE/plan.rs:144-158` `enforcement_anchor_parameters`: `enforcement_envelope_sha256` and `penalty_envelope_sha256` become `enforcement_body_ref` and `penalty_body_ref`.
- `FE/verify.rs` (24): `require_signing_key[key-encoding] 289` (`FE/verify.rs:288-295`): delete (Ed25519 weak-key check; ML-DSA keys are checked by `KeySet` load). `verify_finding_enforcement[verify] 415, 425`, `verify_finding_collateral_snapshot[verify] 446, 454, 461`, `verify_finding_enforcement_for_reconciliation[verify] 488, 494`, `verify_finding_enforcement_inner[verify] 505, 520, 522, 537, 546, 552`, `verify_settlement_observer_lifecycle[verify] 642, 673`, `verify_penalty_dispatch_authority[verify] 706, 729, 785`, `verify_finalization_dispatch_authority[verify] 826, 851`: every `verify_pinned_envelope(x, &key, ..)` and `verify_signed_authority_status(x, &key)` (both from `chio-finding`) becomes the w2e-2 `verify_as(&KeyId, &KeySet)` form, with the `KeyId` compare first. `FindingEnforcementPins` (`FE/verify.rs:37-55`: `finalization_authority`, `settlement_observer`, `seller`) and `FindingPenaltyAuthorityPolicy.key` (`FE/verify.rs:141`, compared with `enforcement.penalty_key` at `FE/verify.rs:715`) and `FindingSettlementObserverEvidence.status_authority` hold `KeyId`. The pins' role-disjointness check stays and compares `KeyId`s. `signed_envelope_sha256` (`FE/verify.rs:562-569, 731`) becomes `body_ref()` and the fields at `FE/verify.rs:306-337` become `*_body_ref` (F4). `ensure_snapshot_is_not_from_future[hash-for-id] 1095` and `recheck_finding_bond_observation[hash-for-id] 1239, 1240`: `operator_key_hash` becomes `operator_key_id`; the compare uses the configured operator `KeyId`, not the snapshot's own value.
- `ST/solana.rs` (6): `verify_solana_binding_and_receipt[verify] 96, 132`, `prepare_solana_settlement[verify] 161`, `[schema] 198`, `[key-encoding] 226, 227`. Deleted with the file by a8d [R]. If a8d has not merged when w3e-2 starts, w3e-2 applies a8d's deletion list unchanged and says so in the PR body.
- **(extra)** `ST/config.rs:238-281` `SettlementKernelAuthority { trusted_keys: Vec<PublicKey> }`: becomes `{ trusted_receipt_signers: BTreeSet<KeyId> }` (non-empty; a set, so duplicates cannot be represented). `trusts()` compares `KeyId`. Receipt verification resolves under `AuthorityRole::Receipt` and then checks membership. Configuration that names a public key is refused at parse.
- **(extra)** `ST/lib.rs:5` doc names Ed25519 and Solana: rewrite to "ML-DSA-87 Chio signatures; LM-OTS release on chain; chain account signatures stay with the RPC node". `ST/lib.rs` `pub use evm::{...}` loses the deleted names in w3e-4.
- **(extra)** `EV/sign.rs:5-93` `ensure_instruction_ready` and `EV/prepare.rs:1318-1340` `prepare_bond_lock` (F8): in w3e-2, replace the embedded-key verify with resolver verification under `Capability` for the capital instruction and `TrustServiceAttestation` for the credit bond (`4a714068aa`), plus a configured trusted issuer `KeyId` set in `SettlementChainConfig`. Delete `scripts/self-key-verify-baseline.tsv:15-16`. The lines are in w3e-4's files but the change is a verify fix, not a release-path change, so it lands early.

#### `chio-settle/src/channel/**` (w3e-3, 158 sites)

**Migrate w3e-3 after w3e-4.** B1, B2 and B3 are decided. Apply [the channel contract](w3e-channel-roles.md) to all consumers in [the independent inventory](w3e-d9-review.md). Preserve channel functionality. Require the B2 core API, registry, schema and quorum changes before acceptance.

- (3a) `CH/signed.rs` (5): `deserialize_canonical_public_key[key-load/key-encoding] 41` delete; `deserialize_canonical_signature[key-encoding] 55, 56` becomes the w1a `sig1.` serde; `sign[sign] 79` takes `&RoleSigner`; `verify[verify] 110` as in section 3.1.
- (3b) Trust structs to `KeyId` (section 3.1). `CH/replay.rs` `deserialize_optional_canonical_public_key[key-load/key-encoding] 952` delete; `trusted_kernel_key: Option<PublicKey>` (`CH/replay.rs:92`) becomes `Option<KeyId>`.
- (3c) Body identity (F1, F2). Every `Signed*::digest` listed in F1 becomes `identity()` over the canonical unsigned body with ordered signer bindings (including slot, party id, key epoch and KeyId as applicable, using the exact B3 object C for reservation) under a new domain string with suffix `.identity.v2\0`; the old `*_DIGEST_DOMAIN` constants are deleted, including the public `SIGNED_CHANNEL_RELEASE_AUTHORIZATION_DIGEST_DOMAIN` (`CH/rail.rs:22`; consumer `SQ/channel_release_publisher_store.rs:1`, w5). `ChannelStateChainProofV1` and `ChannelPreparedReservationV1` hash member identities, not member structs. `receipt_digest` (`CH/state.rs:350`, `CH/terminal_outcome.rs:196`) becomes SHA-256 over the receipt body under a function exported for the kernel (`pub fn channel_receipt_body_digest`), so `KN/.../terminal.rs:244-257` (w3a-0) computes the same value. `derive_channel_receipt_authority_digest(kernel_key: &PublicKey)` (`CH/state.rs:321-325`) takes `&KeyId`.
- (3d) Verifiers, with the pinned `KeyId` compare before signature work: `CH/open.rs` (26) `verify_channel_open_intent[verify] 305, 315, 321`, `payer_signature_binding[verify] 386`, `payee_signature_binding[verify] 399`, `verify_channel_funding_acknowledgement[verify] 478, 485`, `verify_channel_open_consent[verify] 594, 604, 605, 611`, `verify_admitted_channel_open[verify] 675, 680`; `[schema] 17-20, 145, 432, 513, 587` are under `Subject` (channel family) [R w1b 156] and unchanged as strings; `tier_for[hash-for-id] 140`, `validate[hash-for-id] 178, 179, 186`, `verify_channel_open_intent[hash-for-id] 353`: `original_operator_key_hash` becomes `original_operator_key_id`. `CH/close.rs` (9): `[schema] 17, 52`; `verify_channel_close[verify] 241, 261, 268, 320`; `verify_effective_channel_close[verify] 386`; `verify_effective_channel_dispute_advance[verify] 402`; `effective_close_from_authority[verify] 541`. `CH/dispute.rs` (4): `[schema] 12`, `build_channel_state_chain[schema] 120`, `verify_channel_dispute[verify] 248, 256`. `CH/funding.rs` (9): `[schema] 11`, `validate[schema] 285`, `verify_channel_funding_evidence[verify] 421, 427`; `validate[hash-for-id] 52, 64, 203, 212, 321`: `operator_key_hash` becomes `operator_key_id`. `CH/lifecycle.rs` (3): `[schema] 10, 120`, `verify_channel_lifecycle_snapshot[verify] 269`. `CH/reservation.rs` (10): `[schema] 21, 50`, `verify_channel_reservation_proposal[verify] 189, 208, 214, 244, 248`, `verify_admitted_channel_reservation[verify] 327, 336, 386`. `CH/state.rs` (9): `[schema] 22, 84`, `verify_channel_receipt_binding[verify] 340, 380` (the `receipt.kernel_key != trusted_kernel_key` compare becomes a `KeyId` compare and `verify_integrity_embedded_key` becomes Receipt-role resolution), `verify_channel_state_transition[verify] 526, 567`, `[verify] 582`, `verify_retained_signed_channel_state[verify] 589, 607`. `CH/amount.rs` (2): `[schema] 10`, `verify_round_trip[verify] 84` (canonical round-trip; unchanged). `CH/terminal.rs` (1): `verify_channel_terminal_advance[verify] 243`.
- (3e) Terminal outcome (`CH/terminal_outcome.rs`, 9): `[schema] 10, 11`; `sign[sign] 73, 75` takes `&RoleSigner` (Receipt role [R w1b 136]); `SignedChannelTerminalOutcomeCommitmentV1` (`CH/terminal_outcome.rs:85`) holds `signer: KeyId`, not `kernel_key`; `verify_integrity_embedded_key[verify] 125, 126` deleted; `verify_channel_terminal_outcome_commitment[verify] 168, 175, 180` pins the `KeyId` first, then verifies (F10). `reservation_digest` in the body uses the 3c identity.
- (3f) Quorum (F5). `CH/rail.rs` (14): imports move from `EconomicFrostBindingV1` and `VerifiedFrostAuthorization` to `EconomicQuorumBindingV1` and `VerifiedQuorumAuthorization` [R w2d 45-135]. `verify_channel_release_authorization[verify] 521, 528, 531` takes `&VerifiedQuorumAuthorization` (not `Clone`) for `QuorumAuthorizationDomain::ChannelClose`; `signed_envelope_digest` (`CH/rail.rs:537, 613`) is deleted and `signer_set_digest` comes from the certificate. `verify_signed_channel_release_authorization[verify] 457, 473` pins the publisher `KeyId` first. `[verify] 552`, `verify_channel_release_preparation_parts[verify] 699`. `[hash-for-id] 49, 276, 277, 513, 674, 714`: `operator_key_hash` and `original_operator_key_hash` become `*_key_id`. `validate[schema] 110` unchanged. `CH/close.rs:582-600` `channel_close_frost_action` becomes the w2d `ChannelClose` action builder; `FrostChannelCloseActionV1` and `CHIO_FROST_CHANNEL_CLOSE_ACTION_SCHEMA` are deleted (D6). The `frost` field rename to `quorum` follows at `CH/projection.rs:211, 221, 504`, `CH/projection/cancellation.rs:167-197`, `CH/projection/dispatch.rs:108, 115`, `CH/projection/prepared.rs:503, 613`, `CH/reservation.rs:448, 459`, `CH/terminal.rs:472-575` [V].
- (3g) Projections: `CH/projection.rs` (4) `[schema] 27`, `compose_channel_terminal_transition[verify] 152`, `verify_transition[verify] 402`, `verify_batch[verify] 412`; `CH/projection/cancellation.rs` (10) `[schema] 25, 26, 30, 31`, `compose_channel_cancellation_transition[verify] 92`, `verify_transition[verify] 367`, `verify_batch[verify] 377, 385`, `verify_channel_cancellation_advance[verify] 443, 449`; `CH/projection/dispatch.rs` (4) `[schema] 18`, `compose_channel_dispatch_transition[verify] 55`, `verify_channel_dispatch_advance[verify] 212, 223`; `CH/projection/prepared.rs` (8) `[schema] 27, 32, 33`, `prepare_channel_reservation[verify] 193`, `verify_channel_prepared_reservation[verify] 226`, `validate_prepared[verify] 266, 297, 298`. The transition proofs (`CH/projection.rs:28-60` and the matching structs) already hold digests; they change only through 3c, because their `*_digest` inputs become identities.
- (3h) Replay (`CH/replay.rs`, 31): `[schema] 32`; `for_reservation[verify] 338`; `new[verify] 466, 503`; `reconstruct[verify] 531-560`; `recompose_projection[verify] 607-643`; `verify_committed_reservation[verify] 803, 815, 824`; `verify_transition[verify] 829`; `verify_batch[verify] 839, 854, 855, 865`; `verify_replay_view[verify] 869, 873`; `replay_prior_state[verify] 890`. Keep the view and batch signature checks under [B2](w3e-economic-review.md). Compare independent anchor id, namespace, KeyId and epoch before signature work. Resolve EconomicAnchor only. Reverify base and current views and the batch on reconstruction. Bind `expected_batch_digest` to the core `chio.economy.state-batch.checkpoint.v2` digest of the unsigned signing preimage. Compare logical views by authenticated body, keeping byte integrity separate. Use typed unsigned references for descriptor identity at `:291-320,513-522`. The authority-pins digest (`CH/replay.rs:664-700`) is over pins only and stays body-only once pins hold `KeyId`.

#### `chio-settle` release path (w3e-4, 78 sites plus the c5 list)

c5 [R `CWI` 81-125] is the change list; this section adds only the site mapping and what c5 does not say.

- `EV/sign.rs` (4): `[sign] 196`, `sign_digest[sign] 203`, `signer_address_from_private_key[key-load] 216` and `dual_sign_digest` (`EV/sign.rs:154-194`), `parse_secret_key` (`EV/sign.rs:222-231`): deleted with secp256k1 (D4). `ensure_instruction_ready[verify] 11`: changed in w3e-2.
- `EV/prepare.rs` (74):
  - `prepare_web3_escrow_dispatch[hash-for-id] 183, 192, 232` (`EV/prepare.rs:150-256`): takes `VerifiedEscrowOffer` from `chio_web3_release::verify_escrow_offer(resolver, &config.operator_key_id, offer)` [R c4], then `ensure_matches_chain`. `ensure_settlement_binding` (`EV/sign.rs:95-132`) calls `verify_web3_identity_binding(binding, &config.operator_key_id)` [R w2e-4] (F6, row 38).
  - `settlement_operator_key_hash[hash-for-id] 259`, `[key-encoding] 264, 275` (`EV/prepare.rs:259-278`): deleted (F7). `operatorKeyId` is `config.operator_key_id` as `bytes32`.
  - `ensure_escrow_anchor_matches_config[hash-for-id] 472-485`, `ensure_bond_anchor_matches_config[hash-for-id] 796-814`, `escrow_proof_leaf[hash-for-id] 737`, `bond_proof_leaf[hash-for-id] 1058, 1070`, `validate_bond_snapshot_matches_prepared_root[hash-for-id] 1008-1034`, `read_bond_snapshot[hash-for-id] 1860`: `operator_key_hash` to `operator_key_id`; checks compare against configuration. The proof-leaf helpers go with the Merkle release (c5) unless c5's list keeps a caller [U].
  - `prepare_merkle_release[verify] 299`, `prepare_authorized_channel_merkle_release[hash-for-id] 393`, `[verify] 403`, `prepare_merkle_release_root_publication[hash-for-id] 704`, `validate_bond_release_matches_call[hash-for-id] 874-910`, `validate_bond_impair_matches_call[hash-for-id] 938-979`, `prepare_dual_sign_release[verify] 1156`, `[hash-for-id] 1170-1192`, `[sign] 1218`, `read_identity_operator_record_at_block[hash-for-id] 1289`, `prepare_bond_release[verify] 1403`, `[hash-for-id] 1405, 1413, 1428`, `prepare_bond_impair[verify] 1461`, `[hash-for-id] 1463, 1514, 1532`, `prepare_bond_proof_root_publication[hash-for-id] 1564-1577`: deleted by c5 (eight `prepare_*` functions, the DualSign types `EV/types.rs:151-275`, the identity and root registry reads).
  - `prepare_bond_lock[hash-for-id] 1325, 1357, 1383`, `[verify] 1328`: takes `VerifiedBondOffer` [R c4]; the verify fix landed in w3e-2.
  - New (c5): `prepare_escrow_release`, `prepare_escrow_claim`, `prepare_bond_claim`, `prepare_bond_settlement`, `prepare_bond_withdraw`, each taking the c4 authorization type and the configured operator `KeyId`. `prepare_escrow_refund` (`EV/prepare.rs:1297`), `read_escrow_snapshot` (`:1796`) and `read_bond_snapshot` (`:1831`) change per c5.
- **B8 settlement checks.** Match configured operator, c4 verified bond offer signer and body, signed snapshot and c3 finalized `getBond(vaultId).terms.operatorKeyId`. Require exact immutable terms and vault id. Independently pin seller and Subject observer. Authenticate held amount for the same chain, contract, vault, allocation, denomination and finalized snapshot. A missing or stale hold fails closed, never assume zero. Recheck live policy and finality before dispatch. Policy-only rotation permits historical confirmation solely against the exact original trusted operator and terms with proven settlement effects. Refuse immutable operator changes, revoked trust and any redispatch. Apply [B8 sections 3 to 5](f2-bond-snapshot.md) including checked arithmetic and reorg handling.
- `FE/plan.rs` `prepare_bond_impair` use: finding enforcement moves to the single `prepare_bond_settlement` (bond settles once, c5) [V use; R c5].
- `ST/config.rs`: `identity_registry_contract` and `root_registry_contract` (`ST/config.rs:222-223, 292-297, 498-499`; test fixtures `:560-561`) deleted; `operator_key_id: KeyId` added (required); `chio_lms::SqliteStateStore` path and marker settings added (required, no default; the service refuses to start if the store does not open) [R c5].
- `ST/observe.rs`, `CH/funding.rs`, `FE/observation_source.rs`, `EV/verify.rs`: registry reads deleted per c5's counts (27, 6, 5, 2) [R].
- `ST/automation.rs`, `ST/ccip.rs`, `EV/finalize.rs:52-115`: the dispatch and execution-receipt bodies stay unsigned and unchanged except the `operator_key_hash` rename [V for `finalize.rs` (no signature fields; `oracle_evidence: None` at `:74, :115`)].
- `abandon_unsigned` operator command: library half here, CLI half with the wave 6 CLI owner [R c5].

### 3.3 Hedged-signing scan (the PR text lists each)

Every digest, id, chain link or cache key over signature bytes in the three crates, found by reading each `hash-for-id` row and each `digest(` caller [V]: F1 (eleven channel digests), F2 (two receipt digests), F3 (checkpoint statement), F4 (three envelope SHA-256 fields), F5 (`proof_digest`). None in `chio-link` or `chio-metering`. `Signature` has no `Hash` or `Ord` after w1a [R `CWI` 196]; any remaining use fails to compile.

### 3.4 Deletions owned by this card, each with Step 1

Step 1 per `cards/README.md` [R]: look for a production signer and a production verifier; a production signer stops the deletion and goes to the lead; a D2 verifier does not stop it; public API removals go to OWNER-QUESTIONS 19. The PR body records each result.

| # | What | Split | Step 1 result |
|---|---|---|---|
| D1 (withdrawn) | Verification of `chio.economy.state-batch.v1` and `chio.economy.anchor-view.v1` in replay (`CH/replay.rs:466, 503, 815, 855, 873`) | w3e-3 | B2 retains the checks. Remote anchor and durable recovery consumers require the signatures. |
| D2 | `oracle_public_key` and `signature` in chio-link's evidence builder (`LK/lib.rs:190-191`) | w3e-1 | Field deletion is w2e-4's [R `DIR` 192]. chio-link sets both to `None` [V]: no signer, no verifier. Proceeds. |
| D3 | Signed registry treatment of `chio.web3-settlement-dispatch.v1` and `chio.web3-settlement-execution-receipt.v1` | none in code | Retain both as `unsigned-body` per `4a714068aa`. The unsigned validators stay. |
| D4 | secp256k1, EIP-712, DualSign, the eight `prepare_*` release functions, `EV/tests/dual_sign.rs`, `secp256k1` in `Cargo.toml:30, 54` [R c5] | w3e-4 | Not an id. Production signer: `prepare_dual_sign_release` signs with a Chio-held key (`EV/prepare.rs:1218`), but no production caller was found in `chio-cli` or `chio-control-plane` [V]. Ruled by master plan 5.5. Public API removal: OWNER-QUESTIONS 19. |
| D5 | Solana lane (`ST/solana.rs`, `bs58`, docs, `scripts/check-self-key-verify.py:230`) | a8d, else w3e-2 | a8d's Step 1 [R]. |
| D6 | `FrostChannelCloseActionV1`, `CHIO_FROST_CHANNEL_CLOSE_ACTION_SCHEMA`, the `chio.frost.authorization*` reach (`CH/rail.rs:523`, `DIR` 77-78 [R]) | w3e-3 | Replaced by the w2d quorum certificate. Production signer: none in this crate (F9). Proceeds with w2d. |
| D7 | Identity and root registry reads (`config.rs` 14, `observe.rs` 27, `channel/funding.rs` 6, `finding_enforcement/observation_source.rs` 5, `evm/verify.rs` 2) [R c5] | w3e-4 | Not an id. Contracts deleted by c7 [R]. |
| D8 | `require_signing_key` (`FE/verify.rs:288-295`) | w3e-2 | Private helper. Proceeds. |
| D9 | Channel family, kernel and SQLite consumers | **MIGRATE** | Both deletion preconditions failed (F9, [independent review](w3e-d9-review.md)). The 23:27 ET decision preserves the public surface. The c5 Merkle release deletion is scoped to the old release path. |
| D10 | `scripts/self-key-verify-baseline.tsv:15-16`; `scripts/check-self-key-verify.py:117, 227-230` entries for functions this card rewrites or deletes | w3e-2, w3e-3, w3e-4 | Gate bookkeeping; each row goes in the commit that removes its function. |
| D11 | a5 register seed entries for `chio-settle` secp256k1 and the `oracle-price-feed` seed for `chio-link` (`a5-gates-report-only.md:136-137` [R]) | w3e-4 (settle), w3e-1 (link) | After w3e-4, `chio-settle` has no secp256k1, so its seed entries are removed, not retagged. The chio-link seed matched nothing (F12). |

### 3.5 What stays classical at the chain boundary, and why (register rows)

| Register row (MASTER-PLAN 7) | Tag | What stays in these crates | Why it stays | What w3e changes |
|---|---|---|---|---|
| 1 secp256k1 account signatures | `chain-account-secp256k1` | The account that submits escrow, bond and anchor transactions. Chio sends `eth_sendTransaction` (`EV/prepare.rs:1629` `submit_call`, `:1667`); the RPC node or wallet holds and uses the key. `operator_address` in config names it. | The chain only accepts secp256k1 account signatures. Chio holds no account key. | The EIP-712 operator release key (`prepare_dual_sign_release`, `EV/types.rs:152-184` `operator_private_key_hex`) is **not** row 1; it is a Chio-held key and is deleted (D4). |
| 2 chain consensus | none | Block and receipt reads (`ST/observe.rs`, `read_*_snapshot`). | Outside Chio. | Unchanged. |
| 3 ERC-20 | none | Token transfers and allowances read by the escrow contract. | Outside Chio. `permit` is deleted (c3 [R]). | Unchanged. |
| 4 price feeds | `oracle-price-feed` | Chainlink reads by RPC; Pyth Hermes over HTTPS. | Outside Chio. | Register text is wrong for chio-link: no feed signature is verified (F12). The steward corrects the row text to "provider and chain trust; chio-link verifies no signature". |
| 10 OpenTimestamps | none | Not reached by these crates [V: no `ots` use]. | | None. |

Chio-native signatures (ML-DSA-87) and on-chain release (LM-OTS through c4) are not register rows.

### 3.6 Outside the three crates: files this card touches

`scripts/self-key-verify-baseline.tsv` and `scripts/check-self-key-verify.py` (D10); the a5 seed file (D11); `E/chio-link/README.md`, `E/chio-link/ARCHITECTURE.md`; `crates/economy/chio-settle/README.md:66-97` and `ARCHITECTURE.md:33, 112-118` where they name Ed25519, P-256, hybrid or Solana [V], plus any EIP-712 or registry wording found when editing; `crate-migration-order.md` deferred-targets ledger rows for `chio-web3-bindings` (cleared by w3e-1) and `chio-settle` (target names and probe results). `ci-gates/econsim.toml:53-55, 78-79` names five tests in these crates; their names do not change.

### 3.7 Consumers that stop compiling (expected; outside the frontier)

`chio-kernel` (w3a-0): `chio_settle::channel::*`, `derive_channel_receipt_authority_digest`, `SettlementHook`, `RetryPolicy`. `chio-store-sqlite` (w5): `ApprovalReplayOutcome`, `DeadLetterRecord`, `PreparedAuthorizedChannelMerkleReleaseV1` (deleted by c5), channel types, `SIGNED_CHANNEL_RELEASE_AUTHORIZATION_DIGEST_DOMAIN`. `chio-control-plane` (w5): `finding_challenge_coordinator.rs:101-111`, `finalization.rs:155-551`, `status_settlement.rs:365`, `finding_hosted_profile.rs:24-25`, `finding_operator_status.rs:8`. `chio-cli` (w6): `FindingFinalityRequirement` only. `chio-anchor` (w4-sweep). All [V by grep per crate folder].

## 4. Plan corrections and rulings that apply

- **Map row size.** Map says S, 50 hits. Actual: 301 production sites, 158 of them in the retained channel module. Size: over L, split as section 2.
- **Map back edges.** Add `chio-settle` (`w3e`) needs `chio-kernel` (`w3a-0`) in tests (F15). The ledger row for `chio-settle` gains `chio-kernel`; re-run owner stays `w4-sweep` (later than w3a-0).
- **Master plan 7 row 4.** Text overstates chio-link (F12).
- **Master plan critical path.** w3a-0 waits for w3e-4, which waits for the contracts branch (section 2).
- **Rulings applied.** Oracle evidence unsigned body, signature deleted by w2e-4. Web3 settlement dispatch stays unsigned. Economic dispatch commits require the EconomicAnchor signature. Settlement execution survives unsigned. Row 38 pins. c5 release path. w2d quorum certificate replaces FROST. Owner rule: `crates/economy/*` to wave 2 except `chio-settle` (`RTR` 409 [R]).

## 5. Dependencies, back edges and overlaps

**Must merge first.** w1a, w1b; w1-sweep (`chio-security-types`, `chio-test-support`, `chio-spec-validate`); w2c (`chio-kernel-core`, dev only); w2d; w2e-1 to w2e-4; w3d-1 (`chio-core`; needed by every split); the contracts branch (w3e-4 only); a8d (or w3e-2 carries it).

**Back edges under amended map rule 4.**

- *w3e owes `chio-web3-bindings` a re-run.* `chio-web3-bindings` dev-depends on `chio-core` (w3d) and `chio-link` (w3e) [V `Cargo.toml`]; `tests/parity.rs` imports `chio_core::web3::anchors::CHIO_LINK_ORACLE_AUTHORITY`, `chio_core::web3::{chain, contracts, settlement}` and `chio_link::config::{ARBITRUM_ONE_CAIP2, BASE_MAINNET_CAIP2}` [V lines 5-15]. After w3e-1 and w3d are both on `project/pq-cutover`, the w3e-1 worker runs `cargo test -p chio-web3-bindings` (all targets, including `--test parity`) in the committed tree and marks the ledger row `cleared` with the commit. If w3d lands after w3e-1, the re-run is a follow-up commit by the w3e-1 worker on top of w3d. `CHIO_LINK_ORACLE_AUTHORITY` must survive in `chio-core` because the evidence body survives. The parity test compares generated bindings with compiled contract artifacts; after the contracts branch it compares the new interfaces, so the re-run belongs after the contracts branch too if that branch lands first [U order].
- *`chio-settle` test targets.* Dev-dependencies `chio-anchor` (w4-sweep) and `chio-kernel` (w3a-0) are later waves. The joint merge commits `cargo build -p chio-settle --lib`, bins (none) and `cargo clippy -p chio-settle --lib` green. Lane probe (never committed; PR body records command and results): a scratch manifest drops `chio-anchor` and `chio-kernel`, and runs every target that does not use them: the lib unit tests (after the F14 fix), `tests/approval_witness.rs`, `tests/channel_schemas.rs`, `tests/x402_approval_binding.rs`. Not runnable on the lane: `tests/runtime_devnet.rs` and `tests/web3_e2e_qualification.rs` (both use `chio_anchor` and `chio_kernel::checkpoint::build_checkpoint` [V]). The ledger row lists those two names. Re-run owner `w4-sweep` runs all targets, including `--test runtime_devnet`, which must not skip [R c5].
- *F14 fix.* `CH/tests/close_and_rail.rs:672` names `chio_core_types::StoreMutationFence` through a new dev-dependency on `chio-core-types` (w1a, earlier wave). That removes `chio-kernel` from the lib test target.
- *`chio-link` and `chio-metering`.* No later-wave dev-dependencies (`chio-test-support` and `proptest`) [V]. All targets run in the committed tree: `chio-link` `tests/currency_scales.rs`, `tests/integration_smoke.rs`; `chio-metering` `tests/budget_hierarchy.rs`.

**Overlaps.**

- w2e-4 owns `verify_web3_identity_binding(binding, expected: &KeyId)`, the oracle evidence field deletion and the chio-web3 registry evidence (its B4 layered item, which needs c7). w3e-4 consumes them.
- c4 owns `chio-web3-release`. w3e-4 is the only owner of c5 and delivers it on the joint branch (B5).
- w3a-0 owns the mechanical `KN/.../terminal.rs` change and shares `channel_receipt_body_digest` (3c). w3a replaces the raw keypair and requires the same frozen Receipt identity for terminal and receipt, including after backend changes.
- w5 owns `SQ` channel stores and the release publisher store.
- a8u pins `prepare.rs:291-300` and leaves `:1395-1406`, `:1440-1464` unpinned [R a8u 152-153]; c5 deletes all three, so a8u's later work on them is void once w3e-4 lands.

## 6. Must not change

- Escrow and bond amounts, rounding, fees and the oracle conversion arithmetic in `chio-link` (`ci-gates/econsim.toml:53-55` tests keep passing unchanged).
- Retry and dead-letter behaviour (`ci-gates/econsim.toml:78-79`).
- Replay protection keys for governed approvals (`request_id`, `intent_hash`).
- Finding enforcement role-disjointness and finality checks (they compare `KeyId`s instead of keys).
- Channel monetary logic, deadlines and dispute windows.
- The bearer-token handling in `FE/observation_source.rs` and `FE/publish.rs`.
- `ci-gates/web3-free-closure.toml` membership.

## 7. Tests

Each property in the review bar has at least one negative test. Names are fixed so the PR can be checked by grep.

**w3e-1.**
- `conversion_evidence_is_an_unsigned_body` (`LK/tests.rs`): the evidence serializes with no signature or key field; a JSON with an added `signature` member is refused by `deny_unknown_fields` [U: w2e-4 adds it].
- `chio-metering`: no new test; the existing suite runs.

**w3e-2.**
- Approval witness: `governed_approval_from_unpinned_key_id_is_refused`; `governed_approval_signed_under_wrong_role_is_refused` (a valid ML-DSA signature from a key whose role is not `Subject`); `governed_approval_with_tampered_intent_is_refused`; `governed_approval_replay_is_keyed_by_body_not_signature` (re-sign the same body; the second is refused as a replay).
- Kernel authority: `kernel_authority_config_with_public_key_is_refused`; `receipt_from_key_outside_trusted_set_is_refused`; `receipt_signed_under_non_receipt_role_is_refused`.
- Finding enforcement: `enforcement_body_ref_is_signature_independent` (two hedged signatures over one body give one `SignedBodyRef`); `enforcement_with_tampered_body_is_refused`; `penalty_from_wrong_authority_key_id_is_refused_before_signature_verification` (counting resolver: zero verifications); `checkpoint_statement_digest_ignores_signature_bytes`; `role_disjoint_pins_refuse_a_shared_key_id`; `anchor_publication_from_wrong_status_authority_is_refused`.
- Instruction and bond: `capital_instruction_signed_by_unconfigured_issuer_is_refused`; `capital_instruction_under_wrong_role_is_refused`; `credit_bond_with_embedded_key_only_is_refused`; `credit_bond_signed_under_capability_is_refused`; `capital_instruction_signed_under_trust_service_attestation_is_refused`.

**w3e-3.**
- `channel_identity_is_signature_independent` for each F1 type (property test: two hedged signatures over one body give one identity, one `channel_id`, one `open_digest`).
- `channel_signature_from_unpinned_key_id_is_refused_before_verification` (counting resolver); `channel_signature_with_wrong_epoch_is_refused`; `channel_signature_under_wrong_role_is_refused`; `tampered_channel_body_is_refused` for open, close, dispute, state and reservation.
- `reservation_payer_and_authority_signatures_cannot_be_swapped` (F11). Require both domains over identical payload bytes, independent pins and all B3 controls including substituted payer, invalid second signature, no partial effects and cross-role rejection.
- `receipt_body_digest_matches_kernel_value` (shared vector with w3a-0); `receipt_digest_ignores_receipt_signature`.
- `terminal_outcome_pins_key_id_before_verification` (F10).
- Quorum: `release_authorization_requires_channel_close_domain`; `release_authorization_from_other_domain_is_refused`; `quorum_binding_has_no_signature_digest` (compile-time: the field does not exist).
- Replay under B2 requires signed views and batch, an independently verified predecessor, and the exact committed state. Reject foreign or self-supplied pins, epoch substitution, wrong predecessor, stale views and corrupt proofs. Two valid signatures on one batch must yield one checkpoint and replay identity. Race two writers in the store integration tests and require single-use CAS, including across restart.

**w3e-4.**
- Row 38 [R `CWI` 242]: `binding_signed_by_an_unpinned_key_is_refused`; `empty_trusted_operator_key_set_is_refused`; `operator_key_id_mismatch_is_refused_before_any_signature_is_verified` (counting verifier).
- `operator_key_id_on_chain_comes_from_config_not_binding` (a valid binding for another `KeyId` is refused, and calldata always carries the configured value).
- `escrow_offer_from_wrong_operator_is_refused`; `bond_offer_from_wrong_operator_is_refused`; `tampered_escrow_offer_is_refused` (c4 types).
- B8: reject operator or terms substitution, swapped seller or observer, mismatched, omitted or stale hold, finality regression and redispatch. Prove exact historical confirmation after policy-only rotation and refuse changed immutable terms.
- `missing_lms_state_store_refuses_startup`; `lms_state_store_open_failure_refuses_startup`.
- c5's rewrites of `runtime_devnet` and `web3_e2e_qualification` (run by w4-sweep).

## 8. Acceptance evidence

Per split PR, in the PR body:

```
cargo build -p <crates> --lib
cargo clippy -p <crates> --lib -- -D warnings
cargo test -p chio-link            # w3e-1, all targets
cargo test -p chio-metering        # w3e-1, all targets
cargo test -p chio-web3-bindings   # w3e-1 back-edge re-run, includes --test parity
# chio-settle: lane probe command and per-target results (section 5)
```

Grep gates on the joint branch before it merges (each prints nothing):

```
git grep -nE 'secp256k1|ecrecover|eip712|Eip712|DualSign|MerkleRelease|singleton_typed_proof|identity_registry|root_registry' -- crates/economy/chio-settle
git grep -nE 'PublicKey|verify_integrity_embedded_key|operator_key_hash|operatorKeyHash|envelope_sha256|signed_envelope_digest|proof_digest|frost|Frost|Ed25519|ed25519|solana|Solana' -- crates/economy/chio-settle/src crates/economy/chio-link/src crates/economy/chio-metering/src
git grep -nE 'oracle_public_key|signature' -- crates/economy/chio-link/src
```

Plus `scripts/check-self-key-verify.py` green with D10 applied, and `scripts/check-web3-contract-parity.sh` green [R c5]. Apply the B3 checks to the migrated module before the joint merge.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | New identity domains `.identity.v2\0` (3c); checkpoint statement domain v2 (`FE/plan.rs`); `SignedBodyRef` domain from w2e. Each schema checked by `ensure_schema_role`. |
| 2 | Body identity | F1 to F5 fixed; section 3.3 list; `*_is_signature_independent` tests. |
| 3 | Hedging | No digest over `Signature`; `Signature` has no `Hash`/`Ord`; replay keyed by body. |
| 4 | Constant time | `KeyId` compares use the w1a constant-time `PartialEq` [R]; no new secret compares. The secp256k1 secret key handling is deleted. |
| 5 | Fail closed | Missing or empty trusted sets, missing LMS store, public key in config, unknown role: each refuses. No defaults. |
| 6 | Negative test per property | Section 7. |
| 7 | Illegal states | `BTreeSet<KeyId>` for trusted sets; `VerifiedQuorumAuthorization` and `VerifiedEscrowOffer` are only built by verification; deleted fields cannot be set. |
| 8 | TOCTOU | `ensure_matches_chain` reads the chain after verification and before calldata [R c4]; bond observation re-check compares with configuration (`FE/verify.rs:1239`). |
| 9 | Replay, downgrade, confused deputy | Approval replay by body; no algorithm field to downgrade; role checks on every verify; `operatorKeyId` from config only; quorum domain `ChannelClose` only. |

## 9. Unverified and blocked

**Blocks (each goes to chio-lead unless noted).**

- **B1. MIGRATE (23:27 ET).** F9 disproves both deletion conditions. w3e-4 including c5 proceeds ahead of w3e-3.
- **B2. APPROVED (23:43 ET).** Apply [economic authentication](w3e-economic-review.md) after B3. Role 40 EconomicAnchor signs the two replay artifacts and `chio.economy.effect-dispatch-commit.v1`. w1a owns core validation and digest framing. w3e consumes verified replay evidence and w5 enforces durable single use.
- **B3. APPROVED (23:29 ET).** Apply [channel roles](w3e-channel-roles.md) after the 36-role checkpoint. Two mandatory reservation wrappers, ordered party bindings, three new roles. Existing kernel authority must be the pinned Receipt signer.
- **B4. Contracts branch.** w3e-4 cannot start until c1, c2, c3, c4, c7 and c6 merge into `project/pq-cutover`.
- **B5. APPROVED.** c5 belongs inside w3e-4 on the joint branch (lead, 23:19 ET).
- **B6. Unsigned schema ids.** `UNSIGNED_BODY_SCHEMAS` at `4a714068aa` includes oracle evidence and both settlement bodies. Preserve these rows. Map the additional F13 tags with w1b before registering them. Verify each accepted unsigned-body tag refuses signing, is excluded from the pending deletion list and cannot constitute signer evidence. Continue checking any signed nested artifacts.
- **B7. Back-edge ledger.** Add `chio-kernel` to the `chio-settle` row (F15). Owner: map steward.
- **B8. APPROVED (23:28 ET).** Apply [the finalized bond snapshot](f2-bond-snapshot.md) in w3e-4 together with the matching w2e-2 producer and w5 consumers. The design ruling does not prove live evidence exists.
- **B9. Resolved against `4a714068aa`.** `chio.credit.capital-instruction.v1` requires `Capability`, `chio.credit.bond.v1` requires `TrustServiceAttestation`, and `chio.finding.anchor-checkpoint-publication.v1` uses `Subject`.
- **B10. Codemod.** `w1a-signer-api` from the w2e-1 worker [R w2e B3].

**Unverified.**

- Whether c5 keeps a caller for the proof-leaf helpers.
- Landing order of w3d versus the contracts branch, which decides when the parity re-run happens.
