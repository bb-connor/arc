# A8d: delete the Solana Ed25519 settlement path

All paths and line numbers were checked on arc `origin/main` at `2949907fc5`. Line numbers drift; match on the quoted text.

## 1. Goal

`chio-settle` no longer contains the Solana-native Ed25519 settlement lane. The module `crates/economy/chio-settle/src/solana.rs`, every public item it exports, its generated example artifact, its tooling hooks and every document that claims the lane are gone. Nothing replaces it: no stub, no feature flag, no deprecation notice. The crate builds and its remaining tests pass on main.

## 2. Branch

`pq/a8d`, started from `main`.

## 3. Files and crates

### crate `chio-settle` (`crates/economy/chio-settle`)

| Path | Change |
|---|---|
| `crates/economy/chio-settle/src/solana.rs` | Delete the file. It holds `SOLANA_ED25519_PROGRAM_ID`, `SolanaSettlementConfig`, `SolanaSettlementRequest`, `PreparedSolanaSettlement`, `CommitmentConsistencyReport`, `verify_solana_binding_and_receipt`, `prepare_solana_settlement`, `compare_commitments` and a test module. |
| `crates/economy/chio-settle/src/lib.rs` | (a) Lines 4 to 6 of the crate doc: end the sentence after "projects on-chain state back into the frozen web3 receipt family" and delete "and exposes the bounded Solana-native settlement model used for Ed25519-first parity checks". (b) Delete `mod solana;` (line 25). (c) Delete the whole `pub use solana::{ ... };` block (lines 134 to 137). Do not touch `SettlementCommitment` or `SettlementError`; the EVM lane uses both. |
| `crates/economy/chio-settle/Cargo.toml` | Delete `"dep:bs58",` from the `web3` feature list (line 27) and delete `bs58 = { workspace = true, optional = true }` (line 51). `solana.rs` is the only `bs58` user in this crate. |
| `crates/economy/chio-settle/README.md` | Line 66: change "Payment, channel, Solana, watchdog, and CCIP helpers" to "Payment, channel, watchdog, and CCIP helpers". Lines 77 to 80: delete the bullet that starts "`prepare_solana_settlement` requires a nonempty" through "that same trusted kernel key."; keep the following sentence "Evidence flags declare integration prerequisites; they do not inspect a store." by attaching it to the previous bullet. Lines 97 to 100: delete the two sentences that start "Solana helpers verify carried binding/receipt signatures" and "They accept multiple signature algorithms". |
| `crates/economy/chio-settle/ARCHITECTURE.md` | Line 33: remove `` `solana`, `` from the module table row. Lines 112 to 121: delete the whole paragraph that starts "`verify_solana_binding_and_receipt` verifies carried binding" and ends "The helpers provide no broadcast." |

### workspace root

| Path | Change |
|---|---|
| `Cargo.lock` | The `chio-settle` package entry loses its `"bs58",` dependency line. Produce it with `cargo update -p chio-settle --offline` or by letting `cargo check -p chio-settle` rewrite the lock; do not hand-edit other entries. The `bs58` package entry stays (`chio-did` and `cbor-diag` use it). The workspace dependency `bs58 = "0.5"` in the root `Cargo.toml` stays. |
| `deploy/docker/chio-workspace/Cargo.lock` | Generated copy of the root lock. Regenerate with `deploy/docker/chio-workspace/regenerate.sh`. |
| `deploy/docker/proof-room-workspace/Cargo.lock` | Generated copy. Regenerate with `deploy/docker/chio-workspace/regenerate.sh --proof-room`. |
| `fuzz/Cargo.lock` | The `chio-settle` entry lists `bs58` here too. Regenerate from `fuzz/` with `cargo metadata --format-version 1 >/dev/null`. |

### crate `xtask` (`xtask`)

| Path | Change |
|---|---|
| `xtask/src/signed_fixtures.rs` | Delete the whole `Step { name: "Solana release example", ... }` element of `STEPS` (lines 862 to 882). It runs `solana::tests::release_example_is_the_generator_output` and owns `docs/standards/CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json`. Touch no other step. |

### scripts

| Path | Change |
|---|---|
| `scripts/check-self-key-verify.py` | Delete line 230: `("crates/economy/chio-settle/src/solana.rs", "verify_solana_binding_and_receipt"): ("PINNED", 1),`. |
| `scripts/qualify-web3-runtime.sh` | Delete line 125: `  docs/standards/CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json \`. Keep line 120 (`CHIO_ANCHOR_SOLANA_MEMO_EXAMPLE.json`); that is the anchor memo lane, out of scope. |

### documents and spec

| Path | Change |
|---|---|
| `docs/standards/CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json` | Delete the file. |
| `docs/standards/CHIO_SETTLE_PROFILE.md` | Line 16: delete "Solana-native Ed25519 settlement preparation," from the list. Lines 41 to 43: delete the bullet "one bounded Solana settlement-preparation model ... for parity checks". Line 56: delete the bullet naming `CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json`. Line 72: change "for Merkle or Solana evidence" to "for Merkle evidence". Line 84: delete the bullet "Solana support is bounded to local verification ...". Lines 124 to 127: delete the bullet "Solana-native Ed25519 settlement preparation and commitment-parity checks ..." in full. Line 167: delete the bullet "direct Solana transaction broadcast or on-chain Solana program verification". Keep the two sentences `scripts/tests/check-chio-proof-room-release-truth.test.sh` greps for: "Chio settlement authority comes from signed Chio receipts" and "Chain evidence is subordinate observation". |
| `docs/standards/CHIO_SETTLE_QUALIFICATION_MATRIX.json` | Delete the whole object with `"id": "solana-parity"` (lines 56 to 66). In the object `"id": "evidence-substrate-required"`, change the `name` to "Merkle settlement lanes require durable receipts plus kernel-signed checkpoints". Keep the file valid JSON. |
| `docs/standards/CHIO_WEB3_PROFILE.md` | Line 54: "every claimed Merkle or Solana evidence lane" becomes "every claimed Merkle evidence lane". Line 109: "Merkle and Solana evidence lanes are" becomes "Merkle evidence lanes are". |
| `docs/guides/ECONOMIC-LAYER.md` | Line 26: "`chio-settle` over EVM, Solana, or CCIP" becomes "`chio-settle` over EVM or CCIP". Line 56: remove ", `PreparedSolanaSettlement`". Lines 232 to 241: delete section "### 5.3 Solana path" in full and renumber any later 5.x heading. Line 641: delete the bullet for `chio-settle::prepare_solana_settlement`. Leave lines 151, 166 and 637 (anchor memo lane). |
| `docs/protocols/ECONOMIC-LAYER-OVERVIEW.md` | Line 295: "EVM and Solana, projects" becomes "EVM, projects". Line 302: delete the `solana` module bullet (and its continuation line). Line 555: delete the diagram line "Solana: Ed25519-native settlement". Lines 708 to 717: delete section "### 4.2 Solana Settlement" and renumber later 4.x headings. Line 937: remove "`prepare_solana_settlement`, " from the table cell. |
| `docs/release/QUALIFICATION.md` | Line 257: delete the line `  docs/standards/CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE.json \`. Leave line 373 (anchor row). |
| `docs/release/RELEASE_CANDIDATE.md` | Line 96: "finality, Solana-preparation, and qualification artifacts" becomes "finality and qualification artifacts". Lines 259 to 260: "finality report, Solana release example, qualification artifact family" becomes "finality report, qualification artifact family". Leave lines 93 and 252 (memo lane). |
| `docs/release/CHIO_WEB3_MAINNET_CUTOVER_CHECKLIST.md` | Line 148: "before enabling Solana, Chainlink CCIP, or x402" becomes "before enabling Chainlink CCIP or x402". |
| `docs/start-here/OVERVIEW.md` | Leave line 215 unchanged. "EVM, Bitcoin, and Solana" there also covers the anchor lanes, which still exist after this card. |
| `spec/PROTOCOL.md` | Line 36: "finality, Solana-preparation, and qualification artifacts" becomes "finality and qualification artifacts". Line 89: "finality report, Solana release example, qualification artifact family" becomes "finality report, qualification artifact family". Line 3112: "Merkle or Solana evidence readiness" becomes "Merkle evidence readiness". Lines 5001 to 5002: delete "one representative Solana settlement-preparation artifact, ". Lines 5008 to 5010: delete "; and keeps Solana support bounded to Ed25519 verification plus canonical instruction preparation rather than live broadcast" and put "and" before the previous clause so the sentence still reads. Line 5015: delete "Solana-preparation, " from the list. Leave lines 87, 136 and 3164 (memo lane). |

## 4. Plan corrections that apply

- Master plan section 5.5: "`ecrecover`, EIP-712 release signing, `permit` and the Solana path are deleted." This card does the Solana part only. The EVM items are Phase B work in other cards.
- Master plan section 6, item A8: "Solana deletion", size M, owner WS6. Phase A: a green PR on arc main that does not depend on ML-DSA.
- Master plan section 12, row `ws6-third-party-boundary.md`: no part of that row changes this card.
- Owner decision (section 2): no backward compatibility. Do not leave a `#[deprecated]` item, a re-export, a feature gate or a doc note saying the lane was removed.

## 5. Dependencies and overlaps

- No dependency on any other card. Can merge in any order within Phase A.
- `xtask/src/signed_fixtures.rs` is also edited by A1 (it deletes the step "attestation v318 migration fixture", lines 769 to 794, about 70 lines above the step this card deletes). The hunks do not overlap; the second PR to merge rebases.
- `Cargo.lock`, `deploy/docker/chio-workspace/Cargo.lock`, `deploy/docker/proof-room-workspace/Cargo.lock` and `fuzz/Cargo.lock` are touched by almost every Phase A card, A8e included. Regenerate them last, after rebasing on main; never merge lock hunks by hand.
- `scripts/check-self-key-verify.py` holds one table row per verify site; other cards that delete verify sites edit nearby rows.
- `spec/PROTOCOL.md` and the `docs/` files are edited by several cards. This card's edits are single phrases; rebase and re-apply by text.

## 6. Must not change

- The `chio-anchor` Solana memo lane. It is a timestamp memo record, has no Ed25519 verification, and reaches wire schemas, generated SDK code and about 40 signed proof-room fixtures. Leave all of these as they are: `crates/economy/chio-anchor/src/solana.rs` and every `solana` reference in `crates/economy/chio-anchor`; `crates/economy/chio-web3/src/review_thread_tests.rs`; `crates/products/chio-cli/src/cli/dispatch/proof/fixture.rs`; `spec/schemas/chio-web3/v1/anchor-proof-bundle.schema.json`; `spec/schemas/chio-wire/v1/anchor/batch.schema.json`; everything under `_generated`; `fixtures/proof-room/**`; `docs/standards/CHIO_ANCHOR_*`; `docs/release/CHIO_ANCHOR_RUNBOOK.md`; `examples/internet-of-agents-web3-network/**`; `.cargo/mutants.toml`; `audits/**`.
- The finality mode `SolanaConfirmed` in `crates/economy/chio-web3/src/trust_profile.rs` and `"solana_confirmed"` in `spec/schemas/chio-economy/channel-open-intent.v1.json`. Removing an enum value changes a wire schema.
- `crates/economy/chio-settle/src/evm/tests.rs` line 2300: the string `"solana:mainnet"` is a negative test input for `parse_eip155_chain_id`. Keep it.
- The root `Cargo.toml` `bs58` workspace dependency and `crates/trust/chio-did`.
- `SettlementCommitment`, `SettlementError`, `SettlementEvidenceConfig`, `SettlementKernelAuthority` and every EVM, CCIP, channel and payment item in `chio-settle`.
- `docs/papers/**`, `docs/research/**`, `docs/superpowers/**`, `docs/architecture/**`: history and research, not product claims.
- No baseline, manifest or hash file is regenerated by this card other than the four lockfiles named in section 3.

## 7. Tests

Add: none. A deletion has no new behaviour to test; the acceptance greps in section 8 are the evidence.

Delete (all are unit tests inside the deleted file; none is a guarded `regression_*.rs` file, so `scripts/check-regression-tests.sh` does not fire, and `#2054` is cited for the record):

- `crates/economy/chio-settle/src/solana.rs` test `release_example_is_the_generator_output`, deleted with the lane, #2054
- `crates/economy/chio-settle/src/solana.rs` test `solana_path_verifies_binding_and_receipt`, deleted with the lane, #2054
- `crates/economy/chio-settle/src/solana.rs` test `solana_path_rejects_receipt_from_untrusted_kernel`, deleted with the lane, #2054
- `crates/economy/chio-settle/src/solana.rs` test `solana_path_refuses_empty_kernel_authority`, deleted with the lane, #2054
- `crates/economy/chio-settle/src/solana.rs` test `solana_path_rejects_invalid_evidence_substrate`, deleted with the lane, #2054
- `crates/economy/chio-settle/src/solana.rs` test `commitment_comparison_detects_parity`, deleted with the lane, #2054

Put "tracks #2054" in the PR body.

## 8. Acceptance evidence

Run on a machine where cargo builds are allowed (not the Mac).

| Command | Must print |
|---|---|
| `cargo check -p chio-settle --all-targets --locked` | Finishes with no errors and no warnings. |
| `cargo check -p chio-settle --no-default-features --locked` | Finishes with no errors. |
| `cargo test -p chio-settle --lib --locked` | `test result: ok`, 0 failed. |
| `cargo test -p xtask --locked signed_fixtures` | `test result: ok`, 0 failed (the step table tests check unique names and owned paths). |
| `python3 scripts/check-self-key-verify.py --base origin/main` | Exit 0. |
| `python3 scripts/tests/check-self-key-verify.test.py` | Exit 0. |
| `deploy/docker/check-workspaces.sh` | Exit 0, no diff. |
| `jq empty docs/standards/CHIO_SETTLE_QUALIFICATION_MATRIX.json` | Nothing, exit 0. |
| `bash scripts/tests/check-chio-proof-room-release-truth.test.sh` | Exit 0. |
| `git grep -n -i 'solana' -- crates/economy/chio-settle ':!crates/economy/chio-settle/src/evm/tests.rs'` | Nothing. |
| `git grep -n 'bs58' -- crates/economy/chio-settle` | Nothing. |
| `git grep -nE 'prepare_solana_settlement\|verify_solana_binding_and_receipt\|PreparedSolanaSettlement\|SolanaSettlement(Config\|Request)\|SOLANA_ED25519_PROGRAM_ID\|CommitmentConsistencyReport\|compare_commitments\|solana_native_ed25519\|solana-release' -- crates sdks spec xtask scripts docs/standards docs/guides docs/protocols docs/release` | Nothing. |
| `git grep -n 'CHIO_SETTLE_SOLANA_RELEASE_EXAMPLE' -- docs/standards docs/release scripts xtask crates spec` | Nothing. |
| `git grep -n 'solana-parity' -- docs/standards` | Nothing. |
| `git grep -n -i 'solana' -- scripts/check-self-key-verify.py xtask/src` | Nothing. |
| `git diff --stat origin/main -- crates/economy/chio-anchor crates/economy/chio-web3 fixtures spec/schemas sdks` | Nothing (the memo lane is untouched). |

## 9. Unverified

- Nothing was built. Whether deleting the lane leaves an unused import, an unused `SettlementError` variant warning or a dead private helper in `chio-settle` was judged from `git grep` only: `solana.rs` imports `crate::config::{SettlementEvidenceConfig, SettlementKernelAuthority}` and `crate::{SettlementCommitment, SettlementError}`, all of which have other users.
- The exact flags of `scripts/check-self-key-verify.py` outside CI (CI passes `--base "$SELF_KEY_BASE_SHA"`), and whether that script also needs a baseline count updated when a `PINNED` row is removed.
- Whether any docs-truth, spec-drift or link-check gate hashes or pins `spec/PROTOCOL.md`, `docs/standards/CHIO_SETTLE_PROFILE.md` or the qualification matrix beyond the two grep lines named in section 3. If a gate fails on a pinned phrase or hash, fix the pin in the same PR and say so in the PR body.
- Whether a dependency-hygiene gate (unused dependency check) reads `chio-settle/Cargo.toml`; the `bs58` removal is expected to satisfy it either way.
- The exact command the repo uses to refresh `fuzz/Cargo.lock`.
- Scope: this card reads "the Solana Ed25519 path" as the `chio-settle` settlement lane. The `chio-anchor` Solana memo lane and the `solana_confirmed` finality mode stay until the orchestrator rules on them; see section 6.
