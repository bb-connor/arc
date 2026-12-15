# A8u: an anchor proof bundle verifies only under a pinned kernel key

Security fix. Size S. Owner WS6. Sibling of `a8o-certify-signer-pin.md` and `a8q-federation-passport-signer-pins.md`: same rule, same identifiers form.

Tags: **[V]** read on arc `origin/main` at `2949907fc5`. **[U]** not read, or a choice the author confirms against the code. Nothing was built or run.

**Who calls it, which sets the priority.** On `main`, `verify_proof_bundle` and `verify_proof_bundle_with_discovery` are called only by tests, the fuzz entry point and the Kani harness of `chio-anchor` [V by grep of `crates`, `sdks`, `examples`, `integrations`, `scripts`, `xtask`, `docs`, `tests`, `formal`, each as its own folder]. No CLI command, no service and no SDK calls them. They are public functions re-exported from the crate root (`crates/economy/chio-anchor/src/lib.rs:66, 71` [V]) and `docs/guides/ECONOMIC-LAYER.md:158-171` [V] tells integrators to use them. So nothing Chio ships accepts a forged bundle today; the exposure is an integrator who follows the guide. Normal priority, not fast-track.

## 1. Goal

`chio_anchor::verify_proof_bundle` and `verify_proof_bundle_with_discovery` return a report only when the kernel key that signed the bundle's receipt and checkpoint statement is one of the caller's trusted kernel keys. An empty set refuses everything. The report stops saying more than was checked.

Why. On `main` the bundle path trusts three signatures that are all made by one key carried in the bundle, and compares that key with nothing [V]:

- `crates/economy/chio-anchor/src/bundle.rs:70-185`: `verify_proof_bundle(bundle)` takes no trust input. At `:107` it calls `verify_anchor_inclusion_proof`.
- `crates/economy/chio-web3/src/anchors.rs:632-682`: that function verifies the receipt under its embedded key (`:636-644`), the binding certificate under the key inside the certificate (`:645`, `crates/economy/chio-web3/src/identity.rs:66-84`), and the checkpoint statement (`:646`), then requires the three keys to be equal (`:647-656`). Equal to each other, not to anything the verifier holds.
- `bundle.rs:108-112`: the report then says `verified: true` for the `EvmPrimary` lane with the note "primary EVM proof verified against Chio receipt and checkpoint truth".

Anyone with any key pair can therefore build a receipt, a checkpoint statement, a binding certificate and a `chain_anchor` record that pass, and get `AnchorVerificationReport { verified: true }`.

Two more facts about that path, read for this card [V]:

- **The `chain_anchor` record is not checked against any chain.** `bundle.rs:96-104` requires only that the record is present. `validate_anchor_inclusion_proof` (`anchors.rs:377-436`) checks it against the other members of the same proof: non-empty fields, `operator_key_hash` equal to the hash of the binding key, sequence and root equal to the checkpoint statement, operator address equal to the binding's settlement address. The function is synchronous and makes no RPC call. `crates/economy/chio-anchor/README.md:62-63` and `ARCHITECTURE.md:74-78` say so; the report's lane note does not.
- **Nothing authenticates the discovery artifact.** `AnchorDiscoveryArtifact` (`crates/economy/chio-anchor/src/discovery.rs:123-131`) has no signature member. `verify_proof_bundle_with_discovery` (`:210-272`) compares the bundle's binding (identity, key, settlement address) with `discovery.operator_binding` (`:215-225`) and never verifies that binding's signature. The freshness and lane-policy checks at `:227-270` therefore rest on a document whoever supplies the bundle can also supply.

Other callers of `verify_anchor_inclusion_proof` are out of scope and listed in section 9.

## 2. Branch

`pq/a8u`, from `main`.

## 3. Files and crates

`AN` = `crates/economy/chio-anchor`.

### Design the author implements

**The trusted set.** A slice of kernel public keys, `trusted_kernel_keys: &[chio_core::PublicKey]`. No new type. `chio-settle` already holds this set as `SettlementKernelAuthority.trusted_keys` (`crates/economy/chio-settle/src/config.rs:236-281` [V]: non-empty, no duplicates, `trusts(&key)`), and `chio-settle` depends on `chio-anchor` (`chio-settle/Cargo.toml:63` [V]), so `chio-anchor` cannot name that type; a slice lets a `chio-settle` caller pass `&config.kernel_authority.trusted_keys` and keeps one trust set, not two. A host binary that exposes the set uses the repeatable flag `--trusted-anchor-kernel-key`, no default. No binary on `main` calls these functions, so this card adds no flag.

**Signatures.**

```rust
// AN/src/bundle.rs
pub fn verify_proof_bundle(
    bundle: &AnchorProofBundle,
    trusted_kernel_keys: &[PublicKey],
) -> Result<AnchorVerificationReport, AnchorError>;

// AN/src/discovery.rs
pub fn verify_proof_bundle_with_discovery(
    bundle: &AnchorProofBundle,
    discovery: &AnchorDiscoveryArtifact,
    trusted_kernel_keys: &[PublicKey],
) -> Result<AnchorVerificationReport, AnchorError>;
```

There is no variant without the parameter, no `Option`, and no constructor that supplies a default.

**Order inside `verify_proof_bundle`.** Each step returns before the next runs.

1. `trusted_kernel_keys.is_empty()` returns `AnchorError::TrustedSignersUnconfigured`. Nothing in the bundle is read first.
2. The schema and lane checks of `:73-104`, unchanged.
3. The pin. `bundle.primary_proof.receipt.kernel_key` must be in `trusted_kernel_keys`, else `AnchorError::SignerUntrusted`. Then `checkpoint_statement.kernel_key` and `key_binding_certificate.certificate.chio_public_key` must equal that same key, else `AnchorError::SignerUntrusted`. `anchors.rs:647-656` makes the same two comparisons after the signatures; this card makes them before, so no signature is verified under a key that is not pinned.
4. `verify_anchor_inclusion_proof`, then the Bitcoin and Solana lane checks, unchanged.

**Errors.** Two variants added to `AnchorError` (`AN/src/lib.rs:117` [V]), with messages whose first token is the stable identifier:

- `anchor_kernel_trusted_signers_unconfigured: no trusted anchor kernel key is configured; every anchor proof bundle is refused`
- `anchor_kernel_signer_untrusted: anchor proof bundle signer <key> is not a trusted kernel key`

**The report says what was checked.** `AnchorVerificationLane` (`bundle.rs:56-62` [V]) gains `chain_state_checked: bool`. This path sets it `false` on every lane, because no lane on this path reads a chain (`ARCHITECTURE.md:75-77` [V]). The `EvmPrimary` note becomes: "receipt, checkpoint statement and binding are signed by a trusted kernel key and agree with the carried chain record; the chain was not read". `AnchorVerificationReport.verified` keeps its meaning with one sentence of doc comment: true means signed by a pinned kernel key and internally consistent, and says nothing about chain state or finality. Neither struct is in `spec/schemas` or an SDK [V by grep of `spec` and `sdks`], so no schema file changes.

**Discovery.** `verify_proof_bundle_with_discovery` passes the set through to `verify_proof_bundle` first, so its binding comparison at `:215-225` now compares against a pinned key. Its doc comment gains: "The discovery artifact is not authenticated by this function. The caller must have obtained it from a source it trusts; freshness and lane policy are only as trustworthy as that source." Signing the artifact is not in this card (section 9).

### Files

| Path | Change |
|---|---|
| `AN/src/bundle.rs` | The signature, the order above, the `chain_state_checked` member and the new note (`:56-62, 70-185` [V]). Import `chio_core::PublicKey` [U the exact path the crate already uses]. |
| `AN/src/discovery.rs` | The signature and the doc comment (`:210-214` [V]). |
| `AN/src/lib.rs` | The two `AnchorError` variants (`:117-` [V]). Tests at `:615, 679, 713, 763, 792` [V] pass a trusted slice built from the sample proof's `receipt.kernel_key` (`sample_primary_proof`, `:361-366` [V], reads `docs/standards/CHIO_ANCHOR_INCLUSION_PROOF_EXAMPLE.json`). New tests of section 7. |
| `AN/src/tests/versioning.rs` | The six calls at `:134, 144, 155, 191, 214, 230` [V] pass the same slice. |
| `AN/src/fuzz.rs` | `:9` [V] calls the function twice per input: once with an empty slice and once with one fixed key, so both the refusal and the pinned path are fuzzed. The fuzz target name and corpus (`fuzz/corpus/anchor_bundle_verify/`) are unchanged. |
| `AN/src/kani_public_harnesses.rs` | Update the call if the harness calls the function with one argument [U; `:28` names it in a comment]. |
| `AN/README.md` | `:62-63` [V]: add that the bundle verifies only under a trusted kernel key and that an empty set refuses. |
| `AN/ARCHITECTURE.md` | `:74-78` [V]: the same sentence; "Discovery-aware checks" gains "the discovery artifact itself is not authenticated". |
| `docs/guides/ECONOMIC-LAYER.md` | `:158-171` [V] shows `verify_proof_bundle(&bundle, &checkpoint)`, `report.lane_outcomes` and `report.overall`; none of the three exists on `main`. Replace the snippet with the real call and members, and say where the trusted keys come from (the operator's configuration, never the bundle). |

## 4. Plan corrections that apply

- Master plan section 3.1: trust is decided by a pinned key, never by a key the artifact carries. This is the same class as a8o, a8p and a8q.
- The repo already tracks this class. `scripts/check-self-key-verify.py` [V `:1-60`] fails on a new verify call under a carried key, and `scripts/self-key-verify-baseline.tsv` [V] holds `crates/economy/chio-web3/src/anchors.rs` rows for `verify_anchor_inclusion_proof` and `verify_checkpoint_statement` under `SELF-KEY-PIN-ECONOMY`. This card pins one caller of that function and adds no verify call, so the gate's observed set does not change and those two rows stay. Removing them means pinning inside `verify_anchor_inclusion_proof`, which is the cutover item "Binding certificates are pinned" in `cutover-wave-items.md`.
- Phase A lands on `main` with today's key type. The cutover changes the slice to `KeyId` values in the wave that holds `chio-anchor` (wave 4).

## 5. Dependencies and overlaps

- No card must merge first.
- `a8d-solana-deletion.md` deletes the Solana lane and edits `AN/src/bundle.rs` (`verify_solana_anchor`, `SolanaMemoAnchorRecord`, `AnchorLaneKind::SolanaMemo`) and `AN/src/lib.rs` tests. Whichever merges second rebases; the two changes touch different lines of `verify_proof_bundle`.
- Card c7's wave 4 paragraph rewrites `AN/src/evm/*`, not `bundle.rs` or `discovery.rs`.
- chio-docs: `docs/guides/ECONOMIC-LAYER.md` is a guide the docs agent may be editing. This card changes lines 158-171 only; agree the order with chio-docs before merging.

## 6. Must not change

- `crates/economy/chio-web3/src/anchors.rs` and every other caller of `verify_anchor_inclusion_proof` (section 9 lists them).
- `AN/src/evm/verification.rs` (`verify_inclusion_onchain`). It cannot be run without its chain call: after the local check it requires the proof's operator address to equal the configured target's (`:25-33` [V]) and asks the registry at the configured address whether that operator's key hash anchored the root (`:49-56` [V]). Its pin is the configured target plus the chain, so the condition for covering it here is not met. Its callers are tests only [V]. Card c7 removes the registry it calls; its replacement pin is the cutover item.
- The bundle format: `AnchorProofBundle`, `chio.anchor-proof-bundle.v1`, `spec/schemas/chio-web3/v1/anchor-proof-bundle.schema.json`, the fuzz corpus.
- `scripts/self-key-verify-baseline.tsv` and the gate's tables.
- No flag, environment variable or config default that makes the set optional. No "integrity only" entry point that returns a report.

## 7. Tests

In `AN/src/lib.rs` tests unless noted. `K` is the sample proof's kernel key; `K2` is any other key.

- `bundle_signed_by_a_trusted_kernel_key_verifies` (set `[K]`; `verified` is true; every lane has `chain_state_checked == false`).
- `empty_trusted_set_refuses_every_bundle` (set `[]`; the error starts with `anchor_kernel_trusted_signers_unconfigured`). A second case passes a bundle whose schema string is wrong and still gets the unconfigured error, which proves the check comes first.
- `bundle_signed_by_an_untrusted_key_is_refused` (set `[K2]`; the error starts with `anchor_kernel_signer_untrusted`).
- `self_consistent_bundle_from_an_attacker_key_is_refused`: build a complete bundle with a fresh key pair (receipt, checkpoint statement, binding certificate and `chain_anchor`, all valid under that key, by the helpers the existing tests use [U which helper signs a receipt in this crate's tests]); assert `verify_anchor_inclusion_proof` alone accepts the proof, and `verify_proof_bundle` with set `[K]` refuses it with `anchor_kernel_signer_untrusted`. This is the attack of section 1.
- `untrusted_key_is_refused_before_any_signature_check`: set `[K2]` and a bundle whose receipt signature is also corrupted; the error is `anchor_kernel_signer_untrusted`, not a signature error.
- `checkpoint_or_binding_key_that_differs_from_the_pinned_key_is_refused` (two sub-cases; each gives `anchor_kernel_signer_untrusted`).
- `discovery_aware_verification_takes_the_same_pin` (set `[]` and set `[K2]` both refuse before any discovery check; set `[K]` reaches the freshness checks).
- `evm_primary_note_does_not_claim_a_chain_read` (the note contains "the chain was not read").
- Existing tests keep their names and assertions; only the call gains the slice.

Deleted tests: none.

## 8. Acceptance evidence

Run by the build lane on `pq/a8u`.

| Command | Must print |
|---|---|
| `cargo test -p chio-anchor` | All pass, including the eight new tests by name. |
| `cargo check -p chio-anchor --features fuzz` | No errors. |
| `cargo clippy -p chio-anchor --all-targets -- -D warnings` | No warnings. |
| `python3 scripts/check-self-key-verify.py` | Exit 0 with the baseline file unchanged (`git diff --stat -- scripts/self-key-verify-baseline.tsv` prints nothing). |
| `git grep -nE 'verify_proof_bundle(_with_discovery)?\(' HEAD -- crates docs/guides` | Every call has the trusted-keys argument; no call with one argument (two for the discovery form). |
| `git grep -n 'verified against Chio receipt and checkpoint truth' HEAD -- crates/economy/chio-anchor` | Nothing. |
| The workspace build that CI runs for a crate with a changed public function | Green: no other crate calls the two functions [V], so none should break. |

## 9. Unverified

- Nothing was compiled or run.
- `AN/src/kani_public_harnesses.rs` and `AN/src/fuzz.rs` beyond the lines cited; whether a Kani proof names the function's arity.
- Which helper in `chio-anchor`'s tests can sign a fresh receipt and checkpoint statement for the attacker-key test. If none exists, the test builds them with `chio-core` signing calls; it must not add a production helper.
- Whether a contract check or a generated inventory (`docs/security/trust-boundary-inventory.json` names `verify_inclusion_onchain` [V `:17831`]) lists the two functions' signatures and must be regenerated.
- `docs/formal/plan/FV-C2-verified-inclusion-verifier.md:35` cites `verify_anchor_inclusion_proof`; not read.

**Findings for the steward. Not fixed here.**

1. **The discovery artifact is unsigned.** Section 1. With this card the bundle is pinned, so a forged discovery artifact can no longer vouch for a forged bundle. What remains: whoever hands the verifier a discovery artifact chooses its freshness state and lane policy, so the "paused or stale refuses" rule at `discovery.rs:246-254` can be bypassed by presenting a healthy-looking artifact for the same operator. The fix is a signed artifact (a schema id and a role), which is a body-freeze decision, not a few lines.
2. **`verify_anchor_inclusion_proof` has other callers, and two of them do not pin the kernel key** [V]:
   - `crates/economy/chio-settle/src/evm/prepare.rs:291-300` (`prepare_merkle_release`): pinned by `config.kernel_authority.trusts` first. Sound. Also `:1150`.
   - `prepare.rs:1395-1406` (`prepare_bond_release`) and `:1440-1464` (`prepare_bond_impair`): no `kernel_authority` check. After the self-consistent proof check they call `ensure_bond_anchor_matches_config` (`:780-814`), which compares the proof's `chain_anchor` operator address with the configured operator and its `operator_key_hash` with the bond snapshot's. So the pin is the key hash in a bond snapshot the caller supplies; it is as good as that snapshot's source [U: where `EvmBondSnapshot` comes from]. Both functions are called only from `chio-settle/src/evm/tests.rs` on `main` [V], and the c5 paragraph deletes both in wave 3. Assessment: add `config.kernel_authority.trusts` to both only if they will be called before wave 3; otherwise leave to wave 3.
   - `crates/economy/chio-web3/src/settlement.rs:387-423` (`validate_web3_settlement_execution_receipt`): no trust input; it compares the dispatch `operator_key_hash` with the proof's and the binding's, all carried. **Callers read after release (2026-12-12): no shipped path acts on it unpinned.** Its production callers are `verify_public_settlement_proof` (`chio-web3/src/settlement_proof.rs:67-74`) and three builders in `chio-settle` that check a receipt they have just built (`evm/finalize.rs:82, 124`, with no anchor proof, and `observe.rs:230`, whose only callers are that file's tests). `verify_public_settlement_proof` is the shipped path (`chio-cli/src/cli/dispatch/proof.rs:1267`, `chio-proof-room/src/source_verifier.rs:567` and `fixture_a.rs:959`). It checks the bundle signature against `trusted_bundle_signer_keys` first (`:73`, `:181-225`; the signed body is the whole bundle without its signature, `:244-250`), then pins the capital signer, the anchor proof's kernel key (`trusted_anchor_kernel_keys`) and the beneficiary binding's key (`trusted_beneficiary_identity_keys`) in `validate_public_settlement_trust` (`:998-1047`; each set refuses when empty). The CLI fills every set from required environment variables (`chio-cli/src/cli/dispatch/proof/env.rs:1064-1085`). It stays the cutover item.
   - `finding_enforcement/plan.rs`, read further: `require_anchor_publisher_lifecycle` requires the receipt key, the checkpoint key and the binding key all to equal the key of the retained governance policy, inside that policy's validity window, with a status signed by a separate status authority. Pinned.
   - `AN/src/lib.rs:219` (`build_anchor_inclusion_proof`): the builder's self-check, no trust decision.
   - `crates/tooling/chio-conformance/tests/eas_verax_display_only_projection.rs`: tests.
   The complete fix is to give `verify_anchor_inclusion_proof` the trusted set and delete baseline rows 17 and 18. That touches `chio-web3`, four sites in `chio-settle` and the conformance test, and is the cutover item. If the steward wants it on `main` now, it is a second card, size M.
3. **Withdrawn (2026-12-12, after release): the beneficiary identity binding is pinned.** An earlier version of this card said any Chio key could attach itself to a beneficiary address in a public settlement proof bundle. That was wrong: I had read `validate_beneficiary_identity_binding` (`crates/economy/chio-web3/src/settlement_proof.rs:1342-1379`) but not `validate_public_settlement_trust` in the same file, which requires the binding's key to be in the verifier's `trusted_beneficiary_identity_keys` and refuses an empty set. What remains true and is not a defect: the certificate carries no proof of control of the chain address (`identity.rs:17-28`), so the link from key to address rests on the pinned key's own statement.
