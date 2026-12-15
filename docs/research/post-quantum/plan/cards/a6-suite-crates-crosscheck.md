# A6: suite crates as dev-dependencies of `chio-pq-crosscheck`, with vendored vectors

Master plan section 6, item A6. Size M. Owner WS1. WS7 reviews the supply-chain entries.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[A0]** measured in `a0-results.md` on workstation2; **[W]** registry or upstream page opened on 2026-12-11; **[U]** not verified (section 9).

## 1. Goal

On this branch a new test-only crate, `chio-pq-crosscheck`, pins the post-quantum libraries the suite will use, runs the NIST ACVP and Wycheproof vectors for ML-DSA-87 and SLH-DSA-SHA2-256s against every one of them, and holds the deterministic KAT signer that later vector generation uses. No product crate gains a dependency and nothing is removed. The cutover then starts from libraries that are already pinned, vetted and known to agree.

## 2. Branch

`pq/a6`, from arc `main`. Merges to `main` as one green PR. It does not depend on A1.

## 3. Files and crates

### crates/tooling/chio-pq-crosscheck (new; no such crate on main [V])

| Path | Content |
|---|---|
| `Cargo.toml` | `name = "chio-pq-crosscheck"`, `publish = false`, workspace version, edition, rust-version, license, `[lints] workspace = true`, in the shape of `crates/tooling/chio-test-support/Cargo.toml` [V]. `[dependencies]`: `serde`, `serde_json`, `hex` from the workspace, nothing else. `[dev-dependencies]`, exact pins, written in this manifest and **not** in `[workspace.dependencies]`: `ml-dsa = { version = "=0.1.3", default-features = false, features = ["rand_core"] }`, `slh-dsa = { version = "=0.2.0", default-features = false }`, `fips204 = { version = "=0.5.0", default-features = false, features = ["ml-dsa-87"] }`, `fips205 = { version = "=0.5.0", default-features = false, features = ["slh_dsa_sha2_256s"] }`, `sha2` and `rand_core` from the workspace. Under `[target.'cfg(not(target_arch = "wasm32"))'.dev-dependencies]`: `aws-lc-rs = { version = "=1.18.1", default-features = false, features = ["aws-lc-sys"] }`, which the root `[patch.crates-io]` (`Cargo.toml:265-266` [V]) resolves to `third_party/aws-lc-rs-chio`. Feature names for `fips204`, `fips205` and the aws-lc-rs ML-DSA API are [U]; use the ones the A0 spikes used. **No `hpke`, `ml-kem` or `fips203`.** |
| `README.md`, `ARCHITECTURE.md` | What the crate is for, the list of pinned versions, the rule that any version bump is a reviewed change with a full vector run, where the vectors come from, and the statement that the KAT signer is test-only and deterministic. |
| `src/lib.rs` | `#![forbid(unsafe_code)]`. Two modules with serde models and loaders only, no cryptography: `pub mod acvp` and `pub mod wycheproof`. |
| `src/acvp.rs` | `pub struct AcvpFile<G> { pub vs_id: u64, pub algorithm: String, pub mode: String, pub revision: String, pub test_groups: Vec<G> }` and one group and case struct per file kind (ML-DSA keyGen, sigGen, sigVer; SLH-DSA keyGen, sigGen, sigVer), all `#[serde(rename_all = "camelCase", deny_unknown_fields)]`. `pub fn parse<G: DeserializeOwned>(text: &str) -> Result<AcvpFile<G>, serde_json::Error>`. Hex fields decode to `Vec<u8>` through one helper that refuses odd length and non-hex. |
| `src/wycheproof.rs` | `pub struct WycheproofFile<G>`, `pub struct WycheproofCase { pub tc_id: u64, pub comment: String, pub flags: Vec<String>, pub msg: Vec<u8>, pub ctx: Option<Vec<u8>>, pub sig: Vec<u8>, pub result: Verdict }`, `pub enum Verdict { Valid, Invalid, Acceptable }`, `pub fn parse(..)`. |
| `tests/support/mod.rs` | `pub fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T`: runs `f` on a thread built with `std::thread::Builder::new().stack_size(4 * 1024 * 1024)` and joins it. Every test body that touches the portable ML-DSA or SLH-DSA code runs inside it (lead decision D3 [A0 row 23]). Also the `Backend` enum below. |
| `tests/support/backends.rs` | One thin adapter per library, each with the same three functions: `public_key_from_seed(seed: &[u8; 32]) -> Vec<u8>`, `sign_hedged(seed: &[u8; 32], message: &[u8]) -> Vec<u8>`, `verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool`. Adapters: `fips204_backend`, `ml_dsa_backend`, and (non-wasm) `aws_lc_backend`, whose `verify` returns `false` for a non-empty context because aws-lc-rs exposes the empty context only [V `third_party/aws-lc-rs-chio/aws-lc-rs/src/pqdsa.rs:155,161`]. For SLH-DSA: `fips205_backend` (keygen, sign, verify) and `slh_dsa_backend` (verify only). The RustCrypto adapters call the hedged entry points (`sign_randomized`, `try_sign_with_context` with fresh `rnd`) and never `signature::Signer`, which is deterministic [A0 rows 2, 3]. |
| `tests/support/kat.rs` | **The KAT signer.** `pub fn kat_public_key(seed: &[u8; 32]) -> [u8; 2592]` and `pub fn kat_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 4627]`. Implemented with `fips204` `ml_dsa_87`: key from seed with `KG::keygen_from_seed` (the pattern on main at `crates/core/chio-core-types/src/pq.rs:46` [V], for ML-DSA-65), then the **external pure** signing function with an empty context and `rnd` equal to 32 zero bytes, which is FIPS 204 `ML-DSA.Sign` in its deterministic variant: the signed representative is built from `0x00 ‖ 0x00 ‖ M`. It must not call `_internal_sign` or any `Sign_internal` entry point; that is what the deleted `pq-kat` feature did (`pq.rs:93-99` [V]) and Go, OpenSSL and the pure verifiers reject its output [A0 row 17]. The file contains no other signing path and no randomness. |
| `tests/kat_signer.rs` | Tests in section 7. |
| `tests/mldsa_crosscheck.rs`, `tests/mldsa_acvp.rs`, `tests/mldsa_wycheproof.rs`, `tests/slhdsa_crosscheck.rs`, `tests/slhdsa_acvp.rs` | Tests in section 7. Vector files are read with `include_str!`, so the same test source compiles for wasm32. |
| `vectors/acvp/ML-DSA-keyGen-FIPS204.json`, `ML-DSA-sigGen-FIPS204.json`, `ML-DSA-sigVer-FIPS204.json` | From `usnistgov/ACVP-Server`, `gen-val/json-files/<name>/internalProjection.json` [W], trimmed to test groups with `parameterSet == "ML-DSA-87"`, `signatureInterface == "external"` and `preHash == "pure"` (keyGen has no interface field and keeps all ML-DSA-87 groups). |
| `vectors/acvp/SLH-DSA-keyGen-FIPS205.json`, `SLH-DSA-sigGen-FIPS205.json`, `SLH-DSA-sigVer-FIPS205.json` | Same source, trimmed to `parameterSet == "SLH-DSA-SHA2-256s"`, external, pure. |
| `vectors/wycheproof/` | The ML-DSA-87 files from `C2SP/wycheproof` `testvectors_v1/` (sign-from-seed and verify), unmodified. SLH-DSA files if upstream has them [U]. |
| `vectors/SOURCES.md` | For each file: upstream repository, commit id, upstream path, sha256 of the upstream file before trimming, the trimming rule, the count of groups and cases kept, and the count of groups dropped by reason (other parameter set, internal interface, pre-hash, external mu). |
| `vectors/MANIFEST.sha256` | `sha256sum` lines for every file under `vectors/`. |

### Tooling and workspace

| Path | Change |
|---|---|
| `scripts/trim-pq-acvp-vectors.py` (new) | `python3 -I scripts/trim-pq-acvp-vectors.py --in <upstream json> --kind mldsa-siggen\|mldsa-sigver\|mldsa-keygen\|slhdsa-siggen\|slhdsa-sigver\|slhdsa-keygen --out <path>`. Applies the trimming rule above, keeps key order, writes with `json.dumps(obj, indent=1, sort_keys=False)` and a trailing newline so reruns are byte-stable. `--check` mode re-trims and compares. No network access; the upstream file is fetched by hand and its sha256 recorded in `SOURCES.md`. |
| `scripts/tests/trim-pq-acvp-vectors.test.py` (new) | Unit tests in section 7. |
| `Cargo.toml` (root) | Add `"crates/tooling/chio-pq-crosscheck"` to `members`, next to `crates/tooling/chio-test-support` (line 212 [V]). After the existing overrides at lines 376-388 [V] add `[profile.dev.package.<name>]` and `[profile.test.package.<name>]` with `opt-level = 3` for `ml-dsa`, `module-lattice`, `slh-dsa`, `fips204`, `fips205`, `sha3`, `aws-lc-sys` and `aws-lc-rs` (lead decision D3: without them the portable verifier is about 130 times slower [A0 row 23]). No entry in `[workspace.dependencies]`. |
| `Cargo.lock` | Regenerated by the build lane. |
| `deploy/docker/chio-workspace/Cargo.toml`, `deploy/docker/chio-workspace/Cargo.lock`, `deploy/docker/proof-room-workspace/Cargo.toml`, `deploy/docker/proof-room-workspace/Cargo.lock` | Regenerated by `bash deploy/docker/chio-workspace/regenerate.sh` and `--proof-room`; they are generated copies of the workspace manifest and are checked in CI (`ci.yml:236-237`) [V]. |
| `scripts/check-security-ci-contract.py`, `deploy/docker/Dockerfile.security-evidence-runner` | The pinned `Cargo.lock` sha256 (`check-security-ci-contract.py:103-105`, `Dockerfile.security-evidence-runner:88`) [V]. |
| `supply-chain/audits.toml` | One `[[audits.<crate>]]` block per new crate version in the lock, `criteria = "safe-to-run"`, in the shape of the existing `[[audits.fips204]]` block (lines 645-649 [V]), each with the registry archive sha256 in `notes`. Known new versions: `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `fips204` 0.5.0, `fips205` 0.5.0, `module-lattice` 0.2.6, `signature` 3.0.0, `sha2` 0.11.3 [A0 rows 2, 3]; the rest are whatever the lock adds. **No new `[[exemptions.*]]` block**: `scripts/check-cargo-vet-exemptions.py` fails the PR on any net-new exemption [V lines 1-8]. |
| `supply-chain/reviews/ml-dsa-0.1.3.md`, `supply-chain/reviews/slh-dsa-0.2.0.md` (new) | Written review of the two crates that reach production in wave 1: archive sha256, upstream commit, `unsafe` count, build scripts, features used, the deterministic `signature::Signer` hazard, and the statement that neither has an independent audit (owner decision 5). |
| `supply-chain/imports.lock` | Whatever `cargo vet` rewrites. |
| `docs/formal/COVERAGE.md` | Regenerated last by `cargo xtask gen proof-coverage`; it hashes `Cargo.lock` and the list of workspace `.rs` files [V]. |
| `deny.toml` | Only if `cargo deny check bans` fails on a duplicate version introduced here (`sha2` 0.10 with 0.11, `signature` 2 with 3, `digest`): add exact-version `[[bans.skip]]` rows, in the style of lines 305-309 [V]. WS7 owns this file and reviews the rows. No ban is added or removed. |

## 4. Plan corrections that apply

- Section 3, "Signature" and `ASSUMPTIONS.md`: the KAT signer uses the external pure interface with an empty context and `rnd` fixed to 32 zero bytes, never `Sign_internal`.
- Section 3, "Key exchange" and section 12 row for `ws1-core-suite.md`: no `chio-seal`, no HPKE, no KEM types, no `fips203` oracle. `ws7-verification-rollout.md` line 46 still lists `ml-kem`, `hpke` and `fips203` for this step; that line is superseded.
- Section 3, "Implementations": `fips204` and `fips205` are dev-only oracles and appear only in this crate's manifest (section 10 checks it).
- Lead decision D3: `opt-level = 3` overrides and a 4 MiB test thread stack land here; KATs are generated by `fips204` or `ml-dsa`, because aws-lc-rs has no deterministic signing in its Rust API [A0 row 1]; aws-lc is covered by sigVer and cross-verification; cargo-deny entries are versioned.
- Section 8, "Pins": exact versions; a bump is a reviewed change with the full vector run.
- Section 8, "Known answers": if a backend cannot take a supplied `rnd`, sigGen runs on the backends that can.

## 5. Dependencies and overlaps

- **Must merge first:** none. A0's experiments 1, 2, 3 and 17 are done [A0].
- **A1a** removes the `fips204` 0.4.6 workspace dependency. Until it merges, the lock holds both `fips204` versions. Files both cards change: root `Cargo.toml`, `Cargo.lock`, the four `deploy/docker/*-workspace` files, the lock digest in `scripts/check-security-ci-contract.py` and `deploy/docker/Dockerfile.security-evidence-runner`, `docs/formal/COVERAGE.md`. All are regenerated or one-line edits; whichever card merges second regenerates them.
- **A5** owns `deny.toml` and the gates. Its `check-pq-signer-trait.py` gate exempts paths under `chio-pq-crosscheck` and files named `kat.rs`; this card keeps to those names.
- **A4** (`regen-signed`) uses Ed25519 on main and does not call this crate. The cutover's vector generator calls the KAT signer written here.
- **Wave 1** adds `ml-dsa`, `slh-dsa` and `aws-lc-rs` to `chio-core-types` and escalates their vet criteria.

## 6. Must not change

- No product crate's `Cargo.toml` or source. No `[workspace.dependencies]` line. No dependency is removed (`ed25519-dalek`, `fips204` 0.4.6 and the rest stay until their own cards).
- No ban in `deny.toml`; no exemption in `supply-chain/config.toml`.
- No workflow file. The new crate is a workspace member and is picked up by the existing workspace test job [U].
- `third_party/aws-lc-rs-chio`.

## 7. Tests

**Add**

`crates/tooling/chio-pq-crosscheck/tests/kat_signer.rs`
- `kat_signer_matches_reference_digests`: seed `00 01 .. 1f`; message `"chio.signing-wrapper.v2\0"` followed by 128 bytes of `0x42`. `sha256(kat_public_key)` and `sha256(kat_sign)` equal two 64-hex constants. `a0-results.md` row 17 records them as `91dc389c...41ffcd` and `aecdf454...b5bfdd`; the build lane copies the full values from the experiment write-up and the PR shows them [A0].
- `kat_signer_matches_second_reference_message`: message bytes `0x00..0x97`, same check [A0 row 17].
- `kat_signer_is_deterministic`: two calls give equal bytes.
- `kat_signature_verifies_under_every_pure_verifier`: `fips204`, `ml-dsa` and aws-lc accept it with the empty context.
- `kat_signer_equals_ml_dsa_deterministic_output`: the `ml-dsa` crate, signing the same message deterministically through its external interface, gives the same bytes.
- `sign_internal_output_is_rejected_by_pure_verifiers`: a signature made with the internal interface over the bare message is refused by all three verifiers. This pins the difference the old `pq-kat` feature got wrong.

`tests/mldsa_crosscheck.rs`
- `public_key_from_seed_agrees_across_backends`
- `hedged_signatures_differ_and_cross_verify` (each backend signs twice; the two signatures differ; every backend accepts every signature)
- `mutated_signatures_are_rejected_by_every_backend` (structured mutation of a valid signature in each region: challenge bytes 0..64, `z` bytes 64..4544, hint bytes 4544..4627, including a hint index out of order and a `z` coefficient at the bound)
- `nonempty_context_signature_is_rejected_with_empty_context`
- `wrong_length_key_and_signature_are_rejected` (2,591 and 2,593 byte keys; 4,626 and 4,628 byte signatures)

`tests/mldsa_acvp.rs`
- `acvp_keygen_mldsa87` (`fips204`, `ml-dsa`, aws-lc)
- `acvp_siggen_mldsa87_deterministic` (`fips204`, `ml-dsa`; deterministic groups only)
- `acvp_sigver_mldsa87` (`fips204`, `ml-dsa`; aws-lc on the empty-context cases)
- `acvp_mldsa87_no_case_is_skipped` (every `tcId` in the three vendored files is consumed by at least one backend; the test prints `mldsa87 acvp: <n> cases, 0 skipped`)

`tests/mldsa_wycheproof.rs`
- `wycheproof_mldsa87_verify`, `wycheproof_mldsa87_sign_from_seed` (a case marked `Acceptable` must be listed by `tcId` in the test with the reason it is treated as valid or invalid)

`tests/slhdsa_acvp.rs`
- `acvp_keygen_slhdsa_sha2_256s` (`fips205`)
- `acvp_siggen_slhdsa_sha2_256s_deterministic` (`fips205`)
- `acvp_sigver_slhdsa_sha2_256s` (`slh-dsa`, `fips205`)
- `acvp_slhdsa_no_case_is_skipped`

`tests/slhdsa_crosscheck.rs`
- `fips205_signature_verifies_under_slh_dsa`
- `mutated_seal_is_rejected_by_both`
- `seal_sizes_are_fixed` (public key 64 bytes, signature 29,792 bytes)

`scripts/tests/trim-pq-acvp-vectors.test.py`
- `test_keeps_only_the_named_parameter_set`
- `test_drops_internal_and_prehash_groups`
- `test_output_is_byte_stable`
- `test_check_mode_detects_a_changed_file`

**Delete.** None, so no `#2054` line is needed.

## 8. Acceptance evidence

Run by the build lane on workstation2 (aarch64) and on an x86-64 runner.

Regeneration first, committed to the branch: `Cargo.lock`; the two docker workspaces; the lock digest in the two files named in section 3; `cargo vet` output; `cargo xtask gen proof-coverage`.

```
cargo test --locked -p chio-pq-crosscheck
cargo check --locked -p chio-pq-crosscheck --tests --target wasm32-unknown-unknown
cargo clippy --locked -p chio-pq-crosscheck --all-targets -- -D warnings
cargo check --workspace --all-targets --locked
python3 scripts/tests/trim-pq-acvp-vectors.test.py
sha256sum -c crates/tooling/chio-pq-crosscheck/vectors/MANIFEST.sha256
cargo vet --locked
bash scripts/check-supply-chain.sh
cargo deny check bans licenses sources advisories
python3 scripts/check-security-ci-contract.py
bash deploy/docker/chio-workspace/regenerate.sh --check && bash deploy/docker/chio-workspace/regenerate.sh --check --proof-room
```

The first command must print `mldsa87 acvp: <n> cases, 0 skipped` and `slhdsa-sha2-256s acvp: <n> cases, 0 skipped` with `n` greater than zero, and finish in under ten minutes.

The exemption check, in the form `cargo-vet.yml:109` runs it, reports no net-new exemption.

Must print nothing:

```
git grep -nE 'hpke|ml-kem|fips203' HEAD -- Cargo.toml 'crates/*/*/Cargo.toml'
git grep -nE '_internal|internal_sign|sign_internal' HEAD -- crates/tooling/chio-pq-crosscheck/tests/support/kat.rs
git grep -nE 'signature::Signer|\.sign\(' HEAD -- crates/tooling/chio-pq-crosscheck/tests/support/backends.rs
git diff --name-only main...HEAD -- crates ':!crates/tooling/chio-pq-crosscheck'
```

Must print exactly `crates/tooling/chio-pq-crosscheck/Cargo.toml`:

```
git grep -lE '^(ml-dsa|slh-dsa|fips205) *=' HEAD -- 'crates/*/*/Cargo.toml'
```

The vendored vectors total under 20 MB (`du -sk crates/tooling/chio-pq-crosscheck/vectors`). If the trimmed set is larger, stop and ask; large data does not go in the repository.

## 9. Unverified

- Versions and MSRVs come from registry pages read on 2026-12-11 [W]: `ml-dsa` 0.1.3, `slh-dsa` 0.2.0 (MSRV 1.87), `fips204` 0.5.0, `fips205` 0.5.0 (MSRV 1.85). The workspace toolchain is 1.95.0 [V `rust-toolchain.toml`]. A0 built `ml-dsa` and `slh-dsa` with rustc 1.98.1 and `fips204` at 0.4.6, not 0.5.0, so a build of the exact set on 1.95.0 has not been seen.
- Feature names of `fips204` 0.5.0 and `fips205` 0.5.0, and the exact name of the `fips204` function that signs with a supplied `rnd` through the external interface. The requirement is fixed (external, pure, empty context, `rnd` zero); the function name is not.
- Whether `ml-dsa` 0.1.3 has a public deterministic external signing function. A0 row 2 used `ExpandedSigningKey::sign_internal(&[&[0, 0], msg], &rnd)`, which builds the same representative by hand. If that is the only entry point, the comparison test may use it; `kat.rs` still may not.
- Which aws-lc-rs 1.18.1 feature or module exposes ML-DSA-87 in the vendored fork (it may sit under an `unstable` path).
- Whether Wycheproof has ML-DSA-87 and SLH-DSA files at the time of vendoring, and their names.
- How many ACVP sigVer cases for ML-DSA-87 have an empty context (the only ones aws-lc can run). It may be few or none; cross-verification covers aws-lc in that case, and the "0 skipped" rule counts a case as covered when any backend runs it.
- The size of the trimmed vectors. SLH-DSA-SHA2-256s signatures are 29,792 bytes each.
- That the existing workspace test job runs a new member without a workflow edit, and whether a structural gate requires `README.md` and `ARCHITECTURE.md` in every crate (both are supplied).
- Which duplicate-version rows `cargo deny` will ask for.
- A wasm32 test run. This card only compiles the tests for wasm32; running them needs a runner, which is the cutover's differential lane (master plan section 8).
- The full reference digests for the KAT test; only their first and last eight hex characters are in `a0-results.md`.

## Card corrections found by the worker (2026-12-12), all accepted

1. The `fips205` 0.5.0 feature is `slh-dsa-sha2-256s` (hyphens). `slh_dsa_sha2_256s` is the module name.
2. The aws-lc evidence path in this card does not exist. In the vendored fork ML-DSA is in `third_party/aws-lc-rs-chio/src/pqdsa/{key_pair,signature}.rs` and is exported from stable `aws_lc_rs::signature` (`PqdsaKeyPair`, `ML_DSA_87`, `ML_DSA_87_SIGNING`); no `unstable` feature is needed. Empty context only still holds.
3. `AcvpFile` needs `is_sample: bool` (every upstream file has `isSample`).
4. `WycheproofCase`: `msg` is optional, and `mu` and `rnd` are optional members. 17 cases flagged `Internal` carry `mu` and no `msg`; 1 case flagged `Randomized` carries `rnd`. `ml-dsa` runs the `mu` cases through `sign_mu_deterministic`, which is KAT code only.
5. The trimmed ACVP sigGen files keep a non-deterministic external/pure group (15 ML-DSA-87 cases with `rnd`, 7 SLH-DSA cases with `additionalRandomness`). Two tests cover them: `acvp_siggen_mldsa87_supplied_rnd` and `acvp_siggen_slhdsa_sha2_256s_supplied_randomness`. "0 skipped" stays the rule.
6. New transitive crates are `shake` 0.1.0, `keccak` 0.2.3 and `sponge-cursor` 0.1.0; `ctutils` moves from 0.4.2 to at least 0.4.7, possibly with `cmov`. The lane's cargo-vet output is the authority.
7. wasm32 needs a target-only dev-dependency `getrandom = { version = "0.2", features = ["js"] }`, as `chio-core-types` has.
8. `scripts/check-review-slices.py` needs `crates/tooling/chio-pq-crosscheck/**` classified.
9. The opt-level overrides also cover `keccak`, `shake`, `hybrid-array` and `sponge-cursor`.
Resolved: Wycheproof `testvectors_v1` has no SLH-DSA file at commit c0cfeee065.

## KAT digests reported on `pq/a6` at 570a274a3e (2026-12-12)

Reported by the worker before the lane build; final only when the lane run confirms them. Seed `000102..1f`, pinned in `tests/kat_signer.rs`. KAT signer: `fips204` `try_sign_with_seed(&[0; 32], msg, &[])`.

| Item | SHA-256 |
|---|---|
| Public key (2,592 bytes) | `91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd` |
| Signature over `"chio.signing-wrapper.v2\0"` followed by 128 bytes of `0x42` | `aecdf4549bc0e7e1fe9940d84092c9706074bb564f0513f9c42dd3c012b5bfdd` |
| Signature over bytes `0x00..0x97` (152 bytes) | `c1d0438da85b129fbfbf8ad77b32f1d255696a863ffc126aa7503715255797a7` |
| Negative pin: `Sign_internal` over message 1 with `rnd` = 0 (the old `pq-kat` shape), which all three verifiers must refuse | `96982b9b20ebf3955c4fc2df4811da592fa24f8318a491122fd7f31659bb6787` |
