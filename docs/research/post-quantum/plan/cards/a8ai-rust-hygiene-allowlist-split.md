# a8ai: split the oversized Rust files on the hygiene allowlist

Phase A, LOW priority (64 entries), on main (chio-lead, 2026-12-12; MAIN-GREEN). Size **L** in total, delivered as small PRs of one crate each. Owner WS7. Steward-written.

## 1. Why

`scripts/check-rust-file-hygiene.py` caps file size (production 2,000 lines, lib root 1,000, tests 2,000) and freezes `include!` fragments. Its `ALLOWLIST` holds 88 entries on `origin/main` `2949907fc5`, and the policy says they are "debt, not configuration": renew only through `--ratchet`, never by hand-moving dates. The local exception at `61ac8b26b7` re-dated 41 entries to 2027-01-31 without changing their caps. This does not pay down the debt. Another 23 expire on 2026-12-31. No second re-date is assumed or authorized by this card. The 24 entries already due 2027-01-31 on the pinned base are outside the 64.

The largest concentrations across all 88 are chio-store-sqlite (15), chio-cli (14), chio-control-plane (7) and chio-kernel (5). Section 4 pins the 64 targets to the base and records the original dates. Preserve this inventory if the schedule changes.

### First split review, 00:04 ET

Lead owns the split and integration. W4C independently verified the parent `2949907fc5` and remote draft head `7ba01d6d989d6da684a6bbca94035228d3cd8b12`. The original table below stays pinned to the base. No date-only renewal.

- Reviewed `git diff --color-moved=dimmed-zebra 2949907fc5 7ba01d6d98`. Adding `--color-moved-ws=allow-indentation-change` marked all 490 moved lines on both sides. Only the inline module boundary became a path declaration under the same test configuration. No production or public item changed.
- Restored one indentation level to nonblank test lines and the inline module braces. Rebuilt bytes equal the original 1,103-line root, SHA-256 `e701b6f168bf9c214ae1353cadfc2859b01ec138e999dd6faff3d43aa978355f`. All 22 distinct test names are unchanged.
- The hygiene script differs only by deletion of the HTTP session exception. The two modules pass its size checks at 613 and 490 lines. Running each pinned allowlist validator reduced entries from 88 to 87 and expirations from 41 to 40 (20 October and 20 November remain). The full gate still fails. W4D reports `cargo test --locked -p chio-http-session` at `7ba01d6d98` passed 22 tests with zero ignored and zero doc tests, exit 0 in 121 seconds. Runtime evidence is from the worker. Require fresh integration evidence before acceptance.

### Second split review, 00:21 ET

W4C verified the original [#2093](https://github.com/bb-connor/arc/pull/2093) head `e151aa7d4a5aac426c2f23b6e9336c40674d3f46` directly against its parent `2949907fc5`. This draft is independent of #2091.

- Reviewed `git diff --color-moved=dimmed-zebra 2949907fc5 e151aa7d4a`. The old root lines 44 through 212 became 86 constants in the private `constants` module. Each uses `pub(super)` and the root imports them privately. All initializer tokens, including 14 manifest-relative schema includes, are unchanged.
- Removing only the added visibility, formatting the declarations and restoring the block in place reproduced the original root byte-for-byte, SHA-256 `cd9c336e0285331c21844d66e0f3c640ac5ad513385bbca6837ee15654a911f4`. Root and module pass the size checks at 976 and 184 lines. The separate `build.rs` exception remains.
- The script loses only this root's October exception. Independent validator results are 88 to 87 entries and 41 to 40 expired. The combined tree `bc947891034ef5a1481fffcbbbfa32b4d993404f` is the exact union of both drafts. It has 86 entries and 39 expired. The full hygiene gate remains red. W4D reports 135 passed and one ignored fixture writer at the exact draft, exit 0. Require integrated evidence.

### #2093 wire correction, 04:33 ET

The combined wire check exposed 14 stale declaration paths. The corrected head `73beb9511f330f035149616b8db11006b481b9c6` is a direct child of `e151aa7d4a`. Only `spec/wire-schemas.lock` changed. Fourteen identifiers now point to `chio-proof-room/src/constants.rs`. The other 11 proof-room references still resolve in `src/lib.rs`. Reversing those 14 substitutions reproduces the parent lock byte-for-byte, including every identifier and first-seen revision.

The standalone and combined wire checks passed with 1,452 constants and 1,220 distinct identifiers. The unpinned count stayed at 157 of 620 security-crate constants. The earlier 135 passing tests and one ignored writer belong to the parent only. Keep the corrected head in subsequent rehearsals and obtain runtime evidence on the integrated revision.

### Third split review, 00:35 ET

W4C verified [draft #2094](https://github.com/bb-connor/arc/pull/2094) at `4f045ea7b2909c4a777078b5e7306c691028aab7` against its sole parent `2949907fc5`. Static review passed.

- Reviewed `git diff --color-moved=dimmed-zebra 2949907fc5 4f045ea7b2`. The eight functions at old lines 468–700 moved to private `facility.rs`. Only `validate_risk_facility_state` and `validate_risk_coverage_binding` gained parent visibility. Their calls remain in order at root lines 296–297. Removing module imports and those visibility qualifiers and restoring the block reproduced all 1,222 original lines, SHA-256 `33701ba80adadb83251a801a16c78f613b0ac4abd07fd11c2e9c62b53f3a771b`.
- Both files pass rustfmt and the size checks without exceptions at 993 and 239 lines. Only this root exemption was removed. Isolated expirations fall from 41 to 40. Applying the same removal to the #2091 + #2093 checker at `bc94789103` leaves 85 entries and exactly 38 expirations. W4C matched all 38 to the lead's combined archive log. **Hygiene still fails with exit 1.**
- W4D reports 25 passed and zero ignored on the exact draft, exit 0. Require integrated evidence.

### Combined review of 14 drafts through #2121, 03:44 ET

W4C matched the 14 draft heads in section 4 to their remote branches and compared their allowlists with the base at `2949907fc5`. The combined rehearsal removes exactly 17 distinct exceptions. All 71 surviving entries retain their original limits and dates. The hygiene check still exits 1 with 24 expired entries, down from 41. The other 23 targets in this card expire on December 31. This leaves **47 of 64 targets** outside the reviewed drafts.

The three drafts covering two paths each are #2107, #2110 and #2111. The latter two share test support or build inputs across crates. Count each draft once. The #2109 review applies only to `254709af57`, which restores parent access to `entries` for the Linux tests.

Before integration, preserve the root recovery selector in #2117, the four trust inventory references and scheduler lease selector in #2118, the shared threshold fixture in #2119 and the root `full_evidence_bundle_verifies_the_required_facets` selector for `manifest.finding.bond_backed` in #2121. Recompute proof inputs on the combined tree. The result column records static review of the draft heads. Crate tests and the integrated gate remain separate acceptance checks.

### Four further drafts through #2125, 04:04 ET

W4C verified the four additional heads against `2949907fc5`. Together the 18 reviewed drafts remove 21 distinct exceptions and leave 67 on the allowlist. Each of the four subsequent rehearsals removes exactly one expired entry. The full gate still exits 1 with **20 expired entries**. Another 23 targets expire on December 31, leaving 43 of the original 64 targets outside these drafts.

| Draft | Static evidence |
|---|---|
| #2122 | Nine tests moved to `evm::tests::rpc::`. The Web3 qualification command still runs the entire library. |
| #2123 | All 35 liability tests and the private authority helper moved together. The parametric fixtures still use the parent market fixture. |
| #2124 | Eight tests moved to `serving_owner::tests::schema_integrity::`. Both wall-clock calls remain in the original expiry test. The ignored child-process helper retains its exact selector. |
| #2125 | Four tests moved to `strict_dsse_trust::`. The three individual DSSE selectors still resolve at the root and the `buyer_review` filter selects the same 16 cases. |

Check dependencies as well as root files during the next overlap review. The D1 cutover changes `active_defense/deception_dispatch.rs`, which `active_defense.rs` includes. The `pq/a8aj` tip at `fb7b6377cb` changes `finding_market_store/boundary.rs`. Coordinate with those owners before moving either dependency.

### Review through #2130, 04:33 ET

The 23 reviewed drafts remove 26 distinct exceptions. The combined rehearsal retains 62 entries and still exits 1 with 15 expired exceptions. Another 23 entries in section 4 expire on December 31. This leaves 38 targets outside the reviewed drafts.

| Draft | Static evidence |
|---|---|
| #2126 | Eight catalog tests moved together. The fixture suite still has 28 cases and all seven shared helpers resolve. |
| #2127 | All 24 public model items remain available under `budget_store`. The checked quota addition and six root tests are unchanged. |
| #2128 | Seven validation bodies are unchanged. The projection still imports the digest validator. Both self-key checks remain at the pinned parent path. |
| #2129 | Both facet helpers moved with the three decoders left in `verify.rs`. The passing combined trust check includes the inventory changes from #2105, #2107 and #2118. |
| #2130 | Six finality and dispute helpers moved unchanged. Four have parent visibility. The two local helpers remain private. The combined wire check includes corrected #2093. |

### Review through #2132, 04:43 ET

W4C matched all 25 reviewed heads to their remote PR refs. Their diffs against `2949907fc5` remove 28 distinct exceptions. The combined allowlist retains the other 60 entries with unchanged caps and dates. The saved full hygiene check still exits 1. Its 13 expired paths match the five October and eight November entries still pending in section 4. Another 23 expire December 31, leaving **36 of 64 targets** outside these drafts.

| Draft | Independent static review | W4D runtime evidence still required |
|---|---|---|
| #2131 | Seven liability helpers moved unchanged. All five artifact constructions and three roster checks remain in the parent. The combined roster check passed. | Require all four `receipt_query_liability_market` cases to pass without loopback skips. |
| #2132 | Eight report functions and both signature structs match after accounting for visibility and imports. The pinned nonce reader and all 11 wire identifiers remain in `artifacts.rs`. The combined self-key and wire checks passed. | Require all 38 `runtime_security_passport` cases, including rejection of failed attack simulation and chaos reports. |

### Review through #2138, 05:24 ET

All 31 reviewed PR heads match the revisions in section 4. Compared with `2949907fc5`, they remove 34 distinct exceptions and preserve the other 54 caps and dates. The combined rehearsal still exits 1. Its **seven expired paths** match the five pending October entries and two pending November entries. Another 23 expire December 31, leaving **30 of 64 targets** outside the reviewed drafts.

W4D's queue audit lists each of these six revisions once. Match results by commit and selector because queue positions change. The counts below are required runtime evidence. All six runs were pending at review time.

| Draft | Independent static review | Required runtime coverage |
|---|---|---|
| #2133 | All 13 journal methods match. The combined trust inventory preserves six path substitutions and adds four existing reader calls. | 28 in `response_executor` |
| #2134 | Both fragments match. The original clock fingerprint is pinned and the mutation check rejects a zero read. The two retired debt entries include one obsolete fixture allowance. | 15 in `security_admission_operation_store::tests::` on Linux |
| #2135 | Search and all eight lifecycle helpers match. The shared admission view, query and nine decoder entries stay in the parent. | 40 in `finding_market_exit_tests::` |
| #2136 | Seven public fee methods and one private method match. All 14 reader entries and the test-only escape hatch stay in the parent. | 28 in `finding_market_store::tests::` |
| #2137 | Both tests and the transition helper match. The saved merge retains the 29-line addition from `fb7b6377cb` and leaves a 1,948-line parent. | 47 in `admission_operation::tests::` |
| #2138 | All eight parser tests match both base and #1929. The two saved merges have identical 82 unmerged stage records across 29 paths. #1929 remains conflicted. | 8 in `dispatch_cli::finding_cmd::unit_tests::parsing::` |

Of 80 changed paths, 77 belong to one draft each and match the rehearsal, including deletions. Integration must preserve the combined hygiene allowlist, formal coverage changes from #2104, #2105, #2108 and #2109, and trust inventory changes from #2105, #2107, #2118 and #2133. Recheck those three shared files on the integrated revision.

### Review through #2143, 05:49 ET

All 35 reviewed hygiene heads match their remote PR refs. The combined rehearsal removes 38 distinct exceptions from `2949907fc5` and leaves 50 entries with unchanged caps and dates. The saved full check still exits 1. The **three expired entries** are `chio-reputation/src/lib.rs` and `creusot-core/src/lib.rs` from October, plus `chio-keyring/src/sqlite.rs` from November. Another 23 expire December 31, leaving 26 of 64 targets outside these drafts.

| Draft | Independent static review | Runtime evidence pending with W4D |
|---|---|---|
| #2139 | All three challenge tests match. All 16 saved merge trees preserve the overlapping changes. | All 12 `federated_issue` cases with output checked for loopback skips |
| #2140 | Both denial tests retain their bodies and gain the `deception_dispatch::` prefix. All six merges preserve the selectors. | All 10 `active_defense` cases |
| #2141 | All 48 exports and four signed payload implementations match. The JSON witness resolves to the artifact definition. All 56 merged roots have 993 lines. | All 62 `chio-credit` library tests |
| #2143 | All 16 helpers match after visibility and path changes. Five recovery calls and one simulation call add six trust edges with no removals. | All eight `kernel::active_response_proof::cross_binding_tests::` cases |

For #2140 the standalone deception contract still fails on the same missing watermark selector as the base. Separate archive contracts passed with #2103 and D1. Neither receipt clears the standalone failure.

For #2143 the 92 saved merges include 82 clean trees, nine prior conflicts and one adjacent allowlist conflict with #2133. **Keep both deletions.** On that pair alone either order gives checker SHA-256 `37fb7c5a3ee313b111ecfd9a3c92d754b4e54c9bbb998028f159126fb9b9be77`. Add #2143 to the combined trust inventory review above. The final rehearsal trust check passed. All 94 single-draft paths among 97 changed paths match the rehearsal, including deletions.

### Review through #2145, 06:09 ET

All 37 reviewed hygiene heads match their remote PR refs. Together they remove 40 distinct exceptions from `2949907fc5`. The combined rehearsal preserves all 48 surviving caps and dates. The full check still exits 1 on **one expired entry**, `formal/rust-verification/creusot-core/src/lib.rs`. Another 23 targets expire December 31. Of 111 changed paths, 108 belong to one draft each and match the rehearsal, including deletions. Recheck the shared hygiene checker, formal coverage and trust inventory on integration.

**#2143 correction.** The combined self-key check found two previously unscanned calls after the move from an include fragment. `6e95f37703` supersedes `28bd2767e3` and changes only the checker. The completion signer must match the executor subject (PINNED). The terminal signer must derive the authority recorded in both the anchor and the operation (GUARDED). The 35-row baseline is unchanged. Standalone and combined checks passed with 191 self-key sites and 188 embedded-key callers. The checker contract passed 24 cases. W4D replaced the held revision in place. The eight runtime cases remain pending.

| Draft | Integration requirement | Runtime evidence pending with W4D |
|---|---|---|
| #2144 | Both SQLite fragments conflict on direct merges. Use the verified W1 adaptation for `9c04d43bd5`, `1bad984995` and `5dac98599f`. Preserve each tip's SQL, including `event_hash` and `selector_suspended`. All 34 SQL literals match their respective originals. | 13 `sqlite` and four `enterprise_receipt` tests on the draft |
| #2145 | All seven direct merges conflict in `compare.rs` and `tests.rs`. Six use the `23b56d176c` patch variant. Only `c6a8e24186` uses the second variant. Preserve 27 model exports on those tips versus 23 on main, plus both public functions and each tip's test inventory. | 50 `chio-reputation` library cases on the draft |

The saved keyring and reputation trust checks each passed with 535 constructors, 88 tenant tables and 174 SQL principal contracts. The alternate trees establish source preservation. Runtime results on the draft alone cannot validate those trees.

### Review through #2146, 06:39 ET

**Combined hygiene rehearsal passed.** W4C matched 41 removal rows to 38 live PR heads. The combined check exited 0 with all 47 surviving exceptions unchanged and none expired. The 23 December 31 entries remain due. Recheck the integrated tree before landing.

At `465bcbdd45`, Creusot loads the production `formal_aeneas.rs` directly. Reversing the conditional import relocation reproduced the original production source byte for byte. All nine wrapper mappings and argument orders matched on the draft and four overlap trees. The 12 saved contract checks passed. Preserve the production path, conditional imports and wrapper delegation on integration.

W4D's Linux retry at the exact draft passed after solver repair. Both solver hashes matched and Creusot reported 32 files proved, exit 0. Output SHA-256 `f7af34ecc5b6a8cf1dbeec898138a16aee5e1447f0ab76a24172b99ca8b8ab03`. The earlier Mac launch and Linux calibration failures remain recorded. Kani, hosted checks and proof on the integrated tree remain open.

## 2. Change, per file

- **Split by `mod` with `#[path]`**, which keeps privacy boundaries and `cargo fmt`. Never use new `include!` fragments, and remove existing ones where the split allows.
- **Behaviour must not change.** Moves only, with no renames of public items and no logic edits. Each PR states "moves only", and the reviewer checks it with `git diff --color-moved=dimmed-zebra`.
- **Test files** split along their existing test groups. Each test keeps its name, so the exact-inventory test lists (see a8z-4) still resolve. Any workflow or script list that names a moved target is updated in the same PR.
- **Ratchet.** After each split, run `check-rust-file-hygiene.py --ratchet`, which drops the entry. A file still over its limit after a reasonable split keeps a ratcheted entry (a smaller cap), and the PR says why.

## 3. Order and the cutover stack

These files sit in crates that the PQ cutover stack also rewrites. A move on main conflicts with every stack edit to the same file.
- **First:** split only files the cutover stack has not modified. At the start of each PR, check `git diff --name-only origin/main...<tip> -- <paths>` against the cutover and all current implementation tips. Record their SHAs and check for overlapping uncommitted work with owners. The cutover tip alone misses unmerged implementation branches.
- **Files the stack has modified** wait until that crate's owner card has landed on the stack and the stack has merged to main. Then they are split on main.
- **Never split a file inside a cutover owner card.** Owner cards stay migration-only, so their diffs remain reviewable.
- **Crate order:** smallest cap first, matching the allowlist's wave order.

## 4. The 64 entries

Static screen only, comparing `2949907fc5` with the cutover and local stack tips (merge-base diffs restricted to these 64 paths). Checked commits: `8289ac7a64`, `38d9125f71`, `38dac448b7`, `ce26ca9056`, `2d8985d243`, `f3f10e7bd7`, `5447112ead`, `274aff99bd`, `4a714068aa`, `9c04d43bd5`, `13e6568388`, `2cf155dc0e`, `171f9eaf1a`, `b15e8228d4`, `8224f4dd39`, `cd7a9815a1`. A "no" still requires the live check in section 3. Record the PR and reduction or removal in the last column. Limit each PR to one crate and about 3,000 moved lines.

| Path | Cap (lines / fragments) | Crate | Original expiry | Stack-modified | PR and result |
|---|---|---|---|---|---|
| `crates/platform/chio-http-session/src/lib.rs` | 1103 / 0 | chio-http-session | 2026-10-31 | no | [Draft #2091](https://github.com/bb-connor/arc/pull/2091), move verified at `7ba01d6d98`, W4D reports 22 passed |
| `crates/products/chio-proof-room/src/lib.rs` | 1170 / 0 | chio-proof-room | 2026-10-31 | no | [Draft #2093](https://github.com/bb-connor/arc/pull/2093), wire correction verified at `73beb9511f`. W4D reported 135 passed and 1 ignored on `e151aa7d4a` only |
| `crates/platform/chio-risk-comptroller/src/lib.rs` | 1327 / 0 | chio-risk-comptroller | 2026-10-31 | no | [Draft #2094](https://github.com/bb-connor/arc/pull/2094), move verified at `4f045ea7b2`, W4D reports 25 passed |
| `crates/trust/chio-selective-disclosure/src/lib.rs` | 1346 / 0 | chio-selective-disclosure | 2026-10-31 | no | [Draft #2104](https://github.com/bb-connor/arc/pull/2104), removal verified at `d17bf08b22` |
| `crates/platform/chio-manifest/src/lib.rs` | 1385 / 1 | chio-manifest | 2026-10-31 | no | [Draft #2105](https://github.com/bb-connor/arc/pull/2105), removal verified at `e9ad9ddb79` |
| `crates/platform/chio-agent-web-interop/src/lib.rs` | 1425 / 1 | chio-agent-web-interop | 2026-10-31 | no | [Draft #2107](https://github.com/bb-connor/arc/pull/2107), removal verified at `25a59fb081` |
| `crates/trust/chio-reputation/src/lib.rs` | 1718 / 5 | chio-reputation | 2026-10-31 | no | [Draft #2145](https://github.com/bb-connor/arc/pull/2145), removal verified at `07d0edfc96` |
| `crates/security/chio-cage/src/lib.rs` | 1975 / 0 | chio-cage | 2026-10-31 | no | [Draft #2109](https://github.com/bb-connor/arc/pull/2109), removal verified at `254709af57` |
| `crates/economy/chio-settle/src/channel/tests/support.rs` | 2030 / 0 | chio-settle | 2026-10-31 | no | [Draft #2108](https://github.com/bb-connor/arc/pull/2108), removal verified at `71122123fa` |
| `crates/economy/chio-credit/src/obligation/credit_admission.rs` | 2042 / 0 | chio-credit | 2026-10-31 | no | [Draft #2128](https://github.com/bb-connor/arc/pull/2128), removal verified at `8872de608d` |
| `crates/kernel/chio-kernel/src/kernel/active_response_coordinator.rs` | 2046 / 1 | chio-kernel | 2026-10-31 | yes | [Draft #2143](https://github.com/bb-connor/arc/pull/2143), removal verified at `6e95f37703` |
| `crates/economy/chio-web3/src/settlement_proof.rs` | 2053 / 0 | chio-web3 | 2026-11-30 | no | [Draft #2130](https://github.com/bb-connor/arc/pull/2130), removal verified at `7cc146324f` |
| `crates/kernel/chio-runtime-core/tests/runtime_buyer_review.rs` | 2068 / 0 | chio-runtime-core | 2026-11-30 | no | [Draft #2125](https://github.com/bb-connor/arc/pull/2125), removal verified at `81a9891ac3` |
| `crates/kernel/chio-kernel/src/admission_operation_tests.rs` | 2090 / 0 | chio-kernel | 2026-11-30 | no | [Draft #2137](https://github.com/bb-connor/arc/pull/2137), removal verified at `de7f128bee` |
| `crates/trust/chio-finding-verifier/src/verify.rs` | 2107 / 0 | chio-finding-verifier | 2026-11-30 | no | [Draft #2129](https://github.com/bb-connor/arc/pull/2129), removal verified at `f51d9fa88a` |
| `crates/platform/chio-control-plane/src/trust_control/capital_and_liability/liability.rs` | 2131 / 0 | chio-control-plane | 2026-11-30 | no | [Draft #2131](https://github.com/bb-connor/arc/pull/2131), removal verified at `97b21ab8e5` |
| `crates/platform/chio-agent-web-interop/tests/agent_web_interop/core_tests.rs` | 2143 / 1 | chio-agent-web-interop | 2026-11-30 | no | [Draft #2107](https://github.com/bb-connor/arc/pull/2107), removal verified at `25a59fb081` |
| `crates/security/chio-keyring/src/sqlite.rs` | 2159 / 2 | chio-keyring | 2026-11-30 | yes | [Draft #2144](https://github.com/bb-connor/arc/pull/2144), removal verified at `8f0ecd70ea` |
| `crates/security/chio-quarantine/src/executor.rs` | 2168 / 1 | chio-quarantine | 2026-11-30 | no | [Draft #2133](https://github.com/bb-connor/arc/pull/2133), removal verified at `3033c48b90` |
| `crates/products/chio-cli/src/cli/dispatch/finding/unit_tests.rs` | 2175 / 0 | chio-cli | 2026-11-30 | no | [Draft #2138](https://github.com/bb-connor/arc/pull/2138), removal verified at `4d079c7ac7` |
| `crates/products/chio-cli/tests/proof_cli_contract/fixture.rs` | 2210 / 0 | chio-cli | 2026-11-30 | no | [Draft #2126](https://github.com/bb-connor/arc/pull/2126), removal verified at `d1c5c5f3c2` |
| `crates/trust/chio-finding-verifier/tests/verifier.rs` | 2219 / 0 | chio-finding-verifier | 2026-11-30 | no | [Draft #2121](https://github.com/bb-connor/arc/pull/2121), removal verified at `b4f7ca0e95` |
| `crates/products/chio-cli/tests/federated_issue.rs` | 2271 / 0 | chio-cli | 2026-11-30 | no | [Draft #2139](https://github.com/bb-connor/arc/pull/2139), removal verified at `9dbba4785d` |
| `crates/platform/chio-store-sqlite/src/serving_owner/tests.rs` | 2281 / 0 | chio-store-sqlite | 2026-11-30 | no | [Draft #2124](https://github.com/bb-connor/arc/pull/2124), removal verified at `7c4ee1ac19` |
| `crates/platform/chio-store-sqlite/src/finding_market_store.rs` | 2287 / 0 | chio-store-sqlite | 2026-11-30 | no | [Draft #2136](https://github.com/bb-connor/arc/pull/2136), removal verified at `bbfdd3d6c2` |
| `crates/platform/chio-transaction-passport/src/runtime_security/artifacts.rs` | 2322 / 0 | chio-transaction-passport | 2026-11-30 | no | [Draft #2132](https://github.com/bb-connor/arc/pull/2132), removal verified at `7177188d5a` |
| `crates/platform/chio-store-sqlite/tests/response_dispatch.rs` | 2332 / 1 | chio-store-sqlite | 2026-11-30 | no | [Draft #2118](https://github.com/bb-connor/arc/pull/2118), removal verified at `5e2bd4bdc8` |
| `crates/platform/chio-store-sqlite/src/security_admission_operation_store.rs` | 2372 / 2 | chio-store-sqlite | 2026-11-30 | no | [Draft #2134](https://github.com/bb-connor/arc/pull/2134), removal verified at `dffeac7c6d` |
| `crates/economy/chio-settle/src/evm/tests.rs` | 2380 / 0 | chio-settle | 2026-11-30 | no | [Draft #2122](https://github.com/bb-connor/arc/pull/2122), removal verified at `bb30cacb52` |
| `crates/economy/chio-market/src/tests.rs` | 2387 / 0 | chio-market | 2026-11-30 | no | [Draft #2123](https://github.com/bb-connor/arc/pull/2123), removal verified at `bfa1e5f316` |
| `crates/platform/chio-control-plane/src/trust_control/finding_handlers.rs` | 2412 / 0 | chio-control-plane | 2026-11-30 | no | [Draft #2135](https://github.com/bb-connor/arc/pull/2135), removal verified at `d4e49d131b` |
| `crates/platform/chio-control-plane/src/trust_control/cluster_and_reports.rs` | 2605 / 0 | chio-control-plane | 2026-12-31 | no | pending |
| `crates/platform/chio-transaction-passport/tests/cognition_market.rs` | 2615 / 2 | chio-transaction-passport | 2026-12-31 | no | pending |
| `crates/economy/chio-web3/src/tests.rs` | 2697 / 0 | chio-web3 | 2026-12-31 | no | pending |
| `crates/protocol/chio-mcp-adapter/src/transport/stdio.rs` | 2715 / 2 | chio-mcp-adapter | 2026-12-31 | no | pending |
| `crates/platform/chio-enterprise-export/tests/enterprise_export.rs` | 2724 / 0 | chio-enterprise-export | 2026-12-31 | no | pending |
| `crates/platform/chio-transaction-passport/tests/transaction_passport.rs` | 2789 / 0 | chio-transaction-passport | 2026-12-31 | no | pending |
| `crates/trust/chio-federation-transport-iroh/src/lanes/pheromone.rs` | 2818 / 0 | chio-federation-transport-iroh | 2026-12-31 | yes | pending |
| `crates/platform/chio-store-sqlite/tests/security_state.rs` | 2929 / 2 | chio-store-sqlite | 2026-12-31 | no | pending |
| `crates/platform/chio-store-sqlite/src/fiscal_store.rs` | 2931 / 0 | chio-store-sqlite | 2026-12-31 | no | pending |
| `crates/products/chio-mercury/tests/cli.rs` | 2993 / 0 | chio-mercury | 2026-12-31 | no | pending |
| `crates/economy/chio-open-market/tests/finding_admission.rs` | 3023 / 4 | chio-open-market | 2026-12-31 | no | pending |
| `crates/products/chio-cli/tests/proof_verify.rs` | 3094 / 0 | chio-cli | 2026-12-31 | no | pending |
| `crates/core/chio-core-types/src/capability/tests.rs` | 3147 / 0 | chio-core-types | 2026-12-31 | yes | pending |
| `crates/core/chio-core-types/src/receipt/security.rs` | 3155 / 2 | chio-core-types | 2026-12-31 | no | pending |
| `crates/platform/chio-store-sqlite/src/finding_purchase_store_tests.rs` | 3161 / 0 | chio-store-sqlite | 2026-12-31 | no | pending |
| `crates/kernel/chio-kernel/src/budget_store/in_memory.rs` | 3184 / 3 | chio-kernel | 2026-12-31 | no | pending |
| `crates/platform/chio-store-sqlite/tests/security_state_contract.rs` | 3206 / 2 | chio-store-sqlite | 2026-12-31 | no | pending |
| `crates/products/chio-cli/tests/trust_cluster.rs` | 3272 / 0 | chio-cli | 2026-12-31 | no | pending |
| `crates/platform/chio-store-sqlite/src/finding_purchase_store.rs` | 3292 / 0 | chio-store-sqlite | 2026-12-31 | no | pending |
| `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/iroh_mount.rs` | 3375 / 0 | chio-cli | 2026-12-31 | yes | pending |
| `crates/products/chio-api-protect/src/proxy/tests.rs` | 3456 / 0 | chio-api-protect | 2026-12-31 | no | pending |
| `crates/products/chio-cli/src/cli/dispatch/proof.rs` | 3484 / 0 | chio-cli | 2026-12-31 | no | pending |
| `crates/economy/chio-credit/src/lib.rs` | base / 1 | chio-credit | 2026-10-31 | yes | [Draft #2141](https://github.com/bb-connor/arc/pull/2141), removal verified at `e0673fc50e` |
| `crates/guards/chio-policy/src/evaluate.rs` | base / 4 | chio-policy | 2026-12-31 | no | pending |
| `crates/kernel/chio-kernel/src/budget_store.rs` | base / 1 | chio-kernel | 2026-10-31 | no | [Draft #2127](https://github.com/bb-connor/arc/pull/2127), removal verified at `cf3f2788e6` |
| `crates/platform/chio-store-sqlite/src/budget_store/composite/caller_resume_tests.rs` | base / 1 | chio-store-sqlite | 2026-10-31 | no | [Draft #2119](https://github.com/bb-connor/arc/pull/2119), removal verified at `00653a32f1` |
| `crates/products/chio-cli/build.rs` | base / 1 | chio-cli | 2026-10-31 | no | [Draft #2111](https://github.com/bb-connor/arc/pull/2111), removal verified at `db2d81912a` |
| `crates/products/chio-proof-room/build.rs` | base / 1 | chio-proof-room | 2026-10-31 | no | [Draft #2111](https://github.com/bb-connor/arc/pull/2111), removal verified at `db2d81912a` |
| `crates/protocol/chio-cross-protocol/src/tests.rs` | base / 1 | chio-cross-protocol | 2026-10-31 | no | [Draft #2110](https://github.com/bb-connor/arc/pull/2110), removal verified at `6d5d139707` |
| `crates/protocol/chio-mcp-edge/src/runtime/runtime_tests/authorization.rs` | base / 1 | chio-mcp-edge | 2026-10-31 | no | [Draft #2110](https://github.com/bb-connor/arc/pull/2110), removal verified at `6d5d139707` |
| `crates/security/chio-quarantine/tests/state_machine.rs` | base / 1 | chio-quarantine | 2026-10-31 | no | [Draft #2117](https://github.com/bb-connor/arc/pull/2117), removal verified at `2ab749b04f` |
| `crates/tooling/chio-conformance/tests/active_defense.rs` | base / 1 | chio-conformance | 2026-10-31 | no | [Draft #2140](https://github.com/bb-connor/arc/pull/2140), removal verified at `fc0cd36dc4` |
| `formal/rust-verification/creusot-core/src/lib.rs` | base / 1 | chio-creusot-core-contracts | 2026-10-31 | yes | [Draft #2146](https://github.com/bb-connor/arc/pull/2146), removal verified at `465bcbdd45` |

## 5. Acceptance (per PR)

- `check-rust-file-hygiene.py` passes, and the entry is dropped or ratcheted.
- The crate's full test suite passes on the lane.
- The exact-inventory lists still resolve.
- No public API change (`cargo public-api` diff empty, or the equivalent check).
- The PR body records the stack-modified check.

## 6. Must not change

Behaviour, public items, test names and the gate's limits.

## Review bar

Moves only. Each item of the cards/README review bar applies where it is relevant.
