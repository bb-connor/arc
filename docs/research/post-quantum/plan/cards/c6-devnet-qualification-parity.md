# C6: devnet qualification, deployment files and contract parity for the new contract set

Paths marked [V] were checked on arc `origin/main` at `2949907fc5`. Nothing was built or run. **[U]** marks what was not read.

Size L. Owner WS6. Commissioned by the steward on 2026-12-12: wave 9 cannot merge without it, because `ci.yml` runs `scripts/check-web3-contract-parity.sh` on every pull request into `main` (`.github/workflows/ci.yml:228` [V]).

## 1. Goal

Everything under `contracts/` that deploys, exercises or describes the contracts matches the contract set after c2, c3 and c7: `ChioEscrow`, `ChioBondVault`, `ChioAnchorRegistry`, `ChioPriceResolver`, with the `ChioLmots` library. The devnet qualification runs green and writes a deployment manifest and a qualification report with measured gas. The contract package file carries the new bytecode hashes, the deployment policy carries budgets set from the measured gas, and the contract side of the parity check passes on `project/pq-contracts` on every pull request.

The Rust side of the parity script (three `cargo test` lines) cannot pass on the contracts branch. It passes on the cutover after waves 3 and 4. Section 5 says what stays red and why.

## 2. Branch

`pq/c6`, from `project/pq-contracts`, after c7.

## 3. Files and crates

### 3.1 `contracts/scripts/qualify-devnet.mjs` (rewrite; 4,058 lines on main [V])

On main one `main()` of about 3,400 lines deploys the contracts and walks every positive and negative path of the old ABI: Merkle proofs, EIP-712 release signatures, operator and entity binding signatures, delegates, partial release, repeated impairment [V constants at `:29-81`, helpers at `:399-510`]. The negative cases now live in `contracts/test/*.test.mjs` (c2, c3, c7), where they run on every pull request. The qualification script keeps what only it does: deploy the production contracts the way a deployment does, prove the deployed code is the packaged code, walk one happy path end to end, and write the two evidence files.

The rewritten script, in this order:

1. Read and shape-check the four production artifacts and `lib/ChioLmots.json` (`validateArtifactShape`, `hashArtifactBytecode`, kept from `:114-217` [V]).
2. Start Ganache on port 8545 with the account set at `:84` [V]; deploy a mock token, a mock feed, then `ChioAnchorRegistry()`, `ChioPriceResolver(admin, sequencerFeed)`, `ChioEscrow(admin)`, `ChioBondVault(admin)`.
3. For each production contract, `assertDeployedRuntimeCodehash` against `docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json` (kept from `:219-325` [V]).
4. Happy path, each step asserting state and recording `estimateGas`:
   - anchor registry `anchor` first write, then a repeat that returns the first time;
   - resolver `registerFeed`, `getPrice`;
   - escrow: allow the token, `createEscrow`, `release` for part of the deposit with an LM-OTS signature made by `contracts/test/support/lmots-reference.mjs` (c2) over the digest from `contracts/test/support/release.mjs` (c3), `claim` by the beneficiary, `refund` of the remainder; a second escrow refunded after its deadline;
   - bond: `lockBond`, `settleBond` with two beneficiaries, one `claim` for each, `withdraw` of the remainder; a second bond withdrawn after expiry;
   - pause on escrow and on bond: `createEscrow` and `lockBond` revert, and a release and a settlement created before the pause still succeed.
5. Four refusal checks that guard the deployment itself, not the logic: each production contract that takes an admin, deployed with a zero admin, reverts; `release` with a signature under another key reverts `InvalidSignature`; a second `release` reverts; `anchor` with a zero root reverts.
6. Write `contracts/deployments/local-devnet.json` and `contracts/reports/local-devnet-qualification.json`.

The release key in step 4 is derived in the script from a fixed 32-byte seed and identifier printed in the report as test values. The script imports nothing from `crates/`.

Report shape (`report_id` stays `chio.web3-contract-qualification.local-devnet.v1` [V `:4027`]):

- `deployed_runtime_codehashes`: keys `anchor_registry`, `escrow`, `bond_vault`, `price_resolver`, each with `immutable_normalized_runtime_codehash` and `package_runtime_codehash`, as the parity check reads them today [V].
- `gas_estimates`: keys `anchor_first`, `anchor_repeat`, `register_feed`, `price_read`, `create_escrow`, `escrow_release`, `escrow_claim`, `escrow_refund`, `lock_bond`, `bond_settle_2`, `bond_claim`, `bond_withdraw`.
- `lmots`: `{ "typecode": 3, "signature_bytes": 2180, "verify_gas": <from contracts/reports/lmots-gas.json> }`.

Manifest shape (`manifest_id` stays `chio.web3-deployment.local-devnet.v1` [V `:4002`]): contract addresses under the four kinds above; no `root_registry`, `identity_registry`, operator account, delegate or settlement key members.

Target size: under 900 lines. If the author finds a main-branch check that is not covered by a test file from c2, c3 or c7 and still applies to the new contracts, it moves into the matching test file, not back into this script; list each such move in the PR.

### 3.2 Other scripts under `contracts/scripts`

| Path | Change |
|---|---|
| `check-package-parity.mjs` (new) | The Node block that is inline in `scripts/check-web3-contract-parity.sh` on main [V], as a file, with the new maps (3.4). Exit 1 with the same message forms. It takes no arguments. |
| `start-runtime-devnet.mjs` (252 lines, 17 lines naming the old registries or paths [V by count]) | Deploy the four contracts with the new constructors; write `runtime-devnet*.json` in the manifest shape of 3.1. Remove operator registration by binding signature and delegate registration. |
| `smoke-base-sepolia.mjs` (627 lines, 19 such lines [V by count]) | Same contract set and the same happy path as 3.1 step 4, against the configured RPC. |
| `promote-deployment.mjs` (1,590 lines, 21 such lines [V by count]) | Contract kind lists, constructor arguments and codehash checks for the four kinds. **Not changed here:** the non-testnet unlock check at `:344-360` [V], which requires a security-owner ECDSA signature verified with `ethers.verifyMessage`. See section 9, item 1. |
| `qualify-promotion.mjs`, `prepare-reviewed-manifest.mjs`, `qualify-review-prep.mjs`, `deploy-base-sepolia-dependencies.mjs`, `refresh-base-sepolia-mock-feeds.mjs` | No line names an old contract or path [V by grep for the registry names, `merkle` and `dualSign`]. They read manifests and reports; update only if a member name they read changed [U]. |
| `compile.mjs` | Add one step at the start, as an exported function `clearArtifacts(dir)`: delete `contracts/artifacts` before writing, so a removed source can never leave a stale artifact (on main it never deletes [V]). c2, c3 and c7 each had to delete stale files by hand. |
| `contracts/package.json` | `"devnet:smoke"` unchanged. Add `"parity": "node ./scripts/check-package-parity.mjs"`. |

### 3.3 Generated and hand-edited data

| Path | Change |
|---|---|
| `contracts/deployments/local-devnet.json`, `contracts/reports/local-devnet-qualification.json` | Written by `pnpm --dir contracts devnet:smoke` on the build lane and committed. |
| `crates/economy/chio-web3-bindings/deployments/local-devnet.json`, `crates/economy/chio-web3-bindings/reports/local-devnet-qualification.json` | Byte copies of the two files above (the parity script diffs them [V]). |
| `contracts/deployments/local-devnet.reviewed.json` | Regenerated with `pnpm --dir contracts prepare:reviewed` [U its inputs]. |
| `contracts/deployments/runtime-devnet.json`, `runtime-devnet-main.json`, `-debug.json`, `-drift.json`, `-e2e.json`, `-smoke.json` | Rewritten by `start-runtime-devnet.mjs` on the build lane if they are its outputs; if they are hand-kept fixtures, edited to the new shape. Which it is was not read [U]. |
| `contracts/deployments/base-sepolia.template.json`, `base-mainnet.template.json`, `arbitrum-one.template.json` | Hand edit: the four contract kinds, no operator or delegate members. |
| `contracts/release/CHIO_WEB3_CONTRACT_RELEASE.json` | `source_roots` lists the new sources [V it lists `ChioIdentityRegistry.sol` today]; `version` and `release_id` move to `0.2.0`; the evidence lists drop `CHIO_WEB3_CONTRACT_SECURITY_REVIEW.md`. |
| `contracts/reports/CHIO_WEB3_CONTRACT_GAS_AND_STORAGE.md` | Rewritten from `lmots-gas.json`, `release-gas.json` and the qualification report: one table of measured gas, one of storage slots per escrow and per bond. |
| `contracts/reports/CHIO_WEB3_CONTRACT_SECURITY_REVIEW.md` | Deleted. It reviews contracts that no longer exist. The replacement is the external audit of master plan 2b; until it exists there is no review file, and the release file and the policy file do not cite one. |
| `contracts/README.md` | The contract list, the two grounds on which funds move, the test and gas commands. |

### 3.4 Standards files and the parity script

| Path | Change |
|---|---|
| `docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json` (77 lines [V]) | `version` `0.2.0`, `chio_contract_version` `3.0`. `contracts`: `chio.anchor-registry` (`anchor_registry`, `IChioAnchorRegistry`, immutable true), `chio.escrow`, `chio.bond-vault`, `chio.price-resolver`. `chio.identity-registry` is removed with nothing in its place (c7). Each `creation_bytecode_hash` and `deployed_runtime_codehash` is copied by the build lane from the compiled artifact. `bindings[0].contract_ids` lists the four ids. `schema` stays `chio.web3-contract-package.v1`. |
| `docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json` (230 lines [V]) | `gasBudgets` becomes exactly: `anchor`, `registerFeed`, `getPrice`, `createEscrow`, `escrowRelease`, `escrowClaim`, `escrowRefund`, `lockBond`, `bondSettle`, `bondClaim`, `bondWithdraw`. Removed: `registerOperator`, `registerDelegate`, `publishRoot`, `merklePartialRelease`, `dualSignRelease`, `releaseBond` [V they exist]. Each budget is set by the rule below from the measured numbers. The evidence lists drop the security review file. `generatedAt` is the day of the run. The `nonTestnetGuard.unlockRequirement` sentence is left as it is (section 9, item 1). |
| `scripts/check-web3-contract-parity.sh` | (a) the `jq -e` artifact list names the four production artifacts and `lib/ChioLmots.json`; (b) the inline `node --input-type=module` heredoc is replaced by `node contracts/scripts/check-package-parity.mjs`; (c) nothing else: the three `cargo test` lines, `check-chio-schema-registry.sh`, the three `diff` lines and the final `jq empty` stay [V]. |
| `.github/workflows/pq-contracts.yml` (from c2) | Two steps after the tests: `pnpm --dir contracts devnet:smoke`, then `pnpm --dir contracts parity`, then `git diff --exit-code -- contracts/deployments/local-devnet.json contracts/reports/local-devnet-qualification.json` and the two `diff` commands between `contracts/` and the bindings copies. |

`check-package-parity.mjs` maps:

```js
const artifactByKind = {
  anchor_registry: "contracts/artifacts/ChioAnchorRegistry.json",
  escrow: "contracts/artifacts/ChioEscrow.json",
  bond_vault: "contracts/artifacts/ChioBondVault.json",
  price_resolver: "contracts/artifacts/ChioPriceResolver.json",
};
const gasChecks = {
  anchor_first: "anchor",
  register_feed: "registerFeed",
  price_read: "getPrice",
  create_escrow: "createEscrow",
  escrow_release: "escrowRelease",
  escrow_claim: "escrowClaim",
  escrow_refund: "escrowRefund",
  lock_bond: "lockBond",
  bond_settle_2: "bondSettle",
  bond_claim: "bondClaim",
  bond_withdraw: "bondWithdraw",
};
```

It adds two checks main does not have: every key of `policy.gasBudgets` is used by exactly one entry of `gasChecks` (an unused budget is an error), and `qualification.lmots.verify_gas` equals `gas_used.max` in `contracts/reports/lmots-gas.json`.

**Budget rule.** For each key: budget = measured estimate from the qualification report, times 1.25, rounded up to the next 5,000. `escrowRelease` and `bondSettle` must also be at or below the thresholds in c3's gas script once those are final; if the rule gives a higher number, stop and report. The steward confirms the eleven numbers before the card is done. Until the lane has run, the file on the branch carries no invented numbers: the author leaves the old values for surviving keys and adds the new keys only in the commit that follows the lane run.

### 3.5 The bindings crate

| Path | Change |
|---|---|
| `crates/economy/chio-web3-bindings/tests/parity.rs` | The two registry assertions at `:145-160` [V the start] become one assertion for `IChioAnchorRegistry`; the import at `:17` [V] follows. The test is compiled only by `cargo test`, which runs on the cutover (section 5). |
| `crates/economy/chio-web3-bindings/src/lib.rs` | If its tests parse the embedded deployment manifest and report by member name [U `:186-200`], update the names. |

**Frontier file.** The row `chio-web3-bindings` (`wave = "c3"`, `cargo check -p chio-web3-bindings`) stays as it is; this card adds no row. It deletes the comment line `# c3: the devnet scripts ... are stale from c3 until c6` above that row, because from this card on `pq-contracts.yml` runs `devnet:smoke` and `parity` and they must pass. The `c3` line about `chio-settle`, `chio-web3` and `chio-anchor` and the `c7` line about `chio-anchor` stay until their waves.

## 4. Plan corrections that apply

- Master plan section 6, row C: the contracts branch merges into the cutover before wave 8.
- Master plan 5.5 and owner decision 2: one settlement per escrow, LM-OTS; the gas of one verification is a measured number (assumption 27).
- Card w9: `ci.yml` starts running on the merged tree at wave 9, and with it the parity script. This card is what makes the contract half of that script pass.
- Steward ruling 2026-12-12: gas thresholds in c2 and c3 are placeholders until measured; this card is where the measured numbers become budgets.

## 5. Dependencies and overlaps

- Must merge first: c2, c3, c7. c4 is independent.
- Shared files: `.github/workflows/pq-contracts.yml` and `contracts/package.json` (c2 creates the first and edits the second; c3 edits both), `scripts/check-web3-contract-parity.sh` (this card only; card w9 names it as a wave 9 gate).

**What is red on `project/pq-contracts` between c3 and c6, and why that is acceptable.**

| Red from | Item | Why acceptable |
|---|---|---|
| c3 | `contracts/scripts/qualify-devnet.mjs` and `pnpm --dir contracts devnet:smoke` | It drives the deleted ABI. Nothing on a project branch runs it: `ci.yml` does not run there and `release-qualification.yml` is `workflow_dispatch` only [V]. The same paths are tested by `contracts/test/*.test.mjs` on every pull request from c2 onward. |
| c3 | `start-runtime-devnet.mjs`, `smoke-base-sepolia.mjs`, `promote-deployment.mjs` | Operator tooling, run by hand. No deployment is authorised from a project branch, and the non-testnet guard forbids any deployment before external assurance [V the policy file]. |
| c3 | The contract package hashes and the policy gas keys | Checked only by the parity script. |
| c3 | The committed deployment manifest and qualification report, and their copies in the bindings crate | Stale data embedded with `include_str!`; `cargo check` still passes. |
| c7 | The same items, plus the two registries in every file above | Same reasons. |

The contract tests, the gas scripts and `cargo check -p chio-web3-bindings` are green throughout; that is the gate on the contracts branch until this card adds the smoke run and the parity step.

**What is still red after c6, until the cutover waves.**

- `scripts/check-web3-contract-parity.sh` as a whole: its three `cargo test` lines (`chio-web3`, `chio-settle web3`, `chio-web3-bindings`) need wave 3 and wave 4. On the contracts branch the workflow runs the contract half (`pnpm parity` and the diffs). The full script first runs green on the cutover after the wave that holds `chio-settle`, and is a wave 9 gate.
- `scripts/qualify-web3-runtime.sh` (release qualification): it runs `chio-settle --test runtime_devnet`, `chio-anchor` and CLI web3 evidence tests [V `:56-110`]. Owned by the c5 paragraph (wave 3) and the wave 4 `chio-anchor` paragraph in c7.
- `docs/standards/CHIO_WEB3_CHAIN_CONFIGURATION.json` (8 lines naming old contracts or key hashes) and `CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` (6 such lines) [V by count, not read]: they are parsed by `chio-web3` tests and follow that crate's types, so they change with the wave that holds `chio-web3`. `CHIO_WEB3_QUALIFICATION_MATRIX.json` has no such line [V by count].

## 6. Must not change

- Every `.sol` file, every file under `contracts/test`, `ChioLmots` vectors and the gas scripts' thresholds (c2, c3, c7). The production artifacts must come out byte-identical to the branch state before this card.
- The three `cargo test` lines and the schema-registry line of the parity script.
- The non-testnet guard: no script may deploy outside the three allowed environments, and no check in `promote-deployment.mjs` is loosened.
- `report_id`, `manifest_id`, `policyId`, `schema` and `package_id` values.
- No budget is raised to make a check pass. A measured number above a c2 or c3 threshold is a finding for the steward.

## 7. Tests

Added:

- `contracts/test/package-parity.test.mjs`: runs `check-package-parity.mjs` logic against a temporary copy of the three input files and asserts it fails on each of: a wrong `creation_bytecode_hash`, a wrong `deployed_runtime_codehash`, an unknown contract kind, a missing gas estimate, an estimate above its budget, a budget key no check uses, and an `lmots.verify_gas` that differs from the gas report. To allow this, the script exports `checkParity({ packagePath, policyPath, qualificationPath, lmotsGasPath, artifactRoot })` and calls it with the repository paths when run directly.
- `contracts/test/compile-clean.test.mjs`: `compile.mjs` exports `clearArtifacts(dir)` and calls it on `contracts/artifacts` before writing. The test writes a stray file into a temporary directory, calls `clearArtifacts` on it, and asserts the directory is empty; it also asserts `clearArtifacts` refuses a path that does not end in `artifacts`.

The qualification script is itself the end-to-end test; its steps are listed in 3.1.

Deleted: none under `contracts/test`. The checks removed from `qualify-devnet.mjs` are not test files and are not guarded by `scripts/check-regression-tests.sh` [U]; if that script names `qualify-devnet.mjs`, cite #2054 on the line.

## 8. Acceptance evidence

Run by the build lane on `pq/c6` (Node 22, pnpm through corepack).

| Command | Must print |
|---|---|
| `pnpm --dir contracts install --frozen-lockfile` | Exit 0, lockfile unchanged. |
| `pnpm --dir contracts test` | `# fail 0`. |
| `pnpm --dir contracts test:gas` | The gas lines from c2 and c3; exit 0. |
| `pnpm --dir contracts devnet:smoke` | Exit 0; both output files written. |
| `pnpm --dir contracts devnet:smoke` a second time, then `git diff --exit-code -- contracts/deployments/local-devnet.json contracts/reports/local-devnet-qualification.json` | Nothing: the run is deterministic. |
| `pnpm --dir contracts parity` | Exit 0. |
| `diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts` | Nothing. |
| `diff -u contracts/deployments/local-devnet.json crates/economy/chio-web3-bindings/deployments/local-devnet.json` and the same for the report | Nothing. |
| `git grep -nE 'RootRegistry\|IdentityRegistry\|root_registry\|identity_registry\|registerDelegate\|publishRoot\|merklePartialRelease\|dualSignRelease\|signTypedData\|WithProof\|releaseWithSignature\|impairBond' HEAD -- contracts/scripts contracts/deployments contracts/reports contracts/release contracts/README.md docs/standards/CHIO_WEB3_CONTRACT_PACKAGE.json docs/standards/CHIO_WEB3_DEPLOYMENT_POLICY.json scripts/check-web3-contract-parity.sh` | Nothing. |
| `wc -l contracts/scripts/qualify-devnet.mjs` | Under 900. |
| `git diff --stat origin/project/pq-contracts -- contracts/src contracts/artifacts` | Nothing. |
| `cargo check -p chio-web3-bindings` | No errors. |
| `python3 scripts/check-pq-cutover-frontier.py run` | `failed=0`. |

Measured numbers, written into this section by the build lane before the card is done: the twelve `gas_estimates`, `lmots.verify_gas`, and the eleven budgets the rule gives.

## 9. Unverified

- Nothing was compiled or run.
- `qualify-devnet.mjs` was read as an outline (constants, helper names, the output block), not line by line. The claim that every negative case it holds is covered by the c2, c3 and c7 tests is by design of those cards, not by a line-by-line comparison; 3.1 tells the author what to do with a case that is not.
- `start-runtime-devnet.mjs`, `smoke-base-sepolia.mjs` and `promote-deployment.mjs` were read by grep counts only. Whether the six `runtime-devnet*.json` files are outputs or fixtures was not read.
- Whether the deterministic rerun holds: Ganache block timestamps enter the report on main if `publishedAt`-style values are recorded. The script must record no wall-clock value; if Ganache cannot be pinned to a fixed start time, stop and report.
- `crates/economy/chio-web3-bindings/tests/parity.rs` past line 160 and `src/lib.rs:186-200` were not read.
- Whether `ci.yml`'s other jobs read any file this card rewrites (for example a docs or schema check over `docs/standards`).
- Open for the steward:
  1. **The security-owner unlock: ruled, not in this card (CR-8).** `contracts/scripts/promote-deployment.mjs:343-362` [V] still verifies a 65-byte ECDSA signature with `ethers.verifyMessage` after this card. It is replaced by an ML-DSA-87 approval (`chio.web3.deployment-promotion-approval.v1` under `GovernanceAuthority`) in a wave 6 card; the item is in `cutover-wave-items.md`. Until that card merges, no non-testnet deployment is authorised, whatever the script accepts.
  2. **Deleting the old security review file**: approved 2026-12-12.
  3. **The budget rule** (measured times 1.25, rounded up to the next 5,000): approved 2026-12-12; the steward confirms the numbers when the lane has measured them.
  4. **`compile.mjs` clears the artifacts directory first.** It changes a shared script, but it removes the hand deletions that c2, c3 and c7 each needed.
