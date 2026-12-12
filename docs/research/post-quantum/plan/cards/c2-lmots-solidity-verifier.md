# C2: the on-chain LM-OTS verifier, its tests on every pull request, and measured gas

Paths marked [V] were checked on arc `origin/main` at `2949907fc5`. Nothing was built or run.

## 1. Goal

`contracts/src/lib/ChioLmots.sol` verifies one `LMOTS_SHA256_N32_W4` signature (RFC 8554 Algorithm 4b). It is tested against vectors it did not produce: the RFC 8554 case and the `chio-lms` cases from card c1, plus a third implementation written in the test suite. A workflow runs the contract tests on every pull request into `project/pq-contracts`. The gas cost of one verification is measured and recorded as a number.

## 2. Branch

`pq/c2`, started from `project/pq-contracts`.

Needs from wave 1: nothing by type. Needs from c1: the file `crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json`.

## 3. Files and crates

No Rust crate is touched.

### 3.1 Toolchain: stay on the package's own (recommendation and reason)

`contracts/` on main is a pnpm package with `solc` 0.8.30 (solc-js), `ganache` ^7.9.2 and `ethers` ^6.16.0, and nothing else [V `contracts/package.json`]. It has no test folder; its only test is the scripted `devnet:smoke` run [V].

This card writes the tests with Node's built-in runner (`node --test`) on that toolchain and adds no dependency. Reasons:

- No new binary enters the build of contracts that hold funds. Foundry would add `forge`, `forge-std` as a vendored library and a third-party setup action, each to be pinned and reviewed.
- `contracts/scripts/compile.mjs` [V] already produces the artifacts that `crates/economy/chio-web3-bindings` and `scripts/check-web3-contract-parity.sh` pin. A second compiler pipeline could disagree with it.
- The vectors are JSON files written by Rust. JavaScript reads them directly.

Costs, stated: Ganache is no longer maintained and models hard forks only up to Shanghai, which is enough here (`compile.mjs` targets `paris` [V], and the SHA-256 precompile is priced the same on every fork). There is no built-in fuzzer; the tests loop over generated cases instead. Not ruled out for later: Foundry fuzz and invariant tests before the external audit (master plan 2b). That would be its own card.

### 3.2 `contracts/src`

| Path | Content |
|---|---|
| `contracts/src/lib/ChioLmots.sol` (new) | The library below. |
| `contracts/src/mocks/ChioLmotsReference.sol` (new) | The same algorithm in plain Solidity with no assembly: `sha256(abi.encodePacked(...))` for every hash, written to be read against RFC 8554 line by line. Test and audit aid only; never deployed with the product. |
| `contracts/src/mocks/ChioLmotsHarness.sol` (new) | Exposes both to tests: `verify(...)`, `verifyReference(...)` (views), and `verifyAndRecord(...)`, a state-changing call that stores the boolean result and emits `Verified(bool ok)` so a transaction receipt gives the gas. |

```solidity
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// LM-OTS (RFC 8554 section 4), parameter set LMOTS_SHA256_N32_W4 only.
library ChioLmots {
    uint32 internal constant LMOTS_SHA256_N32_W4 = 3;
    uint256 internal constant SIGNATURE_LENGTH = 2180;   // 4 + 32 + 67 * 32

    /// True only if `signature` is a valid LM-OTS signature of `message`
    /// under identifier `identifier`, index `q` and public key `k`.
    /// Never reverts on malformed input: wrong length or wrong typecode returns false.
    function verify(
        bytes16 identifier,
        uint32 q,
        bytes32 k,
        bytes memory message,
        bytes calldata signature
    ) internal view returns (bool);
}
```

Algorithm (the same as card c1 section 3.1; big-endian integers):

1. `signature.length != 2180` returns false. The first four bytes must equal `0x00000003`, else false.
2. `C = signature[4:36]`. `Q = sha256(identifier || u32(q) || u16(0x8181) || C || message)`.
3. Checksum: `sum` of `15 - nibble` over the 64 nibbles of `Q`; `cksm = uint16(sum << 4)`. The 67 digits are the 64 nibbles of `Q`, high nibble first, then the three high nibbles of `cksm`.
4. For `i` in `0..67`: `tmp = signature[36 + 32 * i : 68 + 32 * i]`; for `j` from `digit(i)` up to and excluding 15: `tmp = sha256(identifier || u32(q) || u16(i) || u8(j) || tmp)` (55 bytes in). Keep `tmp` as `z[i]`.
5. `Kc = sha256(identifier || u32(q) || u16(0x8080) || z[0] || ... || z[66])` (22 + 2,144 bytes in). Return `Kc == k`.

Implementation rules:

- The chain loop may use one `assembly` block that writes the 55-byte preimage into a fixed scratch buffer and calls the precompile at address `0x02` with `staticcall`. Check the call's success flag and return data size; a failed precompile call returns false from `verify`. No other assembly.
- Memory-safe assembly only (`assembly ("memory-safe")`), no writes outside memory the function allocated.
- No storage, no events, no external calls except the precompile. The library tracks nothing: one-time use is the caller's rule (c3 enforces it by settling once).
- Hash count: between 2 and 1,007 precompile calls; about 504 on average.

### 3.3 Tests and support

| Path | Content |
|---|---|
| `contracts/test/lmots.test.mjs` (new) | Section 7. |
| `contracts/test/support/devnet.mjs` (new) | `startDevnet()` returns `{ provider, wallets, stop }` from an in-process Ganache provider (`ganache.provider({ chain: { chainId: 31337 }, wallet: { deterministic: true }, logging: { quiet: true } })`) wrapped in `ethers.BrowserProvider`; `deploy(name, signer, args)` reads `contracts/artifacts/<name>.json` as `compile.mjs` writes it. No TCP port, so tests can run in parallel with a developer's devnet. |
| `contracts/test/support/vectors.mjs` (new) | Loads `../../crates/economy/chio-lms/vectors/lmots_sha256_n32_w4.json` and checks `schema === "chio.lms.lmots-vectors.v1"`. A missing file is a test failure, not a skip. |
| `contracts/test/support/lmots-reference.mjs` (new) | A third implementation, `node:crypto` only: `publicKey(identifier, q, seed)`, `sign(identifier, q, seed, message)`, `candidate(identifier, q, message, signature)`, `digits(Q)`. Written from RFC 8554, not ported from the Rust or Solidity code. Used to make fresh cases, targeted negative cases and the worst-case gas message. |
| `contracts/scripts/measure-lmots-gas.mjs` (new) | Section 3.5. |
| `contracts/reports/lmots-gas.json` (new, written by the build lane) | Section 3.5. |
| `contracts/package.json` | Add scripts: `"test": "pnpm compile && node --test test/"`, `"test:gas": "pnpm compile && node ./scripts/measure-lmots-gas.mjs"`. No dependency change, so `pnpm-lock.yaml` does not change. |
| `contracts/README.md` | Add a section "Tests" with the two commands, and one paragraph on `ChioLmots` stating: parameter set, that it verifies and tracks nothing, and that the reference contract under `mocks/` is not part of the product. |
| `contracts/artifacts/lib/ChioLmots.json`, `contracts/artifacts/mocks/ChioLmotsReference.json`, `contracts/artifacts/mocks/ChioLmotsHarness.json` | Written by `pnpm --dir contracts compile` on the build lane; this card authorises committing them. |
| `crates/economy/chio-web3-bindings/artifacts/lib/ChioLmots.json`, `.../mocks/ChioLmotsReference.json`, `.../mocks/ChioLmotsHarness.json` | Byte-identical copies. `scripts/check-web3-contract-parity.sh` line 25 runs `diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts` [V], so the two trees must match. Copy with `rsync -a --delete contracts/artifacts/ crates/economy/chio-web3-bindings/artifacts/`. |

### 3.4 Workflow

`.github/workflows/pq-contracts.yml` (new). No `environment`, no `actions: write`, no use of the secrets context (the three things `scripts/check-security-ci-contract.py` rejects in a workflow file, per card w0 section 3.4).

```yaml
# pq-contracts.yml - builds the Solidity package and runs its tests.
# Nothing else builds contracts/ on a pull request into a project branch.

name: pq-contracts

on:
  pull_request:
    branches:
      - 'project/pq-contracts'
      - 'project/pq-cutover'
      - 'main'
    paths:
      - 'contracts/**'
      - 'crates/economy/chio-lms/vectors/**'
      - 'crates/economy/chio-web3-bindings/artifacts/**'
      - '.github/workflows/pq-contracts.yml'
  push:
    branches:
      - 'project/pq-contracts'

permissions:
  contents: read

concurrency:
  group: pq-contracts-${{ github.ref }}
  cancel-in-progress: true

jobs:
  contract-tests:
    name: contract tests
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: "22"
      - name: Enable pnpm
        run: corepack enable
      - name: Install
        run: pnpm --dir contracts install --frozen-lockfile
      - name: Compile and test
        run: pnpm --dir contracts test
      - name: Artifacts match the committed copies
        run: |
          git diff --exit-code -- contracts/artifacts
          diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts
      - name: Gas
        run: pnpm --dir contracts test:gas
      - name: Gas report matches the committed copy
        run: git diff --exit-code -- contracts/reports/lmots-gas.json
```

The two action pins are the ones main already uses [V `.github/workflows/chio-chaos-nightly.yml`, `.github/workflows/ci.yml:169`]. `main` is in the branch list so the job keeps running after the cutover merge; it is not removed in wave 9.

`.github/workflows/README.md`: add one row or paragraph for `pq-contracts.yml` in the style of the file.

### 3.5 Gas: measured, recorded, bounded

`measure-lmots-gas.mjs` deploys `ChioLmotsHarness`, then sends `verifyAndRecord` transactions and reads `gasUsed` from each receipt:

- 256 cases made by `lmots-reference.mjs` from a fixed seed, 32-byte messages, `q = 0`;
- the committed vector cases;
- one worst-case search: among 100,000 candidate messages for one key, the message whose digits need the most chain hashes.

For each transaction it computes `execution = gasUsed - 21000 - calldataGas` (16 per non-zero byte, 4 per zero byte) and writes `contracts/reports/lmots-gas.json`:

```json
{
  "schema": "chio.lms.lmots-gas.v1",
  "compiler": "0.8.30", "optimizer_runs": 200, "evm_version": "paris",
  "cases": 256,
  "gas_used": { "min": 0, "mean": 0, "max": 0 },
  "execution_gas": { "min": 0, "mean": 0, "max": 0 },
  "calldata_gas": { "min": 0, "mean": 0, "max": 0 },
  "per_chain_hash_gas": 0,
  "worst_case_bound_gas_used": 0,
  "reference_contract_gas_used_mean": 0
}
```

`per_chain_hash_gas` is the slope of a least-squares fit of `execution` against the number of chain hashes of each case. `worst_case_bound_gas_used` is the fit evaluated at 1,005 chain hashes, plus 21,000 and the maximum calldata gas.

The script prints one line, `lmots-gas: mean=<n> max=<n> bound=<n> per_hash=<n>`, and exits 1 if `gas_used.max > 400000` or `worst_case_bound_gas_used > 600000`. The plan's estimate (assumption 27) is 150,000 to 350,000 for a typical verification. The author cannot measure on the Mac, so the zeros above are placeholders: the build lane runs the script, commits the file, and writes the measured `gas_used.mean`, `gas_used.max` and `worst_case_bound_gas_used` into this card's section 8 table and into row 27 of `ASSUMPTIONS.md`. The escrow design in c3 uses `worst_case_bound_gas_used` as the release cost.

## 4. Plan corrections that apply

- Master plan section 3, "On chain": `LMOTS_SHA256_N32_W4`, contracts only.
- Owner decision 2: a single LM-OTS key. No Merkle verifier, no leaf counter in Solidity.
- Section 5.5: on-chain messages are Keccak digests; the library signs whatever bytes it is given, and c3 passes the 32-byte digest.
- Section 2b and owner decision 5: this library is in the external audit scope and must be audited before any escrow is funded.
- ASSUMPTIONS row 27 ("LMS verification costs 150k to 350k gas; `ChioLms.sol` is about 80 lines") is `pending`. This card settles it with a measured number. The name is `ChioLmots.sol`, since no LMS tree is verified.
- Card w0: the frontier workflow runs cargo commands only, so this card supplies the contracts job.

## 5. Dependencies and overlaps

- Must merge first: c1 (the vector file).
- c3 imports `ChioLmots.sol` and reuses `contracts/test/support/*`.
- `contracts/package.json`, `contracts/README.md`, both artifact trees: also edited by c3. c2 merges first; c3 rebases.
- `.github/workflows/README.md` is shared with w0 and other workflow cards; one added row.
- On main, `ci.yml` runs `scripts/check-web3-contract-parity.sh` (line 228 [V]) and so compiles the contracts on pull requests into main. `ci.yml` does not run on project branches (card w0), which is why this workflow is needed there.

## 6. Must not change

- `contracts/src/ChioEscrow.sol`, `ChioBondVault.sol`, the registries, the price resolver and every interface: c3 and later cards.
- `contracts/scripts/compile.mjs` and its compiler settings (`optimizer runs 200`, `evmVersion paris`). The artifacts of the five existing contracts must come out byte-identical; `git diff --exit-code -- contracts/artifacts` on the existing files proves it.
- `contracts/scripts/qualify-devnet.mjs`, `devnet:smoke` and the other scripts.
- `pnpm-lock.yaml`: no dependency is added.
- The library accepts no other LM-OTS parameter set and has no owner, no upgrade path and no storage.

## 7. Tests

Add, all in `contracts/test/lmots.test.mjs` (`node:test`; each name is a `test(...)` title). Every positive and negative assertion is made against both `verify` and `verifyReference`.

Positive, from outside implementations:
- `rfc 8554 test case 2 sig[0] verifies` (the case with `source: "rfc8554"`; 56-byte message, `q = 3`)
- `every chio-lms vector verifies`
- `256 signatures from the javascript reference verify`
- `library and reference contract agree on 256 valid and 256 corrupted signatures`

Negative:
- `wrong message is rejected` (one bit flipped in the message; and a different message of another length)
- `one flipped bit in the typecode is rejected`
- `one flipped bit in the randomizer C is rejected`
- `one flipped bit in each of the 67 chain elements is rejected` (67 cases, a different bit position in each)
- `wrong typecodes are rejected` (0, 1, 2, 4, `0xffffffff`; the rest of the signature valid)
- `wrong lengths are rejected without reverting` (0, 4, 2179, 2181 and 4360 bytes)
- `wrong identifier is rejected`, `wrong q is rejected`, `wrong public key is rejected`
- `a signature under another key is rejected`
- `a valid signature for one message is rejected for a second message under the same key` (the library tracks no index; this pins that it does not need to: the second message has other digits)
- `swapping two chain elements is rejected`
- `all-zero and all-0xff signatures are rejected`

Properties:
- `the javascript reference recovers the same candidate key as the rfc case folded to the published root` (guards the third implementation itself against the RFC vector)
- `verify never reverts on 512 random byte strings of random length`
- `digit extraction matches hand-computed cases` (through a harness view `digitsOf(bytes32 Q)` on `ChioLmotsReference`: all-zero `Q` gives 64 zeros then digits `3, 12, 0`; all-`0xff` `Q` gives 64 fifteens then `0, 0, 0`)

Reused index: the library holds no state, so there is no index to reuse here. The contract-level rule (a second release under a used key is refused) is tested in c3 as `second release with a second valid signature is rejected`.

Delete: none.

## 8. Acceptance evidence

Run by the build lane on `pq/c2` (Node 22, pnpm through corepack).

| Command | Must print |
|---|---|
| `pnpm --dir contracts install --frozen-lockfile` | Exit 0, lockfile unchanged. |
| `pnpm --dir contracts compile` | `Compiled <n> Solidity sources.` with no `error` line; no compiler warning for the three new files. |
| `git diff --stat -- contracts/artifacts ':!contracts/artifacts/lib/ChioLmots.json' ':!contracts/artifacts/mocks/ChioLmotsReference.json' ':!contracts/artifacts/mocks/ChioLmotsHarness.json'` | Nothing. |
| `pnpm --dir contracts test` | `# fail 0`, and `# pass` at least 20. |
| `diff -qr contracts/artifacts crates/economy/chio-web3-bindings/artifacts` | Nothing. |
| `pnpm --dir contracts test:gas` | One `lmots-gas:` line; exit 0. |
| `jq -e '.gas_used.max <= 400000 and .worst_case_bound_gas_used <= 600000 and .gas_used.mean > 0' contracts/reports/lmots-gas.json` | `true`. |
| `git grep -nE 'ecrecover|delegatecall|selfdestruct|sstore|tx\.origin' HEAD -- contracts/src/lib/ChioLmots.sol` | Nothing. |
| `git grep -c 'assembly' HEAD -- contracts/src/lib/ChioLmots.sol` | At most 1. |
| `git grep -n 'assembly' HEAD -- contracts/src/mocks/ChioLmotsReference.sol` | Nothing. |
| `python3 scripts/check-security-ci-contract.py` | Exit 0 with the new workflow file present (run it even though the lockfile pin inside it is stale on this branch; a failure that names `pq-contracts.yml` is this card's to fix, any other is not). |

Measured gas for one verification (filled in by the build lane from `contracts/reports/lmots-gas.json`):

| Quantity | Measured |
|---|---|
| `gas_used.mean` (whole transaction through the harness) | to be recorded |
| `gas_used.max` over the 256 cases | to be recorded |
| `worst_case_bound_gas_used` | to be recorded |
| `per_chain_hash_gas` | to be recorded |

The card is not done while this table says "to be recorded".

On GitHub: a pull request from `pq/c2` into `project/pq-contracts` shows the check `pq-contracts / contract tests` and it is green.

## 9. Unverified

- Nothing was compiled or run. The gas figures are unmeasured; 3.5 gives thresholds, not results.
- That Ganache 7.9 accepts `chain.chainId`, `wallet.deterministic` and `logging.quiet` in `ganache.provider(...)` and works under `ethers.BrowserProvider`. `qualify-devnet.mjs` on main starts Ganache as a server on port 8545 [V lines 26-28]; the in-process form was not checked.
- That `node --test test/` discovers `*.test.mjs` files under Node 22 the way this card assumes.
- That `solc` 0.8.30 accepts `assembly ("memory-safe")` under `pragma ^0.8.20` (the syntax exists from 0.8.13).
- Whether `scripts/check-security-ci-contract.py` has rules beyond the three named in card w0 that a new workflow must meet, and whether a gate requires every workflow to appear in `.github/workflows/README.md`.
- The RFC vector depends on card c1's reading of RFC 8554 Appendix F (see c1 section 9).
- Whether artifact files for new `lib/` and `mocks/` contracts are expected in the bindings copy. The `diff -qr` on main implies yes.
- The 400,000 and 600,000 thresholds are **placeholders** from assumption 27 (steward ruling 2026-12-12). Real budgets are set from the build lane's measured numbers, and the card is not done until the measured numbers are written into section 8.
