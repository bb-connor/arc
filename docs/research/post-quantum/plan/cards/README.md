# Task cards

One card per unit of work a single author can finish on one branch. `MASTER-PLAN.md` in the parent folder governs; a card never overrides it. If a card and the plan disagree, stop and ask the plan steward.

Authors write complete code, tests and docs in one pass with no local build loop. The build lane runs the acceptance commands in batches and returns failures.

## House rules for every card

- No backward compatibility: no dual readers, no feature flags that keep an old path, no deprecated aliases, no migration code for old data.
- Fail closed: an unknown key, schema, label or encoding is an error, never a fallback.
- No em dashes in code, comments or docs.
- No tree-wide scans. Search inside one named folder, or use `git grep <pattern> origin/main -- <path>`.
- No cargo builds on the Mac.
- Deleting or renaming a guarded regression test needs `#2054` cited on the same line that names the file, per `scripts/check-regression-tests.sh`.
- Only the wave-8 worker regenerates baselines, manifests and hashes, unless the card says otherwise.
- arc is public. Nothing sensitive goes in a commit, issue or PR.

## Card format

Every card has these sections, in this order.

1. **Goal.** Two or three sentences. What is true on the branch when the card is done.
2. **Branch.** `pq/<item>`, and the branch it starts from.
3. **Files and crates.** Exact paths, re-checked on arc `origin/main`. For each: what changes. Grouped by crate.
4. **Plan corrections that apply.** The rows of master plan section 12 and the rulings of section 5 that bear on this card.
5. **Dependencies and overlaps.** Cards that must merge first; files shared with another card and which card owns each.
6. **Must not change.** Behaviour, files and formats that stay as they are.
7. **Tests.** Tests to add, with file and name. Tests to delete, each with `#2054`.
8. **Acceptance evidence.** The exact commands the build lane runs, and what each must print.
9. **Unverified.** Any path or fact in the card that was not checked on `origin/main`.

## Rule for every card: the lockfile pins

Main pins the sha256 of `Cargo.lock` in `scripts/check-security-ci-contract.py` (line 104), in `deploy/docker/Dockerfile.security-evidence-runner` (line 88) and in `docs/formal/COVERAGE.md`, which `cargo xtask gen proof-coverage` writes and which also hashes the list of workspace `.rs` files. Any branch that changes `Cargo.lock`, or adds or removes a workspace `.rs` file, re-pins all three on the build lane, runs `cargo xtask gen proof-coverage` last, and must pass `python3 scripts/check-security-ci-contract.py`. This applies whether or not the card names the files. Lock-changing PRs merge one at a time; the next one rebases and re-pins. Agreed order on 2026-12-11: a8d, a8c, a8e, a6, a1a, a2. Cards that do not change the lock (a3, a4, a8a-4) merge when green.

## Index

| Card | Item | Status |
|---|---|---|
| `a1a-delete-floors-features.md` | A1: floors, backends, features | Released; `pq/a1a` in progress |
| `a1b-delete-alt-key-types.md` | A1: alternative key data forms | Cancelled; scope moved to W1a |
| `a2-route-signers.md` | A2 (36 files) | Released; starts when `pq/a1a` compiles |
| `a3-encodings-schema-ref.md` | A3 | PR #2060 review-clean |
| `a4-regen-signed.md` | A4 | PR #2058 review-clean |
| `a4b-unowned-fixture-sets.md` | A4 follow-on | Held until A4 merges |
| `a5-gates-report-only.md` | A5 | PR #2063 review-clean at be941b53c7, pending the contract self-test |
| `a6-suite-crates-crosscheck.md` | A6 | Draft PR #2067; nine card corrections recorded in the card |
| `a7a-chio-tls.md` | A7 TLS crate | PR #2065; code read, waiting for the lane build and lock commit |
| `a7b-chio-pki.md` | A7 PKI crate | Final; held until a7a merges |
| `a7c`, `a7d`, `a7e`, `a7f`, `a7h` | A7 joint merge on `pq/a7-joint` | Final per author; not yet reviewed by the steward |
| `a7g-sqlx-jwt-ring-removal.md` | A7 last step; adds register row 20 | Final per author; depends on a5 |
| `a8a-capability-by-reference.md`, `a8a-2`, `a8a-3` | A8 capability by reference | Held; depend on a8i (and a8h) |
| `a8a-4-capability-lambda-extension.md` | A8 Lambda extension | PR #2059 review-clean |
| `a8c-entropy-misuse.md` | A8 entropy | PR #2057 review-clean |
| `a8d-solana-deletion.md` | A8 Solana settlement lane | PR #2056 review-clean at 2774c3a547 (re-pinned) |
| `a8e-webauthn-rs-bump.md` | A8 WebAuthn | PR #2061 review-clean |
| `a8g-execution-nonce-by-reference.md` | A8 nonce header (deletes the header transport) | Released; `pq/a8g` in progress |
| `a8h-sidecar-evaluate-auth.md` | A8 sidecar credentials, two classes | Released; `pq/a8h` in progress |
| `a8b-opaque-oauth-handles.md` | A8 OAuth handles | Final; released |
| `a8f-federation-derivation-secret.md` | A8 federation derivation secret | Final; released |
| `a8i-1a-verified-caller-type.md`, `a8i-1b-mtls-listener-wiring.md`, `a8i-2-subject-proof.md` | A8 verified caller identity. Chain: a7a, a8i-1a, a8h, a8i-2, a8a; a8i-1b rides in the TLS joint merge | Final from the author; steward read pending; a8i-1a starts after a7a merges |
| `w1a-core-suite-types.md` | Wave 1 | Released; `pq/w1a` in progress |
| `w1b-keyset-roles-seal.md` | Wave 1 (30 roles, closed) | Being updated to 30; released when its author confirms |
| `w0-cutover-frontier.md` | Wave 0: frontier file and workflow | PR #2066; held for the two-branch filter lines (71 marked lines) |
| `a8a-3a` to `a8a-3d` | A8 capability by reference, SDKs by language | Held; joint merge with a8a-2 after a8i |
| `a1a-delete-floors-features.md` | A1 | PR #2064; fail-closed tests read; waiting for the lane |
| `a8a-5-envoy-ext-authz-capability-header.md` | A8 Envoy header carries a handle only | Final; held until a8a merges |
| `a8a-6-cli-present.md` | A8 CLI: `chio capability present` and `chio capability prove` | Written; on `pq/a8a-joint` after a8a-2; steward read pending |
| `a8e-2-openssl-plumbing-removal.md` | A8 OpenSSL build plumbing | Final; held until a8e merges |
| `a8j-cluster-peer-signed-envelope.md` | A8 cluster peer credential moves into a signed body | Final; released; merges before a7h |
| `a8k-mcp-proxy-thumbprint-option.md` | A8 MCP edge proxy-header thumbprints as an explicit option | Final; released |
| `a8l-delete-fastapi-approval-decorator.md` | A8 security fix: delete the presence-only approval decorator | Being written; merges ahead of order when green |
| `c1`, `c2`, `c3` | Contracts branch: LM-OTS crate, Solidity verifier, escrow and bond | Commissioned |
| `w9a-gate-promotion.md` | Wave 9: bans and gates in enforce mode; the lock freeze starts here | Final |
| `w9-cutover-teardown.md` | Wave 9: remove the frontier and the marked workflow lines; re-pin | Final |
| `a8m-proof-signers-fixed-schema-id.md` | A8 the two CLI proof signers take a fixed schema id | Final; released |
| a8n | One shared store for the capability handle registry and the proof handle store | Not written; a condition of the `0.2.0-alpha.1` tag |
| a8o | A8 security fix: certify check signer pin, and the listing builder refuses an unpinned check | Commissioned; fast-tracked |
| `a8p-drop-workflow-kernel-signature-check.md` | A8 security fix: buyer verifier stops emitting `workflow.kernel_signature` (lead ruling) | Being written |
| a8q | A8 security fix: signer pins for the two federation policies and the passport verifier policy registry; runtime refuses configured artifacts without `trusted_verifier_keys` | Commissioned; fast-tracked |
| `a8o-certify-signer-pin.md` | A8 security fix: certify checks only from pinned certifier keys; listing builder and consume route use the pinned check | Released 2026-12-12 (fast-track) |
| `c1-chio-lms-crate.md` | Contracts: LM-OTS crate | Written; steward read pending |
| `c2-lmots-solidity-verifier.md` | Contracts: Solidity verifier, `pq-contracts.yml`, gas script | Written; held for lead rulings |
| `c3-escrow-bond-release.md` | Contracts: escrow and bond settle once on LM-OTS | Written; held for lead rulings |
| `c4-release-authorization-crate.md` | Contracts: `chio-web3-release` crate | Written; held for CR-4 |
| c6, c7 | Contracts: devnet qualification and parity script; registries (`ecrecover` removal) | Commissioned |
| a8s | Operator-authored files off Sigstore, onto `OperatorConfig` (Bedrock IAM principals and any others) | Commissioned; read first |
| CR-2 | Workflow receipt kernel signature deletion: body freeze and cutover, no Phase A card | Paragraph with the kernel author |
