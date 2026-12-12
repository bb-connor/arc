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
| `a5-gates-report-only.md` | A5 | Released; awaiting branch |
| `a6-suite-crates-crosscheck.md` | A6 | Released; `pq/a6` in progress |
| `a7a-chio-tls.md` | A7 TLS crate | Released; `pq/a7a` in progress |
| `a7b-chio-pki.md` | A7 PKI crate | Final; held until a7a merges |
| `a7c`, `a7d`, `a7e`, `a7f`, `a7h` | A7 joint merge on `pq/a7-joint` | Final per author; not yet reviewed by the steward |
| `a7g-sqlx-jwt-ring-removal.md` | A7 last step; adds register row 20 | Being revised after lead rulings |
| `a8a-capability-by-reference.md`, `a8a-2`, `a8a-3` | A8 capability by reference | Held; depend on a8i (and a8h) |
| `a8a-4-capability-lambda-extension.md` | A8 Lambda extension | PR #2059 review-clean |
| `a8c-entropy-misuse.md` | A8 entropy | PR #2057 review-clean |
| `a8d-solana-deletion.md` | A8 Solana settlement lane | PR #2056 review-clean |
| `a8e-webauthn-rs-bump.md` | A8 WebAuthn | PR #2061 review-clean |
| `a8g-execution-nonce-by-reference.md` | A8 nonce header (deletes the header transport) | Released; `pq/a8g` in progress |
| `a8h-sidecar-evaluate-auth.md` | A8 sidecar credentials, two classes | Released; `pq/a8h` in progress |
| `a8b-opaque-oauth-handles.md` | A8 OAuth handles | Held: loopback rule and tests being added |
| a8f, a8i-1, a8i-2 | A8 seed derivation; verified caller identity | Commissioned; not written |
| `w1a-core-suite-types.md` | Wave 1 | Released; `pq/w1a` in progress |
| `w1b-keyset-roles-seal.md` | Wave 1 (28 roles, frozen) | Released; starts when `pq/w1a` compiles |
| `w0-cutover-frontier.md` | Wave 0: frontier file and workflow | Released; first commit on `project/pq-cutover` |
| `a8a-3a` to `a8a-3d` | A8 capability by reference, SDKs by language | Held; joint merge with a8a-2 after a8i |
