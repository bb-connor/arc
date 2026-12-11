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

## Index

| Card | Item | Status |
|---|---|---|
