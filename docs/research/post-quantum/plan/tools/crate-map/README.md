# Crate map generator

These scripts read the workspace manifests from `origin/main` with `git show`. They need no build and do no tree scan.

1. `python3 graph.py graph.json` builds the dependency graph, the levels and the hit counts.
2. `python3 mk.py` assigns the provisional cards.
3. `python3 mk2.py` writes `crate-migration-order.md`.

Run them in an empty working folder, and copy the output to `plan/`. A worker confirms the graph against `cargo metadata` on ws2.

## Recovery role check

From this directory run `python3 check-recovery.py --self-test` with the full
`4a714068aa0859de676565a196dd99f38ed5a63c` commit available locally. This compares
the working plan to the pinned 33-role source and checks 13 invalid mutations.
Add `--candidate <commit-or-local-ref>` to check the 36-role implementation,
including the exact CR-2 and CR-7 assignments, wire names, lifecycle separation
and disjoint role, custody, unsigned and removal lists. Other wave changes can
alter the total schema count. The check reads source declarations only. Run the
compiled registry and resolver refusal tests separately.
