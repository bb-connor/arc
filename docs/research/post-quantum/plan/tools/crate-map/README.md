# Crate map generator

These scripts read the workspace manifests from `origin/main` with `git show`. They need no build and do no tree scan.

1. `python3 graph.py graph.json` builds the dependency graph, the levels and the hit counts.
2. `python3 mk.py` assigns the provisional cards.
3. `python3 mk2.py` writes `crate-migration-order.md`.

Run them in an empty working folder, and copy the output to `plan/`. A worker confirms the graph against `cargo metadata` on ws2.
