# Crate map generator

These scripts read the workspace manifests from `origin/main` with `git show`. They need no build and do no tree scan.

1. `python3 graph.py graph.json` builds the dependency graph, the levels and the hit counts.
2. `python3 mk.py` assigns the provisional cards.
3. `python3 mk2.py` writes `crate-migration-order.md`.

Run them in an empty working folder, and copy the output to `plan/`. A worker confirms the graph against `cargo metadata` on ws2.

## Recovery and channel role checks

Run `python3 check-recovery.py --self-test --candidate 9897f9d648` here. The
checker reads the local plan and two Git commits, `4a714068aa0859de676565a196dd99f38ed5a63c`
(33 roles) and `9897f9d648e72783ecd9c9e227a20cc382255b0a` (36 roles). It checks
the recovery split and the planned B3 table. Self-tests include swapped
signers, missing roles, stale wire names and unexpected schema changes.

- `--candidate REF` checks only the 36-role checkpoint (287 single-role ids).
- `--channel-candidate REF` checks the separate 39-role B3 change (288
  single-role ids, 40 unsigned). Add `--with-d2` for the vendor attestation
  or `--with-cr1` for the holder binding. Each flag requires exactly that
  additional Subject row. Both may be used together.

Use isolated commits. Unrelated registry changes fail the comparison. These
are static source checks. Run compiled registry, resolver and signature
refusal tests separately.

### Registry provenance regression

The checker also hashes the exact registry blob and verifies the manifest
self-hash using the generator's sorted rows. It checks the registry row and
manifest structure only. Other schema file contents still require the full
schema gate. These comparisons require local access to the named Git objects.

- `--channel-candidate 1301f72200` must fail on missing unsigned-body metadata.
- `--channel-candidate da59ace017` must fail on the stale registry digest.
- `--channel-candidate c18fb537ed` must pass both checks and the isolated B3 set comparison.
