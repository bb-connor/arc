# a8ag-2: refresh bundled SQLite under the rusqlite 0.39 fork (SQLite 3.54, RUSTSEC-2026-0459)

Phase A, HIGH priority (chio-lead, 2026-12-12; MAIN-GREEN). Size **M**. Owner WS4. Branch `pq/a8ag-2` from `origin/main`. Source: the chio-workers cargo-deny triage of main.

## 1. Why

- `cargo deny` reports RUSTSEC-2026-0459 (CVE-2026-119375) on `libsqlite3-sys 0.37.0`, which bundles SQLite before 3.54.0.
- In SQLite before 3.54.0, opening a database file together with a sibling `-wal` file whose page size differs can return uninitialized page-cache memory, so stale process bytes can appear in ordinary query results.
- Every rusqlite store in the workspace links the bundled copy:
  - the workspace pin is `rusqlite = { version = "0.39", features = ["bundled"] }` (`Cargo.toml:445`);
  - it is patched to `third_party/rusqlite-chio` (`Cargo.toml:229, 269`), vendored by #1416 at `rusqlite 0.39.0`.
- Exposure is limited to a process that opens a database and `-wal` pair that a less trusted party could have written, but the fix is an upgrade.

## 2. Change

1. Option D first. Start from the `0.39` fork on main, retaining both #1416 deltas. Update its `libsqlite3-sys` dependency from 0.37 to 0.39 for SQLite 3.54.x. Keep the workspace rusqlite pin on 0.39. Record the resolved version and checksum, refresh affected lockfiles and verify all required targets. If the FFI is incompatible, list the specific differences and hold for lead review.
2. Recheck the isolated workspaces, including composed-baseline (see local `4d0de62814`), for fork selection and a single SQLite library. Document the lockfile, certification and test deltas.
3. Remove a temporary RUSTSEC-2026-0459 ignore from `deny.toml` if present. Do not include the parked `fb062950da` 0.41.1 source upgrade. That belongs to a8ag-3.

## 3. Acceptance

- **Patch fidelity:** compare the fork to the pinned base. The manifest delta is in scope, hook and callback source changes are outside this card.
- **cargo deny:** reports no RUSTSEC-2026-0459.
- **Bundled SQLite:** a test asserts the bundled version is at least 3.54.0 (`rusqlite::version_number() >= 3054000`).
- **Store suites:** every crate that depends on rusqlite runs its full test suite on the ws2 lane, and the PR lists them. The map shows `chio-store-sqlite`, `chio-active-response-authority`, `chio-api-protect`, `chio-keyring` and the others; take the list from `cargo tree -i rusqlite`.
- **cargo-vet delta:** the PR lists the cargo-vet delta for the re-vendor (new and changed crates: libsqlite3-sys and any new build dependencies) for chio-lead's ruling. Agents add no audit entries.

## 4. Must not change

Store schemas and behaviour. Any SQLite 3.54 behaviour change that a test exposes is reported, not worked around.

## Review bar

Each item of the cards/README review bar applies. In particular:
- the fork carries exactly the #1416 patch;
- the PR body uses hardening language only.

## Steward rulings on the re-vendor (2026-12-12, from the worker's local fb062950da)
- **Delta 2 on a8ag-3 only:** dropped on 0.41.1. Upstream #1925 subsumes it and is stricter (`argc <= 0`). Keep the tests on upstream's `from_raw_parts`. Delta 1 is re-applied. The patch-vs-#1416 diff in the PR shows this.
- **SQLite file-identity certification:** do NOT leave the "bundled3.51.3" strings. A certification string that names a version we do not ship is false. This PR updates the 4 descriptors in `chio-sqlite-file-identity/src/write_liability.rs`, their exact strings in `write_liability/tests.rs:310-322` and `ARCHITECTURE.md:121` to the shipped version, checks that the actual resolved amalgamation matches the worker's comparison (redo it if different), puts the worker's 3.51.3 to 3.54.1 diff summary (unchanged model constants and key functions; btree, wal and pager hardening; MEMORY_MANAGEMENT dropped) in the PR body as the re-certification evidence, and runs the lane's `real_sqlite` tests.
- **Hook setters (`&mut self` since #1899):** this card does not redesign the step-budget and authorizer guards. Option D is evaluated FIRST: keep the fork on rusqlite 0.39 code and move only its `libsqlite3-sys` dependency to 0.39, which bundles SQLite 3.54. Closure requires the version, deny and test receipts above. If the FFI surface of 0.39 does not fit the 0.39 fork, the worker reports which items differ.
- **The rusqlite 0.41 upgrade** with per-connection guard installation (option A) is its own card, a8ag-3 (M to L), with negative tests:
  - a poisoned guard cell refuses every statement;
  - a guard armed in one transaction does not leak into the next;
  - an authorizer refusal survives the change.
