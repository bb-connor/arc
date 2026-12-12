# a8ag-2: re-vendor the rusqlite fork on upstream 0.41 (SQLite 3.54, RUSTSEC-2026-0459)

Phase A, HIGH priority (chio-lead, 2026-12-12; MAIN-GREEN). Size **M**. Owner WS4. Branch `pq/a8ag-2` from `origin/main`. Source: the chio-workers cargo-deny triage of main.

## 1. Why

- `cargo deny` reports RUSTSEC-2026-0459 (CVE-2026-119375) on `libsqlite3-sys 0.37.0`, which bundles SQLite before 3.54.0.
- In SQLite before 3.54.0, opening a database file together with a sibling `-wal` file whose page size differs can return uninitialized page-cache memory, so stale process bytes can appear in ordinary query results.
- Every rusqlite store in the workspace links the bundled copy:
  - the workspace pin is `rusqlite = { version = "0.39", features = ["bundled"] }` (`Cargo.toml:445`);
  - it is patched to `third_party/rusqlite-chio` (`Cargo.toml:229, 269`), vendored by #1416 at `rusqlite 0.39.0`.
- Exposure is limited to a process that opens a database and `-wal` pair that a less trusted party could have written, but the fix is an upgrade.

## 2. Change

1. Re-vendor `third_party/rusqlite-chio` from upstream `rusqlite 0.41`, which depends on `libsqlite3-sys 0.39` (bundled SQLite 3.54.x). Record the upstream tag and the tarball checksum in the fork's README.
2. Re-apply the Chio patch from #1416 (`e7287807cb`) on top. No other change goes into the fork.
3. Bump the workspace pin to `0.41` and refresh `Cargo.lock`. Fix any API break in the store crates mechanically, with no behaviour change. Each break is listed in the PR.
4. Remove the RUSTSEC-2026-0459 ignore, if one was added, from `deny.toml`.

## 3. Acceptance

- **Patch fidelity:** the PR body shows the diff of the re-applied Chio patch against #1416's patch (`git diff` of the two patch files). Any difference is explained line by line.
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
