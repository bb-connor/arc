# A8w: remove the dashboard's calls to pheromone relay paths that its servers do not have

## 1. Goal

The trust dashboard makes seventeen `GET` calls under `/v1/chio/pheromone/` and renders four panels from them. Neither server that serves the dashboard has any of those routes, so every call is refused and the panels can only show an error state. On this branch the seventeen calls, the four panels, their types and their tests are gone, the dashboard builds and its whole test suite passes, and the pheromone fixture gates that ran those panel tests by name run the whole dashboard suite.

## 2. Branch

`pq/a8w`, from `main`. Phase A, normal priority. It depends on no other card and is independent of a7i.

## 3. Files and crates

All paths and line numbers checked on arc `origin/main` at `2949907fc5`.

### The fact this card rests on

The search was one folder at a time: `crates/platform/chio-control-plane`, `crates/products`, then each other family under `crates` (`core`, `economy`, `guards`, `kernel`, `observability`, `platform`, `protocol`, `sdk`, `security`, `tooling`, `trust`) for `v1/chio/pheromone` and `chio/pheromone/`.

- **The trust service** (`chio trust serve`) serves the built dashboard as its router fallback (`crates/platform/chio-control-plane/src/trust_control/service_runtime/router.rs:619-626`). `crates/platform/chio-control-plane` contains no pheromone route and no such path string. A `/v1` request that matches no route is refused as an absent route by `refuse_unrouted_api_path` (`src/trust_control/route_authorization.rs:602-612`).
- **`chio-proof-room`** serves the same built dashboard on port 7391 (`crates/products/chio-proof-room/src/main.rs:54`). Its router (`src/server.rs:143-171`) has no `/v1` route. Its fallback serves user-interface files.
- **Sixteen of the seventeen paths have no route in any crate family**: `alerts`, `trends`, `alert-handoff`, `alert-delivery`, `alert-assurance`, and the eleven paths under `alert-assurance/` (`export`, `replay`, `retention`, `archive`, `closeout`, `archive-package`, `archive-extraction`, `physical-archive`, `retention-handoff`, `archive-restore-drill`, `external-retention-review`). The reports those panels were written for are files that `chio pheromone` commands write (`crates/products/chio-cli/src/cli/chio/dispatch/pheromone/`); no server publishes them.
- **One path has a server, and it is not a server that serves the dashboard.** `GET /v1/chio/pheromone/observability` is a route of the pheromone relay service (`crates/trust/chio-pheromone-relay/src/schema.rs:127`, `src/service.rs:285-288`), started by `chio pheromone relay serve` (`crates/products/chio-cli/src/cli/chio/dispatch/pheromone/relay.rs:154`). The relay serves six routes (`batches`, `catchup`, `health`, `ready`, `observability`, `metrics`), has its own operator credential (`service.rs:650-664`), and serves no dashboard files. The dashboard calls a relative URL, so its request goes to the trust service or to `chio-proof-room`, never to the relay.

So the lead's second branch ("call them only when served by that server") has no case: no server both serves the dashboard and answers any of the seventeen paths. The card removes all seventeen. The relay's own report stays available from the relay and from `chio pheromone relay observe` (`relay.rs:954`).

### Dashboard (`crates/products/chio-cli/dashboard`)

**Delete these eight files:**

- `src/components/RelayObservabilitySummary.tsx`
- `src/components/RelayObservabilitySummary.test.tsx`
- `src/components/RelayAlertRoutingSummary.tsx`
- `src/components/RelayAlertRoutingSummary.test.tsx`
- `src/components/RelayAlertDeliverySummary.tsx`
- `src/components/RelayAlertDeliverySummary.test.tsx`
- `src/components/RelayAlertAssuranceSummary.tsx`
- `src/components/RelayAlertAssuranceSummary.test.tsx`

**`src/components/ReceiptTable.tsx`.** Delete the four imports (lines 14-17) and the four elements (lines 337-340). `<OperatorSummary filters={filters} />` (line 336) is then followed directly by `<PortableReputationPanel ... />` (line 341). Nothing else in the file changes; the `sparkline-placeholder` text that `scripts/check-stub-surfaces.py` allows for this file stays.

**`src/api.ts`.** Delete the seventeen exported functions from `fetchRelayObservabilityReport` (line 953) to the end of `fetchRelayAlertAssuranceExternalRetentionReviewReport` (its closing brace before the doc comment of `fetchReputationComparison`, near line 1207):

`fetchRelayObservabilityReport`, `fetchRelayAlertReport`, `fetchRelayTrendReport`, `fetchRelayAlertHandoffReport`, `fetchRelayAlertDeliveryReport`, `fetchRelayAlertAssurancePackage`, `fetchRelayAlertAssuranceExportReport`, `fetchRelayAlertAssuranceReplayReport`, `fetchRelayAlertAssuranceRetentionReport`, `fetchRelayAlertAssuranceArchiveReport`, `fetchRelayAlertAssuranceCloseoutReport`, `fetchRelayAlertAssuranceArchivePackageReport`, `fetchRelayAlertAssuranceArchiveExtractionReport`, `fetchRelayAlertAssurancePhysicalArchiveDrillReport`, `fetchRelayAlertAssuranceRetentionHandoffReport`, `fetchRelayAlertAssuranceArchiveRestoreDrillReport`, `fetchRelayAlertAssuranceExternalRetentionReviewReport`.

Remove the `Relay*` names from the file's type import. Keep `fetchProofRoom*` above and `fetchReputationComparison` below as they are.

**`src/types.ts`.** Delete every exported `Relay*` type: the block from `RelayDirectorySummary` (line 1402) to the end of `RelayAlertAssuranceArchiveRestoreDrillReport` (closing brace at line 1842). `OperatorReport` (ends line 1400) and `PassportVerification` (starts line 1844) stay. The names in the block: `RelayDirectorySummary`, `RelayQueueSummary`, `RelayFailureSummary`, `RelayOperatorRecommendation`, `RelayObservabilityReport`, `RelayAlert`, `RelayAlertCheck`, `RelayAlertReport`, `RelayTrendPoint`, `RelayTrendReport`, `RelayAlertHandoffRouteReadiness`, `RelayAlertHandoffReport`, `RelayAlertDeliveryStatus`, `RelayAlertDeliveryResult`, `RelayAlertDeliveryReport`, `RelayAlertAssurancePackage`, and the `RelayAlertAssurance*` report and review types through line 1842. A search of the dashboard folder found no user of any of them outside the files this card deletes or edits.

**`src/api.test.ts`.** Delete the seventeen `fetchRelay*` names from the import (lines 9-25) and the eight tests from `it('fetches relay observability with bearer auth'` (line 338) to the end of `it('fetches relay alert assurance lifecycle reports with bearer auth'` (line 662). `it('posts portable reputation comparison requests with bearer auth'` (line 664) stays.

**`src/App.test.tsx`.** Two fetch doubles answer the pheromone prefixes with `404` (the `if` blocks at lines 7212-7225 and 7335-7348, inside the tests that start at lines 7129 and 7235). Delete both blocks. Each double ends with `Promise.reject(new Error('unexpected fetch: ...'))`, so a leftover call would now be an unexpected fetch. Add the explicit test in section 7.

**`README.md`.** Delete the three relay bullets (lines 25-32: "Relay alert cards read...", "The relay primary route...", "Relay alert assurance cards read...").

`src/index.css` has no rule for the four `relay-*` modifier classes; the panels use the shared `operator-summary` and `operator-card` classes, which `OperatorSummary` still uses. No CSS change.

### `xtask`

Three pheromone fixture facets run dashboard tests by file name, and those files are deleted here.

**`xtask/src/fixtures_facets_alert.rs`.**

- Delete `dashboard_test_args` (lines 292-298), which maps `relay-alert-delivery` to `RelayAlertDeliverySummary`, `RelayAlertRoutingSummary` and `relay-alert-handoff` to `RelayAlertRoutingSummary`.
- In `handle_alert_with_npm` (line 14), line 29 becomes `run_dashboard_test_and_build(root, &[])?;`.
- In `handle_alert_assurance` (line 304), line 317 (`&["--", "RelayAlertAssuranceSummary", "api", "App"]`) becomes `run_dashboard_test_and_build(root, &[])?;`.
- Update the doc comment at line 13 ("The dashboard `npm test` arguments differ per facet") to say each facet runs the whole dashboard suite and the build.

The facets keep their dashboard step because these gates are where the dashboard's test suite runs on a pull request (`ci.yml` lines 449-460 only build it). `handle_relay_observability` in `xtask/src/fixtures_facets.rs` (line 1895) already passes `&[]` and does not change.

## 4. Plan corrections that apply

- Lead ruling for this card: if nothing answers the paths, remove the calls and the panels that depend on them; no stubs, no feature flags.
- House rules: no backward compatibility (no hidden panel, no setting that turns the calls back on); no em dashes.
- No master plan section 12 row applies. This card does not touch signing, key or transport code.

## 5. Dependencies and overlaps

- No card must merge first.
- a7i (the trust service listener work by the transport author) may edit the trust service router. This card edits no file under `crates/platform`.
- No other card edits `crates/products/chio-cli/dashboard` or `xtask/src/fixtures_facets_alert.rs` as far as the card index shows.
- `Cargo.lock` does not change and no workspace `.rs` file is added or removed, so the lockfile pins are not touched.

## 6. Must not change

- The pheromone relay service, its six routes and its reports (`crates/trust/chio-pheromone-relay`), and every `chio pheromone` command.
- The trust service route table and `refuse_unrouted_api_path`.
- `chio-proof-room`.
- Every other dashboard panel, fetcher and type, including `OperatorSummary`, `PortableReputationPanel` and the proof-room views.
- `src/generated/` in the dashboard.
- `ci-gates/pheromone.toml` (the five `needs_dashboard_npm = true` lines stay), `scripts/check-pheromone-ci.py`, and the two pheromone workflow files.
- `package.json` and `package-lock.json` of the dashboard.

## 7. Tests

Add, in `crates/products/chio-cli/dashboard/src/App.test.tsx`, beside the test at line 7129:

- `it('issues no request under /v1/chio/pheromone', ...)`: render `<App />` with a token set, using the same fetch double as the test at line 7235 (after the pheromone block is deleted), wait for the operator summary, then assert that no recorded call's URL contains `/v1/chio/pheromone`.

Add, in `crates/products/chio-cli/dashboard/src/api.test.ts`:

- `it('exports no relay report fetcher', ...)`: `import * as api from './api'` and assert that no exported name starts with `fetchRelay`.

Delete. None is a guarded `regression_*.rs` file; the issue is cited for the record:

- `src/components/RelayObservabilitySummary.test.tsx` #2054
- `src/components/RelayAlertRoutingSummary.test.tsx` #2054
- `src/components/RelayAlertDeliverySummary.test.tsx` #2054
- `src/components/RelayAlertAssuranceSummary.test.tsx` #2054
- `src/api.test.ts`, the eight `fetches relay ...` and `surfaces relay ...` tests at lines 338-662 #2054

## 8. Acceptance evidence

```
git grep -n 'chio/pheromone' -- crates/products/chio-cli/dashboard/src
git grep -n -E 'Relay(Observability|Alert|Trend|Directory|Queue|Failure|Operator)' -- crates/products/chio-cli/dashboard
git grep -n -E 'RelayAlert[A-Za-z]*Summary|RelayObservabilitySummary|dashboard_test_args' -- xtask
git grep -n -i 'relay' -- crates/products/chio-cli/dashboard/README.md
```
The first prints only the lines of the new App test that names the prefix. The other three print nothing.

```
git ls-files crates/products/chio-cli/dashboard/src/components | grep -c '^crates/products/chio-cli/dashboard/src/components/Relay'
```
Prints `0`.

```
(cd crates/products/chio-cli/dashboard && npm ci && npm test && npm run build)
./scripts/check-dashboard-release.sh
```
Exit 0. The second prints `dashboard release qualification passed`.

```
cargo check -p xtask
cargo clippy -p xtask -- -D warnings
cargo xtask check fixtures relay-alert-handoff
cargo xtask check fixtures relay-alert-delivery
cargo xtask check fixtures relay-alert-assurance
python3 scripts/check-pheromone-ci.py
python3 scripts/check-stub-surfaces.py
```
Each exits 0.

## 9. Unverified

- The bodies of the four component files and their tests were not read; they are deleted whole. That no other file imports from them rests on a search of the dashboard folder for the component and type names.
- `src/api.ts` between lines 953 and 1207 was read at its first and last functions and by the list of `export async function` lines; the exact last line of the block is for the worker to confirm.
- The type import line of `src/api.ts` was not read.
- That `vitest run <filter>` exits non-zero when the filter matches no test file was not checked. It is the reason the `xtask` edit is in this card; if it exits zero, the edit is still correct because the named files no longer exist.
- `xtask/tests`, `scripts/tests/check-pheromone-ci.test.py` and the body of `scripts/check-stub-surfaces.py` were not read beyond the lines that name dashboard files. If one pins the deleted test file names, stop and report it.
- Whether any document outside the dashboard folder describes the four panels. A search of `docs` and `spec` for the component names and the sixteen dead paths found nothing; `docs/release/CHIO_PHEROMONE_RELAY_RUNBOOK.md` and `docs/release/chio-pheromone-relay/` were not opened.
- chio-world may describe relay panels in the dashboard. Not checked; the docs owner is told when this card is released.
- Whether an operator runs a reverse proxy that puts the relay's `observability` route under the dashboard's origin. No shipped file does so. In that arrangement the dashboard would have sent its trust-service bearer to the relay; after this card it sends nothing there.
