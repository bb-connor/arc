# Security and process landing ledger

The first checkpoints below record the latest source and landing observations. For each requirement,
use `current_requirement_states` in the [canonical JSON ledger](landing-ledger.json),
with its stated source and acceptance boundary. The remaining dated sections
preserve execution history, including their original counts and headings that
say "current". Those labels describe the time of capture; they do not override
a later requirement state or establish current candidate qualification.


## MINISW source-pinned native acceptance (October 12 UTC)

`MINISW-NATIVE-DENY` now records three local Linux/x86 runs at
`66f976ab27f2bae9136e84ae013b0184fd4f5237` (tree
`43a4905da92dbbda2efc2a5b7e0e1a9555314402`). Both native and operator
qualifiers exited zero in every run, with the 10,000 ms fence unchanged.
Baseline completed in one attempt with eight verified receipts; known-outcome
recovery used three attempts with eight verified receipts; unknown-outcome
recovery stopped after two attempts with zero command effects. Each operator
control retained its 10-second timeout and eight verified receipts.

The [canonical current row](landing-ledger.json) pins the binary, worker image
and evidence checksum list; all 148 entries were verified locally. The earlier
RemoveIPC-invalid fixture capture and both labelled failed-run directories are
retained, as is the prior hosted observation. Acceptance is limited to this
captured source and local OCI host. Exact-current, hosted, latency, cold-state
and whole-qualification acceptance remain separate; concurrent builds in runs
two and three do not establish a load or percentile guarantee.

## Federation reputation uses admitted verification keys (October 12 UTC)

`FEDERATION-RAW-SIGNER` is repaired on `fix/federation-reputation-trust`.
Original `3d58fded9a` rejected recovered-authority receipts, accepted displaced
custody receipts, and accepted a reputation requirement without an authority.
Repair `374dd2b820` selects the admitted public verification set. Rotation grace
is preserved; retired and revoked keys are excluded. A policy without a
reputation requirement retains its existing behavior.

The [repair record](../superpowers/plans/2026-10-12-federation-reputation-trust.md)
records the Original, 27 focused passes, strict control-plane Clippy and exact
log hashes. Claude approved the current-trust contract. Source landing and
hosted qualification remain distinct; historical scoring beyond retirement is
separate work. All 2,029 original requirement objects are preserved.

## Final source wave through #1230 (October 12 UTC)

The preserved control-plane wave is merged in [#1230](https://github.com/bb-connor/arc/pull/1230)
as `66f976ab27`. F094-F097 now map to their landed source and exact local evidence:
91 focused tests and strict all-target control-plane Clippy passed at `a101b10ca4`;
the seed-Debug control failed on Original `bd78b23572`. The control-plane source
is unchanged after rebasing. Secret handoffs use zeroizing storage and redact
Debug output; authority IDs use the OS RNG; canonical digest validation and
signed-byte golden controls retain their contracts.

[#1231](https://github.com/bb-connor/arc/pull/1231), `76f4ad1269`, refreshed six
inherited model anchors after source/model review. All 256 bindings and the
65-row/179-artifact coverage inventory match at #1230's head. This is static
metadata evidence, with no new proof execution or proof-completion claim.

The original queued source waves and superseded docs-run disposition are now
accounted for. F089/F093 remain Claude-owned at this checkpoint. The next
readiness work is the actual native 10-second acceptance run and federation
receipt-trust reproduction. Revocation proof acceptance, trusted definition and
evidence activation, cold-state and broader operational acceptance remain open.
No four-required-check or release-readiness claim is made. All 2,029 original
requirement objects remain byte-exact; only four current mappings advance here.

## Current accounting through #1229 (October 12 UTC)

This bounded checkpoint ends at F020's source landing in
[#1229](https://github.com/bb-connor/arc/pull/1229), `fa10d4b856`.
The canonical JSON current states record the following later source mappings;
all **2,029 original requirement objects** and original current-map IDs remain
preserved. Root owns the subsequent #1230/#1231 merge-identity reconciliation.

| Scope | Landed PR | Merge | Evidence boundary |
|-------|-----------|-------|-------------------|
| MCP final-page cursor omission | [#1221](https://github.com/bb-connor/arc/pull/1221) | `6d620fb24c` | Claude reports 170 library, one integration and 14 path-allowlist tests plus strict lint. The permissive empty-root proposal from #1046 is excluded. |
| Evidence lockfile commitments | [#1222](https://github.com/bb-connor/arc/pull/1222) | `cce140e37e` | Genuine digest-refusal Original and full live checker pass; lockfile bytes and dependency audit scope unchanged. |
| Docs-only CI classification | [#1223](https://github.com/bb-connor/arc/pull/1223) | `8d8a287bad` | Reported classifier, mutation, workspace/native-protocol and fuzz controls; no measured hosted savings. |
| F112 structural secret references | [#1224](https://github.com/bb-connor/arc/pull/1224) | `53a966a754` | Full mutation suite at `49935fa63f`; final composed live checker at `be5a01098f`. The full suite is not attributed to the final head. |
| Landed decoder/SQL inventory | [#1225](https://github.com/bb-connor/arc/pull/1225) | `d61645e12a` | Exact F105 unsigned-document decoder and F090 removed-backfill observations; full inventory checker 497/88/180. |
| Keyring test module hygiene | [#1226](https://github.com/bb-connor/arc/pull/1226) | `5204d8e690` | 1028-line failure retained; landed lib.rs has 885 lines. Claude reports 174 tests before/after and hygiene/strict pass. |
| Reconciled train residuals | [#1227](https://github.com/bb-connor/arc/pull/1227) | `5de5b58d47` | F106 custom-header plaintext refusal, remaining F108 comment and exact inventories/coverage; provider 56/56 reported. No formal engine run. |
| F040 indexed recovery candidates | [#1228](https://github.com/bb-connor/arc/pull/1228) | `679e97daf8` | Revised genuine Original, final 30/30 and pinned Rust 1.95 strict store lint; owning store/Cargo inputs match after rebase. |
| F020 external-call custody | [#1229](https://github.com/bb-connor/arc/pull/1229) | `fa10d4b856` | x86_64 recovery 49/49, lock probes 3/3, SQLite redrive 1/1 and strict kernel lint at `e29a8a7f03`; source/tests unchanged after rebase. |

F112's scanner and new secret-reference controls remain unchanged across the
composition. Five MSRV fixture/job-name substitutions and the unrelated
workflow predicates changed, so the final live result remains separate from
the earlier full mutation campaign. The existing location helper remains
because finalizer validation calls it.

F040 removes selection growth from ordinary retained terminal history; total
SQL work can still grow with live and quarantined candidates. Its revised
legacy Original failed at 111146 to 112010 SQLite steps. The disk-wrapper
non-execution and unpinned Rust 1.98 Clippy failure remain unsuccessful;
only the pinned 1.95 result is passing. F020's accepted replacement restores
durable begin before oracle I/O and preserves the original fx_clock test.
Earlier oracle-ordering failures and disk-related attempts remain historical.

Claude reconciled all twenty original TRAIN1 findings by source, then landed
only the remaining residuals. The stale train was not reapplied wholesale.
The generated inventory and coverage updates establish metadata consistency;
they add no formal proof or operational acceptance. #1227's squash also
preserves #1225's removal of the obsolete SQL inventory observation.

The cflite case that changes only `#[cfg(test)]` code inside an otherwise
production Rust path with no fuzz mapping still fails. Claude explicitly
accepted that conservative, fail-closed residual at 15:58:33Z. It is not fixed
or labelled passing. Only path-classified test/non-Rust changes receive the
zero-match pass. This accounting edit includes JSON and does not qualify as
Markdown-only under #1223's classifier.

The checkpoint retains CP's genuine seed-Debug Original and 91 focused/strict
results, with its next merge-identity update assigned to Root. No four required
green checks, protected landing, complete hosted/native/trusted qualification or
operational readiness follows from this source accounting. The dated sections
below retain their earlier snapshots and acceptance limits.

## SDK, wire and reviewed P3 landings (October 12 UTC)

The next confirmed source snapshot is `d06f151ecf`, with live PR identities
checked at 15:32Z. `landing_wave_continuation_20261012` records the exact SDK,
recovery-clock, P3 and wire heads and merges. Twenty-one existing current
requirement mappings advance; the SDK corpus and sibling clock fixtures receive
two supplemental observations. All **2,029 original requirement objects** and
their original current-map IDs remain unchanged.

| Scope | Landed PR | Merge | Scoped evidence |
|-------|-----------|-------|-----------------|
| F086 and shared process SDK corpus | [#1217](https://github.com/bb-connor/arc/pull/1217) | `e545b1c021` | One governed-intent regression, one socket-corpus harness, Node 77/0, Python 54 plus 399 subtests, five qualifier controls, strict all-target lint and schema checks. |
| Eight sibling recovery clock fixtures | [#1218](https://github.com/bb-connor/arc/pull/1218) | `143cd4c15b` | Claude reports 36/0 recovery tests, genuine 1,100 ms-delay Original/GREEN, strict lint, clock gate and format. |
| Seventeen reviewed P3 repairs | [#1220](https://github.com/bb-connor/arc/pull/1220) | `d65d461c9b` | Reported aarch64 component suites and strict lint across nine crates; failed full core-types result retained separately. |
| F070/F071 security wire contracts | [#1219](https://github.com/bb-connor/arc/pull/1219) | `d06f151ecf` | Canonical-key regression 1/0, Rust wire schemas 13/0, strict core-types/xtask lint, schema registry and trust inventory 497/88/181. |

The [SDK producer audit](audits/process-sdk-corpus-20261012.json) preserves the
earlier 615 core-types and 112 process invocations, source SDK results and
installed-artifact checks. Installed wheel and rebuilt sdist-wheel runs each
passed 49 behavioral tests with five optional schema-tool skips; installed Node
passed 77 with no skips. Those results retain their older source and dependency
bounds. They do not establish complete native installed starter/recovery
acceptance on this main candidate.

The [wire producer audit](audits/security-wire-contracts-20261012.json) retains
the broader Rust and four-language generation/consumer evidence and disclosed
Go, Unicode and identifier-bound limits. The composition logs renew only the
named checks above. Between #1219's head and squash, the generated Rust file
also acquired F108's one-line header-path comment correction from #1220.
The current mapping records both hashes and that inspected difference; the
generated behavior bytes are unchanged by the comment correction.

#1220 maps F087, F088, F090, F098-F102, F105-F110 and F113-F115 to their
retained reviewed producers and exact landed files. Claude reports keyring 174,
secret-broker 295, data-guards 150, provider-adapter-core 54, spec-codegen 29,
kernel nonce 106 and CLI provision 42 passing tests. The reference-swarm example
build and Kubernetes controller Go tests are reported separately.

The reported full core-types campaign had **537 passes and one failure caused
by a missing Python module**. The later wire-vector checker passed 90 positive and 270
negative cases. That scoped success does not replace the failed full-suite
outcome. F091 was already on main: all 24 obsolete standalone lifecycle-lock
imports are absent. It is recorded as existing source, with no fresh macOS
qualification and no claim that it was newly landed in #1220.

The source-landing policy and incomplete acceptance recorded below continue to
apply. The older producer audits retain their historical private-source status;
these current mappings record the subsequent publication and source merging.
F112, F040, F020 and Root's F094-F097 composition remain outside this confirmed
source snapshot. Full hosted, native, trusted and operational acceptance remains
separate from these landings.

## October 12 follow-up landing wave

The current source snapshot ends at [#1215](https://github.com/bb-connor/arc/pull/1215),
merged as `be3f67aeb9` at 15:01:22Z. Live GitHub identities were checked at
15:14Z. The JSON checkpoint `landing_wave_20261012` binds the full PR heads,
merge commits, mapped-file hashes and retained evidence. All **2,029 original
requirement objects** remain byte-exact and semantically unchanged. Their
current mappings advance separately. Supplemental observations include T12
without enrolling the scheduler plan's whole checklist or closing all of F007.

| Scope | Landed PR | Merge | Scoped evidence |
|-------|-----------|-------|-----------------|
| Auditor REST/squash and release/nightly Drogon | [#1202](https://github.com/bb-connor/arc/pull/1202) | `6f681143e0` | 109 auditor regressions, workflow contracts and retained local C++/HTTP smoke. |
| Recovery 100 ms lease fixture | [#1207](https://github.com/bb-connor/arc/pull/1207) | `af3f63f21d` | Claude reports a genuine 250 ms-delay Original, fixed-clock pass and strict lint. |
| Cage default signals and ioctl, F103/F104 | [#1208](https://github.com/bb-connor/arc/pull/1208) | `bf5a1764c3` | Claude reports aarch64 cage-init 3/0, cage 35/0 (one ignored), strict lint and x86_64 OCI enforcement 40/40. |
| Test-path/non-Rust fuzz zero-match disposition | [#1209](https://github.com/bb-connor/arc/pull/1209) | `f73d9a0afe` | Reported path controls, fuzz-selector, hard-halt and security-contract checks. |
| SIEM alert delivery, F041 | [#1210](https://github.com/bb-connor/arc/pull/1210) | `e0dd757896` | Final 12/0 focused controls and strict all-target control-plane lint. |
| Cage inventory companion | [#1211](https://github.com/bb-connor/arc/pull/1211) | `3d8e60cfb9` | Pins 114 all-target tests, 104 lane tests and 40 marker probes, with both new probes required by name; x86 inventory check reported. |
| Producer tenant and cleanup admission, F045/T12 | [#1212](https://github.com/bb-connor/arc/pull/1212) | `9900a42a44` | 11/0 focused controls and strict all-target control-plane lint; tested and published Rust/Cargo inputs match. |
| Seccompiler reconstruction, F080 | [#1213](https://github.com/bb-connor/arc/pull/1213) | `b925558bc1` | Claude reports 37/0 fork tests, four negative controls and strict lint on aarch64. |
| Cage runtime fixture modes | [#1214](https://github.com/bb-connor/arc/pull/1214) | `ee3f8b2728` | Explicit 0644 fixtures and reported strict x86_64-target lint; repaired runtime campaign unestablished here. |
| Caller-share index, F038 | [#1215](https://github.com/bb-connor/arc/pull/1215) | `be3f67aeb9` | 7/0 index/isolation and 17/0 delegated controls, strict all-target store lint, with the earlier 645 owning tests retained separately. |

These merges followed Connor's October 12 instruction: Claude source review,
relevant local focused checks and strict lint, without full hosted waits.
The live API reports no rulesets and `main` unprotected. The wave does not
establish four required green checks or protected landing. Greptile's quota-only
responses contain no source-review verdict; the independent Claude/Root source
reviews and actual-main handoffs remain preserved. Local logs are hash-bound
in the JSON; earlier owning and reported native results retain their stated
source and environment limits.

F111's five protocol-primitive Loom models already have explicit nightly-only
entries in `.loom/harnesses.toml`, a fail-closed manifest runner and advisory
release posture. The current disposition retires the PR-tier step without
restoring duplicate execution. It records source coverage, not a new Loom run
or proof of production synchronization primitives.

F060 remains addressed by the newer `FINAL-REVIEW-TRIPWIRE-INPUT` repair landed
in #1160. All five component hashes still match through this source boundary;
the older proposal remains superseded. F077 is retired by Connor's merge-policy
decision. Its proposed test-merge-SHA gating behavior remains **unproved**.
Future protection activation needs its own App/ruleset qualification.

The three cage `UnsafeRuntimeFile` fixture failures remain historical failed
evidence alongside #1214's source repair. The 104-test inventory pin does not
claim that the complete native lane passed. F038 still incurs same-parent and
unresolved funded-history costs; its external-writer omission allegation remains
withdrawn. #1209 still rejects cfg(test)-only edits inside production files,
including the original #1201 case.

SDK/process corpus, wire contracts, F040 recovery-history bounds, F020 payment
lock release and remaining P3 compositions are pending at this checkpoint.
Trusted authorization and definition activation, committed Linux evidence,
open proofs, broader native and cold-state acceptance, and operational readiness
remain separate. Source landing does not complete those obligations.

## Auditor replacement composed on landed main (October 12 UTC)

PR #1201 landed as squash `659283481e` at 14:19:10Z.
Build and lint, Workspace tests, MSRV, Cargo Vet and Cargo Deny passed on
source `c94c8a1d9f`. Cognition first failed the pre-existing 100 ms recovery
lease fixture and its second attempt was cancelled. The aggregate had not
passed at merge. This records the landing without claiming full qualification.
The deterministic fixture repair is a separate small PR owned by Claude.

PR #1202 now incorporates that actual main, including the landed crate docs,
and the reviewed `de664c85ee` release/nightly Drogon repair. The scoped source
contracts pass locally; fresh hosted acceptance remains pending. Trusted
authorization, definition activation, committed Linux evidence, open proofs,
and cold-state readiness remain separate obligations. No repository settings
or authorization were changed by this composition.

## F060 reconciled with its newer landed repair (October 12 UTC)

The original F060 argument-tripwire finding is addressed by the newer
`FINAL-REVIEW-TRIPWIRE-INPUT` implementation already present on `main` at
`28d826e3e6`. The [source reconciliation](audits/f060-source-reconciliation-20261012.json)
verifies that all five source and test files exactly match the retained component
qualification, including the padded-delimiter correction and real-registry controls.
The older follow-up patch must not be reapplied over this implementation.

The canonical F060 current state now links that repair, its original failures,
78 passing owning tests and strict Clippy evidence. Claude independently
confirmed the source mapping. Guard argument tests and real-registry port tests
provide compositional coverage; they are not one full-path real-registry test.
Those are historical scoped results, not a new run. Source landing is recorded separately from incomplete
requirement acceptance: required hosted CI and the disclosed operational
obligations remain open. All **2,029 original requirement records** are preserved;
only the F060 current mapping advances.

## Release and nightly dependency repair qualified locally (October 12 UTC)

The [repair audit](audits/release-drogon-ci-repair-20261012.json) binds reviewed
source `de664c85ee` to both omitted Drogon callers. The strict consumer contract
fails on each original workflow and passes after provisioning the existing
pinned dependencies. The full local C++ and HTTP smoke passes with signed
allow/deny receipts and authority-permission controls.

The first smoke correctly refused the group-writable `/home/connor/lanes`
ancestor. A cold rebuild was aborted and retained separately. The successful
run uses the supported private artifact path; custody checks and shared
workspace permissions remain unchanged. Local aarch64 evidence does not
establish hosted x86_64 or complete release qualification.

The prospective composition with #1201 and the auditor repair passes the
owning workflow contracts and 17 release-source controls. The live tag-release
CLI, accidentally invoked without its required tag environment, refused;
that invocation is retained as unqualified, not a passing static check.
The exact repair is assigned to #1202's replacement batch after #1201 lands.
No third PR is needed. There are still **2,029 requirements**; actual main
integration, fresh hosted acceptance and the separate formal residuals remain.

Duplicate main CI run `38183162158` was cancelled to free runners for #1201.
The identical-tree original source run and #1201's run continue. Cancelled
jobs and their rejecting aggregates remain incomplete acceptance evidence.

## Post-merge CI triage and sequential landing (October 12 UTC)

The [terminal CI triage](audits/postmerge-ci-triage-20261012.json) adds the
release Drogon provisioning regression, for **2,029 requirements**. The original
2,025 requirement records and their scoped acceptance states are unchanged.
The release workflow now invokes a strict Drogon gate without installing its
pinned dependencies. Claude owns the isolated repair; Root owns integration.
It remains open until the actual smoke, workflow controls and landing pass.

Both pheromone groups in [#1201](https://github.com/bb-connor/arc/pull/1201)
passed on `a2734def20`: eleven pinned facets in 10m38s and four composite facets
in 10m22s. Every facet step succeeded. Those durations are observed hosted job
times, not a controlled savings estimate. Required Rust qualification remains
separate and pending at this checkpoint.

The reviewed auditor repair is draft [#1202](https://github.com/bb-connor/arc/pull/1202).
Its `61b28ca217` CI was deliberately cancelled because the candidate must first
incorporate #1201's actual landing base. Eight automatic runs remain cancelled;
one metadata run succeeded. That head will not be rerun or described as qualified.
The next candidate needs an actual-main integration, composition review and
fresh exact-head checks. These two PRs are the bounded landing wave.

The main release failure also prevented later formal-report production and
promotion evidence. An older Aeneas snapshot-drift report needs its own exact
diagnosis before a repair claim. Pages deployment remains unavailable with a
404 configuration error. The revocation listener rejects an empty committed-
evidence value before mutation. These are retained unresolved dispositions;
no repository settings, trusted authorization or proof policies were changed.

## Auditor repair and CI speed publication (October 12 UTC)

The ledger now records **2,028 requirements**. All previous 2,025 requirements
and current-state records remain unchanged; three new rows account for the
REST compatibility repair, authenticated squash support and CI setup reduction.
The [repair evidence](audits/landing-auditor-repair-20261012.json) binds exact
commits, original failures, local results, independent reviews and retained logs.

CI speed PR [#1201](https://github.com/bb-connor/arc/pull/1201), head
`a2734def20c38f3cc6a02cec35dda64e99bbc5d3`, preserves fifteen fixture commands
in two setup groups. All fifteen facets and both npm installations passed locally.
Its starting staged diff exactly matches the committed candidate. Hosted checks
and timing remain pending; local aarch64 results do not establish x86_64 savings.

Auditor source `8324a2a704a26089763ffc9031515ff14f69ab5f` includes the compatible
REST pin and strict one-parent squash support alongside the existing two-parent
model. All 109 owning tests, sixteen focused tests, the complete security-contract
mutation suite and final document controls passed. Claude reviewed the design,
source and operator guide. Publication uses the separate
`fix/security-landing-auditor` branch; its PR number is assigned when this
committed checkpoint is published. These two candidates are the active landing
wave. Trusted-definition deployment remains a separate operational decision.
Neither repair changes #1160's historical incomplete qualification at merge.

## Foundation merged with qualification incomplete (October 11 UTC)

PR [#1160](https://github.com/bb-connor/arc/pull/1160) was squash-merged as
`28d826e3e6b73af22388fc4eb117b3d8184ba5cf` at `2026-10-11T23:08:37Z`.
The [post-merge audit](audits/foundation-postmerge-20261011.json) verifies that
its tree exactly equals source `29327c5d7cb9782e8ed72932e436a96bd21b0ea9`.
The source branch and `archive/pr1160-reviewed-29327c5d7c` remain preserved.
All **2,025 requirements** and their recorded acceptance obligations remain.

This was a bypass of the four-green landing bar. Cargo Vet and Cargo Deny
had passed; Build/lint, workspace, cognition and MSRV were still running.
Claude reports executing the temporary ruleset change and squash merge as
`bb-connor` after an owner instruction to merge immediately. Root independently
verified the merge and that ruleset `22033486` was active again, but did not execute
the ruleset change or declare the candidate qualified. Source-run
[38177003267](https://github.com/bb-connor/arc/actions/runs/38177003267)
and main-run [38183162158](https://github.com/bb-connor/arc/actions/runs/38183162158)
remain separate qualification records. Later success cannot establish that
checks passed before the merge.

The 57 retired foundation PRs have renewed preservation evidence: 54 heads
remain ancestors of the archived source; three have byte-identical full-index
patches in that history. Their original branches still point to the inventoried
heads. None of those 57 heads is an ancestor of the squash commit. Their landing
link is the verified source/merge tree identity, not invented main ancestry or
automatic closure of their review obligations.

The installed native recovery job `114591814902` passed on source `29327c5d7c`.
Both operator scenarios passed the unchanged ten-second policy, three successful
HTTP requests, eight verified receipts, replay and failure controls. This renews
that scenario only; the earlier failed run and broader latency, concurrency and
cold-state acceptance remain distinct. The audit retains the artifact and log
hashes.

Trusted-definition and authorization setup, incomplete Kani proofs and
operational acceptance remain open. The post-merge audit job failed before
executing its auditor because the pinned `c009ace` definition lacks the script.
Both automatic Kani lanes timed out in the weights determinism/shape harness;
those runs establish neither a proof nor a counterexample. The current native
MCP job did pass the repaired tombstone restart case (43 passed, one ignored),
and the FIPS smoke passed its exact 18-test crypto-wire inventory.

F038's performance follow-up remains open, but the later external-writer
omission claim was withdrawn: both the existing store regression and the
isolated indexed proposal's four controls reject external mutations through
the serving-owner `data_version` fence. This does not qualify the proposal's
funded or outcome-unknown query cost. F086, F070/F071, F041, F038 and F020 retain
their individual follow-up acceptance.

The next CI change targets shared pheromone compilation while preserving all
facet commands, environment coverage and failures. Critical run isolation stays:
PR-number-only cancellation would reintroduce F074's sticky authority revocation.
No repository variables, proof budgets, required tests or feature graphs were
changed by this reconciliation. The JSON `foundation_postmerge_20261011` record
is authoritative for the landing event. Per-requirement `merged: false` values
retain their earlier scoped acceptance state; they do not mean #1160 is open.


## Cognition CI extraction qualified privately (October 11 UTC)

The [extraction audit](audits/cognition-ci-extraction-20261011.json) records
reviewed source `326d10e667`. All **2,025 requirements** remain preserved.
The unchanged promoted-default suite runs in its own required parallel job.
The aggregate keeps its name and requires explicit success from build/lint,
workspace tests and cognition market tests. The other 48 build steps and all
11 unrelated jobs are unchanged. Selected-consumer traces justify the four
copied setup steps; existing native fixtures stay in their consuming jobs.

The Original workflow fails the new contract. All 13 affected contract
commands pass across Claude and Root, with exact input hashes and Python AST
equivalence for a comment-only correction. Root's composed checks and all 216
real Bash result combinations pass. No production Rust, test filter, feature
graph, serial profile, timeout, proof or authorization changes are included.
The timing estimate motivates splitting a near-ceiling serial job; it does
not establish a hosted pass or a sub-hour pipeline.

The census and MCP repairs are published at `66dc1bf22d`; their local evidence
remains scoped to its recorded source. Replacement hosted qualification,
the enforcing x86 MCP result and the exact-head landing handshake remain
pending. All cancelled predecessor jobs remain incomplete. Trusted setup,
open proofs and operational acceptance remain separately disclosed.

## MCP terminal handoff qualified privately (October 11 UTC)

The [terminal handoff audit](audits/mcp-terminal-handoff-20261011.json)
records source `7d08ffffc4` and all **2,024 requirements** remain preserved.
The repair makes the active-to-terminal map transfer atomic, retains the
same finalized diagnostic, and preserves denial and error reporting under
real clock and SQLite faults. Five genuine Original controls and the
separate overwritten-record Original fail as expected. The composed MCP
library passes **198 tests**, strict all-target Clippy and affected static
gates pass, and Root and Claude reviewed the source. The x86 enforcing
HTTP suite still requires successor hosted evidence.

Claude relayed the owner's October 11 20:38 UTC instruction to publish this
combined census/MCP repair as soon as local qualification passes, without
waiting for `07d780147c` Workspace/MSRV. This supersedes the earlier
four-results-before-push hold for this batch only. Cancelled predecessor
jobs remain incomplete evidence. The merge bar remains four green checks
on the replacement, classified other failures, closed source blockers and
answered review, followed by the agreed exact-head merge handshake.
Trusted setup, open Kani obligations, cold activation and wider native
latency/concurrency acceptance remain distinct from this source repair.

## Checkpoint reader census repaired privately (October 11 UTC)

The [census repair audit](audits/trust-census-repair-20261011.json) records
reviewed source `0f2aa61e41`. All **2,023 requirements** remain preserved.
Hosted Build/lint job `114547605359` and the unchanged local source reproduced
the stale reader census. One explicit sibling-module import keeps the new
keyframe/delta reader chain visible to the existing scanner; the matching
three-path inventory retains call multiplicity and the old history-reader
edge. Raw-input, SQL and framework debt and all scanner algorithms are unchanged.

The checker, all 63 calibration tests, formatting and strict owning store
Clippy pass. The final committed-source checker also passes after preserving
JSON key order. The proof-coverage metadata generator matches 65 rows and
179 artifacts; this runs no proofs. The audit scopes the ARM compiler evidence
and retains both the Original and reviewed source hashes.

Public `07d780147c` remains under qualification. Its separate MCP terminal
publication race is still being repaired, and the required workspace/MSRV
jobs continue to collect failures. This private repair supplies neither
hosted qualification nor merge readiness. The next publication must batch
all genuine failures and satisfy the existing four-check and review bar.

## CI extraction and FIPS inventory qualified privately (October 11 UTC)

The [CI batch audit](audits/workspace-ci-extraction-20261011.json) records
source `98a0e77ed3` with all thirteen affected contract commands passing, and
the independently reviewed FIPS delta `021a5b8b0d`. All **2,022 requirements**
are preserved, including the two new CI obligations.

The original full workspace command now has a parallel job with independent
runner preparation. All 49 other original steps and ten unrelated jobs remain
unchanged. The required `Build, lint, test` identity accepts only successful
build/lint and workspace jobs. Thirty-six real Bash result combinations and
setup/refusal mutations verify that boundary. No Rust source, test scope,
proof budget, authorization or repository variable changed.

The FIPS gate reproduced the genuine hosted inventory mismatch after two
passing tests. Adding the unreadable-current-key identity produces two exact
passes; the composed checker and nine owning mutation tests pass. Claude
approved both source changes. The full thirteen-command campaign belongs to
`98a0e77ed3`; focused delta checks belong to `021a5b8b0d`. Targeted actionlint
still reports the same pre-existing unsupported permission on both workflow
versions, so no global syntax pass is claimed.

The subsequent [fixture audit](audits/workspace-ci-fixture-followup-20261011.json)
records reviewed `cf8a092871`: two tuple additions restore the build/lint fixture
assertion, with a genuine refusal failure and fifteen passing owner tests.
Claude cleared the static delta sweep of 120 inventories across thirty files;
Root also matched five inventories against the actual compiled kernel test list.
Only replacement publication and hosted qualification remain pending. Public `5f5e522aa5` has green Vet/Deny and running Build/MSRV at
the audit snapshot; its FIPS failure has this qualified repair and its three
trusted-setup failures are classified. Earlier cancelled candidates supply no
pass. All review threads were answered at the latest refresh. The explicit
merge bar and postmerge/proof/product limits remain unchanged; the PR body
tracks the published SHA and Root waits for the owner's merge go-ahead.

## Reviewed replacement batch prepared (October 11 UTC)

The [terminal batch audit](audits/review-batch-terminal-20261011.json) records
reviewed source `eeca48528b`, terminal outcomes for all four predecessor
checks and every unsuccessful job classification. Predecessor `9e9cf98942`:
Build, lint, test: CANCELLED; MSRV build and test: CANCELLED; cargo-vet (locked supply-chain audit): SUCCESS,SUCCESS; cargo-deny (supply-chain bans/advisories/licenses): SUCCESS. All **2,020 requirements** remain preserved.

Claude cancelled the old run after relaying Connor's October 11 17:38 UTC
instruction to publish the replacement. Both cancelled logs retain passing
test progress without a failed test summary. These incomplete results establish
neither success nor a runner stall. The replacement still needs all four checks
green.

The four exact-head findings and static checker drift have locally qualified,
reviewed dispositions. Eight final assembled static checks pass; the checkpoint
runtime and metadata evidence also passed independent file/hash review. The
predecessor installed native operator scenarios pass their unchanged ten-second
fence, separately from broader capacity and latency acceptance.

This is the qualification record prepared before the replacement publication.
The PR body identifies its published SHA. Its exact hosted checks, subsequent
review and explicit user merge go-ahead remain required. The weights proof
timeout remains distinct from the accepted attestation residual; trusted setup,
cold-state activation, broader native latency/concurrency and missing legacy
debit recovery remain open. No authorization or proof budget was changed.

## Checkpoint delta repair qualified privately (October 11 UTC)

The [checkpoint audit](audits/checkpoint-delta-20261011.json) retains the
Original growth failure, the reviewed v2 delta implementation, exact refusal
controls, composed owner/cadence tests, strict lint and source-inventory
controls. Keyframes preserve v1 bytes; every delta authenticates its added
rows and exact removals, and archive validation checks superseded deltas.
Producer and reader share the row and byte reconstruction bounds.

The factor-two bound covers row payloads, with record overhead stated
separately. Retained storage includes each forced full keyframe, and dirty-table
hashing across historical images can still have quadratic CPU cost. No general
linear-CPU, unlimited-capacity or production-readiness claim is made.

All four exact-head findings now have source-scoped dispositions and evidence.
The prepaid item confirms quarantine without adding an authenticated recovery
path for missing historical debit. The static CI contract repair is also
qualified. All **2,020** requirements remain preserved; direct keyring and
prepaid source-repair links are now populated from their existing audits.

The public candidate remains `9e9cf98942` until the one reviewed replacement
push. Exact hosted checks, failure classifications, review response and explicit
user merge authorization remain required. Historical snapshots below retain
the observations made before this qualification.

## Legacy prepaid quarantine qualified privately (October 11 UTC)

The [periodic recovery audit](audits/legacy-prepaid-periodic-control-20261011.json)
records source **`51ccfee5a6`**, **42 passing payment-recovery tests** and strict
kernel lint, with Claude's source approval. The new control models the exact
settled revision used by the two real SQLite migration/backfill controls.
Recovery reports `LegacyPaymentAmountAbsent`, retains liability and makes no
new rail calls or tool invocation. The initial startup-latch fixture failure
remains recorded. This confirms existing quarantine behavior; it does not add
an operator recovery path for an unauthenticated missing original debit.

Checkpoint authentication and persisted resource bounds remain the unfinished
source repair in the current batch. Keyring, compaction, static CI contracts and
the prepaid control are qualified privately. All **2,020** ledger requirements
are preserved. Published `9e9cf98942` still awaits Build and MSRV; Vet and Deny
pass, and its eight unsuccessful jobs are classified. No replacement has been
pushed and no merge readiness is claimed.

## Current signing identity qualified privately (October 11 UTC)

The [keyring audit](audits/keyring-current-selector-20261011.json) records
source **`b4af756f20`**, the genuine rotation/poison Original, **73 passing
composed owner tests**, the final panic-assertion renewal and strict all-target
lint across the four owning crates. Current key selection fails closed;
governed trust and issuance, forwarding wrappers and reputation receipt trust
use that boundary. Compatibility identity accessors remain explicit.

Compaction, keyring and the static CI repair are source-qualified privately.
Checkpoint reconstruction/storage controls and the corrected **periodic**
legacy-prepaid recovery control remain in progress. The first prepaid test
reused an already-reconciled startup runtime; its failure is retained as a
fixture defect. No unknown original debit may be replaced with budget exposure.
All **2,020** requirements and historical observations are preserved.

Published **`9e9cf98942`** still awaits Build and MSRV; Vet and Deny pass.
Eight unsuccessful jobs are classified, including repeated weights proof
exit124 in **114471420943** and **114471511741**. That additional proof residual
remains distinct from the accepted attestation-only item. The reviewed early
static formal guard **`69c192e131`** catches the repaired comment-contract drift
before compilation. No replacement push, merge readiness or merge authorization
is claimed by this local checkpoint.

## Compaction and static CI repairs qualified privately (October 11 UTC)

The [repair audit](audits/compaction-static-repairs-20261011.json) records
**23/0 compaction tests**, strict all-target store lint, and independent
approval of the production repair and final deterministic fixture. The final
fixture fails against original `9e9cf98942` production and passes with
`14d2f8c935` plus `4180df8fb7`; unchanged first-row refusal remains tested.
The initial compile error, zero-test filter and random-namespace fixture
failure are retained separately. They are not passing qualification evidence.

The same audit records approved static contract repair **`7f9273387b`**,
8 passing structural checks and three rejected contract mutations. These two
requirements are source-qualified, with hosted replacement acceptance pending.
The other three review obligations remain in progress. All **2,020** ledger
requirements are preserved. Published `9e9cf98942` is still under CI, and no
merge readiness or authorization is claimed.

## Exact-head review and CI repair intake (October 11 UTC)

Published candidate **`9e9cf98942`** is under hosted qualification. Its new
[review](https://github.com/bb-connor/arc/pull/1160#issuecomment-6109135494)
adds four P2 obligations: current signing-key refusal, compaction cursor
progress, checkpoint archive growth, and exact legacy prepaid quarantine.
The [intake](audits/exact-head-review-intake-20261011.json) and
[execution plan](../superpowers/plans/2026-10-11-pr1160-exact-head-review.md)
record ownership and acceptance. All **2,015** prior requirements and states
are preserved; the four findings plus one CI contract repair bring the ledger
to **2,020 requirements**.

Compaction has a genuine final Original failure and **23 passing repaired
controls**; strict owner qualification and final fixture review remain pending
at intake. The static drop-guard contract repair **`7f9273387b`** passes all
8 structural checks and three negative controls, with independent approval.
It addresses hosted jobs **114474338636** and **114471421192** without changing
model behavior or executing proofs. Keyring and checkpoint repairs and the
settled legacy-payment control are in progress on isolated producer branches.
The existing authorization failures remain classified prerequisites.

These obligations are open until their final acceptance is recorded. The
candidate is **not merge-ready**; exact replacement checks, review and user
merge authorization remain required.

## Complete predecessor CI results and final fixture repair (October 11 UTC)

All four required checks on `36d77fe276` have reported: Vet and Deny pass;
Build fails on the repaired metadata drift, and MSRV job **114427678978**
reports exactly two failed targets after its full `--no-fail-fast` workspace
invocation. Market admission is repaired in `336f65214a`. The remaining
load-generator fixture is repaired in **`016d3a2cde`**: boot a valid capability
lifetime, then exercise the runner with the same `u64::MAX` duration and exact
`DurationTooLong` assertion. No production code or budget changes.

The [terminal audit](audits/msrv-terminal-repair-20261011.json) retains the local
Original failure, all-target owning **24/0**, strict lint, independent source
review and equivalence between the tested worktree and committed source.
Formatting and Rust hygiene pass. The failed MSRV command did not execute its
later formal-diff/WASM commands. Aggregate job **114469250733** also fails its
known missing committed-evidence prerequisite; it adds no independent source
failure. All **19** failed or cancelled jobs are classified, with none unclassified.

The ledger preserves **2,015 requirements**, including the new fixture obligation
and every earlier record. Publish one reviewed replacement, require its four
checks green, classify other results and refresh answered threads. The additional
weights proof residual still needs ordinary CI evidence or explicit user
acceptance; trusted setup and operational prerequisites remain disclosed.
Hosted replacement qualification and user merge authorization remain outstanding.

## Published native recovery qualification (October 11 UTC)

The [hosted native audit](audits/native-recovery-hosted-20261011.json) records
successful installed recovery on public `36d77fe276`, executed as merge `273c39c26e5e`
with an identical source tree. Job **114440578983**, run **38125088506**, passes
native baseline, interrupted/recovered, unknown-outcome refusal, operator and
repository-operator scenarios. Root independently verifies all **33 receipts**
from the five trajectories against their recorded fixture signer pins.

The operator qualifier, broker campaign and workflow are byte-identical to the
failed `ddb7cad006` source. The model broker fence remains **10,000 ms**; the
qualifier still requires first-attempt completion, three successful model calls,
eight receipts, correct cost and replay without redispatch. Both operator export
costs are **0.00108**. Failure diagnostics added to the native qualifier preserve
its acceptance assertions. This closes the observed native-trajectory evidence
gap on this published source. The old failed run remains failed.

The ledger still preserves **2,014 requirements**. Two existing current states
now point to this hosted evidence, retaining their prior states. This is not a
latency-percentile or load qualification: archive/open-time capacity, cold-state
activation, broader concurrency and trusted-controller evidence remain open.
The conditional optimized-native job was skipped. Four required checks and
relevant native renewal on the final replacement, answered threads and user
merge authorization remain necessary. MSRV on public `36d77fe276` is still active.

## Required CI repair and terminal local preflight (October 11 UTC)

The [required CI preflight audit](audits/required-ci-preflight-20261011.json)
records reviewed source `0df8edfaa1` and preserves **2,014 requirements**.
Seven earlier repair states now explicitly record their publication in
`36d77fe276`; their previous values and all 2,009 earlier requirements remain.
Public `36d77fe276` passes Vet and Deny, fails Build on stale model metadata,
and still awaits MSRV. No replacement hosted pass is claimed.

The staged batch renews eight reviewed model anchors, records the existing
timing boundary, moves metadata checks early, restores the specific weak-owner
refusal before strict signature verification, and refreshes the adapter
mediation inventory. Model actions and strict signature verification are
unchanged. Claude approved all four commits. Final composed renewal passes
eight checks, including market admission **55**, strict all-target owning lint,
adapter mediation, model mirrors **255**, coverage **65 rows / 179 artifacts**,
formatting, CI contracts and Rust hygiene.

The earlier local sweep also passes workspace build and strict lint, product
launch checks after their prerequisites, portable consumer controls and optional
feature phases. Failed originals remain failed. Local ARM cannot qualify the
Linux x86 enforcing-host cases; five live conformance targets refused missing
enforcing-host material. These require hosted evidence. The audit records local
tool/platform differences and the interrupted supplemental run separately.

All 17 failed or cancelled jobs observed on `36d77fe276` are classified. The
non-required results remain distinct from passes:

- Controller `114427666485`, adversarial `114429188337` and real Linux
  `114429188368` stop at the stale `d0496c14d824` authorization boundary.
- Active defense `114429188392` stops at the Temporal runner checksum: executed
  trusted definition `8e689abfa757` expects `f91b0a9a91fc`, while the candidate
  runner and current workflow pins use `f46d39d0265e`. Earlier gates pass; this
  failed job does not qualify Temporal execution. Required Build used the current
  pin and passed its Temporal step before the separate model metadata failure.
- Both mandatory weights jobs, `114427953778` and `114427679001`, time out as
  described below. Neither establishes a proof or a counterexample.
- Fuzz sampling `114428079323` is cancelled at the 75-minute job limit after
  compilation consumes 70 minutes 20 seconds. Completed targets find no crashes;
  the full sampling obligation is incomplete. No budget increase is made.
- Nine redundant C++/Swift jobs are cancelled. Equivalent retained push runs
  `38125082335` and `38125082345` pass; their source trees and job commands match.
  The cancelled jobs themselves remain cancelled.

The additional P3 [fuzz selector transport follow-up](../operations/testing/continuous.md#observed-selector-limitation-october-11-2026) records a dropped variable at the nested builder boundary. It causes full-inventory builds for subset requests; this full-33-target candidate loses no selected targets. It stays in the existing security follow-up track, with no additional PR or sampling waiver.

The mandatory weights SHA-256 determinism/shape proof timed out in both automatic
jobs at its unchanged budget. It remains **unproved and not owner-accepted**;
the earlier attestation-only amendment does not cover it. The next ordinary
candidate CI may supply evidence; otherwise explicit user disposition is needed
for this additional residual. No manual proof campaign or waiver is introduced.

Wait for all four current required checks, batch genuine failures into one
replacement, obtain four exact-head green checks, classify other results and
answer review threads before requesting merge authorization. Trusted workflow
authorization/evidence, the accepted attestation residual, operational cold-state
activation and native latency/concurrency remain separate post-merge obligations.

## Final local replacement qualification (October 11 UTC)

The [final clock and readiness audit](audits/final-clock-readiness-20261011.json)
supersedes the in-progress statuses below. The ledger preserves **2,009
requirements** and every earlier observation. All source repairs through
`45aa2dd5a0` have independent review. This is local qualification; publication
and exact-head hosted qualification remain pending.

The final changed-boundary renewal passes ordinary clock controls **3**, durable
timing controls **10**, writer seed controls **2**, runtime-harness owner **22**,
CLI proof contracts **147**, and strict all-target affected-owner and all-feature
broker lint. Formatting, file/clock/regression inventories, negative assertions,
ledger and CI contracts pass. Locked Vet, Deny and dependency graph gates pass;
the local graph preflight does not repeat the hosted fork cryptographic builds.

The full predecessor kernel campaign remains **1,919 passed, one failed, two
ignored**. Its only failure exposed an unnecessary clock read on a completed
ordinary value. The reviewed repair preserves signed cost/receipt behavior and
requires measured time for streams and durable outcomes. The unchanged durable
timing path also passed the predecessor's required serial native **13** tests.

Writer startup now uses the existing bounded readiness barrier. Its producer
passed **48 concurrent generations**, with zero writer refusals and identical
215-file output trees independently verified by Root. This source-backed race
repair does not prove the historical uninstrumented refusal cause. C2/C6 owed
Original evidence is complete with exact restored-source scopes and invalid
earlier runs retained separately.

One batched push, four required exact-head green checks, classified other
failures, answered threads and the user merge go-ahead remain. Authorization,
committed Linux evidence, open proof qualification, cold-state activation and
native latency/concurrency acceptance remain disclosed post-merge obligations.

## Terminal owner evidence and clock repair (October 11 UTC)

The [terminal owner audit](audits/terminal-owner-renewal-20261011.json) updates the
current states while preserving every earlier requirement and observation. The
ledger contains **2,008 requirements**, including one named P3 native-conflict
diagnostic follow-up in the existing security track.

The injected-clock repair is source-reviewed. Its producer passes all ten fault
controls, strict lint and the proof-parity contract. All **48 concurrent generated
fixture trees** independently hash to the same prior healthy fixture. Root's
strengthened hold/quota/replay and timer-calibration assertions are approved;
final owning qualification on `66d4568ab7` is running. A separate intermittent
writer startup refusal still needs its actual health-error classification.

The `9196515b30` focused campaign retains ten passing phases and one failed extra
eight-thread native phase. The actual portable gate includes **13 passing serial
native tests**; the separate debug/load diagnostic reproduces five fail-closed
capture conflicts after fence expiry. This classifies that measured failure but
does not close native latency or concurrency acceptance. No fence budget changed.
Mobile all-targets **62 tests and strict lint pass** on the host. C1, C3 and C5
Original/mutation packets are retained; corrected C2/C6 Originals remain pending.

Public `974f22914b` still fails Build and MSRV; Vet and Deny pass. One batched
replacement, four exact-head required green checks, classified failures, answered
threads and explicit merge authorization remain. Trusted authorization/evidence,
open proof gates, cold activation and native operational acceptance remain separate.

## Focused renewal and proof-clock correction (October 11 UTC)

The ledger now contains **2,007 requirements**, retaining all 2,005 previous
requirements and observations. The [renewal audit](audits/focused-renewal-and-proof-parity-20261011.json)
records five completed owner phases on `9196515b30`: expiry 3, issuer 30,
authority/custody 88, reservation 6, and snapshot 151 passing tests (seven
snapshot campaigns remain ignored). The cold duplicate oracle detects the
removed guard; restored cold 26 and strict store lint pass on byte-identical
store source. These results preserve the earlier failed broad campaigns.

Proof parity is now causally explained: ambient elapsed time enters signed
outcomes despite an injected fixed clock. Claude owns both Rust paths and
clock-failure custody controls; Root's reviewed CI scanner detects both current
sites. A separate writer startup denial remains cause-unconfirmed and must be
classified from its actual health error, not speculative SQLite retries.

The private candidate is still under local qualification. CLI/broker/native and
strict phases remain active. Public `974f22914b` remains failed; all 33 unresolved
review threads are answered. One replacement push, four required exact-head
green checks, classified failures and explicit merge authorization remain.

## Owner renewal and fixture corrections (October 11 UTC)

The [owner renewal audit](audits/owner-renewal-followup-20261011.json) preserves
terminal outcomes and source-reviewed repairs through 70bf8863d4. The ledger now
contains **2,005 requirements**. The new snapshot-count fixture row and two
updated current states preserve every earlier requirement, source and
observation, including the previous state values.

The store owner on e4bc85e479 finished **2,404 passed, two failed and 13 ignored**
at the top level; a nested subprocess control passed separately. The failures
were the reservation fixture's mismatched authority time and a count observer
reading intentionally damaged custody. The unchanged custody verifier refused
correctly. Both fixture corrections retain their safety assertions and require
focused renewal. Strict all-target lint passed for the six owning packages on
that predecessor.

The native trace also caught a marker being observed before its bytes were
written. The reviewed fixture now publishes both markers atomically. Separate
capture-deadline failures predate the staged history-checkpoint correction;
final native serial and parallel acceptance is pending. The proof-fixture hash
mismatch remains under diagnosis. These local results do not establish hosted
qualification or production readiness.

## Composed owner and fourth-review checkpoint (October 11 UTC)

The [follow-up audit](audits/review4-followup-20261011.json) records source-reviewed
R4-001, R4-002 and R4-004, the repaired authority-relay fixture, and a named P3
diagnostic follow-up in the existing sequential security track. The ledger
contains **2,004 requirements**. All 2,002 earlier requirement records and all
historical observations remain; the three updated current states retain their
previous values in the new observation.

The composed control-plane campaign on `e4bc85e479` remains **failed**: 1,968
passed, three failed and one was ignored. The failures are the two relay fixtures
(repaired at `0c66d0ccfc`) and the issuer drain race (repaired at `d3669ed272`).
The production custody-election and native cadence controls passed. Neither
that result nor the twelve cached serial broker passes closes native latency,
the parallel callback failures or full production readiness.

The expiry-lock repair at `00b23066f1` and cold duplicate oracle still require
their recorded runtime/mutation evidence. The helper inventory has independent
source/evidence approval. The proof-package hash mismatch remains under diagnosis.
The public head remains `974f22914b`; one replacement push, four required green
checks, classified other failures and answered review threads remain outstanding.

## Fourth repair-delta review (October 11 UTC)

The [fourth review](../history/reviews/2026-10-11-pr1160-review4/findings.md) adds three
P2 obligations and one P3 oracle gap. The [intake audit](audits/review4-intake-20261011.json)
records all four and preserves the 1,998 earlier requirements, for **2,002 total**.
Claude is repairing the final trusted-time sample taken before a blocking registry
lock. Root fixed the helper inventory and passed its focused and full parent
selftests. The issuer FIFO observation race is source-repaired; its runtime
renewal is pending. The cold-map duplicate oracle now keeps a valid five-row
shape, with runtime and mutation evidence still pending.

The issuer test uses a spare test-only queue slot for the observation marker;
production capacity, deadlines and no-start assertions are unchanged. This
accepted alternative and the review's original recommendation both remain in
the audit. No review obligation is silently dismissed. The public head remains
`974f22914b`; local composition, exact-head hosted checks and explicit merge
approval remain outstanding.

## Required CI terminal results and repair batch (October 11 UTC)

All four required checks on published `974f22914b` have reported. Cargo Vet and
Cargo Deny passed. MSRV and Build/lint/test failed on the same stale command
expectation, already repaired privately at `5955d1cc6a`. Build completed 114
structural gates with 113 passing and only that expectation failing. It did not
reach workspace compilation or tests. The [terminal CI record](audits/required-ci-terminal-20261011.json)
preserves the job IDs and downloaded log hash.

The replacement now includes locally qualified directory-scan/open, temporal
correlation, blocking adapter, Go preflight and relay repairs. The relay's final
composed package passed 299 tests and Ruff; four live-sidecar cases remain
unavailable. The [component audit](audits/review2-local-components-20261011.json)
and [Cage audit](audits/review2-cage-qualified-20261011.json) distinguish genuine
Original failures, repaired results and native limitations. Descriptor custody
repairs passed their native Darwin controls and six-command Linux qualification;
the [native audit](audits/review2-native-qualified-20261011.json) preserves source
overlays, all artifact hashes and earlier failing runs. Other confirmed
review items remain in assigned repair lanes. The canonical count is now **1,998**, including the later R3-001 review finding;
all 1,997 earlier requirements and their historical evidence remain preserved.

The bounded tree-copy repair is locally qualified, including the stalled-pipe
regression found during review. Its [audit](audits/review2-tree-qualified-20261011.json)
retains both failures and the passing final runner/helper checks. The [composed structural audit](audits/review2-composed-structural-20261011.json)
records the passing full CI-contract mutation suite, 51 actual temporal tests
and strict owning lint. The later one-name threshold enrollment has its own
focused contract probes. The [throttle audit](audits/review2-throttle-qualified-20261011.json)
records 18 focused controls, 85 security-kernel tests, 1,668 kernel tests,
59 actual PQ threshold tests and strict owning/downstream lint. The old
58-name inventory refuses that output; the updated inventory accepts it.
Temporary runner and initial test-fixture lint failures remain recorded.

The [runtime JSON audit](audits/review2-runtime-json-qualified-20261011.json)
records both overflow Originals, 309 library/integration tests, Criterion smoke
and strict owning lint. The initial benchmark-wrapper failure remains recorded.

The [repair-delta review](../history/reviews/2026-10-11-pr1160-repair-delta/findings.md)
found one new P2, R3-001: capacity refusal could be omitted from a relay capture
that later reported complete. Its [intake](audits/review3-intake-20261011.json)
preserves that finding. The [repair audit](audits/review3-relay-qualified-20261011.json)
records the genuine refusal/drain Original and a bounded sticky omission marker.
The composed package passes 299 tests plus Ruff; four live-sidecar cases remain
unavailable. Both R3-001 and the related R2-009 capture state are locally qualified.

The [source composition audit](audits/review2-source-composition-20261011.json)
records independently reviewed repairs for R2-002, R2-003, R2-008, R2-018,
R2-023 and R2-025. Their source is integrated privately; final owning tests,
strict lint and retained Originals remain the acceptance boundary. The related
signing-custody election correction is also staged with source approval and
runtime evidence pending. The [issuer fetch composition](audits/review2-issuer-fetch-composition-20261011.json)
now includes the reviewed DNS-through-decode deadline and bounded worker repair.
Queued expired receipt jobs are refused under the recorded scope decision;
started writes continue. Original/runtime and strict acceptance remain pending.
The worker cap does not hard-cancel a stuck transport, and initial Tokio queue
time remains outside the fetch deadline.

The [second source composition audit](audits/review2-source-composition-wave2-20261011.json)
adds reviewed custody reclamation, repeated-effect simulation, Anthropic ingress,
Start authority-pin forwarding, successor channel reservations and mobile grant
refusal. Their production changes are privately integrated; runtime and hosted
qualification remain pending. The corrected kernel-core library passes all 90
tests, with its two earlier fixture failures retained.

The [decoy recovery audit](audits/review2-decoy-qualified-20261011.json) records
authenticated staging, writer serialization and explicit inherited-descriptor
unlock. Linux passes 64 owning tests, strict lint and all 108 deception controls.
Native macOS passes 70 executions, ten full parallel reruns and strict lint.
Earlier failures and the recorded-clean native source boundary remain explicit.
A later structural check found the new staging domain outside the existing
NUL-terminated naming convention. Its tag is corrected and the unchanged domain
check passes. The [native domain renewal](audits/review2-decoy-domain-renewal-20261011.json)
verifies a matching source overlay with 70 passing executions, five additional
full reruns and strict lint. Linux owning, strict and deception-boundary renewal
of those new bytes remains pending.

The [native checkpoint composition](audits/native-checkpoint-cadence-composition-20261011.json)
changes the maintenance trigger from twenty events to five. Independent review
approves the source and its corrected sequential-bound wording. It does not
bound later concurrent appends or snapshot/archive size. Exact producer renewal,
composed owning tests and actual native 10-second acceptance remain open; no
policy fence was extended. The older lifetime-scan and size-aware cadence work
remains preserved for separate reconciliation.

The [native cold-map preparation audit](audits/native-cold-map-preparation-20261011.json)
records 26 passing controls, six runtime-killed mutants, strict lint and
independent review of the authenticated copy-on-write map. It is registered only
for tests. Durable persistence, trusted-root attachment and atomic production
activation remain open, so cold-state capacity and G5 readiness are not closed.

The [composed owner checkpoint](audits/review2-composed-owner-checkpoint-20261011.json)
records the terminal `cf46d03851` run: kernel-core 90 pass, API Protect 280 pass,
and separately classified broker/CLI failures. The CLI has 70 unavailable native
platform tests plus two fixture failures. Portable native-broker capture/handoff
failures are distinct and remain under investigation; a controlled umask022
replay still fails. Reviewed orphan/export fixture repairs and equivalent Clippy
simplifications await their composed renewals. The next control-plane/store and
deception owner train runs independently on `e4bc85e479`.

Publication is held for the remaining confirmed repairs and local composition
gates. Exact-head hosted qualification, documented readiness residuals and
Connor's explicit merge go-ahead remain outstanding.

## Second review repair intake (October 11 UTC)

The canonical ledger now records **1,997 requirements**. All 1,969 earlier
requirements, source records and current states are preserved. The [intake audit](audits/review2-repairs-20261011.json)
adds the 25 findings against frozen `974f22914b`, the sibling resume-key ACL
finding, and two observed CI/native build prerequisites. Confirmed defects are
assigned for repair, including those inherited from `main`; intake is not closure.
The [repair plan](../superpowers/plans/2026-10-11-pr1160-review2-repairs.md) maps ownership
and the required reproduction, implementation and verification boundaries.

The Go size preflight, required MSRV command expectation and macOS CLI dependency
are privately staged with their stated local evidence. Other repairs are in
isolated lanes pending owning qualification and composition. The public branch
remains `974f22914b`: Cargo Vet and Cargo Deny passed, MSRV failed on the repaired
expectation, and Build/lint/test is still running at this checkpoint. Its receipt
Kani timeout matches the unchanged harness passed by the private repair below.
Broader proof, cold-state and native readiness remain separately open.

The replacement still needs four green required checks on its exact head,
classification of all other failures, answered review threads, and Connor's
explicit merge go-ahead. No landing, production activation or release readiness
is claimed by this checkpoint.

## Receipt mismatch proof repair (October 11 UTC)

The private staging branch now contains encoder repair `2deed48089`, with
**614 owning and 152 downstream tests passing**, strict lint, wire compatibility
and no-default-feature checks. It builds one owned string from the same checked
ASCII pairs used by the borrowed encoder, avoiding a redundant UTF8 scan.

The unchanged receipt-mismatch harness passed locally with Kani 0.68 on aarch64
in 154.758 seconds: zero failed safety properties, 5,608 successful properties,
388 unreachable properties, both unwinding checks successful and the named
completion witness reached. Its original domain, bounds and 1,800-second limit
remain enforced. The [audit](audits/receipt-mismatch-proof-cost-20261011.json)
preserves the earlier hosted timeout and the exact source and evidence hashes.

All **1,968** earlier requirements, source records and current states remain
unchanged, for **1,969 requirements**. In particular, broader
**KANI-PROOF-QUAL remains OPEN/UNPROVED**. This repair is locally qualified in
private staging; published `974f22914b` remains frozen for its hosted checks.
A replacement batch still needs exact-head qualification and Connor's explicit
merge go-ahead. No merge or release readiness is claimed.

## Required CI proof-room fixture (October 10)

Source `4ba33a6cc48c746ae921dd2e685527f0760dbcb8` corrects the shared proof-room test graph with
the canonical schema identifier and an empty edge array. The negative merge
assertions and production validator are unchanged. The Original reached a
missing-schema refusal before its intended assertions; the repaired owning
library passes all 109 tests, with three focused green runs and strict lint.

The [fixture audit](audits/required-ci-proofroom-followup-20261010.json) retains
exact sources and evidence. All **1,967** earlier requirements, sources, states
and historical observations remain unchanged, for **1,968 requirements**. The
queued hygiene/reporting repairs remain part of the same replacement batch.
Exact-head hosted qualification and Connor's merge go-ahead remain outstanding.

The renewed request to investigate disclosed readiness gaps is being executed
in isolated native, signing-custody, cold-state and proof preparation lanes.
Their classification or preparation does not close them. Trusted activation
still requires genuine protected landing and captured evidence; no variable,
authorization or proof result is substituted for those prerequisites.

## Required CI hygiene follow-up (October 10)

Source `058888287f7a15b861c8fd55e17a96d5ee7b57f0` repairs the test-file size failure on candidate
`4339c98366b5b5e5276e7777db0ebb149871346e`. The existing 3,272-line cap remains enforced;
health helpers move to a private test module with every assertion and test name
preserved. The owning cluster binary passes (8 passed, 0 failed, 3 pre-existing
ignored), strict CLI test lint passes, and structural checks pass. Both workspace
CI test commands now collect all failing targets with `--no-fail-fast`, while
retaining failure exit status, test selection, timeouts and environment controls.
The full CI-contract mutation suite and independent review pass.

The [follow-up audit](audits/required-ci-hygiene-followup-20261010.json) pins those
results. All **1,965** earlier requirements, sources, current states and historical
observations are preserved; the ledger now contains **1,967 requirements**.
Hosted acceptance remains pending on the successor head. The four-check merge
bar, answered-review requirement, explicit Connor merge go-ahead and documented
post-merge obligations below remain in force. No release readiness is claimed.

## Required CI replacement (October 10)

Source `bc4e214f640dc3774e34dbb25c2c20a7a54d2f5a` carries 7 bounded CI repair obligations.
The [replacement audit](audits/required-ci-replacement-20261010.json) records
Original failures, exact source fingerprints, focused local verification,
independent review and the original required check statuses at capture. All **1,958**
previous requirements, sources and current states are preserved; the ledger now
contains **1,965 requirements**. No production authority, timeout,
dependency budget or test inventory enforcement was relaxed.

At this checkpoint, the original Build/lint/test job is still running, MSRV failed
on the repaired fixture, and Cargo Vet and Cargo Deny passed. Publication waits
for all four original jobs to finish so any further genuine failures join the
same replacement push.

The MSRV fixture retains the original late-leader topology and budget snapshot
assertions. It explicitly checks HTTP 503 when the elected leader lacks signing
custody while independent budget replication continues. The failed-profile
artifact repair improves native recovery diagnostics; it does not itself repair
that runtime failure. The broad local library campaign was deliberately cancelled
to prioritize MSRV, so its partial passes are not a workspace pass.

Native recovery remains a classified, unresolved capture-deadline failure.
Deterministic local controls verify fail-closed refusal; the cause of the hosted
delay remains unmeasured. It must be disclosed separately in the readiness report.

The foundation merge bar is four required checks green on the exact replacement
head, every other failure classified, and review threads answered. Root reports
that state to Connor and Claude, then waits for Connor's explicit merge go-ahead.
Stale controller/enterprise authorization, the absent committed Linux evidence
variable, unproved Kani qualification and cold-state readiness remain documented
post-merge obligations. Foundation landing grants no preview or release readiness.

## CI repair checkpoint (October 10)

The candidate source is `53f4d394254f3179231e4639a35e774bb6fb3461`. Eight narrow CI repairs are integrated:
stub comment, exact flow and crypto test inventories, reviewed lockfile pins,
bounded-token copy classification, checked export byte arithmetic, the existing
snapshot-directory identifier, and removal of an unnecessary privileged
dependency with byte-identical encoding. The [checkpoint audit](audits/ci-repair-checkpoint-20261010.json)
pins their Original failures, component checks, native reviews and local gates.
The ledger preserves all **1,950 original requirements** and appends eight CI
obligations, for **1,958 total**. Eight earlier current states are archived before
recording completed bounded local acceptance and the explicit unverified proof-cost delta.

Published `b9a43b2995` is withdrawn as a landing candidate after genuine hosted
scanner and inventory failures. Its 385 Rust and 469 Python passes, strict
four-crate lint and scoped independent review remain valid bounded evidence.
The one-hour broader workspace attempt expired during compilation and reached
no tests. All five remaining obsolete workflows were cancelled; their original
failed jobs and cancellation-induced aggregate failures remain distinct.

The replacement still requires final local gate acceptance, scoped independent
integration review, four exact-candidate protected checks and normal protected
merge. Kani remains OPEN/UNPROVED. Authenticated cold state remains OPEN P1 and
blocks G5 preview. Trusted35, dedicated App and native/cold release evidence
remain separate postmerge/pre-release obligations. No full-workspace, proof,
hosted, merge or release-readiness claim follows from this checkpoint.

## Final hosted review repairs staged (October 10)

All six reported repairs are composed at `274d5a6eeffc22c0e52e98d962f641e46b40c7a9`, with genuine Original
regressions and component evidence in the [repair audit](audits/github-final-review-repairs-20261010.json).
The ledger retains **1,950 original requirements** and their history. Seven
current states are updated: the six recent findings and the matching inherited
payment-token obligation from PR #956, now assigned to foundation PR #1160.

Local component results are 78 security-kernel tests with strict lint, 276
settlement tests, seven runtime/reference-tool focused tests, and 469 Python
tests without failures or skips. The exact composed four-crate suite, remaining
strict checks, static gates and independent final review are pending. Earlier
failed or cancelled campaigns remain recorded separately. Published `fd82f2f247`
remains withdrawn until a qualified replacement is published.

Four protected hosted checks and normal protected merge remain mandatory.
Kani is OPEN/UNPROVED; cold-state remains an OPEN P1 blocking G5 preview. No
full-workspace, proof completion, hosted qualification or release readiness is
claimed by this source checkpoint.

## Final hosted review intake (October 10)

The ledger now preserves **1,950 requirements**, including six new findings from
[the exact-head GitHub review](https://github.com/bb-connor/arc/pull/1160#issuecomment-6095802690).
Published `fd82f2f247` is **withdrawn as a landing candidate**. Its 936 control-plane
and 31 distinct CLI passes, one existing ignored case, strict lint, formatting,
nine static gates and scoped independent review remain valid bounded evidence.
They do not close the new payment-token P1 or the five reported P2 obligations.

The [intake audit](audits/github-final-review-intake-20261010.json) records their
source pins, repair contracts and retained hosted failures. Isolated lanes now
own the six repairs. All earlier requirement objects and current states remain
unchanged; the new rows are repair-in-progress. The obsolete hosted runs were
cancelled to avoid spending another full cycle on a withdrawn source.

A replacement requires Original regressions, owning strict checks, independent
review and exact-source qualification before publication. Four protected hosted
checks and normal merge remain mandatory. No merge, full-workspace pass, proof
completion, preview or release readiness is claimed.

## Final repair components (October 10)

The ledger preserves **1,944 requirements**. The budget projection and CLI
owner-custody repairs are integrated and independently source-reviewed.
CLI has 31 focused passes and one ignored case before an unchanged test-module
move; budget has 59 passes before six reviewed test-only style substitutions.
Both final sources pass strict lint. Final composed runtime remains pending.
The [component audit](audits/final-repair-components-20261010.json) records
four further CLI review findings, their repairs, and all prior failed evidence.
Native Windows execution remains unverified.

Published `633cf1d2f6` remains withdrawn. Replacement publication requires the
frozen 98-control composition, metadata checks and independent delta review;
landing still requires four protected exact-source hosted checks. No merge,
full-workspace pass, proof completion or release readiness is claimed.

## Final repair review intake (October 10)

The ledger preserves **1,940 requirements**. The two control-plane fixture
repairs are integrated with local evidence. Independent review and local tests
identified three additional production obligations in the budget and CLI repair
batch, plus five signed-read fixture preconditions. Their exact sources,
Original failures and remaining acceptance are in the
[repair review intake](audits/final-repair-review-intake-20261010.json).

Published `633cf1d2f6` remains withdrawn. Existing certification now passes
13 tests with one ignored on the unpublished CLI component, but its nine new
custody tests failed on an invalid shared fixture before exercising their
intended boundaries. Those failures remain retained and require corrected input
and a new run. No replacement candidate, hosted qualification or merge is claimed.

## Candidate withdrawn; local repairs in progress (October 10)

Published `633cf1d2f6` is **withdrawn as a landing candidate**. On its identical
runtime source, the bounded control-plane campaign passed 921 tests and failed
three; CLI certification passed nine and failed four (one existing ignored).
The broad control-plane attempt timed out after 506 observed passes. All failed
and partial campaigns remain retained in the [withdrawal audit](audits/final-candidate-withdrawal-20261010.json).
The queued protected CI run was cancelled to avoid spending its full runtime
on a known-ineligible source. Cancellation and dependent aggregate failures
are not qualification.

The shared authority smoke repair is staged at `5cb7ec5ee4`: permission controls,
actual CLI authority/sidecar smoke and actual Drogon allow/deny/receipt smoke
pass locally. Two control-plane fixtures, explicit local CLI owner bootstrap,
and remote budget projection provenance remain in progress. Production custody
and authoritative replay checks must remain strict. New repairs need independent
review, composition checks and fresh hosted qualification before normal merge.

The ledger now preserves **1,936 requirements**, including all 1,931 earlier
requirements unchanged and five explicit repair obligations. No merge or release
readiness is claimed; the accepted proof, cold-state and product-evidence
residuals retain their existing boundaries.

## Final component repairs (October 10)

Behavioral signing custody is repaired at `b1093829bf`: existing-only reads,
19 passing regression/preservation tests and strict owning lint. The four
authority composition failures are repaired at `eac80ffde3`, with all 40 owning
controls and strict lint passing. Five active detached/Docker locks are repaired
at `a0b57da046`; all six active dependency graphs and fork source checks pass.
Reviewed formal anchors and generated coverage now match, without proof execution.
The [component audit](audits/final-component-qualification-20261010.json) retains
the failed predecessor campaigns and source-bound evidence.

All **1,931 requirements** remain preserved. Combined runtime, final independent
review, exact protected hosted checks and merge remain open. The accepted Kani,
cold-state and release-evidence residuals remain open under their existing scope.
Earlier entries below retain their observed historical states.

## Forwarded-term repair and component review (October 10)

The queued forwarded-term repair is integrated at `f3dcbe03cf`. Corrected
unchanged-production tests had two passes and two genuine failures; the repair
passed all four controls and 14 composed owning tests, strict control-plane
Clippy and formatting. Independent source reviews accepted the forwarded-term,
wallet-expiry and startup-order deltas within their documented scopes. The
[audit](audits/final-worker-term-and-review-20261010.json) binds source and evidence
hashes, including the initial compile failure that is not runtime RED.

All **1,931 requirements** remain preserved. Behavioral signer custody and four
composition controls are still being repaired. Whole-candidate runtime, updated
coverage metadata, final independent review and the four protected hosted checks
remain open. The refreshed 65 PR threads include 33 unresolved threads with no
new content; none was automatically resolved from these component results.

## Wallet repair and frozen capacity checkpoint (October 10)

The wallet wait/expiry repair is integrated at `7cd19d4cc7`: 30 focused tests,
strict control-plane Clippy and six static gates passed on its producer source.
The [component audit](audits/wallet-expiry-and-capacity-20261010.json) preserves
the corrected Original (one pass, four genuine failures) and earlier failures.
The frozen `0c457859c6` storage binary also passed the actual 100,000-receipt
covered-range test in 1,429 seconds. That result does not qualify the revised
whole candidate or establish million-scale capacity. All **1,931 requirements**
remain preserved; combined runtime, remaining repairs, independent review and
the four protected hosted checks are still pending.

## Final candidate review intake (October 10)

The [review intake](audits/final-candidate-review-intake-20261010.json) preserves
all 1,929 earlier requirements and adds two distinct obligations, for **1,931**
total. Thirteen previous current states are archived before amendment. The
startup-order repair `a7540e9b4c` passes six focused controls after four genuine
Original failures; format and four static gates also pass. Its owning strict
and final composed qualification remain open.

Wallet tests reproduce four stale-time defects while the healthy flow passes;
the isolated repair is undergoing qualification. Behavioral-report custody must
stop request-time bootstrap while preserving legitimate node-local report
signing. Forwarded-term binding remains conditional on its expected-safe
Original. Four authority controls in the combined run still fail and require
diagnosis. That run remains failed, with 334 store passes and 340 control-plane
passes alongside the four failures; later targets and strict checks did not run.

The frozen 100k-receipt control is separate and has no accepted result here.
Planner review, repaired-candidate checks, four protected hosted checks and
normal merge remain outstanding. Named minor and inherited residuals retain
their stated boundaries, including the unproved Kani obligation and the
authenticated cold-state preview gate.

## Final producer integration (October 10)

Authority admission, snapshot pre-open cleanup and Building-phase public health
coverage are integrated. The [producer audit](audits/final-producer-integration-20261010.json)
records 98 authority tests across explicitly bounded family evidence and 19
receipt HTTP controls. Earlier failed campaigns remain failed. Seven authority
files compose with previously repaired registry, governance and startup code.
The final combined candidate still requires its own runtime, strict lint,
independent review, four protected checks and normal protected merge.

All **1,929 original requirements** are preserved. Eleven prior current states
are archived before updates. Inherited OID4VP signer custody, health-busy behavior,
fixture cleanup, snapshot refresh cost, authenticated cold state and the unproved
Kani obligation retain their separate follow-up and release boundaries.

## Snapshot startup recovery integrated (October 10)

The [pre-open repair audit](audits/snapshot-preopen-repair-20261010.json) records
`abae247560`, `81bc064899`, and `3fea1185b3`. Cleanup now runs before ordinary
and anchored receipt-store opens. Both genuine startup failures pass with the
existing open refusal and database bytes preserved. Snapshot placement retains
non-UTF8 filenames; both placement regressions pass in the 236-test producer run.

Recovery remains bounded to 256 entries and 16 candidate directories per attempt;
a single restart may still need operator relief. Producer lint provenance is
explicit, and final combined strict checks remain required. All **1,929
requirements** are retained. Core authority and Building health coverage
integration, final combined qualification, independent review, protected checks
and merge remain outstanding.

## Earlier repairs reconciled (October 10)

The [component reconciliation](audits/earlier-repair-reconciliation-20261010.json)
updates twelve earlier review states using 66 verified artifact hashes and 16
integrated repair commits. Terminal registry capacity, receipt recovery and
health, native second-lineage admission, operator recovery, and bounded export
repairs have local evidence. These component results still await final candidate
qualification. Native `FINAL-F12` is distinct from active snapshot `FINAL-12`.

Building-state HTTP privacy coverage remains open, as do authority and pre-open
snapshot recovery composition. The fee-forwarding evidence gap stays explicitly
unverified. All **1,929 requirements** and earlier states are preserved. Final
independent review, four protected checks and normal merge remain pending.

## Snapshot and authority recovery checkpoint (October 10)

The [recovery audit](audits/recovery-checkpoint-20261010.json) records snapshot
cleanup integrated at `c0b0ee6090`, with 224 producer tests passing and nine
explicitly ignored controls. Pre-open recovery remains mandatory: both ordinary
and anchored startup tests fail because receipt-store open can refuse before
cleanup runs. A byte-preserving placement fix for non-UTF8 paths is also assigned.

Authority qualification reached 73 passing tests and three refusal-status test
failures. The 58 cluster controls pass, including minority transport recovery
and retained authenticated-history refusal. Precise route/backend oracle repair,
remaining owning checks and integration are still open.

The canonical ledger now preserves **1,929 requirements**, including all 1,926
previous requirement objects. Final combined qualification, independent review,
protected hosted checks and merge remain outstanding.

## Export attribution repair integrated (October 10)

The [attribution audit](audits/export-attribution-repair-20261010.json) records
`ea004c8215` integrated as `c7af747721`, with all seven source files identical.
Eleven genuine expected-safe failures pass in the final 94-test producer run;
strict owning lint and static gates pass. The repair checks all selected
captured subjects before lineage refusal, then rechecks inside each materializing
transaction. Invalid UTF-8 and oversized subjects cannot skip this comparison.

These are source-bound component results. Authority and crash-recovery repairs,
combined local qualification, final independent review and exact hosted checks
remain outstanding. All 1,926 requirement objects and prior states are preserved.

## Registry admission and remaining recovery repairs (October 10)

The [component checkpoint](audits/registry-core-checkpoint-20261010.json) records
registry and wallet service admission integrated at `cc2b0b1fa2`: 40 focused,
680 repeated parallel and 32 CLI tests passed, alongside strict owning lint.
Root verified producer source and evidence hashes and renewed the reviewed
wallet reader inventory. These are component passes; final composition remains.

Expected-safe tests confirm that plain-seed requests still provision authority
material and peer aliases can count toward serving trust. Both are assigned to
the core repair. Four snapshot crash/placement/startup tests confirm the need
for bounded abandoned-file reclamation, including during an unavailable seed.

Export attribution repairs remain open. The [review erratum](audits/export-review-evidence-erratum-20261010.json)
preserves the unavailable preliminary report and pins the immutable final review.
OID4VP signing remains a named first-after-landing P1 with its plan and residual
source observations recorded. No candidate push, hosted qualification or merge
is established by this checkpoint.

## Authority and crash-recovery acceptance (October 10)

The [follow-on audit](audits/authority-snapshot-followons-20261010.json) records
five additional obligations and maps every signer-review observation. The signer
source passed independent review; exact refusal tests and final composition remain.

Crash-orphan snapshot reclamation is required before landing under the planner's
explicit recovery ruling. It must preserve live and unknown-liveness legacy
backing, make bounded progress, and use the existing data directory. Plain-seed
startup provisioning is also being qualified. Bounded lineage-refresh performance
and two signer improvements remain named follow-ups.

## Fee-binding composition and wallet review (October 10)

The [fee and wallet audit](audits/fee-wallet-review-20261010.json) records the
integrated fee-binding repair, its composed focused tests, and all five minor
wallet review observations. A refused final authorization rolls back the fiscal
binding. Fiscal forwarding is explicitly unverified by these component runs.

The wallet port passed independent source review, while the service-lane defect
remains a landing blocker. Comment accuracy and Content-Type controls accompany
that repair; join-failure coverage and timing robustness remain named follow-ups.
The unchanged four-permit wallet overload contract remains explicit.

The same audit reopens the export attribution requirement and related P3 rows:
the independent a862 review found malformed-text and oversized-subject paths
that still skip invalidation. N1-N6 map to the existing requirements; their
earlier component passes remain partial evidence. Claude owns the isolated
follow-on repair, and Root remains the only integration writer.

## Wallet, export and signer component evidence (October 10)

The [component audit](audits/wallet-export-signer-20261010.json) pins the export
attribution and error-classification repairs, including 75 renewed focused tests,
and the passport signer's 37 serial owning tests. Strict checks passed for those
components. Independent review and final composition are still pending.

The wallet worker offload retains its genuine Original and focused passes, but
independent eight-thread review found a separate shared-lane failure. Its new
P1 row requires service-owned admission, the same four permits, and repeated
parallel verification. It is being repaired alongside registry admission.

## Registry admission qualification reopened (October 10)

The [registry review audit](audits/registry-admission-review-20261010.json) records
six additional obligations. The transaction fix retains its scoped atomicity
evidence, but its two-thread producer run did not qualify normal parallel tests.
Required repairs isolate fixture lanes, separate public issuance from operator
revocation admission, retain exact refusal and cancellation controls, and bind
the production writer to its registry lock. Production limits stay unchanged.

The verifier-policy startup cache is an inherited after-landing P2. Federation
raw signer selection is a separate inherited source observation requiring
consumer triage and a genuine Original before a bug claim. Both remain visible.

## Bounded readiness repairs and remaining review work (October 10)

The ledger preserves **1,926 requirements**, including all 1,925 earlier objects.
The [readiness audit](audits/readiness-followons-20261010.json) pins 80 renewed
native tests, registry transaction and governance producer evidence, and the
shared authority APIs. These are component results; the final source is not
qualified or merged. The initial failing campaigns remain recorded.

Required work includes fee-binding refusal before commit, actual passport signer
admission, wallet ingress worker isolation, core replicated authority admission,
and export attribution ordering. Four additional export review observations have
explicit rows. The earlier six export observations passed their scoped re-review.
Inherited OID4VP signer custody is a first-after-landing P1 under the planner's
scope ruling; the unchanged governance-case evaluator remains an unconfirmed
review observation requiring consumer-semantics triage. Neither is lost.

`KANI-PROOF-QUAL` stays OPEN/UNPROVED. `SEC-1160-COLDSTATE` stays OPEN P1 and
blocks G5. No baseline, cap or proof waiver is introduced by these local results.

## Rewritten passport authority admission (October 10)

The ledger now preserves **1,899 requirements**. The additional
[passport authority obligation](audits/passport-authority-review-disposition-20261010.json)
tracks a confirmed source gap on the three rewritten offer, token and credential
handlers: atomic registry writes alone do not bind configured issuer material to
admitted authority. The shared admission guard and actual signer checks must run
inside the transaction before persistence. This remains open pending a genuine
Original, repair, qualification and independent composition review. All 1,898
prior requirement objects and their evidence remain unchanged.

## Registry, export and operator composition (October 9)

The [component audit](audits/registry-export-operator-composition-20261009.json)
records local composition of the passport-status/certification transactions,
bounded receipt export refusal repairs and authenticated snapshot recovery.
Store tests passed 191 with 7 existing ignored; control-plane coverage passed 99
unique cases across two identical-source runs. The audit retains the initial
test-count harness failure, producer failures, terminal CLI and strict checks.
These results do not close the new authority/governance findings or qualify the
whole landing candidate. The [export re-review](audits/export-refix-review-dispositions-20261009.json)
reopens the HTTP refusal contract and slow-builder readiness acceptance; all six
observations remain tracked pending repair or explicit classification.

The ledger now preserves **1,898 requirements**, including two explicit
[adjacent registry obligations](audits/adjacent-registry-review-dispositions-20261009.json):
offer single-use integrity (P1) and verifier-policy lost updates (P2). Both predate
this PR. Earlier process-only offer repairs and their evidence remain preserved;
the current repair must account for them and include local CLI writers. All
1,890 previous requirement objects remain unchanged, and eight superseded
current states are archived. Publication remains held for the remaining repairs,
exact-source review and protected checks.

## Independent authority review reopened (October 9)

**FINAL-F11 remains blocked by a confirmed P1 authority regression.** An elected
former custodian can serve and issue using a superseded key because local key
possession substitutes for current authority confirmation. Two confirmed P2s
cover follower-relay replacement of the leader-confirmed envelope and governance
evaluators reading unadmitted authority. The [review dispositions](audits/authority-final-review-dispositions-20261009.json)
retain all eight findings, including three additional concerns regraded for
P2 effect triage. Repairs require genuine expected-safe failing controls before
implementation and renewed source-bound acceptance.

The canonical ledger now holds **1,890 requirements**. All 1,882 previous
requirement objects and sources are preserved; F11's prior current state is
archived. Earlier component passes do not qualify these new cases. The registry
transaction, export refusal and bounded capacity integrations continue, while
publication stays held for the authority repair, remaining composition, final
independent review and protected hosted checks. No merge or release is claimed.

## Independent export review reopened (October 9)

**FINAL-F03 is reopened for a confirmed P1 availability regression.** A supported
legacy lineage can cause a tenant export refusal to invalidate the shared snapshot
and interrupt other tenants. The [review dispositions](audits/receipt-export-review-dispositions-20261009.json)
record all seven findings, including required refusal coverage and two provisionally
P2 availability concerns. Their repair and composed qualification are in progress.
The prior component campaign below remains historical evidence for its tested
cases; it does not close these new findings.

The canonical ledger now contains **1,882 requirements** and matching states.
All 1,875 previous requirement objects and source records are preserved, with
F03's prior current state archived. The cluster-authority and operator repairs
are being composed alongside the bounded capacity and atomic registry changes.
Final candidate review, protected hosted checks and merge remain pending.

## Bounded receipt export qualification (October 9)

FINAL-F03 is integrated at `e7d5a7d0e3`. The [component audit](audits/receipt-bounded-export-qualification-20261009.json)
retains the genuine Original failures and the composed results: 180 store tests
passed (seven explicitly ignored), 16 HTTP tests passed, and the full 100,000
receipt covered-range control passed. Strict owning lint, formatting and the
reviewed trust-boundary inventory check also passed. The new HTTP export uses
an authenticated snapshot, bounded payload and proof work, and an explicit local
operator fallback when the existing evidence format exceeds its checkpoint-prefix
ceiling. Receipt GET queries retain their existing authenticated snapshot contract.

All 1,875 historical requirements remain. F03's previous current state is archived;
this is local component qualification. The bounded F01 set, F02/F13 registry
repairs, F04 operator entry point, F11 authority freshness and F12 composition
remain in progress. Final independent review, protected hosted checks and merge
are still required. KANI-PROOF-QUAL and SEC-1160-COLDSTATE retain their explicit
open residuals and release/preview restrictions.

## Bounded capacity amendment and operator review (October 9)

**SEC-1160-COLDSTATE remains OPEN P1 and blocks the G5 outside-team preview.**
The [owner decision](audits/bounded-capacity-owner-amendment-20261009.json)
allows foundation landing with the required bounded F01 repairs. The current-row
cap remains 65,536. About 32K lineage roots is only a topology-dependent estimate;
other identity classes and declassification history count too. No lineage,
principal, epoch or declassification authority may be dropped. Exact measured
thresholds and the refusal error still need the final bounded-source handoff.
No unbounded-capacity or preview readiness claim follows from this decision.

The ledger now contains **1,875 requirements** and matching states, preserving
all 1,864 earlier requirements and sources. The [independent review dispositions](audits/root-repair-review-dispositions-20261009.json)
retain all ten findings. **FINAL-F04-OPERATOR remains required:** deployed
operators need an authenticated, local-node recovery entry point with deterministic
wake and cancellation controls. Library-level quota recovery alone does not
complete this production acceptance.

F02's content-defined reserve and no-regression legacy fallback are accepted for
pre-release landing with a documented limitation: an older dev/test file already
at its cap can still refuse a growing revocation and leave its record unchanged.
Atomic persistence (FINAL-F13) remains required. The [forwarding audit](audits/public-forwarding-qualification-20261009.json)
now pins the genuine Original failures and existing producer/composed evidence.
Final repaired source, independent candidate review, hosted qualification and
protected merge remain pending.

## Remaining capacity acceptance (October 9)

The ledger now contains **1,864 requirements** with matching current states.
All 1,862 earlier requirement objects and source records are preserved; changed
current states are archived before replacement.

The [capacity checkpoint](audits/final-capacity-acceptance-20261009.json) records
F01's retained-authority design boundary and F02's legacy full-file limitation.
It adds **FINAL-F12**, a confirmed kernel-path second-lineage denial (Original
0 passed, 1 failed), and **FINAL-F13**, source-confirmed registry stale writes
that can overwrite revocation (runtime reproduction remains pending). Both are
assigned to Claude for separate repair commits and remain open.

Public health now exposes only configured/state. The [privacy and recovery
audit](audits/receipt-public-health-privacy-qualification-20261009.json) records
Original disclosure failure, 14 passing HTTP controls, strict owning lint and
formatting at `c2c37c36c9`. The actual quota test recovers HTTP reads after an
owner-controlled increase and still refuses altered selected receipt data.

Export and cluster repairs are still undergoing focused validation. No new
candidate has been pushed, hosted qualification is open, and #1160 is unmerged.

## Final review repair ledger (October 9)

The authoritative ledger now contains **1,862 requirements** and matching current
states. All 1,841 previous requirement objects and source records are preserved.
Eight prior current states are archived in `final_review_reconciliation_20261009`
before their acceptance is reconciled with the owner proof amendment and terminal
capacity/C20 evidence. Historical wording below does not supersede current states.

FINAL-F01 through FINAL-F11 record the independent candidate review. Snapshot
recovery and public health are committed at `d9e3359e3a`, with public forwarding
isolation at `bd9bd6a201`. Their [component audit](audits/receipt-recovery-health-qualification-20261009.json)
records Original failures, 138 passing snapshot/backing tests (seven explicit
ignores), 26 passing HTTP health/forwarding tests and strict owning lint. Native
session retention, revocation capacity, tenant export and cluster authority
freshness still require completed repair integration and composition.
The [repair plan](../superpowers/plans/2026-10-09-final-review-repairs.md) names owners
and acceptance. V13-V15 are accounted for as consolidated duplicates of V10-V12.
The [document audit](audits/final-review-document-reconciliation-20261009.json)
preserves old/new hashes for public copies whose internal host aliases were removed.

The CLI fixtures now have composed 16/16 tests and strict owning lint. Report
residual disclosure, input binding and the contract-sync fixture also pass their
local suites. This does not qualify the new runtime repair batch, hosted checks,
merge, or release. KANI-PROOF-QUAL remains explicitly OPEN/UNPROVED.

## Required CI fixture checkpoint (October 9)

The canonical ledger contains **1,841 requirements** and current-state entries.
All 1,840 earlier requirements, source records and current states are preserved.
The store fixture repair is composed at `fa3ec7cc7752c7a63ca90317411358a89e5a375e`: actual Original
three passes/three failures became six passing tests, with strict owning
all-target Clippy, formatting and static checks passing. The [fixture audit](audits/landing-ci-store-fixtures-20261009.json)
pins both source versions and evidence. It restores the existing replay and
authority assertions using current approval binding and private directories;
production validation remains unchanged.

The candidate push remains held for the CLI fixture handoff and independent
review. These local passes do not establish hosted qualification or merge.
The explicit OPEN/UNPROVED proof residual and release claim prohibition below
remain in force.

## Current landing acceptance amendment (October 9, 19:16:57Z)

**KANI-PROOF-QUAL remains OPEN/UNPROVED.** The owner's recorded decision permits
#1160 landing with that explicit residual. P1 **KANI-ATTEST-DECOMP** in the swarm
store owns postmerge decomposition; no new proof campaigns are authorized for
#1160. The [residual audit](audits/kani-open-residual-20261009.json) preserves
source pins, the decision, prior failures and the CI reporting contract.

The full-domain attestation encoding/noncollision obligation is unproved.
The separate explicit SHA-256 assumption does not establish the unfinished
concrete determinism, zero-padding or context-wrapper binding proof either.
All 256 key seeds, 32 root positions, three real SHA calls, assertions and the
completion cover remain in source. CI reports the one named residual as
OPEN/UNPROVED, never executes or counts it as passed, and enforces other proof
checks. **No release claim, including D8 previews under ADR-0011, may state or
rely on this unproved obligation.** Existing tests and bounded evidence retain
their original scope; failed runs remain failed.

This amendment supersedes the prelanding proof-completion requirement in the
dated checkpoints below. It does not supersede domain-guard repair, independent
review, the four exact protected hosted checks, or normal protected merge.
Claude's postmerge changes remain on their separate branches. The candidate is
not yet hosted-qualified or merged, and no release is authorized.

The canonical ledger now contains **1,840 requirements** and the same number of
current-state entries. All 1,839 earlier historical requirements and source
records are preserved. The prepared proof and domain-guard repairs are composed
at `b830fb0f8965dfd4a961cec4cfd540dee8fe9b08`. Local acceptance includes 775 runtime tests, strict all-target
lint for four Rust owners, 37 coverage tests and strict tooling lint, eight
residual controls, the existing domain/fixture and runner regressions, locked
Vet/Deny, CI contract checks and generated coverage parity. These results do
not complete the deferred proof or qualify the candidate on hosted runners.

## Current final qualification obligations (October 9)

The canonical ledger contains **1,839 requirements** and the same number of
current-state entries. [The final qualification review](../history/reviews/2026-10-09-pr1160-final-qualification-review.md)
records four required obligations. Every earlier requirement and source is
preserved; replaced current-state entries remain in dated observations:

- **V25-ARCHIVE-LATE-LINEAGE (P1):** supported archived history must keep serving
  authenticated reads after valid later capability lineage is recorded. Repair
  `fe4ef22b90` is composed as `77d94e11dc`, with 216 expected affected tests,
  strict owning all-target Clippy, formatting and four static gates passing.
  Seven explicit test ignores remain separate. The [qualification record](audits/receipt-late-lineage-qualification-20261009.json)
  preserves six Original failures, the refusal controls and source-bound evidence.
- **KANI-DOMAIN-BINDING (P2):** bind mandatory proof modules and fixtures to the
  accepted domains. The isolated guard has twelve genuine Original mutation
  failures and 15 repaired test methods passing. Whole-batch composition and the
  mandatory original-domain attestation proof remain pending.
- **V25-C20-OBSERVER-CANCELLATION (P2):** the test observer must inspect committed
  state without inheriting the production cancellation/work handler, and the
  campaign must check the observation record after joining its walker. Repair
  `dc21b41788` is locally qualified and independently reviewed on the stage.
- **RECOVERY-RPC-SHUTDOWN (P2):** a stopped test listener must also stop accepted
  connections before transport-failure assertions. Repair `135801e303` passes
  all 14 focused controls and strict owning all-target Clippy on the stage.
  The [source-bound qualification](audits/recovery-rpc-shutdown-qualification-20261009.json)
  retains the genuine Original failure and independent integration review.

The [observer qualification record](audits/receipt-snapshot-observer-qualification-20261009.json)
binds two genuine Original failures to 94 repaired default tests, the explicit
long-seed pass, three final fixture controls, strict owning lint and static
checks. The renewed intermediate-count mutant fails at generation two, and
the source is restored. Five default ignores remain explicit. The predecessor
long run with caught observer interrupts and the later initial strict-lint
failure remain preserved; neither is relabeled as passing.

The full control-plane suite at predecessor `0fd8aa21ff` finished with
**1,573 passes, one failure and one ignore**. Its terminal failure remains
failed despite the later focused fixture repair. The same-host 150k capacity runs
passed on contended Original, final source and quieter Original, but measured
tail settlement rather than large unpublished checkpoint-covered staging.
The additional 100k covered-range measurement passed on `873f1367f3`: at most
256 leaves per staging/publication hold, exact admin and tenant page/count/cursor
parity, rotation of all 101k entries during publication, and completed shutdown
during the next covered range. The receipt source matches the composition apart
from the test-only observer repair; separately qualified authority files differ.
This is source-family capacity evidence. No performance gain, current full-suite
pass or final candidate qualification is claimed. The per-call operator/export
subject fallback still scans the archive per chunk of matching late capabilities;
HTTP snapshot request budgets are unchanged.

The mandatory unchanged-domain proof remains pending; diagnostic and component
results do not replace a terminal proof. The initial Z3 attempt stopped in CBMC's
SMT type converter. A later private-tool diagnostic reached Z3 but exhausted its
14 GiB address-space limit (exit 101), leaving 26 solver errors including the
mandatory assertions and completion cover. Its zero failed-assertion count is
not success. Both attempts and the earlier prepared-model mismatch are preserved.
The 26 GiB retry also ended with explicit out-of-memory stderr after 1,410.09
seconds, with all source, model and tool hashes stable. Its 26 solver errors
remain unproved. The exact solver input is retained for bounded diagnostics
with another supported backend; no private tool is enrolled in CI.
The [CVC5 diagnostic record](audits/attestation-proof-resource-diagnostics-20261009.json)
preserves ten expected component-control outcomes and native CVC5 input
generation from the unchanged model. The solver then refused allocation under
a 14 GiB address limit. A separate kernel-enforced 10 GiB RAM run with swap
disabled also exhausted memory. Neither run proves the mandatory assertions
or cover. A separate root-position-zero probe retained all 256 key seeds but
timed out at 300 seconds without an assertion or completion-cover verdict.
The scope checker correctly refused that partial domain. This probe does not
establish that a complete 32-partition design is feasible, and no gate changed.
The 11
receipt HTTP tests passed on `1ba2c4628b`, and an independent read-only review
found no P0/P1/P2 defect in the nine-file late-lineage repair. Main
`3af65d2d23` is merged into the stage with both histories preserved; its changed
conformance fixture and affected tooling pass. Source remains `3b0760cfe7` and the
published PR remains `fd8bfdc947`; exact protected checks and protected merge
follow the completed local batch. Release acceptance remains separate.

## Current composed snapshot checkpoint (October 9)

The canonical ledger contains **1,835 requirements**, each represented in
`current_requirement_states`. All historical requirement objects and evidence
remain preserved.

The isolated stage at `6a1c7c5a9f` repairs checkpoint publication before root
validation, unauthenticated checkpoint target selection, and lineage refresh
that bypassed canonical validation. The [integrity qualification record](audits/receipt-snapshot-integrity-qualification-20261009.json)
binds genuine Original failures to the repairs and composed **117 snapshot and
backing tests, 61 public-route tests, strict three-owner Clippy and six static
gates**. The first test selector omitted 27 backing controls; its rejected
qualification result is retained and the disjoint complement supplies all
expected names. Five snapshot tests remain explicitly ignored in this run.

The [authority qualification record](audits/authority-readonly-local-qualification-20261009.json)
retains the earlier 61 public, 38 authority-store and 43 CLI controls at
`17c89ed9bd`, with strict and static checks and both independent reviews.
Public authority readers no longer provision or write authority state; trusted
CLI startup provisions the configured database once. One existing CLI ignore
and the unchanged seed-only reader boundary remain explicit.

The full 150k Original/final capacity comparison and the C20 randomized
invalidation/rebuild count and query campaign remain pending. The restored
builder will run both sides of the capacity comparison on the same host.
[Earlier capacity measurements](audits/receipt-snapshot-capacity-20261009.json)
remain bound to predecessor source `f24a5240e6`: one million signed Linux
receipts and ten million synthetic projection rows passed distinct campaigns.
The later target query and signed-end comparison change initial-build work;
no full-build byte-equivalence or renewed one-million-row result is claimed.

The mandatory original-domain real-SHA proof also remains open. Source and the
published PR have not advanced. Final review, exact protected hosted checks
and protected merge follow the completed local batch. Previous cancelled or
provider-interrupted full control-plane campaigns remain incomplete; these
focused results do not establish full-suite, hosted, release or merge readiness.

## Current landing repair wave (October 9)

The independent whole-PR review of `fd8bfdc947` is preserved in
[the October 9 review report](../history/reviews/2026-10-09-pr1160-landing-review.md).
It records two P1 and 20 confirmed P2 findings, six plausible P2 findings,
and one separately tracked pre-existing issue. The original review selected
ten landing findings. A reproduced JSON ingress bypass promoted V26 before
landing, so eleven are now required. The remaining 17 review findings stay
open in the follow-up track.

[The machine-readable review index](audits/landing-review-wave-20261009.json)
adds all 28 findings and the separately tracked pre-existing SSE issue. The
canonical JSON ledger now has **1,828 requirements**. Every prior 1,799
requirement object, source record and current-state entry remains unchanged;
the new rows record repairs, bounded evidence and remaining acceptance
separately. [The V26 promotion audit](audits/landing-review-v26-promotion-20261009.json)
records the later decision without rewriting the original report. The 17 later
review findings and the SSE issue remain open. V29 has an owner-tested candidate
at `ba02f3eb63`, preserved for independent follow-up review and not integrated.

All eleven repairs start from local source `a457a89c75`. Root remains the sole
integration writer. Claude owns nine isolated Rust repair lanes; Root owns
the two workflow boundaries. Every row requires a regression that fails on
the original source, focused owning verification, review of the composed
change, and final candidate checks. No feature additions are admitted.

| Requirement | Owner | Source repair | Verification evidence | Remaining acceptance | Landing |
| --- | --- | --- | --- | --- | --- |
| V01 P1 | Claude | `4976aeb460`, `1cbe0c9e6d` isolate revocation replication, require a startup pin and preserve authority refusals until recovery | Original isolation and stalled-retry failures retained; final composed 10 isolation tests and strict CP/store Clippy pass | Final candidate checks and independent delta review | #1160 |
| V02 P1 | Claude | `ee7a84a52a`: compact authenticated dead native rows at checkpoints; preserve immutable identifier occupancy and recorded retries | Original sustained-use and sealed-head expiry failures retained; owner native 124, remaining store 1992 (3 ignored), CP native 172 and strict lint pass; Root composed native 124, CP native 172 and strict store Clippy pass | Final candidate and independent delta review | #1160 |
| V03 P2 | Root | `e5a4b9e44b`, `2e02021ab2`: qualify exact source before canonical signatures and bind verification to expected SHA | Original failures retained; composed 13 real-cosign and 17 source-gate tests, CI contract and current actionlint pass | Hosted signing, final candidate and independent delta review | #1160 |
| V04 P2 | Root | `625f7ae17f`: check committed event ranges early in CI | Original 11 failures; repaired 13 real-Git tests, 11 independent controls; full composed CI mutation suite passes | Final hosted candidate | #1160 |
| V06 P2 | Claude | `2ea22ec481`, `65adb51008`, `005ce4ad46` bound atomic registry persistence, prune dead offers and distinguish post-commit durability failure | Original oversized-save failure; composed 124 focused tests, 2 error-projection tests and strict CP/CLI Clippy pass; deterministic collision and pre/post-commit controls | Final candidate and independent delta review; native Windows durability remains separately unqualified | #1160 |
| V08 P2 | Claude | `b17fee4ee7`, `088d81d84d`: monotonic resilience reads do not sample fenced wall time | Original 3 failures; composed guards 386 tests and strict all-target Clippy pass; regressions prime and reject backward wall time | Final hosted candidate and independent delta review | #1160 |
| V17 P2 | Claude | `3fe03f89b8`: lazily decode classification payload once per verification | Original 256 parses versus 1; composed flow 47 tests, strict all-target Clippy and trust-boundary gate pass | Final hosted candidate and independent delta review | #1160 |
| V22 P2 | Claude | `dfb58ee550`, `a902313b4c`: discover sets through live contributions; retain generation and replay state | Original historical-set and orphan controls fail; composed suspension 11 tests and strict all-target Clippy pass | Final hosted candidate and independent delta review | #1160 |
| V24 P2, P1 follow-up | Claude | `6f35827a64`, `20dc901d6d`, `7c0b275486` bind destination continuity and the in-place exception to the provisioned lock identity | Original rollback, zeroed-slot and retirement-byte replay failures retained; final composed 171 controls pass with one existing ignored helper, strict CP/store Clippy passes | Final hosted candidate and independent delta review; whole lock-root restoration remains outside the guarantee | #1160 |
| V25 P2 | Claude and Root | User-selected authenticated snapshots; [core design](../superpowers/specs/2026-10-09-authenticated-receipt-query-snapshots-design.md) accepted and [execution plan](../superpowers/plans/2026-10-09-authenticated-receipt-query-snapshots.md) integrated at `5fdd7f8d07` | Original linear work reproduced; SDK integrated; snapshot core, Linux custody, HTTP wiring and narrow repairs composed on isolated stage `4fe1f22f16`; [local checkpoint](audits/receipt-snapshot-local-checkpoint-20261009.json) records bounded tests and memory capacity | Signed Linux capacity, final public-handler repairs and delta renewal, Source promotion, independent candidate review and hosted qualification | #1160 |

| V26 P2 | Claude | `0dbfa910d1`: validate every media type accepted by the JSON extractor and refuse non-JSON contract requests before body consumption | Original duplicate-key and lossy-number controls fail; composed 24 ingress tests and strict all-target control-plane Clippy pass | Final candidate checks and independent delta review | #1160 |

The user explicitly selected authenticated receipt query snapshots on October
9. Strict whole-history request budgets that permanently disable healthy
large-store reads are not an accepted substitute. Snapshot publication must
retain authenticated filter and count completeness, including empty queries,
and distinguish initializing, stale and invalid state. This decision does not
relax the receipt trust boundary or claim unlimited capacity in bounded memory.

The snapshot SDK component is integrated at `7381a4bd4d` and `69dc420874`:
135 TypeScript and 62 Python tests, SDK/dashboard type checks and scoped
Python lint pass on the composition. Retry metadata remains compatible with
legacy responses; only the three transient snapshot HTTP 503 codes retry.
Python blocking reads retain transport timeout semantics; the monotonic
budget controls retry admission and delays. Server wiring and Linux custody are composed on isolated stage `4fe1f22f16`.
The [source-bound local checkpoint](audits/receipt-snapshot-local-checkpoint-20261009.json)
records 266 store, 192 MCP, seven kernel, 93 control-plane and eight CLI cluster
tests passing on their stated snapshots, plus strict all-target lint for six
affected crates. The two later paused-finalization controls have producer
RED/GREEN evidence and await the final narrow composition renewal.

The synthetic ten-million-row projection passed with zero count mismatches,
using 5,288,763,392 bytes under a larger test quota. A separate default-quota
control committed 4,639,744 rows within 2 GiB, then refused another batch with
a typed capacity error and no partial rows or dimensions. Broad filters still
have the documented work budget. These results establish synthetic projection
and quota behavior; the one-million-receipt signed Linux campaign is running.
The stage is not promoted to Source or hosted qualification. The assigned
issuer-trust/SSRF and public-worker repairs, final delta verification, signed
capacity and exact candidate qualification remain open.

The refreshed published state is still `fd8bfdc947`: 117 successful, eight
failed and 16 skipped hosted checks. No local repair has been promoted to
hosted qualification. Local source also includes current main `002b4d14e5`,
the reviewed read-only workflow-cache syntax compatibility repair, and the
package-only SQLite dev/test optimization. The latter retains workspace
debug assertions and overflow checks.

The user-approved cryptographic scope below remains in force. The complete
real-SHA weights determinism/shape proof passed in 948.40 seconds with Kissat
and a reachable exact completion cover. Both typed receipt proofs passed
(mismatch 226.68 seconds, match 488.34 seconds). The attestation encoder/SHA-bound run timed out after 1,805.19 seconds without
a verdict. Its successor, with a reviewed U64 padding-loop bound of 65 and
30 passing selector tests, also timed out after 1,804.77 seconds without a
verdict. A source-backed stack-encoding repair passed public-function allocation
RED/GREEN validation: both P256 attestation entry points preserve their output
bytes while reducing the measured allocations from one to zero. The shared
filler keeps the owned renderer and all three real SHA evaluations. Its new
loop-role selector has 30 passing controls after the old selector failed eight.
The four-owner runtime suite passed 929 tests, with one existing ignored
doctest. An initial strict Clippy failure in the allocation-test fixture was
repaired with a named struct; the allocation tests and strict four-owner
Clippy then passed. The renewed strict attestation proof timed out at
06:47:51 UTC after 1,805.61 seconds without a verdict (peak process-group RSS
11,406,088 KiB). Its source-bound result is retained under
`/tmp/pr1160-kani-concrete-20261009/attest-borrowed/RESULT.json`. The next
minimal repair replaces two checked mutable output accesses with an exact
pair pattern, retaining both checked digit lookups. No speedup or proof
verdict is claimed. Earlier weights, encoder and receipt proof results
predate this shared-filler change and need applicable renewal. All
original symbolic inputs and full unwinding assertions remain. Cancelled diagnostic runs and
original noncollision timeouts remain separate failed or incomplete evidence.
The later checked-fallback run also timed out after 1,807.336 seconds,
including cleanup, under its 1,800-second cap (peak 14,504,180 KiB). It produced
no assertion or exact-completion-cover verdict. Source, prepared model,
properties and the final external-solver formula are retained under
`/tmp/pr1160-kani-concrete-20261009/attest-checked-fallback/`. Alternate solver
diagnostics reuse that unchanged formula; they do not qualify the mandatory
proof or authorize a reduced symbolic domain.
Generated coverage, explicit crypto-scope controls and the security CI
contract mutation suite passed on their recorded staged snapshots; later
composition still needs its applicable renewals. The frozen composition at
`3fe03f89b8` plus the staged crypto patch passed the full security-CI mutation
campaign in 916.22 seconds; it does not establish the pending attestation proof.

The prior combined runtime evidence has been renewed for the later retry,
budget and dual-clock boundaries. Exact commands, source hashes, failures
and successful resumptions remain under
`/tmp/pr1160-integrated-check-20261009/attempt3` through `attempt12`. Attempt8
and attempt9 qualify the initial V24 and V01 changes; attempt11 renews both
with their final rollback and error-lifetime repairs. Attempt10 qualifies
the three-commit V06 composition; attempt12 qualifies the V26 ingress repair.
Each records its bounded source composition;
none is a full final-candidate or hosted qualification.
These focused results do not replace the four required protected hosted
checks, review-thread dispositions, or the final independent review delta.
Native/trusted and product release acceptance remain separate prerequisites
to release under the lean landing agreement below.

## Current qualification checkpoint (October 9, 03:34 UTC)

Published #1160 remains `fd8bfdc947`: 117 hosted checks succeeded, eight failed
and 16 were skipped. The local source at `75e3ef10fe` includes the exhausted
rollback budget repair (`d683d10d62`), the atomic relative retry operation
(`85e01f1fbf`) and retained generated-deadline binding (`75e3ef10fe`). The
write-lock race and deadline replay-integrity regressions failed before repair
and passed in their owning lane. Combined-source focused renewal is pending.

A fresh private-target campaign on `96d3910237` plus the typed encoder passed
2,106 tests: kernel 1,650, broker 246, scheduler/security types 205 and teardown
five. Strict all-target Clippy passed for ten affected crates. This campaign
predates the budget, atomic retry and dual-clock negative-control followups;
it does not qualify those later deltas or the hosted candidate.

The user explicitly approved the cryptographic acceptance contract on October
9. Digest noncollision is the existing audited `ASSUME-SHA256` assumption.
The mandatory weights and attestation harnesses keep real portable SHA-256,
original symbolic input domains, strict unwinding assertions and exact reachable
completion covers. They check determinism, encoding, padding and context-wrapper
binding. Their original noncollision harnesses are retained as **unproved**,
opt-in research obligations outside mandatory enrollment. No successful
noncollision proof is claimed: the original strict weights and attestation
runs timed out at 1,802.01 and 1,803.95 seconds respectively.

The contract, retained source hashes and failed strict outcomes are recorded
in `formal/rust-verification/crypto-proof-scope.toml`; the public scope is
[Concrete hash checks and cryptographic assumptions](../formal/CRYPTO_PROOF_SCOPE.md).
Mutation controls reject removal of the assumption, promotion or alteration of
unproved research, and direct or indirect research-feature enrollment. The
all-byte encoder proof, runtime tamper controls and 8,192 attestation seed/root
cases remain required evidence. On the final typed encoder, the receipt hash
mismatch proof renewed successfully in 226.68 seconds; matching receipt and
newly scoped concrete crypto proofs remain pending. Independent final review,
local composition, current thread dispositions and protected hosted checks
still precede landing. Native/trusted and release gates remain separate below.


## Current qualification checkpoint (October 9, 03:01 UTC)

PR #1160 remains open and unmerged at `fd8bfdc947`. Its hosted checks are
terminal: 117 succeeded, eight failed and 16 were skipped. Required Cargo
Vet and Cargo Deny passed; Build and MSRV failed. The local integration
branch at `5f70f6ed2e` contains 14 unpublished repair and evidence commits.
These source repairs do not qualify that unpublished batch.

| Current repair | Integrated commits | Verification and remaining acceptance |
| --- | --- | --- |
| Python lint, Cohere comment and early stub scan | `eb656fb745`, `70f288c057`, `04f3527afe` | Focused Ruff, formatting, diagnostic and stub controls passed. Hosted renewal remains pending. |
| Preserve signed outcomes and cleanup after four kernel faults | `5ead9f7d59`, `805c1e38b4`, `7c10a35384`, `d5c1cd4545` | Four regressions failed on original foundation source; 161 focused controls and strict owner Clippy passed in private targets. |
| Refuse compensation when both trusted clocks fail | `5f70f6ed2e` | Test-only negative control passed with 19 surrounding cases. Refusal preserves the exact operation; recovery succeeds when trusted time returns. |
| Release a broker dispatch claim after poisoned custody | `a38bc525fd` | Original failed at the missing failure projection; all 246 broker library tests and strict owner Clippy passed in a private target. |
| Record retries after slow work and sample settled teardown state | `95542c8cfd`, `5b687080f2`, `96d3910237` | Original load reproductions include the hosted RollingBack failure. Repaired controls passed 144 load repetitions, owner suites and strict Clippy. The remaining transaction-lock race and exhausted-rollback journal growth require separate repairs now. |
| Refresh reviewed formal source links | `9bedacd23f` | Four abstraction anchors changed; all 252 match using a freshly compiled source-specific generator. Matching hashes establish bookkeeping, not model refinement. |

Independent review of the eight production/test repair commits found no
introduced P0, P1 or P2 defects. The remaining scheduler issues are assigned
for repair. A fresh private-target integration campaign is running with
the typed encoder composition. Older shared-target Claude lane counts
outside each lane's edits are superseded; their later private-target
Original and repaired results are the relevant evidence.

The isolated Kani repair checks unwinding and an exact reachable completion
witness. Eight affected harnesses have passed within their recorded
source/profile boundaries. The typed ASCII encoder separately proved every
output digit for an arbitrary 32-byte input in 53.34 seconds, using 1.29 GiB.
The complete original weights proof then timed out after 1,802.01 seconds
in the solver, using 6.09 GiB. Attestation is running independently; receipt
proofs will be renewed on this final encoder. Neither the encoder proof nor
ordinary tests supply the missing whole-harness acceptance. No cryptographic
assumption, input reduction, assertion removal or baseline waiver has
supplied acceptance.

Typed-encoder owner tests passed 925 cases with one existing ignored
doctest; strict Clippy, native and WASM no-default checks, and locked Cargo
Vet passed. Wire compatibility and all 8,192 attestation seed/root cases
passed as ordinary tests. The earlier broad workspace campaign failed the
teardown regression and was cancelled after 3,403.33 seconds; its remaining
tests were not run. The final combined source still needs generated coverage,
focused integration completion, exact hosted qualification and current
review dispositions. The merge and pre-release boundaries below are unchanged.

## Current CI closeout wave (October 8)

[Five newly indexed component obligations](audits/ci-closeout-wave-20261008.json) bring the canonical ledger to 1799 requirements while preserving all 1794 prior rows. XTC001 covers formal and mediation contracts; ADI001 exact runtime inventories; APF001 approval fixture validity; CLOCK001 clock ownership; NCD001 private native diagnostics. Their genuine failures, repairs under review and remaining acceptance are separate records.

Published source `9a9bcf22dd` contains APF001, ADI001, NCD001, CLOCK001 and XTC001 plus the landed trusted-definition history. The composed Rust controls pass 47 cases; separate eight-owner strict Clippy runs cover production and unit/test targets. Root reran 193 xtask tests, 252 formal source entries, proof coverage (65 rows and 179 artifacts), and the complete mediation gate successfully at the integrated source. These focused results are not full hosted or native qualification.

The local portable inventory followup at `aebff22265` reconciles all twelve keyring groups and adds eleven authenticated compiled broker test identities. The keyring checkpoint's five hosted passes remain distinct from static review of later skipped targets. The reviewed recovery-test replacement preserves distinct-authorizer and witnessed-activation assertions and adds new-key possession checks. Focused caller regressions exercise the production inventory runners; hosted CI will execute the complete runtime targets.

The prior Build failure was its repaired clock gate; later build/test steps were skipped. Old-authorized-source controller, adversarial and Linux refusals remain separate. Native `0884` failed on its eighth call, and diagnostics still do not establish cause or repair.

The operator working agreement relayed through the mailbox on October 8 now uses one code-and-regression commit per fix, focused verification once per batch, and one batched review before pushing. Separate Original commits, per-item mutation campaigns/reviews and evidence writeups are not required. Root fixes integration failures in place and remains the sole pusher. Hosted CI provides the full suite; the protected merge and pre-release gates below remain unchanged.

Current protected landing queue: #1160. [#1195](https://github.com/bb-connor/arc/pull/1195) merged at `5bb4ae6a52` after all four required checks passed on reviewed head `8e689abfa7`. The [landing receipt](audits/trusted-definition-landing-20261008.json) verifies normal two-parent history, exact reviewed-head ancestry and trusted workflow blob identity on refreshed `main`. The existing administrator update permission was required; the separate required-check ruleset permits no bypass and remained unchanged. No source, definition or evidence authorization was activated.

## Current qualification repairs (2026-10-08)

Published foundation source `71b0e88c24` is still unqualified and unmerged. Its Next.js security repair passed the hosted CVE job. The current local batch is repairing stale exact test inventories, formal source anchors and an approval-count fixture that submits a token before issuance. Genuine failing campaigns remain retained; repairs require owning checks and independent review before another push. All 1,794 existing canonical requirements remain byte-identical.

The nonfinal native run on `0884b8fe2c` failed on its eighth call with a capture-store refusal after seven successful calls. The worker is stopped and private evidence retained. Its exact store cause is still unproven; isolated fixed-code diagnostics are being validated. Neither the earlier successful builds nor the diagnostic proposal qualify native execution.

The trusted post-merge work needs a fresh minimal open qualification PR. Controller, capture and finalizer reject a closed owner PR, so merged #1160 cannot itself own that later positive campaign. Preserve old failed/tombstoned evidence and the two-PR limit; keep HAMMER follow-ups separate.

## Earlier landing-boundary checkpoint (2026-10-08)

The [landing-boundary checkpoint](audits/foundation-landing-boundary-20261008.json) records Connor's decision relayed by Claude at 13:26:46 UTC: the four required GitHub checks, local qualification and review-thread dispositions gate #1160's merge. The 35-campaign trusted capture and per-PR App enforcement remain unfinished post-merge, pre-release requirements. No tag or release is permitted before those gates pass. Remaining native, cold and platform evidence stays explicitly pending; moving an acceptance boundary supplies no evidence. HAMMER architecture/security trains follow #1160 in separate landing waves. Confirmed exploitable foundation blockers still require repair before merge.

Reviewed #1195 commit `8e689abfa7` is composed into Source through a normal history merge. The foundation caller pins that immutable definition so ordinary CI can run concurrently. Before definition authorization or #1160 merge, #1195 must actually land, that exact commit must be reachable from freshly fetched `main`, and the trusted workflow blobs must match. Squash, rebase or changed requirements require reassessment and, where necessary, repinning and fresh checks. No authorization, ruleset or check has been removed or changed.

The complete local security-CI mutation suite passed at `05c990ad0d` in 916.7 seconds. At `0884b8fe2c`, seven local readiness gates passed, including eight-owner strict Clippy, 30 production-effect tests and 25 issuance tests. Its immutable native package is a separate nonfinal diagnostic, currently building; it does not qualify the later source or hosted capture. All 1,794 canonical requirements and existing current-view values are preserved. Historical checkpoints below describe their original source and acceptance boundary.

## Current source reconciliation (2026-10-08, Source `3764d4ac48`)

The [finite source reconciliation](audits/current-source-reconciliation-20261008.json) updates 24 existing current-view keys and the two effect-clock/shared-freeze aliases. It adds NRB001 once, bringing the total to 1,794 requirements while preserving all 1,793 prior canonical rows, their raw bytes, and every historical/evidence field. Earlier sections retain their capture dates and outcomes; their older current labels do not override this scoped checkpoint.

EF-COMP is source-integrated: its stale board tip `c472f5c79e` is not an ancestor, but its exact patch matches integrated `8fb315b9dd`. Trusted-clock composition, durable plan binding, all four shared-base contribution repairs, router authority and later effect/removal finality are integrated. NDR001, F011R1, financial recovery, persisted disposition, single-use capture, cancellation and return-guard repairs are also integrated. The JSON keeps explicit full commit and evidence mappings; source integration does not settle the whole acceptance contract.

NRB001 retains the primary two genuine Original failures and the secondary physical-member Original. At `a13d10b58d`, SQLite execution-nonce 88 cases and the exact broker-authority case pass. The array-only correction, later committed as `a5942b8ca6`, passes six SQLite selectors and both owners' strict lint. Its control-plane zero-test selection is filtered, not a runtime pass. Earlier setup, typed-refusal expectation and strict-lint failures remain separate. The native EOF causal claim is unproven.

F077 D/P4/P6/P5/H source is integrated through `3764d4ac48`: P5/H at `07c5628a22`, identity ports at `a7f3bcc5c1`/`8010adbdcf`/`35848a4fa9`, and revocation ports at `fa6943194c`/`3764d4ac48`. The exact final combined suite, outstanding old-definition fixture port and trusted-definition prerequisite still require acceptance. Other requirement facts remain the preserved `5a56b7a17f` reconciliation. F075's measured r1 repair is integrated; its inseparable durable APK/binary/source/recipe/notices unit remains later, local and unpublished. F043's complete-history redesign also remains later.

The actual enforcing native trajectory, immutable final-source owning/default/PQ/platform/cold checks, trusted capture, terminal exact-source hosted checks, final independent review and protected landing remain open. The foundation remains unqualified and unmerged. This metadata checkpoint adds no runtime result, source/definition authorization rotation or hosted acceptance.

## Current finality and legacy import checkpoint (2026-10-08)

The [finality and legacy import checkpoint](audits/finality-and-legacy-import-checkpoint-20261008.json) records the integrated effect-finality, shared-lineage freeze and authenticated historical-replay repairs. At `f2bb8c91d3`, all 30 production-effect tests and the whole 25-test issuance target pass, including the original refusal regression and zero-external-call controls. Eight-owner strict Clippy and all four unchanged source gates pass. Security-type and quarantine targets add 87 passing tests.

At `52d98f4bea`, the current code imports an actual Legacy0 source created by the pre-migration producer into its original independently provisioned destination. The test preserves the existing expectation, source inode, seal and row bytes; verifies the new owner fence and inactive import; and proves replay does not append history. The earlier probe-permission setup failure and cross-worktree Cargo-cache failure remain recorded separately from genuine regressions.

F077 now has 18 reproduced workflow regressions, with 22 failing assertions and all 59 existing tests passing. Their production repairs and protected-publisher qualification are in progress. Published #1160 remains `89d79ac6ab` with 118 successful, 21 failed and 12 skipped checks. The local batch is unpublished and unqualified. Current native, default/PQ/platform/cold, trusted, hosted and protected landing acceptance remain open. All 1,793 original requirement rows remain unchanged.

Earlier checkpoints below preserve their original source and outcomes.

## Earlier fixture and owning checkpoint (2026-10-08)

The [current correction checkpoint](audits/fixture-correction-checkpoint-20261008.json) records the whole remote MCP library passing 192 cases and the egress integration target passing five at `e5853308c9`. Broker integrity controls pass four cases, the private selector guards pass three, and the missing-plan router passes three. Historical-query tamper refusal remains covered before the pending authenticated-removal repair.

The earlier nonce-cleanup diagnosis was incorrect: ordinary MCP calls never retain that native request artifact. The corrected test uses coherent metadata through public validation and mint APIs. Earlier setup failures remain retained. Eight-owner strict lint found a test-only future ownership issue; its correction is committed and awaiting recheck. Finality, native/trusted/hosted qualification and protected landing remain open. All 1,793 prior requirement rows are preserved.

## Earlier integration checkpoint (2026-10-08)

The [current local repair checkpoint](audits/repair-batch-local-checkpoint-20261008.json) retains 31 exact-source campaigns. Bounded recovery/FX, correlation, overlay rollback, broker selection and runner lifetime repairs have passing local evidence; the whole runner module passes 34 cases. Remote MCP has 191 passes and one new nonce-fixture failure with a test-only correction awaiting recheck. The 16-call participant-history test passes without losing prior custody, while actual production native performance remains unqualified.

Effect plan binding and shared-base composition are integrated. The latest regression capture reproduced missing-authority, removal-finality, same-lineage freeze and a distinct historical capability-set query issue. Their repairs and acceptance remain tracked individually. The ledger now adds EF-REPLAY and preserves all 1,792 previous requirement rows unchanged. Full owning/strict/default/PQ/platform/cold/trusted/hosted qualification and protected landing remain open; no local repair batch has been pushed or merged.

Earlier checkpoints below retain their original source and outcomes.

The [native capture integration](audits/native-capture-integration-checkpoint-20261008.json) preserves both Original failures and records 11 focused passes, 12 kernel owning passes, and strict five-owner lint. The broader control-plane selection was cancelled to avoid a duplicate long campaign and remains pending. Six additional [review obligations](audits/review-reconciliation-obligations-20261008.json) cover MCP reservations/result binding/event generations, FX completion time, and effect removal/freeze composition. Their source repairs and qualification remain open. The [21 failed hosted checks](audits/failed-check-dispositions-20261008.json) each have a disposition; local source repairs are not hosted passes.

The [native diagnostic checkpoint](audits/native-attachment-diagnostic-20261008.json) confirms that retirement of the spawning thread kills a live container attach client. Its lifetime repair is assigned; the separate native capture denial and suspected broker request-ID collision remain open. All six native attempts are retained, including failed baselines; none qualifies the final candidate.

The [pipeline and recovery checkpoint](audits/pipeline-and-recovery-integration-checkpoint-20261008.json) records the Original-first composition at `e6384ebe44`: terminal rejection/outbox progress, recovery-only readiness, independent bounded teardown, closed-admission refusal, and readiness probes outside the control mutex. Healthy TTL waits have passing local controls; the separate expired-overlay rollback accounting defect remains open. The local payment recovery module passes 29 cases, and the locked fuzz workspace passes 35. Earlier failed and setup campaigns remain retained. Full candidate and landing acceptance are still open.

The authoritative [JSON ledger](landing-ledger.json) has 1,793 requirements. The additive [MCP and diagnostic checkpoint](audits/mcp-and-diagnostic-integration-checkpoint-20261008.json) records MCP source `2488df7f78`, fuzz repair `3f3dc21b45`, and diagnostics `f41e8928d9`. Current MCP libraries pass 478 cases; the diagnostics pass 12 Rust and five Python cases. Strict lint for MCP, CLI, and the fuzz feature, the source inventory, and 42 existing plus 21 new mutation controls pass within their recorded scope. The native CLI attempt remains failed at preflight on ARM (43 HTTP failures and conformance three passed, one failed). Earlier native evidence from `8060ded996` binds a separate source.

Published PR #1160 is still `89d79ac6ab`, with 118 successful, 21 failed, and 12 skipped hosted checks. Local source is unpublished, unqualified, and unmerged. Remaining production repairs, exact-source native, cold and trusted evidence, the full test matrix, and protected landing are open. The real mini-SWE attachment defect remains open despite the diagnostic repair. The active landing queue contains #1160; #1167, #1168, and #1176 are merged.

Checkpoints below retain their capture dates, historical counts, and outcomes. Use the JSON's current requirement states and this latest checkpoint for present acceptance.

## Artifact, terminal and SIEM source checkpoint (2026-10-07)

The [artifact and SIEM checkpoint](audits/artifact-and-siem-integration-checkpoint-20261007.json) pins source repair `aaa62b32e1`. Its bounded evidence includes 66 focused artifact/terminal controls, 167 distinct affected integration/module cases, the 24-case SIEM evidence target, six conformance/proof/signer controls, and strict all-targets lint for five owners. Original runtime failures and fixture/setup failures remain separate. The current source inventory needs the new automatic-preparation and moved-reader classifications, and the other owner/native handoffs and full default/PQ, trusted/hosted and protected-merge acceptance remain open. This local checkpoint is unpublished and does not qualify the full foundation.

## Current integration resume (2026-10-07)

The machine ledger now includes 1,778 individually indexed requirements. The latest pinned [integration checkpoint](audits/integration-resume-20261007.json) records 28 additional review, native-consumer and distribution obligations, with local evidence and remaining acceptance. Existing requirements and historical failed campaigns are preserved. At published source `89d79ac6ab`, hosted CI is terminal with 118 successful, 21 failed and 12 skipped checks. The local repair batch is unpublished; canonical artifact-binding validation, Claude lane integration, native/trusted evidence and protected landing remain open. Source repair and local focused Green do not establish whole-candidate qualification.

> Execution owner: use `superpowers:executing-plans` inline, with one independent
> review before each protected landing. This is the authoritative landing order.

**Goal:** Land the qualified process/security foundation on `main`, retire
superseded PRs without losing source or review obligations, and retain an exact
remaining-work ledger.


## October 7 current integration boundary

The authoritative JSON has 1,749 requirement records. All 1,739 earlier records
remain unchanged; ten newly confirmed fragment, pipeline and effect obligations
are individually indexed against their original review checkpoint. Its
`current_requirement_states` records component evidence and remaining acceptance.
The historical snapshots below retain their original dates and outcomes.

PR #1176 is merged at `6573b8980a1e5331028b7e688169f033a39d0384`.
PR #1160's published head is `89d79ac6ab`; the local integration continues beyond
that head and is not qualified or merged. F092's default-off store surface,
F017's real SQLite DPoP oracle, and F024's installed runtime-hook controls have
bounded passing evidence. F075's r1 repair is integrated; its larger binary and
source distribution remains unpublished with independent review repairs open.

The [current repair extension](../superpowers/plans/2026-10-07-bound-preparation-and-native-closeout.md)
records the active-response binding, native capture, recovery, MCP and remaining
qualification contracts. Source integration, focused tests and local audit
success cannot establish hosted, trusted, native or protected landing acceptance.

## October 6 current production repair boundary

The current ordered landing queue is #1176 then #1160. #1176 is the independently
reviewed ten-file trusted runtime prerequisite at `9313433e9e`; its protected
hosted checks remain pending. No definition or source variable is rotated yet.
The published foundation head remains `d0496c14d824`; local source repairs and
component tests are not a qualified replacement candidate.

Critical replay, ordinary prepaid completion, bounded recovery, current finding
publication and the atomic cancellation race have focused passing evidence.
The provider core has 51 owning tests passing with strict lint/formatting, the
Cohere registry has 26 passing controls, ACP has 7+3 focused passes, and the
certificate/CLI packet has 2+22+13+2 passing controls. Original failed, setup,
hung and unavailable attempts remain separate. Whole owning/native acceptance
for each broader parent requirement remains open.

New review triggers remain blocking: NDR001 retains the original native dispatch
identity across stripped request custody; status-only Refunded does not prove a
complete debit unwind; OpenAI lifecycle output and raw identity normalization
need their original regressions and repairs. Native cage F057/F059 have genuine
X64 original failures, with the proc-FD precondition failure kept distinct.
Claude-held handoffs, remaining now P2 owners, final K/audit, and exact frozen
native/cold/trusted/hosted/protected landing still require completion.

## October 6 incoming review and mailbox scope

The authoritative JSON now contains **1,735 requirements**: all original 1,609
rows remain unchanged, followed by 115 incoming findings, ten architecture
follow-up records and the separately reproduced native-return blocker NDR001. The [authored review](../history/reviews/2026-10-06-pr1160/README.md)
is imported byte for byte from `5696c4cf04a1a8368ef36dd51618ea1bd5f7fbfc`. It
reviews published `d0496c14d824a327f00b98576132834306ff6694` statically; author
text and estimates remain historical and are not a current-source qualification.

The shared mailbox board owns now/later scope and patch status, superseding the
earlier preparatory waves. Its original review finding scope is **72 now / 43 later**; NDR001 adds one
current foundation blocker.
All `A01` through `A10` have named later destinations. Now belongs in #1160;
later remains an explicit security follow-up without an invented PR number.
Ready means a patch awaits integration. Integrated means source was integrated,
with final review, owning checks, native/cold/trusted/hosted acceptance and
protected landing still open. No appended record is candidate-qualified or
main-ancestry verified.

The root-confirmed provider/Hermes integrations below retain both origin and
integration checkpoints in JSON. The shared SSE MIME repair is committed at `0b5f1fd413` with 51 owning tests
and strict Clippy/formatting passing. Recover proof of possession is included
in `bb6308e73c` with 22 focused and 112 owning keyring tests; their final native
and candidate acceptance remains open. `F077` disputes the blanket head-only premise while exact
test-merge App/ruleset activation acceptance remains open. The existing 21
readiness records stay historical pending the root final candidate K.

| ID | Priority | Owner | Scope | Work status | Exact repair / integration |
| --- | --- | --- | --- | --- | --- |
| F001 | P0 | claude | now | ready | `518f79e26ba1` (ready patch) |
| F002 | P1 | codex | now | in-progress | not established |
| F003 | P1 | codex | now | in-progress | not established |
| F004 | P1 | codex | now | in-progress | not established |
| F005 | P1 | codex | now | in-progress | not established |
| F006 | P1 | claude | now | in-progress | `041b3072b810` (ready patch) |
| F007 | P1 | claude | now | in-progress | not established |
| F008 | P1 | claude | now | ready | `0b7c318db3f9` (ready patch); residual open |
| F009 | P1 | claude | now | ready | `15c5ca5729df` (ready patch) |
| F010 | P1 | claude | now | ready | `5842b4bd9671` (ready patch) |
| F011 | P1 | codex | now | in-progress | not established |
| F012 | P1 | claude | now | in-progress | not established |
| F013 | P1 | claude | now | integrated | `ca4c4f440107` (source integrated); residual open |
| F014 | P1 | claude | now | integrated | `680c9b1782d0` (source integrated) |
| F015 | P1 | claude | now | integrated | `e52bfd4b0751` (source integrated) |
| F016 | P2 | codex | now | in-progress | not established |
| F017 | P2 | codex | now | in-progress | not established |
| F018 | P2 | codex | now | in-progress | not established |
| F019 | P2 | codex | now | integrated | `de519d7776`; current source reverified, final qualification pending |
| F020 | P2 | codex | later | open | not established |
| F021 | P2 | codex | now | in-progress | not established |
| F022 | P2 | codex | now | in-progress | not established |
| F023 | P2 | codex | now | in-progress | not established |
| F024 | P2 | codex | now | in-progress | not established |
| F025 | P2 | codex | now | integrated | `de519d7776`; current source reverified, final qualification pending |
| F026 | P2 | codex | now | in-progress | not established |
| F027 | P2 | codex | now | in-progress | not established |
| F028 | P2 | codex | now | integrated | `de519d7776`; current source reverified, final qualification pending |
| F029 | P2 | codex | now | integrated | `de519d7776`; current source reverified, final qualification pending |
| F030 | P2 | codex | now | in-progress | not established |
| F031 | P2 | codex | now | in-progress | not established |
| F032 | P2 | claude | now | open | not established |
| F033 | P2 | claude | now | open | not established |
| F034 | P2 | claude | now | open | not established |
| F035 | P2 | claude | now | open | not established |
| F036 | P2 | claude | now | open | not established |
| F037 | P2 | claude | now | open | not established |
| F038 | P2 | codex | later | open | not established |
| F039 | P2 | codex | now | open | not established |
| F040 | P2 | codex | later | open | not established |
| F041 | P2 | codex | later | open | not established |
| F042 | P2 | codex | later | open | not established |
| F043 | P2 | codex | later | open | not established |
| F044 | P2 | codex | later | open | not established |
| F045 | P2 | codex | later | open | not established |
| F046 | P2 | claude | now | open | not established |
| F047 | P2 | codex | now | open | not established |
| F048 | P2 | codex | now | open | not established |
| F049 | P2 | claude | now | open | not established |
| F050 | P2 | claude | now | open | not established |
| F051 | P2 | claude | now | open | not established |
| F052 | P2 | claude | now | ready | `1d01aaaff81e` (ready patch) |
| F053 | P2 | claude | now | open | not established |
| F054 | P2 | claude | now | open | not established |
| F055 | P2 | claude | now | open | not established |
| F056 | P2 | claude | now | open | not established |
| F057 | P2 | claude | now | open | not established |
| F058 | P2 | claude | now | open | not established |
| F059 | P2 | claude | now | open | not established |
| F060 | P2 | claude | later | open | not established |
| F061 | P2 | claude | now | open | not established |
| F062 | P2 | codex | now | open | not established |
| F063 | P2 | claude | now | open | not established |
| F064 | P2 | claude | now | open | not established |
| F065 | P2 | codex | now | open | not established |
| F066 | P2 | codex | now | open | not established |
| F067 | P2 | codex | now | open | not established |
| F068 | P2 | claude | now | integrated | `680c9b1782d0` (source integrated) |
| F069 | P2 | claude | now | open | not established |
| F070 | P2 | claude | later | open | not established |
| F071 | P2 | claude | later | open | not established |
| F072 | P2 | codex | now | open | not established |
| F073 | P2 | codex | now | open | not established |
| F074 | P2 | codex | now | open | not established |
| F075 | P2 | codex | later | open | not established |
| F076 | P2 | codex | now | open | not established |
| F077 | P2 | codex | now | open | disputed premise; platform acceptance open |
| F078 | P2 | codex | now | open | not established |
| F079 | P2 | codex | now | open | not established |
| F080 | P2 | codex | later | open | not established |
| F081 | P2 | codex | now | open | not established |
| F082 | P2 | claude | now | open | not established |
| F083 | P2 | claude | now | open | not established |
| F084 | P2 | claude | now | open | not established |
| F085 | P2 | claude | now | integrated | `f1cbd18059b6` (source integrated) |
| F086 | P2 | claude | later | open | not established |
| F087 | P3 | codex | later | open | not established |
| F088 | P3 | codex | later | open | not established |
| F089 | P3 | codex | later | open | not established |
| F090 | P3 | codex | later | open | not established |
| F091 | P3 | claude | later | open | not established |
| F092 | P3 | codex | later | open | not established |
| F093 | P3 | codex | later | open | not established |
| F094 | P3 | codex | later | open | not established |
| F095 | P3 | codex | later | open | not established |
| F096 | P3 | codex | later | open | not established |
| F097 | P3 | codex | later | open | not established |
| F098 | P3 | codex | later | open | not established |
| F099 | P3 | codex | later | open | not established |
| F100 | P3 | claude | later | open | not established |
| F101 | P3 | claude | later | open | not established |
| F102 | P3 | claude | later | open | not established |
| F103 | P3 | claude | later | open | not established |
| F104 | P3 | claude | later | open | not established |
| F105 | P3 | codex | later | open | not established |
| F106 | P3 | claude | later | open | not established |
| F107 | P3 | claude | later | open | not established |
| F108 | P3 | codex | later | open | not established |
| F109 | P3 | codex | later | open | not established |
| F110 | P3 | codex | later | open | not established |
| F111 | P3 | codex | later | open | not established |
| F112 | P3 | codex | later | open | not established |
| F113 | P3 | codex | later | open | not established |
| F114 | P3 | claude | later | open | not established |
| F115 | P3 | claude | later | open | not established |

| Architecture ID | Later destination | Status |
| --- | --- | --- |
| A01 | The error model discards causes and cannot tell a denial from an outage | open follow-up |
| A02 | Fail-closed is implemented as stop-the-world | open follow-up |
| A03 | Security invariants are enforced by call-site convention instead of by type | open follow-up |
| A04 | God crates | open follow-up |
| A05 | `include!` fragments, duplicate names and module plumbing | open follow-up |
| A06 | Functions too large to review, with hand-placed cleanup | open follow-up |
| A07 | Blocking work and locks in async code | open follow-up |
| A08 | Unwired and dead code shipped as production surface | open follow-up |
| A09 | Contracts without a single source of truth | open follow-up |
| A10 | Gate and landing machinery that costs more than it protects | open follow-up |

All 163 transferred economy obligations and inherited original records remain.
Bounded EV2 TTL support, SR3 diagnostic limits, pre-invocation API guard scope
and unexecuted M11 operational days are unchanged. Research, workbench, funded
work and Mercury remain separate tracks. Source inspection, ready patches and
earlier component passes do not close those acceptance obligations.

The JSON source entries authenticate all 115 finding headings and ten
architecture headings. README and slices remain unchanged review context.
The external provenance/evidence record retains all four blob hashes, the
mailbox snapshot and the exact pre-append ledger.

Historical checkpoints below retain their original observations and scope.

## PR consolidation execution (October 4)

The user authorized duplicate-container retirement before the replacement merge.
Unique useful code remains open through completion and merge. The
[consolidation record](pr-consolidation-20261004.json) accounts for every original
PR and all 22 intended survivors. It carries a fresh, fully paginated snapshot
of 425 review threads, including 322 still open, without treating a transferred
thread as repaired. All 57 security candidate heads and their source preservation
were refreshed; #1164 retains all six older workbench heads and their 12 open
review obligations.

The published transfer is complete: all 57 process/security duplicates and six
workbench duplicates are closed as superseded. That reduced 85 open PRs to 22.
The current count is 23 after the independently opened proposed-spec PR #1174
and the protected landing of trusted workflow prerequisite #1175;
#1174 has an explicit separate R&D disposition and no foundation landing slot.
#1155 now targets the foundation and retains its complete unique 24-file patch.
#1164 targets main and retains the complete seven-PR, 141-file workbench scope.
All original source branches and archive tags remain published. The
[outcome snapshot](audits/pr-consolidation-outcomes-20261004.json.gz) records the
actual closures, surviving candidates and source-ref verification. The active landing queue now contains only #1160. Before the October 6 review import, there were
1609 ledger requirements, including 201 carried review records, the October 5
independent findings and subsequent qualification repair obligations.
The original 1,382 identities and source records remain preserved. Later repairs
update acceptance without erasing the historical dispositions.

## Foundation repair batch after consolidation

The reviewed repair checkpoint is `3a43737681aca26e45b5c2be471924a7c5eeeb73`, containing source repairs
`6a3a397c47` and `dff1b63b10`. Its exact-source GitHub Codex review reports no
major issues, with no unresolved threads. The
[feedback plan](../superpowers/plans/2026-10-05-foundation-ci-feedback.md),
[repair evidence](audits/foundation-ci-feedback-20261005.json.gz), and
[definition landing record](audits/foundation-definition-update-20261005.json.gz)
retain the original failures, corrections and passing diagnostics.

[Prerequisite #1175](https://github.com/bb-connor/arc/pull/1175) is protected-merged
at `c009aced79d69f01880b5f7c53ed3c1754e3b7da`. Its exact reviewed head `b1c99c494a67e767609a011528aadc5ea098b423` passes all four
required checks, including the complete workspace and feature test pipeline.
The nonrequired controller refusal on its definition-only source and two canceled
archive-only SDK runs remain recorded as unsuccessful runs. They do not replace
mandatory foundation capture or qualification. The reviewed head is preserved by
`archive/enterprise-ci-prerequisite-20261005`.

All 35 genuine engine mutations are caught in cached diagnostic builds on
reviewed source `3a43737681`: 33 Linux aarch64 controls and two native Linux
x86_64 controls. No mutant is missed, timed out or unviable. The initial native
descriptor baseline rejected a group-writable diagnostic probe; correcting that
fixture's mode and umask makes the baseline pass and its mutation fail. No cage
validation changed. That failed attempt is retained separately. The native worker
was stopped after evidence collection and the clean temporary checkout was retired.
These diagnostics do not constitute fresh isolated evidence acceptance.

The earlier repair also passes all six cached native consumer stages, eight active
cluster scenarios, reputation issuance, five security-vector tests and their exact
inventory, and the complete local CI contract mutation suite. Three previously
ignored cluster scenarios and private-host Bubblewrap refusals remain distinct.

This composition consumes the actual merged definition through its immutable CI
pin, preserving both histories and all five trusted workflow blobs. The seven
fixed refresh shards retain all 35 campaigns, 28 cases, 64 evidence paths and
existing isolation/resource/time limits. Complete aggregation is mandatory.

No new source authorization or accepted mutation refresh is claimed here. The
final composition still requires its own exact-source review, fresh authorization,
all isolated mutation campaigns, native/trusted capture and signing, final hosted
checks and protected foundation landing. #1160 remains unmerged.

Historical checkpoints below preserve their original scope and observations.

Repair `64cc05e10ed7c8951e6aaec8bdf6875f153d69d0` addresses the subsequent GitHub Codex
[P1 review](https://github.com/bb-connor/arc/pull/1160#issuecomment-5993144649):
literal-reference checks do not cover dynamically assembled build-script paths.
The isolated runner now excludes the three signed output blobs before creating
any candidate source copy or Git baseline. It rejects unknown output entries,
invalid modes and non-directory ancestors. Direct behavioral controls refuse
evidence-bearing checkouts before execution. The separate committed-evidence
verifier still authenticates the original signed files.

All 16 focused controls pass, including real cold Rust builds before and after
publication. Complete checker fixtures, container controls, all 12 committed
verifier tests and the full CI contract mutation suite pass. The
[retained repair evidence](audits/foundation-derived-output-projection-20261005.json.gz) preserves
the original failures, corrected direct-control regression and reviewed source
commitments. New independent review and complete qualification remain open.

The superseded `aa76f23b11` native run passes its image and all 14 installed
boundary checks and catches one approval mutation. It is cancelled after
1,723.704 seconds following that review finding, with clean original source.
This is partial evidence; the full 35-campaign inventory remains required.
The owned worker is stopped. Source authorization remains the previously
reviewed `254fbd162f` until the repaired composition passes review.

Hosted PostgreSQL run `37287195448`, attempt 1, succeeds on `254fbd162f` in both
native scenarios. Artifact archive and allowlisted report/receipt hashes are
verified and retained. The claim-loss report records
`original_claim_receipt_recovered=false`; its successful scenario does not imply
recovery of that lost receipt. This checkpoint result does not qualify the new
source or the foundation's final trusted publication and merge.

### Earlier input-binding and discovery repair

Repair `850ee8ab38725f90384be265ffe72072250524a8` removes a qualification cycle: adding the three signed
publication files previously changed the mutation source-input hash. Binding v7
uses a closed output directory, rejects extra or linked entries and forbids
compile-time references to that output. Nine focused tests pass. Targeted
refresh also avoids unrelated Cargo source-discovery work; all seven real-engine
scope tests pass while complete final discovery and command isolation remain.
The [retained repair evidence](audits/foundation-evidence-binding-repair-20261005.json.gz) includes
failed regressions, the complete checker fixtures, committed-evidence verifier
controls and the successful stable-source CI contract mutation suite.

The original `254fbd162f` source has a positive GitHub Codex review and all eight
inline threads resolved. Source authorization names that reviewed checkpoint;
this newer repair still needs its own independent review. Two isolated hosted
evidence jobs fail, and a fresh controller dispatch expires while its child is
queued. The orphan child is cancelled before native execution. The exact native
image and installed boundaries pass; its initial mutation baseline passes, then
the superseded run is cancelled after 1,457 seconds with clean source. No caught
mutation, complete campaign, signed publication or foundation merge is claimed.

All 63 retired heads and original archive tags were reverified. All 23 surviving
PRs remain open. #1029 now has 29 bounded source comparisons across 22 original
commits, plus a complete map of its 219 unique commits and 2,358 touched paths.
Eight additional Sigstore repairs already have matching production source and
retained regressions. Unique workload policy, interval compaction and provenance
work remain preserved for reconciliation. These source comparisons do not close
execution obligations or authorize retirement.

Freeze source and status documents before native regeneration. After that,
commit only the exact derived mutation patch, then the three authenticated
signing outputs in their authorized evidence-only descendant. Any other source
or documentation change requires refreshed input evidence.

### Earlier native lifecycle repair

Repair `49a21b1a7e9dc76e96edb3b2bbd53488005034ef` retains a bounded native launch thread through delivery
shutdown, fixing a child SIGKILL caused by retirement of its creating Tokio
worker. It also reconciles all flow/keyring inventories, repairs private
certification fixtures and the expiry-test clock, and completes the manifest-v2
documentation correction from review PR7. The [retained evidence](audits/foundation-native-lifecycle-qualification-20261005.json.gz)
contains the original failures and the repaired results separately.

Local results: all 706 selected flow tests across 69 targets have successful
execution evidence across retained runs and focused reruns; the original full
gate remains failed. The complete keyring gate passes 93 tests, the native-MCP
broker library passes 206, release recovery passes 25, and certification passes
13 with one existing ignored timing test. Four process-lifetime regressions,
strict owning Clippy, current source contracts and the README doctest pass.

Both complete PostgreSQL native scenarios pass on the isolated x86_64 enforcing
host after repairing its leaf certificate, kernel output projection and native
child lifetime. The CLI uses the existing production profile; deadlines and
isolation stay enforced. That component run retains the previous debug broker
helper and static tool, so final exact-candidate hosted and trusted acceptance
remain required. Reports and signed receipts are retained; the owned worker is
stopped.

Source `68cff8cd6a` received a completed positive GitHub Codex review with all
eight inline threads resolved. Its Swift, JVM/Kotlin, C++, worker recovery and
SDK parity workflows pass, while CI and PostgreSQL remain failed. The CI failure
includes four certification fixture errors and two stale inventories. The old
authorized image attempts and two queued controller expiries remain unsuccessful.
Authorization still names `68cff8cd6a` until the new source is reviewed. No final
capture, signed publication or protected merge is claimed.

#1029 now has 16 bounded source comparisons across nine commits in the
[legacy reconciliation](legacy-integration-reconciliation-20261005.json).
Its 219 distinct patches and 78 original review threads remain preserved.
Unique interval compaction and provenance timestamp work stay open. Current
replacement owners still require their stated regression and compatibility
evidence; these comparisons do not authorize retirement.

### Earlier source and component records

The foundation remains unmerged. Repair `18a35fed79be5d9780b09d8964859dcb363d44dc`
retains the original signed CA package as a bounded, read-only build input after
a hosted CDN 404, without changing the pinned package closure. It also reconciles
the two reviewed PostgreSQL readers and wire schema, strengthens nine broker
error assertions, supplies the native host's mandatory 100-call aggregate budget,
and fixes direct CLI-module formatting. The [qualification input plan](../superpowers/plans/2026-10-05-foundation-qualification-inputs.md)
and [retained results](audits/foundation-qualification-inputs-20261005.json.gz)
record six input tests, the full CI contract mutation suite, 37 boundary tests,
180 broker tests, strict owning Clippy and the trusted definition/container gates.

Native PostgreSQL run `37262578320` on `b587a81cd3` passed host enforcement,
the public worker API and the real TLS resource component, then failed process
initialization. Its lost-response step was skipped. The missing invocation
budget is repaired in source; both complete native scenarios remain required.
That source's failed hosted structural, formatting and image-build checks remain
failed. Its queued mutation refresh `37263466073` was cancelled after the image
input failure. Authorization still names `b587a81cd3` pending review of the new
source. No final native capture, signed publication or protected merge is claimed.

GitHub Codex found no major issues on `b587a81cd3` in
[its completed review](https://github.com/bb-connor/arc/pull/1160#issuecomment-5988018130).
All eight inline threads are resolved, including the original caller-clock
finding. Both current-source Swift workflows pass (`37262570539` and
`37262578248`), including five rebuilt native tests. Artifact `11324819266` has
verified ZIP and manifest hashes; its generated exports match the installed
package, while the two static-library hashes differ. The installed artifact's
original provenance remains intact. Fresh candidate review and full hosted,
native and trusted qualification remain open, followed by strict trusted-context
activation and protected merge. Android and live framework acceptance remain
separate product work.

Source `6d18cf0a572bdf6dcee0ea2775a45941eddf37ce` implements caller-bound PostgreSQL resource mediation.
The [retained evidence](audits/foundation-postgres-mediation-20261005.json.gz)
records 179 passing broker tests, five CLI broker/preparation tests, owning
Clippy, supply-chain checks and the actual TLS/database component. Four hostile
requests are refused; lease supersession, handoff and completion pass. Original
compiler and harness failures remain retained. The full native handoff and
committed-claim-loss scenarios are wired but still unqualified. No production
migration approval is inferred from the native test fixture identities.

The mobile stale-export thread is resolved with its source and native ABI
evidence. Source `ff23fa48f969bde1f0bcd3eddbe52f8690e04fc6` repairs the later
process-caller clock finding. Both injected-epoch regressions failed before the
repair; all 41 affected process, mailbox and worker tests pass, with no ignored
tests. All-target/all-feature Clippy and regenerated proof coverage pass. The
[clock evidence](audits/foundation-process-caller-clock-20261005.json.gz) retains
the original failures. Its composition review is complete as recorded above;
final landing qualification remains required.

The latest [mobile consumer evidence](audits/foundation-mobile-consumers-20261005.json.gz)
records four native Kotlin ABI tests passing on `e3a85a724b`. The locked
UniFFI generator now renames error payload fields to `detail` and selects the
actual Rust shared-library name. The original compile and loader failures are
retained. The checked-in wrapper is exercised against Rust, and CI runs this
consumer check. Hosted run `37259208574` passes both JVM and Kotlin native ABI
jobs on `4816966dc0`. Android AAR packaging and device qualification remain open.

Both Swift jobs pass in run `37257006831` on `5e9c904834`, including five
native tests of the rebuilt framework. Generated headers are normalized before
packaging and testing. Artifact `11323267982` is installed with its GitHub ZIP
digest and all manifest hashes verified. This repairs the hosted whitespace
failure without altering already-hashed artifacts. Final candidate checks remain
required.

GitHub Codex reports no major issues on `8384454ca6` in
[its completed review](https://github.com/bb-connor/arc/pull/1160#issuecomment-5987167491).
Four original consumer threads are resolved against their source repairs and
that review. Codex subsequently reports no major issues on `4816966dc0` in
[its completed review](https://github.com/bb-connor/arc/pull/1160#issuecomment-5987578006),
while the separate clock finding is retained and repaired as recorded above.
Source `8384454ca6` was briefly authorized for mutation refresh, but its queued
controller was cancelled when superseded and the refresh label removed. No
native capture or signed qualification resulted from that attempt. The later
review and authorization of `b587a81cd3` are recorded above.

The [PostgreSQL mediation plan](../superpowers/plans/2026-10-05-postgres-native-resource-mediation.md)
records the mandatory repair and remaining native acceptance. Database
credentials and sockets stay at the host resource boundary, with caller identity
bound by durable broker preparation. Both PostgreSQL native scenarios, final Linux/trusted evidence and
the protected foundation merge remain open.

Source `75f2a51c9daecd6852939d2490b289a4f54997c6` closes five reproduced
weak-key attack paths in kernel DPoP and broker authority. Both DPoP versions
use strict signatures before nonce custody. Broker provisioning rejects weak
caller and issuer keys, and capability and request proofs use strict signatures.
All 84 kernel DPoP tests and all 177 broker library tests pass, with no ignored
tests. Owning all-target Clippy, format, formal mirrors and proof coverage pass.

Source `dad90af0fc4f185035ee1133bca71e0f77d00664` supplies the existing qualified
native fixture and enforcing CLI to the SDK parity workflow. Its hosted failure
correctly refused an absent `CHIO_CAGE_INIT`; the extended workflow contract
reproduces that omission and passes all 13 methods after repair. Native execution
of the repaired lane is still required. The
[kernel, broker and native workflow evidence](audits/foundation-kernel-broker-qualification-20261005.json.gz)
preserves the original failures and bounded component results separately.

GitHub Codex reports no major issues for `69435a1a5b` in
[its completed review](https://github.com/bb-connor/arc/pull/1160#issuecomment-5986922987).
The committed Swift package passes on that source in PR run `37254058490`;
push run `37254049495` also passes the package and framework rebuild. Neither
record qualifies the subsequent kernel, broker or workflow changes. Final review,
terminal hosted checks, Linux/native/trusted evidence and protected merge remain
open.

Source `6428fac61a1bcb18b1d764f9a74591a8e226610d` carries the rebuilt Swift
framework and the next independent-review repairs. Source `60ec98d6fd` passed
all five native Swift consumer tests in rebuild job `111582101361`, run
`37252196996`. Artifact `11321617698` was downloaded with its GitHub ZIP digest,
manifest and installed file hashes verified. The separate old committed-package
job failed, so the overall run remains failed. The later passing committed SDK
checks are recorded above; final foundation acceptance remains open.

Codex's review of `60ec98d6fd` found incomplete Swift dependency triggers and
weak Ed25519 sender constraints. The workflow now covers all workspace crates,
vendored sources and root Cargo inputs. A shared sender-key decoder rejects weak
keys at registration, decoding and runtime; DPoP and the adjacent JWT verifier
use strict signatures. Four attack regressions failed before the repair; all
137 MCP remote tests and all-target Clippy now pass. The
[sender and mobile evidence](audits/foundation-sender-mobile-qualification-20261005.json.gz)
retains those results and the unsuccessful attempts separately. This is component
qualification, with final hosted/native/trusted and merge acceptance still open.

The [legacy integration comparison](legacy-integration-reconciliation-20261005.json)
records six bounded assessments of two #1029 repair commits. Current source
already contains cumulative-approval checks and a different retry runtime with
millisecond scheduling. Transcript validation and the composition of legacy
credit evaluation with facility-backed minting still need reconciliation.
#1029 remains open with all 219 patch-unique commits and 78 review threads
preserved; this comparison does not establish whole-PR equivalence.

GitHub Codex completed independent review of `19df31ad93` with two P1 findings:
stale generated proof coverage and a bundled Swift framework behind the wrapper
ABI. That review is not approval. Source `d0e88d93f1c6a80047388208fc2f989b6f44b923`
regenerates proof coverage, repairs the fuzz and Docker dependency graphs, and
rejects weak FROST transport keys with strict signatures in both rounds. Three
forgery regressions failed before the repair; the authority suite now passes 23
tests with only the explicit vector-regeneration utility ignored. All-target
Clippy, locked fork reconstruction/deployment resolution and Cargo Vet pass.
The [follow-up evidence](audits/foundation-review-followup-20261005.json.gz)
retains failures and subsequent local results separately.

The repeated archive finding is already repaired by `58cc1b55bc`: the current
reader authenticates schema-6 archives without rewriting them at startup. All
16 writer/checkpoint boundary tests pass, including resumed rotation after
restart. No duplicate production migration was added. Swift's former test
accepted `bindingUnavailable` as success; stronger tests now require real Rust
calls. Native run `37251015566` failed all three Rust consumer tests with the
unavailable binding; both App Attest wrapper tests passed. The rebuilt artifact
and remaining candidate acceptance are recorded above. The ledger also maps issue-summary findings to their original requirements,
so findings outside inline threads retain an explicit owner and acceptance.

Source `1ae6920d14f7e3e5c59122a189f26bfdb81bffbd` repairs the consumer findings
and the reproduced qualification regressions. The
[repair evidence](audits/foundation-sprawl-repairs-20261004.json.gz) retains
original failures, intermediate failures and subsequent local component results
separately. This is not final independent, hosted, native or merge qualification.

| Obligation | Source repair and local verification | Remaining acceptance |
| --- | --- | --- |
| PR2 / A2A thread | Duplicate-aware unsigned JSON-RPC and SSE decoding; ordinary decimals pass and tampered embedded authority still denies. Edge: 105 tests; adapter: 117. | Final candidate review; broader unsigned HTTP-reader inventory remains open. |
| PB5 / registry thread | Stream within the 16 MiB reader limit, sync a staged file and publish atomically. Exact-bound reopen and oversized-write preservation pass. | Review and supported filesystem qualification; task-ID and retention policy remain separate PB5 work. |
| PB9 / discovery thread | Enforce the 8 MiB OpenAPI limit before sized or chunked buffering. The CI-style serial API Protect suite passes 257 tests. | Independent candidate review and hosted acceptance. |
| PR10 / recursive reader thread | Borrow raw subtrees instead of retaining depth-multiplied owned copies. Three controls pass, including a 12 MiB nested value under a 512 MiB process limit. | Final review; depth-bounded rescanning remains, with no single-pass CPU claim. |
| TR9 / mobile thread | Swift, Kotlin and React Native source wrappers and binding guides match the current exports. TypeScript builds; 31 host Rust FFI tests and five rebuilt native Swift tests pass. | Qualify the final committed Swift package and supported Kotlin consumers; complete final review and landing. |

The four affected consumer packages pass all-target Clippy with warnings denied.
Private authority-directory and monotonic-clock fixtures pass four and nine
tests respectively. Extracted control-plane initialization tests pass all six.
The keyring event, response-type and pending-approval inventories pass eight,
16 and six tests. A later JSON rerun initially selected zero tests; the corrected
invocation passes all three, and the zero-test result remains unqualified.
The production egress, wire schema, formal workflow, ledger, reader census and
complete security CI-contract regression checks pass. Cargo Vet passes without
added exemptions: the lockfile adds only the existing audited `tempfile`
dependency edge. Both image and structural-checker lock digests are updated;
fresh source-bound image qualification is still required.

The real Drogon smoke passes its C++ contract, allowed/denied calls and durable
receipt projection using explicit private signing custody. An unsafe checkout
ancestor still refuses authority custody; the smoke supports a private artifact
root without changing those permissions or weakening the check.

**Foundation remains blocked.** Native C++ and PostgreSQL workflow consumers
now receive the existing enforced fixture and enforcing CLI build. This repairs
their missing inputs, but is not an execution pass. The PostgreSQL source now
uses mediated routes; its complete native composition remains unqualified. No socket permission or
required check is relaxed. The local host is ARM64, so it cannot supply the
required trusted Linux x86_64 campaign or hosted provenance. Final source authorization
and qualification remain pending; the superseded refresh is recorded above.
The repository's trusted-definition variable now selects the actual #1167
merge, after exact blob equality was verified for all five authority workflows.

All 22 survivors have explicit open destinations. #1136's original repair is
already carried by exact patch equivalence at `1898aa9d5fb0`; it remains open
until the foundation landing and native obligations are accounted for. #1029
retains 219 distinct non-merge patches and 78 review threads. Its path/blob
inventory is in the repair bundle, while semantic reconciliation remains open.
No unmatched valuable work is closed.

**Current landing state (October 4):** #1168 is merged to `main` at
`4e3d94f07df30f37f364dd562b3e793c5cbf4e68`. All 25 exact-head workflow runs
passed on attempt 1, with 79 successful and ten explicitly skipped checks;
all 13 review threads are resolved. #1167 is now merged through protection at
`4f3c967f04af40b5025b9222e8db95a3aee0b5f4`, preserving exact head
`dd0e727ae6bc49728ec0e7e77be9b52ef85768a4` and the actual #1168 parent.
All four required checks passed. All eight exact-head runs are terminal on
attempt 1: seven succeeded and the historical-source controller refusal remains
failed. There are zero review threads and a Codex thumbs-up after the candidate
push; no formal GitHub review is claimed. Retained independent source review and
the repeated 20-method suite cover the unchanged definition bytes.

Local merge `f934e3ef7b` retains the actual definition landing without changing
the prepared source tree. The reusable caller now pins that full protected merge,
and its structural contract passes. All five authority workflow blobs match the
reviewed and landed prerequisite. #1160 is the sole active landing vehicle;
the bounded cut is committed, while final review and native/trusted/hosted
qualification remain pending. The [definition landing bundle](audits/foundation-definition-landing-20261004.json.gz)
retains the exact PR, protection, merge and component records. The foundation has
not landed.

The bounded-candidate review of `bc10d2b523` produced seven threads. Production
repair `dcae5d7ba4` uses the shared authority clock for worker issuance and
authentication, retires stale ACP-Client contexts before every capability check, and
keeps malformed audit frames from terminating the broker daemon. Six worker
controls reproduce the original defect; all 18 worker protocol tests, 206 ACP-Client
library tests, and three broker process tests pass. The broker process tests
reject wrong shapes, malformed JSON, duplicate keys and invalid UTF-8 before
valid provisioning, and retain graceful restart and no-secret-crossing checks.
The owning Clippy checks pass.

Fixture repair `a59fb7f564` reconciles Unix-only SQLite test modules, PQ fixture
visibility, injected nonce expiry, typed JWT errors, generated SDK models and
vectors, no-std tests, Cargo Deny inventory, and formal/fuzz/conformance test
inventories. All four generated-language checks, 73 Python model tests, Go
package tests, 109 vectors, 91 Unix recovery tests, 75 PQ threshold tests, all
ten active-defense scenarios and all ten process crash/recovery tests pass in
their retained component runs. Native MCP targets compile and four proxy
identity controls pass; actual Windows and native MCP execution remain required.
The runtime spine campaign completed successfully in 746 seconds; its original
running observation and malformed invocation remain retained. The npm parent-source
re-review passes eight real-scanner controls without broadening advisory scope
or claiming the advisory itself fixed.

Formal repair `b5ac107a94` pins Kani 0.68.0 and compiles its exact upstream source
with the one-line [upstream signature correction](https://github.com/model-checking/kani/pull/4819).
The actual Linux installer passes, the hosted kernel component verifies, and
reachable `catch_unwind` still fails as unsupported. The patch changes no proof
assumption or runtime source. The older MSRV failure, compiler crash and initial
zero-matching-harness invocation remain retained. The complete final proof sweep
is still required.

The [bounded review repair bundle](audits/foundation-bounded-review-repairs-20261004.json.gz)
retains these results and the unsuccessful hosted campaign. That historical ledger had
**1,382 requirement records**, including all seven then-current threads, the repair
boundaries and the incomplete native campaign. The worker and ACP-Client threads have
source repairs and their resolution is verified in the live API; five consumer
threads remain open under PR2, PB5, PB9, PR10 and TR9. Their original acceptance
and earlier foundation review assignment are preserved in each row's history.
They receive sequential follow-up landings under the existing
[foundation acceptance scope](foundation-acceptance-scope.md), and are not marked
fixed. Missing native fixtures in separate PostgreSQL and C++ consumers remain
explicit consumer acceptance. Shared SDK/Conan/Drogon HTTP 500 failures were
traced to the local authority fixture's directory permissions, not an established
upstream package outage.

Follow-up repairs `3a5aacd8e7`, `b137e2ad0a` and `7d32192a40` fix the remaining
Unix-only re-export, reconcile the broker/threshold/flow exact inventories,
resolve existing npm security overrides, and create private shared HTTP example
state. The actual CLI regression passes authority retrieval, issuance and file
permissions, then verifies refusal of an unsafe existing parent. The threshold
gate passes 47 tests and the security-types flow target passes 26, with zero
ignored. The full CI-contract mutation suite passes. The real OSV scan has zero
effective findings; eight advisory-scope controls, 78 node-http tests and a real
Miniflare request pass. Previously scoped advisory identities remain explicit.

The return-value proof repairs retain owned error results without exploring
unrelated error destructors. The Merkle proof passes 1,479 checks and catches a
real left/right traversal mutation. All 21 non-core harnesses pass, and three
attestation-model mutations fail their intended assertions. Across the retained
runs, all 53 PR-manifest harnesses have a successful local component result.
This is not a single final-candidate hosted sweep or proof of the modeled native
quote implementations. The original full sweep timed out; the first remainder
was cancelled, and the hosted runners lost the original expensive proofs.

The [follow-up repair bundle](audits/foundation-followup-repairs-20261004.json.gz)
retains those attempts, terminal results, review resolutions and the native
preflight cancellation. On superseded source `7c6bf2c8fd`, six of 35 mutation
campaigns completed before cancellation after 16,644 seconds. Their actual
baseline and mutant results remain retained. Repeated cold compilation between
isolated commands exposes an unresolved execution cost; the remaining campaign
and final-source native qualification have not completed.

These commits still require fresh independent review, exact-candidate hosted
checks, complete source-bound mutation/native evidence and the trusted capture
chain. Source authorization has not been rotated to an unqualified candidate.
There is one active landing PR, #1160. The later consolidation above closes the
57 superseded containers while carrying all source and review obligations into
this still-unmerged foundation.

Projection `059c33104a` externalizes exactly 14,764 evidence files, keeps six
required local inputs byte for byte, and rewrites 101 links in 38 documents to
the immutable archive. The latest complete source is preserved remotely at
`archive/security-foundation-before-cut-20261004` (`bae73644c3`). Both required
histories and every later source repair remain ancestors of the cut. The cut
changes no production runtime source and preserves all 1,353 requirement rows.
Historical path literals resolve against archive `ecb44791501c2aba671de2a967d2506f039ab42e`;
use that commit's GitHub tree or `git show COMMIT:PATH` when a local artifact has
been externalized. Historical evidence keeps its original qualification limits.

The cut has 5,794 changed paths against prerequisite main `4f3c967f04`. Every path
has one primary review owner in the following dependency order. The retained
[projection bundle](audits/foundation-projection-20261004.json.gz) contains exact
path inventories and hashes; its own bookkeeping is a later packet-7 addition.

| Packet | Boundary | Paths at the cut |
| --- | --- | ---: |
| 1 | Wire, trust and time contracts | 326 |
| 2 | Durable authority and receipts | 938 |
| 3 | Kernel/process and privileged native boundary | 841 |
| 4 | Response and control-plane composition | 582 |
| 5 | Exposed consumers and network authority | 1,396 |
| 6 | Export, notification and existing product consumers | 88 |
| 7 | Qualification and operational definitions | 1,623 |

Ledger identities, all three source-copy controls, the full release-truth gate,
review classification, CI structure, all 20 definition methods and the 82-test
cage source inventory pass on the cut. These are bounded source checks. The
existing classifier retains its 15 defined classes, with 14 active in this diff.
Native execution, full mutation refresh, independent final review and exact
hosted qualification remain required before the foundation can land.

Before the bounded review repairs, the inventory contained 1,353 records. Commit
`dfb7543f40` adds five negative response-mode controls. Each detects deletion of
its production guard; restored source passes 39 focused tests with none ignored,
formatting and both owning crates' all-target Clippy. RP1 remains partial:
SQLite outbox invariants, authority-daemon mode checks and its distinct rejection
code still need their own controls and final candidate acceptance.

Two native-runner defects are repaired in source. Commit `875c5ba6d5` keeps the
five broker helpers in the fixed candidate-owned artifact target for their gate,
so the next command's ordinary Cargo cleanup cannot erase them. Its shell
regression fails before repair and passes afterward, and the complete
CI-contract suite passes in 556.170 seconds. Commit `80516260bc` permits bounded
broker readiness up to the smaller of 420 seconds and the operation budget;
cache setup already allowed 300 seconds plus execution probes. The delayed
readiness, shorter deadline and fixed ceiling controls pass, as does the full
CI-contract suite in 561.131 seconds. Process quiescence and the outer host
execution deadline remain unchanged. A real Linux image at
`536a677369` subsequently built successfully, matched all 14 installed boundary
files, and passed the Docker hostile-boundary suite in 77.817 seconds. This
component does not complete the native gates or final independent review.

A separate direct Linux cage run at `7c6bf2c8fd` passes all 82 tests, 29 real
probes and ten helper mutations with zero ignored. The initial driver parse
failure ran no native tests and is retained separately. The second native
mutation scenario, broker destination rebinding, also records a passing baseline
and one caught mutant; its command logs were removed by normal gate cleanup
before retention, so only its outcome and case bytes are retained. The third native
scenario, execution overspend, also passed its baseline and caught one mutant
with zero missed, unviable or timed-out mutants. Its outcome and case bytes are
retained; per-command logs were removed by normal gate cleanup. The complete
35-campaign refresh remains running and does not qualify later source.
The [response and runner bundle](audits/foundation-response-runner-controls-20261004.json.gz)
retains these bounded observations, failed fixtures and a zero-test invocation
without converting them into final foundation acceptance.

Native startup
repairs include source modes, exact bind-mount identity independent of Docker's
array order, bounded escaped verifier diagnostics, and constrained normalization
of valid Cargo-mutants Rust module paths. The latter passes eight boundary
methods, the existing checker fixtures and the real 16-file package inventory.
Ordinary validation still rejects stale mutation evidence. The first `c8d15236d2`
image build failed during unpacking because the worker disk was full. After
reclaiming unused private build cache and preserving every image ID, the exact
rebuild and all 14 installed boundary checks passed. The native run then failed
on an outdated mutation target after 127.052 seconds. These attempts remain
separate. The
[startup evidence bundle](audits/foundation-native-startup-20261004.json.gz)
preserves the original failures and component results.

The complete target scan found seven moved campaign owners and four moved test
paths after the response-model and cage crate extractions, affecting eight
campaigns. Commit `0e5a5812e6` repairs those references and two helper build gaps.
Both new helper regressions failed before their repairs; the final fixture block
passes. Real Cargo-mutants 25.3.1 selects all 35 intended viable mutants. Existing
outcomes remain unchanged and stale, and actual native execution is still
required. The [owner repair bundle](audits/foundation-mutant-owner-repairs-20261004.json.gz)
retains the source scan, regressions, exact selectors and failed native attempt.

The next native attempt on `0e5a5812e6` was cancelled after a confirmed invocation
defect: Cargo-mutants' cross-package baseline ran zero matching consumer tests
and derived its deadline from the smaller extracted owner. Commit `37cdda0454`
includes the existing consumer in the baseline. A real two-package Rust
regression failed before repair and then passed with one positive control and
one caught mutant. Commit `7c6bf2c8fd` permits four candidate compile jobs within
the existing four-CPU container quota. Mutation scheduling, command resets and
the memory/PID limits remain unchanged; forwarded concurrency variables are
rejected. Wrapper and adversarial fixtures pass. The complete shell gate still
rejects stale outcomes. The [baseline repair bundle](audits/foundation-mutant-baseline-repair-20261004.json.gz)
preserves the cancelled attempt, regressions, source review and cache cleanup.
The image for `7c6bf2c8fd` builds and all 14 installed boundary checks pass.
Its first native scenario passes the consumer baseline and catches the selected
response-plan authority-binding mutant, with zero missed, unviable or timed-out
mutants. The full refresh and final input-bound outcome validation are still
running. These component results do not qualify a later composed foundation.

The [definition composition bundle](audits/foundation-definition-composition-20261004.json.gz)
retains those partial native records, the complete composition regression
results and PR-retirement preparation. All 57 conditional retirement candidates
are now draft, including #1156. None has been closed. Original unique heads for
patch-equivalent #1140, #1139 and #1138 have remotely verified archive tags.
Their closure and retargeting of #1155 and #1172 still depend on the qualified
foundation reaching `main`.

Three superseded native preparation images were archived, fully checked and
successfully restored before their exact image IDs were removed from the worker
cache. The archive remains on the mounted evidence volume; the current image and
all other image IDs were retained. The bundle preserves the first failed archive
validator, corrected OCI index/manifest/config/layer verification, real restore
and explicit removal records separately.

Ruling: use the existing container CPU quota for candidate compilation while
keeping one mutation and one broker command active at a time. Dispose of Cargo
home, ordinary target and temporary state between commands. Candidate-owned
helper artifacts live only within their gate and are cleared at its boundaries.
Higher compilation memory may fail within the
unchanged 12 GiB limit; native duration and memory acceptance remain open.

Ruling: #1167's non-required controller run rejected the historical configured
source authorization, which predates the foundation execution files. Preserve
that failure and qualify this definition-only prerequisite through its reviewed
exact source and required ordinary CI. Do not change source authorization to
make the prerequisite green. The foundation still requires its full authorized
native capture and trusted evidence chain. If this separation were wrong, the
definition merge would lack required execution coverage; it cannot be used as
foundation acceptance.

**Architecture:** Preserve the accumulated branch as an immutable reference.
Land dependency closure and trusted workflow definitions first. Use PR #1160 for
the bounded foundation; qualify subsequent changes in dependency order. Keep at
most two PRs in the active landing queue.

**Tech Stack:** Rust, Cargo Vet/Deny, Python, Git, GitHub Actions and the existing
native Linux qualification and evidence contracts.

**Spec:** The user's October 4 landing directive, the
[launch execution contract](launch-execution-plan.md),
[September completion plan](../superpowers/plans/2026-09-22-security-roadmap-completion.md),
[assurance closeout](../superpowers/plans/2026-09-25-security-assurance-closeout.md)
and their recorded review corrections. This ledger changes sequencing, not the
security acceptance requirements.

## Global constraints

- The preserved source is `ecb44791501c2aba671de2a967d2506f039ab42e`, tagged
  `archive/security-roadmap-pre-landing-20261004`.
- Preserve security history `5d1a9ec0d900bd03ce55de903919d972be852d79` and process
  history `2e84f121273df7f205cc218739b86e93c91bdc37` in the foundation.
- A source repair, local pass, hosted pass, merge and operational acceptance are
  separate states. Historical checkboxes do not establish current qualification.
- Do not exempt the unaudited AWS-LC Rust dependency or weaken required checks.
- Use one Cargo owner per checkout, locked dependencies and `umask 022`. Bind
  `CHIO_CHECKOUT_ROOT` whenever a Cargo target is outside the checkout.
- Do not discard branches, untracked evidence or unique commits. No history
  rewrite is necessary for preservation or PR retirement.
- Workbench, funded-work, research and Mercury proof-feature development remain
  outside this security landing queue. Existing security repairs stay preserved.
- Automatic response remains disabled. A foundation merge is not M10 release or
  M11 pilot acceptance.
- Ruling: continue execution inline without subagents, as explicitly directed by
  the user. Retain completed independent reviews and require the final hosted
  review and qualification evidence; do not describe self-review as independent.

## Review focus

1. Missing or duplicate requirements in the ledger must be reported, including
   requirements inherited from review threads and superseded plan prose.
2. A dependency audit must identify exact upstream bytes and the local patch;
   Cargo Vet's registry-version model alone cannot authenticate a path fork.
3. Reduced build contexts and standalone locks must consume the same reviewed
   dependency, and its regression must actually run in CI.
4. A selected older foundation must carry later repairs to boundaries it exposes;
   choosing an old commit is not evidence that it is safe to merge.
5. PR retirement must preserve unique source and unresolved review obligations;
   an ancestor branch closed as superseded is not independently merged.

## Source of truth

The companion `landing-ledger.json` records each requirement's source,
disposition, repair/evidence references, remaining acceptance and landing unit.
It also records the PR ancestry inventory. Status pages link here instead of
maintaining competing continuation queues. Historical reports remain evidence
for their named source only.

The initial inventory contains 1,303 obligation records from 39 source documents:
explicit plan tasks/checklists, named findings, 109 inherited thread dispositions
and nine prerequisite review threads. The October 1 slices account for all 128
execution findings and 69 product/compliance findings. These records overlap by
design and are not 1,303 distinct defects. Uncorroborated historical claims remain
open for source/acceptance reconciliation; no count establishes readiness.
The October 4 prerequisite review adds 14 audit, regression and residual-debt
records, reaching 1,317 records from 45 source documents. Four further dependency
findings and three trusted-definition obligations bring the current inventory to
1,324 records from 49 source documents. These include the standalone lint boundary,
FIPS wrong-key regression, duplicate inventory, cipher module size, late-label
publication, conditional CI-history failure and bounded App issuance hardening.
The live retirement audit adds seven previously unmapped PR threads, bringing the
inventory to 1,331 records. They cover repository command framing, offline report
compatibility, preserved adaptive timeout provenance, macOS temporary paths,
release provenance ordering, six-host acceptance and the HTTP 201 approval client.
Their repairs and acceptance remain explicit; presence in the ledger is not closure.
The HTTP 201 client repair is committed at
`05b16402964e7288a80ed367d82b0ec88b2708eb`: final focused fixtures and independent
source review pass. Its foundation integration, native/hosted acceptance and
original thread disposition remain pending.
Three subsequent #1168 review threads and the exact serialized-patch-context
scanner repair bring the inventory to 1,335 records from the same 49 source
documents. The checker-context failure was reproduced and repaired; the reported
OpenSSL startup failure was not reproduced in the original static executable.
Explicit linkage hardening passed the real pinned native rebuild and a
read-only scratch-container runtime check. All three new threads are reconciled;
terminal exact-commit hosted checks and protected merge remain required. These
results are separate from full quickstart image or publication qualification.

The October 4 reconciliation assigns the 197 named October 1 findings by their
included owners: 126 foundation obligations and 71 bounded follow-ups. Of the
126, 38 retain inspected source repairs, eight retain partial repairs, six have
open archive-source observations and 74 retain original findings not freshly
reproduced. These are review and acceptance assignments, not 126 newly confirmed
defects or completed requirements. Source identities, linked checklist records,
historical evidence and remaining acceptance stay intact.

The foundation integration adds two concrete qualification repairs, reaching
1,337 records: current formal traceability/cancellation-clock modeling and
precise stub classification. KG4-KG8 now link their committed bounded repairs
and [retained source evidence](foundation-containment-20261004.md). Broader
original requirements and candidate acceptance remain open. The length-8
`SafetyInv` check passed in 5,598.248 seconds with retained exact model inputs.
The earlier 300-second timeout remains a separate unsuccessful calibration.
This is bounded model evidence, not runtime refinement. The broader affected-package run ended with
1,437 passed, one failed and one ignored. Its stale weak-key fixture was repaired
and all 83 finding-verifier package tests passed; the original campaign remains
failed and did not reach whole-package kernel tests.

The next source reconciliation reaches **1,342 records**. It records native
runner/wrapper binding, the checkpoint fixture repair, confirmed HTTP/portable
security-binding loss, post-refresh authority-time gaps and unbounded child
stderr. SF6 now links its explicit numeric decision. Preparatory packet 1 and 2
reviews and unsuccessful campaigns are in the
[review evidence bundle](audits/foundation-review-reconciliation-20261004.json.gz).
The HTTP/portable binding and post-refresh authority-time repairs are now
committed and independently source-reviewed. The later MCP and secret-output
repairs are recorded below; final qualification remains pending. No prerequisite
or foundation merge is claimed.

All six preparatory source packets now have retained reports and 148 linked
requirement assessments (including reviewed follow-ups). The
[acceptance scope](foundation-acceptance-scope.md) distinguishes included-owner
review from completion of every product feature. The
[frozen packet bundle](audits/foundation-packet-reviews-20261004.json.gz) has SHA-256
`dc2b69529a77c9a7cdad6aca1479beac587e988e72fcd708ed638fbfa36ac545`.
None of those reports qualifies the final integrated candidate. Later repairs,
remaining source findings and unexecuted acceptance stay distinct.

The current inventory contains **1,343 records**, including the three stale
kernel fixture migrations. Binding containment is committed at `ec1640c460`;
the owned-time repair at `7f168a0fb9`; and authenticated receipt, bounded journal
and retention fixture updates at `5ec8472b72`. The clock owner passed 33 tests.
The whole kernel campaign recorded 1,735 passed, one failed and two ignored;
its only failing target was the stale retention fixture. After correction, all
11 retention tests and strict lint passed. That focused result does not relabel
the earlier campaign or qualify the final integrated candidate.

The [authority follow-up evidence](audits/foundation-authority-followup-20261004.json.gz)
retains 109 records, their hashes, original failed commands, later successful
checks and independent reviews. Its SHA-256 is
`82a0fc321c609ab455e421d81ebc473163fff561df6b25882c5b4dc0155c5053`.
It also preserves the completed length-8 model result, scope review and archive
retrieval evidence. A fresh isolated Git fetch and anonymous HTTPS download both
retrieved the 14,764 evidence files selected for externalization with matching
bytes. Retrieval proves availability, not the truth of historical evidence.

MCP aggregate ingress and stderr containment is committed at `ea7b65b9b5`.
The final component run passed 144 unit tests and one integration test, with
strict lint and independent review. Shared admission counts wire bytes, JSON
nodes and decoded text before authoritative allocation; fixed stderr fragments
bound newline-free child output. These accounting limits do not claim an exact
process memory ceiling. Both the original failures and the later diagnostic
lock regression remain retained.

Canonical secret output now uses one checked, fixed allocation at `fffe1bdc33`.
The source review and 91 focused tests passed, along with a no-default build
and final strict lint. The original output-growth failure and the intermediate
test-fixture lint failure remain separate records. The same commit corrects
two unqualified FIPS Rustdoc claims and one test-only sorting lint. The
[memory-boundary evidence bundle](audits/foundation-memory-boundaries-20261004.json.gz)
retains the input snapshots, command logs and independent reviews. The inventory
remains 1,343 records at that checkpoint; composed foundation acceptance is still open.

The consumer-repair checkpoint contains **1,344 records**. The additional obligation records
the reproduced native unsigned-discovery decimal regression. Its repair and the
wrap evidence-claim containment are committed at `690ab00ada`. Sixty portable
tests and strict lint passed. The real native discovery control failed on the
baseline and passed all five modes on the frozen CLI snapshot; independent source
and native-evidence reviews accepted that component. This snapshot predates the
separate verifier test-module extraction and is not the final integration tree.
Wrap now refuses an explicit receipt-store option before launch and no longer
emits an unbound verification stamp. Durable denial evidence remains a follow-up.

Alert authenticity containment is committed at `6a4bfdad7c`. Paging requires
independent operator pins and fresh receipt ID, strict signature and action-hash
verification. The five original negative cases each reached both paging test
backends. The repaired default suites passed 199 tests with one explicitly
ignored feature-specific control; a separate actual P-256 feature run passed
that control. Six startup controls, strict lint and independent source review
passed. Existing paging deployments must configure pins before upgrading.

The verifier test-module extraction at `5c6b637af3` preserves both test bodies and
the existing file-size cap; all 83 package tests and strict lint passed. The
formal refresh at `8dd57215da` updates one reviewed portable-binding mirror,
documents its model limits and regenerates coverage. All 232 mirrors match;
65 rows and 179 declared artifacts are current. No new theorem is claimed.

The [consumer repair evidence](audits/foundation-consumer-repairs-20261004.json.gz)
retains 206 records, including command logs, source inventories, reviews and
original unsuccessful campaigns. Its SHA-256 is
`8d0db384ec986bd6f4af09bbd8d5024c1b59f1ada5dc1606aafbdabd67aa53ae`.
It also retains the disposable #1167/foundation composition preflight: all 596
named controls passed after including the 15 approved additions. The earlier
observer failure and incomplete 581-control assembly remain separate records.
Actual merged-base checks and final foundation qualification are still required.

The current inventory contains **1,346 records**. Twenty-five bounded #1168
requirements now have verified main ancestry and completed prerequisite landing
acceptance. Their prior acceptance lists remain in the JSON history. The two
new obligations record native wrapper defects: Docker's bind inventory order
was treated as authority, and `umask 077` prevented the isolated identity from
reading materialized source. Both failed before repair and pass component tests
at `98911149a4`. A native retry passed those startup boundaries but failed later
in the trusted verifier. The diagnostic repair at `77b8302ade` preserves a bounded,
escaped output tail only after verifier and broker cleanup; it does not change
acceptance. Final native/trusted evidence and independent hosted review remain
required. The [prerequisite landing evidence](audits/foundation-prerequisite-landing-20261004.json.gz)
retains 62 records, including unsuccessful attempts, with SHA-256
`fcaa9561afc96351a7f5cb9db108d6ae3d741c498e12c22215a439bce3305893`.

## Active queue

| Order | PR | Responsibility | Acceptance |
| --- | --- | --- | --- |
| 1 | [#1176](https://github.com/bb-connor/arc/pull/1176) | Ten-file trusted runtime-definition prerequisite | Exact source independently accepted; protected hosted checks and new-definition acceptance pending |
| 2 | [#1160](https://github.com/bb-connor/arc/pull/1160) | Bounded process/security foundation | Remaining P0/P1 and now P2 repairs, final owning/review and native/cold/trusted/hosted evidence, protected merge remain |

Prerequisites #1168, #1167 and #1175 are merged. #1176 then #1160 are the two
active landing slots. Valuable separate tracks remain open with named destinations.

Later hardening and product-evidence slices receive a PR only when an active
slot becomes available. Their source remains in the preserved reference.

Both prerequisite merges are now present in the foundation history. The bounded
cut preserves #1160 as the foundation candidate behind its trusted-definition
prerequisite. The composition preserves
the audited fork byte for byte and resolves shared manifests by retaining the
foundation source closure with the repaired dependency floors. The committed
projection is still awaiting final qualification.

### Task 1: Establish and validate the authoritative ledger

**Files:** `docs/security/landing-ledger.{md,json}`, existing status indexes and
`scripts/check-security-landing-ledger.py`.

**Interfaces:** Consume immutable specifications, execution records and live PR
threads; produce requirement-level dispositions and a bounded landing queue.

- [x] Inventory all requirement sources and inherited review threads.
- [x] Record repairs and evidence without converting historical passes to current
  qualification; explicitly retain unimplemented and unverified requirements.
- [x] Verify coverage, unique identities, source hashes, evidence links and queue
  limits with `python3 scripts/check-security-landing-ledger.py`.
- [x] Update existing status documents and remove competing continuation orders.
- [x] Commit and publish the reconciled ledger (`f6b9203728`).

### Task 2: Repair and land the prerequisites

**Files:** PR #1168's dependency manifests, vendored AWS-LC source/provenance,
audit records, regression and workflow inputs; PR #1167's five workflow files.

**Interfaces:** Consume Task 1's exact source and review IDs; produce reviewed
dependency closure and trusted workflow definitions on `main`.

- [x] Reproduce the Cargo Vet failure and disposition all 13 #1168 threads,
  including the later vendor, runtime and reduced-context reviews.
- [x] Complete genuine source review and exact fork reconstruction; retain
  failures and run default, FIPS and DES regression qualification.
- [x] Repair confirmed regressions with failing-then-passing checks. Verify
  standalone locks, reduced build contexts and workflow triggers.
- [x] Obtain an independent review and required terminal checks for #1168's exact
  head, then merge without bypassing protection.
- [x] Integrate that main base into #1167, qualify its reviewed definitions and
  exact-head checks, then merge without bypassing protection.

### Task 3: Qualify and land the bounded foundation

**Files:** PR #1160's selected foundation and the production/qualification owners
required by its dependency closure.

**Interfaces:** Consume both preserved histories and Task 2's merged main base;
produce a source-pinned qualified foundation on `main`.

- [x] Select a dependency-ordered cut and map later repairs onto exposed
  boundaries. Preserve all remaining source in the archive reference.
- [ ] Reconcile source, review, native runner, signed capture and CI identities.
- [ ] Run complete foundation acceptance and independent review, repair failures
  without weakening assertions, then require terminal exact-candidate CI.
- [ ] Merge #1160 through protection and verify the resulting main ancestry.

### October 1 finding reconciliation

The JSON's `review_reconciliation` fields distinguish the original review tip
from the archive source inspected on October 4. Product findings were reviewed
at `122414b48e`; execution findings were reviewed at `a2630c20a1`. Their original
wording and source line hashes remain unchanged. An open historical finding has
not been newly reproduced merely because its owner is included in foundation.
Each row records its scope reason, review packet, owner references, concrete
source observations where available and remaining acceptance. Null candidate
identity, `candidate_qualified: false` and `finding_closed: false` are explicit.

Review the foundation in this dependency order:

1. Wire, trust and time contracts.
2. Durable authority and receipts.
3. Kernel/process and privileged native boundaries.
4. Response and control-plane composition.
5. Exposed consumers and network authority.
6. Export, notification and existing product consumers.
7. Qualification and operational definitions.

Carry SR1/PB1/PR1/PR6/TR1 and AP1-AP11 with their exposed owners. TR1's previous
September 30 guard-record pointer was unrelated: its source repair is
`66e9ecc5bda75b15cf2e60d67a220a0c4bb396b2`, with direct-consumer qualification at
`f6c8c39067b7264aed41afbfb8f639675e3137d8`. The superseded pointer is retained as
bookkeeping, and the original failed consumer run stays distinct from its later
passing rerun. Repair checkpoints record provenance, not a cherry-pick recipe.

Keep the partial boundaries explicit:

- EV5 includes API/start retention arguments and serving maintenance wiring;
  other launchers and deployed retention acceptance remain open.
- NC1 includes native grant/base-tool and build/download workflow repairs;
  final supported native and trusted capture acceptance remains open. NC8 has
  an injected preparation clock, with direct issuance expiry/grant/failure
  acceptance still unverified.
- EV1 covers automatic pager minimization; general receipt/SIEM privacy remains
  open. EV15 signer containment is source-repaired, with final qualification
  pending. EV6 covers signed packages, independent pins and
  retained reads, with complete certificates, independent child proofs and a
  separate Mercury proof format still open.
- CA3 covers the catalogued actual JSON routers, not arbitrary macros, dynamic
  routes, generators or other formats. GT1's historical structural repair does
  not classify the later eight `chio-http-serve` paths. CA1's final hosted
  integration remains open.

The observed KG4/KG5/KG6 policy behavior, KG7/KG8 normalized attestation records
and RC9 ambient trust-control clock require current composition and contract
acceptance. Adjacent repairs do not close these questions. Other open historical
findings retain their original evidence and specific acceptance without being
relabeled as newly confirmed defects. The 71 follow-ups retain explicit limits
on foundation claims; moving a finding is not a waiver of an exposed authority
contract or permission to discard an existing repair.

Foundation acceptance still requires a concrete source SHA and supported
constructor/feature set, required owner regressions and full checks, fresh
independent integrated review and terminal exact-source hosted results. The
supported native Linux x86_64 profile requires kernel 6.7 or newer and all cage
prerequisites, source authorization, trusted workflow/caller/controller identity,
helper/runtime and immutable image identity, signed capture and independent
observation. Run the joined capability/task/cage/nonce/receipt evidence against
that candidate through the merged #1167 chain. Preserve required test fixtures,
retrievable original evidence and the distinct failed, interrupted, skipped or
ignored outcomes. No mapping entry establishes M5 operational acceptance,
M10/M11 completion, FIPS certification, broad privacy compliance or a release.

### Task 4: Retire superseded PRs and establish sequential follow-ups

**Files:** The PR disposition inventory, this ledger and affected PR metadata.

**Interfaces:** Consume requirement coverage and proven ancestry from Task 3;
produce fewer open PRs with preserved source and explicit follow-up ownership.

- [x] Verify each retirement against current heads and transfer every review
  obligation to its replacement record.
- [x] Retarget surviving dependents, close superseded PRs with replacement links
  and preserve branches containing unique source.
- [x] Keep at most two PRs active; assign later security slices in dependency
  order and leave unrelated product/research tracks separate.
- [ ] Refresh main/remote/PR identities and report completed and remaining
  requirements with their actual acceptance boundaries.

## Execution record

- October 4: refreshed origin; main remains `f5566d9a765c21cb36652a99c79de64968a656bf`.
  PR #1168 remains `b0dfffb35e5e889d158767e31bfe0d2da1832413`.
  Fresh `cargo vet --locked` exits 255 with exactly one unvetted dependency:
  `aws-lc-rs:1.18.1` missing `safe-to-deploy`.
- Ruling: use the user's explicit execution and landing authorization throughout
  this sequence. Routine skill approval menus do not require another approval.
  Protected checks and genuine audit requirements remain mandatory.
- Ruling: retained raw logs stay outside the source tree; commit concise audit
  reports, exact identities and content hashes. If a required artifact cannot be
  independently retrieved, its public-evidence acceptance remains open.
- October 4 prerequisite candidate: `c5b36bd17bcd4c1189f40285451e30117480c236`
  is committed, pushed and independently source-approved. All nine original
  review threads are resolved. Exact-commit hosted checks and protected merge
  remain pending; main has not moved.
- Genuine AWS-LC review found six partial AES-key initialization sites and an
  invalid private C-string conversion. The fork repairs both and retains DES
  validation. The published registry wrapper is not certified safe to deploy;
  its non-implying review criterion is combined with mandatory authenticated fork
  reconstruction, six deployment graphs, native/transitive audits and tests.
  No Cargo Vet exemption was added.
- Independent review also drove mandatory immutable-source publisher gates,
  build-output isolation, current hosted/formal contracts, static native builder
  dependencies and a disputed-payment regression repair. The original failures
  remain retained. Native default/FIPS/Memcheck and focused repair tests passed.
  Actual aarch64 Alpine builder commands exited zero; 4,379 copied source inputs
  and the Dockerfile match the candidate. This is not full image publication or
  native security-enforcement qualification.
- The npm lock repair removes 23 patchable advisory IDs. Two unpatched
  peer-tooling exceptions expire on October 18 and have independently exercised
  scope/expiry controls. They, three inherited npm exceptions and the inherited
  cpp_demangle baseline audit remain explicit follow-up debt. An effective
  passing scan does not erase the retained raw findings.
- Foundation boundary assessment: retain #1160's lineage and both histories,
  integrate the qualified prerequisites, and project the archive's necessary
  source repairs into dependency-ordered review slices. Bare historical cuts
  omit later custody/authority repairs. RV1-RV5 are mandatory foundation
  obligations because their owners are exposed; they are no longer queued as
  optional follow-ups. The candidate has not yet been constructed or qualified.
- Raw evidence externalization requires dependency analysis. Four evidence
  trees account for 14,770 of the archive's 20,701 changed paths. Required test
  fixtures, exact-source manifests and retrievable evidence must survive a cut.
  The eight `chio-http-serve` paths also need a review-slice owner before the
  broad-diff gate can accept the projection. Existing Mercury security consumer
  repairs remain in scope; new proof development stays in its separate track.
- October 4 named-finding reconciliation: applied all 128 execution and 69
  product/compliance records without adding requirements. Assigned 126 to
  foundation/#1160 (122 newly moved) and retained 71 bounded follow-ups. Corrected
  TR1 provenance and partial EV5/NC1/NC8 records, retained 13 repair provenance
  groups and 57 bounded source observations, and preserved all original source
  identities and prerequisite execution prose. The active queue remains
  #1168 then #1167; no foundation candidate is qualified by this bookkeeping.

- October 4 prerequisite follow-up: dependency candidate `83e8e22cbbf3180430d0025a5627187c4cd1c0e4`
  preserves the reviewed standalone unwrap/expect policy and FIPS wrong-key repair.
  An exact forced-warning inventory supplements normal deny enforcement; 34 narrow
  items cover 39 distinct sites. The library passed 386 default/legacy and 492 FIPS
  tests; the mandatory source/audit/lint composite passed with authenticated
  reconstruction of all 186 files. Independent review approved the module move
  and exact exception spans. All ten source review threads are resolved; terminal
  exact-head CI and protected merge remain open.
- The superseded `5e17dd7703` hosted run failed the unchanged cipher file-size cap.
  The new source moves the identical HKDF key conversion into the existing key
  module, reducing the public cipher module from 2,271 to 2,258 lines under the
  unchanged 2,266 cap. The failed campaign is retained, alongside the earlier
  duplicate-baseline failure and actual FIPS wrong-key failure.
- Trusted-definition repair `859b2c26354099f6a11e5565768b77607780b344`
  revalidates labels/mode at success publication and explicitly propagates CI
  catalog failures from helpers invoked in Bash conditionals. The initial 14
  passing controls did not cover the catalog defect; independent reproduction
  and the later 20-method suite exercise the actual conditional helpers/callers,
  retries and all five revocation namespaces. Independent source review and a
  fresh root rerun passed. The actual merged dependency base, exact-candidate
  hosted checks and protected merge remain required. Real App operation and
  native/trusted foundation evidence are not established by these fixtures.
- Ruling: retain explicit repository selection at App token issuance as bounded
  follow-up hardening. Current publisher/revoker code rejects any post-issuance
  scope other than this repository before writes; no cross-repository write path
  was established by review. This is not a waiver of identity or scope checks.

- Ruling: prepare #1160 locally while prerequisite hosted checks run, using the
  preserved archive, latest published ledger and independently reviewed
  prerequisite heads. This avoids idle integration work; it does not change
  landing order. Bind and integrate actual prerequisite main merges before
  artifact projection, exact-candidate qualification or protected foundation
  landing. Keep #1160 outside the active landing queue until a slot opens.
- The provisional dependency integration retains the complete authenticated
  AWS-LC fork from #1168. Resolve shared manifests, locks, workflow contracts and
  source ratchets semantically, preserving the foundation's later exposed-owner
  repairs. No blanket choice of either branch qualifies that composition.

- Ruling: qualify current protocol names as ACP-Client in current documentation
  and review synopses. Preserve the original frozen reviews and source identities.
  The release-copy gate remains unchanged; three ambiguous historical artifact
  lines remain failing until the reviewed archive projection removes those local
  copies. No passing whole-tree release-copy result is claimed before projection.


## October 6 closeout source and review reconciliation (staged)

The staged ledger contains **1,738 requirements**: all original 1,735 identities, complete values, repairs, remaining acceptance, recursive key order and compact row bytes remain unchanged, followed by CR001 P2, CR002 P1 and F011R1 P2. The original 1,609 obligations, 115 review rows, ten architecture records and NDR001 remain preserved. Original Markdown is the complete unchanged prefix. Earlier preparation snapshots remain in the stage history. Coverage is bookkeeping.

Observed integration source is `c20b34daa69afb2132b11c0c33935ad3896b9afc`, frozen for the finite17 driver batch. The current short status has 11 entries, covering original cause/frame tests, NDR lifecycle test paths and trust-boundary catalog/checker work. The original cause8 plus frame4 and NDR5 batch is **pending**; this addendum claims no terminal17 result or new producer repair. A fresh closed source/document/evidence guard is required after those captures finish and before installation by the Root-designated closeout writer.

CR001 retains corrected admin Provision/Rotate write-path source acceptance through `188a1e9365` and `11326b1f61`: genuine conflicts stay typed while mandatory-schema and corrupt-parent failures retain native fatal storage. Historical Linux endpoint4/3 then7/0, store13/2 then15/0, broker246/0 and strict two-package Clippy0 remain bounded external evidence without independent exact-list/runtime capture certificates. The separate resolver correction does not broaden this acceptance.

CR002 retains bounded original-byte signed-receipt Rust/helper/C-ABI, SDK/client and current Mercury reader source reviews. Actual earlier Linux SDK owning results remain 118+83+222+48=**471 passes**, plus TS strict2. Original duplicate forgeries, WASM5/1 label mismatch, broad Mac mixed logs and missing-httpx/pure25519 setup attempts remain retained. No Rust/FFI/Mercury/native or whole-current-candidate qualification is added by this refresh.

F011R1 is now source-integrated at `21ebd9d3bc6b12aa5a157a489dc824caf8592f24`. Its genuine original16 RED remains store4/2 plus broker6/4 on unchanged source. The retained GREEN is exactly store6/0 plus broker10/0, with exact lists/inventories, exits0 and unchanged source. An accidental rerun overwrote the earlier same-ID GREEN artifacts before detection; the earlier bytes were not preserved. This ledger counts **one retained focused16 campaign**, preserves the disclosure and original RED, and does not reconstruct or double-count the lost earlier GREEN. Current repair/test bytes match the committed correction. Combined owning/strict, independent repair review, native and exact final acceptance remain pending.

The landing order remains **#1176 then #1160**, two active PRs, with merged #1168/#1167 preserved. #1176 is pushed and locally clean at `322f08ef4d242ebc543c5d8b5254f06483648d89`. Cached required CI run `37519445884` is queued, with no terminal success asserted. Five historical threads have resolved replies. Local23/59 historical-identity checks, effective OSV exit0, the unchanged unfiltered baseline of five vulnerabilities and scope exit0 are bounded evidence. Original480 failures, df cancellations, mixed/setup evidence and review usage-quota unavailability remain retained. #1176 is not merged; no prerequisite activation or final foundation landing is claimed.

F046 full prerequisite composition and restart revalidation through `6729b685` have scoped SourceAccepted review, with current owning/strict pending. Trusted mirrors at `46c761f0` retain local59 authority passes, new23 fixture passes and the original20 campaign's two failures. Cage20 is integrated at `67558309`; actual development run `37518176596` attempt1 at exact source `09a3e50f43be444c69c93ddc841ac7d816d02349` records full102 and mutation10 passes with unchanged source and UID1001. This is development diagnostic evidence, unattested and distinct from final integration `c20b34daa69afb2132b11c0c33935ad3896b9afc`.

Earlier wallet8 and HTTP calibration/catalog evidence retains its recorded scope and failures; this append grants no wider catalog/runtime closure. Every original failed, cancelled, setup, hung, unavailable or mixed campaign remains in its rows and evidence. Existing now/later scope, architecture follow-up destinations and valuable unique branches remain preserved. Current combined owning/strict, independent review, immutable native/cold/trusted/hosted evidence, exact-SHA CI/attempt/review/reaction/thread/App/ruleset acceptance and protected landing remain open. No whole roadmap, readiness or operational completion is asserted.


## October 6 finite source and evidence update (staged)

This dated update preserves every prior 1,738 row, complete value, recursive key order and compact row byte, including the original 1,735 requirements and original 1,609 obligations. It adds one distinct required P2 **F035-R1**, bringing the staged total to **1,739**. Earlier c20b metadata and pending snapshots remain historical; this append updates only the bounded observations below. All previous Markdown bytes remain the prefix.

Observed source advanced to `38a2782ab0443f065c976cd05ed7cddbe49dcda1` after the requested `817971c2d88f57cb5de3e37c74db681b413c8e91` basis; the diagnosed source row stays pinned to that committed baseline. F035 covers private creation and parent permissions, while F036 covers aliases and borrowed identity; neither existing exact obligation records native fstat cause/class loss. F035-R1 is linked to those obligations. The complete three-file original stage is source ready and currently installed as original extraction/test bytes, with both diagnosed erasures retained. Independent review `78f874eef21b3f5930ef2d223be01f1953163c18c961ba33881fbae779f8acf6` accepts the inactive two-production-file repair only contingent on both genuine original REDs. Actual original2, same2 GREEN and separate17 controls are **UNRUN** at this finite observation. Producer EBADF and caller ENOENT must be real native operations; owning Io source/raw errno and operational Unavailable/store.unavailable remain distinct from Validation/InvalidData. Preserve legacy String Display/signature, other consumers and borrowed FD custody. No repair is activated or runtime qualified by this ledger.

The existing F035 obligation also covers accepted control-plane fixture commit `bc9627f25a6a71f963eb1fc5b87f6ee98e9ccca8`: exactly three private fixture creations across two files, reviewed at SHA-256 `c082ebda2742787a1196d638878cfba4558f71e41607cc6aa4b39e57eda25def`. The external original1408/17/1 campaign retains all17 fixture setup failures, not production-behavior RED. Corrected external runtime and current composed owning acceptance remain pending. No duplicate F035 privacy obligation is added and its original row remains unchanged.

F053's fresh same25 result is **25 passed / 0 failed / 0 ignored**, with exact source unchanged and result SHA-256 `71cf7178bc6fc771b546f9dd1d5b0c694d406171a76cd73f448a2fda67b20880`. Owning and strict checks remain pending. NDR001's actual default-capture lifecycle result is **5/0**, recorded by report SHA-256 `6ad1b2cec4a7ca597a9d8a19506dcaf49373c9371bca98a51849bc2797a01ea2`, with source committed at `3bf08b66213c86e4e2973eecf989795dad730d14`. Earlier native0/2 and every intervening diagnostic remain historical evidence, not the latest component failure. NDR owning/native/final acceptance remains open.

Root initially reported one host trace diagnostic5 in progress with unresolved earlier0/1 ReceiptConflict. The later retained diagnostic5 result is terminal **0 passed / 1 failed**, Cargo101, source unchanged; it supplies no host closure. No extra run was executed or counted by this worker. Previous source/fixture/campaign failures, cancellations, setup cases and unavailable review remain preserved.

The queue remains #1176 then #1160. CR001/CR002 and retained resolver16 retain their prior bounded evidence; no Rust/SDK/Mercury/native or full-candidate qualification is broadened. Root and the designated writer still hold source. **Do not install while the driver sourcehold remains**: the next item boundary and a fresh closed source/document/evidence guard are required. Independent owning/strict/native/trusted/hosted/exact-SHA/App/ruleset/protected landing and operational acceptance remain open.


## Coherent source checkpoint observations (staged)

The ledger still contains **1,739 requirements**. Every previous row, original1,609 obligation, value, source repair, remaining acceptance, recursive key order and compact row byte remains unchanged, as do all earlier dated metadata and Markdown bytes. Earlier UNRUN, inactive, failed and pending snapshots remain historical. This append records bounded later observations at source `e518ef3256861175f17a665dc6caffa677482ce4`. The writer reports a CLEAN checkout; current source pins match the checkpoint artifacts. This is a coherent source point, not a qualified final candidate.

F035-R1 now has genuine original2 RED followed by same2 GREEN, plus post-repair compatibility17 GREEN. The complete F035 **129-source-file composition** is committed at `0ce04ed97f03f37bd03bbe1117f1747de555b0c6`;129 is not a test count. Native ownership/class failures remain separate from mask-sensitive fixture setup. The CP first17 pass actually inherited **0022**, because the driver reset the mask after the outer0002 observation. That pass and the old external17 setup failures remain retained. A new original captured actual Cargo and harness **0002**, failed all17 at fixture setup, then the same17 passed after reusing source-accepted `bc9627f25a6a71f963eb1fc5b87f6ee98e9ccca8` at `d996e851`. The matched commands/names/source intervention and live process proofs support only this bounded three-site/two-file fixture correction.

F053's actual25/0/0 component result is committed through `38a2782a`; previous22/3, setup101 and genuine originals remain unchanged. Owning and strict acceptance stays pending.

Host retry failed0/1 when latest STATUS bookkeeping was checked as an OUTCOME commitment. Actual storage original7 produced4 passes and3 failures: one legitimate positive collision and two masked negative contexts. Three production files now verify outcome and recovery/status commitments separately. The same7 storage nodes and actual host1 pass, with existing permanent read-only host preconditions, authority/timing/effect assertions and unchanged source. The repair is committed at `e518ef3256861175f17a665dc6caffa677482ce4`. Old diagnostic5/host0/1, original7 failures and setup101 remain preserved. No waiver or feature switch supplied these passes; owning/strict/native/final qualification remains pending.

The keyring accepted-stream deadline correction is committed through `817971c2`. Source-scoped external Linux174 and Darwin177 passes include two compile-fail doctests in each suite; the original runs were0022. The writer reports a later separate explicit0002 Linux174 supplement, recorded as source-scoped external evidence rather than fresh current-integration or physical qualification. Current owning and physical acceptance remain pending.

The writer reports prerequisite #1176 still at `322f08ef4d242ebc543c5d8b5254f06483648d89`: three required checks Green, **Build/lint/test pending**. This worker refreshed no hosted API state. Earlier queued/in-progress snapshots and all failures/cancellations/review quota evidence remain historical. The queue stays #1176 then #1160; no merge, activation or source-authorization rotation is claimed. Broader owning, strict, native, final review/trusted/hosted/exact-SHA/App/ruleset acceptance remains open. No roadmap or M11 completion is asserted.

This pair remains off checkout. Installation requires the designated writer's closed slot and fresh current source/document/evidence validation. A clean coherent checkpoint or focused pass does not release those final acceptance boundaries.


## Protected prerequisite merge receipt (staged)

PR **#1176 merged at 2026-10-07 00:10:22 UTC** through the standard protected merge at exact source `322f08ef4d242ebc543c5d8b5254f06483648d89`. Actual main merge commit is `6573b8980a1e5331028b7e688169f033a39d0384`, with parents `c009aced79d69f01880b5f7c53ed3c1754e3b7da` and the qualified322 head. Main tree `a957f3417770ce23053b4799fd51257dda52fce9` equals the qualified head's tree. The pinned merge-input receipt records clean/equal local, remote and PR heads; all four required checks SUCCESS on run37519445884 attempt1; seven review threads and zero unresolved; source reviews; and active ruleset22033486 with no bypass. No admin merge or bypass supplied this acceptance. Known nonrequired failed checks remain retained separately.

GitHub's automatic post-merge cleanup deleted the source branch. The branch was restored to the exact qualified322 head without force push, then verified retained with a clean local prerequisite checkout. The failed intermediate branch-retention verification remains disclosed. This worker performed none of these Git or hosted actions.

This receipt is **prerequisite-only**. Every previous1,739 row/value/key/raw compact byte and all earlier dated fields/Markdown remain unchanged, including Build-pending, failed, cancelled and unavailable-review observations. The effective remaining landing queue is #1160; the earlier #1176 then #1160 order remains preserved as history. Foundation source `e518ef3256861175f17a665dc6caffa677482ce4` remains writer-reported clean with driver owning HELD; remote #1160 S0 is unchanged and unmerged. Variables and Cargo.lock authorization pin remain unchanged. No source-authorization rotation, activation, foundation merge, full-candidate or M11 qualification is claimed. Installation of this off-checkout receipt still requires the designated writer's closed slot and fresh validation.


## Published source and pending native observations (staged)

All **1,739 rows**, original identities/order/complete values/recursive keys/raw compact bytes and every prior dated field and Markdown prefix remain unchanged. Prerequisite #1176's protected00:10:22Z merge at6573, qualified322 and all four required attempt1 successes remain sealed in the previous receipt. Source `37ec10c205` was pushed. The writer reports published ordinary **source-branch** merge `92959e125407f1f4d652b8a64db9e99e220d5ff5` with exact parents `37ec10c205bc7d24c0676c504d3a4944c873dade` and `6573b8980a1e5331028b7e688169f033a39d0384`; live #1160 is MERGEABLE/BLOCKED. This is source reconciliation, not a protected foundation landing or external review approval.

Authority gate26 controls, the whole-S gate and23 trusted-definition tests passed. Current actionlint1.7.12 passed after archive/checksum/binary verification. Old1.7.7's unsupported artifact-metadata permission failure remains retained; no valid permission was removed. The existing advisory job hash `a518a495aecb5d9eca47d6a5aaa3c3d978f524a5a020f312dbc8a0e24e399ff5` is unchanged despite removing only an extra blank EOF line. Variables and lock-authorization pins remain unchanged.

Native V3's six-file source is independently accepted at manifestc7c9b140 and reviewae00fc7d. At Root's requested snapshot compiler/runtime7 were pending. A later broker all-targets/all-features compiler preflight exited0 with unchanged source; current broker harness/binary prerequisites and exact7 runtime remain **pending**, with no native GREEN claim. The original broker owning273 passes,3 failures,4 unavailable and later12 unrun harnesses remain distinct. Source acceptance and compiler progress do not close native runtime or broader owning qualification.

The private recovery-anchor fixture correction at `c8ace2f9` passed its exact original node1/0 with actual Cargo/harness0002 and UID1000. Production policy and assertions remain intact; broader physical/owning acceptance remains pending. Earlier masked0022 storage passes and actual0002 setup failures/Greens remain separately attributed.

External Codex review remains unavailable: retain usage-limit comments at01:07:54Z and the later01:39:07Z observation. Source929 has no external reviewer approval. Earlier upstream patched6 and mutant4/2 evidence remains valid within its94-file source proof at upstream dependency1.0.0; Chio uses1.0.1, so this reuse is **not exact-S qualification**.

This append is prepared entirely off checkout while the Cargo capture is frozen. Writer coordination was sent before any fresh installation guard. **Await the writer's closed boundary** before capturing a fresh before-guard/current validation or installing these files. Broader owning/strict/native/trusted/hosted/exact-SHA/review/App/ruleset qualification, foundation landing and M11 remain open. All previous setup, failed, cancelled, unavailable and mixed evidence is preserved.


## Authoritative current requirement states

Current source basis `b8f061ca578beb9c9a94accde304962a42f7a5c2`. The JSON `current_requirement_states` view is authoritative CURRENT accounting for all1,739 exact IDs. The base rows and every earlier observation above are HISTORICAL. Source repair, scoped focused evidence and final acceptance are distinct. Original1,609 obligations remain unchanged; historical established/landed claims are retained inside each entry.

The full explicit-now census contains77 IDs. All465 foundation IDs are represented in JSON; remaining original/deferred IDs are also represented explicitly. An unestablished current mapping is a missing current proof, not a claim that historical work never existed. Owning/native/trusted/hosted and protected-foundation acceptance remain pending.

| Exact requirement ID | Current source repair | Current focused evidence | Owning/native/trusted/hosted | Merged | Remaining acceptance |
| --- | --- | --- | --- | --- | --- |
| `incoming-pr1160-review-20261006:F001` | `bb6308e73ce9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F002` | `de519d7776d8` | bounded Green: integration-money14-snapshot6-green-packet.json; integration-status-refund-critical10-green-packet.json | pending / pending / pending / pending | false | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F003` | `e518ef325686` | bounded Green: integration-closeout-outcome-recovery-source-checkpoint.json; integration-outcome-recovery-original7-result-packet.json; integration-outcome-recovery-green8-result-packet.json | pending / pending / pending / pending | false | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F004` | `de519d7776d8` | bounded Green: integration-money14-snapshot6-green-packet.json; integration-status-refund-critical10-green-packet.json | pending / pending / pending / pending | false | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F005` | `de519d7776d8` | bounded Green: integration-money14-snapshot6-green-packet.json; integration-status-refund-critical10-green-packet.json | pending / pending / pending / pending | false | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F006` | `e1f0bc3ccdb9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F007` | `113a5ba047eb` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F008` | `bb6308e73ce9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F009` | `bb6308e73ce9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F010` | `bb6308e73ce9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F011` | `e8e9e40e2a3e` | bounded Green: review-f011-execute-installed-handoff.json; integration-f011-execute-green-packet.json | pending / pending / pending / pending | false | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F012` | `67558309fe84` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F013` | `ca4c4f440107` | pending/scoped evidence: incoming-review-ledger-update-result-20261006.json | pending / pending / pending / pending | false | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F014` | `680c9b1782d0` | pending/scoped evidence: incoming-review-ledger-update-result-20261006.json | pending / pending / pending / pending | false | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F015` | `e52bfd4b0751` | pending/scoped evidence: incoming-review-ledger-update-result-20261006.json | pending / pending / pending / pending | false | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F016` | `de519d7776d8` | bounded Green: integration-status-refund-critical10-green-packet.json | pending / pending / pending / pending | false | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F017` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F018` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | meaningful original native RED retained; focused failed-freeze lifecycle node passed within the mixed CP42 run; integrated qualification pending; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F019` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F021` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F022` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F023` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F024` | `de519d7776d8` | bounded Green: integration-session9-green-packet.json | pending / pending / pending / pending | false | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F025` | `de519d7776d8` | bounded Green: integration-session9-green-packet.json | pending / pending / pending / pending | false | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F026` | `de519d7776d8` | bounded Green: integration-session9-green-packet.json | pending / pending / pending / pending | false | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F027` | `de519d7776d8` | pending/scoped evidence: integration-session9-green-packet.json | pending / pending / pending / pending | false | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F028` | `de519d7776d8` | pending/scoped evidence: review-kernel-session-response-results.json; review-kernel-session-response-independent-20261006.json | pending / pending / pending / pending | false | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F029` | `de519d7776d8` | pending/scoped evidence: review-kernel-session-response-results.json; review-kernel-session-response-independent-20261006.json | pending / pending / pending / pending | false | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F030` | `de519d7776d8` | pending/scoped evidence: review-kernel-boundaries-results.json; review-kernel-boundaries-source-freeze.json | pending / pending / pending / pending | false | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F031` | `de519d7776d8` | bounded Green: integration-review-kernel-loom-session-model-green.result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F032` | `a8821713e428` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F033` | `993ffd3464a5` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F034` | `4bf4ba2e893b` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F035` | `0ce04ed97f03` | bounded Green: integration-closeout-coordination-source-reconciliation.json; integration-f035-finite36-result-packet.mask-attribution-corrected.json; integration-f035-nativeR1-effective-umask19-result-packet.json; integration | pending / pending / pending / pending | false | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F036` | `0ce04ed97f03` | bounded Green: integration-closeout-coordination-source-reconciliation.json; integration-f035-finite36-result-packet.mask-attribution-corrected.json; integration-f035-nativeR1-effective-umask19-result-packet.json; integration | pending / pending / pending / pending | false | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F037` | `0ce04ed97f03` | pending/scoped evidence: integration-closeout-coordination-source-reconciliation.json; integration-f035-finite36-result-packet.mask-attribution-corrected.json; integration-f035-nativeR1-effective-umask19-result-packet.json; integration | pending / pending / pending / pending | false | F037 source integrated by accepted composition; sharedtyped/fixture34 does not invent exact throttle/clock Green. |
| `incoming-pr1160-review-20261006:F039` | `37ec10c205bc` | pending/scoped evidence: review-native-journal-source.green3.handoff.json; review-native-journal-independent-20261006.json | pending / pending / pending / pending | false | Source repair is established; exact ordinary coverage/bounded-history residual and current13/migration4/owning qualification remain pending. |
| `incoming-pr1160-review-20261006:F046` | `6729b6854b63` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F047` | `de519d7776d8` | pending/scoped evidence: integration-review-control-plane-frozen-frontier.result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F048` | `de519d7776d8` | bounded Green: integration-trust-factory-registry-selected-green-packet.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F049` | `ebba0d670506` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F050` | `7946a6704073` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F051` | `817971c2d88f` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F052` | `bb6308e73ce9` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F053` | `38a2782ab044` | bounded Green: integration-closeout-f053-component-source-checkpoint.json; integration-f053-full-repair-component-twenty-five-green-3.result.json | pending / pending / pending / pending | false | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F054` | `165419f29bbf` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F055` | `8fac0def24f1` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F056` | `67558309fe84` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F057` | `67558309fe84` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F058` | `67558309fe84` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F059` | `67558309fe84` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F061` | `6a9e529b648b` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F062` | `de519d7776d8` | bounded Green: review-acp-registry-result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F063` | `b37aff988c69` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F064` | `6cc4870ebbce` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F065` | `de519d7776d8` | pending/scoped evidence: integration-remote-refusal-focused-green-2.result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F066` | `de519d7776d8` | pending/scoped evidence: integration-remote-refusal-focused-green-2.result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F067` | `de519d7776d8` | pending/scoped evidence: integration-remote-refusal-focused-green-2.result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F068` | `680c9b1782d0` | pending/scoped evidence: incoming-review-ledger-update-result-20261006.json | pending / pending / pending / pending | false | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F069` | `de519d7776d8` | pending/scoped evidence: review-openapi-extensions-repair-result.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F072` | `de519d7776d8` | bounded Green: integration-trust-factory-registry-selected-green-packet.json | pending / pending / pending / pending | false | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F073` | `92959e125407` | bounded Green: review-trusted-ci-pr1176-historical-independent.json; integration-closeout-pr1176-qualified-protected-merge-input.json; integration-closeout-main6573-independent-v4-controls.json; integration-closeout-pr1176-me | pending / pending / pending / pending | false | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F074` | `92959e125407` | bounded Green: review-trusted-ci-pr1176-historical-independent.json; integration-closeout-pr1176-qualified-protected-merge-input.json; integration-closeout-main6573-independent-v4-controls.json; integration-closeout-pr1176-me | pending / pending / pending / pending | false | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F076` | `unestablished current mapping` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Establish the exact current requirement-to-source repair and hash-bound behavioral/source evidence; no absence of repair or loss of historical established work is inferred. |
| `incoming-pr1160-review-20261006:F077` | `92959e125407` | bounded Green: review-trusted-ci-pr1176-historical-independent.json; integration-closeout-pr1176-qualified-protected-merge-input.json; integration-closeout-main6573-independent-v4-controls.json; integration-closeout-pr1176-me | pending / pending / pending / pending | false | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F078` | `92959e125407` | bounded Green: review-trusted-ci-pr1176-historical-independent.json; integration-closeout-pr1176-qualified-protected-merge-input.json; integration-closeout-main6573-independent-v4-controls.json; integration-closeout-pr1176-me | pending / pending / pending / pending | false | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F079` | `unestablished current mapping` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Establish the exact current requirement-to-source repair and hash-bound behavioral/source evidence; no absence of repair or loss of historical established work is inferred. |
| `incoming-pr1160-review-20261006:F081` | `9c1a827e4533` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F082` | `cc41e8403d39` | pending/scoped evidence: unestablished; historical claims retained | pending / pending / pending / pending | false | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F083` | `8d87c650b79e` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F084` | `ad2b41769c15` | pending/scoped evidence: integration-ready-simple-wave.json | pending / pending / pending / pending | false | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F085` | `f1cbd18059b6` | pending/scoped evidence: incoming-review-ledger-update-result-20261006.json | pending / pending / pending / pending | false | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `production-native-return:NDR001` | `b8f061ca578b` | bounded Green: review-kernel-original-dispatch-custody-current-source.json; integration-closeout-native-cutpoint-v3-source-checkpoint.json; integration-native-cutpoint-v3-lifecycle7-result-packet.json | pending / pending / pending / pending | false | Current native7 is focused runtime evidence, not whole owning/physical/trusted/hosted acceptance. |
| `incoming-pr1160-review-20261006:CR001` | `11326b1f61e2` | bounded Green: broker-readybroker2-corrected-independent-review-20261006.json | pending / pending / pending / pending | false | Bounded external source-qualified evidence; current combined owning/native/trusted/hosted pending. |
| `incoming-pr1160-review-20261006:CR002` | `787d303819c7` | bounded Green: review-cr002-expanded-root-source-review.json; review-cr002-current-sdk-owning-green.json | pending / pending / pending / pending | false | SDK component Green only. Original forgery/WASM5/1/mixed/setup failures remain retained; no all-Rust/native qualification. |
| `incoming-pr1160-review-20261006:F011R1` | `21ebd9d3bc6b` | bounded Green: review-f011-resolver-integrity-fix.json; integration-f011-resolver-original16-red-packet.json; integration-f011-resolver-current16-green-packet.json | pending / pending / pending / pending | false | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F035-R1` | `0ce04ed97f03` | bounded Green: integration-closeout-coordination-source-reconciliation.json; integration-f035-finite36-result-packet.mask-attribution-corrected.json; integration-f035-nativeR1-effective-umask19-result-packet.json; integration | pending / pending / pending / pending | false | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |

Current source-integrated entries are established only through the keyed evidence above. Shared34 store compatibility is not an exact F037 clock count. Session metadata/cancellation passes do not relabel the legacy failed assertion Green. Source-scoped SDK/external/native passes do not close current whole owning or final qualification. Every old failed/cancelled/compiler/setup/ignored/unavailable/mixed campaign remains in the historical ledger and linked receipts.

No metadata is installed by this preparation. Await the writer CLOSED boundary and fresh current guards.


## Authoritative current view refresh: remaining source acceptance and open residuals

All1,739 historical rows and prior observations remain unchanged. All77 now IDs have mapped source repairs; this is **not acceptance completion**. F067 and F072 have newly confirmed open limits. Current source/static acceptance and owning/native/trusted/hosted/foundation gates remain separate.

| Exact ID | Current source/static acceptance | Focused scope | Remaining acceptance |
| --- | --- | --- | --- |
| `incoming-pr1160-review-20261006:F076` | source-integrated-scoped-source-acceptance-final-pending | Static6, canonical static runner0 and independent policy-subset proof only; no actual Docker/native execution. | PENDING genuine designated Linux/X64 native, trusted and cold workload coverage. |
| `incoming-pr1160-review-20261006:F079` | source-integrated-scoped-source-acceptance-final-pending | focused runtime null/unqualified | Exact immutable current-S root/fuzz/Docker locked metadata and owning Cargo qualification remain with the sole driver. Historical resolver observations and static lock parsing do not replace current Cargo resolution. |
| `incoming-pr1160-review-20261006:F067` | source-integrated-PARTIAL-existing-byte-bounds-open-writer-readability | focused runtime null/unqualified | Root-confirmed writer-readability depth127event→128wrappedcall residual: stage actual producer RED and healthy deepest-readable control; only after genuine RED apply same-reader typed gate before signing/SQL updates. |
| `incoming-pr1160-review-20261006:F072` | source-integrated-PARTIAL-known5-URN-Green-open-mediated-denial-and-scanner-enforcement | Historical actual typed5 registered URNs only. Does not close newly missing mediated-denial or scanner false Greens. | Register the newly missing mediated-denial URN and establish actual unknown-URN scanner failure/whole-source enforcement with genuine originals before installing the gated scanner/registry correction. |

F079: de519 removal checkpoint, exact9 dormant versions versus selectedregress0.10.5; all753 archive bytes/refs retained. Separate Iroh/cfg/local edges mean whole_graph_unchanged=false; focused_green=null.

F076: de519 implementation, exact8 committed pins and static6/runner0/source subset proof; genuine Linux/X64 native/trusted/cold and working/minimal profile remain pending. OriginalRED6FAIL and broader mode failure retained.

Core1741/64 failure remains. Real probe-induced poison corrects the earlier30-cascade hypothesis; typed-expiry composition/fix is UNINSTALLED. Source488 store5 lint acceptance and4ea protocol fixture/scanner/CI changes are scoped, not final source qualification. All old failures/counts remain intact.

Current table above supplements the earlier dated current view; the JSON current_requirement_states entries are authoritative CURRENT. No Source/Git/Cargo edits or installation occurred. Await writer next CLOSED before fresh source guards; no midcapture pins.


## Current explicit-now requirement table at acceptance refresh

The table below is authoritative CURRENT for all77 now IDs. Earlier dated current tables are retained as historical observations. Source mapping does not imply full source acceptance: F067 and F072 remain partial/open. All current owning/native/trusted/hosted/foundation gates remain pending.

| Exact requirement ID | Current source repair | Current state and focused scope | Remaining acceptance |
| --- | --- | --- | --- |
| `incoming-pr1160-review-20261006:F001` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F002` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F003` | `e518ef325686` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F004` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F005` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Actual amount/FX/refund/overreported/unconvertible controls mapped; no real-funds or full owning/native qualification. |
| `incoming-pr1160-review-20261006:F006` | `e1f0bc3ccdb9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F007` | `113a5ba047eb` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F008` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F009` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F010` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F011` | `e8e9e40e2a3e` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F012` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F013` | `ca4c4f440107` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F014` | `680c9b1782d0` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F015` | `e52bfd4b0751` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F016` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F017` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F018` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | meaningful original native RED retained; focused failed-freeze lifecycle node passed within the mixed CP42 run; integrated qualification pending; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F019` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F021` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F022` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F023` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F024` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F025` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F026` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F027` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F028` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F029` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F030` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F031` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F032` | `a8821713e428` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F033` | `993ffd3464a5` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F034` | `4bf4ba2e893b` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F035` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F036` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F037` | `0ce04ed97f03` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | F037 source integrated by accepted composition; sharedtyped/fixture34 does not invent exact throttle/clock Green. |
| `incoming-pr1160-review-20261006:F039` | `37ec10c205bc` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Source repair is established; exact ordinary coverage/bounded-history residual and current13/migration4/owning qualification remain pending. |
| `incoming-pr1160-review-20261006:F046` | `6729b6854b63` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F047` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F048` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F049` | `ebba0d670506` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F050` | `7946a6704073` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F051` | `817971c2d88f` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F052` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F053` | `38a2782ab044` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F054` | `165419f29bbf` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F055` | `8fac0def24f1` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F056` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F057` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F058` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F059` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F061` | `6a9e529b648b` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F062` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F063` | `b37aff988c69` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F064` | `6cc4870ebbce` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F065` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F066` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F067` | `de519d7776d8` | source-integrated-PARTIAL-existing-byte-bounds-open-writer-readability; focused current qualification pending | Root-confirmed writer-readability depth127event→128wrappedcall residual: stage actual producer RED and healthy deepest-readable control; only after genuine RED apply same-reader typed gate before signing/SQL updates. |
| `incoming-pr1160-review-20261006:F068` | `680c9b1782d0` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F069` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F072` | `de519d7776d8` | source-integrated-PARTIAL-known5-URN-Green-open-mediated-denial-and-scanner-enforcement; Historical actual typed5 registered URNs only. Does not close newly missing mediated-denial or scanner false Greens. | Register the newly missing mediated-denial URN and establish actual unknown-URN scanner failure/whole-source enforcement with genuine originals before installing the gated scanner/registry correction. |
| `incoming-pr1160-review-20261006:F073` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F074` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F076` | `de519d7776d8` | source-integrated-scoped-source-acceptance-final-pending; Static6, canonical static runner0 and independent policy-subset proof only; no actual Docker/native execution. | PENDING genuine designated Linux/X64 native, trusted and cold workload coverage. |
| `incoming-pr1160-review-20261006:F077` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F078` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F079` | `de519d7776d8` | source-integrated-scoped-source-acceptance-final-pending; focused current qualification pending | Exact immutable current-S root/fuzz/Docker locked metadata and owning Cargo qualification remain with the sole driver. Historical resolver observations and static lock parsing do not replace current Cargo resolution. |
| `incoming-pr1160-review-20261006:F081` | `9c1a827e4533` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F082` | `cc41e8403d39` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F083` | `8d87c650b79e` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F084` | `ad2b41769c15` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F085` | `f1cbd18059b6` | source-integrated-requirement-focused-acceptance-pending; focused current qualification pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `production-native-return:NDR001` | `b8f061ca578b` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current native7 is focused runtime evidence, not whole owning/physical/trusted/hosted acceptance. |
| `incoming-pr1160-review-20261006:CR001` | `11326b1f61e2` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Bounded external source-qualified evidence; current combined owning/native/trusted/hosted pending. |
| `incoming-pr1160-review-20261006:CR002` | `787d303819c7` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | SDK component Green only. Original forgery/WASM5/1/mixed/setup failures remain retained; no all-Rust/native qualification. |
| `incoming-pr1160-review-20261006:F011R1` | `21ebd9d3bc6b` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F035-R1` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending; bounded focused evidence | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |


## Current review acceptance override (explicit user instruction)

The user accepts the Codex service quota and directs progress with Greptile review. The authoritative current view now uses **exact-candidate Greptile review plus independent internal source review** as the review acceptance path. Codex quota remains historic unavailable evidence and is **not a mandatory blocker**. No completed Greptile/internal candidate review or fabricated Codex approval is inferred.

All original1,739 rows, literal requirement values, historical quota comments, earlier observations and source identity remain unchanged. Native, cold, trusted, terminal exact-source checks and protected landing remain required. The designated writer records the plan override at the next CLOSED boundary before final source freeze; no midcapture Source/Git/Cargo/authorization change or installation is released.


## Current broker/keyring and finite runtime evidence refresh

All1,739 historical rows/identities/values/recursive order/raw compact bytes and every prior observation remain unchanged. The authoritative current view adds source-scoped completed boundaries without calling the whole candidate qualified.

Broker strict Clippy at74af passed dependency-inclusive all-targets/all-features without no-deps/allowance, independently reviewed atb0cc. Historical b8 runtime312/0/4unavailable was not rerun. Keyring74af has172 exact owning cases plus2 compile-fail docs, **174 unique owning**, strict0, and separate rootchown1/ordinary7 physical companions. There is **no182 aggregate**. The root test harness used0022 while its controller used0002; ordinary proofs use0002/EUID1000. These are source-scoped Linux/package/physical-case results, not full native/trusted/cold/foreign-UID/final acceptance.

Closed finite31 at2fe41 contains **30 Green**: F067 readability2, nativeledger2, SQLite17 and guard9. The separate safe temporary clock diagnostic remains0/1 with actualOk(0); the unchanged predicate failed, so no typed deferral/state/effect or production clock repair is inferred. Exact source restore is pinned. The restored checkpointb4eb was published. F067's same2 readability evidence is now current focused Green, while broader owning/default worker timeout history remains open.

F066 exact e2e55b/9c6d6c source is independently SourceAccepted04fddca4 and reused at86a87. The current financial11 test-only overlay is independently accepted3a1ba. **Same40 runtime is PENDING**, including original financial18 and the open advancing/native-clock residual; external165/0 is not substituted. F072 scanner remainsHOLD, F047 one-file independent review remainspending. User review override source376 is reported committed: exact final Greptile plus internal review remains required, with no current-final approval inferred. No generic catalog or phase closure follows. Fresh installation guards await an explicit CLOSED final rebind; no Source/Git/Cargo or installation action occurs here.


## Current explicit-now table after bounded broker/keyring/finite31 refresh

Authoritative CURRENT77 table; older tables remain dated history. Package/strict evidence remains source scoped; finite40, clock, scanner and final review remain pending.

| Exact ID | Source repair | Current focused/package evidence | Next acceptance |
| --- | --- | --- | --- |
| `incoming-pr1160-review-20261006:F001` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F002` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Current financial18 and advancing/native-clock residual remain open: actual temporary diagnostic returnedOk(0) but failed unchanged predicate, no production closure inferred. |
| `incoming-pr1160-review-20261006:F003` | `e518ef325686` | source-integrated-focused-green-final-acceptance-pending | Current financial18 and advancing/native-clock residual remain open: actual temporary diagnostic returnedOk(0) but failed unchanged predicate, no production closure inferred. |
| `incoming-pr1160-review-20261006:F004` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Current financial18 and advancing/native-clock residual remain open: actual temporary diagnostic returnedOk(0) but failed unchanged predicate, no production closure inferred. |
| `incoming-pr1160-review-20261006:F005` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Current financial18 and advancing/native-clock residual remain open: actual temporary diagnostic returnedOk(0) but failed unchanged predicate, no production closure inferred. |
| `incoming-pr1160-review-20261006:F006` | `e1f0bc3ccdb9` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F007` | `113a5ba047eb` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F008` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F009` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F010` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F011` | `e8e9e40e2a3e` | source-integrated-focused-green-final-acceptance-pending; chio-secret-broker scoped acceptance | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F012` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F013` | `ca4c4f440107` | source-integrated-requirement-focused-acceptance-pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F014` | `680c9b1782d0` | source-integrated-requirement-focused-acceptance-pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F015` | `e52bfd4b0751` | source-integrated-requirement-focused-acceptance-pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F016` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F017` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F018` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | meaningful original native RED retained; focused failed-freeze lifecycle node passed within the mixed CP42 run; integrated qualification pending; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F019` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F021` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F022` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F023` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Current financial18 and advancing/native-clock residual remain open: actual temporary diagnostic returnedOk(0) but failed unchanged predicate, no production closure inferred. |
| `incoming-pr1160-review-20261006:F024` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F025` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F026` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F027` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Exact session metadata/cancellation behavior scoped; legacy diagnostic and Loom/current owning remain separate. |
| `incoming-pr1160-review-20261006:F028` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F029` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Exact owner and independent assessment establish this source repair; no invented focused count or broad ownership closure. |
| `incoming-pr1160-review-20261006:F030` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | genuine behavioral RED retained; coherent bounded implementation applied; focused GREEN requested; exact current focused/owning remains separately established only with matching evidence. |
| `incoming-pr1160-review-20261006:F031` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F032` | `a8821713e428` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F033` | `993ffd3464a5` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F034` | `4bf4ba2e893b` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F035` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F036` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |
| `incoming-pr1160-review-20261006:F037` | `0ce04ed97f03` | source-integrated-requirement-focused-acceptance-pending | F037 source integrated by accepted composition; sharedtyped/fixture34 does not invent exact throttle/clock Green. |
| `incoming-pr1160-review-20261006:F039` | `37ec10c205bc` | source-integrated-requirement-focused-acceptance-pending | Source repair is established; exact ordinary coverage/bounded-history residual and current13/migration4/owning qualification remain pending. |
| `incoming-pr1160-review-20261006:F046` | `6729b6854b63` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F047` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Current one-file independent source review remains PENDING; do not infer current-final approval from earlier ingress/component evidence. |
| `incoming-pr1160-review-20261006:F048` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F049` | `ebba0d670506` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F050` | `7946a6704073` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F051` | `817971c2d88f` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F052` | `bb6308e73ce9` | source-integrated-requirement-focused-acceptance-pending; chio-keyring scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F053` | `38a2782ab044` | source-integrated-focused-green-final-acceptance-pending; chio-secret-broker scoped acceptance | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F054` | `165419f29bbf` | source-integrated-requirement-focused-acceptance-pending; chio-secret-broker scoped acceptance | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F055` | `8fac0def24f1` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F056` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F057` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F058` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F059` | `67558309fe84` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F061` | `6a9e529b648b` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F062` | `de519d7776d8` | source-integrated-focused-green-final-acceptance-pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F063` | `b37aff988c69` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F064` | `6cc4870ebbce` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F065` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F066` | `86a87ea82383` | source-integrated-owner-order-SourceAccepted-current-finite40-runtime-PENDING | Finish exact current owner2/workercontrols9/credential11 runtime at86a87 with financial7+signing1+restart10; do not replace current result with external165/0 or source acceptance. |
| `incoming-pr1160-review-20261006:F067` | `2fe41ac900a9` | Actual same2 writer-readability nodes at finite31; no external default owning timeout erasure. | Current composed MCP credential/default/feature owning and strict targets remain pending; keep earlier genuine writer-readability RED and same2Green scoped, all depth/byte/native-number/signature contracts unchanged. |
| `incoming-pr1160-review-20261006:F068` | `680c9b1782d0` | source-integrated-requirement-focused-acceptance-pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `incoming-pr1160-review-20261006:F069` | `de519d7776d8` | source-integrated-requirement-focused-acceptance-pending | Accepted nine-row verification handoff at coord1228c3e0e0/source37ec: existing integrated producer, no restart. Current owning/strict/independent checks remain outstanding. |
| `incoming-pr1160-review-20261006:F072` | `de519d7776d8` | Historical actual typed5 registered URNs only. Does not close newly missing mediated-denial or scanner false Greens. | Scanner/unknown-URN enforcement correction stays HOLD/uninstalled; no regeneration, CI presence or generic catalog closure inference. |
| `incoming-pr1160-review-20261006:F073` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F074` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F076` | `de519d7776d8` | Static6, canonical static runner0 and independent policy-subset proof only; no actual Docker/native execution. | PENDING genuine designated Linux/X64 native, trusted and cold workload coverage. |
| `incoming-pr1160-review-20261006:F077` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F078` | `92959e125407` | source-integrated-focused-green-final-acceptance-pending | Repair source landed in protected prerequisite1176 and reconciled into currentS. Current requirement/foundation merged=false and final owning/trusted/hosted acceptance remain pending. |
| `incoming-pr1160-review-20261006:F079` | `de519d7776d8` | source-integrated-scoped-source-acceptance-final-pending | Exact immutable current-S root/fuzz/Docker locked metadata and owning Cargo qualification remain with the sole driver. Historical resolver observations and static lock parsing do not replace current Cargo resolution. |
| `incoming-pr1160-review-20261006:F081` | `9c1a827e4533` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F082` | `cc41e8403d39` | source-integrated-requirement-focused-acceptance-pending | Accepted exact-ID owner coordination marks source integrated; current owning/strict/source review remains outstanding. |
| `incoming-pr1160-review-20261006:F083` | `8d87c650b79e` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F084` | `ad2b41769c15` | source-integrated-requirement-focused-acceptance-pending | Accepted owner source wave integrated; exact current focused/owning qualification remains separate. |
| `incoming-pr1160-review-20261006:F085` | `f1cbd18059b6` | source-integrated-requirement-focused-acceptance-pending | Establish current exact requirement-focused behavioral qualification; shared/older component evidence is bounded. |
| `production-native-return:NDR001` | `b8f061ca578b` | source-integrated-focused-green-final-acceptance-pending; chio-secret-broker scoped acceptance | Current native7 is focused runtime evidence, not whole owning/physical/trusted/hosted acceptance. |
| `incoming-pr1160-review-20261006:CR001` | `11326b1f61e2` | source-integrated-focused-green-final-acceptance-pending; chio-secret-broker scoped acceptance | Bounded external source-qualified evidence; current combined owning/native/trusted/hosted pending. |
| `incoming-pr1160-review-20261006:CR002` | `787d303819c7` | source-integrated-focused-green-final-acceptance-pending | SDK component Green only. Original forgery/WASM5/1/mixed/setup failures remain retained; no all-Rust/native qualification. |
| `incoming-pr1160-review-20261006:F011R1` | `21ebd9d3bc6b` | source-integrated-focused-green-final-acceptance-pending; chio-secret-broker scoped acceptance | Current combined-source owning/strict tests, lint/format/codegen/schema/dependency checks with their exact package/feature/environment bounds. |
| `incoming-pr1160-review-20261006:F035-R1` | `0ce04ed97f03` | source-integrated-focused-green-final-acceptance-pending | Native cause/alias/private-opener focused evidence only; actual0022 and actual0002 campaigns retained separately. |


## Closed finite40 receipt and guarded current-view installation boundary

Finite40 is terminal **28 passed /12 failed**: F066 selected22 pass; financial18 is6/12, eleven early nativeBox-source downcasts and one signed metadata locator. Later effect/restart/clock predicates are unreached. No advancing-clock/effect closure or whole40Green is claimed. Historical originals and all prior runtime failures remain intact.

At source da66fcfaab65baa3543ede262ee846407629eac1, the accepted exacta55 F047 one-file fixture is integrated; it establishes authenticated body-reader cap setup only, not handle_append entry. Same1 remains UNRUN. Native-clock fixture97b9 is installed under SourceAcceptedde0a/stagee6e85; same1 is UNRUN with no production clock change. Twelve declared dirty files are financial11 plus nativeclock1. The actual structural negative gate has39 new weak sites and4 stale IDs, inventory8633/log258602; no allowance was added and owner corrections remain staged.

All1,739 historical rows and prior observations are preserved. Authoritative CURRENT per-ID entries record these bounded states. User Greptile+internal exact-final review rule remains; no current-final approval. The writer explicitly closed the slot and requested installation before the next freeze. A fresh exact source/live-doc/immutable-evidence manifest binds only the two ledger paths; metadata worker performs no source/Git/Cargo edits or installation. The writer guard-installs and validates/commits before releasing the next finite batch.


## Subsequent finite20 observations after authoritative1739 installation

The authoritative current ledger was installed/pushed atd185598480 with1,739 exact IDs. All historical rows/values/order/raw compact bytes, source identities and prior observations remain unchanged. This finite off-checkout refresh uses the actual closed finite20 packet01c418 and its15 immutable result/list/run pins, not anticipated batch results.

Actual finite20 is19/1: financial18 is17/1, nativeclock1 and router1 pass. The remaining missing-original-adapter healthy-other-request recovery case reaches real trusted operation time regressed; Root confirms a production F003 clock gap. Pending producer/source/results do not close it, and no synthetic clock/effect or wholecrate/all18Green claim follows. Nativeclock same1 now passes its exact corrected contract. Router1 proves authenticated body-reader validation only, not handle_append invocation. Older original18/6_12/30 cascades, failed diagnostics/setup/ignored/unavailable and every prior count remain separate.

F072 scanner remainsHOLD with6falseGreens and pending strongerregistration second-site proof. Root independently verified the actual baseline diff0add/4rowsremoved as provenance, not a historicdebt waiver. F021/F027/F030 mailbox verification is pending; F079 proof-room922 review is pending. Accepted F066 owner-phase/source limits and all scoped broker/keyring results remain retained; currentnow77 mapping is not allaccepted/qualified. User exact-candidateGreptile+independentinternal review override remains, othernative/cold/trusted/terminal/protected gates remain mandatory.

No Source/Git/Cargo or memory edits occur. No staged metadata is installed or guards recaptured during active tests. Writer CLOSED slot/current artifact/source/document validation is required after actual pending results. The stale plan count1734 has a separate factual off-checkout1739 reference correction, without altering historical ledger count snapshots.


F079 supplemental update: external92280cedf7 proof-room/generator gate is independently SourceAccepted8e475f66 with fresh8selftests/baseRED1/targetgate0 and19 externalhashes; it is NOT integrated or current-S qualified. Missing-script INVALIDred and cfg_aliases drift are retained separately. CLOSED import, futureCI3line wiring and fresh exact-S generator/Cargo/strict/supply-chain/hosted acceptance remain pending.


## Current narrow protocol residuals (2026-10-07T05:20:28.809025+00:00)

The authoritative current view updates the existing F021/F027/F030 IDs from verification pending to confirmed source-only P2 residuals. Review `34fc9f001c3c9469dadb26594dcd4b71760538139b2e909ceed295b427a6f596` binds26 reported source files and3 immutable intake files. All three minimal Original tests are assigned to Claude; no actual Original or same Green has run for these residuals. Earlier integrated repairs and every historical1,739 row/observation remain unchanged.

| Exact requirement ID | Confirmed current path | Earlier repair retained | Current runtime and acceptance |
| --- | --- | --- | --- |
| `incoming-pr1160-review-20261006:F021` | `caller_delivery/retained.rs:44`: retained native authorization expiry disagrees with the signer after approval outlives raw nonce TTL. | Preparation-bound nonce validation remains integrated. Fresh nonce, capability, approval and custody expiry checks remain required. | Genuine native read/sign/reopen Original pending; minimal correction and identical Green with identity/expiry/no-redispatch controls pending. |
| `incoming-pr1160-review-20261006:F027` | `governed_active_response.rs:143`: a valid federation peer feature can reach legacy admission writes while local mode is disabled. | Legacy commit unconditionally refuses; enabled compatibility and retained cancellation cleanup remain required. | Genuine disabled-local/federated admission Original pending, proving actual successful durable admission on original source. No shipped HTTP/effect claim. |
| `incoming-pr1160-review-20261006:F030` | `active_response_coordinator.rs:1077`: public cancellation can compensate after approval commits but the operation DispatchCommitted write fails. | Startup approval reconciliation and created-by-this-attempt Conflict compensation remain repaired. | Genuine public-cancel Original pending with persisted ApprovalReserved/NotStarted plus exact approval Committed; identical Green/reopen/no-compensation controls pending. No broader Conflict race or fatal-error liveness claim. |

The remaining owning/strict, applicable native/cold/trusted, exact-candidate Greptile plus independent internal review, terminal checks and protected foundation landing gates remain required. This is an off-checkout metadata stage, with no new requirement count, runtime pass, source repair, source authorization or installation. Finite20 retains its actual19/1 outcome and the F003 production clock gap remains open; F072 scanner remains HOLD.


## Current native approval adjudication and installed static boundaries (2026-10-07T05:57:44.439552+00:00)

The F021 adjudication `1d980568` supersedes the earlier `34fc9f00` effect-after assumption while retaining that report literally as history. The supported native threshold composition fails at the original pre-budget approval-resume gate, including the inside-TTL case. Separate exploratory02 was0/1 and03 was0/2 with different test-only source; these are not three unique tests or identical-source campaigns. No executor effect, capture/sign/reopen or retained-expiry comparison was reached. The downstream expiry mismatch remains latent and requires a genuine downstream Original after authentic upstream resume.

| Exact requirement ID | Current source or actual cause boundary | Current evidence and remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F021` | Supported native approval resume denies before effect in `native_acquisition.rs`/`native_acquisition/input.rs`. Earlier preparation-bound nonce repair remains integrated. | Upstream Originals reached; minimal verified original-custody resume must conserve exact operation/input/hold/nonce/proposal/pin/fence/lease and all live checks, with no reacquisition. Downstream retained-expiry Original and same Green remain pending. P2; no demonstrated P1, post-effect loss or inferred stranding. |
| `incoming-pr1160-review-20261006:F072` | Exact `1a0ec7ae4` six-path scanner/registry correction independently SourceAccepted and guarded-installed at reported `cac4a7d2`, plus reviewed CI2 entries. | Current composed static selftest/literal gate exit0;272 registered. Accepted10/10 probes versus earlier4/10 and external45-assertion label remain scoped. Old6 falseGreens, missing-mediated Original and typed5 evidence retained. Current regen/owning/strict/native/trusted/hosted/final gates pending; no full AST or runtime-dynamic URN claim. |
| `incoming-pr1160-review-20261006:F079` | Accepted exact `92280cedf7` unused-patch gate/generator component reused at guarded reported `cac4a7d2`, plus reviewed CI3 entries. | Current composed static gate/selftest exit0 across11 tracked lockfiles. Dormant9 removal, selectedregress0.10.5,753 third_party preservation and old invalid/genuine RED distinctions remain separate. Current exact-S generators/Cargo/supply-chain/strict/hosted qualification pending. |
| `incoming-pr1160-review-20261006:F003` | Causal Original3 is2PASS1FAIL at trusted-time regression after an earlier page read and later native claim. Exact two mutation-time samples are independently SourceAccepted and guarded-installed. | ClockUnavailable/regression Original controls pass; healthy clear/continuation was unreached. Installed clock6 and existing recovery4 are part of current36 and remain runtime pending. Prior outcome7/host1 Green and earlier financial17/1,6/12,0/18 remain separate retained history. No clock clamping/freeze, authority/lease/fence/eligibility waiver or full component closure. |

The actual current36 numerical result is pending. This preparation adds no runtime acceptance from declaration, source integration or static success. All1,739 historical rows/recursive keys/raw compact bytes and prior dated observations remain unchanged. F027/F030 current source dispositions are unchanged. User-authorized exact-candidate Greptile plus independent internal review, applicable native/cold/trusted checks, terminal checks and protected foundation landing remain required. No source/Git/Cargo/live-source guard or installation is performed here.


## Current36 stopped runtime receipt (2026-10-07T05:59:10.426937+00:00)

Actual packet `19e56e4e` is CLOSED after the first6 runtime nodes:5PASS,1FAIL. Both compiler preflights passed with their source/package/feature scope; this is not owning-runtime qualification. All execution source footprints remained unchanged with actual Cargo/harness mask0002 and EUID1000. The remaining30 runtime nodes and genuine generator checks/helper builds were not run. Two LinuxX64 native cases remain architecture unavailable on this aarch64 host.

| Exact requirement ID or scope | Actual current evidence | Remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F003` | Installed exact2 trusted mutation-time samples reached currentclock6=5PASS1FAIL. Four clock-refusal controls and the realclock missing-adapter isolation case passed. The controlledpositive no longer fails trusted-time regression; it fails later at `Invariant("terminal projection does not match its admission operation")`. | Owner must diagnose the exact reached cause before fixture/producer attribution. Healthy clear/continuation remains unqualified. Existing recovery4, remaining current36 targets and owning/strict/native/trusted/hosted gates remain UNRUN/pending. |
| `incoming-pr1160-review-20261006:F072` / `F079` | Accepted source installation and composed static gate/selftest0 remain established at their stated272-URN/11-lock scopes. | Current genuine generators, Cargo/owning/supply-chain/strict and hosted qualification were not executed by the stopped batch. |
| `incoming-pr1160-review-20261006:F021` | Adjudicated upstream native approval gate denies before effect in separate exploratory02 0/1 and03 0/2. | Verified original-custody resume and downstream latent-expiry Original/sameGreen remain pending; no post-effect/P1/stranding claim. |

Earlier advancing Original3=2PASS1FAIL, financial17/1,6/12,0/18, finite20=19/1 and prior outcome7/host1 Green remain distinct retained campaigns. The newly passing realclock case is one exact component, not a current fullfinancial18 aggregate or wholecrate result. The currentclock6 campaign remains mixed5/1. The temporary timeout diagnostic still requires exact restoration before checkpoint. All historical1,739 rows/values/recursive order/raw compact bytes and prior dated observations remain unchanged. No source, Git, Cargo, live-source guard, memory update or metadata installation is performed by this worker; final writer installation requires fresh closed-slot guards.


## Current finite26 and local a006 source accounting (2026-10-07T07:01:17.039885+00:00)

Actual finite26 packet `2c32af12` contains a failed fixed post-clear probe0/1 and25 independent passes: keyring9, broker4, MCP worker-phase2, CP9 and one timeout diagnostic. Every exact node/list/run/source/environment pin was preserved. These are source-scoped receipts, not a full owning/native/current-candidate result. Earlier currentclock6=5PASS1FAIL, realclock isolation1PASS, four authority-time refusal controlsPASS, recovery4PASS, four genuine generator/proof-room checks0 and three helper builds0 remain distinct and are not added to26.

| Exact requirement ID or scope | Current actual/source evidence | Remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F003` | Fixed post-clear chronology probe0/1 has nine matching identity checks, completed/cleared anchored status and original closed financial state, but update time after terminal projection and the same terminal-snapshot invariant failure. Separate recovery4PASS. | Correct and qualify the chronology boundary under exact same authority/version/receipt/effect oracles; currentclock6 remains5/1 and no positive healthy continuation closure is claimed. |
| `incoming-pr1160-review-20261006:F021` | Adjudication `9755ea4e` assigns three private nonce-capture/threshold/capture-witness paths in reported coord `d2b96b32ef`. Separate exploratory09/10 each0/2 stop before physical capture commit/provider effect because strict reserved replay is rechecked after the legitimate provisional committed transition. | Frozen independent source acceptance, same within/pastTTL healthy capture and expiry/replay controls pending. Preserve a private physically qualified originalReserved witness and exact native successor/transaction/fence/nonce authority, finish heavy work before final sample, then bounded original time checks/commit. No generic reserved/committed union. Retained expiry remains latent/unreached. |
| `incoming-pr1160-review-20261006:F001` / `F008` / `F009` | Direct keyring subsets2/5/1 respectively pass at their exact test nodes; one remaining witness-policy case is component evidence only. | Linux return-code helpers do not qualify native Darwin. No full lifecycle/keyring/native qualification from these subsets. |
| `incoming-pr1160-review-20261006:F066` | Two actual POST/GET worker-death phase tests PASS. | Preserve prior22/factory/actor source bounds and remaining owning/strict/final acceptance. No abandoned/inflight actor guarantee inferred. |
| `incoming-pr1160-review-20261006:F027` / `F028` / `F029` | Exact sharedCP subsets legacycommit1/transientread2/deactivation4PASS; package-reader2 remain component evidence. | Disabled-local/federated F027 admission and public-cancel F030 residuals remain open; these older repaired boundaries do not close them. |
| `incoming-pr1160-review-20261006:F053` / `NDR001` | Sharedbroker4 contains F053 legacyopen1 plus three named native ordinary-credential capture/TLS/MCP/cancellation casesPASS. | Stronger whole owning/native/cold/hosted and threshold-composition acceptance remain distinct. |
| `incoming-pr1160-review-20261006:F072` / `F079` | Four genuine checks0 are established separately: error regen, CLI workspace regeneration, proof-room regeneration and proof-room workspace check. Source/static gates remain scoped. | Current locked owning/Cargo, Vet/Deny/advisory, strict/native/trusted/hosted/protected landing still required. |
| Timeout / pureCage observer | Timeout testPASS under defaultcapture hid its printed Kind; earlier fast pureCage rawPASS lacked actual harness proof. | One approved timeout `--nocapture` and SourceAccepted deterministic pureCage observer are pending. No typed-oracle or observer proof closure from earlier rawPASS. |

Both temporary probes were restored/excluded before clean local checkpoint `a0062b0e0ae2d1edd9d732b1be4f6e89d3fb9dc1`; it was not pushed. Only the service timeout temporary diagnostic was subsequently reinstalled for the one approved capture; no current clean-source/candidate claim is made. Current source accounting board `c7255b9f` changes exactlyF003/F031/F047/F065/F066/F067/F072/F079 at reported coord `26c7cc0a72`: F003/F079 remain in progress, the others integrated with owning/final limits. Every earlier board snapshot remains immutable. All historical1,739 rows/values/recursive order/raw compact bytes and prior observations remain unchanged. Fresh installation requires the writer's explicit upcoming CLOSED guard; this worker performs no source/Git/Cargo/live install guard or installation.


## Current a006 small-batch receipt and open review boundaries (2026-10-07T06:57:22.846570+00:00)

Actual packet `7b5dd632` binds unchanged captured source at `a0062b0e0ae2d1edd9d732b1be4f6e89d3fb9dc1`. Canonical Vet and locked Deny/advisory/license/source/ban checks passed with the current additional policy checks. Existing policies, audits, imports and rootlock stayed unchanged:580 fully audited,9 partial and729 existing exempt packages. This is a source-scoped acceptance receipt, not an allgraph fully-audited or final-candidate claim.

| Exact requirement ID or component | Current actual evidence | Remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F079` | a006 canonicalVet/lockedDeny0 plus prior genuinegenerator/static gates0, under existing policies and exemptions. | Final composed-source owning/Cargo/strict/native/trusted/hosted checks and protected landing remain required; no source authorization/lockratchet rotation. |
| Timeout component | One approved `--nocapture` testPASS with actual `Io` / `WouldBlock` / errno11, actual childmask0002/EUID1000. Earlier defaultcapturePASS printed category remained hidden. | This establishes the observed cause category; no wholekeyring or unreviewed stronger source-oracle closure. Temporaryff restored byte-exact726 afterward. |
| PureCage component | One exact reviewed immutable selectorPASS with actual exec-stop UID1000/mask0002/hash/inode proof, detached before usercode, TracerPid0 and child reaped. | Earlier20ms/1ms rawPASS/proofREFUSED retained as historical failed proof. This is neither native/x64 nor full confinement qualification; no other test or native process was traced. |
| `incoming-pr1160-review-20261006:F027` | Valid direct externalOriginal0/1→Green1/0. Original legacycommit refusal remains fixed. | Old controls source317169 absent from oldmanifest and overwrittenexternal06 originalbytes unavailable are preserved disclosures. Revised immutableexport exists but mandatory independent review remains pending; no current integration/controls/final closure. |
| `incoming-pr1160-review-20261006:F003` | Confirmed native terminal chronology collision follows earlierclock5/1 and fixedprobe0/1; Root accepts only test-sourceOriginal5. | Actual Original5 runtime remains UNRUN and no chronology producer repair is staged/qualified. Earlier realclock1/timeguards4/recovery4/independent25 remain separate bounded passes. |
| `incoming-pr1160-review-20261006:F030` | Finite independent review remains active. | No new source or behavioral acceptance result has been supplied. |

Exact restore receipt `34328d3c` records temporary timeoutff→726 and clean a006 at that dated boundary. No later source push receipt is supplied here. All historical1,739 rows/values/recursive order/raw bytes, old failure/cancellation/setup/unavailable/proof-refusal categories and prior observations remain unchanged. Exact final Greptile plus independent internal review under the user override, native/cold/trusted/terminal checks and protected landing remain mandatory. Fresh guarded metadata installation awaits final actual packets and the writer's explicit CLOSED slot; this worker performs no source/Git/Cargo/live guard/memory update or installation.


## Current active Original5 and review-only status (2026-10-07T07:16:43.442809+00:00)

Independent review `698bfc91` accepts exactly two test-only chronology Original5 paths; guarded install `952bed11` releases compiler/list/runtime capture at a006. No chronology producer is staged or accepted. Any expected4/1 is test intent, not a result. The dated clean-a006 timeout restoration remains history; active Original5 test-source additions do not supply a fresh current clean/candidate guard.

| Exact requirement ID | Current source/review boundary | Remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F003` | Chronology Original5 test-source SourceAccepted/installed, capture active. Earlier clock5/1 and probe0/1 remain actual failed campaigns. | Terminal exactOriginal5 results and separately reviewed minimal complete-history producer scope required; no predicted or expected count is accepted. |
| `incoming-pr1160-review-20261006:F030` | Demonstrated external public-cancellation correction scoped SourceAccepted. Root sourceP2 plan `4a6784ec` assigns actual public commit retry in the same approvalCommitted/failedCAS window. | Genuine retry after original expiry using actual owned kernel clock remains UNRUN. Reconcile exact original durable commit before recovery classification/fresh-validation compensation, retain all ordinary/fatal/substitution/anchor/profile controls. No predicted outcome or broader race/Conflict/architecture closure. |
| `incoming-pr1160-review-20261006:F027` | Corrected317 immutableexport `729b83e7` has preliminary acceptance reported; direct external0/1→1/0 remains valid. | Final hash-bound reviewer artifact and closed-slot integration/owning remain pending. Old missing-control source and overwritten06 lost originalbytes remain disclosed. |
| `incoming-pr1160-review-20261006:F079` | Minimal two SOURCE lock-input ratchet records are staged offcheckout in `287d3ce1`, reviewpending. | No live input pin, authorization, lock/audit/import/exemption/policy or trusted definition change occurs; actual acceptance/guarded installation remains pending. |

All historical1,739 rows/values/recursive order/raw bytes and prior observations remain unchanged. Current exact-candidate Greptile plus independent internal review under the user override and all applicable native/cold/trusted/terminal/protected landing gates remain mandatory. This worker adds no source/Git/Cargo/live install guards or metadata installation. Final handoff waits final actual packets and the writer's explicit CLOSED slot.


## Authoritative current state at closed CP14 boundary (2026-10-07T07:51:18.076527+00:00)

Current source is `576f7d4d2f077ea83384ec0ccfdd4e315e7144c8`, with exactly two unchanged NativeOriginal5 TEST paths (`824bb340`/`dccbe947`) dirty. Fresh before guards bind20,788 tracked/declared source files and the unchanged live installed-d185 ledger pair. All1,739 historical row identities/values/recursive order/raw compact bytes and every earlier observation remain preserved. The current view is authoritative CURRENT accounting; historical base rows remain literal history.

| Exact requirement ID or scope | Current source repair and actual scoped evidence | Remaining acceptance |
| --- | --- | --- |
| `incoming-pr1160-review-20261006:F027` | Final SourceAccepted `1d52d210`; selective `ec6b64ab`/`d6a070e5`/`2997d700` integrated. Actual composed disabled/local/enabled guard3PASS inside CP14. | Wholeowning/default/PQ/platform/native/hosted/finalsource remainspending. Old incomplete317 export and overwritten06 originalbytes loss remain history. |
| `incoming-pr1160-review-20261006:F030` | Cancellation-only SourceAccepted `6926fe29`; `30dcb256`/`63defbe6`/`5f764c42`/`672fb2fd` integrated, actual cancellation/fatal/substitution/uncommitted4PASS. Earlier startup fix remains intact. | Same-window public commitretry `4a6784ec` remains sourceP2 OPEN, genuineOriginal/minimalrepair/identicalGreen/owning required; cancellation Green does not close the row. |
| `incoming-pr1160-review-20261006:F003` | NativeOriginal5 `ed285dfd` CLOSED actual4PASS1FAIL, producerunchanged. Prior outcome7/host1Green, clock5/1, paidprobe0/1 and recovery4 remain separate. | Chronology producer369 superseding355 is offcheckout/uninstalled and underper-rowscope review. No current source/Green/qualification upgrade; complete-history/private repair and same actual controls required. |
| `incoming-pr1160-review-20261006:F022` | Exactone TEST oracle correction SourceAccepted `60ef66bc`, external766 selectively reused ascurrent `576f7d4d`, afterimage `8a41ebda`. Actual externalOriginal0/1→same1/0 three separate runs/module4/0. | External Clippy/fmt literalargv absent, author-asserted0 only. Fresh integratedF022/kernel/default/PQ/requiredtargets strict/owning remainpending. Earlier productioncleanup repair and unchanged strong oracles remain intact. |
| `incoming-pr1160-review-20261006:F079` | Dormant9/gate/generators/current7b5 VetDeny0 remain scoped. SOURCE-only2 lock-input ratchet SourceAccepted `c283260c`, committed `840a71ad`; actual CI contract0, imageinputs6/0, containercontrols0/negativegate0. | Rootlocke91/audits/imports/exemptions/policies/authorization/trustedpins unchanged.580full/9partial/729existingexempt remainexplicit. Final combinedowning/Cargo/strict/native/trusted/hosted remainspending. |
| `incoming-pr1160-review-20261006:F021` | Prior nonce repair retained; externalinterim8/newproper-target chain remains unintegrated underfinalreview/owning. | No current nativeapproval/capture/retainedexpiry Green inferred. Preserve oldtarget/latent corrections and09/10 precommit0/2 history; complete exactsame controls/finalreview beforeintegration. |
| CP compiler/strict/component scope | Packet `56160a03`: compiler0, exactCP14=14PASS0FAIL, default dependency-inclusive locked/offline alltargets Clippy `-D warnings`0, no `--no-deps` or allowance; actual0002/EUID1000/sourceunchanged atcaptured `672fb2fd`. | Captured672 CPdefault scope is distinct from subsequent576 F022/kernel alltargets/PQ and fullowner/currentcandidate acceptance. All14 are not attributed to onefinding. |
| Permanent timeout/negative gate | Committed `e38ad1f8`; actual finaltypedtimeout1PASS and wholegate0 `bbd8b743`, baseline1249/0addedrows. Earlier hiddenoutput/temporaryIo-WouldBlock diagnostic retained. | No debtwaiver/fullkeyring/native qualification. Current7b5 pureCageexec-stop1PASS remains exactimmutablebinary proof, oldpollingproofrefusals retained. |
| Review clarification | Root-authorized [reply4203968226](https://github.com/bb-connor/arc/pull/1160#discussion_r4203968226) retained: existing testpolicy clarified, production unwrap/expect denial intact. | Thread is NOT resolved and no fresh strict qualification inferred. Current final Greptile plus independentinternal review underexplicituseroverride remainsrequired; Codexquota is historicalunavailable, notmandatoryblocker. |

Original1,609 obligations and all review/architecture/deferred tracks remain preserved; current77 is neither fullyaccepted norqualified. Foundation1160 remainsunmerged and no roadmap/M11/operational closure is claimed. Root/writer may install only the guarded twoledgerpaths at this explicitCLOSED boundary after unchangedafterguard and bookkeeping checks; this worker performs no Source/Git/Cargo mutation or metadata installation.


## Current repair checkpoint (October 7, 2026)

The JSON current requirement view and [repair checkpoint](audits/production-repair-checkpoint-20261007.json) supersede earlier dated current-state observations. All 1,739 original requirement rows remain unchanged. The foundation remains unmerged and unqualified.

- Native terminal chronology and revoked caller recovery are repaired. The retained native12/clock6 scope passes; the revoked-caller original1/2 becomes3/0, with five global-fault/forged-report controls passing.
- Native approval resume and retained horizons are integrated with caller3 and composed witness/history13 passing. The external historical gate, capture and post-effect failures remain separate.
- Cancellation/retry and capture/output/settlement coverage pass19 executions across15 unique cases with both strict variants. Capture readback is an in-memory fixture scope; settlement coverage uses panic/reopen, not SIGKILL.
- Thirteen canonical migration regressions and a six-version nonempty public upgrade control pass. The unchanged range-equivalent strict retry passes.
- The deterministic pagination original has two passing old-order controls and one real empty-page failure. The bounded repair passes all six focused cases, all34 recovery-family cases, strict three-crate all-targets lint and unchanged structural gates. Legacy capacity exhaustion returns an explicit refusal, without partial success.
- Private benchmark-directory creation is repaired after observed0775 refusal and same-directory0700 success. Full benchmark workloads remain pending.

Remaining work is the unrun owning and optional-feature matrix, full benchmarks, final source inventory/codegen/supply-chain checks, exact-source independent review and available Greptile review, required cold/native/trusted evidence, terminal hosted checks and protected landing. Review-service quota or availability does not block execution. No scoped pass establishes main landing, release or activation.


## Current protocol owner checkpoint (October 7)

[Retained exact source and logs](audits/protocol-owner-checkpoint-20261007.json): default ACP-Client/MCP/OpenAPI owning tests626/0; OpenAI provider feature132/0; ACP-Client OpenTelemetry337/0; dependency-inclusive strict all-targets lint0. Five protocol doctest harnesses declare zero cases and are not counted as behavioral tests. The CI trust-boundary mutation contract and eleven-lockfile unused-patch gate/self-tests pass. Feature runs overlap and are not summed as unique cases. Broader default/PQ/native, full benchmarks, final review/trusted/hosted checks and protected landing remain pending.


## Latest PR review fixes (October 7)

[Retained reviews and exact logs](audits/review-followup-20261007.json) record Greptile P1 comment4207094540 repaired by1b05245e0d and Codex P2 comment4207159552 repaired bye321568963. Terminal-tail regression0/1 becomes5/0 with the existing capacity/partial/integrity controls preserved; owning recovery35 passes. Actual raw decimal evaluate/reconcile400vs200 regression becomes2/0, API owning276 passes, and strict combinedlint0. The terminal fixture uses a real committed projection without a signed-envelope claim.

Kernel library original1577/1 and intermediate disabled-gate failure remain retained; corrected in-crate mapping fixtureb738c3571a produces exact1PASS and whole1578PASS. Full durable SQLite38 passes. Independent source reviews cover their explicit deltas, not exhaustive full-PR qualification. The latest source remains unmerged/unqualified; full benchmarks, remaining matrix/native/cold/trusted acceptance and terminal hosted/protected landing remain pending.

## Current SQLite and CI repair checkpoint (October 7)

[Exact source, original failures, passing repairs and retained logs](audits/sqlite-and-ci-repair-checkpoint-20261007.json). All ten original SQLite failures now have focused passing repairs; the original full campaign remains FAILED2049/10/3. Current kernel owning1587/0, API owning278/0, compaction/terminal57/0, meaningful canonical wire controls and eight-owner inclusive strict lint0 are retained separately. Source, identity, byte/SQL caps, signed nonce parsing, historical review files and all original1739 requirements remain preserved.

The next landing blockers are the newly reviewed issuance-fence recovery and terminal-rejection acknowledgment P1s, plus the recorded security-store and pipeline P2 owners. Their exact source, assignment and remaining acceptance are in the checkpoint. Genuine native C++ execution, F075 image input refresh, complete current independent review, cold evidence, trusted S/E publication, exact terminal hosted checks and protected landing remain open. This source checkpoint does not qualify or merge the foundation.
