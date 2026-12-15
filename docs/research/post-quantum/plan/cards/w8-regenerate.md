# w8-regenerate | Freeze vectors, fixtures, replay goldens and corpus seeds

ARC #2054 • Wave 8 • One writer on workstation2 under [MASTER-PLAN §6](../MASTER-PLAN.md). **Held for integrated inputs and attended replay approval.** This is an execution card based on source inspection. No regeneration or acceptance run is recorded here.

## 1. Entry contract

- Require [C9 section 3.1](c9-release-manifest-verify-seal.md) canonical schema, metadata, synthetic captures and ReleaseBuilder controls. Verify the [shared line cases](../tools/release-line-cases.json) and [X5](freeze-README.md) closure, including integrated W4i catalog removal. No real keys, production verifier, signing, ceremony or publication in this step.

- Use the lead-selected cutover SHA after waves 1–7 and the contracts branch have integrated. Require package tests at the frontier, an explicit ledger of temporary fixture deferrals with owners and restoration checks, and review of every surviving fixture producer. Work against that exact graph. A preview or a successful build cannot close a test deferral.
- Record SHA, branch, lock digests (workspace and standalone fuzz), generator and toolchain versions, registry and case-list digests, scratch lease, approved storage and free space. Require a clean source checkout including nonignored untracked files and exclusive use of `/srv/build/cargo/pq-regen-scratch`. Keep logs outside both trees. Never reuse another worker's scratch or bypass a disk guard.
- Confirm [W0](w0-cutover-frontier.md), A4 and A4b by content on the actual SHA. The frontier validator and its validate subcommand are present at `8289ac7a64`. The planning baseline `2949907fc5` lacks `xtask/src/regen_signed.rs`. The separate A4 implementation `407f0f9b05` has 42 steps, four convergence passes maximum and two unresolved sets. Use it to inspect the runner and replace the obsolete producer list. Resolve DPoP authority generation and the adversarial cases (79 tracked files including README). Test any label-only classification against nested signed objects. Verify real signatures or assign generators. Every live signed input needs one owner. Reject overlaps, stale exclusions and uncovered new paths.
- Require [w3x](w3x-binding-helpers-vector-gen.md), [w6-cli](w6-cli.md) and [w7-tests](w7-tests.md) handoffs. Move the Proof Room generator into isolated development xtask with fixture-only role keys before dispatch. Remove A4's shipped `chio proof fixture regenerate` invocation. Retire obsolete minimal-passport, FROST, old algorithm, stale feature and removed protocol steps with their consumers. Replace any surviving assertions. Verify that the scratch child actually enables the isolated KAT feature and each filtered generator runs its intended tests.

## 2. Reproducible input inventory

Read sources at `2949907fc5` unless a separate ref is specified. Recount at entry and at the final candidate. Record added, modified and deleted paths by step and family with reason and consumer. Historical counts are comparison points. Never reintroduce retired content to match them.

| Scope | Independent tracked census and source boundary |
|---|---|
| `fixtures/proof-room` | **7,312** files across 15 directories and two root files (`catalog.json` and `README.md`). `crates/products/proof_fixture_build.rs:7-88` embeds **5,344** for CLI (directory contents except the 1,966 under `public-stages`). Room embeds the **57** under `first-run/single-call-authority`, already included in CLI. The builder sorts paths and embeds bytes. Verification belongs to consumers. |
| Proof Room subsets | 59 under `minimal-passport` had a distinct A4 owner. Retire per W7. Of the 1,966 public-stage files, **215** are under `recursive-runtime-swarm`. A4 `signed_fixtures.rs:20-25` singles out that precise subtree because SQLite identity varies. |
| `tests/replay` | **50** source fixture files and **50** scenario directories in `goldens` with 50 each of `receipts.ndjson`, `checkpoint.json` and `root.hex` (150 files). A4 `signed_fixtures.rs:795-809` owns six files in `crates/products/chio-cli/tests/fixtures/replay` instead. The two replay gates are independent. |
| `tests/bindings` | Four files under `fixtures`. Under `vectors`, 110 files including 108 JSON paths, `eval/README.md` and `MANIFEST.sha256`. The manifest lists precisely those JSON paths. `xtask/src/vectors.rs:24-65` sorts workspace-relative paths and hashes actual bytes. |
| `fuzz/corpus` | 228 files in 36 targets. A4 `signed_fixtures.rs:604-616` vector projection matches 32 (nine binding JSON, two other capability receipts, 20 FROST seeds and one Merkle checkpoint input). Classify the remaining 196 individually through W7 fuzz. Drop obsolete targets with their metadata and replace required coverage. No global re-sign of malformed cases. |

Reproduce counts with the following read-only inventory. Run once with the historical pin and again with the candidate SHA in `REF`. Compare manifests against the final committed tree as well as the writer's diff.

```bash
REF=${REF:-2949907fc5} python3 - <<'PY'
from collections import Counter
from subprocess import check_output
import os
def tree(root):
    return check_output(['git','ls-tree','-r','--name-only','-z',
                         os.environ['REF']+':'+root]).decode().split('\0')[:-1]
for root in ('fixtures/proof-room','tests/replay/fixtures','tests/replay/goldens',
             'crates/products/chio-cli/tests/fixtures/replay','tests/bindings/fixtures',
             'tests/bindings/vectors','fuzz/corpus','crates/core/chio-adversarial-suite/cases'):
    paths = tree(root)
    print(root,len(paths),sorted(Counter(p.split('/')[0] for p in paths).items()))
    if root == 'fixtures/proof-room':
        print('CLI',sum('/' in p and not p.startswith('public-stages/') for p in paths))
        for prefix in ('first-run/single-call-authority/','public-stages/recursive-runtime-swarm/'):
            print(prefix,sum(p.startswith(prefix) for p in paths))
    if root == 'tests/replay/goldens':
        print(len({p.rsplit('/',1)[0] for p in paths}),Counter(p.split('/')[-1] for p in paths))
PY
```

## 3. Regeneration order and controls

1. Resolve registry generation first. Preserve the 36-role `9897f9d648` and 39-role B3 `c18fb537ed` checkpoints. B2 adds EconomicAnchor as role 40 for the existing anchor-view, state-batch and effect-dispatch-commit ids. Require the final W4D projection, D2 replacements and every subsequent disposition. Compare exact id, purpose, role and custody sets to the frozen registry. Fail missing metadata, invalid ids, unknown kinds, duplicates, swaps and silent omissions. Exercise restricted custody paths only as permitted. Provide explicit native-signing refusals and separate format tests for unsigned, retired, pending, exempt and cold-root-only inputs. Never fabricate a DSSE wrapper for coverage.
2. Use isolated pure ML-DSA-87 KAT signing, fixed public test seeds separated by role and deterministic clocks. Reproduce W3x previews twice, preserve external vector pins and refusal stages, and check independent SDK results. Test production hedged signatures separately for stable canonical body identity and fresh signature bytes. Reject a shipped KAT path. Reverify proofs independently before computing typed unsigned references, including T2-10 recovery and B2 checkpoint v2.
3. Before automated output writes, handle the guarded replay operation in §4 or return to a clean reviewed SHA before attempting it. Coordinate the CLI replay step separately. Freeze the authoritative Rust vectors, derived SDK fixtures, broker, keyring, recovery, fiscal, contract and anchor references, demo and fuzz seeds, Proof Room, examples, IETF renderings and schema examples through the updated step list. Check the W7 step map against `STEPS`, `CLOSED_SETS` and embedded placeholders. Freeze the binding manifest last. Keep all A4 generators inside scratch.
4. W8 owns the independent wire verifier update in `scripts/check-security-wire-vectors.py:881-970,1089-1121` and its mutation suite with the security CI owner. Land and review verifier source before the writer run. Preserve primitive and wrapper verification of actual bytes. Require a bad signature under a trusted key to reach verification and a wrong-role key to fail resolution before any verification call.

### Manual native recapture

At `2949907fc5`, `xtask/src/signed_fixtures.rs:1079-1086` assigns `crates/products/chio-cli/tests/fixtures/process-worker-outcomes/**` to manual capture. Automated fixture convergence cannot establish this evidence. The six retained artifact, kernel-public-key and pin digests agree with the two historical provenance entries. Those hashes establish file integrity only. Both historical receipt signatures fail the current wrapper check in the worker review. Keep this hold distinct from replay goldens and full runtime qualification.

**Dispatch held.** W4C verified [draft #2096](https://github.com/bb-connor/arc/pull/2096) at `f90a3a6b6e3324e5e9a0cecaace702bbdcc08344` checks out parent `f047ae723992c576f23aaa146cf2acb7364f11df`. The workflow is absent on default `main` at `2949907fc5`. Require the reviewed workflow on main, the pinned source still fetchable from origin and explicit lead dispatch. The repository and main-ref guard excludes feature branches. No lane dispatch.

W4C passed workflow and recapture shell syntax checks, all three offline tests and ten additional rejection checks across both cases for launch count, terminal presence, Landlock filesystem and network states and seccomp. The privileged discovery log must prove one pass and the rebuilt musl helper must match the qualified binary by SHA-256. The scrubbed environment drops composite fixture exports. The harness supplies resolved executables, execution identity, groups and private per-case tmpfs anchors explicitly. The binary tests embed the six staged files. These checks establish no live result.

The helper reports digests and counts. Campaign-local pins establish internal consistency only. The script installs six public outputs in the disposable checkout, with no rollback on partial failure. Discard that checkout after review. Never publish campaign state or treat these outputs as approved fixture replacements.

1. W4D prepared one isolated Ubuntu Linux x86_64 workflow under the 00:18 ruling. Require lead review of the exact source and workflow before dispatch. Use a trusted revision only, no untrusted inputs or secrets, no publication of raw campaign state or private keys. Require Docker, working native enforcement, a fresh empty output directory and a distinct empty tmpfs anchor directory. Refuse ARM substitution, emulation and simulated enforcement.
2. Build all three tools from that source. Verify the enforcing CLI, musl cage-init and static enforcement probe. Pin the base to the reviewed `worker_base` in both provenance records. Resolve the immutable worker image ID from `examples/reference-swarm/QualificationWorker.Dockerfile`. Verify the observer and record the actual build command, binary digests, campaign hashes, Dockerfile hash, image id and platform.
3. Stage both campaigns separately from accepted fixtures. The script installs each campaign before running the next and leaves provenance updates to the operator. A partial run is ineligible. Require real attestation and verification, exact runtime id and launch signer sets (budget Alice/Bob/Carol/Dave probes and clean Erin/Frank probes), independent kernel pins and both [W6 native tests](w6-cli.md). Check all six output hashes against newly reviewed provenance together. Retain the old receipts and failure logs separately. No promotion based on a test filter or file hashes alone.
4. The final PQ stack must demonstrate current-suite native evidence on its own revision. A repaired legacy baseline does not satisfy that gate. Keep private-key export, installation, runtime qualification and final acceptance claims separate.

## 4. Attended replay operation

`tests/replay/src/gate.rs:255-279` plans writes from `tests/replay/fixtures`, evaluates the gate and appends an audit row before committing the scenario files. Require the W2 and W5 migrated driver and independent byte-equivalence oracle with fixture-derived KeyId, fixed clock and nonce index and canonical receipt then checkpoint root. Validate B6 external corpus pins independently. Require the actual approved compatibility delta in `docs/replay-compat.md` and an otherwise clean topic branch.

Only the authorized human-attended operator may run this step. `tests/replay/src/bless.rs:1-28` and `scripts/bless-replay-goldens.sh` require an attached stderr terminal outside CI. No detached, main or release branch. Do not spoof a terminal, rewrite CI state or pipe stderr. If unavailable, hold this gate and continue independent read-only checks.

```bash
BLESS_REASON='ARC #2054 migrate replay issuer to the fixture ML-DSA-87 KeyId and recompute canonical roots' scripts/bless-replay-goldens.sh
cargo test --locked -p chio-replay-gate --test golden_byte_equivalence -- all_50_goldens_match_byte_for_byte --exact
```

Review all 50 triples against source manifests and independently recompute roots. Require the named test to execute after removing its temporary ignore. An audit append alone cannot prove all writes succeeded. Keep the changed goldens, corresponding `tests/replay/.bless-audit.log` row and compatibility record together for CODEOWNERS review. Once the authoritative commit is known, verify each pending row belongs to that change before `scripts/seal-bless-audit.sh "$BLESS_COMMIT"` and review the seal follow-up. Never attribute unrelated pending rows to this commit. Hand integration to the lead.

## 5. Single writer and independent replay

Run on workstation2 after §4 is reconciled on a clean candidate. Inspect `cargo xtask regen-signed --help` and the implementation first. The commands below use A4 with completeness enforced. Only on a reviewed A4b stack that removes the flag and enforces exhaustive ownership unconditionally, initialize `complete=()` **instead** of the flag array. An unknown flag, unowned set or failed check cannot trigger a weaker retry.

```bash
set -euo pipefail
scratch=/srv/build/cargo/pq-regen-scratch
complete=(--require-complete)
cargo xtask regen-signed --write "${complete[@]}" --scratch "$scratch"
```

Inspect the complete A/M/D list including untracked additions and source-bound files. Require successful scratch convergence and all step checks before copy. A4 refuses checkout races but write-back is non-atomic. On error preserve the log and partial path list, isolate concurrent changes and reconcile with the lead before retrying. Never reset the checkout or silently repeat writes. Review the exact diff before independent replay. Use the same reviewed flag array and exclusive scratch lease.

```bash
set -euo pipefail
cargo xtask regen-signed --check "${complete[@]}" --scratch "$scratch"
cargo xtask freeze-vectors --check
sha256sum -c tests/bindings/vectors/MANIFEST.sha256
python3 scripts/gen-signed-artifact-schemas.py --check
bash scripts/check-chio-schema-registry.sh
python3 scripts/tests/check-security-wire-vectors.test.py
python3 scripts/check-security-wire-vectors.py
cargo test --locked -p xtask --all-targets --features pq-vectors
cargo test --locked -p chio-binding-helpers --test vector_fixtures
cargo test --locked -p chio-cli --test replay
cargo test --locked -p chio-replay-gate --test corpus_smoke --test golden_byte_equivalence
cargo build --locked -p chio-cli -p chio-proof-room --bins
cargo test --locked -p chio-proof-room --all-targets
cargo test --locked -p chio-cli
cargo test --locked --manifest-path fuzz/Cargo.toml --test smoke
python3 scripts/check-pq-cutover-frontier.py validate
```

## 6. Exit evidence

- Require zero exit and `regen-signed: 0 file(s) would change`, unchanged checkout state across checks, exact JSON membership as well as every hash, and a coverage row for every registry id. Verify replay from the reviewed commit with no hidden generated inputs. Run W7 SDK, formal, examples, tests and fuzz gates on this same candidate. Require actual test execution, zero unresolved fixture deferrals, independent negative controls and named owner sign-off.
- The scratch drift comparison omits the SQLite-bound subtree. Check committed and regenerated versions independently against their source evidence. Compare path sets and semantic bindings, verify every signed object and its run-specific byte hashes. Reject missing members, stale inputs or substitution even if the outer check succeeds. Rebuild CLI and Room after writes and compare each embedded path and byte to its approved on-disk source.
- Replay real positive and negative packages. For P4/B9 require independently pinned ProofBundleIssuer roots, distinct ExemptDsse signer, exact `chio.proof-room.bundle.v1` PAE and a sorted unique 1–16 `dsse_signer_ids` list intersecting independent pins at the actual signer. Reject role reuse, foreign signer and changed payload. For D2 require real buyer proof under independently expected workflow, capability and vendor policy before removal. Preserve mediated Allow and Deny coverage with explicit failure exclusion pending native signed support.
- Require K7 out-of-log cold-root enrolment of a distinct bootstrap key, correct derived log id, independent operator and S-S4 exact Receipt key-log head binding. Test wrong log at equal size, changed checkpoint, revocation boundary and incomplete history. Synthetic seal vectors alone do not close archive verification.
- Report base and head, exact generator and case inventories, exceptions, deltas, commands, exit codes, log paths, SHA-256s, test counts and unresolved gates. Hand the reviewed candidate to the lead for integration before W9. This step grants no release authority.
