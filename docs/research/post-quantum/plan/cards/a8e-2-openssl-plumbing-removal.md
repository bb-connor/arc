# A8e-2: remove the OpenSSL build plumbing that a8e leaves behind

Follow-on to `a8e-webauthn-rs-bump.md` (its section 6 leaves the plumbing for a follow-up; its section 9 flags the macOS release job). Master plan section 8 bans the `openssl` crate; a8e removes it from every lockfile. Size S to M. Owner WS7.

Every path and line number below was read on `origin/pq/a8e` at `ce9a6a5382`. Each file this card edits or deletes is byte-identical on `origin/main` at `2949907fc5` (a8e does not touch any of them), so the numbers hold on main after a8e merges unless another card moves them.

## 1. Goal

After a8e no Rust crate in any lockfile links OpenSSL, but seven Dockerfiles, two Windows jobs and the macOS release job still install, build, locate or scan an OpenSSL that nothing links. This card removes that plumbing and the release assets that described the bundled macOS OpenSSL, so a build image or release that works proves the tree really is free of it.

This card does not remove OpenSSL from the repo. After it merges, OpenSSL is still installed in one image, the security evidence runner (`deploy/docker/Dockerfile.security-evidence-runner`, `openssl-dev=3.5.9-r0`), and is still used by the C++ SDK lanes; section 3.5 lists what stays and why.

## 2. Branch

`pq/a8e-2`, started from `main` after a8e (PR #2061) has merged.

## 3. Files and crates

No crate, `Cargo.toml` or `Cargo.lock` is touched.

### 3.1 Build images

| File | Change |
|---|---|
| `deploy/docker/Dockerfile` | Line 11: remove `openssl-dev openssl-libs-static` from the `apk add` (result: `build-base cmake perl pkgconf protoc`). Delete lines 12 to 15 (the comment and the `ENV OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1 PKG_CONFIG_ALL_STATIC=1` block). Line 39: same package removal. Delete lines 40 to 41 (comment and `ENV OPENSSL_STATIC=1`). |
| `deploy/docker/Dockerfile.sidecar` | Delete comment lines 16 to 23 (the paragraph that explains `openssl-dev` through `webauthn-rs-core`). Line 24: remove `openssl-dev openssl-libs-static`. Delete lines 25 to 27 (the `ENV` block). The `protoc` comment above (lines 11 to 15) stays. |
| `deploy/docker/Dockerfile.tee` | Line 12: remove `openssl-dev openssl-libs-static`. Delete lines 13 to 14 (`ENV OPENSSL_STATIC=1 OPENSSL_DIR=/usr`). |
| `deploy/cognition-market/Dockerfile` | Line 8: remove `libssl-dev` from the `apt-get install` list. |
| `deploy/sidecar/Dockerfile` | Delete line 34 (`libssl-dev \`). |
| `.clusterfuzzlite/Dockerfile` | Delete line 17 (`libssl-dev \`). Delete lines 23 to 38 (the `ARG OPENSSL_VERSION`, `ARG OPENSSL_SHA256`, the `RUN` that downloads and builds OpenSSL 3.3.7 into `/opt/openssl-3`, and the four `ENV` lines) with the blank line that follows. |
| `fuzz/oss-fuzz/Dockerfile` | The same edit: delete line 12 and lines 18 to 33. The header of `.clusterfuzzlite/Dockerfile` says the two files must stay behaviourally identical, so they change together. |

`cmake`, `perl`, `pkgconf` or `pkg-config`, `build-base` and `protoc` stay in every image: `aws-lc-sys` needs cmake and perl, and this card does not audit who else uses pkg-config.

### 3.2 Windows jobs

| File | Change |
|---|---|
| `.github/workflows/chio-chaos-nightly.yml` | Delete the step `Locate the OpenSSL SDK` (lines 65 to 77) in job `chio-chaos-windows-compile`. |
| `.github/workflows/windows-secure-scaffold.yml` | Delete the step `Locate the OpenSSL SDK` (lines 58 to 70). a8e's list did not name this file; it has the same step. |

### 3.3 macOS release job

`.github/workflows/release-binaries.yml`:

- Delete the steps `Prepare pinned static OpenSSL (macOS)` (lines 172 to 182) and `Scan prepared native OpenSSL (macOS)` (lines 184 to 194).
- Step `Build (native)`: delete the three lines `if [[ "${RUNNER_OS}" == "macOS" ]]; then`, `source ".../cargo-env.sh"`, `fi` (lines 201 to 203).
- Step `Qualify macOS linkage and retain native materials` (line 209): keep the name, the `mkdir -p out/native` and the `check-macos-release-linkage.py` call. Delete the two assignments `native_root=` and `scan_root=` (lines 216 to 217) and the six lines 224 to 229 (five `cp` lines and the `native_version=` line).
- Step `Upload native macOS materials`: unchanged. It now uploads only `chio-<target>.linkage.json`.
- Step `Stage artifacts (unix)`: inside the macOS `if`, keep the `linkage.json` copy and delete the five other `cp` lines (472, 474 to 477).
- Line 752 becomes `find artifacts -type f -name "*.linkage.json" -exec cp {} release/ \;`. Delete line 753.
- Release `files:` list: delete `release/*.native-openssl.json`, `release/*.openssl-LICENSE.txt`, `release/*.native-openssl.catalog.cdx.json`, `release/*.native-openssl.grype.json`, `release/*.native-openssl-scan.json` (lines 889, 891 to 894). `release/*.linkage.json` stays.

The linkage check stays because it is the proof that the macOS binary links only system libraries; it does not mention OpenSSL (`scripts/check-macos-release-linkage.py` takes `--binary`, `--target`, `--expected-version`, `--output`).

Scripts:

| File | Change |
|---|---|
| `scripts/prepare-macos-release-openssl.py` | Delete (139 lines). |
| `scripts/scan-macos-release-openssl.py` | Delete (178 lines). |
| `scripts/check-release-draft-assets.py` | In `required_names` (lines 66 to 70) the per-Apple-target suffix tuple becomes `("linkage.json",)`. This is the release asset list: after this card a macOS target must have `chio-<target>.linkage.json` and must not be required to have the five OpenSSL files. |

### 3.4 Pins, and how each is brought back in line

No hash of any file edited here is pinned anywhere that was found, and `Cargo.lock` and the set of workspace `.rs` files do not change, so the lockfile-pin rule in `cards/README.md` does not apply and nothing is regenerated. The pins are all text assertions in self-tests, updated by hand in this card:

| Pin | Where | Update |
|---|---|---|
| Step names and order in `release-binaries.yml`, `cargo-env.sh` before `cargo auditable build`, the scan command, six asset suffixes in the stage step and the `files:` list | `scripts/tests/check-release-binary-sbom.test.py`, test `test_macos_native_materials_are_required_and_travel_inside_signed_archive` (lines 208 to 237) | Rewrite as in section 7. |
| A missing `native-openssl-scan.json` asset must refuse | `scripts/tests/check-release-draft-assets.test.py` line 91 | Replace that suffix with `linkage.json`. |
| The two deleted scripts are loaded as modules | `scripts/tests/macos-release-portability.test.py` lines 25 to 26 | Remove the two `load` lines and the tests listed in section 7. The file stays; `ci.yml:219` and `scripts/ci-workspace.sh:16` still run it. |
| Other tests that read `release-binaries.yml` | `scripts/tests/release-provenance.test.py:193`, `scripts/tests/check-release-source-gates.test.py:98-115`, `scripts/tests/check-supply-chain-workflows.test.py:12`, `scripts/tests/check-linux-enforcement-stack.test.sh:21`, `scripts/check-linux-enforcement-stack.py:689`, `scripts/tests/release-identity.test.py:23` | No edit expected: the lines read assert on the SLSA call, job names and the `chio-cage-init` build recipe, none of which this card changes. Section 8 runs them. |

Docs:

| File | Change |
|---|---|
| `docs/install/PUBLISHING.md` lines 433 to 436 | The sentence that says the binary inventory is separate "from the macOS native OpenSSL materials and vulnerability scan" becomes: separate from the source and workspace SBOM and from the macOS linkage report. |
| `docs/fuzzing/continuous.md` lines 193 and 246 | "with the rustls/openssl build deps plus `zip`" becomes "with the build deps plus `zip`" in both places. |

### 3.5 Deliberately not removed

- **The security evidence runner image.** `deploy/docker/Dockerfile.security-evidence-runner` installs `openssl-dev=3.5.9-r0` as one of its reviewed direct packages (`scripts/check-security-ci-contract.py:180`, `deploy/docker/security-evidence-apk-archives.json:58`, `deploy/docker/security-evidence-apk.lock:195`, `deploy/docker/security-evidence-apks/SHA256SUMS:172`). Removing it means refreshing the vendored Alpine closure: 203 committed archives, the manifest, the provenance file, the lock, two digests in the Dockerfile and the contract list, with archives fetched from the Alpine mirror and verified inside the pinned base image (`deploy/docker/security-evidence-inputs.md`, "Refreshing"). `libssl3` and `libcrypto3` stay in that closure regardless, for curl, git and Python. The unused `-dev` package is harmless; it leaves at the next scheduled refresh of that image. `scripts/check-security-ci-contract.py` is therefore not edited by this card, although a8e's list named it.
- **C++ SDK lanes.** `libssl-dev` and `libcurl4-openssl-dev` in `.github/workflows/chio-cpp.yml` (132, 198, 256), `release-cpp.yml` (110), `nightly.yml` (405, 406, 460), `release-qualification.yml` (187, 214) and `sdk-parity.yml` (171) serve Drogon and libcurl in the C++ SDK (`scripts/setup-drogon-test-deps.sh:7-8`), not a Rust crate.
- **The `openssl` command-line tool** used by workflows and scripts for random bytes, JWT signing and test certificates (`enterprise-evidence-controller.yml`, `enterprise-evidence-finalizer.yml`, `enterprise-linux-capture.yml`, `schema-breaking-change.yml`, `security-contract-revocation.yml`, `scripts/pull_tee_corpus.py`, the postgres and mini-swe examples, `integrations/required-agents`).
- **`openssl-probe`** in the lockfiles and in `supply-chain/config.toml`: a path-discovery crate with no OpenSSL binding.
- **The gates that forbid OpenSSL**: `scripts/check-process-dependencies.py`, `scripts/check-dependency-budget.py` and their tests.
- **`deny.toml`**: its remaining mentions are the `ring` licence note and a8e's comments.
- Historical records under `docs/security/` (landing ledger, launch plan, dated image-input notes).

## 4. Plan corrections that apply

- a8e section 6 lists `scripts/check-security-ci-contract.py` among the plumbing. Its only OpenSSL content is the runner image's package pin and two `openssl rand` command strings it expects in workflows; none changes here (3.5).
- a8e section 6 does not list `.github/workflows/windows-secure-scaffold.yml`, `deploy/cognition-market/Dockerfile`, `deploy/sidecar/Dockerfile` or `fuzz/oss-fuzz/Dockerfile`. All four carry the same plumbing and are in this card.
- a8e section 9, last item: whether the macOS release job fails once the binary no longer links OpenSSL while the job still prepares it. This card removes the preparation, so the question closes; the first tagged release after it is the proof (section 9).
- House rule, no backward compatibility: the five OpenSSL release assets are removed from the required list outright. No release has shipped that consumers verify against that list.

## 5. Dependencies and overlaps

- Blocked by a8e merging. Before a8e the Rust build needs every line this card deletes.
- **Files A1 also touches: none.** A1's `deny.toml`, `ci.yml`, `chio-tee-fips.yml`, `check-security-ci-contract.py` and `check-fips-ci-contract.test.py` are untouched here.
- A7 (the TLS track) edits Dockerfiles only if it changes build dependencies; no A7 card names the lines above. If one does, this card owns the OpenSSL lines and the other card its own.
- W0 adds a branch filter to `chio-chaos-nightly.yml` on the cutover branch. That is the `on:` block; this card edits a step. No textual overlap.
- A5's classical-crypto gate does not scan Dockerfiles or workflows for these strings; no allowlist changes.
- Master plan section 3: the SLH-DSA seal is produced by OpenSSL 3.5 in the release-signing path (Phase C). That is a signing tool on the release machine, not a library linked into Chio, and it is not prepared by any file in this card. Phase C adds what it needs.

## 6. Must not change

- Everything listed in 3.5.
- In `release-binaries.yml`: the linkage qualification, the syft SBOM steps, cosign signing, the SLSA call, the Linux and Windows rows, and the step names that remain.
- `scripts/check-macos-release-linkage.py`.
- Base image digests, Rust versions and build profiles in every Dockerfile (`scripts/check-rust-toolchain-parity.py` reads five of them).
- `COPY` lists in the Dockerfiles (`scripts/tests/check-sidecar-docker-context.test.sh`, `scripts/tests/check-docker-build-contexts.test.py`).
- No lockfile, no `supply-chain/` file, no baseline or manifest.

## 7. Tests

Change, in `scripts/tests/check-release-binary-sbom.test.py`: replace `test_macos_native_materials_are_required_and_travel_inside_signed_archive` with `test_macos_linkage_report_is_required_and_travels_inside_signed_archive`, which asserts:

- the workflow contains neither `OpenSSL (macOS)` nor `cargo-env.sh` nor `native-openssl` nor `openssl-LICENSE`;
- `Build (native)` comes before `Qualify macOS linkage and retain native materials`, which comes before `Validate executable dependency inventory`, which comes before `Cosign sign-blob release archive`;
- the block from the linkage step to `Build (cross)` contains `python scripts/check-macos-release-linkage.py` and no `continue-on-error`;
- the `Stage artifacts (unix)` block contains `cp "out/native/chio-${CHIO_TARGET}.linkage.json" "dist/${stage_dir}/"` and the workflow contains `            release/*.linkage.json`;
- `ci.yml` and `scripts/ci-workspace.sh` still name `scripts/tests/macos-release-portability.test.py`.

Change, in `scripts/tests/check-release-draft-assets.test.py`: in `test_missing_provenance_signature_sbom_or_native_material_refuses` the fourth suffix becomes `linkage.json`. Add `test_apple_targets_require_only_the_linkage_report`: for an Apple target `required_names` contains `chio-<target>.linkage.json` and no name containing `openssl`.

Delete, in `scripts/tests/macos-release-portability.test.py`, with the scripts they test:

- from `PortabilityTests`: `test_target_specific_static_environment_has_no_discovery_fallback`, `test_bad_source_checksum_refuses_before_compilation`, `test_existing_output_is_never_reused`, `test_wrong_native_architecture_refuses_before_mutation`;
- the whole class `NativeScanTests` (nine tests, lines 101 to 218) and any helper only it uses.

Keep the three linkage tests (`test_system_library_dependencies_pass`, `test_non_system_and_unresolved_dependencies_fail`, `test_empty_or_malformed_tool_output_fails`). The second one lists Homebrew OpenSSL paths as examples of forbidden non-system libraries; that is still a correct test of the linkage check.

None of the deleted tests is a guarded regression test (`scripts/check-regression-tests.sh` guards `regression_*.rs` files only), so no `#2054` citation applies.

## 8. Acceptance evidence

No cargo is needed for the first block. From the repo root:

```
python3 scripts/tests/check-release-binary-sbom.test.py
python3 scripts/tests/check-release-draft-assets.test.py
python3 scripts/tests/macos-release-portability.test.py
python3 scripts/tests/release-provenance.test.py
python3 scripts/tests/check-release-source-gates.test.py
python3 scripts/tests/check-supply-chain-workflows.test.py
python3 scripts/tests/release-identity.test.py
bash scripts/tests/check-linux-enforcement-stack.test.sh
bash scripts/tests/check-rust-toolchain-parity.test.sh
bash scripts/tests/check-sidecar-docker-context.test.sh
python3 scripts/tests/check-docker-build-contexts.test.py
python3 scripts/tests/check-security-ci-contract.test.py
python3 scripts/check-security-ci-contract.py
python3 scripts/tests/check-actions-workflow-syntax.test.py
```
Expected: all exit 0 (give each the arguments `ci.yml` gives it, where it takes any).

Must print nothing:

```
git grep -nIiE 'openssl|libssl' -- deploy/docker/Dockerfile deploy/docker/Dockerfile.sidecar deploy/docker/Dockerfile.tee deploy/cognition-market/Dockerfile deploy/sidecar/Dockerfile .clusterfuzzlite/Dockerfile fuzz/oss-fuzz/Dockerfile .github/workflows/chio-chaos-nightly.yml .github/workflows/windows-secure-scaffold.yml .github/workflows/release-binaries.yml scripts/check-release-draft-assets.py
git grep -nE 'prepare-macos-release-openssl|scan-macos-release-openssl|native-openssl|openssl-LICENSE|cargo-env\.sh' -- .github scripts docs/install docs/fuzzing Makefile
git ls-files scripts/prepare-macos-release-openssl.py scripts/scan-macos-release-openssl.py
git diff --name-only origin/main...HEAD -- Cargo.lock Cargo.toml crates deny.toml supply-chain deploy/docker/Dockerfile.security-evidence-runner scripts/check-security-ci-contract.py
```

On the build machine (Linux, Docker available), the images that compile Rust must still build:

```
docker build -f deploy/docker/Dockerfile --target rust-builder .
docker build -f deploy/docker/Dockerfile.sidecar .
docker build -f deploy/docker/Dockerfile.tee .
docker build -f deploy/sidecar/Dockerfile .
docker build -f deploy/cognition-market/Dockerfile .
docker build -f .clusterfuzzlite/Dockerfile .
```
Expected: each exits 0. A failure that names `openssl-sys`, `pkg-config` or a missing `libssl` means some crate still links OpenSSL and a8e's claim is false for that graph; stop and report it, do not put the package back. If the build root is short of space, run them one at a time; a disk-guard refusal is not to be worked around.

On GitHub, after the pull request is open: dispatch `windows-secure-scaffold.yml` and `chio-chaos-nightly.yml` on the branch (both have `workflow_dispatch`) and expect green. The macOS release rows cannot be run before a tag.

Release-candidate step, run by the release owner under Phase C, before the first release candidate (`0.2.0-alpha.1`) is tagged: run `release-binaries.yml` once as a dry run, either from a throwaway tag on a fork or by `workflow_dispatch` with a tag input, and record the run link in the Phase C release checklist. Expected: both macOS rows build without `cargo-env.sh`, `check-macos-release-linkage.py` passes on each binary, and the draft asset list contains no OpenSSL asset. The release candidate is not tagged until this run is green. A failure is fixed in the release workflow; the OpenSSL plumbing is not put back.

## 9. Unverified

- Nothing was built or run.
- That nothing in the seven images needs OpenSSL headers after a8e. a8e's lockfile diff shows `openssl` and `openssl-sys` gone from `Cargo.lock`, `fuzz/Cargo.lock` and the two Docker workspace lockfiles; whether a C dependency built by a `build.rs` (for example through `cmake` or `pkg-config`) looks for system OpenSSL was not checked. The `docker build` commands in section 8 decide it.
- That removing `PKG_CONFIG_ALL_STATIC=1` with the OpenSSL environment is safe, that is, that no other pkg-config library is linked statically in the musl images.
- The macOS release rows of `release-binaries.yml` run only on a tag push or dispatch with release permissions. That the native build succeeds without `cargo-env.sh`, and that `check-macos-release-linkage.py` passes on the result, is not proven by this card's pull request. The dry run in section 8, owned by the release owner under Phase C, is the first proof.
- Whether `scripts/check-release-draft-assets.py` or a document outside `docs/install` and `docs/fuzzing` lists the five removed asset names for consumers (for example a published verification guide under `docs/reference`). Searched: `.github`, `scripts`, `docs/install`, `docs/fuzzing`, `docs/release`, `docs/security`, `Makefile`, `packaging`, `releases.toml`. Only `docs/install/PUBLISHING.md:434` mentions them, in prose.
- Whether the Homebrew formula written by the release (`release/chio.rb`) or `packaging/` depends on OpenSSL at install time. `packaging` has no `openssl` string.
- Helper functions in `scripts/tests/macos-release-portability.test.py` between lines 101 and 123 were not read; delete only those that the kept tests do not call.
- Line numbers were read before A1a, A2, A6 and the A7 cards merged. Match on the quoted text, not the number.
