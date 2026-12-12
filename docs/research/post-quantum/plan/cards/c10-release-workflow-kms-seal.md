# C10: the release workflow: manifest, KMS builder signature, offline seal, publish only after both verify (binaries line)

Master plan section 6, Phase C ("KMS builder key"), section 5.6, and boundary register row 8 (GitHub Actions OIDC to the builder KMS). Size L (about 1,200 changed workflow and script lines, two new workflows, one new gate, docs). Owner WS6 for the signing path, WS7 for the gate, one worker.

Evidence tags as in card c8. Nothing was built or run.

## 1. Goal

On this branch a `v*` tag builds the release archives, the sidecar image (by digest, untagged) and the SBOMs; writes the release manifest (card c9) for line `binaries`; asks the KMS release-builder key, reached through GitHub OIDC from one protected job, to sign the manifest's wrapper, and verifies that signature before anything is attached; and stages a draft. Nothing is public yet. A maintainer seals the manifest offline with `chio release seal` (c9), which verifies before it signs. A separate `release-publish.yml`, started by the maintainer, downloads the draft and publishes only when `verify-release.sh` (c11) and `chio release verify` both accept the sealed manifest and every artifact; then it tags the image and makes the release public. Every Chio-run `cosign` step is gone, no workflow or script can pass `deterministic:1`, and a gate enforces both.

## 2. Branch

`pq/c10-release-workflow`, from `main` after c9 and c11 merge (it calls `chio release manifest signing-input`, `chio release manifest check-builder` and `scripts/verify-release.sh`). Merges to `main`. The first real run needs the blockers of section 9.

**Joint merge with c12.** `release-npm.yml:752` and `release-pypi.yml:411` [V] call `scripts/verify-release-identity.py check-context` and sign with cosign, so this card's deletion of that script and its gate (3.7 rule 2) can only pass when the npm, PyPI and C++ channels move too. c10 and c12 therefore share one branch, `pq/release-signing-joint`, and merge together. **Card c12 (npm, PyPI and C++ channels onto `release-sign.yml` and `release-publish.yml`; registry publication only after the sealed manifest verifies; trusted-publisher reconfiguration) is PAUSED: not yet written.** This card's sections that name c12 describe what c12 must deliver, not a written card.

## 3. Files and crates

### 3.0 Findings on main (works, but not correct by construction)

Card c8 3.0 F1 to F4 are the findings this card closes on the workflow side. Two more, specific to the workflows:

| # | Where [V] | What merely works |
|---|---|---|
| F7 | `release-binaries.yml:1154-1205` (`publish-stable`, `if: needs.release.outputs.prerelease == 'false'`) | Stable releases publish automatically once provenance verifies; prereleases need an operator. The human approval step exists for one class of release only, and it is not part of what any signature means. After this card every release, prerelease or stable, needs the seal, and publication is one workflow for both. |
| F8 | `cognition-market-kvm-boundary.yml:76-115`; `scripts/tests/qualify-cognition-market-hosted.test.sh:199-200` | Qualification evidence is signed and then verified in the same step under the same workflow identity, so the verification can only fail if cosign is broken. It shows nothing a reader of the uploaded evidence can check later beyond what the Actions artifact already shows. |

### 3.1 The signing path, end to end

```
tag v<semver> pushed
  release-binaries.yml
    supply-chain, build (matrix)          no id-token; no cosign
    sidecar (calls sidecar-image.yml)      image pushed by digest only; outputs the OCI manifest digest
    release                                stages the draft with archives, SBOMs, formula (as today, minus .sig/.pem)
    provenance (slsa.yml)                  non-load-bearing, see 3.6
    sign (calls release-sign.yml)
      manifest      scripts/release-manifest.py build -> chio-<v>.release.json
      verifier      builds chio-cli at the tag commit (x86_64 linux) for the next two steps
      builder-sign  environment release-builder; OIDC -> AWS role -> kms:Sign; verify; attach to draft
maintainer, offline sealing host
  chio release seal  (c9 3.4)             verifies, asks for typed confirmation, OpenSSL signs hedged, verifies, writes .seal
maintainer, connected machine
  gh release upload <tag> <stem>.release.json.seal
  release-publish.yml (workflow_dispatch, tag)
    verify      verify-release.sh and chio release verify on every listed artifact; both must accept
    publish     sidecar tags by digest; draft -> public
```

### 3.2 `.github/workflows/release-binaries.yml` (1,383 lines on main [V])

| Lines on main [V] | Change |
|---|---|
| 37-44 | `build` loses `id-token: write` and the comment about cosign. |
| 538-582, 584-610 | Delete `Install cosign`, `Require canonical release signing identity`, both `Cosign sign-blob release archive` steps. |
| 613-628 | Upload paths lose `*.sig` and `*.pem`. |
| 746-748 | Delete the `.sig`/`.pem` collection. |
| 814-856 (release notes) | Replace the cosign text with the verify-release recipe that c11 documents (two commands; no `cosign`). |
| 881-896 (`files:`) | Drop `release/*.sig`, `release/*.pem`. Add nothing: the manifest set is attached by `release-sign.yml`. |
| 898-905 (`provenance`) | Unchanged call; 3.6 changes `slsa.yml`. |
| 908-1152 (`checksum-index`) | Deleted. The manifest replaces the checksum index: it is a signed, sealed list of every digest. The operator review PR is kept in a new form (3.5). |
| 1154-1205 (`publish-stable`) | Deleted. `release-publish.yml` publishes every release (F7). |
| new job `sidecar` | `uses: ./.github/workflows/sidecar-image.yml` with `packages: write`; outputs `digest`. |
| new job `sign` | `needs: [release, sidecar]`; `uses: ./.github/workflows/release-sign.yml` with `release_line: binaries`, the tag, and the sidecar digest; permissions `contents: write`, `id-token: write`, `actions: read`. |

### 3.3 `.github/workflows/release-sign.yml` (new, `workflow_call`)

Inputs: `release_line`, `release_tag`, `artifact_pattern` (the Actions artifacts to list), `oci_images` (newline list of `name@sha256:digest`, may be empty).

Job `manifest` (no `id-token`):
1. Checkout `${{ github.sha }}`; `python3 scripts/check-release-source-gates.py` (kept from main [V `release-binaries.yml:136`]).
2. `scripts/release-manifest.py build --line <line> --tag <tag> --source-sha ${{ github.sha }} --repository ${{ github.repository }} --sequence-file release/sequences.txt --directory release/chio-project-keys.json --artifacts <dir> --oci <list> --out <stem>.release.json`.
   - `release/sequences.txt` (new, committed, one line per release line: `<line> <sequence>`) gives the sequence. The release-cut commit raises it in a reviewed PR. The script refuses a line that is missing.
   - `builder_key_id`, `seal_key_id` and `key_directory_version` are read from the committed directory: the single `active` builder key and the single `active` seal key. Zero or two active keys of a purpose is a refusal; the directory edit that rotates keys retires the old one in the same version.
   - The script writes RFC 8785 canonical bytes for the closed schema of c9 3.1 with a hand-written serialiser over strings and integers only (no floats exist in the schema), and refuses any string outside the c8 character rule. It is the only writer. `chio release manifest signing-input` in the next job re-checks canonical form, so a serialiser bug fails the release instead of producing a manifest that c11 reads differently.
   - For an OCI image: `name` is the image name, `sha256` the manifest digest, `sha512` and `size` over `docker buildx imagetools inspect --raw <name>@<digest>` bytes, and the script recomputes the SHA-256 of those bytes and refuses if it differs from the digest.
3. Upload `<stem>.release.json` as an Actions artifact.

Job `verifier` (no `id-token`): build `chio-cli` at `${{ github.sha }}` for `x86_64-unknown-linux-gnu`, upload the binary as an Actions artifact. The same source as the release; a compromised source compromises both, which the offline seal (a human reading the summary) and the operator's own verifier at publication (3.4) are there to catch.

Job `builder-sign`:
- `needs: [manifest, verifier]`; `environment: release-builder`; permissions `id-token: write`, `contents: write`.
- Steps, each failing the job on any error:
  1. `chio release manifest signing-input --root-key-id "$(cat release/project-root-key-id)" --directory release/chio-project-keys.json --manifest <stem>.release.json --out wrapper.bin` (c9 3.6). Refuses a manifest that fails steps 1 to 10.
  2. OIDC to AWS without a third-party action: fetch the token from `ACTIONS_ID_TOKEN_REQUEST_URL` with `audience=sts.amazonaws.com`, then `aws sts assume-role-with-web-identity --role-arn "$CHIO_RELEASE_BUILDER_ROLE_ARN" ...`. Role ARN, key ARN and region are repository variables, never secrets in the log.
  3. `aws kms get-public-key --key-id "$KEY_ARN"`; take the raw 2,592-byte key from the SPKI (A0 row 18: constant 22-byte prefix); compute its `KeyId`; refuse unless it equals the manifest's `builder_key_id`.
  4. `aws kms sign --key-id "$KEY_ARN" --message fileb://wrapper.bin --message-type RAW --signing-algorithm ML_DSA_SHAKE_256 --query Signature --output text | base64 -d > <stem>.release.json.builder-sig`; refuse unless it is exactly 4,627 bytes.
  5. `chio release manifest check-builder ...` (c9 3.6): steps 1 to 12 against the committed directory. A signature that does not verify is never attached.
  6. Attach `<stem>.release.json`, `.builder-sig`, `release/chio-project-keys.json` and `.root-seal` to the draft with `gh release upload` (no `--clobber`), after checking the release is still a draft (same check as `slsa.yml` on main [V lines 134-139]).

AWS side (written in `docs/install/RELEASE-KEYS.md`, applied by the owner; nothing in the repo can enforce it):
- IAM role trust: `token.actions.githubusercontent.com:aud` = `sts.amazonaws.com` and `:sub` = `repo:bb-connor/arc:environment:release-builder` exactly (a job with `environment:` gets that subject).
- Role permissions: `kms:GetPublicKey` and `kms:Sign` on the one key ARN, with conditions `kms:SigningAlgorithm` = `ML_DSA_SHAKE_256` and `kms:MessageType` = `RAW`. Nothing else.
- The `release-builder` GitHub environment allows deployments only from tags matching the release tag patterns. Whether it also needs a human reviewer is owner question Q-C10-1.

### 3.4 `.github/workflows/release-publish.yml` (new, `workflow_dispatch`)

Input: `tag`. `environment: release-publish`. Permissions `contents: write`, `packages: write`, `actions: read`. No `id-token` (binaries line).

Job `verify`:
1. Require `GITHUB_REF` is `refs/heads/main` (the workflow definition comes from main, not from the tag).
2. `gh release download <tag>` into an empty directory; `scripts/check-release-draft-assets.py record` (kept; required names changed, 3.5).
3. Require the `.seal` file is present (else stop with "release is not sealed").
4. Run `scripts/verify-release.sh` (c11) inside the pinned OpenSSL 3.5 container of c11 3.4 with `--root-key-id` from `release/project-root-key-id` at main, a fresh empty `--state`, the downloaded directory and manifest, and every downloaded asset that the manifest lists.
5. Run `chio release verify` with the same inputs. The binary is built from main in a previous step of this job, not taken from the draft, so the release under test never verifies itself.
6. Require both accepted, with the same `manifest` digest on their success lines.
7. Require every draft asset is either listed in the manifest or is one of the manifest set, the directory set, or the provenance file (3.6). Anything else stops publication.
8. For each `oci-image-manifest` entry: `docker buildx imagetools inspect --raw <name>@sha256:<digest>`, and require the SHA-256, SHA-512 and size of those bytes to equal the entry.
9. Require the merged review PR of 3.5 (`check-release-draft-assets.py check --checksum-review-pr`, files changed).

Job `publish` (`needs: verify`):
1. Re-download the draft and run `check-release-draft-assets.py check` against the inventory frozen in `verify` (as main does today [V `release-binaries.yml:1180-1195`]).
2. Tag the sidecar image by digest only: `docker buildx imagetools create --tag <name>:<version> <name>@sha256:<digest>`, and `<major>.<minor>` only when this release's sequence is the highest the line has sealed (read from `release/sequences.txt` at main; F3: the version order now comes from the signed sequence, not tag push order).
3. `gh release edit <tag> --draft=false` with `--prerelease` for a prerelease tag; `--latest` only for a stable tag.

### 3.5 Operator review record (replaces the checksum index PR)

The operator commits `<stem>.release.json`, `.builder-sig` and `.seal` unchanged to `supply-chain/releases/<release_tag with / replaced by _>/` in a PR to main, as today's checksum review does with three files [V `scripts/check-release-draft-assets.py:116-142`]. `check-release-draft-assets.py`:

- `required_names` (`:57-71` [V]): drop `{tag}.txt`, `.txt.sig`, `.txt.pem` and every archive's `.sig`, `.pem`; add `<stem>.release.json`, `.builder-sig`, `.seal`, `chio-project-keys.json`, `chio-project-keys.json.root-seal`.
- `require_checksum_review` (`:116-142` [V]): the expected file set becomes the three manifest files under `supply-chain/releases/...`. Rename the flag to `--release-review-pr`.
- `supply-chain/checksums/` on main keeps its history; no new file is added there.

### 3.6 `.github/workflows/slsa.yml`, `sbom.yml`, `sidecar-image.yml`, `release-identity-check.yml`, `cognition-market-kvm-boundary.yml`

| File [V] | Change |
|---|---|
| `slsa.yml:86-154` | Keep `collect-digests` and the generator call (register row 9: a classical, non-load-bearing public record, ws6 2.5). In `verify-and-attach`, delete `Install supported cryptographic verifier` and the `verify-release-provenance.py verify` call; keep `subjects` (it checks the generator saw exactly the release archives) and the draft-only attach. The provenance file is not listed in the manifest (it is made after the manifest and carries no Chio meaning) and is an allowed unlisted asset in 3.4 step 7. Owner question Q-C10-3 may delete the job instead. |
| `scripts/verify-release-provenance.py` | Delete the `verify` subcommand, `COSIGN_VERSION` and `invoke` (`:17, 134-193` [V]); keep `subjects`. |
| `sbom.yml:23, 118-210` | Delete `id-token: write`, `Install cosign` and `Cosign sign-blob SBOM files`. The rescan output stays an Actions artifact for review. The SBOMs a user downloads are the ones listed in the manifest. |
| `scripts/rescan-release-sboms.py:84-95, 155` | Replace `cosign verify-blob` of each archive with a check that the archive's SHA-256 equals its manifest entry and `chio release manifest check-builder` accepts the manifest. The release is still unsealed at that point, so the rescan never claims more than "the builder signed these bytes". |
| `sidecar-image.yml` | Remove `tags: ["v*.*.*"]` from `on.push` (a release image is built only through `release-binaries.yml`). Add `on.workflow_call` with output `digest`. In the `workflow_call` path: push by digest (already `push-by-digest=true` at `:162` [V]), assemble the multi-arch manifest with no tags, no `type=semver` tags (`:119-120, 224-225`), output the digest. Delete `Install cosign` and `Cosign sign image by digest` (`:305-329`) on every path; main-branch images keep their branch and `sha` tags and are labelled in the docs as unsigned development builds. |
| `release-identity-check.yml` | Deleted with `scripts/verify-release-identity.py` and `scripts/tests/release-identity.test.py` (#2054) at the joint merge with c12. c11's agreement test and `release-verify-agreement.yml` replace them. `docs/install/VERIFY.md` becomes a pointer to c11's `RELEASE-VERIFICATION.md` in the same merge. |
| `cognition-market-kvm-boundary.yml:8, 76-115` | Delete the cosign install and the sign-and-verify step (F8) and the workflow-level `id-token: write`; the evidence is uploaded as today. `scripts/tests/qualify-cognition-market-hosted.test.sh:199-200` drop the two `require_text` lines. Owner question Q-C10-4 decides whether that evidence later gets a Chio signature. |

### 3.7 The gate: `scripts/check-release-signing.py` (new)

Fails, with the file and line, when any of these holds:

1. `deterministic` followed by optional spaces, `:` or `=`, optional spaces, `1` appears in any file under `.github/workflows/`, `scripts/` (except this script and its test), `docs/install/`, `crates/tooling/chio-release/src/`.
2. `cosign` (case-insensitive) or `sigstore/cosign-installer` appears in any `.github/workflows/*.yml`.
3. `id-token: write` appears in a workflow job not on its allowlist: `release-sign.yml` job `builder-sign`, `slsa.yml` job `provenance` and the reusable generator call, and the npm and PyPI publish jobs of card c12. The allowlist is a literal table in the script; adding a row is a reviewed change.
4. `aws kms sign` appears outside `release-sign.yml`, or appears there without `--message-type RAW` and `--signing-algorithm ML_DSA_SHAKE_256`.

Wired into `.github/workflows/ci.yml` beside the other `run_gate` lines (the pattern at `ci.yml:319` [P `cutover-wave-items.md`]). This is a WS7 gate; it joins the gate list of master plan section 8.

### 3.8 Tests and docs

| Path | Change |
|---|---|
| `scripts/release-manifest.py` (new) | 3.3. |
| `scripts/tests/release-manifest.test.py` (new) | Section 7. |
| `scripts/tests/check-release-signing.test.py` (new) | Section 7. |
| `scripts/tests/check-release-draft-assets.test.py` (`:200-230` [V] read the workflows) | Required names and review set of 3.5; the workflow assertions follow 3.2. |
| `scripts/tests/check-release-source-gates.test.py:74, 111, 179, 264` [V] | The cosign recorder and the `Cosign sign-blob checksum index` step name go; the gate still runs before `manifest` and `builder-sign`. |
| `scripts/tests/release-provenance.test.py` [V] | Drop the cosign `verify` cases (#2054); keep `subjects` cases. |
| `scripts/tests/release-sbom-rescan.test.py:163, 219` [V] | Follow 3.6. |
| `scripts/tests/check-sidecar-image-workflow.test.sh`, `scripts/tests/check-supply-chain-workflows.test.py` [V paths] | Follow 3.6 (no tag trigger; `workflow_call`; no cosign). Read on the branch; lines not checked by this author. |
| `scripts/tests/release-identity.test.py` | Deleted, #2054. |
| `docs/install/PUBLISHING.md` sections "Candidate archive staging and promotion", "Sidecar image signing", "Release-binaries archive signing", "SLSA L2 provenance" (`:271-700` [V headings]) | Rewritten to 3.1 to 3.6: build, builder signature, offline seal, publish workflow; provenance labelled non-load-bearing. |
| `docs/install/BINARY_DISTRIBUTION.md:86` [V] | cosign line replaced by a pointer to `VERIFY.md` (c11). |
| `docs/install/RELEASE-KEYS.md` (c8) | Add the AWS role and key policy of 3.3 and the environment rules. |

## 4. Plan corrections that apply

- Master plan 5.6: builder ML-DSA signature from a KMS key reached from the release workflow; SLH-DSA seal from the delegated release-seal key; Sigstore, cosign and Rekor deleted; registry-native provenance labelled non-load-bearing.
- Master plan section 4: `AwsKmsSigner` is out of scope; "a workflow step calls" the KMS. This card does exactly that and adds no Rust KMS client.
- Master plan 5.1 sealer rule: the seal is a human step on a host CI cannot reach; every seal is verified before release (c9 3.4), and the publish workflow verifies again before publishing.
- Lead decision D3: never `deterministic:1` (3.7 rule 1).
- `cutover-wave-items.md`, Sigstore item (e): "The release workflows that call the `cosign` tool are release signing ... and are not touched" by the cutover. This card is where they are touched.
- ws7 rollout 8 item 5 ("chio-ci-actions (no change: Sigstore is a declared boundary)") conflicts with ws6 2.5 and the 2026-12-12 lead ruling that Sigstore leaves completely. The satellite action is not in this card (satellites are a separate Phase C item); recorded in section 9 for the steward.

## 5. Dependencies and overlaps

- c8 (directory, `release/` files, runbook), c9 (`chio release manifest signing-input`, `check-builder`, `seal`, `verify`), c11 (`verify-release.sh`, its pinned OpenSSL container). c12 reuses `release-sign.yml` and `release-publish.yml` for npm, PyPI and C++, and owns those three workflows.
- `release/project-root-key-id`, `release/chio-project-keys.json`, `.root-seal` exist only after the ceremony (c8 B1, B2). Until then `builder-sign` fails at step 1 with `project_root_unpinned`, which is the intended state: no release can be signed.
- Lockfile rule: no `.rs` change, no re-pin.
- Mirror and satellites (`scripts/mirror-to-chio.sh`, `chio-ci-actions` `publish-chio/action.yml:302-325` per ws6 1.1) are separate Phase C items.

## 6. Must not change

- The build matrix, reproducibility checks, SBOM generation inside archives, macOS OpenSSL linkage reports, the source gates (`check-release-source-gates.py`), the draft-only staging rule and the "never reopen a published release" check (`release-binaries.yml:858-863` [V]).
- `mutants-gate-flip` and every other job not named in 3.2.
- Release asset names (they are in the manifest; consumers and the Homebrew formula depend on them).

## 7. Tests

`scripts/tests/release-manifest.test.py`:

- `manifest_bytes_are_canonical` (the script's output equals `chio release manifest signing-input`'s accepted input; the test runs the Rust check through the vectors' accepted manifest and through a fresh build)
- `missing_sequence_line_is_refused`
- `two_active_builder_keys_are_refused`, `no_active_seal_key_is_refused`
- `artifact_name_outside_the_character_rule_is_refused`
- `duplicate_artifact_name_is_refused`
- `oci_digest_that_does_not_match_the_raw_manifest_is_refused`
- `float_or_non_string_value_cannot_be_emitted` (the serialiser raises on any type but `str`, `int`, `list`, `dict`)

`scripts/tests/check-release-signing.test.py`:

- `deterministic_flag_in_a_workflow_fails_the_gate` (cases `deterministic:1`, `deterministic: 1`, `deterministic=1`, in a workflow, a script and a doc)
- `deterministic_word_without_the_flag_passes` (prose that says it is never passed)
- `cosign_in_a_workflow_fails_the_gate`
- `id_token_write_outside_the_allowlist_fails_the_gate`
- `kms_sign_without_raw_and_ml_dsa_fails_the_gate`
- `current_tree_passes_the_gate`

Workflow structure assertions (extend `scripts/tests/check-release-draft-assets.test.py` and `check-release-source-gates.test.py`):

- `builder_sign_is_the_only_job_with_kms_access_in_the_binaries_path`
- `builder_signature_is_verified_before_upload` (step order: `check-builder` precedes `gh release upload`)
- `publish_requires_both_verifiers_and_a_seal` (step order in `release-publish.yml`; `--draft=false` appears only after both)
- `release_under_test_never_verifies_itself` (the `chio` used in `release-publish.yml` is built from main, not downloaded from the draft)
- `sidecar_tags_are_applied_only_in_release_publish`
- `no_workflow_publishes_a_release_without_release_publish` (no `--draft=false` anywhere else)
- `unlisted_draft_asset_blocks_publication`

Cross-tool agreement on every vector is c11's test; this card runs it in `release-publish.yml` only on the real artifact.

Deleted, each `#2054`: `scripts/tests/release-identity.test.py`; the cosign verify cases in `scripts/tests/release-provenance.test.py`.

## 8. Acceptance evidence

```
python3 scripts/check-release-signing.py                       # PASS on the branch
python3 scripts/tests/check-release-signing.test.py
python3 scripts/tests/release-manifest.test.py
python3 scripts/tests/check-release-draft-assets.test.py
python3 scripts/tests/check-release-source-gates.test.py
python3 scripts/tests/release-provenance.test.py
python3 scripts/tests/release-sbom-rescan.test.py
bash scripts/tests/check-sidecar-image-workflow.test.sh
python3 scripts/tests/check-supply-chain-workflows.test.py
git grep -niE 'cosign|sigstore/cosign-installer' HEAD -- .github/workflows scripts docs/install   # prints nothing
git grep -nE 'deterministic *[:=] *1' HEAD -- .github scripts docs/install crates/tooling/chio-release   # prints only the gate and its test
actionlint .github/workflows/release-binaries.yml .github/workflows/release-sign.yml .github/workflows/release-publish.yml .github/workflows/sidecar-image.yml .github/workflows/slsa.yml .github/workflows/sbom.yml
```

Real-artifact acceptance (after section 9 B1 and B2, on the first candidate tag): the run produces a draft with the manifest and a builder signature; the maintainer seals; `release-publish.yml` passes; the same artifact verifies with `verify-release.sh` on a machine with only OpenSSL 3.5 (c11 section 8). This is the master plan section 10 "First mirror" line.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | The workflow signs only the 152-byte wrapper that `chio release manifest signing-input` emits for `chio.release-manifest.v1`; KMS is restricted to `RAW` and one algorithm by IAM condition and by gate rule 4. |
| 2 | Identity over bodies | Releases are identified by manifest digest and sequence; the review PR and the publish check compare manifest bytes, never signatures. |
| 3 | Hedged signing | KMS output is checked by verification, never by comparison with an earlier signature; the seal is OpenSSL's hedged default; gate rule 1. |
| 4 | Constant time, zeroize, `Debug` | No private key is in GitHub: the builder key is non-exportable in KMS, the seal key is offline. The OIDC token and AWS session credentials are masked step outputs and live for the job only. |
| 5 | Fail closed | No seal, no publication; any verifier refusal, unlisted asset or digest mismatch stops `release-publish.yml`; unpinned root stops `builder-sign`. |
| 6 | Negative test per property | Section 7 and c11's agreement test. |
| 7 | Illegal states unrepresentable | Not types here; the equivalent is structural: one job holds `id-token: write` (gate rule 3), one workflow can publish (test `no_workflow_publishes_a_release_without_release_publish`). Flagged: workflow structure is enforced by tests over YAML text, which is weaker than a type. |
| 8 | No TOCTOU | `publish` re-downloads and compares the frozen inventory before flipping the draft (as main does); sidecar tags are applied by digest. Flagged residual: between the last check and `gh release edit` the maintainer's GitHub account could change assets; the draft is visible only to maintainers, and consumers verify the manifest themselves. |
| 9 | Replay, downgrade, confused deputy | A replayed old manifest is refused by the sealer's and the verifiers' high-water marks; `major.minor` image tags follow the signed sequence, not tag push order (F3). Confused deputy: the OIDC subject is bound to one environment, so another workflow or job of the same repository cannot reach the key. Register row 8: a forged GitHub OIDC token yields only a builder signature, which is useless without the offline seal. |

## 9. Unverified and blocked

**Blocked (owner decisions):**

- **B1. Owner decision 6: which AWS account and region hold the release-builder key**, and who administers its IAM role and key policy. Blocks `builder-sign` and the first directory version (c8 B2).
- **B2. Owner decision 7: custody of the cold root and the release-seal key** (c8 B1). Blocks the seal and therefore every publication.
- **Q-C10-1.** Does the `release-builder` environment need a human reviewer before KMS signs, in addition to the offline seal? Author's recommendation: no; the seal is the human step, and a second click adds latency, not a second key.
- **Q-C10-2.** Who may start `release-publish.yml` (environment `release-publish` reviewers).
- **Q-C10-3.** Keep the SLSA generator as a non-load-bearing record (this card's default, following ws6 2.5), or delete `slsa.yml` and `verify-release-provenance.py` entirely under the "Sigstore leaves completely" ruling. The generator itself uses Sigstore; Chio would run no cosign either way.
- **Q-C10-4.** Whether KVM qualification evidence (F8) gets a Chio signature later. This card only removes the cosign step.
- **Steward item.** ws7 rollout 8 item 5 says `chio-ci-actions` needs no change; ws6 and the lead ruling say its cosign steps go. Needs a ruling for the satellite card.

**Not verified:**

- U1. That AWS KMS `ML_DSA_SHAKE_256` with `MessageType=RAW` computes pure ML-DSA-87 with an empty context over the raw message, so the signature verifies under `openssl pkeyutl -verify` and aws-lc (ws6 section 7 lists this as unconfirmed). Experiment before the first enrolment: sign a known 152-byte wrapper with a test KMS key and verify it with OpenSSL 3.5 and with `chio release manifest check-builder`. If it fails, stop: no fallback to `EXTERNAL_MU` without a ruling.
- U2. That `aws kms get-public-key` returns an SPKI whose last 2,592 bytes are the raw key (A0 row 18 measured OpenSSL's SPKI, not AWS's).
- U3. That KMS ML-DSA signing is hedged. Nothing here depends on it, but the review bar item 3 statement assumes no test compares KMS outputs.
- U4. That the AWS CLI on `ubuntu-latest` supports the ML-DSA signing algorithm names (version not checked).
- U5. That calling `sidecar-image.yml` as a reusable workflow keeps its native arm64 runners and digest push working (job layout read, not run).
- U6. Exact current line numbers in the five `scripts/tests` files named "read on the branch".
- U7. npm and PyPI trusted publisher settings are bound to workflow file names; c12, not this card, changes them.
- No em dash in this file.

**Known gaps on main until this card lands (lead, 2026-12-12):** section 3.0's findings are listed on the security-properties page as known main gaps. No release ships from main, and `0.2.0-alpha.1` is not cut, until c8 to c12 land (MASTER-PLAN Phase C).
