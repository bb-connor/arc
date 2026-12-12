# Chio SDK Publishing Runbook

Operator guide for publishing Chio's Python SDKs to PyPI and TypeScript
SDKs to npm, and for signing every release. Both registry lanes use OIDC
Trusted Publishing, meaning **no long-lived API tokens are stored in GitHub
secrets**; registry authentication comes from GitHub's OIDC identity combined
with pre-configured trust on the registry side.

- Python workflow: [`.github/workflows/release-pypi.yml`](../../.github/workflows/release-pypi.yml)
- TypeScript workflow: [`.github/workflows/release-npm.yml`](../../.github/workflows/release-npm.yml)
- Native archives: [`.github/workflows/release-binaries.yml`](../../.github/workflows/release-binaries.yml)
- Local smoke-test scripts:
  - [`sdks/python/scripts/package-check.sh`](../../sdks/python/scripts/package-check.sh)
  - [`sdks/typescript/scripts/package-check.sh`](../../sdks/typescript/scripts/package-check.sh)

---

## Release trust model

The approved repository is **`bb-connor/arc`**, confirmed through GitHub's API on
2026-10-02. Do not substitute another owner or repository without a reviewed
policy change.

What a user verifies is the **release manifest**
([Release manifest signing](#release-manifest-signing)). It carries two
signatures of two schemes, and both are required:

- the release builder's **ML-DSA-87** signature, made by a KMS key that only
  the tagged release workflow can reach, and
- an **SLH-DSA-SHA2-256s** seal from the delegated release-seal key, made by
  a maintainer on a sealing host that CI cannot reach.

Both keys are enrolled in the project key directory by the cold project root.
[VERIFY.md](VERIFY.md) and `scripts/verify-release.sh` define the consumer
check, and [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.3 is the
normative rule.

GitHub Actions OIDC, which reaches the builder KMS, and registry-native
provenance (npm provenance, PyPI attestations, SLSA provenance) are classical
and controlled by third parties. They are rows 8 and 9 of the boundary
register ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). They are
**not load-bearing**: a forged OIDC token can at most obtain a builder
signature, which is useless without the seal. Registry provenance is a public
record, not part of any verification step these docs describe.

The instructions below require operator account, registry and key access.
This document does not establish that publisher registrations, environment
protections, release keys or signed releases currently exist.

## Tag format

Both workflows trigger on matching git tag pushes. Annotated tags are the
operator convention. The tag name encodes what to publish.

| Tag pattern | Publishes |
|---|---|
| `py/v<MAJOR.MINOR.PATCH>` | Every Python package listed below. All packages must be at the same version. |
| `py/<slug>-v<MAJOR.MINOR.PATCH>` | Just that package (e.g. `py/chio-crewai-v1.2.0`). |
| `ts/v<MAJOR.MINOR.PATCH>` | Every TypeScript package. All packages must be at the same version. |
| `ts/<slug>-v<MAJOR.MINOR.PATCH>` | Just that package (e.g. `ts/express-v1.2.0` -> `@chio-protocol/express`). |

The per-package slug is the **directory name**, not the distribution
name. For example, `@chio-protocol/express` lives in
`sdks/typescript/packages/express`, so its slug is `express`.

**Meta-tag policy**: a `py/v*.*.*` or `ts/v*.*.*` tag publishes every
package, and the matrix CI validates that every package's declared
version matches the tag. If even one is out of step, the workflow
fails before any publish happens. For uneven version trains, use
per-package slug tags.

Tags must be pushed from `main` (or a protected release branch) after
all SDK changes for that version have merged.

### Creating a release tag

```bash
# Single package, single version bump
git tag -a py/chio-crewai-v1.2.0 -m "release chio-crewai 1.2.0"
git push origin py/chio-crewai-v1.2.0

# Full Python SDK fleet (after bumping every pyproject.toml)
git tag -a py/v0.2.0 -m "release Python SDKs 0.2.0"
git push origin py/v0.2.0
```

---

## Package inventory

### Python (PyPI)

Published under the listed distribution name:

| Slug | Distribution | Directory |
|---|---|---|
| `chio-sdk-python` | `chio-sdk-python` | `sdks/python/chio-sdk-python` |
| `chio-adapter-base` | `chio-adapter-base` | `sdks/python/chio-adapter-base` |
| `chio-asgi` | `chio-asgi` | `sdks/python/chio-asgi` |
| `chio-django` | `chio-django` | `sdks/python/chio-django` |
| `chio-fastapi` | `chio-fastapi` | `sdks/python/chio-fastapi` |
| `chio-langchain` | `chio-langchain` | `sdks/python/chio-langchain` |
| `chio-crewai` | `chio-crewai` | `sdks/python/chio-crewai` |
| `chio-autogen` | `chio-autogen` | `sdks/python/chio-autogen` |
| `chio-llamaindex` | `chio-llamaindex` | `sdks/python/chio-llamaindex` |
| `chio-temporal` | `chio-temporal` | `sdks/python/chio-temporal` |
| `chio-prefect` | `chio-prefect` | `sdks/python/chio-prefect` |
| `chio-dagster` | `chio-dagster` | `sdks/python/chio-dagster` |
| `chio-airflow` | `chio-airflow` | `sdks/python/chio-airflow` |
| `chio-ray` | `chio-ray` | `sdks/python/chio-ray` |
| `chio-streaming` | `chio-streaming` | `sdks/python/chio-streaming` |
| `chio-iac` | `chio-iac` | `sdks/python/chio-iac` |
| `chio-observability` | `chio-observability` | `sdks/python/chio-observability` |
| `chio-langgraph` | `chio-langgraph` | `sdks/python/chio-langgraph` |
| `chio-code-agent` | `chio-code-agent` | `sdks/python/chio-code-agent` |
| `chio-hermes` | `chio-hermes` | `sdks/python/chio-hermes` |
| `chio-lambda-python` | `chio-lambda-python` | `sdks/lambda/chio-lambda-python` |

### TypeScript (npm)

| Slug | Distribution | Directory |
|---|---|---|
| `chio-ts` | `@chio-protocol/sdk` | `sdks/typescript/chio-ts` |
| `node-http` | `@chio-protocol/node-http` | `sdks/typescript/packages/node-http` |
| `express` | `@chio-protocol/express` | `sdks/typescript/packages/express` |
| `fastify` | `@chio-protocol/fastify` | `sdks/typescript/packages/fastify` |
| `elysia` | `@chio-protocol/elysia` | `sdks/typescript/packages/elysia` |
| `ai-sdk` | `@chio-protocol/ai-sdk` | `sdks/typescript/packages/ai-sdk` |

`@chio-protocol/conformance` is marked `"private": true` and is
deliberately excluded from publishing.

---

## One-time setup (required before first publish)

### PyPI Trusted Publishing

For **each** Python package, a PyPI project maintainer must configure
a Trusted Publisher:

1. Log in to https://pypi.org as a maintainer of the project (or use
   https://pypi.org/manage/account/publishing/ to pre-register a
   pending publisher for a brand-new distribution).
2. Under **Publishing** -> **Add a new pending publisher**, set:
   - PyPI Project Name: e.g. `chio-crewai`
   - Owner: `bb-connor`
   - Repository name: `arc`
   - Workflow name: `release-pypi.yml`
   - Environment name: `pypi`
3. Save.

The environment name (`pypi`) is hard-coded in `release-pypi.yml`. Do
not change it without also updating the Trusted Publisher
configuration for every project.

Reference: https://docs.pypi.org/trusted-publishers/

The [PyPI publisher configuration guide](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)
uses the repository owner, repository name, workflow filename and environment.

### npm OIDC / provenance

npm Trusted Publishing requires the workflow to run with
`permissions.id-token: write` (already set in `release-npm.yml`) and
for the npm package to opt in to Trusted Publishing:

1. Log in to https://www.npmjs.com as an org admin of `@chio-protocol`.
2. For each package (`chio-ts`, `node-http`, `express`, `fastify`, `elysia`,
   `ai-sdk`), go to **Settings** -> **Trusted Publishers** -> **Add**
   and register:
   - GitHub owner: `bb-connor`
   - Repository: `arc`
   - Workflow filename: `release-npm.yml` (stored under `.github/workflows/`)
   - Environment name: `npm`
3. Confirm the org-level 2FA policy is set to "Publishing and
   settings modification" -- trusted publishes bypass interactive
   2FA but still honor the org policy.

The [npm trusted publishing guide](https://docs.npmjs.com/trusted-publishers/)
requires the workflow filename, including its extension, rather than a full path.

`npm publish --provenance` attaches npm's registry-native provenance
statement. That statement is a classical, non-load-bearing public record
(boundary row 9). Users verify a package by its digest in the release
manifest, not by its provenance. No `NPM_TOKEN` secret is needed; any
existing token should be revoked after the first successful trusted publish.

Reference: https://docs.npmjs.com/generating-provenance-statements

### Release keys

Release signing needs three keys. Each is created once, in a key ceremony,
and enrolled in the project key directory.

| Key | Scheme | Custody | Signs |
|---|---|---|---|
| Cold project root | SLH-DSA-SHA2-256s | Offline | Enrolment of the builder key and delegation of the release-seal key. Nothing else. |
| Release builder key | ML-DSA-87 | Non-exportable key in a cloud KMS, reachable only from the tagged release workflow | The release manifest's signing wrapper |
| Release-seal key | SLH-DSA-SHA2-256s | Release sealing host, which CI cannot reach | The seal over the same signing wrapper |

- `TODO(pq-code)`: owner decision 6, which KMS account holds the release
  builder key. It is open and blocks release signing.
- `TODO(pq-code)`: owner decision 7, who holds the cold project root and the
  release-seal key, and how many copies of each exist. It is open and blocks
  release signing.
- The external audit of the pinned `ml-dsa` and `slh-dsa` versions comes
  before any long-lived key is generated (owner decision 5).

**Project key directory.** A flat file in the repository, owned by WS6
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.4). For each release key
it holds the enrolment statement bytes and the cold project root's SLH-DSA
signature over that statement's signing wrapper. The release-seal key's
delegation carries the exact scope set `{chio.release-manifest.v1}`, and a
verifier refuses a seal by that key over any other subject. The cold project
root signs the directory's enrolment statements itself. `TODO(pq-code)`: the
Phase C release-signing cards (c8 and later) fix this in code. The directory is
small enough to verify with OpenSSL 3.5 and `sha256sum` alone.
`TODO(pq-code)`: the file name and layout, and the enrolment statement
schemas, from the WS6 release runbook.

**Root pin.** The cold project root's `KeyId` is published in
[VERIFY.md](VERIFY.md) and in the installers. Those reach users over WebPKI,
which is boundary row 16.

**Sealing host.** The sealing host signs SLH-DSA-SHA2-256s with
`openssl pkeyutl -sign` from OpenSSL 3.5, using OpenSSL's hedged default. It
never passes `deterministic:1`. It follows the sealer rule
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.2): it takes the manifest
from the maintainer, never directly from the network, and it verifies every
seal before the seal leaves the host. `TODO(pq-code)`: the sealing host setup
and the `chio release` commands, if any, from the WS6 release runbook.

### GitHub environments

The registry workflows use deployment environments (`pypi` and `npm`) so that
environment-level protection rules (e.g. required reviewers, branch
restrictions) can gate publishes. Configure under
**Settings** -> **Environments** in the repo:

- `pypi`: restrict to tags matching `py/*`.
- `npm`: restrict to tags matching `ts/*`.
- Optionally add required reviewers for production releases.

The KMS trust policy for the release builder key must admit only the tagged
release workflow. `TODO(pq-code)`: the environment name and the KMS trust
policy for the builder key, once decision 6 is made.

---

## Dry-run / test mode

Both registry workflows expose `workflow_dispatch` with a `dry_run` toggle
(default `true`). A dry run builds the sdist+wheel (Python) or runs
`build` + `lint` + `test` + `npm pack` (TypeScript) and uploads the
artifacts, but skips the `publish` job entirely. Manual dispatch builds also
skip release signing, because only the tagged release workflow can reach the
builder key.

Dry runs are the right way to validate CI after changing the
workflow or adding a new package. Trigger via **Actions** ->
**Release PyPI / Release npm** -> **Run workflow** -> pick branch,
optionally fill `package`, leave `dry_run` checked.

For local iteration, use the `package-check.sh` scripts instead:

```bash
./sdks/python/scripts/package-check.sh
./sdks/typescript/scripts/package-check.sh
```

---

## Release checklist

1. Land all SDK changes for the release on `main`.
2. Bump the version in the package's `pyproject.toml` (or
   `package.json`). For a full-fleet release, bump **every** package.
3. Run the local smoke check:
   - `./sdks/python/scripts/package-check.sh`
   - `./sdks/typescript/scripts/package-check.sh`
4. Open a release PR, get review, merge.
5. From `main`, create and push the release tag (see **Tag format**).
6. Watch the workflow in GitHub Actions. The `build` job should
   succeed for every matrix leg before `publish` starts.
7. Confirm the release manifest lists the new artifacts, carries the
   builder signature, and is sealed (see
   [Release manifest signing](#release-manifest-signing)).
8. Run `verify-release.sh` on the published artifacts with only OpenSSL 3.5,
   as in [VERIFY.md](VERIFY.md).
9. Confirm the package is live:
   - `pip install <dist-name>==<version>`
   - `npm view @chio-protocol/<slug>@<version>`

`TODO(pq-code)`: how the registry lanes add their tarball and wheel digests to
the release manifest, and whether the registry publish waits for the seal.

---

## Rollback

### PyPI

PyPI **does not allow re-uploading the same version** after a
release. The correct rollback is to **yank** the broken version and
publish a new patch:

1. On https://pypi.org/manage/project/<dist-name>/releases/, click
   **Options** -> **Yank** on the bad version. Enter a reason
   (shown to users in resolver errors).
2. Fix the bug on `main`, bump the patch version, land the PR.
3. Cut a new tag (e.g. `py/chio-crewai-v1.2.1`) and let the workflow
   publish normally.

Yanked versions remain installable if explicitly pinned, but resolvers
will skip them for `>=` / `~=` specifiers.

### npm

npm allows `npm unpublish` only within 72 hours of first publish and
only if no other package depends on it. The recommended rollback is
to **deprecate**:

```bash
npm deprecate @chio-protocol/<slug>@<version> "Do not use: superseded by <next-version>. See CHANGELOG for details."
```

Then bump the patch version, tag, and let the workflow republish.

For severe security issues within the 72-hour window, unpublishing
is permitted:

```bash
npm unpublish @chio-protocol/<slug>@<version>
```

Coordinate with @chio-protocol org admins before unpublishing; the
name+version combo is burnt for 24 hours.

### Superseding a signed release

A sealed release manifest cannot be withdrawn: anyone who holds it can still
verify it. Registry provenance cannot be withdrawn either, but it is not
load-bearing. The correct response to a bad release is a fixed release whose
manifest carries a higher sequence number, plus deprecation or yanking on the
registries as above. Verifiers that have accepted the new manifest refuse the
older one ([VERIFY.md](VERIFY.md#rollback-protection)).

If a release key is compromised, the cold project root revokes its enrolment
in the project key directory and enrols a replacement. `TODO(pq-code)`: the
key compromise and revocation procedure, from the WS6 release runbook.

---

## Candidate archive staging and promotion

SemVer prereleases such as `v0.2.0-alpha.1` produce a GitHub draft prerelease.
Stable tags also stage as drafts. The source CI/security/qualification
checks, auditable build and SBOM validation run before release assets are
attached, and the tagged workflow signs the release manifest with the builder
key. A hyphen in build metadata alone, such as `v1.2.3+build-42`, does not
select prerelease mode.

A candidate carries the builder signature and no seal. It is not a release.
The maintainer seals the manifest only after acceptance, and the release is
published only after it is sealed. Archive uploads do not overwrite an
existing asset. Never rebuild a tag to replace bytes that have already been
qualified. A changed binary needs a new candidate and fresh acceptance.

GitHub restricts draft release listings to users with push access. Authenticate
`gh` as an authorized maintainer to download the draft. Draft status does not
hide public Actions logs and artifacts. Do not include credentials in release
artifacts. See [GitHub's release API](https://docs.github.com/en/rest/releases/releases).

### Retrieve the hosted candidate

Wait for the exact tag's Release Binaries run to finish successfully. Retain
its run ID, attempt, source SHA and artifact identities. Use Python 3.11 or
newer, a clean checkout at the reviewed release tag and an empty download
directory:

```sh
REPO=bb-connor/arc
TAG=v0.2.0-alpha.1
SOURCE="$(git rev-list -n 1 "$TAG")"
CANDIDATE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/chio-rc-qualification.XXXXXX")"
mkdir "$CANDIDATE_ROOT/assets"
gh release download "$TAG" --repo "$REPO" --dir "$CANDIDATE_ROOT/assets"
python3 scripts/check-release-draft-assets.py record \
  --repository "$REPO" --tag "$TAG" --source-sha "$SOURCE" \
  --directory "$CANDIDATE_ROOT/assets" --manifest "$CANDIDATE_ROOT/asset-identities.json"
```

The identity checker binds every downloaded byte to the current release ID,
asset ID, size and GitHub SHA-256, checks the remote tag's commit, and requires
the five archives, the release manifest and its builder signature, their SBOM
reports and macOS native materials. It refuses missing or extra files,
symlinks and changed assets. It does not verify signatures, attest acceptance,
replace the source gates or publish anything. `TODO(pq-code)`: the checker's
expected file list for a manifest-signed release.

Before executing a downloaded binary, verify the builder signature over the
manifest and the archive's digest against the manifest.
`TODO(pq-code)`: the `verify-release.sh` invocation for an unsealed candidate.
Compare the attached SBOM and native reports to the copies inside the archive
and run the existing binary inventory and linkage validators. Retain those
verification outputs with the acceptance record.

For Apple Silicon, extract and test `chio-0.2.0-alpha.1-aarch64-apple-darwin.tar.gz`
from this download. Record both archive and extracted executable hashes. Run each
required real host and the documented installer against that executable, along
with the selected plugin/SDK archives. A local build or a different hosted rebuild
cannot supply evidence for these bytes. Other platforms require their own stated
qualification; this macOS example supplies none for them.

### Review the release manifest

The release manifest replaces a separate checksum index: it lists every
artifact with its `sha256`, `sha512` and size. GitHub Actions does not create
the candidate's review PR, because the organization forbids Actions from
creating or approving PRs.

In a separate clean branch from canonical `main`, copy the downloaded manifest
and its builder signature unchanged into the repository's release record
directory. Commit them and create the review PR using the trusted operator's
existing GitHub identity. Record the PR number as `CHECKSUM_REVIEW_PR`.
Complete the normal review and required repository checks before merging it.
No other files belong in this PR, and no long-lived token belongs in a
workflow or release artifact. `TODO(pq-code)`: the release record directory
(today `supply-chain/checksums/`) and the checker flag name.

The promotion identity checker requires `--checksum-review-pr`. It rejects an
unmerged PR, a PR against another repository or branch, missing or extra
files, and any manifest or signature byte mismatch. Both the merge commit and
current canonical `main` must retain the exact files frozen in the draft
inventory.

### Seal the accepted manifest

Sealing is the human approval step. A maintainer seals only after every
required host gate, operational procedure and source, security and release
check passes.

1. The maintainer takes the manifest from the merged review PR on canonical
   `main`, and checks that its SHA-256 equals the value in the acceptance
   record.
2. The maintainer carries those bytes to the sealing host. The sealing host
   never fetches a manifest from the network
   ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.2).
3. The sealing host builds the manifest's 152-byte signing wrapper and signs
   it with the release-seal key (SLH-DSA-SHA2-256s, OpenSSL 3.5, hedged).
4. The sealing host verifies the seal before it leaves the host.
5. The maintainer attaches the seal to the draft release.

`TODO(pq-code)`: the sealing commands and the seal file name, from the WS6
release runbook.

### Publish the accepted bytes

Promotion is a trusted operator step after the manifest is sealed. Required
failures, unavailable cases or skips remain unresolved. Review raw host
records against `asset-identities.json`; this helper intentionally cannot turn
an operator-written boolean into proof of host acceptance.

Re-run `scripts/check-release-source-gates.py` from the clean accepted tag checkout
with `GITHUB_REPOSITORY`, `GITHUB_SHA`, `GITHUB_REF_TYPE=tag` and `GITHUB_REF_NAME`
set to the selected repository, source and tag. Retrieve the complete draft again
into a fresh directory and compare it with the inventory used during acceptance:

```sh
mkdir "$CANDIDATE_ROOT/pre-promotion"
gh release download "$TAG" --repo "$REPO" --dir "$CANDIDATE_ROOT/pre-promotion"
python3 scripts/check-release-draft-assets.py check \
  --repository "$REPO" --tag "$TAG" --source-sha "$SOURCE" \
  --directory "$CANDIDATE_ROOT/pre-promotion" --manifest "$CANDIDATE_ROOT/asset-identities.json" \
  --checksum-review-pr "$CHECKSUM_REVIEW_PR"
```

Run `verify-release.sh` on the pre-promotion download with only OpenSSL 3.5,
as in [VERIFY.md](VERIFY.md). Both the builder signature and the seal must
verify. After these checks and the required release review, the operator
publishes the existing release without uploading or rebuilding assets:

```sh
gh release edit "$TAG" --repo "$REPO" --draft=false --prerelease --latest=false --verify-tag
```

This command changes publication state. It does not establish technical acceptance.
Do not run it while acceptance remains incomplete. Do not upload or replace assets
between the final identity check and publication; the trusted release operator owns
that interval. Immediately download the published release into another empty
directory and run the same `check` command with `--published`. Repeat
`verify-release.sh` and the public installation checks. Record the release ID,
source, URLs and matching hashes; changing the website's default is a separate
deployment procedure.

An interrupted draft upload remains unpublished. Preserve its build artifacts and
investigate the failure before resuming. Asset replacement or a rebuild requires
fresh identity records and affected host qualification. Do not delete an old
acceptance record, reopen a published candidate or use `--clobber` to make an
inconsistent release appear current.

---

## Supply-chain artifacts

Every binary release built by
[`.github/workflows/release-binaries.yml`](../../.github/workflows/release-binaries.yml)
emits two complementary supply-chain artifacts in addition to the
`.tar.gz` / `.zip` archive.

| Artifact | Producer | Where to find it |
|---|---|---|
| Embedded `auditable` dependency graph | `cargo auditable build` (cargo-auditable v0.7.4) | Inside the `chio` binary itself, consumed by Syft's embedded-audit-data cataloger. |
| CycloneDX 1.6 JSON SBOM | `syft` v1.51.1 with [`deploy/sbom/syft.yaml`](../../deploy/sbom/syft.yaml) | Inside the archive and as separate release assets: `chio-<target>.cyclonedx.json` and its `chio-<target>.validation.json` report. Also retained as Actions artifact `sbom-<target>` for 90 days. |

Both artifacts are produced per matrix leg, so each of the five
release targets (linux x86_64 / aarch64, macOS x86_64 / aarch64,
windows x86_64) ships its own embedded graph and its own SBOM.

Before packaging,
[`check-release-binary-sbom.py`](../../scripts/check-release-binary-sbom.py)
requires the pinned Syft identity and binds the SBOM to the executable SHA-256.
It checks exact CLI and required kernel package versions against the selected
source, requires Rust package identities from the embedded-audit-data cataloger
to match `Cargo.lock`, and verifies that the required kernel packages are reachable
from the CLI in the dependency graph. Missing or inconsistent inventory fails the
release. The validation report retains both executable and SBOM hashes.

This binary inventory is separate from the source/workspace SBOM and from the
macOS native OpenSSL materials and vulnerability scan. Each answers a different
question; a source scan cannot stand in for the executable inventory, and the
embedded Rust graph does not establish native-library coverage.

Every SBOM is listed in the release manifest with its digests, so it is
covered by the builder signature and the seal like every other artifact.

---

## Release manifest signing

Owned by the release toolchain. [CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md)
section 10.3 is the normative rule.

### The manifest

`chio-<version>.release.json` is RFC 8785 canonical JSON. The shipped file
bytes are the signed body: signers and verifiers hash the shipped bytes and
never re-canonicalize them. It lists every release artifact with its `sha256`,
`sha512` and size: the native archives, npm tarballs, wheels and sdists, OCI
image manifest digests, SBOMs and the Homebrew archive digests. It carries a
sequence number that is higher than the previous release's.

Shipped beside the manifest:

- the builder's ML-DSA-87 signature,
- the release seal (SLH-DSA-SHA2-256s),
- the project key directory, which enrols both keys under the cold project
  root.

The manifest's schema id is `chio.release-manifest.v1`, signed under the
ReleaseBuilder role. `TODO(pq-code)`: its body schema, how the workflow assigns the
sequence number, and the file names, from WS6.

### How signing works

1. The tagged release workflow builds every artifact and writes the manifest.
2. The workflow exchanges a GitHub Actions OIDC token for access to the
   builder key in the KMS. That exchange is classical (boundary row 8). The
   KMS trust policy admits only the tagged release workflow.
3. The KMS signs the manifest's 152-byte signing wrapper with the builder key
   (ML-DSA-87, pure, hedged, empty context). The wrapper is the 24-byte prefix
   `chio.signing-wrapper.v2` and a zero byte, SHA-512 of the manifest schema
   id, and SHA-512 of the manifest bytes
   ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 3).
4. The workflow verifies the signature before it attaches the manifest and
   signature to the draft release. A failed check aborts the release.
5. After acceptance, a maintainer seals the same wrapper with the release-seal
   key on the sealing host ([Seal the accepted manifest](#seal-the-accepted-manifest)).

A builder signature alone never makes a release: a verifier refuses a
manifest without a valid seal. The seal is what keeps the classical OIDC step
from being enough to ship a release, and it also means a break of ML-DSA-87
alone cannot forge one.

`TODO(pq-code)`: the workflow step that calls the KMS, which depends on owner
decision 6 (the KMS account).

### Consumer verification

Use `verify-release.sh` as described in [VERIFY.md](VERIFY.md). It needs only
OpenSSL 3.5 and `sha256sum`.

### Rotation

Rotating a release key is a new enrolment by the cold project root in the
project key directory. The cold project root signs nothing except these
enrolments and delegations. `TODO(pq-code)`: key lifetimes and the rotation
rehearsal, from the WS6 release runbook.

---

## Sidecar image signing

Owned by the release toolchain. The multi-arch sidecar OCI image built by
[`.github/workflows/sidecar-image.yml`](../../.github/workflows/sidecar-image.yml)
is built on native x86_64 and ARM64 GitHub runners. Each native build is
pushed by digest, then an assembly job creates and verifies the two-platform
manifest. The assembly job refuses to continue unless the assembled manifest
contains both platforms. Both native builds use the workspace `docker-release`
profile (thin LTO) and one Cargo job. This keeps the final `chio` link within
the standard hosted ARM runner memory envelope while retaining an optimized
container artifact.

The image's OCI manifest digest is listed in the release manifest, so the
image is covered by the builder signature and the seal. There is no separate
image signature recipe. Tags such as `vMAJOR.MINOR.PATCH`, `MAJOR.MINOR` and
`latest` are mutable and are not verification inputs.

### Consumer verification

Verify the release manifest with `verify-release.sh` ([VERIFY.md](VERIFY.md)),
read the image digest from it, and deploy by that digest only:

```bash
DIGEST='sha256:<digest from the verified release manifest>'
docker pull "ghcr.io/bb-connor/chio-sidecar@${DIGEST}"
```

A main-branch image is not listed in any release manifest and is not a
release. Manual dispatch builds do not publish images. `TODO(pq-code)`: how
the sidecar workflow passes its digest to the release manifest, and whether
the builder signature is also stored as an OCI referrer.

---

## Guard modules

A guard module is verified by its publisher's ML-DSA-87 signature over the
module manifest, made over signing wrapper v2. The guard registry checks that
signature against a publisher key enrolled for the guard-module role.
`TODO(pq-code)`: the module manifest schema id and the publisher enrolment
flow, from `chio-guard-registry`.

---

## SLSA L2 provenance

[`.github/workflows/release-binaries.yml`](../../.github/workflows/release-binaries.yml)
calls the local [SLSA workflow](../../.github/workflows/slsa.yml) after the release
matrix succeeds. The isolated upstream generator is pinned to commit
`f7dd8c54c2067bafc12ca7a55595d5ee9b75204a` (reviewed upstream `v2.1.0`). See the
[pinned producer contract](https://github.com/slsa-framework/slsa-github-generator/blob/f7dd8c54c2067bafc12ca7a55595d5ee9b75204a/.github/workflows/generator_generic_slsa3.yml).

`collect-digests` requires exactly the five platform artifacts from the current
run. Each archive's metadata must match its target, source commit, tag, version,
run ID and attempt. It hashes the actual archives and passes those five named
subjects to the generator. Missing targets, old attempts and relabelled source
metadata fail.

The generator's provenance statement is registry-native provenance. It is
signed by the generator's own classical mechanism, it is a public record, and
it is **not load-bearing** for Chio (boundary row 9). No Chio verification
step depends on it, and Chio ships no code that verifies it. A user who wants
to know whether bytes are a Chio release verifies the release manifest.
`TODO(pq-code)`: whether the provenance statement is attached to the release
and listed in the manifest, and whether `scripts/verify-release-provenance.py`
stays in the repository.

---

## Troubleshooting

**`invalid-publisher: invalid audience in JWT`** during PyPI upload
  -> Trusted Publisher config on PyPI does not match the workflow.
  Verify the environment name, workflow filename, owner, and repo
  name match exactly.

**`403 Forbidden` from npm with provenance enabled**
  -> Org-level Trusted Publisher not configured, or the package's
  access level is `restricted`. Run `npm access ls-packages
  @chio-protocol` to verify.

**`build` job passes but `publish` does not start**
  -> The plan job set `dry_run=true`. For `workflow_dispatch`,
  uncheck the **Dry run** input. For tag pushes, `dry_run` is always
  `false`.

**Matrix leg fails with "Meta tag pins version X but package Y is at Z"**
  -> Some package's `pyproject.toml` or `package.json` was not bumped
  in step 2. Bump it, amend the release PR, delete the tag (`git tag
  -d <tag> && git push --delete origin <tag>`), and re-tag.
