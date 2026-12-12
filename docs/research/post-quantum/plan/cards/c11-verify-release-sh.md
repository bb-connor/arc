# C11: `scripts/verify-release.sh`: verify a release with OpenSSL 3.5 only, and agree with `chio release verify` on every vector

Master plan section 5.6 ("`verify-release.sh` is then a handful of `openssl pkeyutl -verify` calls with OpenSSL 3.5"), section 6 Phase C, and section 10 "First mirror" ("`verify-release.sh` verifies a real release artifact on a machine with only OpenSSL 3.5"). Size M (a shell script of about 300 lines, a test harness, a CI workflow, one doc). Owner WS6, one worker.

Evidence tags as in card c8. Experiment 18 (A0) is the evidence that the OpenSSL commands work [P `a0-results.md` row 18]. Nothing was built or run for this card.

**00:01 ET grammar ruling.** Use the [C9 shared controls](../tools/release-line-cases.json) in the agreement test, including double colon, whitespace, Unicode lookalikes, wrong package, wrong ecosystem and tag/version mismatches. Follow C9 section 3.1 exactly for fleet and package tags. Require byte-oriented checks with `LC_ALL=C`, reject control bytes before shell extraction and never split a line name at its colon. No directory, artifact or other manifest string gains this exception. Production delivery stays Phase C.

## 1. Goal

On this branch `scripts/verify-release.sh` verifies a Chio release (directory, root seal, manifest, builder signature, seal, sequence high-water mark, artifacts) with a POSIX shell, the base POSIX utilities and OpenSSL 3.5 or later, and nothing else: no `chio` binary, no `jq`, no Python, no `sha256sum`. It follows the check order of cards c8 3.4 and c9 3.2 step for step, prints the same reason ids, and reads and writes the same state file. A test runs it and `chio release verify` on every vector of c9 3.5 and on random single-byte mutations, and fails on any disagreement in verdict, reason or resulting state file. `docs/install/RELEASE-VERIFICATION.md` is the user's recipe.

## 2. Branch

`pq/c11-verify-release-sh`, from `main` after c9 merges (it needs the vector set). Merges to `main` before the c10 and c12 joint merge.

## 3. Files and crates

### 3.0 Findings on main

Today's documented verification needs Python 3 and cosign v2.4.1 and a trusted checkout (`docs/install/VERIFY.md` "Executable verification command" [V]); the trust root is Sigstore's public instance and the signer identity is derived from the consumer's tag (card c8 F1). Nothing on main verifies a release with only OpenSSL.

### 3.1 Interface

```
sh scripts/verify-release.sh --root-key-id <64 hex> --directory <chio-project-keys.json>
                             --manifest <stem>.release.json [--state <file>] [--no-state-update]
                             [ARTIFACT ...]
```

Sibling files at fixed names: `<directory>.root-seal`, `<manifest>.builder-sig`, `<manifest>.seal`. Default state path `${XDG_STATE_HOME:-$HOME/.local/state}/chio/release-state` (c8 3.3). Output: on success one line on stdout, `release verified: <release_tag> line <release_line> sequence <n> manifest <digest>`, exit 0; on refusal one line on stderr, `release verification refused: <reason> <detail>`, exit 1; usage or environment errors (unknown flag, OpenSSL older than 3.5, a required POSIX utility missing) exit 2 with `release verification unavailable: <detail>`. The reason ids are exactly c8 3.4 and c9 3.2's list. These are byte-for-byte the first tokens `chio release verify` prints.

### 3.2 How each check is done with OpenSSL and POSIX tools

The script is `#!/bin/sh`, `set -eu`, `LC_ALL=C`, `umask 077`, works in a `mktemp -d` directory removed by `trap`. It never evaluates file content as code: every value taken from a file is matched against a full-line pattern before use and is passed only as a quoted argument.

| Check (c8/c9 step) | How |
|---|---|
| OpenSSL version | `openssl version` parsed; below 3.5.0 exits 2. |
| Grammar and canonical form (c8 3, c9 8) | The directory and the manifest each have a closed schema with sorted members and the character rule `[A-Za-z0-9._+/-]*` for strings except the C9 manifest field `release_line`, which alone admits `(binaries|cpp|(npm|pypi):[a-z0-9]+(-[a-z0-9]+)*)`, so each canonical file is exactly one line matching one anchored ERE built from the schema. The script checks: the file has no LF at all (`[ "$(wc -l < f)" -eq 0 ]`), then `grep -Exq "$ERE" f`. Integers are `(0|[1-9][0-9]{0,15})` and then compared with `2^53 - 1` as strings of equal length. This is equivalent to "parse, re-canonicalise, compare bytes" for these two schemas only, and the agreement test (3.3) is what shows it. |
| Array order and uniqueness | Extract the `name` (manifest artifacts) or `key_id` (directory keys) values with `sed`, then `sort -c -u` (POSIX); failure is `*_invalid`. |
| Text key decoding | `pk1.` and `rpk1.` payloads: base64url to base64 with `tr`, padding added by length, `openssl base64 -d -A`; then re-encode the bytes and require the result, in base64url without padding, equals the input text. That is the strict-decoding rule of w1a (no non-zero trailing bits, one encoding per key), done without a decoder that knows the rule. Length must be 2,592 or 64 bytes. |
| `KeyId` | `{ printf 'chio.key-id.v1\000pk1\000'; cat key.raw; } \| openssl dgst -sha256 -r`, first 64 characters; `rpk1\000` for seal keys. |
| PEM for OpenSSL | A fixed DER SubjectPublicKeyInfo prefix (22 bytes for ML-DSA-87, A0 row 18; the SLH-DSA-SHA2-256s prefix is c8 U2) written with `printf` octal escapes, followed by the raw key, then `openssl pkey -pubin -inform DER -outform PEM`. |
| Wrapper | `{ printf 'chio.signing-wrapper.v2\000'; printf '%s' "$SCHEMA_ID" \| openssl dgst -sha512 -binary; openssl dgst -sha512 -binary < body; } > wrapper.bin`, and the file must be 152 bytes. `$SCHEMA_ID` is one of two constants in the script. |
| Root seal (c8 5) | `openssl pkeyutl -verify -pubin -inkey root.pem -in wrapper.bin -sigfile <dir>.root-seal`. No `-rawin` and no `-pkeyopt`: A0 row 18 showed no prehash is applied and the default context is empty. |
| Directory rules (c8 6) | `sed` extraction from the authenticated, grammar-checked text; shell comparisons. |
| Key status (c9 10, 11) | Look up the named `key_id` in the extracted entries; status and version comparisons as c8 3.1. |
| Builder signature (c9 12) | `openssl pkeyutl -verify` under the builder PEM over the manifest wrapper. |
| Seal (c9 13) | `openssl pkeyutl -verify` under the named seal key's PEM over the same wrapper. |
| Digests | `openssl dgst -sha256 -r`, `openssl dgst -sha512 -r`; `manifest_digest` and `directory_digest` with their `\000`-terminated domain prefixes (c8 3.3). |
| State (c8 7, c9 14, 16) | The state file is matched line by line against the grammar of c8 3.3 (`grep -Evx` must print nothing), the record is found with `awk` exact field compares, the new file is built sorted with `sort`, written to `<state>.tmp` and moved with `mv`. Written only after every check, including the artifacts. |
| Artifacts (c9 15) | `basename`, lookup in the extracted list, `wc -c`, both digests. |

The script never uses `-pkeyopt` anywhere, so it cannot pass `deterministic:1`; it only verifies.

Size: the plan's "about 30 lines" (ws6 2.5) does not survive the grammar, state and status checks; the estimate is about 300 lines with comments. Every check above is one the Rust verifier makes; dropping any of them would let the two tools disagree.

### 3.3 Agreement test, `scripts/tests/verify-release-agreement.test.py` (new)

Python is the harness only; the verifier under test is the shell script.

- `CHIO_BIN` points at a `chio` built from the branch; `OPENSSL` at an OpenSSL 3.5 build (3.4).
- For each folder in `crates/tooling/chio-release/vectors/` (c9 3.5): copy the inputs into two fresh directories; run both tools with `--root-key-id` from `index.txt`; require equal exit codes, equal first tokens (`verified` or the reason id), equal `expect.txt`, and byte-equal state files afterwards (both absent, or both identical).
- Mutation pass: from `accept-basic`, 500 cases with a fixed seed, each flipping one byte of one input file (directory, root seal, manifest, builder signature, seal, state) or truncating it by one byte; require both tools to refuse with the same reason, and neither to write state.
- Run the script under `dash` and under `busybox sh` on Linux (the two most restrictive common `/bin/sh`), and under `/bin/sh` on the macOS runner, with the same results.
- `shellcheck -s sh scripts/verify-release.sh` with no findings.

### 3.4 OpenSSL 3.5 for CI and for the acceptance machine

- `scripts/ci/build-openssl-3.5.sh` (new): download the OpenSSL 3.5.x release tarball named in the script, check its SHA-256 against a constant in the script, build into a private prefix with `no-shared` and nothing else enabled beyond defaults, print `openssl version`. Cached by the tarball digest. No third-party container image is trusted for the verifier.
- The "only OpenSSL 3.5" acceptance runs in a `debian:stable-slim` container pinned by digest, with that OpenSSL copied in and `PATH` set to it and `/bin`, `/usr/bin` only; the container has no Python, no `jq`, no `sha256sum` (the job deletes `/usr/bin/sha256sum` first, to prove it is unused) and no `chio`.

### 3.5 `.github/workflows/release-verify-agreement.yml` (new)

Triggers: pull requests and pushes to main touching `scripts/verify-release.sh`, `scripts/tests/verify-release-agreement.test.py`, `crates/tooling/chio-release/**`, `crates/products/chio-cli/src/cli/**/release*`, `docs/install/**`. Steps: build OpenSSL (3.4), build `chio-cli`, run 3.3 on Ubuntu, then the script-only half of 3.3 (vectors with `expect.txt`, no `chio`) on macOS. Permissions `contents: read`; no `id-token`.

### 3.6 Docs

| Path | Change |
|---|---|
| `docs/install/RELEASE-VERIFICATION.md` (new; the name ws6 section 6 item 9 proposed) | The recipe: get OpenSSL 3.5; get the root pin from this page and the installer (register row 16); download the five files and the artifact; one command; what each reason id means; the state file and what deleting it gives up (c9 Q-C9-1); that `chio release verify` is the same check. A `<!-- release-verification-command -->` marker on the command, executed by the agreement test against `accept-with-artifact` so the documented command cannot drift. |
| `docs/install/VERIFY.md` | Not changed here. The joint merge of c10 and c12 replaces it with a pointer to the new page and deletes the cosign recipe, `scripts/verify-release-identity.py`, `scripts/tests/release-identity.test.py` and `release-identity-check.yml` (#2054), because the release workflows call `verify-release-identity.py check-context` until that merge [V `release-binaries.yml:551`, `release-npm.yml:752`, `release-pypi.yml:411`]. |

## 4. Plan corrections that apply

- Master plan 5.6 and section 10: OpenSSL 3.5 only, no Chio binary.
- c8 C8-2: `openssl dgst` replaces `sha256sum` (not on a default macOS).
- c8 C8-1 (one sealed directory body): one SLH-DSA verification for the directory.
- ws6 2.5 steps 1 to 5 are superseded where they assume a seal body (c9 section 4).
- A0 row 18: `openssl pkeyutl -verify` needs no `-rawin` and applies no prehash; the 22-byte ML-DSA-87 SPKI prefix.

## 5. Dependencies and overlaps

- c8 (grammar, state, reason ids, order 1 to 7), c9 (order 8 to 16, vectors, `chio release verify`).
- Any change to c8 3.1, 3.3, 3.4 or c9 3.1, 3.2 is a change to this script; the agreement test is the guard.
- c10 runs the script in `release-publish.yml` and owns the real-artifact run; c10 and c12 delete the cosign verification path (3.6).
- No `.rs` file and no lock change.

## 6. Must not change

- The vector set and its `expect.txt` files (c9 owns them; a disagreement is fixed in the script or reported as a c9 defect, never by editing an expectation).
- `chio release verify` behaviour.

## 7. Tests

In `scripts/tests/verify-release-agreement.test.py`, one named test per property, each run on both tools:

- `rollback_is_refused_by_both_tools` (vector `refuse-rollback`)
- `equivocation_is_refused_by_both_tools`
- `unenrolled_builder_key_is_refused_by_both_tools`, `unenrolled_seal_key_is_refused_by_both_tools`, `seal_key_named_as_the_root_is_refused_by_both_tools`
- `seal_by_the_wrong_key_is_refused_by_both_tools` (vectors `refuse-seal-by-other-enrolled-seal-key`, `refuse-seal-by-root`, `refuse-seal-stripped`, `refuse-seal-over-builder-signature`)
- `manifest_field_flip_is_refused_by_both_tools` (every `refuse-field-flip-*` vector)
- `revoked_release_key_is_refused_by_both_tools` (builder and seal), `retired_key_rule_agrees`
- `directory_rollback_equivocation_and_stale_agree`
- `non_canonical_inputs_are_refused_by_both_tools` (whitespace, member order, duplicate member, trailing LF, comma in a string)
- `non_canonical_key_text_is_refused_by_both_tools` (a `pk1.` with non-zero trailing bits; this case is added to c9's vector set by this card's author through c9's example, as `refuse-directory-key-text-trailing-bits`, expected `directory_not_canonical`)
- `cross_tool_agreement_on_every_vector` (the full loop of 3.3)
- `random_single_byte_flips_get_the_same_verdict_from_both_tools` (the mutation pass)
- `state_files_are_byte_identical_after_each_vector`
- `refused_verification_writes_no_state_in_either_tool`
- `script_passes_no_pkeyopt_and_never_signs` (text check: no `-pkeyopt`, no `-sign`, no `deterministic` in the script)
- `script_runs_without_sha256sum_python_jq_or_chio` (the container of 3.4)
- `documented_command_verifies_the_accept_vector` (the marker in `RELEASE-VERIFICATION.md`)

Deleted: none in this card (3.6).

## 8. Acceptance evidence

```
sh scripts/ci/build-openssl-3.5.sh                            # prints OpenSSL 3.5.x
CHIO_BIN=target/release/chio OPENSSL=<prefix>/bin/openssl python3 scripts/tests/verify-release-agreement.test.py   # every test ok; prints the vector count and 500 mutations
shellcheck -s sh scripts/verify-release.sh                     # no output
dash scripts/verify-release.sh --root-key-id <test root> --directory <accept-basic>/chio-project-keys.json --manifest <accept-basic>/<stem>.release.json --state /dev/null --no-state-update   # release verified: ...
git grep -nE -- '-pkeyopt|pkeyutl -sign|deterministic' HEAD -- scripts/verify-release.sh   # prints nothing
git grep -n $'\u2014' -- scripts/verify-release.sh docs/install/RELEASE-VERIFICATION.md   # prints nothing
```

Real artifact (after c8 B1 and B2, at the first candidate): in the container of 3.4, `sh verify-release.sh` with the published pin, the candidate's five files and one archive prints `release verified`; the same archive with one byte changed prints `release verification refused: artifact_digest_mismatch`. The transcript is attached to the release review PR (c10 3.5). This closes the master plan section 10 line.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | The two schema ids are constants in the script; the wrapper prefix and the `KeyId` and digest prefixes are the Rust ones, checked by the agreement test. |
| 2 | Identity over bodies | The script identifies a release by `manifest_digest` and line and sequence; it never hashes or stores a signature. |
| 3 | Hedged signing | The script only verifies; vectors are compared by verdict. |
| 4 | Constant time, zeroize, `Debug` | No secret is handled. Shell string comparison of public digests is not constant time and need not be. |
| 5 | Fail closed | `set -eu`; every check refuses on failure; an unparsable state file refuses and is left alone; an old OpenSSL stops with exit 2, never with a weaker check. |
| 6 | Negative test per property | Section 7, every property, both tools. |
| 7 | Illegal states unrepresentable | Not available in shell. The substitute is the anchored full-file grammar before any extraction, and the agreement test against the typed Rust verifier. Flagged: this is correct only because the schemas are closed and the character rule excludes every JSON metacharacter from values; a schema change that admits a free-text string breaks the approach, and c8 and c9 say so. |
| 8 | No TOCTOU | Inputs are copied into the private temp directory first and every check reads the copies, so a file swapped during the run cannot change what was verified. |
| 9 | Replay, downgrade, confused deputy | Same high-water mark and state file as the Rust verifier; the directory and manifest schema ids are distinct constants, so neither signature can be presented as the other (vector `refuse-builder-sig-over-other-schema`). |

## 9. Unverified and blocked

**Blocked:**

- **B1, B2.** Owner decisions 7 and 6 (c8 B1, B2) block only the real-artifact acceptance in section 8.

**Not verified:**

- U1. The SLH-DSA-SHA2-256s SPKI prefix (c8 U2).
- U2. That `grep -E` on macOS and BusyBox accepts an anchored ERE of the manifest's length (tens of kilobytes for a release with many artifacts) and a single line of that length. If it does not, the fallback is to split on the character rule's excluded separators with `tr` and check a fixed record sequence, which the worker designs and the agreement test covers. Not a fallback in the verifier's semantics, only in how the same check is written.
- U3. That shell integer comparison handles values up to 2^53 - 1 on every target `/bin/sh` (true on 64-bit platforms; 32-bit is not supported and the doc says so).
- U4. That `mktemp -d` exists on every target (not POSIX, but present on Linux, macOS and BusyBox).
- U5. That `openssl pkey -pubin -inform DER` accepts the ML-DSA-87 and SLH-DSA SPKI in OpenSSL 3.5 (A0 row 18 loaded PEM made from the prefix; the DER input path was not run).
- U6. Current OpenSSL 3.5 patch release and its tarball digest.
- No em dash in this file.

**Added for security-properties row 43 (steward, 2026-12-12):** `verify_release_sh_runs_with_only_openssl_3_5_on_path` is the named form of the pinned-container acceptance in section 4. `PATH` holds only OpenSSL 3.5 and the base `/bin` and `/usr/bin`, and there is no `sha256sum`, per ruling C8-2.
