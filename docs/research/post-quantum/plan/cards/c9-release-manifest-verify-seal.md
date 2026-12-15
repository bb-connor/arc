# C9: the release manifest, `chio release verify`, and the release sealer

Master plan section 6, Phase C ("release signing"), and section 5.6 (manifest, builder ML-DSA signature, SLH-DSA seal by the delegated release-seal key, sequence-number rollback enforced by the verifier). Size L (about 1,600 lines of code and tests in `chio-release`, four CLI subcommands, the shared vector set). Owner WS6, one worker.

Evidence tags as in card c8: **[V]** read on arc `origin/main` at `2949907fc5`; **[P]** plan or card file; **[U]** not verified. Nothing was built.

**00:01 ET ruling.** Deliver section 3.1 schema, registry metadata, synthetic captures and role controls in the pre-W8 freeze. The branch below covers the remaining Phase C work only. Keep the production verifier, signing, ceremony and publication paused.

## 1. Goal

On this branch `chio-release` defines the release manifest `chio.release-manifest.v1`: an RFC 8785 body that lists every artifact of one release with its SHA-256, SHA-512 and size, names its release line and a sequence number, and names the builder key, the seal key and the directory version it was made under. A release is valid only with two signatures over the manifest's own 152-byte wrapper: an ML-DSA-87 signature by an enrolled `release-builder` key and an SLH-DSA-SHA2-256s seal by an enrolled `release-seal` key, both looked up in a project key directory (card c8) that verifies under the pinned cold root. `chio release verify` refuses a manifest whose sequence is below the newest it has accepted for that release line, persisting that high-water mark. `chio release seal` can seal only a manifest that has already passed every other check, refuses a sequence the sealer has already sealed past, and verifies its own seal before writing it. A vector set covers every accept and refuse case, and card c11's shell verifier must agree with this one on every vector.

## 2. Branch

`pq/c9-release-manifest`, from `main` after `pq/c8-project-key-directory` merges. Phase C. Merges to `main`.

## 3. Files and crates

### 3.0 Findings on main

F1 to F4 of card c8 section 3.0 are the findings this card fixes on the verifier side: F1 (no rollback protection; identity taken from the consumer's tag) by the sequence and high-water mark; F2 (signatures made before human acceptance) by the seal, which is the human step. Nothing on main signs a release manifest: `chio.release-manifest.v1` appears on main only as the placeholder digest string `"sha256:release-manifest"` in an adversarial case [V `crates/core/chio-adversarial-suite/cases/sigstore_bundle_payload_mismatch/sigstore-bundle-payload-mismatch-002.json:14`], which the cutover deletes [P `cutover-wave-items.md`].

### 3.1 The manifest body, `chio.release-manifest.v1`

Shipped as `<stem>.release.json`, where `<stem>` is `chio-<version>` for the `binaries` line and `chio-<line suffix>-<version>` otherwise. The shipped bytes are the RFC 8785 canonical body; signers and verifiers hash the shipped bytes and never re-canonicalise (ws6 section 9 item 4, settled and normative). Beside it: `<stem>.release.json.builder-sig` (raw 4,627-byte ML-DSA-87 signature) and `<stem>.release.json.seal` (raw 29,792-byte SLH-DSA signature). The directory and its root seal (c8) ship beside them as well.

Members, in canonical order; no other member:

| Member | Rule |
|---|---|
| `artifacts` | Array, at least one entry, strictly ascending by `name`, no duplicate `name`. |
| `builder_key_id` | 64 lowercase hex. The key that made `builder-sig`. |
| `key_directory_version` | Integer `>= 1`. The directory version the release workflow read. The verifier requires the supplied directory's `version >= key_directory_version` (else `directory_stale`) and evaluates key status at this version (c8 3.1). |
| `release_line` | `binaries`, `cpp`, or `npm:<slug>` / `pypi:<slug>` where `<slug>` is `fleet` or `[a-z0-9]+(-[a-z0-9]+)*`. Closed grammar. It names the sequence a release belongs to: one CLI, one SDK package, or one fleet. |
| `release_tag` | The exact git tag. At `2949907fc5`, `scripts/verify-release-identity.py:23-35` covers binaries, npm and pypi. C9 additionally defines the cpp form (`v<semver>`, `ts/[slug-]v<semver>`, `py/[slug-]v<semver>`, `cpp/v<semver>`). Must agree with `release_line` and `version`. |
| `seal_key_id` | 64 lowercase hex. The key that must have made `seal`. |
| `sequence` | Integer `1 <= sequence <= 2^53 - 1`. Strictly increasing per `release_line` over every manifest the project seals. |
| `source_repository` | `bb-connor/arc` in the first release; pattern `[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+`. Signed text; verifiers do not compare it with anything. |
| `source_sha` | 40 lowercase hex. |
| `version` | SemVer without the `v`, equal to the tag's version. |

Artifact entry members: `kind` (closed: `archive`, `homebrew-formula`, `sbom`, `sbom-report`, `native-report`, `oci-image-manifest`, `npm-tarball`, `wheel`, `sdist`, `cpp-archive`, `conan-archive`), `name` (the file name as attached to the GitHub release; for `oci-image-manifest`, `<registry>/<owner>/<image>` with no tag), `sha256` (64 hex; for `oci-image-manifest` the OCI manifest digest without `sha256:`), `sha512` (128 hex), `size` (integer `0 <= size <= 2^53 - 1`).

Apply the C8 ASCII character rule to all string values except the exact `release_line` field. Its full grammar is `(binaries|cpp|(npm|pypi):[a-z0-9]+(-[a-z0-9]+)*)`. Require a full byte match and exactly one ASCII colon for npm and pypi. Reject whitespace, NUL, Unicode substitutes and escapes. Do not widen other strings or directory fields. The state record must preserve the same line literally.

**Shared controls for C9 and C11.** Read [line cases](../tools/release-line-cases.json) and `spec/vectors/pq/release-line.json` as `[release_line, release_tag, version, expected_identity_match]`. Both files use the same four-field row format. Run the union through both consumers. Use the declared version to construct the exact expected tag. Binary and C++ prefixes are empty and `cpp/`. For npm and pypi use `ts/` and `py/`. Append `<slug>-` only for a single package, then `v<version>`. Reserve `fleet` for the no-slug tag, following `release-npm.yml:8-9` and `release-pypi.yml:8-9` at the pinned base. Refuse a package named fleet that would share that line.

Pre-W8 run `python3 -IBO docs/research/post-quantum/plan/tools/check-release-lines.py` from the repo root. On a tree with the reviewed spec vectors at `e33ed46e4b`, append `--spec spec/vectors/pq/release-line.json` to check the additional cases. The checker pins the two case counts and rejects duplicate triples within each file. This exercises the isolated grammar. In Phase C inject each triple into an otherwise valid canonical manifest and require both implementations to agree at step 8 before checking signatures. Mutate each other string member with a colon, including nested artifact fields, and reject. Test escaped and duplicate fields, unexpected keys, unsorted artifacts, trailing LF and noncanonical input separately. Keep all refusal paths free of state writes.

Why `builder_key_id` and `seal_key_id` are in the body: the two signatures are over the same wrapper, so without them nothing ties a release to one builder key and one seal key, and any enrolled key's signature would do. With them, the keys are part of what both signatures cover, and the verifier checks each signature only under the key the body names (identity over bodies, never over signatures).

Why the plain artifact digests are not domain-separated: they must equal what external tools compute (npm `integrity`, `Cargo.lock` checksums, OCI digests, `openssl dgst`). They are bound to Chio's meaning only by sitting inside the signed body.

`manifest_digest` = SHA-256(`"chio.release-manifest.digest.v1\0"` ‖ shipped bytes). Used by the state file (c8 3.3) and printed on success.

### 3.2 Verification order (normative; c11 follows it step for step)

Inputs: `--root-key-id`, `--directory <file>` (and `<file>.root-seal`), `--manifest <file>` (and `.builder-sig`, `.seal`), optional `--state`, zero or more artifact paths.

1 to 7. The directory steps of c8 3.4, on the supplied directory.
8. Manifest grammar and canonical bytes, else `manifest_not_canonical`; member set, types, ranges, line, tag and version agreement, artifact order, else `manifest_invalid`.
9. `key_directory_version <= directory.version`, else `directory_stale`.
10. `directory.release_builder(builder_key_id, key_directory_version)`, else `release_key_unenrolled`, `release_key_retired` or `release_key_revoked`.
11. `directory.release_seal(seal_key_id, key_directory_version)`, same reasons.
12. `ensure_schema_role("chio.release-manifest.v1", AuthorityRole::ReleaseBuilder)` (w1b), then ML-DSA-87 verification of `builder-sig` over `wrapper("chio.release-manifest.v1", bytes)` under the step-10 key, else `builder_signature_invalid`.
13. `verify_seal` of `seal` over the same wrapper under the step-11 key, else `seal_invalid`.
14. State, per `(root_key_id, release_line)`: `sequence` below the stored one is `release_rollback`; equal with a different `manifest_digest` is `release_equivocation`; equal and same digest is accepted without a write; higher is accepted and staged.
15. Each artifact path: its base name must be listed, else `artifact_unlisted`; size, SHA-256 and SHA-512 must match, else `artifact_digest_mismatch`. A listed artifact not given on the command line is not an error (a user verifies the archive they downloaded).
16. Commit the staged directory and release state in one write (c8 3.3). Print `release verified: <release_tag> line <release_line> sequence <n> manifest <digest>`; exit 0.

Every refusal prints `release verification refused: <reason> <detail>` on stderr and exits 1; usage errors exit 2. Reason ids this card adds to c8's closed list: `manifest_not_canonical`, `manifest_invalid`, `directory_stale`, `release_key_unenrolled`, `release_key_retired`, `release_key_revoked`, `builder_signature_invalid`, `seal_invalid`, `release_rollback`, `release_equivocation`, `artifact_unlisted`, `artifact_digest_mismatch`.

A seal by the wrong key has no reason of its own: the seal is checked only under the key the body names, so a seal by any other key (another enrolled seal key, a retired one, the cold root, a builder key's bytes) fails as `seal_invalid`, and a body that names a key not enrolled for sealing fails at step 11.

### 3.3 `crates/tooling/chio-release/src`

| Path | Content |
|---|---|
| `manifest.rs` (new) | Types and verification below. |
| `seal.rs` (new) | `ManifestReadyToSeal`, the sealer, the sealer state. |
| `reason.rs` | Add the reason ids of 3.2. |
| `lib.rs` | Re-exports. |
| `examples/write_release_vectors.rs` (new) | Writes `vectors/` (3.5) with fixed test keys: ML-DSA through the KAT signer of `chio-test-support`, SLH-DSA through `slh-dsa`'s signing entry point. Test-only keys; never enrolled anywhere. |
| `vectors/` (new) | Generated by the build lane. |

```rust
pub const MANIFEST_SCHEMA_ID: &str = "chio.release-manifest.v1";

#[derive(Clone, PartialEq, Eq)]
pub struct ReleaseLine(/* validated */ String);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sequence(u64);                                  // 1..=2^53-1, from the parser only

pub struct UnverifiedManifest { /* shipped bytes, parsed body */ }
impl UnverifiedManifest {
    pub fn from_shipped_bytes(bytes: Vec<u8>) -> Result<Self, ReleaseError>;
    /// Steps 8 to 12 and 14 (not 13): what the sealer needs before it signs.
    pub fn check_for_sealing(self, dir: &VerifiedDirectory, builder_sig: &Signature,
                             verifier_state: &ReleaseState) -> Result<ManifestReadyToSeal, ReleaseError>;
    /// Steps 8 to 14.
    pub fn verify(self, dir: &VerifiedDirectory, builder_sig: &Signature, seal: &SealSignature,
                  state: &ReleaseState) -> Result<VerifiedRelease, ReleaseError>;
    /// Steps 8 to 10 only, for the release workflow before it asks KMS to sign (card c10).
    pub fn signing_input(self, dir: &VerifiedDirectory) -> Result<BuilderSigningInput, ReleaseError>;
}

/// Private fields, no `Clone`, no `Deserialize`, no public constructor.
pub struct VerifiedRelease { /* manifest, digest, staged state */ }
impl VerifiedRelease {
    pub fn check_artifact(&self, path: &Path) -> Result<(), ReleaseError>;   // step 15
    pub fn commit_state(self) -> Result<VerifiedReleaseSummary, ReleaseError>;  // step 16
}

/// Only these two types expose the 152-byte wrapper.
pub struct BuilderSigningInput { /* private */ }
impl BuilderSigningInput { pub fn wrapper(&self) -> &SigningWrapper; }
pub struct ManifestReadyToSeal { /* private; no Clone */ }
```

The builder signature is verified with the std ML-DSA verifier of `chio-core-types` (aws-lc, master plan section 3). The verifier never calls `Signer`.

### 3.4 The sealer, `chio release seal`

Sealer rule (master plan 5.1): the sealer takes its subject from a human and never seals a signed message received over the network unread; every seal is verified before release.

```
chio release seal --root-key-id <hex> --directory <file> --manifest <file>
                  --seal-key-pem <file> --sealer-state <file> --openssl <path>
```

1. Run steps 1 to 12 and 14 against the verifier state at `--state` (default path) through `check_for_sealing`. Any refusal stops here; OpenSSL is never started.
2. The sealer's own state, `--sealer-state` (required, no default): same line grammar as c8 3.3 with record kind `sealed`. `sequence <=` the stored value for the line is `release_rollback` for the sealer: it never seals the same line twice at one sequence or goes backwards, even for the same bytes.
3. The step-11 seal key must equal the public key of `--seal-key-pem` (read with `openssl pkey -pubout`, raw bytes, `KeyId` compared), else `seal_invalid` before signing.
4. Print the summary (release tag, line, sequence, source SHA, artifact count and the first artifact names, `manifest_digest`) and require the operator to type the release tag and the first 16 hex of `manifest_digest`. Refuse when stdin is not a terminal.
5. Sign through c8's `OpenSslSealCommand` (fixed argv, no `-pkeyopt`, hedged).
6. `verify_seal` under the step-11 key. On failure write nothing.
7. Write `<manifest>.seal` (create-new; an existing file is refused), then commit the sealer state.

`seal(ready: ManifestReadyToSeal, ..)` takes the verified type by value; no function takes raw manifest bytes and signs them.

### 3.5 The vector set (`crates/tooling/chio-release/vectors/`)

One folder per case. Each holds the inputs (directory, root seal, manifest, builder signature, seal, optional state file, optional artifact files) and `expect.txt`, one line: `accept` or `refuse <reason>`. `index.txt` lists the folders and the pinned root id of the test root. Every case except `accept-*` differs from `accept-basic` in exactly one input.

| Case | Expect |
|---|---|
| `accept-basic` | accept |
| `accept-with-artifact` (one archive given) | accept |
| `accept-same-sequence-same-bytes` (state already holds it) | accept |
| `accept-retired-key-before-retirement` | accept |
| `refuse-unpinned` | `project_root_unpinned` |
| `refuse-state-malformed` | `state_invalid` |
| `refuse-directory-not-canonical` (one space added) | `directory_not_canonical` |
| `refuse-directory-duplicate-member` | `directory_not_canonical` |
| `refuse-directory-other-root` | `directory_root_mismatch` |
| `refuse-directory-seal-flip` | `directory_seal_invalid` |
| `refuse-directory-field-flip` (status `revoked` changed to `active` after sealing) | `directory_seal_invalid` |
| `refuse-directory-seal-scope-superset` | `directory_invalid` |
| `refuse-directory-rollback` | `directory_rollback` |
| `refuse-directory-equivocation` | `directory_equivocation` |
| `refuse-manifest-not-canonical` (member order swapped) | `manifest_not_canonical` |
| `refuse-manifest-duplicate-member` (`sequence` twice) | `manifest_not_canonical` |
| `refuse-manifest-trailing-newline` | `manifest_not_canonical` |
| `refuse-manifest-string-with-comma` | `manifest_not_canonical` |
| `refuse-manifest-tag-line-mismatch` | `manifest_invalid` |
| `refuse-manifest-unsorted-artifacts` | `manifest_invalid` |
| `refuse-directory-stale` | `directory_stale` |
| `refuse-builder-unenrolled` | `release_key_unenrolled` |
| `refuse-seal-key-unenrolled` | `release_key_unenrolled` |
| `refuse-seal-key-is-root` (body names the root's id) | `release_key_unenrolled` |
| `refuse-builder-revoked` | `release_key_revoked` |
| `refuse-seal-key-revoked` | `release_key_revoked` |
| `refuse-builder-retired` | `release_key_retired` |
| `refuse-field-flip-sequence`, `-artifact-sha256`, `-artifact-sha512`, `-artifact-size`, `-release-line`, `-source-sha`, `-seal-key-id` (each flipped after both signatures) | `builder_signature_invalid` |
| `refuse-builder-sig-under-other-enrolled-builder` | `builder_signature_invalid` |
| `refuse-builder-sig-over-other-schema` (same body, wrapper of `chio.project-key-directory.v1`) | `builder_signature_invalid` |
| `refuse-seal-by-other-enrolled-seal-key` | `seal_invalid` |
| `refuse-seal-by-root` | `seal_invalid` |
| `refuse-seal-stripped` (zero-length seal file) | `seal_invalid` |
| `refuse-seal-over-builder-signature` (the seal signs the builder signature bytes, not the wrapper) | `seal_invalid` |
| `refuse-rollback` | `release_rollback` |
| `refuse-equivocation` | `release_equivocation` |
| `refuse-artifact-unlisted` | `artifact_unlisted` |
| `refuse-artifact-digest` | `artifact_digest_mismatch` |

The vectors are written once by the example; any regeneration is a reviewed change, and the seal and builder signatures in them are hedged, so a regeneration changes their bytes but not one `expect.txt`.

### 3.6 CLI (`crates/products/chio-cli`, on c8's `Release` variant)

| Command | Behaviour |
|---|---|
| `chio release verify --root-key-id <hex> --directory <file> --manifest <file> [--state <file>] [--no-state-update] [ARTIFACT...]` | 3.2. |
| `chio release seal ...` | 3.4. |
| `chio release manifest signing-input --root-key-id <hex> --directory <file> --manifest <file> --out <file>` | Steps 1 to 10 (no state), then writes the 152 wrapper bytes with create-new. Used by the release workflow before it calls KMS (card c10). |
| `chio release manifest check-builder --root-key-id <hex> --directory <file> --manifest <file>` | Steps 1 to 12 (no seal, no state). Used by the workflow after KMS returns. Prints `builder signature verified` and nothing that could be read as a release verdict. |

`chio attest supply-chain verify` is deleted at wave 6 with "`chio release verify` against the sealed release manifest" as its replacement [P `cutover-wave-items.md` Sigstore item (d)]. This card is that replacement.

No downgrade flag: a manifest below the high-water mark is refused and there is no override. A deliberate downgrade is a separate `--state` file, which the docs (c11) describe as giving up rollback protection for that run. This is owner question Q-C9-1 in section 9.

## 4. Plan corrections that apply

- Master plan section 3 and w1b: the seal signs the subject's own 152-byte wrapper; there is no separate seal body. ws6 2.5 step 4 ("check that the seal body names the SHA-512 of that wrapper and the builder's `KeyId`") is superseded; the same binding comes from `builder_key_id` and `seal_key_id` being inside the manifest (3.1).
- Master plan section 12, ws6 row: release keys are in the flat project key directory (c8), not WS2's.
- ws6 section 9 item 2 (settled): a seal by this key over any other subject schema is rejected, and a release seal by any key not enrolled for that purpose is rejected. Implemented by c8's closed scope and step 11.
- ws6 2.5 "`chio release verify` ... enforces directory-root monotonicity": c8 3.3.
- Lead decision D3: OpenSSL's hedged default; never `deterministic:1` (c8 3.6).
- Master plan 5.6: "Rollback protection is the manifest's sequence number, enforced by the verifier." **C9-1 (correction proposed by this card).** The sequence is per release line, not one global counter, because SDK packages are tagged and released independently (`ts/<slug>-v...`, `py/<slug>-v...` [V `verify-release-identity.py:23-35`]); with one global counter a user who verified a newer package of one name would be refused an older, still-current package of another. Needs the steward's acceptance.

## 5. Dependencies and overlaps

- c8 merged (crate, `VerifiedDirectory`, state file, `OpenSslSealCommand`, reason ids).
- w1b on main: `ensure_schema_role`, `AuthorityRole::ReleaseBuilder`, `chio.release-manifest.v1` registered with role `release_builder` [P registry dump line 360]. If the body freeze delivered a generated schema file for this id, the worker checks 3.1 against it and stops on any difference.
- c11 implements 3.2 in shell and runs this vector set; c10 calls `manifest signing-input` and `manifest check-builder`; c10 and c12 produce the manifests.
- Shared files with c8: `src/lib.rs`, `src/reason.rs`, the CLI release module.
- Lockfile rule: new `.rs` files, re-pin.

## 6. Must not change

- c8's grammar, state file and order of steps 1 to 7.
- The role table; no new role.
- The release workflows (c10, c12) and `verify-release.sh` (c11).

## 7. Tests

`crates/tooling/chio-release/tests/manifest.rs`:

- `valid_release_verifies`
- `rollback_below_the_high_water_mark_is_refused` (`release_rollback`)
- `same_sequence_with_different_bytes_is_refused_as_equivocation`
- `same_release_reverifies_without_a_state_write`
- `high_water_mark_is_per_release_line` (a lower sequence on another line is accepted)
- `high_water_mark_is_written_only_after_every_artifact_check_passes`
- `builder_key_not_in_the_directory_is_refused` (`release_key_unenrolled`)
- `seal_key_not_in_the_directory_is_refused`
- `body_naming_the_root_as_seal_key_is_refused`
- `seal_by_another_enrolled_seal_key_is_refused` (`seal_invalid`)
- `seal_by_the_cold_root_is_refused`
- `stripped_seal_is_refused`
- `seal_over_the_builder_signature_instead_of_the_wrapper_is_refused`
- `revoked_builder_key_is_refused_at_every_directory_version`
- `revoked_seal_key_is_refused_at_every_directory_version`
- `retired_key_is_refused_at_or_after_its_retirement_version`
- `manifest_field_flip_is_refused` (proptest: flip one byte of the shipped body anywhere; every result is refused, as `manifest_not_canonical`, `manifest_invalid` or `builder_signature_invalid`, never accepted)
- `builder_signature_under_another_enrolled_builder_key_is_refused`
- `builder_signature_over_another_schema_wrapper_is_refused`
- `manifest_naming_a_newer_directory_than_supplied_is_refused` (`directory_stale`)
- `non_canonical_manifest_bytes_are_refused` (whitespace, member order, duplicate member, trailing LF, integer above 2^53 - 1, float token)
- `tag_line_and_version_must_agree`
- `artifact_not_listed_is_refused`, `artifact_digest_or_size_mismatch_is_refused`
- `release_builder_role_is_checked_before_the_signature` (a directory entry cannot make a non-`ReleaseBuilder` schema verify: `ensure_schema_role` is called with the constant id)

`tests/seal.rs` (test `SealBackend`):

- `seal_over_an_unverified_manifest_is_impossible`: for each refusal class of steps 1 to 12 and 14, the backend is never called and no `.seal` file exists
- `ready_to_seal_cannot_be_constructed_outside_check_for_sealing` (compile-fail doctest)
- `sealer_refuses_a_sequence_not_above_its_own_high_water_mark` (including equal sequence with identical bytes)
- `sealer_refuses_a_seal_key_pem_other_than_the_body_names`
- `sealer_verifies_its_seal_before_writing` (backend returns a seal under another key: refused, no file, sealer state unchanged)
- `sealer_refuses_without_a_terminal_and_on_a_wrong_typed_confirmation`
- `sealer_never_overwrites_an_existing_seal_file`
- `deterministic_signing_flag_cannot_be_passed` (asserts `OpenSslSealCommand` argv and that the command's public API has no way to add an argument; c8's argv test covers the same type, this one covers the manifest path)

`tests/vectors.rs`:

- `every_vector_gives_its_expected_verdict` (runs 3.2 on each folder of 3.5 and compares with `expect.txt`)
- `vector_set_covers_every_reason_id` (every `ReasonId` except `input_missing` appears in some `expect.txt`)
- `every_refuse_vector_differs_from_accept_basic_in_exactly_one_input`

CLI snapshots: `chio release --help` lists `directory`, `manifest`, `seal`, `verify`; `chio release verify` without `--root-key-id` exits 1 with `project_root_unpinned` (not a clap usage error, so scripts see the reason id).

No test is deleted.

## 8. Acceptance evidence

```
cargo run -p chio-release --example write_release_vectors -- --out crates/tooling/chio-release/vectors   # build lane only, once
cargo test -p chio-release
cargo test -p chio-cli --test '*' release_
cargo clippy -p chio-release --all-targets -- -D warnings
cargo xtask regen-signed --check   # vector completeness sees the two release ids covered [U: how the completeness check counts a seal-only id]
python3 scripts/check-security-ci-contract.py   # after the re-pin
git grep -n $'\u2014' -- crates/tooling/chio-release   # prints nothing
```

`cargo test` prints 0 failed and 0 ignored. `tests/vectors.rs` prints one line per vector.

## Review bar

| # | Point | Where met |
|---|---|---|
| 1 | Domain separation | Builder signature and seal both over the wrapper of `chio.release-manifest.v1` (registered by w1b, role `ReleaseBuilder`); `ensure_schema_role` before verification; directory under its own id (c8). `manifest_digest` has a versioned prefix. Tests `builder_signature_over_another_schema_wrapper_is_refused`, vector `refuse-builder-sig-over-other-schema`. Artifact digests are deliberately plain (3.1). |
| 2 | Identity over bodies | Release identity is `manifest_digest` over the body; state keys are line and sequence; signatures are never hashed, compared or stored as keys. Key ids in the body bind the signers. |
| 3 | Hedged signing | KMS (c10) and OpenSSL sign hedged; vectors are compared by verdict, never by signature bytes; `expect.txt` survives regeneration. |
| 4 | Constant time, zeroize, `Debug` | No secret in Rust; the seal key stays in a PEM read only by OpenSSL; the builder key stays in KMS. Comparisons are of public values. Not applicable beyond that. |
| 5 | Fail closed | Closed reason list; every error refuses; no override flag; state never written on refusal. |
| 6 | Negative test per property | Rollback, unenrolled key, wrong-key seal, field flip, revoked key, deterministic flag, seal over an unverified manifest, and cross-tool agreement (c11 on 3.5): each named in section 7. |
| 7 | Illegal states unrepresentable | `VerifiedRelease`, `ManifestReadyToSeal`, `BuilderSigningInput` private, no `Clone` or `Deserialize`; `Sequence`, `ReleaseLine` from the parser only; builder and seal keys separate types. Runtime check, flagged: tag, line and version agreement is a parse-time rule, not a type, because the wire grammar must stay flat for c11. |
| 8 | No TOCTOU | The verified value holds the bytes it verified; artifact checks and the state commit go through it; the sealer signs the wrapper held by the verified value, not a re-read file. |
| 9 | Replay, downgrade, confused deputy | Replay of an old release: per-line high-water mark; equivocation refused. Downgrade of the directory: c8. Confused deputy: a seal key is scoped to one schema id; a builder key is `ReleaseBuilder` only and is never a `Manifest` key (w1b test `release_builder_refuses_tool_manifests_and_manifest_refuses_release_manifests`); manifests from one line cannot satisfy another line's sequence. |

## 9. Unverified and blocked

**Blocked (owner decisions):**

- **B1. Owner decision 7** (cold root and release-seal key custody; c8 B1). Blocks the first real seal. This card's code and vectors do not need it.
- **B2. Owner decision 6** (KMS account). Blocks the first real builder signature (c10).
- **Q-C9-1. Downgrade policy.** Is a deliberate install of an older release supported? Options: (a) no override; a fresh `--state` file is the only way, documented as giving up protection for that run (this card's default); (b) an explicit `--accept-older <manifest_digest>` that accepts exactly one named older manifest and never lowers the mark. The owner picks; (b) would be a later card.
- **Q-C9-2. Initial sequence values** per release line for `0.2.0-alpha.1` (author's recommendation: 1 for every line, since no earlier manifest exists).
- **C9-1** (per-line sequence) needs the steward's acceptance.

**Not verified:**

- U1. That the KAT ML-DSA signer in `chio-test-support` is reachable from a tooling crate's example after the cutover.
- U2. How `cargo xtask regen-signed --check`'s completeness rule counts an id that only an SLH-DSA key signs (`chio.project-key-directory.v1`).
- U3. Whether `slh-dsa = "=0.2.0"` exposes a hedged signing entry point usable from a dev-dependency (w1b's tests assume it does).
- U4. That a 29,792-byte SLH-DSA verification fits the default test thread stack in this crate's tests (they use `on_big_stack` as w1b does).
- U5. No expiry: a mirror frozen at the newest release a user has seen is not detected (c8 U5).
- No em dash in this file.

## Steward rulings on the paused draft (2026-12-12)

- **C9-1: accepted.** One sequence and high-water mark per release line, and a second manifest with the same sequence on that line is refused. The test `older_line_cannot_move_a_newer_lines_high_water_mark` pins that lines are independent.
- The production portion stays paused until Phase C. Apply the pre-W8 exception above.
- **Added for security-properties row 40 (steward, 2026-12-12):** `manifest_without_a_builder_signature_or_without_a_seal_is_refused`, where either signature absent gives a refusal with its own reason id.
