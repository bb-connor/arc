# A8f: federated agent ids are derived from a dedicated secret with HKDF, never from a signing seed

Master plan: section 6 item A8 (misuse fixes that do not wait for the cutover). Found by the A8c author, ruled to WS4 by the plan steward. Size S. Owner WS4.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5c777906839d5e9eb70dc89437fa073` on 2026-12-11; **[D]** library docs, not compiled; **[U]** not verified (section 9).

## 1. Goal

`derive_federated_agent_keypair` (`crates/protocol/chio-mcp-remote/src/remote_mcp/session_identity.rs:680-696` [V]) loads the file named by `--identity-federation-seed-file` as an Ed25519 signing keypair (`load_or_create_authority_keypair`) and computes `SHA-256(label || 0 || signing seed || 0 || principal)`. Two faults:

1. The input is a signing key's seed. The file has the same format as every authority seed file, so an operator can point the flag at a real signing seed and nothing refuses it.
2. A bare hash of `secret || data` is not a key derivation function.

After this card the file holds a typed, dedicated 32-byte derivation secret, a signing seed file is refused, and the derivation is HKDF-SHA256.

Only the public half of the derived keypair is ever used, as a stable agent id (`session_resume.rs:445`, `:776-778` [V]). That does not change here; what the id is after the cutover is cutover work.

## 2. Branch

`pq/a8f`, from arc `main`. Solo merge, green PR. No ordering against a8b (different files). If A8c is open, A8c merges first (same crate, different files).

## 3. Files and crates

### crates/protocol/chio-mcp-remote

| Path | Change |
|---|---|
| `Cargo.toml` | Add `hkdf = "0.12"`. `hkdf` 0.12.4 is already in the lock [V]; no new vet exemption. |
| `src/remote_mcp/session_core.rs` | Next to `IDENTITY_FEDERATION_DERIVATION_LABEL` (line 128 [V], still used by `derive_enterprise_subject_key`, which takes no secret and does not change) add `const IDENTITY_FEDERATION_SECRET_PREFIX: &str = "chio-federation-secret-v1:";` and `const IDENTITY_FEDERATION_HKDF_SALT: &[u8] = b"chio.identity_federation.hkdf.v1";`. |
| `src/remote_mcp/session_identity.rs` | Replace lines 680 to 696 as below. |
| `src/remote_mcp/tests.rs` | Tests in section 7. The two existing tests (lines 982 and about 1670 [V]) keep their names and pass unchanged, because a missing file is still created. |

New code in `session_identity.rs`:

```rust
/// The dedicated secret that stable federated agent ids are derived from.
/// It is not a signing key and is never used as one.
struct FederationSecret(zeroize::Zeroizing<[u8; 32]>);

/// Load the secret, creating the file when it does not exist.
fn load_or_create_federation_secret(path: &FsPath) -> Result<FederationSecret, CliError>;

fn derive_federated_agent_keypair(
    seed_path: &FsPath,
    federated_principal: &str,
) -> Result<Keypair, CliError>; // signature unchanged
```

- File format: one line, `chio-federation-secret-v1:` followed by 64 lowercase hex characters, then a newline.
- Load: `chio_control_plane::read_private_signing_custody(path, 256)` (public, bounded, zeroizing, refuses symlinks and wrong file modes; `crates/platform/chio-control-plane/src/signing_custody.rs:29` [V]). Trim, require the prefix, decode exactly 32 bytes. A file without the prefix is refused with `CliError::cli_other_error("identity federation secret file is not a chio-federation-secret-v1 file; a signing seed must not be used here")`. This is what stops a signing seed: every authority seed file is bare hex [V `chio-control-plane/src/lib.rs:525-527`].
- Create (only when `std::fs::symlink_metadata(path)` is `NotFound`): draw 32 bytes with `chio_kernel::rng::OsEntropyRng.fill_bytes` (never `Keypair::generate`), and write with `std::fs::OpenOptions::new().write(true).create_new(true)` plus `std::os::unix::fs::OpenOptionsExt::mode(0o600)` on unix. `create_new` makes a concurrent second creator fail; on `AlreadyExists` load the file instead. Any other error is returned. Zeroize the hex string after writing.
- Derive: `hkdf::Hkdf::<sha2::Sha256>::new(Some(IDENTITY_FEDERATION_HKDF_SALT), &secret.0)`, then `expand(federated_principal.as_bytes(), &mut okm)` with `okm: Zeroizing<[u8; 32]>` [D]; `Keypair::from_seed(&okm)`. An `expand` error cannot occur for 32 bytes; map it to `CliError::cli_other_error` all the same, no `unwrap`.
- Delete the `load_or_create_authority_keypair` call in this function and the `Sha256` hasher block. Do not remove the import if other code in the include still uses it.

### Other files

| Path | Change |
|---|---|
| `crates/products/chio-cli/src/cli/types/runtime.rs` | Line 848 to 850 [V], doc comment of `identity_federation_seed_file`: "Dedicated secret file used to derive stable Chio subjects from authenticated OAuth bearer principals. Created if missing. Must not be a signing seed file." The flag name does not change. |
| `docs/reference/IDENTITY_FEDERATION_GUIDE.md` | Where it describes the seed file (5 mentions [V]): the new format, that a signing seed is refused, and that agent ids derived before this change are not reproduced (delete the old file; a new one is created). |

## 4. Plan corrections that apply

- Plan steward ruling for this finding: "the derived value comes from its own stored secret or from HKDF over a dedicated secret, never from a signing seed."
- House rules: no backward compatibility. The old file format is refused, not converted, and old derived ids are not reproduced.
- Section 6: before the cutover. The derived value is still fed to `Keypair::from_seed`; this card does not change key types.

## 5. Dependencies and overlaps

| File | Other card | Owner |
|---|---|---|
| `src/remote_mcp/session_core.rs` | a8b (struct and enum edits near lines 826 to 913) | Different lines. Either order. |
| `src/remote_mcp/tests.rs` | a8b (one helper at line 450) | Different functions. |
| `src/remote_mcp/session_identity.rs` | none | a8f. |
| `crates/protocol/chio-mcp-remote/Cargo.toml` | a7c (dev-dependencies), A1 | a8f owns the `hkdf` line. |
| `crates/products/chio-cli/src/cli/types/runtime.rs` | A1 and cutover cards may edit other arguments | One doc comment here. |

## 6. Must not change

- `derive_enterprise_subject_key` (`session_identity.rs:473-482` [V]): it hashes public values only.
- The callers in `session_resume.rs` (lines 438 to 447 and 768 to 780 [V]) and their fallbacks.
- The flag name `--identity-federation-seed-file` and the config field `identity_federation_seed_path`.
- `load_or_create_authority_keypair` and authority seed files.

## 7. Tests

In `crates/protocol/chio-mcp-remote/src/remote_mcp/tests.rs`:

| Test | Asserts |
|---|---|
| `federation_secret_file_is_typed_and_private` | After the first derive, the file starts with `chio-federation-secret-v1:`, is 64 hex characters after it, and on unix has mode `0o600`. |
| `federation_derivation_refuses_a_signing_seed_file` | A file written by `load_or_create_authority_keypair` at the path: derive returns `Err` whose text contains "signing seed must not be used". |
| `federation_derivation_refuses_a_short_or_non_hex_secret` | Prefix plus 62 hex characters, and prefix plus 64 non-hex characters: `Err(CliError::..)`, matched by variant. |
| `federation_derivation_matches_hkdf_sha256` | With a fixed secret file (32 bytes of `0x0b`) and principal `oidc:https://issuer.example#sub:user-123`, the derived public key equals `Keypair::from_seed(&okm).public_key()` where the test computes `okm` itself with `hmac` (already a dependency [V]): `PRK = HMAC-SHA256(salt, secret)`, `OKM = HMAC-SHA256(PRK, principal || 0x01)`. This pins the construction to RFC 5869 without a second use of the `hkdf` crate. |
| `federation_derivation_differs_from_the_old_hash` | The derived seed is not `SHA-256(label || 0 || secret || 0 || principal)`. |

Existing, unchanged: `expected_resume_agent_id_is_revalidated_from_identity_federation_seed` and the stable-derivation test near line 1670.

## 8. Acceptance evidence

Run from the arc repo root on the build host.

1. `cargo check -p chio-mcp-remote -p chio-cli --all-targets` must end with `Finished`.
2. `cargo test -p chio-mcp-remote --lib federation_` and `cargo test -p chio-mcp-remote --lib identity_federation` must each end with `test result: ok`, `0 failed`.
3. `cargo test -p chio-cli --test mcp_serve_http identity_federation` must end with `test result: ok`, `0 failed` (the filter may match zero tests; then run the whole target).
4. ```
   git grep -nE 'load_or_create_authority_keypair|seed_bytes\(\)' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/session_identity.rs
   ```
   Must print nothing.
5. `git grep -n 'Hkdf::<' HEAD -- crates/protocol/chio-mcp-remote/src/remote_mcp/session_identity.rs` must print one line.
6. `python3 scripts/check-negative-assertions.py` and `python3 scripts/check-cargo-vet-exemptions.py` (with the arguments CI passes) must exit 0.

## 9. Unverified

- **[D]** `hkdf` 0.12 API names (`Hkdf::<Sha256>::new(Some(salt), ikm)`, `expand(info, &mut okm)`), and that it builds against the workspace's `sha2` 0.10 [V root `Cargo.toml:440`].
- **[U]** `read_private_signing_custody` refuses a file with group or other permission bits; its metadata check was not read past line 60. The test for mode `0o600` covers the file this card creates.
- **[U]** `crates/products/chio-cli/tests/mcp_serve_http.rs` passes the flag in three spawn helpers (lines 568, 856, 919 [V]). They are assumed to pass a path that does not exist yet. If a test writes an old-format seed there first, it must write nothing and let the edge create the file.
- **[U]** The file's mode on non-unix targets is whatever `create_new` gives; the existing authority seed writer has the same limit.
- **[U]** `docs/release/OPERATIONS_RUNBOOK.md` and `docs/standards/CHIO_BOUNDED_OPERATIONAL_PROFILE.md` each mention the flag once [V]; reword only if they describe the file as a signing seed.
- **Note for the plan steward.** The same weakness of form (a secret file created with `Keypair::generate` and read as a keypair) may exist for other non-signing secrets; only this site was reported and checked.
