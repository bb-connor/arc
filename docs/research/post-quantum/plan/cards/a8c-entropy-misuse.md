# A8c: stop using `Keypair::generate()` as a random-number source

Master plan section 6, item A8 (entropy-misuse fixes). Size M. Owner WS2.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-11; **[U]** not verified (collected in section 9).

## 1. Goal

On this branch no code draws random bytes by generating a signing key and reading its seed or its public key. Every identifier, nonce, token, temporary-file suffix and symmetric key that was made that way is drawn from the operating-system CSPRNG through a real RNG call, and a failed draw is an error the caller returns. Output shapes do not change (32 random bytes, encoded as before), so nothing stored or sent changes format.

Why now: with ML-DSA-87 a public key is 2,592 bytes, so `Keypair::generate().public_key().to_hex()` becomes a 5,184-character string and a key generation per session id. Fixing the sites on main, before the cutover, keeps them out of wave work.

## 2. Branch

`pq/a8c`, from arc `main`. Independent of A1 and of ML-DSA. Merges as a green PR.

## 3. Files and crates

### The RNG call to use

- `chio_core_types::rng::Rng` is the entropy trait (`crates/core/chio-core-types/src/rng.rs:10` [V]); `fill_bytes(&self, &mut [u8]) -> Result<(), RngError>`.
- `chio_kernel::rng::OsEntropyRng` is the std implementation over the OS CSPRNG (`crates/kernel/chio-kernel/src/rng.rs:9` [V], module is public at `lib.rs:142` [V], already used this way at `crates/platform/chio-store-sqlite/src/receipt_store/bootstrap/open.rs:630` [V]).
- In a crate that depends on `chio-kernel` (control-plane, cli, a2a-edge, mcp-remote, conformance: all [V] in their `Cargo.toml`), draw with:
  ```rust
  let mut bytes = [0u8; 32];
  chio_kernel::rng::OsEntropyRng.fill_bytes(&mut bytes).map_err(/* the function's own error */)?;
  ```
- `chio-tee` does not depend on `chio-kernel` [V]. It draws with `rand_core::OsRng.try_fill_bytes(&mut bytes)` and gains `rand_core = { workspace = true }` (workspace entry at root `Cargo.toml:424`, with the `getrandom` feature [V]).
- Add at most one private helper per crate (for example `fn random_32() -> Result<[u8; 32], E>`), next to its first use. Do not add a shared crate, a new public API, or a second RNG trait.
- Never zero-fill, never fall back to a clock, a counter or a keypair on failure. Map `RngError` into the enclosing function's existing error type; every enclosing function below already returns `Result` or an HTTP `Response` [V].
- Keep each value's shape. Where the old value was `public_key().to_hex()` or `seed_hex()`, the new value is 32 random bytes as 64 lowercase hex characters. Where it was `seed_bytes()` under base64url, it is 32 random bytes under the same encoder. Use the `hex` crate where the crate already has it (control-plane, cli, conformance [V]); otherwise format the bytes with `{:02x}`.

### crates/trust/chio-tee

| Path | Change |
|---|---|
| `Cargo.toml` | Add `rand_core = { workspace = true }` under `[dependencies]`. **This manifest holds pq-feature text; A1 owns it if A1 edits it.** |
| `src/capture.rs` | `new_event_id(unix_millis: u64) -> Result<String, CaptureError>` (line 70 [V]): draw the 10 entropy bytes directly; delete `decode_seed_low_bytes` (line 82 [V]) and its helper `hex_val` if nothing else uses it. Add a `CaptureError::Entropy` variant with a fixed message. Rewrite the doc comment at lines 62 to 68, which defends the keypair trick. Update the four test calls (lines 293, 321, 333, 334 [V]). |
| `src/runner.rs` | Line 362 [V], inside `capture(..) -> Result<CaptureOutcome, RunnerError>`: `event_id: new_event_id(unix_millis)?`. |

### crates/platform/chio-control-plane

| Path | Change |
|---|---|
| `src/signed_input.rs` | Line 433 [V], `replace_file`: the temporary-file suffix is 32 random bytes in hex. |
| `src/trust_control/config_and_public.rs` | Line 1205 [V], the OID4VP request builder: `entropy` is 32 random bytes in hex. The two `generate_oid4vp_token` calls that consume it are unchanged. |
| `src/trust_control/passport_handlers.rs` | Lines 659 to 660 [V], `handle_create_passport_challenge`: `challenge_id` and `nonce` are two separate 32-byte draws in hex. On a failed draw return `plain_http_error` with status 503 and a fixed message; do not create the challenge. |

### crates/products/chio-cli

| Path | Change |
|---|---|
| `src/passport/verifier.rs` | Lines 285 to 286 [V], `cmd_passport_challenge_create`: same two draws; map failure to `CliError`. |
| `src/cli/dispatch/finding/operator.rs` | Line 903 [V]: `payload_key_hex` is a symmetric key and must be 32 random bytes in hex, not a signing seed. Line 1255 to 1257 [V]: `random_token(label)` returns `Result<String, CliError>` and its three callers (lines 892, 906, 912 [V]) use `?`. The role keypairs generated nearby (lines 734, 740 and the block at 749 to 766 [V]) are real signing keys and stay. |

### crates/protocol/chio-a2a-edge

| Path | Change |
|---|---|
| `src/edge.rs` | Line 287 [V], inside `new_internal(..) -> Result<Self, A2aEdgeError>`: `task_namespace` is 32 random bytes in hex. Keep the comment above it. Map failure to an existing `A2aEdgeError` variant, or add one named for entropy if none fits. |

### crates/protocol/chio-mcp-remote

| Path | Change |
|---|---|
| `src/remote_mcp/oauth/helpers.rs` | Line 12 to 15 [V]: `generate_authorization_code() -> Result<String, Response>`; the code is `code-` plus `sha256_hex` of 32 random bytes (same shape as today). |
| `src/remote_mcp/oauth/local_server.rs` | Line 64 [V], `issue_consent_nonce`: same pattern for `consent-`. Lines 237 and 650 [V]: the two callers of `generate_authorization_code` use `?` (both enclosing functions return `Result<_, Response>` [V]). |
| `src/remote_mcp/session_core/factory.rs` | Line 396 [V], `spawn_session`: `session_id` is 32 random bytes in hex. |
| `src/remote_mcp/session_credentials.rs` | Line 269 [V] (`issue`, returns `Response`): the token body is 32 random bytes under `URL_SAFE_NO_PAD`; on failure return the function's existing `unavailable()` response. Line 763 [V] (`reserve_at`) and line 809 [V] (`finish_at`): `reservation_id` and `acknowledgement` likewise; both functions return `Result<_, Response>`. |
| `src/remote_mcp/session_credentials_tests/durable_bounds.rs` | Line 85 [V], test helper: `acknowledgement` from the same helper or a fixed 32-byte test value. |
| `src/remote_mcp/hosted_tests/support.rs` | Line 76 [V]: the admin token suffix is 32 random bytes in hex. This one would break after the cutover: the token travels in a header. |
| `src/remote_mcp/tests/local_authorization.rs` | Lines 65 and 179 [V]: the temp-directory suffix is 8 random bytes in hex (16 characters, as today). |

### crates/tooling/chio-conformance

| Path | Change |
|---|---|
| `src/runner.rs` | Line 110 [V], inside `create() -> Result<Self, std::io::Error>`: `resume_hmac_key` is 32 random bytes under `Base64UrlUnpadded`. Map failure to `std::io::Error::other`. |

### Reviewed and left alone

These match the search pattern but are not misuse; do not change them.

- Tests that need a random **public key** as a subject, issuer, approver or wrong key (about 80 lines across `chio-control-plane`, `chio-api-protect`, `chio-cli`, `chio-a2a-adapter`, `chio-mcp-remote`, `chio-store-sqlite`, `chio-kernel-core`, `chio-kernel-browser`, `chio-bundle-verify` tests [V]). A key is what they want.
- Code that generates a real signing key and stores its seed: `crates/products/chio-cli/src/cli/trust/shared.rs:57`, `crates/products/chio-cli/tests/api_protect_dpop_authority_file.rs:53`, and the seed-persistence sites in `chio-process`, `chio-control-plane`, `chio-store-sqlite` and `chio-cli` [V].
- `crates/protocol/chio-mcp-remote/src/remote_mcp/session_identity.rs:688` hashes a master signing key's seed to derive another value [V]. That is key derivation from a signing key, not an RNG call; it is reported to WS4 and is out of scope here.

## 4. Plan corrections that apply

- Section 3.1: `Keypair::generate()` stays infallible after the cutover. This card does not change `Keypair`; it removes callers that never wanted a key.
- Section 3, signature row: "A failed entropy draw is an error." The same rule is applied here to every non-signing draw.
- Section 5.2: OAuth access tokens become opaque 32-byte handles under the sibling A8 item. This card keeps today's token formats and only changes where the random bytes come from.
- Section 12, `ws2-kernel-authorities.md` row: that file's phases are replaced by section 6; this card is the WS2 part of A8 only.

## 5. Dependencies and overlaps

**Must merge first:** nothing.

| File | Other card | Owner |
|---|---|---|
| `crates/trust/chio-tee/src/capture.rs` | A2 (`a2-route-signers.md`) changes `sign_frame` in the same file | A8c owns `new_event_id` and `decode_seed_low_bytes`; A2 owns `sign_frame`. A8c merges first; A2 rebases. |
| `crates/trust/chio-tee/Cargo.toml` | A1 if it removes a pq feature here | A1 owns the file; A8c's one added line rebases. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/oauth/helpers.rs`, `oauth/local_server.rs` | a8b, the opaque-OAuth-handles card (WS4), rewrites token issuance in this folder | Ruled by the plan steward: A8c edits these files and merges first; a8b rebases on it and draws its handles from `OsEntropyRng`. A8c is not blocked by a8b. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/session_credentials.rs`, `session_core/factory.rs` | a8b, if it touches them | Same order: A8c first, a8b rebases. |

No file in section 3 other than `chio-tee/Cargo.toml` holds floor, hybrid or pq-feature text [V by pattern search].

## 6. Must not change

- `Keypair`, `chio-core-types`, and any signing or verification path.
- The format and length of every value: ULID event ids stay 26 Crockford characters with a 48-bit time prefix; session ids, challenge ids and nonces stay 64 lowercase hex; `code-` and `consent-` values stay prefix plus 64 hex; session-credential tokens, reservation ids and acknowledgements stay 43-character unpadded base64url; the temp-directory suffix stays 16 hex.
- Database schemas, wire schemas, HTTP routes and status codes on the success path.
- The lines listed under "Reviewed and left alone".
- `chio_kernel::rng`, `chio_core_types::rng` and `chio-fixture-rng`: used, not edited.

## 7. Tests

No test is deleted, so no `#2054` citation is needed.

| File | Test | Asserts |
|---|---|---|
| `crates/trust/chio-tee/src/capture.rs` | `new_event_id_has_ulid_shape_and_fresh_entropy` | 26 characters from the Crockford alphabet; two ids for the same millisecond share the first 10 characters and differ in the rest. (The existing shape and ordering tests at lines 321 and 333 stay, with `?` or unwrap added.) |
| `crates/platform/chio-control-plane/src/signed_input.rs` (test module) | `replace_file_uses_distinct_temporary_names` | Two calls produce different temporary names of the same length; drive through `replace_file_with` and its `inject` hook. |
| `crates/products/chio-cli/src/cli/dispatch/finding/operator.rs` (test module) | `random_token_is_label_plus_64_hex` | Shape check, and two calls differ. |
| same | `payload_key_is_not_a_role_signing_seed` | After `cmd_finding_operator_init` into a temp directory, `payload_key_hex` is 64 hex and equals none of the role seeds in the profile. |
| `crates/protocol/chio-a2a-edge/src/edge.rs` (test module) | `task_namespace_is_64_hex_and_unique_per_edge` | Two edges built from the same config have different 64-hex namespaces. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/oauth/helpers.rs` (or the folder's existing test file) | `authorization_code_has_stable_shape` | `code-` plus 64 lowercase hex; two calls differ. |
| `crates/protocol/chio-mcp-remote/src/remote_mcp/session_credentials_tests/durable_bounds.rs` | `session_token_body_is_32_random_bytes` | The part after the prefix decodes under `URL_SAFE_NO_PAD` to exactly 32 bytes. |

Existing tests of each touched function must pass unchanged apart from added `?` or unwraps.

## 8. Acceptance evidence

Run from the arc repo root on the build host, on `pq/a8c`.

1. No keypair is used as an RNG:
   ```
   git grep -nE 'Keypair::generate\(\)[[:space:]]*\.seed_(hex|bytes)\(\)' HEAD -- crates
   ```
   Must print exactly two lines: `crates/products/chio-cli/src/cli/trust/shared.rs` and `crates/products/chio-cli/tests/api_protect_dpop_authority_file.rs` (both store a real key seed).
2. No random name is taken from a public key:
   ```
   git grep -nE '(nonce|entropy|random|token|challenge_id|session_id|namespace)[a-z_]* *[:=] *(Some\()?(format!\([^)]*)?&?(chio_core::(crypto::)?)?Keypair::generate\(\)\.public_key\(\)' HEAD -- crates
   ```
   Must print nothing.
3. The keypair trick is gone from the capture module:
   ```
   git grep -nE 'decode_seed_low_bytes|Keypair::generate\(\)' HEAD -- crates/trust/chio-tee/src/capture.rs
   ```
   Must print only lines inside the `#[cfg(test)]` module (test keypairs for `sign_frame`).
4. The branch changed only files this card lists:
   ```
   git diff --name-only main...HEAD
   ```
   Every line must be a path in section 3, plus `Cargo.lock` only if the `chio-tee` dependency line changed it.
5. Build:
   ```
   cargo check --workspace --all-targets
   ```
   Must end with `Finished`.
6. Tests:
   ```
   cargo test -p chio-tee -p chio-a2a-edge
   cargo test -p chio-control-plane --lib signed_input
   cargo test -p chio-control-plane --lib trust_control
   cargo test -p chio-cli --lib passport
   cargo test -p chio-cli --lib finding
   cargo test -p chio-mcp-remote --lib remote_mcp
   cargo test -p chio-conformance --lib
   ```
   Each must end with `test result: ok` and `0 failed`.
7. `cargo clippy --workspace --all-targets -- -D warnings` must end with `Finished` (unused `Keypair` imports are the likely failure).

## 9. Unverified

- **[U]** The search found single-line uses only (`Keypair::generate()` followed on the same line by `.seed_hex()`, `.seed_bytes()` or `.public_key().to_hex()`, and lines that assign such a value to a name containing nonce, entropy, random, token, challenge, session, suffix, salt or jti). A keypair bound to a variable and later read for entropy would not be found. A second pattern over lines ending in `Keypair::generate()` found none [V]. Folders searched: every folder under `crates/`, and `tests`, `examples`, `fuzz`, `bench`, `xtask`, `sdks` for the seed forms. `integrations`, `labs`, `arena` and `tools` were not searched.
- **[U]** `RunnerError` in `crates/trust/chio-tee/src/runner.rs` converts from `CaptureError` with `?`. The function already applies `?` to `sign_frame` at line 382 [V], which returns `CaptureError`, so this is expected.
- **[U]** `hex_val` in `capture.rs` is used only by `decode_seed_low_bytes`.
- **[U]** `chio-mcp-remote` and `chio-a2a-edge` have no direct `hex` dependency (none found in their manifests by a prefix search); hence the `{:02x}` fallback.
- **[U]** Which files a8b claims; its card was not in the cards folder when this card was written. The merge order above holds either way.
- **[U]** The `--lib` filter names in step 6 match module paths; they were chosen from file paths.
- **[U]** `cmd_finding_operator_init` can be driven in a unit test with a temp directory. If it cannot, replace `payload_key_is_not_a_role_signing_seed` with a test of the smaller function that builds the profile.
- **[U]** `chio-tee`'s cargo-vet and deny posture accepts a direct `rand_core` dependency. It is already a workspace dependency used by sibling crates [V].

## 10. Corrections after implementation (steward, 2026-12-11)

- One site outside `crates` was missed: `examples/composed-baseline/src/outcome_ledger.rs:243` hashes a generated public key to make a handle. It is fixed on `pq/a8c` the same way as the others.
- Section 8 step 6: `chio-cli` has no lib target, so its tests run with `--bin chio`. The `remote_mcp` filter misses `oauth_helpers::tests`, so `chio-mcp-remote` lib tests run unfiltered.
- Three files were added beyond section 3 and are accepted: `crates/protocol/chio-a2a-edge/src/error.rs`, `crates/protocol/chio-a2a-edge/src/tests/boundaries.rs`, `crates/products/chio-cli/src/cli/dispatch/finding/operator_tests.rs`.
