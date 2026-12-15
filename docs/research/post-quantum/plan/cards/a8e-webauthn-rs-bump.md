# A8e: bump `webauthn-rs` to 0.6.x so OpenSSL leaves the dependency tree

All paths and line numbers were checked on arc `origin/main` at `2949907fc5`. Line numbers drift; match on the quoted text.

**This card rests on assumption 26 in `ASSUMPTIONS.md` ("`webauthn-rs` 0.6.x removes OpenSSL and keeps the API used"), which is still `pending`.** The published 0.6.3 manifests and API pages were read on 2026-12-11 and agree with it (details in section 9), but nothing was built. The worker's first step is the check in section 8, row 1. If that check still prints an `openssl` crate, stop, record the result against row 26 and report; do not work around it with a `vendored` feature or a patch.

## 1. Goal

The workspace pins `webauthn-rs` and `webauthn-rs-proto` at `=0.6.3`. No lockfile in the repo contains `openssl`, `openssl-sys`, `openssl-macros` or `openssl-src`. `PasskeyVerifier` in `chio-custody-hw` keeps the same public signature and the same fail-closed behaviour. A new test proves the upgraded backend accepts a valid ES256 passkey assertion and rejects the same assertion with one signature bit flipped. This unblocks the `openssl` ban that WS7 adds to `deny.toml` (master plan section 8).

## 2. Branch

`pq/a8e`, started from `main`.

## 3. Files and crates

### workspace root

| Path | Change |
|---|---|
| `Cargo.toml` | Lines 450 and 451: `webauthn-rs = "=0.5.2"` becomes `webauthn-rs = "=0.6.3"`; `webauthn-rs-proto = "=0.5.2"` becomes `webauthn-rs-proto = "=0.6.3"`. Keep the exact pins. Add no features. |
| `Cargo.lock` | Regenerate with `cargo update -p webauthn-rs --precise 0.6.3` then `cargo update -p webauthn-rs-proto --precise 0.6.3`. Expected: `webauthn-rs`, `webauthn-rs-core`, `webauthn-rs-proto`, `webauthn-attestation-ca` move to 0.6.3; `openssl`, `openssl-sys`, `openssl-macros` and `foreign-types` (if nothing else uses it) disappear; `crypto-glue` and its RustCrypto dependencies appear; `base64urlsafedata` may disappear. `openssl-probe` stays (`rustls-native-certs` uses it; it has no OpenSSL binding). Do not run a bare `cargo update`. |
| `deny.toml` | Lines 149 to 177, the `[[licenses.exceptions]]` blocks for `webauthn-rs`, `webauthn-rs-proto`, `webauthn-rs-core`, `webauthn-attestation-ca`: keep them (0.6.3 is still MPL-2.0) and change each `last-checked = 2026-05-02` comment to the date of the PR. Block for `base64urlsafedata` (lines 173 to 177): delete it if the new `Cargo.lock` no longer contains that crate, otherwise keep it. If a new transitive crate has a licence outside the allow-list, add one exact-name exception with a one-line reason; do not widen the allow-list. Do not add the `openssl` ban here; that is WS7's gate. |

### crate `chio-custody-hw` (`crates/trust/chio-custody-hw`)

| Path | Change |
|---|---|
| `crates/trust/chio-custody-hw/Cargo.toml` | Add one line under `[dev-dependencies]`: `p256 = { version = "0.13", default-features = false, features = ["ecdsa", "pem"] }` (the same line `crates/tooling/chio-conformance/Cargo.toml:210` uses; `p256 0.13.2` is already in `Cargo.lock`, so no new package enters any lock). It is the test authenticator's signer, see section 7. No other dependency or feature line changes (`webauthn-rs = { workspace = true, optional = true }`, `webauthn-rs-proto = { workspace = true, optional = true }`, `passkey = ["dep:webauthn-rs", "dep:webauthn-rs-proto"]`, `default = ["passkey", "sqlite-store"]` all stay). Fix three comments that are now false: lines 18 to 19 "(and want to avoid the rusqlite/OpenSSL graph in iOS staticlib builds)" becomes "(and want to avoid the rusqlite graph in iOS staticlib builds)"; line 24 "the OpenSSL-backed webauthn-rs graph" becomes "the webauthn-rs graph"; line 99 "(and the OpenSSL-backed webauthn-rs graph)" becomes "(and the webauthn-rs graph)". |
| `crates/trust/chio-custody-hw/src/verifier.rs` | (a) Line 3 doc: "wraps the `webauthn-rs` 0.5 relying-party surface" becomes "wraps the `webauthn-rs` 0.6 relying-party surface". (b) In `verify_assertion`, `AuthenticationResult::cred_id()` returns `&Vec<u8>` in 0.6.3. Replace `let credential_id_b64 = base64_url_no_pad(cred_id.as_ref());` with `let credential_id_b64 = base64_url_no_pad(cred_id.as_slice());`. (c) Nothing else is expected to change: the imports `webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, Url, Webauthn}` and `webauthn_rs::WebauthnBuilder`, `WebauthnBuilder::new(rp_id, rp_origin)`, `.build()`, `finish_passkey_authentication(assertion, state)` and `result.user_verified()` exist with the same shapes in 0.6.3. If `assertion.response.client_data_json.as_ref()` in `challenge_from_assertion` no longer yields `&[u8]`, take the bytes with the accessor the new type offers; keep the empty check and the `UntrustedJsonText::from_wire(raw, 64 * 1024)` call exactly as they are. |

Public API, unchanged by this card (state it in the PR body):

```rust
pub fn new(rp_id: &str, rp_origin: &Url) -> Result<Self, CustodyError>
pub fn with_nonce_store(rp_id: &str, rp_origin: &Url, nonce_store: Arc<dyn PasskeyNonceStore>) -> Result<Self, CustodyError>
pub fn verify_assertion(&self, state: &PasskeyAuthentication, assertion: &PublicKeyCredential, now_unix_seconds: i64) -> Result<VerifiedAssertion, CustodyError>
```

### fuzz workspace (`fuzz`)

| Path | Change |
|---|---|
| `fuzz/Cargo.toml` | Delete lines 83 to 86: the three-line comment that starts "ClusterFuzzLite's base builder can expose an older system OpenSSL than" and the line `openssl = { version = "0.10", features = ["vendored"] }`. If a fuzz target or `fuzz/src` names the `openssl` crate, stop and report; none was found by grep for `webauthn` under `fuzz/fuzz_targets`. |
| `fuzz/Cargo.lock` | Regenerate. `openssl`, `openssl-macros`, `openssl-src` and `openssl-sys` must be gone. |

### Docker build workspaces (`deploy/docker`)

| Path | Change |
|---|---|
| `deploy/docker/chio-workspace/Cargo.toml` | Generated. Regenerate with `deploy/docker/chio-workspace/regenerate.sh`; lines 193 and 194 pick up `=0.6.3`. Do not hand-edit. |
| `deploy/docker/chio-workspace/Cargo.lock` | Generated by the same command. |
| `deploy/docker/proof-room-workspace/Cargo.toml` | Generated. Regenerate with `deploy/docker/chio-workspace/regenerate.sh --proof-room`; lines 190 and 191. |
| `deploy/docker/proof-room-workspace/Cargo.lock` | Generated by the same command. |

### supply chain (`supply-chain`)

| Path | Change |
|---|---|
| `supply-chain/audits.toml` | Delete the blocks `[[audits.openssl]]`, `[[audits.openssl-macros]]`, `[[audits.openssl-sys]]` (lines 945 to 961). Delete `[[audits.base64urlsafedata]]` (line 451) only if the crate left the lock. For `[[audits.webauthn-attestation-ca]]`, `[[audits.webauthn-rs]]`, `[[audits.webauthn-rs-core]]`, `[[audits.webauthn-rs-proto]]` (lines 1533 to 1556): the 0.5.2 rows no longer match any locked version. Do not write a new `safe-to-deploy` audit row as the worker; see section 9. |
| `supply-chain/config.toml` | Add `[[exemptions.<crate>]]` rows, `criteria = "safe-to-deploy"`, for the four webauthn crates at 0.6.3 and for each new transitive crate `cargo vet` reports as unvetted (`crypto-glue` and what it brings). Remove exemption rows for crates that left the lock. Use `cargo vet regenerate exemptions` if the repo's `supply-chain/README.md` allows it; otherwise add the rows by hand. |
| `supply-chain/imports.lock` | Whatever `cargo vet` rewrites. |

## 4. Plan corrections that apply

- Master plan section 6, item A8: "`webauthn-rs` bump", size M, owner WS6. Phase A: a green PR on arc main with no ML-DSA dependency.
- Master plan section 8, gates: WS7 adds `openssl` to the `deny.toml` bans. This card removes the last Rust dependency on it; it does not add the ban.
- Master plan section 12, row `ws6-third-party-boundary.md`: "Out: ... passkey presence record." This card changes no passkey semantics and adds no record type. `webauthn-rs` 0.6.x has no ML-DSA COSE algorithm; passkey assertions stay classical and stay in the boundary register. Do not add text or fields that mark them classical (no `classical` fields).
- Master plan section 3 keeps OpenSSL 3.5 as a command-line tool on the sealing host and in `verify-release.sh`. That is a tool, not a crate dependency, and is not affected.

## 5. Dependencies and overlaps

- No dependency on any other card.
- A1 edits `crates/trust/chio-custody-hw/Cargo.toml` too (it deletes the `pq` feature at lines 27 to 33 and rewrites the description at line 3). This card edits comment lines 18, 24 and 99 of the same file. Different hunks; the second PR to merge rebases.
- `Cargo.toml` (root): A1 and the B-phase cards edit `[workspace.dependencies]`. This card changes two lines only.
- `Cargo.lock`, `fuzz/Cargo.lock`, `deploy/docker/chio-workspace/Cargo.lock`, `deploy/docker/proof-room-workspace/Cargo.lock`, `deploy/docker/*/Cargo.toml`: touched by A8d and most Phase A cards. Regenerate after rebasing on main; never merge lock hunks by hand.
- A5 (WS7 gates, allowlists): this card adds `p256` as a dev-dependency of `chio-custody-hw`, used only inside `#[cfg(test)]` in `src/verifier.rs` to play a third-party ES256 authenticator (boundary register row 6, "WebAuthn authenticators (ES256)"). The A5 allowlists for the `p256` ban and for `check-classical-crypto.py` need the entry `crates/trust/chio-custody-hw` (dev-dependency, test only, row 6).
- `deny.toml`, `supply-chain/audits.toml`, `supply-chain/config.toml`: WS7's gate card and A1 (which drops `fips204` and the classical crates) edit these. Keep this card's edits to the blocks named in section 3.

## 6. Must not change

- `PasskeyVerifier` behaviour: the replay check runs only after `webauthn-rs` accepts the assertion; every failure is `CustodyError::AssertionRejected`, `CustodyError::ReplayDetected` or `CustodyError::Encoding` as today; `VERIFIER_REPLAY_RETENTION_SECONDS` stays 300.
- The feature layout of `chio-custody-hw`. `passkey` stays optional and stays in `default`. The workspace dependency `chio-custody-hw = { ..., default-features = false }` stays.
- `scripts/check-process-dependencies.py` and `scripts/tests/check-process-dependencies.test.py`. The gate still forbids any crate named `webauthn*` or `openssl*` (except `openssl-probe`) in a process dependency tree; the bump does not relax it. The test strings `webauthn-rs v0.5.0` and `openssl-sys v0.9.0` are gate inputs, not pins.
- `scripts/check-dependency-budget.py` (`COMMON_DENY` lists `openssl` and `openssl-sys`). Keep.
- OpenSSL build plumbing, all of it left for a follow-up once this card is merged and green: `deploy/docker/Dockerfile` (lines 11 to 15, 39 to 41), `deploy/docker/Dockerfile.sidecar` (lines 16 to 27), `deploy/docker/Dockerfile.tee` (lines 12 to 13), `.clusterfuzzlite/Dockerfile` (lines 12 to 38), `.github/workflows/chio-chaos-nightly.yml` (step "Locate the OpenSSL SDK"), `.github/workflows/release-binaries.yml` (steps "Prepare pinned static OpenSSL (macOS)" and "Scan prepared native OpenSSL (macOS)"), `scripts/prepare-macos-release-openssl.py`, `scripts/scan-macos-release-openssl.py`, `scripts/check-release-draft-assets.py`, `scripts/check-security-ci-contract.py`. They install or build a library nothing links after this card, which is harmless; removing them touches pinned CI contracts and release asset lists and cannot be done without a build loop.
- `crates/trust/chio-custody-hw/src/attestation/**`, `crates/trust/chio-custody-hw/tests/**`, `crates/tooling/chio-conformance/tests/threats/**`: `webauthn_fixture` there is an App Attest CBOR helper and does not use the `webauthn-rs` crate.
- `sdks/typescript/packages/passkey/**`: browser WebAuthn types, unrelated to the Rust crate.
- `docs/security/trust-boundary-inventory.json`: it names test functions in `verifier.rs`; this card renames none.
- No baseline, manifest or hash file is regenerated other than the lockfiles, the two generated Docker manifests and the `cargo vet` files named in section 3.

## 7. Tests

All in `crates/trust/chio-custody-hw/src/verifier.rs`, module `tests` (already gated `#[cfg(all(test, feature = "passkey"))]`). Tests in that module can reach the private field `PasskeyVerifier::inner` (the `Webauthn` instance), which is how the ceremonies below are started without changing the public API. Follow the module's style: no `unwrap` or `expect`; use `match` with `panic!`.

### 7.1 Route taken for the test authenticator

Hand-built: the test builds the registration and assertion messages byte by byte and signs with `p256`. Reasons:

- The upstream soft authenticator (`webauthn-authenticator-rs`) is not in any lockfile on main, and whether its 0.6.x release is free of OpenSSL was not established. Adding it risks putting `openssl` back, which is the one thing this card must not do.
- `p256 0.13.2` is already in `Cargo.lock` (used by `chio-attest-verify`, `chio-anchor`, `chio-cli`, `chio-conformance`), so the dev-dependency adds no package to any lock.
- A hand-built authenticator is independent of the library under test, so it also pins the wire formats.
- No `danger-*` feature of `webauthn-rs` is needed. Do not enable one, in dependencies or dev-dependencies.

### 7.2 Constants

```rust
const SOFT_RP_ID: &str = "example.test";
const SOFT_ORIGIN: &str = "https://example.test";
const SOFT_CREDENTIAL_ID: [u8; 16] = *b"chio-soft-cred-1";
const SOFT_KEY_SCALAR: [u8; 32] = [0x11; 32]; // fixed P-256 private scalar, test only
const FLAGS_UP_UV: u8 = 0x05;      // user present | user verified
const FLAGS_UP_UV_AT: u8 = 0x45;   // user present | user verified | attested credential data
```

### 7.3 Helpers to add (private, in `mod tests`)

```rust
fn b64u(bytes: &[u8]) -> String                      // Base64UrlUnpadded::encode_string
fn soft_signing_key() -> p256::ecdsa::SigningKey     // SigningKey::from_slice(&SOFT_KEY_SCALAR)
fn challenge_b64u<T: serde::Serialize>(options: &T) -> String
fn client_data_json(kind: &str, challenge_b64u: &str) -> String
fn soft_cose_key(key: &p256::ecdsa::SigningKey) -> Vec<u8>
fn soft_registration_auth_data(key: &p256::ecdsa::SigningKey) -> Vec<u8>
fn soft_attestation_object(auth_data: &[u8]) -> Vec<u8>
fn soft_assertion_auth_data() -> [u8; 37]
fn soft_register(verifier: &PasskeyVerifier) -> webauthn_rs::prelude::Passkey
fn soft_assert(verifier: &PasskeyVerifier, passkey: &webauthn_rs::prelude::Passkey)
    -> (PasskeyAuthentication, PublicKeyCredential, Vec<u8> /* DER signature */, Vec<u8> /* authData */, String /* clientDataJSON */)
fn assertion_from_parts(auth_data: &[u8], client_data_json: &str, signature_der: &[u8]) -> PublicKeyCredential
```

- `challenge_b64u`: `serde_json::to_value(options)`, then read the string at `["publicKey"]["challenge"]`. Both `CreationChallengeResponse` and `RequestChallengeResponse` serialise the challenge there as base64url without padding; reading it from JSON avoids depending on the Rust type of the field, which changed between releases.
- `client_data_json(kind, challenge)`: exactly `{"type":"<kind>","challenge":"<challenge>","origin":"https://example.test","crossOrigin":false}` with `kind` = `webauthn.create` or `webauthn.get`.
- `soft_cose_key`: take `key.verifying_key().to_encoded_point(false)`; `x` and `y` are its 32-byte coordinates. COSE EC2 ES256 key, 77 bytes of canonical CBOR:

  | Bytes | Meaning |
  |---|---|
  | `A5` | map, 5 pairs |
  | `01 02` | kty (1) = EC2 (2) |
  | `03 26` | alg (3) = ES256 (-7) |
  | `20 01` | crv (-1) = P-256 (1) |
  | `21 58 20` then 32 bytes | x (-2), byte string of 32 |
  | `22 58 20` then 32 bytes | y (-3), byte string of 32 |

- `soft_registration_auth_data`, 148 bytes:

  | Offset | Length | Content |
  |---|---|---|
  | 0 | 32 | SHA-256 of `"example.test"` (`sha2::Sha256`, already a dependency) |
  | 32 | 1 | `FLAGS_UP_UV_AT` (`0x45`) |
  | 33 | 4 | signature counter, big-endian `0` |
  | 37 | 16 | AAGUID, sixteen zero bytes |
  | 53 | 2 | credential id length, big-endian `0x0010` |
  | 55 | 16 | `SOFT_CREDENTIAL_ID` |
  | 71 | 77 | `soft_cose_key` |

- `soft_attestation_object`, "none" attestation, CBOR map with keys in this order:

  | Bytes | Meaning |
  |---|---|
  | `A3` | map, 3 pairs |
  | `63 66 6D 74` | text "fmt" |
  | `64 6E 6F 6E 65` | text "none" |
  | `67 61 74 74 53 74 6D 74` | text "attStmt" |
  | `A0` | empty map |
  | `68 61 75 74 68 44 61 74 61` | text "authData" |
  | `58 94` then the 148 bytes | byte string, one-byte length 148 |

- `soft_assertion_auth_data`, 37 bytes: SHA-256 of `"example.test"` (32), `FLAGS_UP_UV` (`0x05`), counter big-endian `0` (4). A counter of zero on both sides means "no counter", which avoids the counter-regression rule.
- `soft_register`:
  1. `let (ccr, reg_state) = verifier.inner.start_passkey_registration(webauthn_rs::prelude::Uuid::from_bytes([7u8; 16]), "soft-user", "Soft User", None)`.
  2. `let cdj = client_data_json("webauthn.create", &challenge_b64u(&ccr))`.
  3. Deserialise a `webauthn_rs::prelude::RegisterPublicKeyCredential` with `serde_json::from_str` from: `{"id": b64u(cred id), "rawId": b64u(cred id), "type": "public-key", "response": {"attestationObject": b64u(attestation object), "clientDataJSON": b64u(cdj bytes)}, "extensions": {}}`.
  4. `verifier.inner.finish_passkey_registration(&reg, &reg_state)` returns the `Passkey`; panic with the error on `Err`.
- `soft_assert`:
  1. `let (rcr, auth_state) = verifier.inner.start_passkey_authentication(&[passkey.clone()])`.
  2. `let cdj = client_data_json("webauthn.get", &challenge_b64u(&rcr))`.
  3. Signed message = `soft_assertion_auth_data()` followed by `SHA-256(cdj bytes)` (69 bytes).
  4. `use p256::ecdsa::signature::Signer; let sig: p256::ecdsa::Signature = soft_signing_key().sign(&message);` (ECDSA P-256 with SHA-256). `let der = sig.to_der().as_bytes().to_vec();` WebAuthn ES256 signatures are ASN.1 DER.
  5. Build the credential with `assertion_from_parts`.
- `assertion_from_parts`: `serde_json::from_str` into `PublicKeyCredential` from `{"id": b64u(cred id), "rawId": b64u(cred id), "type": "public-key", "response": {"authenticatorData": b64u(auth data), "clientDataJSON": b64u(cdj bytes), "signature": b64u(der)}}`. This is the shape the existing helper `assertion_with_client_data` already uses.

### 7.4 Tests to add

- `soft_authenticator_es256_assertion_is_accepted`. `PasskeyVerifier::new(SOFT_RP_ID, &parse_origin(SOFT_ORIGIN))`, `soft_register`, `soft_assert`, then `verifier.verify_assertion(&auth_state, &assertion, 1_000)`. Assert `Ok(v)` with `v.credential_id_b64 == b64u(&SOFT_CREDENTIAL_ID)` and `v.user_verified == true`. Then call `verify_assertion` again with the same state and assertion and assert `Err(CustodyError::ReplayDetected { .. })`: the replay store advanced only because the first call was a real acceptance.
- `soft_authenticator_assertion_with_flipped_signature_bit_is_rejected`. Same setup. Copy the DER signature, XOR its last byte with `0x01` (the low bit of `s`; the DER framing stays valid, so the rejection comes from the signature check and not from parsing), rebuild with `assertion_from_parts`, call `verify_assertion(&auth_state, &tampered, 1_000)` and assert `Err(CustodyError::AssertionRejected(_))`. Then, with the same `auth_state`, verify the untampered assertion and assert `Ok(_)`: this shows the rejection was caused by the flipped bit alone and that a rejected assertion did not advance the replay store.
- `public_key_credential_wire_shape_survives_bump`: call the existing helper `assertion_with_client_data(r#"{"type":"webauthn.get","challenge":"Q0hBTExFTkdF","origin":"https://example.test"}"#)` and assert that the bytes of `cred.response.client_data_json` equal the input string's bytes.

If `finish_passkey_registration` or `finish_passkey_authentication` rejects the hand-built messages, read the error variant, fix the message (flags, a missing `clientDataJSON` member, the `extensions` member) and keep the test. Do not weaken a test to a negative-only check, do not mark it `#[ignore]`, and do not swap in a crate that depends on OpenSSL. If it cannot be made to pass, stop and report: that is a finding about the 0.6.3 backend.

Also fix the stale comment in `verifier_replay_key_rejects_duplicate_credential_challenge_pair` ("exercised by the integration suite"): the valid-assertion path is now exercised by `soft_authenticator_es256_assertion_is_accepted`.

Keep and re-run unchanged: `rejects_invalid_origin_at_construction`, `verifier_constructs_with_valid_rpid_origin`, `challenge_extraction_recovers_webauthn_challenge`, `challenge_extraction_fails_closed_on_malformed_client_data`, `challenge_extraction_fails_closed_when_challenge_missing`, `challenge_extraction_fails_closed_on_empty_challenge`, `verifier_replay_key_rejects_duplicate_credential_challenge_pair`, `original_client_data_rejects_hidden_duplicate_fields_and_lossy_numbers`, `base64_url_no_pad_roundtrip_known_vector`.

Delete: none. No `regression_*.rs` file is touched, so no `#2054` citation is needed.

## 8. Acceptance evidence

Run on a machine where cargo builds are allowed (not the Mac). Run row 1 first.

| Command | Must print |
|---|---|
| `cargo tree --workspace --all-features -i openssl-sys` (after the `Cargo.toml` edit and `cargo update` only) | An error that the package ID specification `openssl-sys` did not match any packages. If it prints a tree, stop: assumption 26 is false. |
| `cargo tree --workspace --all-features -i openssl` | Same error. |
| `cargo tree -p chio-custody-hw -i webauthn-rs` | `webauthn-rs v0.6.3` at the root of the inverse tree. |
| `git grep -nE '^name = "(openssl\|openssl-sys\|openssl-macros\|openssl-src)"' -- Cargo.lock fuzz/Cargo.lock deploy/docker/chio-workspace/Cargo.lock deploy/docker/proof-room-workspace/Cargo.lock` | Nothing. |
| `git grep -n '0\.5\.2' -- Cargo.toml deploy/docker/chio-workspace/Cargo.toml deploy/docker/proof-room-workspace/Cargo.toml` | No line naming `webauthn`. |
| `git grep -n -i 'openssl' -- fuzz/Cargo.toml crates/trust/chio-custody-hw/Cargo.toml` | Nothing. |
| `cargo check -p chio-custody-hw --all-targets --locked` | No errors, no warnings. |
| `cargo check -p chio-custody-hw --no-default-features --locked` | No errors. |
| `cargo test -p chio-custody-hw --locked` | `test result: ok` for every target, 0 failed. |
| `cargo test -p chio-custody-hw --locked --lib soft_authenticator_es256_assertion_is_accepted` | `1 passed`, 0 failed, 0 ignored. |
| `cargo test -p chio-custody-hw --locked --lib soft_authenticator_assertion_with_flipped_signature_bit_is_rejected` | `1 passed`, 0 failed, 0 ignored. |
| `cargo test -p chio-custody-hw --locked --lib public_key_credential_wire_shape_survives_bump` | `1 passed`, 0 failed. |
| `git grep -n 'danger-' -- crates/trust/chio-custody-hw/Cargo.toml Cargo.toml` | Nothing. |
| `git grep -n 'p256' -- crates/trust/chio-custody-hw/src ':!crates/trust/chio-custody-hw/src/verifier.rs'` | Nothing (the signer is used only in the verifier's test module). |
| `cargo check -p chio-kernel --locked` | No errors (the kernel depends on `chio-custody-hw`). |
| `cargo check --manifest-path fuzz/Cargo.toml --locked` | No errors. |
| `deploy/docker/check-workspaces.sh` | Exit 0, no diff. |
| `cargo deny check licenses bans` | No errors. |
| `cargo vet --locked` | `Vetting Succeeded`. |
| `python3 scripts/tests/check-process-dependencies.test.py` | Exit 0. |

## 9. Unverified

- **Assumption 26.** Read from the published 0.6.3 crate manifests on 2026-12-11, not built: `webauthn-rs` depends on `webauthn-rs-core =0.6.3`; `webauthn-rs-core` depends on `crypto-glue ^0.2.3`, `webauthn-attestation-ca =0.6.3`, `webauthn-rs-proto =0.6.3` and no `openssl` crate; `webauthn-attestation-ca` depends on `crypto-glue` and no `openssl` crate. All four are MPL-2.0 with `rust-version = "1.89"` (the workspace is at 1.95). What `crypto-glue` pulls in transitively was not read, so "no OpenSSL anywhere in the resolved graph" is unproven until row 1 of section 8 runs.
- The API reading, also from the published 0.6.3 documentation and not compiled: `WebauthnBuilder::new(rp_id: &'a str, rp_origin: &'a Url) -> WebauthnResult<Self>`; `build(self) -> WebauthnResult<Webauthn>`; `finish_passkey_authentication(&self, reg: &PublicKeyCredential, state: &PasskeyAuthentication) -> WebauthnResult<AuthenticationResult>`; `AuthenticationResult::cred_id(&self) -> &Vec<u8>`; `user_verified(&self) -> bool`; the prelude still exports `PasskeyAuthentication`, `PublicKeyCredential`, `Url`, `Webauthn`.
- Not found: the 0.6.3 definition of `webauthn_rs_proto::PublicKeyCredential`. Whether `response.client_data_json` keeps its name and a type with `as_ref() -> &[u8]`, and whether the JSON wire shape is unchanged, are unknown. The new test in section 7 and `challenge_extraction_recovers_webauthn_challenge` decide it.
- Not found: release notes for 0.6.0 to 0.6.3. Behaviour changes in assertion verification (counter handling, backup-state checks, user-verification policy, accepted COSE algorithms) were not reviewed. Whether 0.6.3 is the newest 0.6.x on the day of the PR was not confirmed; use the newest 0.6.x patch and pin it exactly.
- The two soft-authenticator tests in section 7 were designed from the WebAuthn message formats and were not compiled or run. Not verified against 0.6.3: the signature of `start_passkey_registration` (taken from 0.5: `(Uuid, &str, &str, Option<Vec<CredentialID>>) -> WebauthnResult<(CreationChallengeResponse, PasskeyRegistration)>`); that `finish_passkey_registration(&RegisterPublicKeyCredential, &PasskeyRegistration) -> WebauthnResult<Passkey>` accepts "none" attestation with a zero AAGUID and a 16-byte credential id; that the challenge serialises at `publicKey.challenge` as unpadded base64url; that `RegisterPublicKeyCredential` accepts the JSON shape given (the `extensions` member in particular); that flags `0x45` and `0x05` with backup bits clear satisfy the passkey policy; and that `Uuid`, `Passkey` and `RegisterPublicKeyCredential` are exported from `webauthn_rs::prelude`.
- `p256` feature set: `Signature::to_der` needs the `der` support that the `pem` feature is expected to turn on. If it does not compile, encode DER by hand: `30 len 02 len r 02 len s`, each integer big-endian with leading zero bytes stripped and one `00` prefixed when the top bit is set. Also unverified: that `[0x11; 32]` is accepted by `SigningKey::from_slice` (it is below the group order by inspection of the top bytes).
- Whether `webauthn-authenticator-rs` 0.6.x is free of OpenSSL. Not checked, because the hand-built route does not need it.
- Before this card, no test on main drove `PasskeyVerifier::verify_assertion` through a cryptographically valid assertion (grep of `crates/trust/chio-custody-hw` and `crates/tooling/chio-conformance/tests` found no caller outside `verifier.rs`), so there is no pre-bump baseline run of the new tests on 0.5.2. A worker who wants one can run the two tests before changing the pin.
- Whether the worker may add `cargo vet` exemptions, or whether a named reviewer must write `safe-to-deploy` audit rows for the 0.6.3 crates and for `crypto-glue`. `supply-chain/README.md` was not read. Needs a ruling.
- Which new transitive crates appear, their licences, and whether any duplicates an existing major version in a way `cargo deny check bans` rejects (`rand 0.10`, `base64 0.21`, `nom 7`, `der-parser 10`, `thiserror 1` are direct dependencies of `webauthn-rs-core` 0.6.3).
- Whether `foreign-types` and `base64urlsafedata` leave the lock.
- Why `fuzz/Cargo.lock` on main contains `openssl` through `chio-fuzz` but no `webauthn-*` package, and so whether the vendored `openssl` line in `fuzz/Cargo.toml` is already dead.
- Whether the macOS release job's linkage check or `scripts/check-release-draft-assets.py` fails once the release binary no longer links OpenSSL while the job still prepares it. `scripts/check-macos-release-linkage.py` contains no `openssl` string; the asset list in `check-release-draft-assets.py` does. Not part of PR CI; flagged for the follow-up named in section 6.
