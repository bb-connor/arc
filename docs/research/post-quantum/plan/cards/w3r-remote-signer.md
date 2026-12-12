# W3r: `chio-signing-remote` on ML-DSA-87, role-bound, wrapper v2 only

New card N1 from `security-properties-tests.md` (property rows 4 and 9). Master plan section 6, wave 3 (`chio-signing-remote` is a wave-3 crate, `ws7-verification-rollout.md` line 49; card a2 line 156: "replaced whole at wave 3"). Size M. Owner WS2, one worker.

Evidence tags: **[V]** read on arc `origin/main` at `2949907fc5` on 2026-12-12; **[U]** not verified (section 9).

## 1. Goal

On this branch a remote signing key exists only as a `RoleSigner`. The client sends a request only for a 152-byte signing wrapper v2 whose schema digest is in the key's role, or, for a key whose role is `ExemptJws` or `ExemptDsse`, for that one exempt format. Every other message is refused before a byte leaves the process. The key preflight runs inside the only constructor, every response is bound to a fresh per-request nonce, every returned signature is verified locally under the pinned ML-DSA-87 key, and the bearer token is zeroized and never printed. The Vault Transit backend is deleted.

## 2. Branch

Part A: `pq/w3r`, from `project/pq-cutover` once w1a, w1b and the wave-3 frontier row for `chio-signing-remote` are in, and after main's a7h (ureq 3, `External` TLS profile for this crate) has been synced into the cutover branch. Merges into `project/pq-cutover`.

Part B (the one caller): a second commit on the same stack when the wave-5 frontier row for `chio-control-plane` opens. If that row belongs to another worker by then, Part B is handed to the `chio-control-plane` card as written in 3.3.

## 3. Files and crates

### 3.1 Public API after this card (`chio_signing_remote`)

```rust
use chio_core_types::crypto::{AuthorityRole, KeyId, PublicKey, RoleSigner};
use zeroize::Zeroizing;

/// Pinned configuration for one remote key. Every member is checked in `new`.
#[derive(Clone)]
pub struct RemoteSigningKey { /* key_handle: String, key_version: u32, public_key: PublicKey, role: AuthorityRole */ }
impl RemoteSigningKey {
    pub fn new(key_handle: impl Into<String>, key_version: u32, public_key: PublicKey, role: AuthorityRole)
        -> Result<Self>;
    pub fn key_handle(&self) -> &str;
    pub const fn key_version(&self) -> u32;
    pub fn key_id(&self) -> KeyId;
    pub const fn role(&self) -> AuthorityRole;
}
// Debug: handle, version, key id, role. Never the key text.

/// Namespace only: no value of this type exists.
pub enum HttpRemoteSigner {}
impl HttpRemoteSigner {
    /// Validates the URL, runs the key preflight, and returns the key behind its role.
    /// There is no other way to obtain a remote signer.
    pub fn connect(base_url: &str, key: RemoteSigningKey, bearer_token: Zeroizing<String>, timeout: Duration)
        -> Result<RoleSigner>;
}
```

Private, not exported, not nameable outside the crate: `struct HttpBackend { base_url, key: RemoteSigningKey, bearer: RemoteSecret, http: ureq::Agent }` and `impl chio_core_types::crypto::Signer for HttpBackend`. `connect` returns `RoleSigner::new(key.role(), Arc::new(backend))` (w1b 3.1). Deleted with no replacement: `HttpSigningBackend` (public type), `HttpSigningBackend::verify_key` (public), `VaultTransitSigningBackend` and every Vault type and helper, every `SigningAlgorithm` use.

Rules behind the API.

- **Only a role signer.** The backend type is private, so the only path to the network is `RoleSigner::sign`. w1b's `RoleSigner` refuses a wrapper whose schema digest (bytes 24..88) is outside the role's digest set, with `Error::RoleRefusedSchema { role }`, before the inner signer runs (w1b 3.1, "`RoleSigner::sign`"). That is the row 9 check, and it runs in the process that holds the bearer token, before any request is built.
- **What the backend accepts (row 4), checked again in `HttpBackend::sign`.** If the role is a wrapper role: the message must be a wrapper (`SigningMessage::wrapper_schema_digest()` is `Some`) and `SigningWrapper::from_bytes` must accept its bytes (exactly 152, v2 prefix; w1a 3.1). If the role is `ExemptJws`: `exempt_format() == Some(ExemptFormat::JwsSigningInput)`; if `ExemptDsse`: `Some(ExemptFormat::DssePae)`. An exempt message is at most `MAX_EXEMPT_MESSAGE_BYTES = 65_536`. Anything else is `Error::SigningFailed("remote signer refused the message kind")` and no request is built. `SigningMessage::exempt` has already applied w1a's shape checks, so a wrapper-prefixed exempt message cannot arrive here.
- **Key preflight inside `connect`.** `GET {base}/v1/signing-keys/{handle}`. The response (`deny_unknown_fields`) is `{ schema: "chio.signing.http-key.v1", keyHandle, keyVersion, keyId, role, publicKey }` with `publicKey` in `pk1.` text and `keyId` as 64 lowercase hex. Each member must equal the pin, `PublicKey::from_text(publicKey).id()` must equal `keyId`, and `role` must equal the configured role's serde name. Any difference refuses `connect`. There is no way to build a backend that skipped it (on main the preflight is a separate optional call; finding F2).
- **Sign request.** `POST {base}/v1/signing-keys/{handle}/sign`, body `{ schema: "chio.signing.http-request.v1", requestId, binding }`, where `binding` is `{ keyHandle, keyVersion, keyId, role, kind, message, messageSha256, nonce }`. `kind` is `wrapper`, `jws_signing_input` or `dsse_pae`. `message` is base64url without padding. `nonce` is 32 fresh bytes from `OsRng`, 64 lowercase hex. `requestId` is SHA-256 over the canonical JSON of `{ schema, binding }`, so the request tag is inside the hash. The request id is a correlation value only: no trust decision rests on it and no signature byte is an input.
- **Sign response.** `{ schema: "chio.signing.http-response.v1", requestId, keyHandle, keyVersion, keyId, messageSha256, signature }` with `deny_unknown_fields` and `signature` in `sig1.` text. Every member must equal the request's. Then the signature is verified locally under the pinned key over the exact bytes that were sent: `verify_wrapper(&pinned, &wrapper, &sig)` for a wrapper, `verify_exempt(&pinned, format, bytes, &sig)` for an exempt message. The value sent and the value verified are the same `SigningWrapper` or byte slice; nothing is re-read from the response. The outcome's `public_key` is the pin, never a value from the network.
- **Schema tags.** The three tags above are this crate's existing unsigned wire tags [V lib.rs:26-28]. They are not signed-artifact schema ids, are not in the core registry, and no new id is introduced. The body shape changes under the same tag (no `algorithm`, new `keyId`, `role`, `nonce`, `sig1.` and `pk1.` text). A service that still answers in the old shape is refused, because `algorithm` is an unknown member and an Ed25519 signature fails `Signature::from_text` on length. No external user exists (2026-12-11), so no version bump is needed for a reader that does not exist.
- **Bearer token.** `RemoteSecret(Arc<Zeroizing<String>>)`: zeroized when the last clone drops; `Debug` prints `[REDACTED]`. The `Authorization` header value is built in a `Zeroizing<String>` and dropped after the call. Validation as on main: non-empty, at most 16 KiB, no control character [V lib.rs:36-41].
- **Errors.** Transport, binding and preflight failures are `Error::SigningFailed(&'static message)` (w1a); a role refusal is `Error::RoleRefusedSchema` from `RoleSigner`; a local verification failure is `Error::SigningFailed("remote signature failed local verification")`. No message carries response bytes. On main every failure was `Error::InvalidSignature` (finding F7).
- **Hedged signing.** The client never compares two signatures. Each call carries a new nonce, so two requests for one wrapper have different request ids. Whether the remote service signs hedged is the service's property; the wire contract in the crate README states that it must use pure ML-DSA-87, an empty context and the hedged variant, and that a failed entropy draw is an error.

### 3.2 crates/trust/chio-signing-remote

| Path | Change |
|---|---|
| `Cargo.toml` | Depend on `chio-core-types` (for `RoleSigner`, `AuthorityRole`, `KeyId`, `Signer`) in place of the `chio-core` facade [V line 14], add `zeroize = { workspace = true }` and `rand_core` (OS RNG for the nonce; the crate w1a uses). `ureq` and `chio-egress-contract` stay as a7h leaves them. |
| `src/lib.rs` | Rewrite per 3.1. Delete lines 263-432 (Vault Transit) [V]. Delete the Ed25519 guards at 76-77, 172, 191, 213 and the `algorithm` members at 227, 248, 259 [V]. `wrapper_message` (467-476) becomes the kind check of 3.1. `verified_signature` (478-488) takes `sig1.` text and a `MessageToSign` (wrapper or exempt bytes). `hex_encode` (490-498) goes. `RemoteSecret` (32-53) per 3.1. `build_agent` and `read_json` stay as a7h leaves them. The existing test module (542-905) moves to `src/tests.rs`. |
| `src/tests.rs` (new) | Section 7. The mock server helper (`spawn_json_server`, lib.rs:834-889 [V]) moves here and gains a connection counter so a test can assert that zero requests reached it. |
| `README.md`, `ARCHITECTURE.md` | Rewrite to the new contract: the three wire bodies, the role rule, the service's obligations (refuse a wrapper outside the key's role, pure ML-DSA-87, empty context, hedged), no Vault. Fix the drift noted in finding F8. |

### 3.3 Part B: the one caller, `crates/platform/chio-control-plane/src/trust_control/finding_hosted_profile.rs`

The only crate that uses `chio-signing-remote` on main is `chio-control-plane`, in this file [V by `git grep` in `crates/trust`, `crates/platform`, `crates/products`, `crates/kernel`, `crates/security`, `crates/core`, `crates/tooling`].

| Lines on main [V] | Change |
|---|---|
| 26 | Import `HttpRemoteSigner`, `RemoteSigningKey`; no Vault import. |
| 191-198 `FindingHostedSignerProfile` | `public_key_hex` becomes `public_key` (`pk1.` text); add `authority_role: AuthorityRole` (required, no default). The profile refuses `exempt_jws` and `exempt_dsse` here: no hosted role signs an exempt format. |
| 200-213 `FindingHostedSignerTransport` | Delete the `VaultTransit` variant. `Http` stays. |
| 524-583 `load_signer` | Returns `Result<RoleSigner, String>` from `HttpRemoteSigner::connect`; no separate `verify_key` call (it is inside `connect`). |
| 788, 1240-1262 | The key parse and the Vault validation arms follow the two changes above. |

**Held on the role-table re-diff (`cards/role-table-rediff.md`):** a fixed table from each of the 19 `FindingHostedSigningRole` values (`finding_hosted_profile.rs:144-185` [V]) to the one `AuthorityRole` whose schema ids that hosted role signs. The hosted roles sign economy ids that w1b assigns to `Subject` as an assumption, and the kernel role signs receipts; the per-id rows are not frozen. Until the table lands, the operator's `authority_role` is used as given and `RoleSigner` refuses every wrapper outside it, which fails closed. The table check is the held test `hosted_signer_profile_with_an_authority_role_other_than_the_hosted_roles_row_is_refused`.

## 4. Plan corrections that apply

- Master plan 3.1: `RoleSigner` refuses any wrapper whose schema digest is outside its role; roles are enforced where trust is decided. This card makes the remote key reachable only through it.
- Master plan section 3, "Exempt formats": a key enrolled for an exempt format is refused for every wrapper schema, and the reverse. Implemented by the role of the remote key (`ExemptJws`, `ExemptDsse`).
- Master plan section 3, "Signature": pure, hedged, empty context. The client cannot see the service's randomness; the contract states it (3.1, "Hedged signing").
- Master plan section 4: `AwsKmsSigner` and `Pkcs11Signer` backends are out. Section 12, row `ws2-kernel-authorities.md`: "Out: C4 backends". This card adds no backend.
- Lead decision D3: no `signature::Signer` on ML-DSA keys outside KAT code. The mock service in the tests signs with `Keypair::sign_wrapped` and `sign_exempt` (hedged).
- `ws2-kernel-authorities.md` section 1.6 (role enforcement at the signer, pin `key_id`, drop `algorithm`) is adopted. Its Vault and OpenBao retarget is not (author decision 2).
- a7h: the transport (`ureq` 3, `BlockingContractTls::external`, the marker comment above the agent builder) is a7h's and is not changed here.

## 5. Dependencies and overlaps

- **Must be in first:** w1a (`Signer`, `SigningMessage`, `SigningWrapper::from_bytes`, `verify_wrapper`, `verify_exempt`, `Signature::from_text`, `PublicKey::from_text`, `Error::SigningFailed`); w1b (`RoleSigner`, `AuthorityRole`, `Error::RoleRefusedSchema`); a7h on main and synced (it owns `build_agent`, `read_json` and the HTTP calls' types).
- **Consumers:** wave 3 `KernelAuthorities` takes a `RoleSigner` per authority (master plan 5.2), so a remote key plugs in with no adapter.
- **Shared file:** `finding_hosted_profile.rs` belongs to the wave-5 `chio-control-plane` card. Part B touches only the lines in 3.3. If that card is in flight, Part B is a hand-off and its tests move with it.
- **Frontier:** the `chio-signing-remote` row at wave 3 (w0).
- **Lockfile pins:** this card adds `src/tests.rs` (a new workspace `.rs` file) and may change `Cargo.lock` (dependency swap), so the lockfile-pin rule of `cards/README.md` applies.

## 6. Must not change

- `validate_base_url` (HTTPS, or HTTP to loopback only; no credentials, query or fragment) [V lib.rs:434-453].
- Redirects off and bounded timeouts (as a7h leaves `build_agent`).
- Bounded response read (64 KiB plus one sentinel byte) and the duplicate-aware untrusted JSON decoder [V lib.rs:521-536].
- `public_key()` returns the configured pin, never a value from the network.
- No new signed-artifact schema id and no registry change.

## 7. Tests

**Add** (`crates/trust/chio-signing-remote/src/tests.rs`; the mock service counts connections and signs with a hedged `Keypair`):

Property row 4
- `remote_signer_refuses_a_message_that_is_not_a_v2_wrapper_or_its_configured_exempt_format`: for a `Receipt` key, a JWS signing input, a DSSE PAE, an 88-byte v1 wrapper, 151 and 153 bytes, and 152 bytes without the v2 prefix are refused; for an `ExemptJws` key, a wrapper and a DSSE PAE are refused and a JWS signing input is signed; for an `ExemptDsse` key the reverse. Every refusal leaves the mock service with zero connections.
- `exempt_message_over_the_size_bound_is_refused_before_any_send`.

Property row 9
- `remote_signer_refuses_a_wrapper_whose_schema_digest_is_outside_its_role`: a `Receipt` remote key refuses a wrapper under `CHIO_CAPABILITY_SCHEMA`, under `chio.execution_nonce.v1` (the `Dispatch` role), and under an unregistered schema id; the error is `RoleRefusedSchema { role: Receipt }` and the mock service has zero connections.
- `remote_signer_signs_a_wrapper_in_its_role` (positive control for the two tests above).

Construction and preflight
- `remote_backend_is_reachable_only_through_a_role_signer`: compile-fail doctest that names `chio_signing_remote::HttpBackend`; a second compile-fail doctest that calls `Signer::sign` on the value `connect` returns without going through `RoleSigner` (there is no such value).
- `connect_refuses_a_preflight_with_another_key_id`, `..._another_public_key`, `..._another_role`, `..._another_version`, `..._another_handle`: each returns `Err` and no signer.
- `connect_refuses_a_preflight_whose_key_id_does_not_hash_from_its_public_key`.
- `remote_signing_key_refuses_bad_handle_and_zero_version` (the checks on main at lib.rs:70-75 [V], kept).
- `production_remote_signer_requires_https` (kept from main, lib.rs:827-832 [V]).

Response binding, replay, downgrade, confused deputy
- `response_with_another_request_id_is_refused`: the mock replays the response it gave to an earlier request (another nonce).
- `two_requests_for_one_wrapper_carry_different_nonces_and_request_ids`.
- `response_with_an_algorithm_member_is_refused` (the old shape).
- `response_signature_from_another_key_is_refused`.
- `response_signature_over_another_wrapper_is_refused`: the mock signs a different wrapper of the same schema; the client verifies over the bytes it sent and refuses.
- `response_with_another_key_id_or_message_digest_is_refused`.
- `ed25519_length_signature_text_is_refused`.
- `remote_response_rejects_duplicate_and_lossy_original_fields` (kept from main, lib.rs:891-904 [V]).

Hedged signing and secrets
- `two_remote_signatures_over_one_wrapper_both_verify`: two calls succeed and each signature verifies; the test does not compare them.
- `bearer_token_never_appears_in_debug_or_error_text`: `Debug` of the key, of the signer and of every error from the tests above contains no token text.
- `remote_secret_is_zeroizing` (type-level: `RemoteSecret` holds `Zeroizing<String>`; a static assertion in the test module).

Part B (`crates/platform/chio-control-plane`, test file next to the profile's existing tests)
- `hosted_signer_profile_without_an_authority_role_is_refused`.
- `hosted_signer_profile_with_an_exempt_role_is_refused`.
- `hosted_signer_profile_with_a_vault_transit_transport_is_refused` (unknown variant).
- `hosted_signer_profile_with_an_authority_role_other_than_the_hosted_roles_row_is_refused`, `#[ignore = "held on the role-table re-diff: hosted role rows"]`.

**Delete** (all in `crates/trust/chio-signing-remote/src/lib.rs`, a unit-test module, not a guarded `regression_*.rs` file; listed with the tracking issue as every card does):
- #2054 `crates/trust/chio-signing-remote/src/lib.rs`: `vault_signer_pins_version_and_verifies_signature` (Vault backend deleted).
- #2054 `crates/trust/chio-signing-remote/src/lib.rs`: `vault_key_probe_rejects_a_different_public_key` (Vault backend deleted).
- #2054 `crates/trust/chio-signing-remote/src/lib.rs`: `remote_signers_refuse_exempt_messages_before_any_send` (replaced by the row 4 test, which also covers the exempt roles).
- #2054 `crates/trust/chio-signing-remote/src/lib.rs`: `remote_wrapper_route_refuses_bytes_that_are_not_a_wrapper` (asserts the 88-byte message text; replaced by the row 4 test).
- #2054 `crates/trust/chio-signing-remote/src/lib.rs`: `generic_http_signer_verifies_exact_bytes_and_binding`, `generic_http_signer_rejects_response_substitution`, `generic_http_key_preflight_requires_exact_pin`, `generic_http_key_preflight_rejects_wrong_version` (each rewritten in `src/tests.rs` under the names above; they assert hex messages and an `algorithm` member).

## 8. Acceptance evidence

Run by the build lane on `pq/w3r`.

```
cargo test --locked -p chio-signing-remote
cargo test --locked -p chio-signing-remote --doc
cargo clippy --locked -p chio-signing-remote --all-targets -- -D warnings
```

Part B, on the wave-5 row: `cargo test --locked -p chio-control-plane finding_hosted_profile`.

Must print nothing:

```
git grep -nE 'SigningAlgorithm|Ed25519|ed25519|Vault|vault|hex_encode|Signature::from_hex|algorithm' HEAD -- crates/trust/chio-signing-remote/src/lib.rs
git grep -nE 'pub (struct|fn) HttpBackend|pub use .*HttpBackend|impl (chio_core_types::crypto::)?Signer for RemoteSigningKey' HEAD -- crates/trust/chio-signing-remote/src
git grep -nE 'VaultTransit' HEAD -- crates/platform/chio-control-plane/src
```

Must print exactly one line: `git grep -n 'pub fn connect' HEAD -- crates/trust/chio-signing-remote/src/lib.rs`.

The frontier workflow is green for `chio-signing-remote`.

## 9. Unverified

- Nothing was compiled. The API in 3.1 is a design.
- That w1b's `RoleSigner::new` takes `Arc<dyn Signer>` and checks the role before calling the inner signer: read from the w1b card (3.1), not from code on `pq/w1b`.
- The exact ureq 3 types after a7h (`RequestBuilder`, the response reader). This card writes the HTTP calls against whatever a7h leaves; a7h's card is the reference.
- Whether any Vault or OpenBao release signs pure ML-DSA-87 with an empty context through Transit. Not checked; it does not matter after author decision 2 unless the lead reverses it.
- Whether a deployment uses the hosted profile's `vault_transit` transport today. No external user exists (owner, 2026-12-11), so none is assumed.
- The 19-row hosted-role table (3.3) is held, not derived.
- No em dash in this file (checked by grep before handing in).

## 10. Findings on main ("works but is not correct by construction")

All in `crates/trust/chio-signing-remote/src/lib.rs` at `2949907fc5` unless named.

- **F1. No role at the remote signer.** `wrapper_message` (467-476) accepts any well-formed wrapper of any registered schema. A key configured as `finding-listing` signs `chio.receipt.v1`, and the crate's own test does exactly that (575-606). The role is decided only by which handle the caller happened to pick.
- **F2. The key preflight is optional.** `verify_key` (153-178, 322-351) is a separate public call; neither constructor (124-137, 287-304) runs it. The one caller remembers to (`finding_hosted_profile.rs:554, 578`), but nothing makes a backend without it unrepresentable.
- **F3. The bearer token is not zeroized.** `RemoteSecret(Arc<str>)` (32-47), and the header values are plain `format!` strings (163-166, 203-206, 354). `Debug` is redacted (49-53), which is correct.
- **F4. Responses are not bound to one request.** `request_id` is the SHA-256 of the canonical binding (196, 500-503), which has no nonce, so two requests for one wrapper share an id and a stale response matches a new request. Local verification (218, 395) stops any forgery, so this is a binding weakness, not a bypass.
- **F5. Ed25519 is wired into the wire contract.** `algorithm` in the binding, response and key probe (191, 213, 227, 248, 259), the key guard (76-77) and the Vault paths (341-344: 32-byte key; 391-394: 64-byte signature).
- **F6. Vault Transit is an Ed25519-only third-party boundary** (`ws4-transport-identity.md` line 466 says the same). Deleted here (author decision 2).
- **F7. One error for every failure.** `signing_error` (538-540) maps transport failures, configuration errors and binding mismatches to `Error::InvalidSignature`. Fail closed, but an operator cannot tell a network fault from a forged signature.
- **F8. Documentation drift.** `ARCHITECTURE.md` says the HTTP path "rejects empty or oversized messages" and sends a "base64 message"; the code sends hex (193) and has no size check beyond the wrapper parse.

## 11. Author decisions

1. **The remote key is a `RoleSigner` and nothing else.** The backend type is private; `connect` is the only constructor and returns `RoleSigner`. This puts row 9 in the client by construction and needs no new w1b API (w1b exposes no digest-set lookup, and none is asked for).
2. **Vault Transit is deleted, not retargeted.** Section 4 of the master plan keeps KMS and PKCS#11 backends out; whether Vault's ML-DSA (if any) is pure, empty-context and hedged is unverified; keeping it would be a second wire contract for no named user. Re-adding it is a new card that first shows those three properties.
3. **Exempt formats are supported by role, one per key.** Row 4 names "its configured exempt format". A remote key with role `ExemptJws` or `ExemptDsse` signs that format only. Nothing on main uses it yet; the cost is one match arm, and it keeps the remote key consistent with local exempt keys.
4. **The service-side check is a contract, not code.** Chio ships no signing service; the service is the operator's [V: no server for `chio.signing.http-request.v1` in the folders searched]. The request carries `role` and `keyId` so a conforming service can apply the same refusal, and the README states that it must. Row 9's test runs in the client, which is the component Chio controls.
5. **The three wire tags keep `v1`.** They are unsigned envelope tags local to this crate. Changing them would be a new id; keeping them is safe because the old shape fails decoding (3.1, "Schema tags").

## 12. Blocks

- **Part B's hosted-role table** waits for the role-table re-diff (held test above). Everything else in this card runs now.
- None of B1, B2 or B3 (w2a) touches this card.

## 13. Review bar (chio-lead, 2026-12-12)

| # | Point | Where it is met |
|---|---|---|
| 1 | Domain separation | The signed bytes are wrapper v2 (schema digest inside) or one exempt format whose shape w1a checks; the role gate keys on the schema digest. `requestId` hashes `{ schema, binding }`, so the request tag is inside the hash; it is a correlation value only (3.1). |
| 2 | Identity over bodies, never signatures | No id, map key or comparison uses signature bytes. `requestId` is over the binding (message, key, nonce). Responses are matched by `requestId` and `messageSha256`, never by signature. |
| 3 | Hedged signing | No test compares two signatures (`two_remote_signatures_over_one_wrapper_both_verify`). Each request has a fresh nonce. The contract requires the service to sign hedged (3.1). |
| 4 | Constant time, zeroize, Debug | `RemoteSecret` holds `Zeroizing<String>`; header values are `Zeroizing`; `Debug` is redacted (`bearer_token_never_appears_in_debug_or_error_text`, `remote_secret_is_zeroizing`). The client compares no secret or MAC; the token is compared by the service. |
| 5 | Fail closed | Every refusal in 3.1 returns `Err` with no request sent or no signature returned: message kind, role, size, preflight, binding, length, local verification. No fallback transport or backend exists. |
| 6 | Negative test per property | Row 4 and row 9 tests; preflight, replay, downgrade, wrong key, wrong wrapper, secret tests in section 7. |
| 7 | Illegal states unrepresentable | No public backend type; `connect` returns `RoleSigner` only (compile-fail doctests); `AuthorityRole` is the closed w1b enum; the message kind is derived from `SigningMessage`, not from a string. |
| 8 | No TOCTOU between verify and use | The `SigningWrapper` (or exempt slice) that is sent is the value verified; the response's message bytes are never read back; the outcome key is the pin. |
| 9 | Replay, downgrade, confused deputy | Replay: per-request nonce in `requestId` (`response_with_another_request_id_is_refused`). Downgrade: no `algorithm`, `deny_unknown_fields`, exact `sig1.` length (`response_with_an_algorithm_member_is_refused`, `ed25519_length_signature_text_is_refused`). Confused deputy: the client refuses a wrapper outside the role before sending (row 9), and refuses a signature by another key or over another wrapper. |

## Steward read (2026-12-12)

Accepted, with decisions 1 to 5 confirmed. Part A is released to a worker at its wave 3 row.
- **Part B is unblocked.** The role table is ruled (`role-table-ruled.md`, 34 roles). The worker maps each of the 19 hosted signing roles to an `AuthorityRole` from that table. A hosted role whose ids were all deleted is removed, not mapped. Any role the table cannot place comes back to the steward.
- **Vault Transit deletion** is a visible cut. It joins OWNER-QUESTIONS item 19.
- **Error mapping.** A network or service fault must not surface as `InvalidSignature` (finding 6). Add the variants `Transport` and `ServiceRefused`, and the test `network_fault_is_not_reported_as_invalid_signature`.
- **Request binding.** The reply is bound to its request by a 32-byte client nonce that the reply echoes. Test: `reply_for_another_request_is_refused`.
