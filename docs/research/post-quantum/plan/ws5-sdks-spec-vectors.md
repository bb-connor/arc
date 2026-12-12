# WS5: SDKs, bindings, wire schemas, protocol spec and conformance vectors

Planned against arc `origin/main` `2949907fc5`. Paths are relative to `/Users/connor/backbay/chio/arc` unless a satellite is named.

Evidence labels: **[V]** I read it at the cited path:line. **[A]** a sub-agent read it at the cited path:line on `origin/main`; I did not re-read it. **[I]** inferred. **[W]** read on a primary web page on 2026-12-11 by a research sub-agent.

This plan is written against the suite WS1 fixed in `ws1-core-suite.md` (orchestrator ruling of 2026-12-11), not the brief's provisional one:

- ML-DSA-87 only (public key 2,592 B, signature 4,627 B), pure, hedged, **empty context**.
- **Signing wrapper v2, 152 bytes**: `"chio.signing-wrapper.v2\0"` (24) ‖ SHA-512(utf8(schema_id)) (64) ‖ SHA-512(canonical_body) (64).
- Text encoding `pk1.<base64url-nopad>` (3,460 characters) and `sig1.<base64url-nopad>` (6,175). Seeds, digests and key ids stay lowercase hex.
- `KeyId` = SHA-256(`"chio.key-id.v1\0"` ‖ kind byte ‖ key bytes), 64 hex. Signed bodies carry key ids; full keys travel in an unsigned `keys` side table or a key directory.
- SLH-DSA-SHA2-256s "root seal" (`rpk1.`, `rsig1.`; 64 B key, 29,792 B signature) is mandatory on key-directory roots, sealed checkpoint heads and release manifests.

---

## 0. Findings that change the assumed scope

1. **The signing-wrapper gap does not exist on arc.** The brief and the inventory say the native SDKs sign canonical JSON directly. On arc `origin/main` every one of them builds and signs the same 88-byte v1 wrapper as the core:
   - Core: `crates/core/chio-core-types/src/crypto/wrapper.rs:18-21,79-90` [V]; it refuses an unregistered schema id (`:36-38`).
   - TS: `sdks/typescript/chio-ts/src/invariants/crypto.ts:121-146` [V]; DPoP signs the wrapper under `chio.dpop_proof.v1` (`src/dpop.ts:139`) [V].
   - Python: `sdks/python/chio-py/src/chio/invariants/signing.py:66-93,103-119` [V].
   - Go: `sdks/go/chio-go/invariants/signing.go:43-84,99-123` [V].
   - The k8s webhook rebuilds the wrapper itself (`sdks/k8s/webhooks/capability.go:255-256`) [A]; chio-bedrock documents it (`receipt.py:126`) [A].
   - The registered-id list is generated into all three SDKs from the Rust constant (`xtask/src/codegen/signed_ids.rs:10-13`) [V].
   The gap is real only in the stale chio mirror and in four spec and doc surfaces that still say "signature over canonical JSON" (section 7). SDK work is therefore a move from wrapper v1 to v2 plus a primitive swap; the wrapper concept is already everywhere.
2. **A capability token does not fit in an HTTP header.** `X-Chio-Capability` carries the whole token (`spec/HTTP-SUBSTRATE.md:481-483`; `crates/protocol/chio-tower/src/evaluator.rs:328`; `sdks/go/chio-go-http/sidecar.go:70`, `helpers.go:87`, and a `chio_capability` query parameter at `chio.go:110`) [V]. WS1's size table gives 6.3 KB for a root token and 12.6 KB at depth 1, before the key table. Common header limits are 8 to 16 KB. WS1 flagged this as unverified; it is verified here and needs a protocol change (section 1.6).
3. **The mobile hardware keys are dead code.** `sdks/swift/Sources/Chio/Keystore.swift:23-57` and `sdks/jvm/chio-kernel-mobile/.../Keystore.kt:21-63` create P-256 keys that nothing calls and nothing signs with; receipt signing takes a host-supplied seed [A]. Section 1.4 is new work, not a port.
4. **Only two implementations can reproduce a signature byte for byte.** Signing is hedged. pyca `cryptography` and Node have no deterministic option or `rnd` input; Go has `SignDeterministic`; the core has the `kat` feature [W; WS1 §1.6]. The Python vector generator therefore cannot emit signature bytes (section 1.8). This answers WS7's open question at its line 208.
5. **SLH-DSA verification is not available first-party in Python or Go.** Node has it from 24.8; .NET 10 has it; pyca 51.0.1, the Go 1.27 standard library, CryptoKit, Android Keystore and the JDK do not [W]. Section 1.3 says what follows for sealed artifacts.
6. **The spec contradicts itself on the `algorithm` member** (PROTOCOL §4.5 forbids it; the IETF draft and SECURITY §2.13 require or allow it) [A]. The rewrite resolves it by removal.

---

## 1. Target design

### 1.1 Signing input

Every SDK exposes exactly one function that builds signed bytes: `signingInput(schemaId, canonicalJson)` → the 152-byte v2 wrapper. The prefix, the digest function and the length are three constants in one file per SDK (`crypto.ts`, `signing.py`, `signing.go`, core `wrapper.rs`), next to the key, signature and label constants; nothing else in the SDK names 152, SHA-512 or the prefix. It refuses a schema id outside the generated registered list. Nothing else constructs signed bytes. Exempt formats (JWS signing input, DSSE PAE) are not exposed by the SDK invariants modules; DSSE `sig` stays standard base64 without a label (WS3).

The empty context is a hard portability requirement for this workstream, independent of WS1's reasons. The JDK public API has no context parameter (JEP 497 non-goal) [W]. Android Keystore ML-DSA documents none [W]. Bun's `node:crypto` rejects `context` and Deno's WebCrypto is reported to reject a non-empty one [W]. A non-empty context would make Android hardware keys and JVM-native signers impossible.

### 1.2 Encodings and decoding rule

| Value | Text form | Exact length | JSON Schema pattern |
|---|---|---|---|
| Public key | `pk1.` + base64url(2,592 B) | 3,460 | `^pk1\.[A-Za-z0-9_-]{3456}$` |
| Signature | `sig1.` + base64url(4,627 B) | 6,175 | `^sig1\.[A-Za-z0-9_-]{6169}[AQgw]$` |
| Root public key | `rpk1.` + base64url(64 B) | 91 | `^rpk1\.[A-Za-z0-9_-]{85}[AQgw]$` |
| Root seal signature | `rsig1.` + base64url(29,792 B) | 39,729 | `^rsig1\.[A-Za-z0-9_-]{39722}[AEIMQUYcgkosw048]$` |
| Key id, seed, digests | lowercase hex | 64 | `^[0-9a-f]{64}$` |

The final character classes encode "trailing bits are zero", so the schema itself rejects non-canonical base64url [I: arithmetic from the byte lengths; WS1 to confirm the patterns].

Decoding rule, identical in every implementation: check the label, then the exact character count, then the alphabet and trailing bits, then decode. No padding, no standard-base64 alphabet, no `0x`, no case folding. Today the SDKs normalise `0x` and case (`crypto.ts:36-38`, `signing.py:14-15`) [V]; that tolerance goes. A 64-hex Ed25519 key, a 128-hex signature, `p256:…`, `p384:…` and `hybrid:…` all fail the label check and return `invalid_public_key` or `invalid_signature`. The codes `unsupported_algorithm` and `signature_algorithm_mismatch` are deleted from the SDK error enums: there is no algorithm to be unsupported.

### 1.3 Per-SDK cryptography source

Rule: an SDK either binds the Rust core or calls a first-party platform implementation (the runtime's standard library or its bundled crypto library). No third-party pure-language implementation. Every path passes the same vectors.

| SDK | Source | Minimum | Why, and what was rejected |
|---|---|---|---|
| TS `chio-ts` (Node) | `node:crypto` ML-DSA and SLH-DSA | Node ≥ 24.15 | ML-DSA landed in 24.6 (JWK `AKP` import), SLH-DSA in 24.8, `raw-public`/`raw-seed` for both in 24.15; all need OpenSSL ≥ 3.5; Node 22 LTS has none [W]. Keeps the package at zero runtime dependencies (`package.json` has none; `engines.node` is `>=22` at `:43`) [V]. Rejected `@noble/post-quantum` 0.8.0, which WS1 lists as an option: its README says it is not independently audited, does not claim constant time, and uses floating point in ML-DSA kernels [W]. |
| TS browser, edge, deno, workers | wasm over `chio-kernel-browser` (Rust core, RustCrypto `ml-dsa`/`slh-dsa` per WS1), as today (`sdks/typescript/scripts/build-wasm.sh:236-259`) [A] | any wasm runtime | WebCrypto ML-DSA is stable only in Chromium 155+; Firefox and Safari have not shipped; Workers needs an opt-in flag; no runtime has WebCrypto SLH-DSA [W]. Bun and Deno users take this package, not `chio-ts`. Size budgets in `scripts/size-budget.json` [A] must be re-measured. |
| Python `chio-py` | `cryptography` ≥ 48 (`hazmat.primitives.asymmetric.mldsa`; `MLDSA87PrivateKey.from_seed_bytes`, `sign(data, context=None)`) | Python ≥ 3.11 | Replaces `pure25519` (`pyproject.toml:24`) [V]. Version 47 supports only AWS-LC and BoringSSL builds; 48 is the first whose official wheels carry it (OpenSSL ≥ 3.5) [W], so WS1's and WS7's "47+" should read 48. Rejected pyo3 for the base package (adds a wheel matrix to a pure-Python package), `dilithium-py`, `pqcrypto`, `liboqs-python`. |
| Python `chio-bedrock`, `chio-temporal` tests | call `chio-py` | | They hand-roll Ed25519 with `cryptography` (`chio_bedrock/receipt.py:297-350`, pin `>=42,<47` at `pyproject.toml:26`; `chio-temporal/tests/test_kernel_golden_vector.py:17-146`) [A]. One Python implementation, not three. |
| Go `chio-go` | standard library `crypto/mldsa` | Go 1.27 | `go.mod` says `go 1.26.9` and has no dependencies [V]; it stays dependency-free. Rejected `cloudflare/circl` (no audit statement) [W]. |
| k8s webhook | imports `chio-go/invariants` | Go 1.27 | It carries its own Ed25519 verify and wrapper (`webhooks/capability.go:5,255-307`) [A]. Importing the dependency-free `chio-go` removes the second Go implementation. |
| C++ `chio-cpp`, `chio-cpp-kernel`, Lambda extension | Rust core via `chio-bindings-ffi`, `chio-cpp-kernel-ffi`, path deps | | Unchanged strategy. |
| .NET, JVM server, Drogon, `chio-go-http`, TS http packages, `chio-sdk-python`, `chio-lambda-python` | sidecar HTTP; keys and signatures are opaque strings | | No local crypto is added. .NET `MLDsa` is unsupported on Apple, Android and browser targets [W]. |
| Swift, Kotlin/Android, Expo | uniffi over `chio-kernel-mobile` for verification and software signing; the platform key API for hardware signing (1.4) | iOS/macOS 26; Android API 37 for hardware keys | |

**Sealed artifacts (root seals).** Verifying a key-directory root or a sealed checkpoint head needs SLH-DSA. Surfaces that can do it first-party: everything on the Rust core (CLI, sidecar, wasm, FFI, mobile) and `chio-ts` on Node. `chio-py` and `chio-go` cannot. Decision: `chio-py` and `chio-go` do not export sealed-artifact verification at all. They verify receipts, capabilities, delegation chains, DPoP proofs and unsealed checkpoints with inclusion proofs, and they resolve keys from a caller-supplied key set. A function that accepted a sealed head after checking only its ML-DSA signature would be the `root_seal_stripping` threat WS7 defines. Users who need seal verification from Python or Go call the sidecar or CLI. Revisit when pyca or the Go standard library ships SLH-DSA. Rejected: `circl/sign/slhdsa` in Go and a pyo3 extra in Python, each a second supply chain for one function.

ML-DSA implementations in the end state: aws-lc-rs and RustCrypto `ml-dsa` (core, WS1), OpenSSL (Node, Python), Go standard library, CryptoKit and Android KeyMint (signing only).

### 1.4 Mobile key design

Facts [W]. CryptoKit has `MLDSA87` and `SecureEnclave.MLDSA87` on iOS, macOS, watchOS, tvOS and visionOS 26.0+ with `signature(for:context:)`; Apple documents no hardware requirement. Android 17 (API 37) adds `KeyProperties.KEY_ALGORITHM_ML_DSA_87` in AndroidKeyStore on devices with KeyMint ≥ 5 (`FEATURE_HARDWARE_KEYSTORE >= 500`), TEE only: "StrongBox implementations do not support ML-DSA". App Attest (P-256), Android key attestation (RSA-4096 and P-384 roots) and Play Integrity (ES256) are classical.

Three custody levels, reported as `key_protection`:

1. `hardware`: a non-exportable ML-DSA-87 key in the Secure Enclave (`SecureEnclave.isAvailable`) or the Android TEE (API 37, KeyMint ≥ 5). The Rust core computes the 152-byte signing input; the platform signs it with an empty context; the core verifies the result under the key and attaches it. This is WS1's remote-`Signer` contract (152 bytes in, 4,627 bytes out, client verifies) applied to a device.
2. `hardware_wrapped`: a software ML-DSA-87 key. The core generates the 32-byte seed; it is stored encrypted under a hardware-held symmetric key. Android: an AES-256-GCM AndroidKeyStore key, StrongBox when present, else TEE, non-exportable. Apple (simulator or no enclave): a Keychain item with `…ThisDeviceOnly` and a `SecAccessControl`, which rests on device-bound class keys. The seed is unwrapped into core memory for one signature and zeroised. Rejected: ECIES to a Secure Enclave P-256 key, the usual iOS pattern, because it wraps the seed under a classical public-key scheme.
3. `software`: tests only; refused in release builds.

Apple packages set their minimum OS to 26, so `hardware` is the normal Apple path. Android keeps a lower `minSdk` and uses `hardware_wrapped` on devices without KeyMint 5.

What attestation proves (WS6 owns verification). The attestation challenge is `SHA-256("chio.device-key-binding.v1\0" ‖ key_id ‖ server_nonce)`. App Attest and Play Integrity then bind an app instance and device verdict to that key id. On Android `hardware`, the key's own attestation chain also states that the key lives in the TEE. For `hardware_wrapped` nothing attests custody (symmetric keys have no attestation certificate [I]), so `key_protection` is a self-report. All three attestation systems are classically signed and not ours to change. Residual risk: an attacker who can forge P-256, P-384 or RSA signatures in real time can forge a device verdict. Attestation is therefore short-lived admission evidence only; no receipt, capability or DPoP check depends on it.

Deleted: the P-256 `createSigningKey`/`loadSigningKey` helpers in `Keystore.swift` and `Keystore.kt` [A].

### 1.5 Public API

One vocabulary in every SDK. No name contains an algorithm; there is no algorithm parameter. Signing takes a `Signer`, not a seed, so hardware keys, remote signers and tests share one path.

```
Seed       = 64 lowercase hex chars (32 bytes, FIPS 204 ξ)
PublicKey  = "pk1.…" (3,460 chars)        Signature = "sig1.…" (6,175 chars)
KeyId      = 64 lowercase hex chars
KeySet     = map KeyId -> PublicKey, built from a `keys` list; every entry is re-hashed on insert
Signer     = { keyId(): KeyId; publicKey(): PublicKey; sign(input: 152 bytes) -> 4,627 bytes }

generateSeed() -> Seed                      publicKeyFromSeed(seed) -> PublicKey
keyId(publicKey) -> KeyId                   seedSigner(seed) -> Signer
isValidPublicKey(s) / isValidSignature(s) / isValidKeyId(s) -> bool
signingInput(schemaId, json) -> bytes
signJson(schemaId, json, signer) -> { schema_id, canonical_json, key_id, signature }
verifyJson(schemaId, json, publicKey, signature) -> void | error
verifyReceipt(receipt, { keys: KeySet, trustedSigners: KeyId[] }) -> ReceiptVerification
verifyCapability(capability, now, { keys: KeySet, trustedIssuers?: KeyId[], maxDelegationDepth? }) -> CapabilityVerification
verifyCheckpointInclusion(checkpoint, leaf, proof, { keys }) -> void | error      // unsealed
verifySealedCheckpoint(checkpoint, seal, { keys, rootKeys }) -> void | error      // core-backed and chio-ts only
signDpopProof(params, signer) -> DpopProof  verifyDpopProof(proof, expectations, { keys }) -> void | error
```

A key missing from the `KeySet` is `unknown_key`; a table entry whose hash is not its id is `invalid_public_key`. Trust is pinned by key id.

Per language (current anchors; every removed name ends in `Ed25519` or `_ed25519`):

- **TS** (`crypto.ts:89,98,111,135`; `signing.ts:26`; `invariants/index.ts:33,35`) [V]: the camelCase names above. Result shapes of `verifyCapability` (`capability.ts:243`) and `verifyReceipt` (`receipt.ts:289`) [V] keep their members; `kernel_key`-style members become key ids. The ECDSA code and SPKI prefixes (`crypto.ts:15-34,148-160,221-260+`) [V] are deleted.
- **Python** (`signing.py:81,85`; `invariants/__init__.py:29-58`) [V]: `public_key_from_seed`, `key_id`, `seed_signer`, `signing_input`, `sign_json`, `verify_json`, `verify_receipt`, `verify_capability`, `sign_dpop_proof`.
- **Go** (`signing.go:14,22,27,56,65,91`) [V]: `IsValidPublicKey`, `IsValidSignature`, `PublicKeyFromSeed`, `KeyID`, `SigningInput`, `SignJSON(schemaID, input string, signer Signer)`, `VerifyJSON`; `VerifyCapability*` and `VerifyReceipt*` (`capability.go:197-259`, `receipt.go:157-262`) [V] gain a `KeySet` argument.
- **C ABI** (`crates/sdk/chio-bindings-ffi/src/lib.rs:277,286`; header `include/chio/chio_ffi.h:123,125`) [A]: `chio_public_key_from_seed`, `chio_key_id`, `chio_signing_input`, `chio_sign_json`, `chio_attach_signature`; `CHIO_FFI_ABI_VERSION` goes to 2 (`:14`) [A].
- **C++** (`sdks/cpp/chio-cpp/include/chio/invariants.hpp:19-20`; `features.hpp:49,57`; `dpop.hpp:23`) [A]: `public_key_from_seed`, `sign_json`; `KeyProvider::ed25519_seed_hex()` becomes `KeyProvider::signer()`.
- **wasm** (`crates/kernel/chio-kernel-browser/src/wasm.rs:126-239`; `pure.rs:439-445`) [A]: `sign_receipt`, `verify_capability`, `verify_receipt`, `mint_signing_seed_hex` keep their names; add `signing_input`, `attach_signature`, `key_id`, `verify_sealed_checkpoint`; `verify_capability(token_json, authority_pub_hex)` takes a key id and a keys list.
- **uniffi** (`crates/kernel/chio-kernel-mobile/src/chio_kernel_mobile.udl:47-79`; `src/lib.rs:489-505,547-640`) [A]: `sign_receipt(body, signing_seed_hex)` stays for software keys; add `receipt_signing_input(body) -> bytes`, `attach_receipt_signature(body, public_key, signature)` and `device_key_binding_challenge(key_id, nonce)`.
- **Sidecar clients**: no signature change; docstrings and placeholder literals change (`"0"*64`/`"0"*128` in `chio-temporal/interceptor.py:936-937`; `"d".repeat(64)` in JVM tests) [A].

### 1.6 Capability and proof transport over HTTP

Rule: a full capability token or DPoP proof travels in a request body or a framed message, never in a header or query string.

- `X-Chio-Capability` carries a **capability id**: the 64-hex SHA-256 of the token's canonical JSON. The sidecar resolves it from tokens it issued, or from a token the client presented once through `POST /v1/capabilities/present` (body: `{ token, keys }`; response: id and expiry). An unknown id is a deny. The `chio_capability` query parameter is deleted.
- HTTP-SUBSTRATE already allows `capability_id` in `ChioHttpRequest` (`:482-483`) [V], so this narrows an existing option to the only one.
- The k8s pod annotation that carries a token (`sdks/k8s/webhooks/server.go:124`) [A] keeps the full token and key table (annotations allow 256 KiB in total) with an explicit 128 KiB cap; `server.go:54,81` gets a bounded read in place of `io.ReadAll` [A].
- **Kubernetes, ruled 2026-12-11 (card `w7-k8s-webhook-mldsa-verifier`, SDK wave).** The token stays in the pod template annotation; no handle. The Go admission webhook (`sdks/k8s/webhooks/capability.go`) is a second capability verifier with Ed25519 written in: at the cutover it verifies ML-DSA-87 and resolves key ids against `TrustedKernelKeys` (`pk1.` values). The card also: refuses a `chio.world/capability-token` annotation larger than `MAX_CAPABILITY_BYTES` (64 KiB; this replaces the 128 KiB figure above); changes `chio.world/subject-public-key` (`job_reconciler.go:642-647`) from 64 hex to the new key form; replaces truncation of the `chio.world/receipt` annotation at 32 KiB (`job_reconciler.go:505-524`) with "omit and flag", so a cut signed object is never forwarded; adds tests for an oversize token and a chained token. Sizes: a minted root token is about 14 KB with full keys (about 7.5 KB with key ids), each delegation link about 13.4 KB (6.6 KB), a receipt about 12 KB; expected pod total about 26 KB of 262,144. Docs sentence the card must add to `sdks/k8s/controller/README.md` (accepted residual): the annotation is readable by anyone who can read pods or jobs in the namespace, admission checks the token's signature and scope but not possession of the subject key, so a copied token admits a pod within the token's scope, and RBAC on pod and job read is the only control. Unverified, unrelated to the migration: whether the controller's patch of `spec.template` annotations succeeds on a Job that is not suspended.
- Rejected: raising header limits (proxies and load balancers are not ours) and compression (a signature is incompressible).

WS2 owns the kernel side of `present`; WS5 owns the spec text, SDK middlewares and vectors.

### 1.7 Schemas, bounds and generated types

- **Patterns.** One file, `spec/schemas/chio-crypto/v1/encodings.schema.json`, defines `publicKey`, `signature`, `rootPublicKey`, `rootSignature`, `keyId` and `keys` (array of `publicKey`, unique) from the table in 1.2. Every member `$ref`s it. Cross-file `$ref` already works in the pipeline (`capability/token.schema.json:89`) [V]. Today patterns are inlined: 87 files under `spec/schemas` contain `hybrid:`, 89 contain `p256:`, 131 contain `{128}` [V, grep counts]. `spec/schemas/signature.v1.json:11,16` [V] is deleted.
- **Key fields become key ids.** `kernel_key`, `issuer`, `subject`, `delegator`, `delegatee` and similar become `$ref keyId`; their 64-hex shape is the same as today's Ed25519 key text, so the gate below must check `$ref`s, not lengths. Transport envelopes gain `keys`.
- **Removed members.** `algorithm` enums in `federation/bilateral-signature-slice.schema.json`, `security/key-log-event-body-v1.schema.json`, `security/tool-manifest-v1.schema.json` and three key-log examples [V, file list]; `crypto_floor` in `kernel/session-compliance-certificate.schema.json:9,19` and its example [V]. The Rust types are WS2's and WS3's; schema and type change in one PR.
- **Removed flag.** `accepts_hybrid_signatures` (`crates/core/chio-core-types/src/capability/features.rs:15-16`; `spec/PROTOCOL.md:593`) [V]. No replacement.
- **Bounds.** `crypto/wire.rs:16-26` [V] derives `MAX_KEY_WIRE_BYTES` and `MAX_SIGNATURE_WIRE_BYTES` from hybrid overhead, a P-384 half and ML-DSA-65. New bounds are the exact lengths of 1.2: the limit and the only accepted length are the same number. `tests/crypto_wire_bounds.rs:15-23` [V] loses its hybrid and classical strings and asserts for each of the four types: length −1 and +1, empty, wrong label, another type's label, padding, `+` or `/`, non-zero trailing bits, a hex-encoded key of the right byte length, and 64-hex and 128-hex classical values; all rejected before any decode allocation. WS1 owns the file; the same table is mirrored in the negative vectors and in TS, Python and Go tests.
- **Body limits.** Binding JSON input caps are 1 MiB (`chio-binding-helpers/src/lib.rs:24`, `wasm.rs:41`, `chio-kernel-mobile/src/lib.rs:349`, `chio-cpp-kernel-ffi/src/lib.rs:386`) [A]; sidecar bodies are 8 to 10 MiB (`chio-tower/src/service.rs:20`, `chio-api-protect/src/proxy/input.rs:6`) [V]. A depth-8 capability with its key table is about 91 KB and a sealed checkpoint 46 KB (from WS1's table), so no cap moves. Two unbounded reads get caps: the k8s webhook and the Lambda extension (`main.rs:338`) [A].
- **Sidecar shapes.** `/v1/receipts/verify` and `/chio/verify` (`chio-api-protect/src/proxy/router.rs:62,93`) [V], `/v1/capabilities{,/validate,/attenuate,/mint,/release}`, `/v1/caller/{start,report}`, `/v1/evaluate`, `/v1/receipts` [A]: key members become key ids; requests that carry an artifact for verification gain an optional `keys` list (the sidecar falls back to its key directory); responses that return an artifact include `keys`. One new route: `POST /v1/capabilities/present`.
- **Regeneration pipeline**, in order, all from `spec/schemas/chio-wire/v1` (`xtask/src/codegen/mod.rs:13,62-73`) [V]:
  1. `cargo xtask codegen --lang rust` → `crates/core/chio-core-types/src/_generated/chio_wire_v1.rs`.
  2. `--lang ts` → `sdks/typescript/packages/conformance/src/_generated/index.ts` and `chio-ts/src/invariants/_generated/signed_artifact_schemas.ts`.
  3. `--lang python` → `sdks/python/chio-sdk-python/src/chio_sdk/_generated/` (632 files, 68 with key patterns) [A] and `chio-py/.../_generated_signed_artifact_schemas.py`.
  4. `--lang go` → `sdks/go/chio-go-http/types.go` and `chio-go/invariants/signed_artifact_schemas_gen.go`.
  5. `scripts/capture-wrapper-bodies.sh`, then `scripts/gen-signed-artifact-schemas.py` (its examples embed keys) [V, script header].
  6. `spec/schemas/MANIFEST.sha256`, `spec/wire-schemas.lock`; then uniffi Swift (`sdks/swift/Sources/chio_kernel_mobile/chio_kernel_mobile.swift`), the cbindgen headers, and the LFS xcframework via `scripts/build-ios-framework.sh` [A].

### 1.8 Vectors and conformance

One directory, `tests/bindings/vectors/`, frozen by `MANIFEST.sha256` (`xtask/src/vectors.rs:9-10`) [V]. One entry point: WS7's `cargo xtask regen-signed`, which wraps today's `cargo xtask gen signed-fixtures` (`xtask/src/signed_fixtures.rs:1-8,122-200`) [V].

**Who produces signature bytes.** The Rust core under feature `kat` signs deterministically and is the only writer of signatures in vectors. Two independent checks replace the old "Python regenerates every byte" contract (`scripts/gen-signing-wrapper-vectors.py:8-12`) [V]:
- the Python script regenerates everything except signatures byte for byte (wrapper v2 bytes, public keys from seeds, key ids, commitments) and verifies every signature with OpenSSL;
- a Go test reproduces every signature byte for byte with `SignDeterministic`.

| File | Content | Source |
|---|---|---|
| `mldsa/kat/v1.json`, `slhdsa/kat/v1.json` | keyGen, sigGen (deterministic, and hedged with given `rnd`), sigVer for ML-DSA-87; sigVer for SLH-DSA-SHA2-256s | NIST ACVP `usnistgov/ACVP-Server` `gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204` and the FIPS 205 sets, pinned by commit and file SHA-256; Wycheproof `testvectors_v1/mldsa_87_{verify,sign_seed}_test.json` [W]. Replaces the shape in `crates/core/chio-core/tests/pq_kats.rs:11-27` [V] and lives here so SDKs can read it. |
| `keyid/v1.json` | public key → key id, each kind byte | new |
| `signing/wrapper/v1.json` | every registered schema id: body, 152 input bytes, seed, public key, key id, signature | Rust `kat` generator; Python and Go checks |
| `signing/v1.json`, `receipt/v1.json`, `receipt/committed/v1.json`, `capability/v1.json`, `manifest/v1.json` | same case ids as today, new bodies and signatures, with `keys` | `chio-binding-helpers/tests/vector_fixtures.rs` generators |
| `capability/delegation/v1.json` | chains of depth 1, 2 and the maximum; attenuation; one bad link at each position; key-table cases | new |
| `checkpoint/v1.json` | signed checkpoint, leaf, inclusion and consistency proofs; a sealed head with its root seal | new; bodies from WS2 |
| `dpop/v1.json` | proof, expectations, accept and reject cases; replaces `tests/bindings/fixtures/dpop-authority-v1.json` | new |
| `negative/v1.json` | each case names the exact error code | new |

Negative cases: a valid signature under another registered schema id; an unregistered schema id; **a valid ML-DSA-87 signature over the 88-byte v1 wrapper**; one flipped bit in body, key, signature; a signature under another key; every encoding case of 1.7; non-canonical bodies (reordered members, whitespace, duplicate member, non-shortest number); a 64-hex Ed25519 key and 128-hex signature; `p256:`, `p384:` and `hybrid:` strings; a body with an `algorithm` member (unknown member); a key-table entry that does not hash to the referenced id; a missing key; a sealed head with the seal removed, mismatched or taken from another head; the Wycheproof malformed-signature classes. Classical material maps to `invalid_public_key` or `invalid_signature`. A CI check asserts that no vector expects an "unsupported" code.

Consumers: `chio-binding-helpers`, `chio-bindings-ffi` and `chio-kernel-browser` tests; `chio-ts/test/vectors.test.ts:35-377` [V]; `chio-py/tests`; `chio-go` tests; `chio-cpp/tests/sdk_tests.cpp:158-258` [A]; the k8s webhook tests; `spec/ietf/tools/render_vectors.py` (draft appendices) [A]; chio-world's `arc:sync` [A]. WS3 publishes its certificate and roster vectors into the same directory.

**Source of truth.** arc `tests/bindings/vectors/` is the only corpus. The in-repo `crates/tooling/chio-conformance` is the Rust runner for scenario corpora and cross-language peers (`README.md:1-6`, `peers.lock.toml`) [V]; its `tests/vectors_oracle.rs` and `vectors_schema_pair.rs` gate the corpus. The satellite `chio-conformance` repo is unrelated in content: a black-box TypeScript harness for `@chio/bridge` with 12 tests and 5 policy fixtures, no copied vectors and no sync script [A]. It is a consumer and must not grow vectors. WS7's rollout line 163 labels it "(vectors)"; that is wrong. The shared name is a standing confusion; recommend renaming the satellite `chio-bridge-conformance` (Connor's call).

---

## 2. What gets deleted

- **Dependencies:** `pure25519` (`sdks/python/chio-py/pyproject.toml:24`) [V]; `crypto/ed25519` in `sdks/go/chio-go/invariants/signing.go:4` [V] and `sdks/k8s/webhooks/capability.go:5` [A]; direct `cryptography` use in chio-bedrock (`pyproject.toml:26`) and chio-temporal dev deps (`:38`) [A]; `ed25519-dalek` in `sdks/lambda/chio-lambda-extension/Cargo.lock:711` [A]. No TS package depends on noble or tweetnacl [A]. Satellites: `@noble/ed25519` (chio-world `package.json:64`), `pynacl` (chio-showcase `pyproject.toml:8`; chio-examples `agent-commerce-network/pyproject.toml:11`) [A].
- **Code:** ECDSA and prefix dispatch in the native SDKs (`crypto.ts:15-34,148-260+`; `signing.py:39-43,104-115`; `signing.go:102-114,142-149`) [V]; hex normalisation of keys; the webhook's private wrapper and verify [A]; `Keystore.swift`/`Keystore.kt` P-256 helpers [A].
- **Names:** every `*Ed25519`/`*_ed25519` export in 1.5. **Error codes:** `unsupported_algorithm`, `signature_algorithm_mismatch`.
- **Wire:** `algorithm` members, `crypto_floor`, `accepts_hybrid_signatures`, all `p256:`/`p384:`/`hybrid:` patterns, `spec/schemas/signature.v1.json`, the `chio_capability` query parameter, full tokens in `X-Chio-Capability`.
- **Vectors and tests:** `crates/core/chio-core/tests/golden/hybrid_signature_v1.json` and `hybrid_canonical_roundtrip.rs` [V, listing]; `tests/bindings/fixtures/dpop-authority-v1.json`; `*-unknown-algorithm` cases in `spec/vectors/recovery/v1/authority-contracts.json:643-674` [A].
- **Spec:** PROTOCOL §4.4 hybrid text, the §6 three-algorithm table, the hybrid negotiation flag; the IETF "Signature Suites" section and IANA suite registry; SECURITY §2.13 as written; registry rows `claim.signature.hybrid_pq`, `manifest.signature.hybrid_pq`, `theorem.signature.hybrid_soundness` [A].

---

## 3. Change list (ordered)

"WS1-core" means WS1 items 2 to 6: suite module, `KeyId`, `Signer`, wrapper v2, the `kat` signer.

| # | Item | Files (anchors) | Size | Depends on |
|---|---|---|---|---|
| 1 | Encodings schema and codemod: add `chio-crypto/v1/encodings.schema.json`; replace inline patterns with `$ref`; key fields to `keyId`; add `keys`; delete `signature.v1.json`, `algorithm`, `crypto_floor` | `spec/schemas/**` (WS7 counts 388 files with such a pattern), `registry.json`, `MANIFEST.sha256`, `spec/wire-schemas.lock` | L, mechanical | WS1 patterns; WS2 body shapes |
| 2 | ACVP and Wycheproof import for ML-DSA-87 and SLH-DSA-SHA2-256s, pinned by hash | `tests/bindings/vectors/{mldsa,slhdsa}/kat/`, `crates/core/chio-core/tests/pq_kats.rs` (moves), `xtask/src/signed_fixtures.rs` (new step) | S | none; start now |
| 3 | Python cross-check rewritten: wrapper v2, key ids, verify-only for signatures; drop Ed25519 and ECDSA | `scripts/gen-signing-wrapper-vectors.py:28-31,53-66`, `…requirements.txt` (pin an exact `cryptography` ≥ 48) | M | WS1-core text |
| 4 | Rust binding crates: rename exports; add `signing_input`, `attach_signature`, `key_id`, key-set arguments; ABI 2; regenerate headers | `crates/sdk/chio-binding-helpers/src/signing.rs:24-71`, `lib.rs:43-44`, `receipt.rs:60-116`, `capability.rs:39,63`; `chio-bindings-ffi/src/lib.rs:14,277-397,722-725`; `chio-cpp-kernel-ffi/src/lib.rs:19,519-549`, header `:83,92`; `chio-kernel-browser/src/pure.rs:7,148-201,439-445`, `wasm.rs:114-246`; `chio-kernel-mobile/src/lib.rs:93,489-505`, `.udl:47-79` | M | WS1-core |
| 5 | Regenerate signed vectors with the `kat` signer; add `keyid`, `capability/delegation`, `dpop`, `checkpoint`, `negative`; freeze | `crates/sdk/chio-binding-helpers/tests/vector_fixtures.rs:47-67,225,351-353`; `xtask/src/signed_fixtures.rs:122-200`, `vector_seeds.rs:22-23` | L | 3, 4; WS2 bodies |
| 6 | Codegen for all targets | pipeline in 1.7 | M | 1 |
| 7 | `chio-ts`: `node:crypto`, new API, `Signer`, `KeySet`, strict decoding, seal verify, `engines >=24.15` | `src/invariants/crypto.ts` (whole file), `signing.ts:1-51`, `capability.ts:243-270`, `receipt.ts:289-334`, `index.ts:31-35`, `errors.ts:7`, `src/dpop.ts:5-7,45,103-139`, `package.json:43`, `test/vectors.test.ts` | M | 5 |
| 8 | `chio-py`: `cryptography` ML-DSA, new API; chio-bedrock and chio-temporal call it | `src/chio/invariants/signing.py` (whole file), `capability.py:165-216`, `receipt.py:16,211-277`, `__init__.py:29-58`, `pyproject.toml:24`; `packages/chio-bedrock/src/chio_bedrock/receipt.py:126,297-350`, `client.py:31,70`; `chio-temporal/tests/test_kernel_golden_vector.py` | M | 5 |
| 9 | `chio-go`: `crypto/mldsa`, new API, `go 1.27`, deterministic-reproduction test; webhook imports it; controller key-id check | `sdks/go/chio-go/invariants/signing.go` (whole file), `capability.go:197-267`, `receipt.go:157-262`, `go.mod`; `sdks/k8s/webhooks/capability.go:5,255-307,565`, `server.go:54,81,124`, `admission_test.go`; `sdks/k8s/controller/internal/reconciler/job_reconciler.go:641-647` | M | 5 |
| 10 | C++: rename API, `KeyProvider::signer()`, DPoP | `sdks/cpp/chio-cpp/include/chio/invariants.hpp:19-35`, `features.hpp:49,57`, `dpop.hpp:23,39`, `src/dpop.cpp:103,137-138`, `src/features.cpp:105-162`, `tests/sdk_tests.cpp:211-258,491-529` | M | 4, 5 |
| 11 | wasm packages: rebuild, re-measure budgets, replace literal keys in tests | `sdks/typescript/packages/{browser,edge,deno,workers}/src/index.ts`, `scripts/size-budget.json`, `workers/test/worker.mjs:26-48`, `conformance/src/replay.ts:78-79`, `conformance/test/e2e/receipt-fixture.ts:6-76` | S | 4 |
| 12 | Capability-by-id transport in every HTTP client and middleware; delete the query parameter | `sdks/go/chio-go-http/{chio.go:110,helpers.go:87,sidecar.go:70}`, TS `node-http/src/sidecar-client.ts`, `chio-asgi`, `chio-sdk-python/src/chio_sdk/client.py:398-480`, .NET `ChioSidecarClient.cs`, JVM `SidecarPaths.kt:9-13`, `spec/HTTP-SUBSTRATE.md:476-483` | M | WS2 route |
| 13 | Mobile: device-key modules, binding challenge, Expo bridge, rebuild xcframework and AAR, minimum OS | `sdks/swift/Sources/Chio/{Keystore.swift,Chio.swift:18-22,AppAttest.swift:125-143}`, `Package.swift`, `Frameworks/**`; `sdks/jvm/chio-kernel-mobile/src/main/kotlin/dev/chio/kernel/{Keystore.kt,Chio.kt:19-20,PlayIntegrity.kt:20-31}`; `sdks/typescript/packages/mobile/**` | L | 4; WS6 |
| 14 | Sidecar-only SDKs: docstrings, placeholders, tests, READMEs | `chio-sdk-python/src/chio_sdk/client.py:380`, `models_supplemental.py:329-330`, adapter docstrings (chio-autogen `group_chat.py:118`, chio-crewai `crew.py:44`, chio-hermes `cli.py:111`, chio-langgraph `scoping.py:63`, chio-llamaindex `agent_runner.py:53`, chio-temporal `worker.py:86`) [A], `ChioClientHttpTest.kt:76,131` | S | 6 |
| 15 | Lambda extension: regenerate its lockfile, cap the body read | `sdks/lambda/chio-lambda-extension/Cargo.lock`, `src/main.rs:338,517-526` | S | WS1-core |
| 16 | Remaining fixtures: replay goldens, `spec/vectors/recovery/v1`, SDK feature matrix evidence | `tests/replay/{goldens,test-key.seed.README}`, `scripts/bless-replay-goldens.sh`, `xtask/src/recovery_authority_vectors.rs`, `tests/bindings/matrix/sdk-feature-matrix.json` | M | 5; WS2, WS7 |
| 17 | Spec and docs rewrite; IETF regeneration through `spec/ietf/Makefile` | section 7 | L | 1, 5; WS1 text |
| 18 | Gates | `scripts/check-sdk-parity.sh`, `check-bindings-parity.sh`, WS7's `check-sdk-crypto-deps.py`, new `scripts/check-no-classical-sdk.sh` | S | 7–10 |
| 19 | Satellites | section 8 | L in total | arc merged and mirrored |

Items 2 and 3 can start today. Items 7 to 10 run in parallel after 5.

---

## 4. Verification

- **Known answers.** The core, Node, Python, Go, wasm and C++ (through FFI) run `mldsa/kat/v1.json`: public key from seed and sigVer, including reject cases, everywhere; deterministic sigGen in the core and Go. Seal-capable surfaces run `slhdsa/kat/v1.json`.
- **Signature reproduction.** Go reproduces every vector signature byte for byte; the Python check regenerates all non-signature bytes and verifies all signatures. Three implementations (aws-lc or RustCrypto, OpenSSL, Go) must agree before `MANIFEST.sha256` is frozen.
- **Cross-SDK round trip** (`check-sdk-parity.sh`, `check-bindings-parity.sh`): each SDK signs every wrapper case hedged; every other SDK verifies it.
- **Negative vectors** with exact error codes in every SDK. A test fails if any SDK returns an "unsupported"-class code or accepts the v1-wrapper case.
- **Replay gate.** `tests/replay` byte-compares receipts signed with a fixed key (`README.md`, "byte-exact") [V]. With hedged signing it must either sign through the `kat` signer (it is a test crate) or compare bodies and verify signatures. Recommendation: the `kat` signer, so the gate keeps its byte-exact property. WS7 owns the choice.
- **Schema.** `chio-spec-validate` and `chio-conformance/tests/vectors_schema_pair.rs` validate every vector against the regenerated schemas; `cargo xtask codegen --lang <x> --check` for all four languages; `scripts/check-wire-schemas.py`.
- **Wire bounds.** The rewritten `crypto_wire_bounds.rs` (WS1) and the same table in TS, Python and Go. Fuzz: WS7 retargets the existing decode targets; add one for the `present` body.
- **Grep gate** (`scripts/check-no-classical-sdk.sh`, over `sdks/`, `crates/sdk/`, `crates/kernel/chio-kernel-{browser,mobile}`, `spec/schemas`, `tests/bindings`): fail on `ed25519`, `Ed25519`, `EdDSA`, `p256`, `p384`, `secp256r1`, `ECSECPrimeRandom`, `KEY_ALGORITHM_EC`, `pure25519`, `nacl`, `noble`, `hybrid:`, `mldsa65`, `signing-wrapper.v1`, `accepts_hybrid`, `crypto_floor`, `allow_classical`, `pq_required`, `unsupported_algorithm`. Allowlist: the negative vectors and the App Attest and Play Integrity verification code WS6 documents. A schema check fails on any key or signature member that is not a `$ref` into the encodings file. Manifest and lockfile denials are WS7's `check-sdk-crypto-deps.py`; the allowed list is `node:crypto`, `cryptography` ≥ 48, Go standard library.
- **Mobile.** Device tests on one Apple OS 26 device and one KeyMint 5 Android device: a hardware signature over a wrapper vector verifies in the core. One older Android device exercises `hardware_wrapped`. Added to `scripts/qualify-mobile-kernel.sh`.
- **Formal.** `wrapper.rs:69-77` has a Kani model constructor [V]; WS1 updates the layout proof for 152 bytes. `docs/formal/CRYPTO_PROOF_SCOPE.md` needs its fixture statement rewritten [A].

---

## 5. Risks and open questions

Decisions made here (overrule if wrong):

1. **Node and Python use OpenSSL through the runtime, not the Rust core.** An OpenSSL ML-DSA bug would hit two SDKs. Accepted: OpenSSL is the most reviewed implementation available, and the alternative is shipping wasm or native wheels in the two most-used SDKs.
2. **`chio-py` and `chio-go` do not verify sealed artifacts.** Honest absence over partial verification.
3. **Apple minimum OS 26.** No users exist, so no compatibility cost.
4. **Capability id in the header.** One extra round trip per new token and state in the sidecar.
5. **Node ≥ 24.15**, not WS1's 24.6: raw key import and SLH-DSA raw keys need it, and both current LTS lines are past it.

Risks:

- **Header transport (item 12) is the largest behavioural change** and crosses WS2. Until it lands, every HTTP middleware SDK is broken with ML-DSA tokens.
- **Key resolution in offline verifiers.** Every SDK verify call now needs a `KeySet`. A receipt handed around without its key table is unverifiable. Mitigation: evidence bundles and `/v1/receipts` responses always include `keys`; vectors cover the missing-key case.
- **wasm size and speed.** Pure-Rust ML-DSA-87 plus SLH-DSA verify may exceed the 300 to 400 KB budgets; not measured (no builds allowed). Mitigation: a verify-only feature for the browser package.
- **No independently audited pure-Rust ML-DSA or SLH-DSA exists** [W; WS1 §1.6]. wasm and mobile-portable builds rest on unaudited crates. SDK-side mitigation: KATs, Wycheproof, and three-way agreement with OpenSSL and Go.
- **Android hardware coverage is thin.** Most installs will be `hardware_wrapped` with self-reported custody for some time.
- **Python distro builds.** `cryptography` ≥ 48 wheels carry OpenSSL ≥ 3.5, but distro packages built against older OpenSSL lack ML-DSA. `chio-py` must fail at import with a clear message.

Genuine unknowns:

- Secure Enclave ML-DSA hardware requirements (Apple documents none) [W].
- Whether Android Keystore signs hedged or deterministically, and whether its 4,627-byte output and empty-context behaviour match FIPS 204 on every vendor TEE [W: undocumented]. The device test in section 4 settles it.
- Node's hedged default is inferred from OpenSSL documentation, not stated by Node [W].
- Whether JWK import works on Node 24.6 exactly (read from the PR and test, not run) [W].
- Final receipt, checkpoint, DPoP and transport-envelope bodies (WS2), which fix where `keys` sits.
- `algorithm` at `receipt.ts:110`, `receipt.py:60`, `receipt.go:38` looks like the BBS projection member, not a signature hint [I]; WS1 says BBS material goes, so these lines go with it.

---

## 6. Interfaces to other workstreams

### Conflicts with WS1

No conflict on the suite: this plan uses ML-DSA-87, wrapper v2, `pk1.`/`sig1.`, `KeyId`, the 32-byte seed and root seals as WS1 states them. All five platform implementations offer the 87 parameter set (Node `ml-dsa-87`, pyca `MLDSA87*`, Go `MLDSA87()`, CryptoKit `MLDSA87` and `SecureEnclave.MLDSA87`, Android `KEY_ALGORITHM_ML_DSA_87`) [W]. Four points differ from WS1's text:

1. **TS library.** WS1's interface row allows "`node:crypto` or `@noble/post-quantum`". This plan allows `node:crypto` only (1.3).
2. **Runtime minimums.** WS1 says Node 24.6+ and `cryptography` 47+. This plan says Node ≥ 24.15 and `cryptography` ≥ 48 (1.3).
3. **Vector signing.** WS1's item 13 regenerates wrapper vectors through `scripts/gen-signing-wrapper-vectors.py`. That script cannot produce ML-DSA signature bytes, because pyca has no deterministic mode. Signatures come from the core `kat` signer; Python and Go check them (1.8).
4. **Sealed verification is not universal.** WS1 requires both signatures on sealed classes. `chio-py` and `chio-go` cannot verify SLH-DSA first-party, so they export no sealed-artifact verification (1.3). Surfaces that do: CLI, sidecar, wasm packages, C++ FFI, mobile, and `chio-ts`.

**Needs from WS1:** confirmation of the four patterns in 1.2; normative text for PROTOCOL §4.4 and §4.5; the `Signer` contract; the `kat` signer callable from `chio-binding-helpers` tests; `KNOWN_SIGNED_ARTIFACT_SCHEMAS` final before item 5; removal of `ACCEPTS_HYBRID_SIGNATURES`; the rewritten `crypto_wire_bounds.rs`; a verify-only feature in the portable backend for the browser build.
**Needs from WS2:** final receipt, capability, delegation-link, checkpoint, seal and DPoP bodies; where `keys` sits on each transport envelope; kernel `POST /v1/capabilities/present` and id resolution; removal of `crypto_floor` from the compliance certificate; key-log and tool-manifest `algorithm` removal.
**Needs from WS3:** certificate, roster and `PeerAuthV1` schemas and vectors; replacement text for `spec/PROTOCOL.md:504,608-638,721-734` (their plan offers both).
**Needs from WS4:** `did:chio` format; JWT and OID4VP text for the exempt formats; BBS section removal in spec.
**Needs from WS6:** App Attest and Play Integrity verification rules for the binding challenge in 1.4; residual-risk wording; settlement-bundle text.
**Needs from WS7:** CI lanes for Node ≥ 24.15, Go 1.27, Python with `cryptography` ≥ 48, and one device lane; `regen-signed` wiring; the replay-gate decision; mirror timing for satellites.

**Provides:** the vector corpus and its two independent checks; schema patterns and regenerated types; the SDK `Signer` and `KeySet` contracts; the device-key binding challenge (WS6); corrected runtime minimums (Node 24.15, `cryptography` 48) for WS1 and WS7; the SLH-DSA availability table (1.3, finding 5) WS1 asked for; the docs hand-off list; the grep gate list.

---

## 7. Spec and docs rewrite list (hand-off to the docs agent)

Anchors are [A] unless marked. "→" is what the text becomes.

**`spec/PROTOCOL.md`**
- 169-172, 204-216 (§2, §4.1): "Ed25519 by default", hybrid prefix → signatures are ML-DSA-87 over the signing input of §4.5.
- 269-289 (§4.4 Identity): Ed25519 primary, hybrid key form, `did:chio:{64-hex}` → key encodings of 1.2, `KeyId` derivation, the `keys` side table; `did:chio` per WS4.
- 291-389 (§4.5): wrapper v1 → v2 (152 bytes, SHA-512); delete per-algorithm rules (370-374), the 128-bit note (375-377) and "signature encodings are unchanged" (378-379); keep "no `algorithm` member"; add root seals.
- 556-581 (§5): "algorithm-aware public key", hybrid capability → key ids.
- 583-598: delete `accepts_hybrid_signatures`.
- 862-920, 970-972, 1187, 1737-1741: delete every `crypto_floor` argument and the three floor names.
- 1207, 1227-1241 (§5.3 DPoP): "Ed25519 signature validity" → "signature validity"; name the wrapper.
- 1555-1557, 1643-1675 (§6): delete the three-algorithm table, regexes and DER sizes.
- 2356-2372, 2433, 2964, 5009, 5028, 5214, 5852: each "Ed25519" → the suite; settlement text per WS6.
- 504, 608-638, 721-734 (FROST) → WS3's quorum-certificate text; 4215, 5557 (OID4VP/JWS) → WS4.
- Add: capability-by-id transport (1.6); device-key binding challenge (1.4).

**`spec/SECURITY.md`**
- Register row (line 64) and §2.13 (463-497) `pq_signature_downgrade` → **"2.13 Suite substitution and malformed key material"**. Attack: an adversary presents classical, composite or older-format material (an Ed25519 or ECDSA key or signature, an `algorithm` member, a legacy prefix, a v1-wrapper signature, a stripped root seal) hoping a verifier dispatches on it or skips a check. Controls: one suite; label and exact-length decoding before any cryptographic operation; closed schemas reject `algorithm`; no negotiation flag; trust pinned by key id with re-hashed key tables; sealed classes accepted only through the sealed verifier. Required: verifiers MUST NOT contain a classical verification path for Chio-defined artifacts; classical material MUST be reported as malformed. Residual risk: third-party-fixed classical schemes at the boundary (WS6's list). Evidence: the negative vectors, `crypto_wire_bounds.rs`, WS7's `root_seal_stripping` row.
- `spec/security/chio-threat-model.v1.json:407-435,469,624` and `coverage.yaml:85`: replace the four hybrid and migration tests; rename the threat id.

**Other spec files**
- `spec/HTTP-SUBSTRATE.md` 86, 160, 337, 364-365, 379-396 ("sign the canonical bytes with the kernel's Ed25519 private key"), 406-411, 476-483: wrapper signing; encodings; capability id header.
- `spec/COMPLIANCE-CERTIFICATE.md` 19, 27, 77-80, 110, 161, 207 and `docs/protocols/SESSION-COMPLIANCE-CERTIFICATE.md:79`: "Ed25519 over canonical JSON" → wrapper; delete `crypto_floor`.
- `spec/CONFIGURATION.md:58`; `spec/WIRE_PROTOCOL.md:182,400`.
- `spec/CHIO_BILATERAL_COSIGN_INVOCATION.md:299-304,348,352`, `spec/CHIO_LADDER.md:299-300,437`, `spec/CHIO_PHEROMONE.md:82-100,541,575-601`: WS3 content. `spec/CHIO_SELECTIVE_DISCLOSURE.md` (72, 102-107, 199-219 and later): BBS is removed, so WS4 decides whether the document survives.
- `spec/registries/claim-registry.v1.json:88,702-713`, `proof-manifest.v1.json:3066-3084`, `theorem-inventory.v1.json:79,127-131`; `spec/errors/registry.yaml:2778-2783`.

**IETF** (`spec/ietf/draft-whelan-chio-protocol.md`; the rendered `-00.*` files come from `make` and are never edited)
- 34-70 references: drop RFC 8032, RFC 3279, FIPS 186-5, SEC1; keep FIPS 204; add FIPS 205.
- 254-256 "algorithm agility" → single suite; a future suite is a new label and schema version.
- 529-552 Signature Suites, 554-579 encodings, 4559-4577 IANA suite registry → one encoding section; registry deleted.
- 581-636, 794-796, 4186, 4601-4606: wrapper text → v2.
- 638-648 `did:chio`; 672-680, 1011, 1092, 1131-1136, 1172-1184, 1206-1213, 1378, 1429-1441, 2097-2102, 2226, 2234: delete every `algorithm` hint row and rule.
- 927, 948-975; 1560-1564, 1606, 1624; 2469, 2602-2610; 2719 (key hash → `KeyId`); 4173-4182 "Signature Algorithm Downgrade" → the §2.13 replacement; 4680-4688 work item RCPT-ALG-HINT closed by removal.
- `spec/ietf/generated/appendix-{a,b}.md`, `tools/render_vectors.py:476-642` (`WRAPPER_LENGTH = 88`), `test_render_vectors.py`: regenerate; the heading "Ed25519 Signatures" goes.
- `spec/ietf/CLAIMS.md`: rows 1-5, 20-32, 38-39, 62, 64, 71, 91, 99; R08, R22, R27, R28, R33, R37, R41, R45; C22, C35; G37, G38, G48, G66; F07, F08; B19, B20; notes at 26, 116-126, 210, 307, 397-421, 564, 1535, 1619. Suite, floor and hint rows are deleted; wrapper rows are re-anchored.

**`docs/`** (normative and user-facing only; about 200 historical files under `research/`, `reviews/`, `papers/`, `superpowers/`, `security/audits/` stay as history)
- `start-here/OVERVIEW.md:160,189,202,420`; `start-here/VISION.md:63,165,291`.
- `security/crypto-wire-decoding.md` (rewrite), `kernel-signing-authority.md`, `threshold-approval-collection.md:28-33`, `launch-plan.md:300-374`, `threat-coverage.md:163`, `expected-identity-migration.md:178`.
- `sdk/PYTHON.md:88,185-191`, `sdk/PLATFORM.md:165`; `reference/{DID_CHIO_METHOD,RECEIPT_QUERY_API,AGENT_REPUTATION,DPOP_INTEGRATION_GUIDE,BINDINGS_API,SDK_TS_REFERENCE,SDK_PY_REFERENCE,AGENT_PASSPORT_GUIDE,CHIO_CERTIFY_GUIDE,IDENTITY_FEDERATION_GUIDE,TRUST_CONTROL_ACCESS,CLAIM_REGISTRY}.md`.
- `protocols/{COMPLIANCE-ROADMAP,UNIFIED-CONFIGURATION,PORTABLE-KERNEL-ARCHITECTURE,HUMAN-IN-THE-LOOP-PROTOCOL,TRUST-MODEL-AND-KEY-MANAGEMENT}.md`; `custody/passkey-issuer.md`; `formal/CRYPTO_PROOF_SCOPE.md`, `formal/COVERAGE.md`.
- ADRs: ADR-0007 (DPoP key and "canonical JSON" signing), ADR-0014 (iroh, WS3), ADR-0016 (floors), ADR-0018 (checkpoint signer, WS2). One new ADR records the all-PQ decision and marks these superseded in part.
- SDK READMEs: `sdks/cpp/chio-cpp/README.md:10,17`, `sdks/k8s/controller/README.md:34`, `sdks/python/chio-sdk-python/README.md:86,89`.

**chio-world** (separate repo; do not touch its working tree; anchors under `src/app/docs/`)
- Rewrite: `security/post-quantum-signatures/page.tsx` (becomes the description of the only suite), `reference/protocol/page.tsx:315-318`, `reference/bindings-api/page.tsx:14,28,132,212-216`, `reference/receipt-format/page.tsx:137-138`, `guides/verify-receipts-offline/page.tsx:352,414`, `deployment/in-process/page.tsx:22-26`, `deployment/secrets-keys/page.tsx:81,86,147`, `security/signing-authority/page.tsx:12,53-55`.
- Edit: `reference/sdk/{python,typescript,rust,go}`, `reference/cli/complete`, `security/remote-signing`, `security/key-log-witnesses`, `concepts/{trust-model,verifiable-evidence}`, `swarms/{frost,bilateral-cosign}`, `economy/cognition-status/page.tsx:26`.
- Figures: `hybrid-signature-model.ts` and `HybridSignature.tsx` (delete), `KeyHierarchy.tsx`, `ThreatBoundaries.tsx`. `snippets.generated.ts` and `transcripts.generated.ts` regenerate.

---

## 8. Satellites

Read at each repo's `origin/main` by a sub-agent [A]. Order: after arc merges and mirrors.

| Repo | Verdict | Work |
|---|---|---|
| chio-bridge | Code, M | Re-vendor the SDK tarball (`package.json:53`). Replace both `generateKeyPairSync("ed25519")` helpers (`src/capabilities.ts:124-137`, `src/passport.ts:316-321`) with SDK `generateSeed`/`publicKeyFromSeed`/`keyId`. `src/approval.ts:29` → `verifyJson`; delete the `token.algorithm !== undefined` check at `:26` (the closed schema covers it). Seven `{64}` key regexes (`capabilities.ts:46`, `execution.ts:151-152`, `passport.ts:81`, `prepare-gateway.ts:28,38`) → `isValidKeyId`; pass key sets through `verifyReceipt*` calls (`execution.ts:90`, `receipts.ts:2`, `owner-recovery.ts:27`). About 8 test files; `VERIFY.md`; `src/types.ts` JSDoc. |
| chio-conformance (satellite) | Code, S | `src/util/fixtures/{canonical,extensions}.yaml` `signing: algo: ed25519` → member removed (policy schema is WS2's); strings in `check-allow.ts`, `receipt-verify.ts`; README. `flipLastHex` on the signature (`receipt-verify.ts`) must become a base64url flip. |
| chio-world | Code, L | Docs per section 7. `src/app/library/lib/sign.ts:19,175` and `verify.ts:7,236-253` (`@noble/ed25519`, hard 64/32-byte checks) → the wasm core package; delete `@noble/ed25519`. Re-pin `arc:sync` (`src/data/arc/pin.json`), which regenerates `capability-vectors.generated.ts` and `receipt-vectors.generated.ts`. Re-vendor SDK copies and 70 zips under `public/examples`; recapture 153 signed captures; `public/library-data/schemas/*.json`; transcript redaction regexes for the new forms. Site-own signers (`src/lib/forum/receipts.ts`, `services/world-gateway/src/receipts.ts`, `scripts/generate-lineage-example.mjs`) are Chio-controlled, so they move to ML-DSA through the SDK. |
| chio-showcase | Code, M | Replace PyNaCl identities (`internet_web3/capabilities.py:9-50,95-127`, `approval.py:45`, `identity.py:148,186`, `subcontracting.py:63,84`, `scenario.py:1059`, `chio_cli.py:80-87,217,306,513-514`, `verify.py:190-289`) with `chio-py`. It signs `json.dumps(sort_keys…)` output, not the wrapper, so it also moves onto the SDK signing path. Regenerate `app/tests/fixtures/good-bundle` (47 files); `identity_scheme` label. |
| chio-hedge-fund-demo | Code, S | Two policy `algo:` lines; regenerate `evidence/exemplar-run.bundle.json`; README strings. |
| chio-receipt-stream-demo | Version bump | Two text lines. |
| chio-developer-base | Code, S | `kb-engine/kb_engine/receipt/dev_signer.py:1-140` signs its own retrieval receipts with Ed25519. It is Chio-controlled, so it moves to `cryptography` ML-DSA-87; key ids `ed25519:<sha256>` → WS1 `KeyId`. |
| chio-examples | Code, M | Placeholder key in `_shared/hello-http-common.sh:84`; `istio-ext-authz/00-arc-sidecar-deployment.yaml:202-204`; two fixtures and sqlite stores; drop `pynacl`; `Keypair::generate()` call sites follow WS1's API. The repo still uses `arc-*` names and in-tree relative paths that do not resolve [A]: separate debt to raise with Connor, not part of this migration. |
| chio-ci-actions | None | Wraps Sigstore keyless signing, a WS6 boundary. |
