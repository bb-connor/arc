# skel-w7-sdks: Rust SDK crates (`crates/sdk/*`) and the language SDKs (`sdks/`)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Method: `git ls-tree` and `git grep` on `origin/main`, one crate or one package folder at a time. Patterns: `ed25519\|Ed25519\|nacl\|@noble\|SigningKey\|VerifyingKey\|Keypair\|KeyPair\|PrivateKey\|private_key\|from_seed\|sign_canonical\|verify_signature\|signing_key\|crypto\.sign\|crypto\.verify\|\.sign(\|\.verify(\|ecdsa\|p256\|BouncyCastle\|libsodium\|sodium\|CryptoKit\|Curve25519\|ring::\|generate_key\|generateKey`, then per package `verify_\|sign_\|/chio/verify\|seed\|KeyStore\|SecKey\|cryptography\|pure25519`. Generated files (named below) were counted but not listed site by site. Test files are listed only where they hold fixed keys or vectors.

## 1. Crates and packages

### 1.1 Rust crates under `crates/sdk/`

| Crate | Purpose (Cargo.toml description) | Owning card |
|---|---|---|
| `crates/sdk/chio-binding-helpers` | "Bindings-friendly invariant helpers for Chio SDKs" | none for PQ. Wave 3 per MASTER-PLAN 6 ("`chio-binding-helpers` and the xtask vector generator first"). `cutover-wave-items.md:127-129` gives the SDK wave the `ErrorCode` arms |
| `crates/sdk/chio-bindings-ffi` | "C ABI bindings for deterministic Chio SDK invariant helpers" | none; `cutover-wave-items.md:129` (FFI constants are an ABI decision made in the SDK wave) |
| `crates/sdk/chio-cpp-kernel-ffi` | "C ABI bindings for the Chio C++ offline kernel SDK" | none; `cutover-wave-items.md:230` (w2c item: subject possession before `evaluate`; owning wave still open) |
| `crates/sdk/chio-eval-receipt` | "Reference verifier surface for Chio eval-report receipt bundles." | none |
| `crates/sdk/chio-guard-sdk` | "Guest-side SDK for writing Chio WASM guards" | none (no crypto) |
| `crates/sdk/chio-guard-sdk-macros` | "Proc macro for Chio WASM guard SDK" | none (no crypto) |

### 1.2 Language packages under `sdks/`

Phase A cards that touch these packages for transport or credentials, not for the signature cutover: a7c (TLS listeners), a7g (lambda extension AWS client), a7i (two READMEs), a8a-3a to a8a-3d (capability by reference, per language), a8a-4 (lambda extension), a8h and a8h-2 (sidecar evaluate credential), a8l (`chio-fastapi`), a8t (`chio-langgraph`), a8v (k8s webhook TLS 1.3), a8b (OAuth). None of them moves an SDK signer or verifier to ML-DSA-87. a1b (cancelled; inventory kept for w1a) lists the P-256/P-384 branches in `chio-ts`, `chio-py`, `chio-go`, `chio-cpp` and `chio-sdk-python`.

| Package | Language | Crypto found | Cards touching it (non-PQ unless said) |
|---|---|---|---|
| `sdks/cpp/chio-cpp` | C++ | yes (via `chio-bindings-ffi`) | a8a-3d, a8h, a7c, a1b, a8b |
| `sdks/cpp/chio-cpp-kernel` | C++ | trusted-issuer list only (via `chio-cpp-kernel-ffi`) | none |
| `sdks/cpp/chio-drogon` | C++ | sidecar verify call | a8a-3d, a8h, a7c |
| `sdks/dotnet/ChioMiddleware` | C# | sidecar verify call | a8a-3d, a8h, a8h-2, a7c |
| `sdks/go/chio-go` | Go | yes (`crypto/ed25519`) | a1b; `cutover-wave-items.md:20` (generated list) |
| `sdks/go/chio-go-http` | Go | sidecar verify call; generated `types.go` | a8a-3c, a8h, a7c, a1a, a3 |
| `sdks/guard/chio-guard-cpp`, `chio-guard-go`, `chio-guard-py`, `chio-guard-ts` | mixed | none found | none |
| `sdks/jvm/chio-kernel-mobile` | Kotlin | yes (uniffi `signReceipt`; Android Keystore EC key generation) | none |
| `sdks/jvm/chio-sdk-jvm` | Kotlin | sidecar verify call | a8a-3d, a8h, a7c |
| `sdks/jvm/chio-spring-boot`, `chio-streaming-flink` | Kotlin | none found | a8a-3d, a8h, a7c |
| `sdks/k8s/webhooks` | Go | yes (`crypto/ed25519`) | a8v (TLS); `cutover-wave-items.md:23-28` (proposed card `w7-k8s-webhook-mldsa-verifier`) |
| `sdks/k8s/controller` | Go | subject key shape check | a8v, a8h-2, a8n; `cutover-wave-items.md:26-27` |
| `sdks/k8s/crds` | YAML | none found | none |
| `sdks/lambda/chio-lambda-extension` | Rust (own workspace) | yes (`chio-core-types`, `chio-kernel-core`) | a8a-4, a7g |
| `sdks/lambda/chio-lambda-python` | Python | none found | a7c |
| `sdks/python/chio-py` | Python | yes (`pure25519`) | a1b, a7i, a8b, a7c |
| `sdks/python/chio-sdk-python` | Python | sidecar verify call; generated `_generated/` tree | a8a-3b, a8h, a8l, a8t, a1a, a3, a8q |
| `sdks/python/chio-temporal` | Python | yes (executor protocol; `cryptography` in tests) | a7c |
| `sdks/python/packages/chio-bedrock` | Python | yes (`cryptography` Ed25519; HMAC) | a8l (mention) |
| `sdks/python/chio-autogen`, `chio-crewai`, `chio-hermes`, `chio-langgraph`, `chio-llamaindex` | Python | docstrings naming a 64-hex Ed25519 subject key only | a7c; a8t (`chio-langgraph`); a8h-2 (`chio-hermes`) |
| `sdks/python/chio-adapter-base`, `chio-airflow`, `chio-asgi`, `chio-code-agent`, `chio-dagster`, `chio-django`, `chio-fastapi`, `chio-iac`, `chio-langchain`, `chio-mini-swe`, `chio-observability`, `chio-prefect`, `chio-process`, `chio-ray`, `chio-streaming`, `sdks/python/scripts` | Python | none found (`chio-code-agent` only names `**/id_ed25519` in a deny-path policy, `default_policy.yaml:33`) | a7c, a8a-3b, a8l, a8h |
| `sdks/swift` (`Sources/Chio`, `Sources/chio_kernel_mobile`, `Tests`) | Swift | yes (uniffi `signReceipt`, verify calls; Secure Enclave EC key generation) | none |
| `sdks/typescript/chio-ts` | TypeScript | yes (`node:crypto` Ed25519; P-256/P-384 verify branch) | a1b, a7i, a7c |
| `sdks/typescript/packages/browser`, `edge`, `workers`, `deno` | TypeScript | yes (wrap `chio_kernel_browser` WASM) | a8a-3a, a8h |
| `sdks/typescript/packages/mobile` | TypeScript | yes (wraps native `signReceipt`, `verifyCapability`, `verifyPassport`) | a8a-3a |
| `sdks/typescript/packages/wasm-core` | TypeScript | receipt hex decode before WASM verify | none |
| `sdks/typescript/packages/node-http` | TypeScript | sidecar verify call | a8a-3a, a8h |
| `sdks/typescript/packages/conformance` | TypeScript | verify-only vector subset; generated `_generated/index.ts` | a1a, a3, a8q |
| `sdks/typescript/packages/passkey` | TypeScript | WebAuthn `navigator.credentials.get` only | remove package and demo under OQ 23 |
| `sdks/typescript/packages/ai-sdk`, `ai-sdk-process`, `chio-ai-sdk-middleware`, `chio-next`, `create-chio-app`, `elysia`, `express`, `fastify`, `process`; `sdks/typescript/scripts`, `templates` | TypeScript | none found | a8a-3a, a8h |

Totals: 6 Rust crates; 63 language package folders (cpp 3, dotnet 1, go 2, guard 4, jvm 4, k8s 3, lambda 2, python 24 plus `scripts`, swift 1, typescript 1 plus 18 packages plus `scripts` and `templates`).

## 2. Crypto sites on origin/main

### 2.1 `crates/sdk/chio-binding-helpers`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/signing.rs:34-35` `public_key_from_seed_ed25519` | key-load | `chio_core::Keypair::from_seed_hex` | |
| `src/signing.rs:51-57` `sign_wrapped_json_ed25519` | sign | `Keypair::from_seed_hex`, wrapper v1 | caller-supplied, registered id required (`:128` test refuses `chio.unregistered-fixture.v1`) |
| `src/signing.rs:71-80` `verify_wrapped_json` | verify | `PublicKey::from_hex`, `Signature::from_hex`, `chio_core::crypto::verify_wrapped` | caller-supplied |
| `src/signing.rs:19-30` `public_key_hex_matches`, `is_valid_public_key_hex`, `is_valid_signature_hex` | key-load (shape) | `PublicKey::from_hex`, `Signature::from_hex` | |
| `src/capability.rs:39-52` `verify_capability` | verify | `verify_integrity_embedded_key` (key taken from the token) | `chio.capability.v1` |
| `src/capability.rs:63` `verify_capability_json` | verify | as above | `chio.capability.v1` |
| `src/receipt.rs:60, 64-75` `verify_receipt`, `verify_receipt_with_trusted_signers` | verify | `receipt.verify_integrity_embedded_key`, trusted `&[PublicKey]` | `chio.receipt.v1` |
| `src/receipt.rs:103, 116, 124-127` hex trusted-signer variants | key-load | `PublicKey::from_hex` | `chio.receipt.v1` |
| `src/manifest.rs:30-36` `verify_signed_manifest` | verify | `PublicKey::from_hex` of the embedded `public_key`, `chio_core::crypto::verify_wrapped` | `chio.manifest.v1` |
| `src/error.rs:92-117` exhaustive `chio_core::Error` match (`InvalidPublicKey` at `:94`) | error mapping | `ErrorCode` | |
| `tests/vector_fixtures.rs:47-67, 1099` | fixed keys, vector generator | `Keypair::from_seed(&[7u8;32])` `:825`, `[11..13u8]` `:351-353, 484-486`, `[21u8]`, `[22u8]` `:596-597, 673-674, 1390, 1453`, `[23u8]` `:1221`; writes `tests/bindings/vectors/{canonical,receipt,capability,hashing,manifest,signing}/v1.json` and reads `tests/bindings/fixtures/protocol-primitives-v1.json` | `chio.receipt.v1` and the vector ids |
| `tests/duplicate_keys.rs:30-58` | sign (test) | `sign_wrapped_json_ed25519` with `SEED_HEX` | `SCHEMA_ID` |
| `src/capability.rs:101-102`, `src/manifest.rs:105`, `src/receipt.rs:144` | key-gen (test) | `Keypair::from_seed` fixed seeds | |

### 2.2 `crates/sdk/chio-bindings-ffi`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/lib.rs:277-282` `chio_public_key_from_seed_ed25519` | key-load | wraps binding-helpers | |
| `src/lib.rs:286-304` `chio_sign_wrapped_json_ed25519` | sign | wraps `sign_wrapped_json_ed25519` | caller-supplied |
| `src/lib.rs:313` `chio_verify_wrapped_json` | verify | wraps `verify_wrapped_json` | caller-supplied |
| `src/lib.rs:342` `chio_verify_capability_json` | verify | embedded key | `chio.capability.v1` |
| `src/lib.rs:364`, `:373` `chio_verify_receipt_json`, `..._with_trusted_signers` | verify | embedded key, trusted list | `chio.receipt.v1` |
| `src/lib.rs:397` `chio_verify_manifest_json` | verify | embedded key | `chio.manifest.v1` |
| `include/chio/chio_ffi.h:123, 125` | C header for the two `_ed25519` exports | | |
| `src/lib.rs:722-725` | export-name list test naming both `_ed25519` symbols | | |

### 2.3 `crates/sdk/chio-cpp-kernel-ffi`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/lib.rs:19` | imports | `Ed25519Backend, Keypair, PublicKey` | |
| `src/lib.rs:302-306` `public_key_from_hex`, `decode_trusted_issuers` | key-load | `PublicKey::from_hex` | |
| `src/lib.rs:401, 428` evaluate path trusted issuers | key-load, verify | `decode_trusted_issuers`, trust resolver over `PublicKey` | `chio.capability.v1` |
| `src/lib.rs:506-527` `sign_receipt_json_str` | key-load, sign | `Keypair::from_seed_hex`, `Ed25519Backend::new`, `core_sign_receipt` | `chio.receipt.v1` |
| `src/lib.rs:538-552` `sign_receipt_relaying_trusted_body_json_str` | key-load, sign | same, `core_relay_trusted_body` | `chio.receipt.v1` |
| `src/lib.rs:480` | check | body `kernel_key` must equal key from seed | |
| `src/lib.rs:556-622` `verify_capability_*` | verify | `verify_capability_full_with_root` | `chio.capability.v1` |
| `src/lib.rs:675-689` `verify_passport_json_str` | verify | `chio_kernel_core::passport_verify::verify_passport` | passport id (not read) |
| `src/lib.rs:786, 811, 827, 844, 855` | C exports for the above | `chio_kernel_sign_receipt_json`, `..._relaying_trusted_body_json`, `chio_kernel_verify_capability_json`, `..._with_context_json`, `chio_kernel_verify_passport_json` | |
| `include/chio/chio_kernel_ffi.h:94-100` | generated C header (cbindgen) | | |
| `src/tests.rs:125-126, 238-239, 264-265, 324` | key-gen (test) | `Keypair::generate()` | |

### 2.4 `crates/sdk/chio-eval-receipt`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/verify.rs:263-279` `verify_chio_receipt_payload` | verify | `decode_signed()`, `verify_integrity_embedded_key()` | `chio.receipt.v1` (embedded receipts) |
| `src/verify.rs:310-340` `verify_signatures` | verify (not a signature) | outer "signature" of kind `test-sha256` (`:15`) is a SHA-256 of the RFC 8785 bundle without signatures; any other kind is refused (`:81`). Doc at `:4-6`: cosign and PGP "stay fail-closed" | eval-report bundle (no registered id seen) |
| `src/export.rs:1-5, 198, 227` | none | export writes an empty `signatures` array | |
| `src/verify.rs:890, 1082` | key-gen (test) | `Keypair::from_seed(&[42u8;32])`, `[43u8;32]` | |
| `tests/fixtures/*.receipt.json` (3 files) | signed fixtures | | `chio.receipt.v1` |

### 2.5 `crates/sdk/chio-guard-sdk`, `chio-guard-sdk-macros`

None found (patterns above; the only hit is `String::from_utf8` at `chio-guard-sdk/src/host.rs:129`).

### 2.6 `sdks/cpp`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-cpp/src/invariants.cpp:112-118` and `include/chio/invariants.hpp:19-35` | key-load, sign, verify | FFI calls `chio_public_key_from_seed_ed25519`, `chio_sign_wrapped_json_ed25519`, `verify_wrapped_json`, `verify_capability_json`, `verify_receipt_json[_with_trusted_signers]`, `verify_manifest_json` | as 2.2 |
| `chio-cpp/src/dpop.cpp:89-138` `sign_dpop_proof` | key-load, sign | `public_key_from_seed_ed25519` `:103`, `sign_wrapped_json_ed25519` `:137-138` | `chio.dpop_proof.v1` |
| `chio-cpp/include/chio/features.hpp:49-60`, `src/features.cpp:102-111, 158-176` `StaticSeedKeyProvider::ed25519_seed_hex` | key-load | 32-byte seed hex held in memory | |
| `chio-cpp/src/features.cpp:182-217` `ReceiptVerifier::verify_local`, capability verify | verify | FFI | `chio.receipt.v1`, `chio.capability.v1` |
| `chio-cpp/src/http_substrate.cpp:125-135, 227` `Evaluator::verify_receipt` | verify (remote) | `POST {sidecar}/chio/verify` | |
| `chio-cpp/tests/sdk_tests.cpp:242-256` (a1b), `:529` (a4b) | test vectors | skipped p256/p384 set; DPoP fixture reader | |
| `chio-drogon/src/drogon.cpp:505` | verify (remote) | `evaluator.verify_receipt` | |
| `chio-cpp-kernel/src/kernel.cpp:141-144`, `src/kernel_request_json.hpp:32-37`, `include/chio/kernel.hpp:20` | key-load | `trusted_issuers_hex` passed to `chio_kernel_evaluate_json` | |
| `chio-cpp-kernel/examples/offline_evaluate.cpp:11` | key-load (example) | trusted issuer `"00"` | |

### 2.7 `sdks/dotnet/ChioMiddleware`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `src/ChioSidecarClient.cs:126` | verify (remote) | `POST /chio/verify` | |
| `src/ChioIdentityExtractor.cs:6`, `src/ChioMiddlewareExtensions.cs:7` | hash only (not read further) | `System.Security.Cryptography` | |

### 2.8 `sdks/go`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-go/invariants/signing.go:4` | import | `crypto/ed25519` | |
| `chio-go/invariants/signing.go:11-12, 42-55` `SigningWrapper` | wrapper | own copy of the 88-byte wrapper v1 (`"chio.signing-wrapper.v1\x00"`) | |
| `chio-go/invariants/signing.go:22-27` | key-load (shape) | `IsValidEd25519PublicKeyHex`, `IsValidEd25519SignatureHex` | |
| `chio-go/invariants/signing.go:56-61` `PublicKeyFromSeedEd25519` | key-load | `ed25519.NewKeyFromSeed` | |
| `chio-go/invariants/signing.go:65-84` `SignWrappedJSONEd25519` | sign | `ed25519.NewKeyFromSeed`, `ed25519.Sign` | caller-supplied |
| `chio-go/invariants/signing.go:91-123` `VerifyWrappedJSON`, `verifyWrappedCanonical` | verify | `ed25519.Verify`; refuses non-`ed25519` prefixes `:112, 143-148` | caller-supplied |
| `chio-go/invariants/signing.go:130` `wrappedSignatureValid` | verify | | |
| `chio-go/invariants/capability.go:197-305` `VerifyCapability*`, `verifyDelegationChain` | verify | `wrappedSignatureValid` `:234, :299` | `chio.capability.v1` (`:26`), `chio.delegation-link.v1` (`:29`) |
| `chio-go/invariants/receipt.go:157-262` `VerifyReceipt*` | verify | `wrappedSignatureValid` `:180`, trusted signers | `chio.receipt.v1` (`:24`) |
| `chio-go/invariants/vectors_test.go:42-59, 150-186, 343-361, 475` | test vectors | `signing_key_seed_hex` from `tests/bindings/vectors`; p256/p384 skip set (a1b) | |
| `chio-go/invariants/signed_artifact_schemas_gen.go` | generated id list | 153 deleted-id lines | |
| `chio-go-http/chio.go:115`, `sidecar.go:134-143` `VerifyReceipt` | verify (remote) | `POST /chio/verify` | |
| `chio-go-http/manifest_validation.go:80-84` | shape check | `public_key` member required | `chio.manifest.v1` |
| `chio-go-http/types.go` | generated (`regen-types.sh`, `cargo xtask codegen --lang go`) | 89 deleted-id lines | |

### 2.9 `sdks/jvm`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-kernel-mobile/src/main/kotlin/dev/chio/kernel/Chio.kt:19-20` `signReceipt` | sign (native) | uniffi `chio_kernel_mobile.signReceipt(bodyJson, canonicalContentHex, signingSeedHex)` | `chio.receipt.v1` |
| `chio-kernel-mobile/.../Chio.kt:17, 22-23` | evaluate; envelope shape only | uniffi | |
| `chio-kernel-mobile/.../Keystore.kt:21-60` `generateSigningKey` | key-gen | `KeyPairGenerator` `KEY_ALGORITHM_EC` in `AndroidKeyStore`, SHA-256 digest, StrongBox preferred, attestation challenge | (device key, not a Chio signing key on this read) |
| `chio-sdk-jvm/src/main/kotlin/world/chio/sdk/ChioClient.kt:247`, `SidecarPaths.kt:11` | verify (remote) | `POST /chio/verify` | |
| `chio-sdk-jvm/.../Hashing.kt:6` | hash | `MessageDigest` | |

### 2.10 `sdks/k8s`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `webhooks/capability.go:5` | import | `crypto/ed25519` | |
| `webhooks/capability.go:75-106` `NewVerifierConfig` | key-load | `TrustedKernelKeys` map of 32-byte hex keys, `normalizePublicKeyHex` `:564-565` (`ed25519.PublicKeySize`) | |
| `webhooks/config.go:15-52` | key-load | env `CHIO_WEBHOOK_TRUSTED_KERNEL_KEYS`, no default | |
| `webhooks/capability.go:147-183` `VerifyCapability` | verify | empty trusted set refuses `:148`; issuer must be in set `:170-179` | `chio.capability.v1` |
| `webhooks/capability.go:255-263` `signingWrapper` | wrapper | own copy of the 88-byte wrapper v1 | |
| `webhooks/capability.go:268-308` `verifyCapabilitySignature` | verify | `decodeFixedHex(.., ed25519.PublicKeySize)`, `ed25519.SignatureSize`, `ed25519.Verify` `:307` | `chio.capability.v1` |
| `controller/internal/reconciler/job_reconciler.go:38-39, 238-276, 639-650` `subjectPublicKey` | key-load (shape) | annotation `chio.world/subject-public-key`, exactly 64 hex | |
| `controller/internal/chio/types.go:36-37, 73-121, 134-135` | carrier | capability `Signature` member; subject "64 hex characters for Ed25519" | |
| `controller/README.md:34-41, 122` | doc | Ed25519 subject key provisioning; sample 64-hex key | |

### 2.11 `sdks/lambda`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-lambda-extension/Cargo.toml:26` | dependency | `chio-core-types` by path; own `Cargo.lock` holds `ed25519-dalek` (`:517, 701-717`) | |
| `chio-lambda-extension/src/main.rs:76, 517-526` `resolve_trusted_issuers` | key-load | env `CHIO_TRUSTED_ISSUERS`, `PublicKey::from_hex` | |
| `chio-lambda-extension/src/main.rs:460-474` | verify | empty set denies `:462`; `chio_kernel_core::evaluate` with `trusted_issuers` | `chio.capability.v1` |
| `chio-lambda-extension/src/main.rs:638-920`, `src/tests/numeric.rs:7-129` | key-gen, verify (test) | `Keypair::generate()`, `verify_signature_at` | |
| `chio-lambda-python` | none found | | |

### 2.12 `sdks/python`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-py/pyproject.toml:24` | dependency | `pure25519>=0.0.1` (a5 flags it) | |
| `chio-py/src/chio/invariants/signing.py:5` | import | `pure25519.ed25519_oop` `SigningKey`, `VerifyingKey` | |
| `chio-py/src/chio/invariants/signing.py:28-36` | key-load | `SigningKey(seed32)`, `VerifyingKey(pk32)` | |
| `chio-py/src/chio/invariants/signing.py:39-43, 104-115` | algorithm check | refuses non-`ed25519` prefixes (a1b `:155`) | |
| `chio-py/src/chio/invariants/signing.py:66` `signing_wrapper` | wrapper | own copy of wrapper v1 | |
| `chio-py/src/chio/invariants/signing.py:81-93` | key-load, sign | `public_key_from_seed_ed25519`, `sign_wrapped_json_ed25519` (`signing_key.sign`) | caller-supplied |
| `chio-py/src/chio/invariants/signing.py:97-144` | verify | `_verify_wrapped_canonical` (`verifying_key.verify` `:119`), `verify_wrapped_json`, `wrapped_signature_valid` | caller-supplied |
| `chio-py/src/chio/invariants/capability.py:173, 189-216` | verify | `wrapped_signature_valid` | `chio.capability.v1`, delegation link |
| `chio-py/src/chio/invariants/receipt.py:24, 211-277` | verify | `wrapped_signature_valid`, trusted signers | `chio.receipt.v1` |
| `chio-py/src/chio/mcp.py:52-83` `verify_mcp_result` | verify | `verify_receipt(receipt, trusted_signers)` | `chio.receipt.v1` |
| `chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py` | generated id list | 153 deleted-id lines | |
| `chio-py/tests/test_vectors.py:83-121, 214-271`, `tests/test_mcp.py:16-51` | test vectors, fixed seeds | `"01"*32`; skipped set (a1b `:228`) | |
| `chio-sdk-python/src/chio_sdk/client.py:380, 460-485` | key-load (doc), verify (remote) | subject key "64 hex characters"; `POST /chio/verify`, `verify_receipt_chain` | |
| `chio-sdk-python/src/chio_sdk/models_supplemental.py:329-330` | type | issuer and subject "hex-encoded Ed25519 public key" | |
| `chio-sdk-python/src/chio_sdk/cognition_market.py:433-445` `verify_proof` | verify (subprocess) | runs `chio finding verify-bundle` | |
| `chio-sdk-python/src/chio_sdk/testing.py:155-156` (a1b), `:335-376` | test double | | |
| `chio-sdk-python/src/chio_sdk/_generated/**` | generated | 87 files naming deleted ids | |
| `chio-temporal/pyproject.toml:38` | dependency | `cryptography>=42,<47` | |
| `chio-temporal/src/chio_temporal/executor.py:24-44` `CallerExecutor` protocol | key-load, sign, verify (caller supplies) | `kernel_public_key`, `sign(message)`, `verify_kernel_signature` | |
| `chio-temporal/src/chio_temporal/executor.py:79-87` `signing_wrapper` | wrapper | own copy of wrapper v1 | |
| `chio-temporal/src/chio_temporal/interceptor.py:495-505` | verify | receipt `kernel_key` must equal pinned key; `verify_kernel_signature` | `chio.receipt.v1` (`:73`) |
| `chio-temporal/src/chio_temporal/interceptor.py:617-618` | verify | `verify_kernel_signature` | `chio.caller-dispatch-authorization.v1` (`:72`) |
| `chio-temporal/src/chio_temporal/interceptor.py:659-660` | sign | `executor.sign` | `chio.caller-delivery-report.v1` (`:71`) |
| `chio-temporal/src/chio_temporal/interceptor.py:720-731` `_kernel_receipt_signing_bytes` | wrapper | signing body includes `bbs_signature` when present | `chio.receipt.v1` |
| `chio-temporal/tests/test_kernel_golden_vector.py:17-38` | key-gen (test) | `cryptography` `Ed25519PrivateKey.from_private_bytes(bytes([n])*32)` | |
| `packages/chio-bedrock/pyproject.toml:26` | dependency | `cryptography>=42,<47` | |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:16-17` | import | `cryptography...asymmetric.ed25519` | |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:125-133` `_receipt_signing_wrapper` | wrapper | own copy of wrapper v1 | `chio.receipt.v1` |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:297-332` | key-load | `Ed25519PrivateKey.from_private_bytes`, `Ed25519PublicKey.from_public_bytes` | |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:335-347` `sign_trusted_receipt_body` | sign | `private_key.sign(wrapper)` | `chio.receipt.v1` |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:350-423` `verify_trusted_receipt` | verify | `public_key.verify`, `kernel_key` must be in `trusted_kernel_keys` | `chio.receipt.v1` |
| `packages/chio-bedrock/src/chio_bedrock/metering.py:85` | verify | calls `verify_trusted_receipt` | |
| `packages/chio-bedrock/src/chio_bedrock/receipt.py:22, 136-142, 187-263, 472-490` `issue_receipt`, `_sign_body`, `verify_receipt` | sign, verify (MAC) | HMAC-SHA256 with default key `"chio-bedrock-local-verifier"`, written to the `signature` member | receipt-shaped |
| `chio-autogen/.../group_chat.py:118`, `chio-crewai/.../crew.py:44`, `chio-hermes/.../cli.py:111`, `chio-langgraph/.../scoping.py:63`, `chio-llamaindex/.../agent_runner.py:53` | doc / arg | "hex-encoded Ed25519" subject key | |

### 2.13 `sdks/swift`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `Sources/Chio/Chio.swift:18-22` `signReceipt` | sign (native) | uniffi | `chio.receipt.v1` |
| `Sources/chio_kernel_mobile/chio_kernel_mobile.swift:895-956, 993-1011` | generated (uniffi) | `sign_receipt`, `sign_receipt_relaying_trusted_body`, `verify_capability`, `verify_capability_with_context`, `verify_passport`, `verify_app_attest_evidence`, `verify_play_integrity_evidence` and checksums | |
| `Sources/Chio/Keystore.swift:20-66` `SecureEnclaveKeystore` | key-gen | `SecKeyCreateRandomKey`, `kSecAttrKeyTypeECSECPrimeRandom` | (device key) |
| `Sources/Chio/AppAttest.swift:1, 153` | hash | `CryptoKit` `SHA256` | |

### 2.14 `sdks/typescript`

| Site | Kind | API or type | Schema id |
|---|---|---|---|
| `chio-ts/src/invariants/crypto.ts:3-4, 16-34` | import, constants | `node:crypto` `createPrivateKey`, `createPublicKey`; Ed25519 SPKI/PKCS8 prefixes; P-256 and P-384 SPKI prefixes | |
| `chio-ts/src/invariants/crypto.ts:55-81` | key-load | Ed25519 private key from seed, public key from hex | |
| `chio-ts/src/invariants/crypto.ts:89-117` | key-load | shape checks, `publicKeyFromSeedEd25519` | |
| `chio-ts/src/invariants/crypto.ts:121` `signingWrapper` | wrapper | own copy of wrapper v1 | |
| `chio-ts/src/invariants/crypto.ts:135-145` `signWrappedCanonicalEd25519` | sign | `crypto.sign(null, wrapper, key)` | caller-supplied |
| `chio-ts/src/invariants/crypto.ts:166-190` `verifyWrappedCanonical` | verify | `crypto.verify` Ed25519 `:184`; ECDSA P-256/P-384 branch `:185-191` | caller-supplied |
| `chio-ts/src/invariants/crypto.ts:221-300` | key-load, verify | `createEcdsaPublicKey`, `verifyEcdsaSignature` (a1b row `:72`) | |
| `chio-ts/src/invariants/signing.ts:26-48` | sign, verify | `signWrappedJsonEd25519`, `verifyWrappedJson` | |
| `chio-ts/src/invariants/capability.ts:132, 243-270` | verify | `wrappedSignatureValid` | `chio.capability.v1`, delegation link |
| `chio-ts/src/invariants/receipt.ts:13, 289-335` | verify | `wrappedSignatureValid`, trusted signers | `chio.receipt.v1` |
| `chio-ts/src/dpop.ts:103-139` `signDpopProof` | key-load, sign | `publicKeyFromSeedEd25519` `:124`, `signWrappedCanonicalEd25519` `:139` | `chio.dpop_proof.v1` |
| `chio-ts/src/cognition_market.ts:313-317, 757` | key-load | buyer profile `challenger.seed` file; seller profile must not hold a seed | |
| `chio-ts/src/invariants/_generated/signed_artifact_schemas.ts` | generated id list | 153 deleted-id lines | |
| `packages/browser/src/index.ts:9-16` | verify | WASM `verify_receipt` from `chio_kernel_browser` | `chio.receipt.v1` |
| `packages/edge/src/index.ts:4-8, 45-72` | key-gen, sign, verify | WASM `mint_signing_seed_hex`, `sign_receipt`, `verify_capability`, `verify_receipt` | |
| `packages/workers/src/index.ts:10-13, 42-69` | key-gen, sign, verify | same WASM exports | |
| `packages/deno/src/index.ts:15-26, 52-55, 84-111` | key-gen, sign, verify | same WASM exports | |
| `packages/mobile/src/NativeChio.ts:3-5`, `src/index.ts:29-52` | sign, verify | native `signReceipt`, `verifyCapability`, `verifyPassport` | |
| `packages/wasm-core/src/index.ts:12` | decode | receipt hex before WASM verify | |
| `packages/node-http/src/sidecar-client.ts:160`, `src/types.ts:111-125` | verify (remote) | `POST /chio/verify` | |
| `packages/conformance/src/browser-subset.ts:4-54` | test vectors | verify-only subset of `receipt/v1.json`, `capability/v1.json` | |
| `packages/conformance/src/_generated/index.ts` | generated | 90 deleted-id lines | |
| `packages/passkey/src/request.ts:1-250` | WebAuthn only | `navigator.credentials.get` | delete per OQ 23 |

Site count: 142 table rows in section 2, generated files and remote calls included.

## 3. cutover-wave-items.md entries naming these crates

- Line 5 "## Items", bullet at line 10 (workflow receipt body freeze): `sdks/python/chio-sdk-python/src/chio_sdk/_generated/workflow/workflow_receipt_schema.py` follows from the schema file.
- Lines 15-22, "Delete four federation export ids", sub-bullet at line 20: "`sdks` (wave 7; generated unless noted): `go/chio-go-http/types.go` (22 matches; may be hand-written), `go/chio-go/invariants/signed_artifact_schemas_gen.go`, `python/chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py`, `python/chio-sdk-python/src/chio_sdk/_generated/__init__.py`, `python/chio-sdk-python/src/chio_sdk/_generated/federation/__init__.py` and the four `federation_*_schema.py` files beside it, `typescript/chio-ts/src/invariants/_generated/signed_artifact_schemas.ts`, `typescript/packages/conformance/src/_generated/index.ts`." Line 22: "No match under ... `crates/sdk` ...".
- Lines 23-29, "Kubernetes admission webhook verifies ML-DSA-87 (wave 7, SDK wave; proposed card `w7-k8s-webhook-mldsa-verifier`)": `sdks/k8s/webhooks/capability.go` (:5, :75-85, :255-307), `config.go`, `admission_test.go`; `server.go:124` 64 KiB cap; `controller/internal/reconciler/job_reconciler.go:642-647` subject key form and `controller/README.md:34`; `job_reconciler.go:505-524` and `internal/chio/types.go:192` 32 KiB receipt annotation; sizes; one unchecked item.
- Lines 127-129, "## SDK wave: bindings error codes (recorded by the plan steward, 2026-12-12)": `crates/sdk/chio-binding-helpers/src/error.rs` (about 92-117) and FFI constants in `chio-bindings-ffi`.
- Lines 162-167, "## Durable lifecycle checker": line 167 names "the Python verifier the SDK cards use for the generated vectors".
- Lines 228-230, "## From w2c (kernel-core), 2026-12-12": `chio-cpp-kernel-ffi` (with `chio-kernel-browser`, `chio-kernel-mobile`) must prove subject possession before `evaluate`; `evaluate_without_subject_proof_is_refused`; owning wave open.
- MASTER-PLAN section 6, Phase B rows: wave 3 "`chio-binding-helpers` and the xtask vector generator first"; "SDK start: SDKs begin against generated vectors: Rust KAT signer writes, Go reproduces byte for byte, Python and Node verify" (WS5); wave 7 "`sdks/`, `fuzz/`, `formal/`, `tests/`, `examples/`".

## 4. Role-table ids

No id in `role-table-ruled.md` has its sign or verify site in these folders. Ids signed or verified by hand-written SDK code, with roles from `w1b-keyset-roles-seal.md` section 3.4:

| Id | Role | SDK sites |
|---|---|---|
| `chio.receipt.v1` | Receipt | sign: `chio-cpp-kernel-ffi/src/lib.rs:506-552`, `chio-bedrock/receipt.py:335-347`, mobile `signReceipt` (Kotlin, Swift, TS), WASM `sign_receipt` (edge, workers, deno); verify: every receipt verifier in section 2 |
| capability token (`chio.capability.v1`) | Capability | verify only: binding-helpers, FFI, Go, Python, TS, k8s webhook, lambda extension, cpp-kernel-ffi |
| delegation link (`chio.delegation-link.v1`) | Subject | verify only: Go `capability.go:299`, Python, TS |
| `chio.dpop_proof.v1` | Subject | sign: `chio-cpp/src/dpop.cpp:137-138`, `chio-ts/src/dpop.ts:139` |
| `chio.caller-delivery-report.v1` | Subject | sign: `chio-temporal/interceptor.py:659-660` |
| `chio.caller-dispatch-authorization.v1` | Dispatch | verify: `chio-temporal/interceptor.py:617-618` |
| `chio.manifest.v1` | Manifest | verify: `chio-binding-helpers/src/manifest.rs:30-36`, FFI `:397` |

Deleted ids (CHIO-PQ-1 deleted-ids section): no hand-written SDK file names one. All hits are generated: `chio-go/invariants/signed_artifact_schemas_gen.go` (153 lines), `chio-py/src/chio/invariants/_generated_signed_artifact_schemas.py` (153), `chio-ts/src/invariants/_generated/signed_artifact_schemas.ts` (153), `packages/conformance/src/_generated/index.ts` (90), `chio-go-http/types.go` (89), `chio-sdk-python/src/chio_sdk/_generated/**` (87 files). Searched with `git grep -F -f` over a 155-id list, one package at a time.

## 5. Doc references

None of the `deleted-id-doc-references.md` lines is under `sdks/` or `crates/sdk/`; that list covers `spec/` and `docs/` only. The SDK-facing lines are the generated schema copies whose sources it lists (`spec/schemas/**`), which the deleting cards regenerate.

## 6. Facts the skeleton could not settle

- The brief cites CHIO-PQ-1 section 9.36 for deleted ids; in `/Users/connor/backbay/worktrees/arc/pq-spec/spec/CHIO-PQ-1.md` the section is 9.34 ("Deleted ids", line 1201). `deleted-id-doc-references.md` also says 9.36.
- `cutover-wave-items.md:20` says `chio-go-http/types.go` "may be hand-written"; its header says "DO NOT EDIT - regenerate via `sdks/go/chio-go-http/scripts/regen-types.sh` or `cargo xtask codegen --lang go`", so it is generated.
- The k8s webhook allows a `delegation_chain` member (`capability.go:28, 237`) but no code in `capability.go` verifies delegation link signatures; whether that is intended was not read further.
- `chio-bedrock` writes an HMAC-SHA256 (default key `"chio-bedrock-local-verifier"`) into a receipt's `signature` member (`receipt.py:22, 136-142, 263, 472`), next to a real Ed25519 path; whether this reaches production was not checked.
- `chio-temporal` includes `bbs_signature` in the receipt signing body (`interceptor.py:726-728`); whether the kernel does the same was not checked here.
- At least six hand-written copies of the 88-byte wrapper v1 exist outside Rust: Go `chio-go/invariants/signing.go:43`, `k8s/webhooks/capability.go:256`, `chio-py/.../signing.py:66`, `chio-temporal/.../executor.py:79`, `chio-bedrock/.../receipt.py:125`, `chio-ts/.../crypto.ts:121`. Other languages were not searched for a wrapper by name.
- The WASM (`chio_kernel_browser`) and uniffi (`chio_kernel_mobile`) builds come from Rust crates outside this family (assumed `crates/kernel/chio-kernel-browser`, `chio-kernel-mobile`); their `mint_signing_seed_hex` key generation was not read.
- Android Keystore and Secure Enclave generate EC keys (`Keystore.kt:21-60`, `Keystore.swift:46-66`); what those keys sign (device attestation or Chio artifacts) was not read.
- `chio-eval-receipt` has no real outer signature (only `test-sha256`); whether an eval-report bundle id is registered was not checked.
- `chio-sdk-python/src/chio_sdk/cognition_market.py:433` and `chio-ts/src/cognition_market.ts:313` hand a seed file to the `chio` binary; the seed format after the cutover is not settled here.
- Python and Go SDK packages pin `pure25519` and `cryptography`; no ML-DSA-87 library for Python, Go, TypeScript, C++, Kotlin, Swift or .NET was checked.
- `sdks/python/chio-process`, `chio-streaming` and the TS framework packages were searched only with the patterns above; a verifier with an unusual name would be missed.

## Steward scope addition (2026-12-12): passkey package deleted
Passkeys are deleted (chio-lead ruling, OQ 23). The w7-sdks card deletes:
- `sdks/typescript/packages/passkey` (`@chio-protocol/passkey`) and its README;
- `docs/demo/passkey/` (`main.ts`, `test-double.ts`, which the package tests import);
- the package and demo references in `scripts/check-sdk-release.sh:483`, `.github/workflows/release-npm.yml:85,570`, `fuzz/target-map.toml:69`, `sdks/typescript/scripts/size-budget.json`, `sdks/typescript/package.json` and its regenerated `package-lock.json`.
- Update the positive package matrix and test workspace in `scripts/tests/release-npm-package-matrix.test.sh:181` and `scripts/tests/check-sdk-release-ts-bun.test.sh:32`. Run both with Bash (required by `ci.yml:426,431` on `2949907fc5`). Regenerate the TypeScript signed-artifact schemas and conformance outputs after the registry cut. Verify no passkey package remains in the published workspace list.

The PR lists this public package removal (OQ 19 cuts table).
