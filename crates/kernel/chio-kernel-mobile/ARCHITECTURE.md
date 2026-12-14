# chio-kernel-mobile architecture

## Responsibility and boundary

The crate owns JSON-oriented synchronous Rust APIs and generated UniFFI
scaffolding for app embedding. `evaluate`, signing functions, capability
verification, attestation challenge and verification functions,
and receipt-envelope inspection are public. Metadata records and
`ChioMobileError` cross the language boundary through the UDL definitions.

Calls execute in the app process. The host app owns tool invocation, receipt
storage/upload, revocation, authoritative budget state, platform evidence
collection, issuer pins, and challenge/counter lifecycle. Rust-side FFI parity
alone cannot establish device or operating-system enforcement.

## Structure

`lib.rs` contains request conversion, context decoding, budget seeding, and API
entry points. `errors.rs` defines UniFFI-compatible error variants.
`clock.rs` delegates to the shared `SystemClock`. `rng.rs` wraps getrandom.
`src/chio_kernel_mobile.udl` defines the language surface; `build.rs` generates
scaffolding that `include_scaffolding!` incorporates. `examples/bindgen.rs`
provides the workspace-locked bindings generator. The bindings directory holds
Swift and Kotlin integration instructions.

## Data and control flow

`PortableKernel` owns disjoint role keys, the platform clock, a proof policy
and a mutex-protected nonce store. Its constructor reserves the destination
store UUID until the last handle drops. The native browser, C++ and mobile
bindings use one registry when linked together. A second live instance with
the same destination fails even if the other authority fields differ.
Independent library images and processes need distinct replay authorities.
Replay state lives in memory. On reconstruction provision a fresh authority
and obtain new proofs. The start time alone cannot exclude a proof accepted
with positive clock skew by the previous instance.

1. Decode the bounded request, checking signed members on their original
   bytes. Reject unsupported approval extensions, missing proofs and
   malformed public keys.
2. Verify the capability against the configured issuer keys and the
   host's independent scope pins. Verify any negotiated family context.
   Preflight uses a no-op registry so only evaluation admits budget shares.
3. Check the subject signature, request binding and time window, then
   consume the subject and nonce together. A full store refuses a new
   proof. A rejected capability consumes no nonce.
4. Evaluate with the proven subject ID, host budget snapshots and no
   additional guards. Compare the signed body with the preflight result.
   Return JSON denials for capability failures and mediated grants.
   Proof failures and malformed inputs surface as binding errors.

UniFFI wraps a Rust panic during unwinding as an unexpected error. Poisoned
replay state causes each later method call to return `Internal`. The host
must discard the handle and recover its trust and replay context before
issuing another call.

Signing functions consume a nonzero 32-byte seed. The UDL input-only
`SigningSeed` uses the native bytes representation. `signing_seed.rs`
wraps the incoming UniFFI buffer on entry, checks its signed big-endian
length against the complete payload and borrows that payload in place.
The guard wipes the entire allocation, including its framing, before
returning the Receipt-role signer. It also covers earlier argument errors
and unwinding. No nested or borrowed frame can enter this conversion.
The host owns Swift `Data`, Kotlin `ByteArray` and serialization buffers
before entry. The Rust guard cannot wipe those copies.
The content-bound signer checks a canonical preimage. The relay requires
an upstream trusted body. Both refuse a mismatched signer or a supplied
subject, which requires a separate kernel admission.

## Trust and platform invariants

Portable admission inherits core refusal of authenticated security context,
aggregate invocation enforcement, and cumulative approval enforcement.
Per-call parent snapshots can constrain delegated share admission but do not
persist usage across calls. The host must preserve trusted time and admission
context. No public entry point takes a clock.

`attest_app_attest` and `attest_play_integrity` emit challenge envelopes with
`requires_platform_evidence` status. They do not call the device APIs.
App Attest evidence verification requests production verification and disables
development fixtures. Play Integrity verification disables caller-supplied JWKS.
Production Play Integrity verification is currently unavailable: the pinned
Google key is a synthetic fixture, so the custody verifier rejects it through
its production-readiness guard. Custody test or `dev-fixtures` builds have a
separate fixture path; that path establishes only fixture behavior.
`inspect_mobile_receipt_envelopes` performs non-authoritative shape inspection.
The app must acquire evidence and manage replay/counter state separately.

`MobileRng` returns `RngError` when the OS entropy call fails and never
zero-fills. Signing with caller seeds independently rejects all-zero
seeds. `MobileClock` retains the shared clock's fallible reading contract.

## Dependencies

`chio-kernel-core` supplies admission and signing; `chio-core-types` supplies
artifacts and crypto. `chio-custody-hw` supplies platform evidence verifiers.
Serde, serde_json, hex, and sha2 handle wire conversion and challenge hashes.
UniFFI generates scaffolding and bindings. getrandom supplies native entropy.
zeroize protects the signing seed on return and unwind.
The crate uses hosted shared types and emits staticlib, cdylib, and rlib artifacts.

## Verification

`ffi_roundtrip` tests verdict conversion, malformed input, delegated budgets,
proof replay, signing refusal, issuer isolation and attestation envelopes.
`cross_ffi_parity` compares the Rust-facing mobile API with the C ABI adapter.
`oracle_round_trip` signs mobile receipt fixtures and checks export records with
a local fixture oracle. The independent trust input comes from each fixture.

```bash
cargo test -p chio-kernel-mobile
./scripts/qualify-mobile-kernel.sh
```

The script requires host FFI tests and at least one passing target-backed lane.
Apple lanes need Darwin, Apple SDKs, and `aarch64-apple-ios` or
`aarch64-apple-ios-sim`. Android arm64 needs `aarch64-linux-android`, cargo-ndk,
and an Android NDK. Missing environments receive explicit lane status.
