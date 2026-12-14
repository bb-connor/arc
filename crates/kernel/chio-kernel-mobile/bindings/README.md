# chio-kernel-mobile: operator bindings guide

This directory documents how to generate the Swift (iOS) and Kotlin
(Android) bindings for `chio-kernel-mobile` and link the static /
shared library into a mobile app. The crate itself ships pure Rust;
all language bindings are emitted at build time by the UniFFI
toolchain from `src/chio_kernel_mobile.udl`.

## Prerequisites

- Rust toolchain matching the workspace `rust-version` (1.93+).
- Use the workspace-locked bindgen example:

  ```bash
  cargo run --locked -p chio-kernel-mobile --example bindgen -- --help
  ```

  This uses the same UniFFI version in `Cargo.lock` as the mobile Rust
  scaffolding. Use this command prefix in place of an independently installed
  `uniffi-bindgen` for the generation commands below.

- iOS target: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  x86_64-apple-ios`.
- Android target: `rustup target add aarch64-linux-android
  armv7-linux-androideabi i686-linux-android x86_64-linux-android`, plus
  the Android NDK (r25+) with a `cargo-ndk` wrapper or hand-rolled
  linker config pointing at the NDK-supplied clang.

## One-command verification

Run the repo-local verification suite from the workspace root:

```bash
./scripts/qualify-mobile-kernel.sh
```

It records four lane results under
`target/release-qualification/mobile-kernel/`:

- `host_ffi`: Rust-side JSON-in / JSON-out roundtrip tests
- `ios_device`: `aarch64-apple-ios` static library build
- `ios_sim`: `aarch64-apple-ios-sim` static library build when the target
  is installed
- `android_arm64`: `aarch64-linux-android` shared-library build when a
  real NDK toolchain is provisioned through `cargo-ndk`

Status values are explicit:

- `pass`: the lane ran on this host and succeeded
- `environment_dependent`: the host is missing the required SDK, target, or
  NDK tooling, so the script records that honestly instead of pretending the
  lane was qualified
- `fail`: the host had the required prerequisites and the lane still failed

The overall qualification gate fails unless at least one target-backed iOS or
Android lane runs and passes. The host FFI test is required coverage, but it
does not by itself qualify the mobile target surface.

## PortableKernel

Create one instance per replay store. Supply a host-controlled configuration
to the constructor. This example shows the field layout. Replace the
placeholders with provisioned values before use.

```json
{
  "capability_issuers": ["pk1.<issuer-public-key>"],
  "proof_replay_authority": {
    "destination_store_uuid": "<unique-destination-uuid>",
    "dpop_authority_id": "<authority>",
    "expectation_id": "<expectation>",
    "proof_ttl_secs": 300,
    "max_clock_skew_secs": 30
  },
  "proof_nonce_capacity": 4096
}
```

An optional `receipt_signers` list has to be disjoint from the issuer set.
The host must supply the scope roots and parent budget data independently
of the submitted token. Contextual verification takes the following shape.

```json
{
  "token": {},
  "capability_trust_roots": {"<issuer-key-id>": "<authorized-scope-hash>"}
}
```

Replace the empty object with the signed token. Optional context members
are `peer_capabilities`, `direct_root_capability` and `parent_budget_snapshots`.
For evaluation use `capability` in place of `token`, include the same trust
context and add these three top-level fields.

```json
{
  "subject_key": "pk1.<subject-public-key>",
  "caller_proof": "<base64url-proof>",
  "request": {
    "request_id": "request-1",
    "server_id": "srv-a",
    "tool_name": "echo",
    "arguments": {"msg": "hello"}
  }
}
```

The subject signs a `chio.dpop_proof.v1` proof covering its key ID, the
capability ID, tool server and name, canonical argument hash, authority,
nonce and issuance time. Send the canonical JSON proof as unpadded
base64url. Issue it after the kernel's start second. Reuse the instance
for the replay domain and generate a new proof for each call. The kernel
uses the device clock. A full store fails closed and the host cannot
override time. A second live handle for the same store fails construction.
UniFFI converts an unwinding panic to an unexpected error. A poisoned
instance refuses all further calls with `Internal`.

`verify_capability` checks a token against the instance issuer pins and
clock. Use `verify_capability_with_context` for full scope and budget checks.
Neither verification method grants permission to invoke a tool.

## Receipt signing and platform evidence

Pass a nonzero 32-byte seed as Swift `Data` or Kotlin `ByteArray`.
Regenerate the bindings with the matching UDL. Its input-only `SigningSeed`
uses the platform bytes type. Rust wipes the incoming UniFFI buffer after
entry. Wipe host copies on success and failure, including failures during
serialization before Rust takes ownership. `sign_receipt` recomputes the content hash from
the supplied hex preimage. Use `sign_receipt_relaying_trusted_body` only
for bodies authenticated upstream. Both functions refuse a supplied
receipt subject. The signer ID must match the Receipt-role signing key.

The five mobile attestation and inspection functions stay separate.

- `attest_app_attest(key_id, challenge_hex)`: produce the App Attest
  challenge envelope the native DeviceCheck attestation object must bind
  to.
- `verify_app_attest_evidence(key_id, challenge_hex, app_id, attestation_cbor_hex, previous_counter)`:
  verify an Apple App Attest attestation object against the pinned Apple
  root, the issued challenge, the app id, and counter monotonicity.
- `attest_play_integrity(nonce_hex)`: produce the Play Integrity nonce
  envelope the platform JWS must bind to.
- `verify_play_integrity_evidence(token, expected_nonce, expected_package_name, expected_audience, jwks_json)`:
  verify a Play Integrity JWS against the pinned Google JWKS and the
  expected nonce, package name, and audience claims. Production verification
  remains blocked on the pinned trust root. Caller-supplied keys are disabled.
- `inspect_mobile_receipt_envelopes(receipt_json, evidence_json)`: shape-check a
  mobile receipt against App Attest or Play Integrity evidence before it
  is handed to the hosted oracle. Returns an explicit non-authoritative
  status; it does not authorize a capability or prove device integrity.

## Generating the Swift bindings

```bash
# 1. Build the static library for every iOS architecture you ship for.
CARGO_TARGET_DIR=target/mobile cargo build \
    --release --target aarch64-apple-ios -p chio-kernel-mobile
CARGO_TARGET_DIR=target/mobile cargo build \
    --release --target aarch64-apple-ios-sim -p chio-kernel-mobile
CARGO_TARGET_DIR=target/mobile cargo build \
    --release --target x86_64-apple-ios -p chio-kernel-mobile

# 2. Emit the Swift bindings.
mkdir -p out/swift
uniffi-bindgen generate \
    --language swift \
    --out-dir out/swift \
    crates/kernel/chio-kernel-mobile/src/chio_kernel_mobile.udl
```

`out/swift/chio_kernel_mobile.swift` is the module file to drop into
Xcode. `out/swift/chio_kernel_mobileFFI.h` is the matching C header;
package it together with a `.xcframework` that lipos the three
static libraries (`libchio_kernel_mobile.a`) from step 1.

### Linking in Xcode

1. Create an xcframework with `xcodebuild -create-xcframework`.
2. Add the framework to your app target's **Frameworks, Libraries,
   and Embedded Content** section.
3. Import the module in Swift: `import chio_kernel_mobile`.
4. Construct `try PortableKernel(configJson: configJson)` and reuse it.
   See the [Swift API](swift/ChioKernel.md) for method and signer examples.

## Generating the Kotlin bindings

```bash
# 1. Build the shared library for every Android ABI you ship for. Use
#    cargo-ndk (`cargo install cargo-ndk`) to hand the correct linker
#    to rustc automatically.
CARGO_TARGET_DIR=target/mobile cargo ndk \
    --target aarch64-linux-android --target armv7-linux-androideabi \
    --target x86_64-linux-android --target i686-linux-android \
    -o android/jniLibs build --release -p chio-kernel-mobile

# 2. Emit the Kotlin bindings.
mkdir -p out/kotlin
uniffi-bindgen generate \
    --language kotlin \
    --out-dir out/kotlin \
    crates/kernel/chio-kernel-mobile/src/chio_kernel_mobile.udl
```

`out/kotlin/uniffi/chio_kernel_mobile/chio_kernel_mobile.kt` is the
module file to drop into the `src/main/java` tree of your Android
Gradle module. `android/jniLibs/<abi>/libchio_kernel_mobile.so` goes
into `src/main/jniLibs/<abi>/` alongside the module's resources.

### Linking in Gradle

1. Add `net.java.dev.jna:jna:5.14.0@aar` to the module dependencies
   (UniFFI-generated Kotlin uses JNA to load the shared library).
2. Confirm the JNI libs are packaged under `src/main/jniLibs`.
3. Import the module in Kotlin: `import uniffi.chio_kernel_mobile.*`.
4. Construct `PortableKernel(configJson)` and reuse it.
   See the [Kotlin API](kotlin/ChioKernel.md) for method and signer examples.

## Offline receipt sync pattern

1. Provision the issuer policy, scope pins, and fresh replay authority.
2. Submit a signed proof for each request. Invoke a tool only on an explicit
   allow verdict. The offline gate denies grants that need mediated usage
   accounting or a separate DPoP enforcement path.
3. Bind the receipt to the displayed content before queueing it in durable
   storage. The host owns revocation, usage accounting and the queue.
4. On reconnect, upload the queued receipts through the operator's ingestion
   channel. The receiver verifies signatures with its own Receipt-role pins.

## Qualification artifacts

`./scripts/qualify-mobile-kernel.sh` emits:

- `target/release-qualification/mobile-kernel/report.md`
- `target/release-qualification/mobile-kernel/summary.json`
- one `*.log` file per lane

That output is the authoritative host-local record of which mobile lanes are
currently qualified versus environment-dependent. A run with only
environment-dependent target lanes is not release-qualified.

## UniFFI bindgen invocation verification

`uniffi-bindgen` is NOT installed on every operator host. To run the
verification step during local development:

```bash
# After cargo install uniffi-bindgen (see Prerequisites):
uniffi-bindgen generate --language swift --out-dir out \
    crates/kernel/chio-kernel-mobile/src/chio_kernel_mobile.udl
uniffi-bindgen generate --language kotlin --out-dir out \
    crates/kernel/chio-kernel-mobile/src/chio_kernel_mobile.udl
```

The Swift / Kotlin files listed in this directory
(`bindings/swift/ChioKernel.md` and `bindings/kotlin/ChioKernel.md`)
are hand-authored API references that mirror the UDL interface
verbatim. They are the single source of truth for the Swift /
Kotlin surface; the generated files should match them shape-for-shape.
