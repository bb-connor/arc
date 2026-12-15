# Chio Swift SDK

The Swift SDK packages `chio-kernel-mobile` for iOS as a private
Swift Package Manager distribution.

## Framework artifact

The SDK links a local `ChioKernel.xcframework` for iOS device and
simulator builds. The repository does not contain it: committed binaries
cannot be audited, so every checkout builds its own from source.
`scripts/build-ios-framework.sh --install` writes it to
`sdks/swift/Frameworks/ChioKernel.xcframework`, which `.gitignore` excludes.

Concretely:

- `sdks/swift/Package.swift` declares a local `binaryTarget` for
  `ChioKernel` at that path. The package does not resolve until the
  framework is built.
- The built framework contains the static libraries, C headers and
  `module.modulemap` for the FFI module.
- `Sources/chio_kernel_mobile` compiles the generated Swift bindings as a
  package target. The public wrapper imports that required target directly.
- The C-ABI mobile attestation entry points
  (`crates/kernel/chio-kernel-mobile/src/lib.rs`) return challenge envelopes
  and verifier results instead of `AttestationUnavailable`.

## Build

The build script does these steps:

1. Build the Rust static libraries for the iOS device and simulator
   targets.
2. Run the workspace-locked `chio-kernel-mobile` bindgen example, so the Swift
   generator and the Rust scaffolding use the same UniFFI version.
3. Create
   `target/release-qualification/mobile-kernel/ios/ChioKernel.xcframework`
   and a hashed `build-manifest.json` that records the source commit.
4. With `--install`, copy the framework, the generated Swift source and the
   build manifest into the package. Then run `bash scripts/test-swift-sdk.sh`
   on macOS to exercise the native calls and the non-authoritative inspection.

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
bash scripts/build-ios-framework.sh --install
bash scripts/test-swift-sdk.sh
```

CI rebuilds the framework from the commit under test before it runs the Swift
tests, so a test never runs against a stale binary. Missing generated bindings
fail compilation rather than silently using an unavailable stub.

## Minimum Platform

The package pins iOS 15.0. App Attest is available on iOS 14+, but
the support floor is iOS 15.0 so the SDK stays inside Apple's current
supported deployment window.

## App Attest

`Sources/Chio/AppAttest.swift` wraps `DCAppAttestService` for key
generation, attestation, and assertion issuance. The server must
verify freshness and challenge binding through the Rust
`chio-custody-hw::attestation` verifier before minting a mobile
capability.
