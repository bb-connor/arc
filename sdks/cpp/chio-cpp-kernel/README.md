# Chio C++ Kernel SDK

`chio-cpp-kernel` is the C++17 wrapper for offline Chio evaluation. It uses
the separate **kernel ABI 2** exported by `chio-cpp-kernel-ffi`. Its error
codes belong to that ABI. Kernel code 4 is retired. The hosted C++ SDK,
its transport and its helper ABI have a different contract.

## Configure one kernel per replay scope

Include `<chio/kernel.hpp>`. Construct a `chio::kernel::Kernel` from
`KernelOptions` supplied by the host. Authenticate both parts independently
of any invocation.

- `config_json` contains the [portable kernel configuration](../../../crates/sdk/chio-cpp-kernel-ffi/README.md).
  Configure at least one Capability issuer and a unique proof replay authority.
  Any Receipt signers must be disjoint from issuers.
- `capability_trust_roots` maps each approved issuer KeyId to its authorized
  scope hash. Both strings are 64 lowercase hexadecimal characters. Never
  derive scope roots from the presented token.

Custom `policy_json` remains unsupported and causes construction to fail
closed. The default build has no native backend. `Kernel::ffi_enabled()`
reports whether the backend was compiled in. Check `ready()` after construction
and inspect `initialization_error()` on failure. An ABI mismatch, missing
policy, refused replay store or unavailable backend cannot admit a call.

The kernel exclusively owns its native handle. Moving the object transfers
the existing replay state. Copying is disabled. Keep the owner alive across
invocations and wait for outstanding calls before moving or destroying it.
Concurrent evaluations on the handle serialize in Rust. The replay store lives
in memory. Use a fresh replay authority after a restart and avoid independent
owners across processes or library copies.

## Evaluate a request

Supply `EvaluateRequest::request_json` with `request_id`, `server_id`,
`tool_name` and `arguments`. Supply the signed `capability_json` as its own
original JSON object. Pass the Subject public key as `subject_key` in `pk1.`
text and the signed `chio.dpop_proof.v1` envelope as `caller_proof` in
unpadded base64url. Issue the proof after the kernel's startup second and
use a fresh proof and nonce for each attempt. Rust checks the platform clock
and derives the acting identity. There are no request time or issuer overrides.

`EvaluateResult::allowed()` requires a completed evaluation and an explicit
allow. A completed denial has `ok == true`. Check `error_code` for operational
failures, including `subject_proof_refused`, `proof_store_unavailable` and
`kernel_unavailable`. A panic, poisoned handle or malformed ABI response
disables further calls on that owner. Never retry by constructing a new nonce
store. No call dispatches tools or maintains persistent spend accounting.

## Offline example

`chio_cpp_kernel_offline_evaluate HOST_POLICY_FILE` reads three LF-terminated
UTF-8 lines from a deployment-controlled file. The lines contain compact
`KernelConfigJson`, a trusted issuer KeyId and the approved scope hash, in
that order. Pass the file path through trusted process configuration. The
example accepts no trust material on standard input.

After `READY`, send four LF-terminated lines per call on standard input.
Use the compact request object, compact signed capability, Subject public key
and fresh proof, in that order. The process keeps the kernel alive and prints
`allow` or `deny` for each invocation. Close input after the last call.
Exit 0 means at least one call and all allowed. Exit 1 means a denial.
Exit 2 indicates invalid input, unavailable kernel or I/O failure.

## Build

```bash
cmake -S sdks/cpp/chio-cpp-kernel -B target/chio-cpp-kernel
cmake --build target/chio-cpp-kernel
ctest --test-dir target/chio-cpp-kernel --output-on-failure
```

The default fail-closed build needs no Cargo. To test the native package
against the matching Rust header and static library, the repository provides
`./sdks/cpp/chio-cpp-kernel/scripts/check-with-ffi.sh`. The enabled CTest
suite also builds an isolated ownership test with instrumented ABI functions.
It checks version refusal, buffer release, moves and error propagation.
It cannot establish cryptographic verification or replay protection.

## Live proof and replay test

Use the enabled native `chio_cpp_kernel_tests` executable with the independent
Rust driver from the repository root.

```bash
cargo run --locked -p chio-cpp-kernel-ffi --example cpp_kernel_live -- /absolute/path/to/chio_cpp_kernel_tests
```

The driver launches the executable with `--live` and provides four policy
lines, then waits for `READY` before issuing a live proof. It supplies six
more lines for a request, trusted token, token issued by a Receipt-only key,
Subject key, proof and subject-free receipt body. The test requires missing
proof refusal, wrong-role denial, a valid allow and replay refusal on the same
native handle after a move. It also checks that both C signing exports wipe
the caller's mutable seed on success and error. The public C++ wrapper exposes
only evaluation.

The live protocol requires `READY`, then `PASS`, clean stdout EOF and exit 0
within 60 seconds. Any extra output, failed assertion, timeout or nonzero
exit fails the check. A disabled backend refuses `--live`. Ordinary CTest
does not run this independent driver.
