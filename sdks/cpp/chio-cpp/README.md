# Chio C++ SDK

`chio-cpp` is the first-class C++17 SDK for Chio hosted MCP sessions, receipt
queries, DPoP signing, deterministic invariant checks, and HTTP substrate
sidecar evaluation.

The public API is native C++: `std::string`, `std::string_view`, `std::vector`,
RAII-owned objects, and a user-supplied `HttpTransport`. Rust is used only
behind a narrow C ABI for deterministic security invariants such as canonical
JSON, SHA-256, ML-DSA-87 signing over the signing wrapper v2, and signed Chio
artifact verification.

## Public Surface

- `chio::Client` and `chio::Session` for hosted MCP session lifecycle and tool,
  resource, prompt, and task calls.
- `chio::ReceiptQueryClient` for receipt query API calls.
- `chio::invariants::*` for canonical JSON, SHA-256, ML-DSA-87, capability,
  receipt, and manifest verification. Keys and signatures use the `pk1.` and
  `sig1.` encodings of [CHIO-PQ-1.md](../../../spec/CHIO-PQ-1.md) section 6.
- `chio::DpopProof` and `chio::sign_dpop_proof(params, authority)` for
  `chio.dpop_proof.v1` request proofs. The required `DpopReplayAuthority`
  binds the independently configured destination, generation and freshness
  policy. Obtain it from authenticated configuration. `DpopProofBuilder`
  requires the same authority in its constructor. Signing does not prove
  activation, reserve a replay nonce or authorize execution.
- `chio::http::Evaluator` and HTTP request models for `spec/HTTP-SUBSTRATE.md`.

`ReceiptQueryClient` calls the trust service at its `--web-listen` URL. That
listener uses the public TLS profile with its own certificate and carries the
bearer read routes. The trust service's `--listen` address uses the Chio
profile, which this client does not connect to. `TODO(pq-code)`: card a7i
specifies `--web-listen`. It is specified and not built.

## Build

```bash
cmake -S sdks/cpp/chio-cpp -B target/chio-cpp \
  -DCHIO_CPP_BUILD_TESTS=ON \
  -DCHIO_CPP_BUILD_EXAMPLES=ON \
  -DCHIO_CPP_ENABLE_CURL=OFF
cmake --build target/chio-cpp
ctest --test-dir target/chio-cpp --output-on-failure
```

Enable the optional libcurl transport with `-DCHIO_CPP_ENABLE_CURL=ON`.
Production users can also supply their own implementation of
`chio::HttpTransport`.

The Rust build and imported FFI library share `CHIO_CPP_CARGO_TARGET_DIR`, which
defaults to `CARGO_TARGET_DIR` when set, otherwise the repository's `target`
directory. Set `-DCHIO_CPP_CARGO_TARGET_DIR=/absolute/path` to select it explicitly.
Relative target paths resolve against the repository root. When building the
FFI library separately, use the same target directory and configure CMake with
`-DCHIO_CPP_BUILD_RUST_FFI=OFF`.

## Install And Consume

```bash
cmake --install target/chio-cpp --prefix /tmp/chio-cpp
```

Consumer `CMakeLists.txt`:

```cmake
find_package(ChioCpp CONFIG REQUIRED)
add_executable(app main.cpp)
target_link_libraries(app PRIVATE ChioCpp::chio_cpp)
```

## Boundaries

The Rust ABI is intentionally limited to JSON strings and byte buffers with
explicit `chio_buffer_free` ownership. Session runtime, HTTP transport,
callbacks, subscriptions, and tool orchestration stay in C++.

Guard authoring lives in the separate `sdks/guard/chio-guard-cpp` package so
WASM component tooling does not burden ordinary C++ client users.
