# AGENTS.md

## What is Chio?

Chio is a post-quantum kernel for agentic computing. In agentic computing, the program is no longer an input to the computer; it is an output of it. A kernel is the component that mediates the exercise of delegated authority over its resources, and records every decision it makes. Chio builds that on capability-based security, signed attestation (ML-DSA-87), and privilege separation. The kernel mediates every tool call: capabilities are time-bounded and verifiable, guards evaluate input and output before anything crosses a trust boundary, and every decision is signed into an append-only receipt log. Policy and guards ship as first-class native components (`chio-policy`, `chio-guards`, `chio-data-guards`, `chio-external-guards`, `chio-wasm-guards`); no external policy engine is required.

## Five Components

1. **Agent** - untrusted LLM-powered process that consumes tools via capability tokens.
2. **Runtime Kernel** - trusted mediator (TCB) that validates capabilities, runs the guard pipeline, and signs receipts.
3. **Tool Servers** - sandboxed processes implementing tools, isolated from each other and from the agent.
4. **Capability Authority** - issues, scopes, and revokes time-bounded capability tokens.
5. **Receipt Log** - append-only Merkle-committed log of signed attestations over every decision and tool call.

## Crate Map

`crates/` holds 164 `Cargo.toml` manifests: 159 crates in 12 functional subfolders (`core`, `economy`, `guards`, `kernel`, `observability`, `platform`, `products`, `protocol`, `sdk`, `security`, `tooling`, `trust`), plus 5 nested helper manifests (fuzz, redactor and conformance-driver packages). Every crate lives at `crates/<group>/chio-<name>`; see `Cargo.toml` for the full member list. The table below names each folder, its representative crates, and its purpose.

| Folder (`crates/<group>`) | Representative crates | Purpose |
|---------------------------|-----------------------|---------|
| `core` | `chio-core`, `chio-core-types`, `chio-errors`, `chio-fixed`, `chio-decision-model`, `chio-arena`, `chio-adversarial-suite` | Shared types (capabilities, scopes, grants, receipts, canonical JSON, signing), error vocabulary, Q16.16 checked fixed-point arithmetic, sealed decision-model projection, and the adversarial test arena. |
| `kernel` | `chio-kernel`, `chio-kernel-core`, `chio-kernel-browser`, `chio-kernel-mobile`, `chio-runtime`, `chio-runtime-core`, `chio-runtime-harness` | Capability validation, guard pipeline, receipt signing, platform variants, and runtime wiring/harness. |
| `guards` | `chio-guards`, `chio-data-guards`, `chio-external-guards`, `chio-wasm-guards`, `chio-policy`, `chio-guard-registry`, `chio-predicate-dag` | Native guard implementations, policy evaluation, the guard registry, and the alloc-free three-valued predicate rule DAG evaluator. |
| `protocol` | `chio-mcp-adapter`, `chio-mcp-edge`, `chio-a2a-adapter`, `chio-acp-edge`, `chio-openai-adapter`, `chio-openapi-mcp-bridge`, `chio-cross-protocol`, `chio-tower` | Wrap external protocols (MCP, A2A, ACP, OpenAPI, AG-UI) and provider tool-call dialects as Chio tool servers (28 crates). |
| `economy` | `chio-metering`, `chio-credit`, `chio-finding`, `chio-market`, `chio-open-market`, `chio-settle`, `chio-link`, `chio-anchor`, `chio-underwriting`, `chio-appraisal` | Metering, pricing, signed finding artifacts, markets, credit, underwriting, settlement, and anchoring. On-chain settlement and anchoring build only with the `web3` feature. |
| `trust` | `chio-did`, `chio-credentials`, `chio-federation`, `chio-governance`, `chio-reputation`, `chio-attest-verify`, `chio-tee`, `chio-weights` | DID handling, verifiable credentials, federation, governance, attestation, and TEE (21 crates). |
| `observability` | `chio-siem`, `chio-lineage`, `chio-log-redact`, `chio-metrics-spec`, `chio-otel-receipt-exporter` | SIEM event export, lineage, log redaction, metrics spec, and OTel receipt export. |
| `platform` | `chio-control-plane`, `chio-store-sqlite`, `chio-manifest`, `chio-config`, `chio-workflow`, `chio-http-core`, `chio-http-session` | Runtime wiring, persistent stores, signed tool manifests, config, workflow, and shared HTTP/session primitives. |
| `products` | `chio-cli`, `chio-api-protect`, `chio-proof-room`, `chio-mercury`, `chio-mercury-core`, `chio-finding-market-server`, `chio-finding-worker` | The `chio` CLI and the binaries and product surfaces built on the kernel. |
| `security` | `chio-keyring`, `chio-pki`, `chio-tls`, `chio-secret-broker`, `chio-cage`, `chio-decoy`, `chio-flow`, `chio-quarantine` | Key transparency and seals, PKI and the ML-KEM-1024 TLS profile, brokered credentials, native-tool admission, deception, information-flow labels, and quarantine detection. |
| `sdk` | `chio-guard-sdk`, `chio-guard-sdk-macros`, `chio-binding-helpers`, `chio-bindings-ffi`, `chio-cpp-kernel-ffi`, `chio-eval-receipt` | Guard authoring SDK, FFI bindings, and receipt evaluation helpers. |
| `tooling` | `chio-conformance`, `chio-spec-codegen`, `chio-spec-validate`, `chio-trace-validate`, `chio-lsp`, `chio-test-support` | Conformance suite, spec codegen/validation, trace validation, LSP, and shared test support. |

## Build and Test

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo fmt --all -- --check
```

### Toolchain prerequisites

- **`wasm32-unknown-unknown` target** (required for `chio-wasm-guards` tests): `rustup target add wasm32-unknown-unknown`. The test harness compiles Rust example guards to WASM on first run.
- **`componentize-py`** (optional, Python guard tests): builds the gitignored `sdks/guard/chio-guard-py/dist/tool-gate.wasm` via `cd sdks/guard/chio-guard-py && ./scripts/build-guard.sh`. Tests skip gracefully when the artifact is absent.
- **TinyGo + wasi-virt** (optional, Go guard tests): builds `sdks/guard/chio-guard-go/dist/tool-gate.wasm` via `cd sdks/guard/chio-guard-go && ./scripts/build-guard.sh`. Tests skip gracefully when the artifact is absent.

## Conventions

- **Fail-closed**: errors during evaluation deny access. Invalid policies reject at load time.
- **Clippy**: `unwrap_used = "deny"`, `expect_used = "deny"` in all crates.
- **Serialization**: canonical JSON (RFC 8785) for all signed payloads.
- **Commit messages**: conventional commits (`feat:`, `fix:`, `docs:`, `test:`, etc.).
- **No em dashes** in code, comments, or documentation. Use hyphens or parentheses.
- **No legacy or backward compatibility.** Chio has not shipped, so nothing outside this repository depends on an old API, wire format or schema. When an interface changes, change every caller and delete the old path in the same PR. Do not add legacy adapters, deprecated aliases, dual APIs, default trait methods that preserve an old shape, `Legacy*` test doubles, version fallbacks for unshipped formats, or migrations from unshipped schema versions. The one exception is interop with an external protocol revision that Chio must speak (for example an older MCP revision a current client still sends); name the external revision in the code.

## Key Files

- Protocol spec: `spec/PROTOCOL.md`
- Core types: `crates/core/chio-core/src/lib.rs`
- Kernel: `crates/kernel/chio-kernel/src/lib.rs`
- Native guards: `crates/guards/chio-guards/src/lib.rs`
- Policy engine: `crates/guards/chio-policy/src/lib.rs`
- Manifest format: `crates/platform/chio-manifest/src/lib.rs`
- Docs index: `docs/README.md`
- Python adapter primitives (redact, security, receipts, filters): `sdks/python/chio-adapter-base/`; integration overview at `docs/guides/integrations/CHIO-ADAPTER-BASE.md`.
