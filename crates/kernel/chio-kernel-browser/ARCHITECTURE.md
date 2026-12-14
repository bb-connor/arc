# Browser kernel architecture

## Trust and lifetime

`wasm.rs` exposes a `PortableKernel` object backed by `PortableKernelCore`
in `kernel.rs`. The host supplies original JSON to `KernelConfigJson::decode`.
Kernel core checks the key sets, constructs the proof policy with a platform
clock and allocates bounded replay storage. Configuration refuses duplicate
keys within or across Capability and Receipt roles.

An instance reserves one destination store ID until drop. Wasm keeps a
thread-local set for the single-threaded module. Native builds share a mutex
with co-linked mobile and C++ bindings. Reentrant proof-store access returns
`kernel_unavailable`.
The in-memory table never evicts a live nonce to make room. Exhaustion
returns `proof_store_unavailable`. The host owns replay isolation across
module instances, library images and processes. Use a fresh replay authority
on reconstruction because proofs accepted with positive clock skew can
postdate the next start time.

`BrowserClock` reads wall and monotonic time and rejects invalid or
regressing readings. Native kernels use the security library's system clock.
Clock injection is limited to native unit tests. `WebCryptoRng` remains a
platform entropy adapter. No binding exports a signing seed.

## Invocation

1. `evaluate_input.rs` checks the original signed members. `wire.rs` uses
   object-only decoding and rejects unknown members. A request cannot
   specify its own authenticated identity. Governed approvals and
   supplemental authorization are unsupported and refused before proof work.
2. The kernel requires public subject key text and proof text. It verifies
   the capability with independent host scope roots and the negotiated
   feature context. The preflight uses a no-op budget registry. A capability
   refusal leaves the nonce available.
3. Kernel core verifies the Subject signature and the binding to the checked
   capability and request. The signed proof covers the replay authority,
   capability ID, server, tool, canonical argument hash, nonce, issuance
   second and subject key ID. It must postdate instance creation and pass
   the platform freshness check. Verification consumes the nonce once.
4. The adapter takes identity from the proof and evaluates the request with
   the actual caller-supplied budget snapshots. A different verified body,
   subject or capability ID causes denial. The adapter runs no guards.
   Even a matching grant requires separate mediated approval. The host
   remains responsible for durable accounting, revocation and execution.

The standalone capability method performs the base verification. The
contextual method checks scope roots and budget evidence. Neither method
consumes an invocation proof.

## Receipts and errors

`pure.rs` copies an incoming 32-byte seed into `Zeroizing` and immediately
wipes the caller's mutable buffer, including on length errors. The all-zero
seed is refused. Signing derives the signer ID from the Receipt key.
A supplied subject is refused because this binding has no receipt admission
handle. Public signing checks the content preimage. Trusted relay signing
accepts a body checked by an upstream producer.

Receipt verification decodes the original envelope, enforces its schema
role, resolves the signer ID under the local Receipt pins and checks the
signature, receipt ID and action hash. `signature_verified` is the only
success status. Receipt decision fields describe the signed artifact.

The binding maps expected failures to structured errors. Wasm panics trap
and may prevent cleanup or buffer copy-back. The host should wipe its own
buffers in `finally` and discard the trapped module. Native test coverage
does not establish JavaScript copy-back or platform behavior.

## Verification

Native tests cover proof bindings, replay, object shape, budget snapshots,
role separation and receipt signing. The browser suite exercises the
generated interface, verdict matrix and receipt corpus. Use the repository's
browser qualification workflow for headless testing. The signed receipt
corpus depends on the coordinated fixture cutover.
