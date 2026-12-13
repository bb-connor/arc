# chio-kernel-browser

The browser binding checks signed Chio capabilities, subject proofs and
receipts. A successful capability check returns `pending_approval` with
`authorized: false`. A mediator still needs to run the execution guards.

## Start a kernel

Build with `wasm-pack build crates/kernel/chio-kernel-browser --target web`
from the workspace root. Serve the generated `pkg/` and [demo](examples/demo.html)
on the same local origin. The browser needs `Date.now()` and `performance.now()`.

```js
import init, { PortableKernel } from "../pkg/chio_kernel_browser.js";

await init();
const kernel = new PortableKernel(hostConfigJson);
try {
  for await (const requestJson of signedInvocations) {
    const verdict = kernel.evaluate(requestJson);
    showVerdict(verdict);
  }
} finally {
  kernel.free();
}
```

Supply the original configuration JSON from a trusted host. A configuration
has the following fields.

| Field | Value |
| --- | --- |
| `capability_issuers` | Nonempty array of `pk1.` public keys |
| `receipt_signers` | Optional nonempty array of distinct `pk1.` public keys |
| `proof_replay_authority` | Object with `destination_store_uuid`, `dpop_authority_id`, `expectation_id`, `proof_ttl_secs` and `max_clock_skew_secs` |
| `proof_nonce_capacity` | Optional integer from 1 to 65,536. Defaults to 4,096. |

Use disjoint keys for the two roles. Set proof TTL to at most 300 seconds
and clock skew to at most 30 seconds. Keep the instance alive across calls.
A second live instance for the same store within this module is refused.
The nonce table is local to that instance. Avoid splitting a replay domain
across tabs, workers or module copies.

## Evaluate and verify

- `kernel.verify_capability(tokenJson)` checks the base capability.
  `kernel.verify_capability_with_context(requestJson)` takes `token`,
  `capability_trust_roots` and optional negotiation and budget evidence.
  Supply scope hashes pinned by the host under lowercase issuer key IDs.
  Never derive those roots from the token itself.
- `kernel.evaluate(requestJson)` takes `capability`, `capability_trust_roots`,
  `subject_key`, `caller_proof` and a `request` containing `request_id`,
  `server_id`, `tool_name` and `arguments`. The subject key is `pk1.` text.
  The proof is unpadded base64url of canonical `chio.dpop_proof.v1` JSON.
  Sign it after the kernel's start second with a fresh nonce. It binds the
  replay authority, subject ID, capability ID, server, tool, SHA-256 of the
  canonical arguments, nonce and issuance time. The platform clock checks
  both proof and capability validity.
- `kernel.verify_receipt(receiptJson)` requires a configured Receipt key.
  It returns `verification: "signature_verified"` after checking the pinned
  signature, receipt identity and action hash. Archive qualification and
  revocation remain separate checks.

Pass original JSON strings into the bindings. Parsing and reserializing
signed inputs in JavaScript can erase duplicate keys and round integers.
Ordinary refusals throw an object containing `code` and `message`. A Wasm
panic traps. Discard the module after a trap.

## Keys and examples

The free function `sign_receipt(bodyJson, seed)` accepts a subjectless
`body` and its exact `canonical_content` byte array. Use a disposable
32-byte `Uint8Array` for the seed. The binding wipes it on every normal
return, including errors. Clear any host copies in a `finally` block.
The separate `sign_receipt_relaying_trusted_body` path is reserved for a
trusted producer that has already checked the content. Store `receipt_json`
from the result. The `receipt` view is only for display.

The [demo module](examples/demo.js) accepts original requests and receipts.
Its `signAndEvaluate` helper uses a host-provided `signWrappedSubject(schema,
bytes)` callback returning the `sig1.` signature of the Chio-wrapped body.
The callback keeps the Subject key in the host keystore. The optional
`signAndVerify` helper takes a disposable Receipt seed supplied by the host.
The module never generates or returns signing seeds.

See [Architecture](ARCHITECTURE.md) and the [portable kernel](../chio-kernel-core/README.md).
