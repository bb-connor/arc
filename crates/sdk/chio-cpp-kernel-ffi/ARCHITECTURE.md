# chio-cpp-kernel-ffi architecture

## Responsibility and boundary

ABI 2 has ten C exports. The version and build queries identify the library,
`chio_kernel_new` and `chio_kernel_free` manage a kernel, and
`chio_kernel_buffer_free` returns result allocations. Three operations take
a live kernel for evaluation or inspection. The two receipt signers take
independent seed buffers. The ABI exposes no caller-selected clock.

`src/lib.rs` implements the boundary. `src/evaluate_input.rs` separates signed
members from ordinary request arguments. `chio-kernel-core` owns portable
configuration, clocks, subject proof verification, capability policy, budget
admission and receipt signing. `chio-core-types` supplies closed signed objects,
role-separated keys, signatures and canonical JSON.

## Kernel lifetime

`KernelConfigJson` rejects malformed or repeated members and resolves a
nonempty Capability issuer set into `DisjointRoleKeys`. Optional
`receipt_signers` must also be nonempty if present. Repeated keys and keys in
both roles fail construction. Receipt pins grant no capability authority.
Only the host configures keys. Evaluation and inspection reject issuer lists
in their input.

Each `ChioKernel` owns the keys, a `SystemClock`, a `SubjectProofPolicy` and
a mutex-protected `PortableNonceStore`. Only unit tests inject a fixed clock.
Construction reserves the destination store UUID after validating configuration.
The C++, mobile and native browser bindings share one registry when linked
together. A duplicate fails with `replay_store_in_use`. Drop releases the
reservation and the in-memory nonce history. Provision fresh replay authorities
on reconstruction and across independent library images or processes. A proof
accepted with positive clock skew can postdate the replacement's start time.

The nonce capacity defaults to 4,096 and ranges from 1 to 65,536. Unexpired
nonces remain until expiry even at capacity. Refusing a full store preserves
existing entries. A proof issued at or before kernel startup is stale.
A new deployment should use a fresh authority because the store is volatile
and the issuance window permits bounded clock skew.

## Evaluation and capability flow

1. Decode the original input under the 1 MiB request bound and reject duplicate
   keys. Apply signed JSON validation separately to the capability and optional
   direct root. Request arguments can use ordinary JSON number spellings.
   Reject unsupported governed approvals, intent and supplemental authority.
2. Require both `caller_proof` and `subject_key` and parse the latter as
   canonical `pk1.` text. Check issuer KeyIds and scope hashes in
   `capability_trust_roots`. The host authenticates these hashes,
   `peer_capabilities`, `direct_root_capability` and `parent_budget_snapshots`.
3. Preflight with `verify_capability_full_with_root` and `NoopBudgetRegistry`.
   This checks negotiated features, the issuer's signature and role, time and
   scope binding before proof consumption. An untrusted token gets a denial
   without burning the nonce. Seed a fresh budget registry from the supplied
   parent shares and admitted children.
4. `verify_subject_proof` checks the signed subject KeyId against both the
   verified capability and the public key. The signed body binds the replay
   authority, capability ID, server, tool, SHA-256 of canonical arguments,
   issuance time and nonce. Consume the nonce after checking the binding,
   freshness and signature. A refused proof consumes no nonce.
5. Set the acting identity from the proven subject. `evaluate_full_with_root`
   uses the actual budget registry once, with no guards or session filesystem
   roots. Compare the resulting verified capability's ID, subject and signed
   body against preflight. Pending approval, missing grant evidence and
   grants with invocation, cost or DPoP requirements cannot return an offline
   allow. The result carries a verdict, optional reason and matched grant index.

The bare inspection operation checks a token without invoking the tool. The
context variant accepts `token` plus host policy and budgets and uses the full
verifier. Both produce a metadata snapshot with `subject_key_id`,
`issuer_key_id`, scope JSON and times. Only evaluation consumes nonces.
Neither nonce storage nor the per-call budget registry provides persistent
invocation or spend accounting.

## Signing and trust invariants

Both exports install a wiping guard over the entire caller-provided seed
before reading JSON. An invalid length or all-zero value is refused. Rust
copies use `Zeroizing`, and the original caller buffer is cleared before
signing. The signing key is bound to the Receipt role. The signed body must
name its KeyId. Neither function has operation-bound admission evidence, so
a supplied subject returns `AdmissionMismatch`.

The ordinary signer decodes the hex preimage and checks its SHA-256 against
`content_hash`. The host must bind the preimage to the actual content shown
or delivered. The relay delegates this check to a trusted upstream producer
and is reserved for forwarding when no preimage is available. Neither signer
persists the result, advances a log or establishes that evaluation occurred.

## Pointer ownership, errors and threading

A non-null string must remain readable and unmodified through its first NUL.
The caller supplies an exclusive, initialized seed slice within one allocation
of at most `PTRDIFF_MAX` bytes, separate from all other inputs. The output slot
for construction is aligned, writable, disjoint and written only on success.
Callers must keep a kernel alive throughout each operation and synchronize
destruction after the final user exits. Passing null to `chio_kernel_free` is
a no-op. Other invalid or dangling pointers violate the ABI contract.

Results contain status, error code and an owned byte buffer. Empty buffers have
a null pointer and zero length. The caller releases every buffer exactly once
with its original pointer and length. `run_ffi` catches unwinding panics around
argument reads and processing. A panic while holding the nonce lock poisons
the handle, and later operations fail closed. Aborting panics cannot unwind.
The version getter and buffer release do no fallible processing.

| Status | Meaning |
| --- | --- |
| 0 | Completed. Inspect the verdict before dispatch. |
| 1 | Operation refused or failed. |
| 2 | Caught panic with fixed diagnostic and code 255. |
| 3 | Null argument with code 255. |

| Error code | Meaning |
| --- | --- |
| 0 | No error |
| 1, 2, 3 | Invalid JSON or UTF-8, invalid hex, invalid capability |
| 5, 6 | Signer key mismatch, signing failure including admission mismatch |
| 7, 8, 9 | Invalid public key, subject proof refused, proof store unavailable |
| 10, 11, 12 | Invalid configuration, weak entropy, invalid seed length |
| 255 | Internal error or non-operation status |

## Verification

`src/tests.rs` drives exported functions with a test-only clock and checks
proof binding, replay and capacity, delegated budgets, unsupported authority,
receipt preimages, seed erasure, panic containment, pointer errors and symbol
coverage. Regenerate `include/chio/chio_kernel_ffi.h` from `cbindgen.toml`
when changing the interface. The crate has no build script that updates the
header automatically. Cross-binding tests in `chio-kernel-mobile` exercise
parity with independently reserved replay domains.
