# Chio Final Architecture

Status: architecture target, not an implementation patch

> **Large-doc status**
> - Category: live architecture contract.
> - Owner: Chio architecture and runtime maintainers.
> - Currentness: current for the v1 Chio architecture target; line-number
>   evidence is illustrative and must be rechecked against the live tree.
> - Last verification command: `python3 scripts/check-architecture-docs.py docs/architecture/CHIO_FINAL_ARCHITECTURE.md`.

This document defines the Chio architecture for federation, attest, runtime,
and pheromone surfaces.

The public product model is:

- `chio federation`: treaty scope, governance ladders, peer pins, bilateral
  co-signing, and federation authority material.
- `chio attest`: buyer and auditor proof verification, supply-chain
  attestation verification, and runtime quote verification under distinct
  subcommands.
- `chio runtime`: local live admission, trust-floor state, runtime proof
  regeneration, and operator-owned policy evaluation.
- `chio pheromone`: operator pheromone policy, concentration query, and query
  reporting.

The rule is hard: emitters, schemas, public commands, fixtures, and docs use
Chio names only. Historical artifact inspection belongs outside the active
runtime and attest surfaces.

## Current State Map

This section is grounded in the current source tree. Line numbers are evidence,
not a stability promise.

### Pheromone runtime

- `crates/trust/chio-pheromone-runtime/src/lib.rs:155` defines
  `PheromoneAdmissionPolicyDocument`, the operator's pheromone policy.
  `TODO(pq-code)`: confirm this type carries `chio.runtime.pheromone-policy.v1`.

### Treaty, buyer proof, and DSSE

- `crates/kernel/chio-runtime-core/src/treaty.rs:374` rejects destructive
  `crdt_commutative` action classes during computed intersection.
- `crates/kernel/chio-runtime-core/src/treaty.rs:458` rejects the same invariant
  when loading an intersection. That is the correct fail-closed invariant.
- `crates/kernel/chio-runtime-core/src/buyer/packet.rs:19` exposes a public
  hash-only buyer verifier. The current worktree returns unresolved when no
  hydrated DSSE hash is supplied at line 122. Final architecture makes that
  public semantic non-negotiable: hash-only paths can be informative, but they
  cannot be accepted.
- `crates/kernel/chio-runtime-core/src/buyer/review_package.rs:226` hashes the
  hydrated bilateral DSSE and passes it into the packet verifier at line 227.
  That is the right full-review path.
- `crates/kernel/chio-runtime-core/src/buyer/strict_dsse.rs:89` builds
  `TreatyBoundBilateralDsseReview` from verifier-owned package and trust
  context.
- `crates/trust/chio-federation/src/bilateral_verifier.rs:494` defines
  `TreatyBoundBilateralDsseReview`; line 508 verifies the treaty-bound strict
  bilateral DSSE.
- `crates/trust/chio-federation/src/bilateral.rs`,
  `crates/trust/chio-federation/src/bilateral_dsse.rs`, and
  `crates/trust/chio-federation/src/bilateral_verifier.rs` expose production
  documentation and verifier error text as strict Chio bilateral DSSE wording.
- `crates/trust/chio-federation/src/lib.rs` and the active CLI receipt explain help
  text use Chio production wording for selective disclosure and DSSE
  conformance. Focused public-surface guards keep retired wording out of active
  production comments.
- `crates/kernel/chio-kernel/src/kernel/tests/federation_cosign.rs:334` verifies that
  runtime treaty metadata is preserved into kernel-produced DSSE. Line 439
  tests request, signer, lease, and governance mismatches fail closed.

### CLI and artifacts

- `crates/products/chio-cli/src/cli/types.rs:350` defines top-level
  `chio federation`.
- `crates/products/chio-cli/src/cli/types.rs:356` defines top-level `chio attest`.
- `crates/products/chio-cli/src/cli/types.rs:362` defines top-level `chio runtime`.
- `crates/products/chio-cli/src/cli/types.rs:368` defines top-level `chio pheromone`.
- `crates/products/chio-cli/src/cli/types.rs` now gives the public `chio runtime` and
  `chio pheromone` command trees Chio-named type boundaries
  (`ChioRuntimeCommands` and `ChioPheromoneCommands`).
- The public `chio federation authority` and `chio federation treaty` command
  trees now use Chio-named type boundaries (`ChioAuthorityCommands` and
  `ChioTreatyCommands`).
- The nested public `chio federation authority trust-bundle` tree now uses
  `ChioTrustBundleCommands`.
- `spec/schemas/registry.json` registers active Chio schema IDs with Chio-native
  `artifactKind` values. The schema registry gate fails active Chio schema
  files whose JSON Schema `title` uses retired naming, and fails active Chio
  schema text under the checked schema roots, including
  `spec/schemas/chio-wire/`, when stale wording appears.
- `spec/schemas/chio-federation/v1/` now owns the active federation authority
  wrapper schemas for authority profiles, issuance requests, issuance bundles,
  local signing keys, revocation publication requests, revocation checkpoints,
  peer pins, and verifier trust bundles. New authority emitters write
  `chio.federation.*` wrapper IDs.
- `cargo xtask check fixtures runtime` and
  `scripts/check-chio-authority-issuance.sh` own Chio pheromone schema,
  fixture, public query CLI validation, and federation authority issuance
  validation.
- `scripts/check-chio-runtime-spine.sh`, `scripts/check-chio-runtime-policy.sh`,
  `scripts/check-chio-runtime-proof-parity.sh`,
  `scripts/check-chio-runtime-ops-hardening.sh`, and
  `scripts/check-chio-runtime-orchestration.sh` own runtime spine, policy, proof
  parity, ops, and orchestration validation.
- `scripts/check-chio-proof-package.sh`,
  `scripts/check-chio-treaty-bound-provenance.sh`, and
  `scripts/check-chio-live-treaty-buyer-closure.sh` own proof package,
  treaty-bound provenance, and live treaty buyer closure validation.
- Generated help for normal public Chio federation, runtime, and pheromone
  commands uses Chio material names.
- `chio receipt explain bilateral` JSON and human output describe the DSSE
  envelope as treaty-bound Chio bilateral invocation material without emitting
  the old Chio bilateral spec path.
- `crates/trust/chio-attest-buyer/src/lib.rs` is now the Chio-named buyer proof API
  boundary. It now accepts live `chio.attest.buyer-attestation-packet.v1`
  packets and `chio.attest.buyer-attestation-review-package.v1` full review
  packages, and emits Chio verification and review report schemas, while using
  the hardened buyer core for strict DSSE semantics.
  Fallible public helpers now return the Chio-owned `BuyerAttestationError`
  rather than publicly aliasing or reexporting the historical runtime error.
- `crates/products/chio-cli/src/cli/chio/dispatch/buyer.rs` exposes Chio-named buyer
  command handlers. `chio attest buyer ...` routes through those handlers.
  Buyer proof replay runs through Chio buyer APIs, so the CLI no longer names
  `chio_attest_buyer_core::` or `chio_runtime_core::` inside the buyer dispatch
  module.
- `crates/products/chio-cli/src/cli/chio/dispatch/buyer.rs` exposes
  `cmd_chio_attest_buyer_verify_proof` for Chio-native proof-package
  verification.
- `crates/products/chio-cli/src/cli/chio/dispatch/pheromone/runtime.rs:109`
  exposes the Chio-named pheromone query handler. The public
  `chio pheromone query` dispatcher calls that handler in
  `crates/products/chio-cli/src/cli/dispatch`.
- `crates/products/chio-cli/src/cli/chio/dispatch/runtime/*.rs` expose Chio-named
  runtime handlers for admission, signing and peer-weight hashing, pheromone
  evaluation, orchestration, operations, retention planning, and loopback.
  Public `chio runtime ...` dispatch now uses Chio-named command enum matches
  and calls only Chio-named runtime handlers.
- Nested public `chio runtime policy`, `peer-weights`, `pheromone`,
  `orchestrate`, `ops`, and `ops retention` subtrees now use Chio-named type
  boundaries.
- `crates/kernel/chio-runtime/src/lib.rs` is now the Chio-named runtime admission and
  orchestration facade. Public `chio runtime ...` dispatch modules call
  `chio_runtime::` instead of naming `chio_runtime_core::` directly. The
  facade now uses explicit runtime API exports rather than a wildcard reexport
  of the runtime core, and its named public runtime error is no longer a type
  alias to the lower-level runtime error. Its public kernel hook is
  `ChioRuntimeAdmissionHook`. CLI-facing fallible runtime facade
  helpers now return `chio_runtime::ChioRuntimeError` through thin wrappers
  instead of direct-reexporting historical helper signatures.
- `crates/products/chio-cli/src/cli/chio/dispatch/treaty.rs` exposes Chio-named
  federation treaty handlers for intersection, admission, and packet
  verification. Public `chio federation authority ...` and
  `chio federation treaty ...` dispatch uses Chio-named command enum matches
  and calls those handlers.
  Treaty intersection and cross-boundary admission helpers now live in
  `chio-federation`, so the Chio federation treaty handler no longer calls
  `chio_runtime_core::` directly.
- Treaty evidence validators now accept Chio-native federation IDs for
  cross-kernel continuations, receipt lineage statements, receipt lineage
  bundles, and bilateral invocations.
- `crates/products/chio-cli/src/cli/chio/dispatch/authority.rs` exposes Chio-named
  federation authority handlers for issuance, checkpoint publication, and trust
  bundle assembly. Public `chio federation authority ...` dispatch calls those
  handlers.
- `crates/trust/chio-attest-verify/Cargo.toml:2` defines
  `chio-attest-verify`. Its trust boundary is TEE quote verification, which
  is boundary-register row 5 ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md)
  section 16). Buyer proof verification must not be collapsed into that
  crate. `TODO(pq-code)`: confirm the crate description.
- `chio attest runtime-quote verify` must not return success from
  `report-data` equality alone. Report-data-only mode is an unresolved
  diagnostic; accepted verification requires quote bytes, a TEE kind, verifier
  collateral, and a `chio-attest-verify` backend compiled through the
  `tee-quotes` feature.

## Target Boundaries

### `chio-pheromone`

Owns pure pheromone semantics:

- concentration query math and evaporation
- no SQLite, HTTP, CLI, or runtime trust roots
- no dependency on reputation implementation; reputation enters as an injected
  weight function pinned to an epoch

### `chio-pheromone-runtime`

Owns operator pheromone policy and query reporting:

- JSON schema validation before serde for the pheromone policy, peer weights,
  and query reports
- SQLite persistence for the local pheromone store that concentration queries
  read

The runtime layer is where Rust defaults are most dangerous. A schema-invalid
policy must not become valid through serde defaults.

### `chio-federation`

Owns federation primitives:

- bilateral handshake and peer pinning
- treaty scope and governance ladder references
- strict DSSE verification
- Chio-native schema IDs for treaty scope, ladder intersection, and
  cross-boundary admission, with legacy Chio IDs accepted only for
  compatibility reads

This crate should not know about CLI command compatibility.

### `chio-kernel`

Owns trusted runtime mediation:

- capability validation, guard evaluation, tool dispatch, and receipt signing
- runtime admission hook integration
- kernel-native federation co-signing
- strict DSSE production from runtime treaty material

Kernel-produced federation DSSE must carry the runtime treaty binding,
capability lease reference, governance receipt reference, policy summary,
consistency model, consistency anchor, signers, request hash, outcome hash, and
receipt hashes. If runtime material is missing or mismatched, the kernel denies
before emitting a DSSE envelope.

### `chio-attest-buyer`

Target module boundary, with the first public API extraction now present:

- buyer and auditor proof package verification
- buyer packet and buyer review reporting
- receipt presentation verification (full receipts, holder-signed)
- trust-bundle and verifier-context validation
- strict DSSE hydration requirements

This crate is the future owner for cross-vendor buyer proof. The current slice
bridges to `chio-runtime-core` to preserve the strict DSSE semantics while
moving callers to the Chio-named boundary. The live packet/report boundary now
uses `chio.attest.buyer-attestation-packet.v1` and
`chio.attest.buyer-attestation-verification-report.v1`; the live full review
boundary now uses `chio.attest.buyer-attestation-review-package.v1` and
`chio.attest.buyer-attestation-review-report.v1`. Legacy proof replay for full
buyer review now lives behind the `chio-attest-buyer` API instead of the CLI.
Fallible JSON, hash, packet, review, and lineage helper APIs now return the
Chio-owned `BuyerAttestationError`. Public buyer packet, review, lineage,
continuation, bilateral invocation, runtime evidence manifest, report, and
schema-ID types are Chio-owned in this crate; historical Chio runtime shapes
are private conversion targets at the strict verifier edge. It may depend on
`chio-federation` for treaty-bound DSSE verification, but it must not absorb
TEE quote verification.

The public hash-only buyer packet verifier may return a diagnostic report, but
`accepted` must be false unless hydrated DSSE bytes were supplied by the full
review path and verified under strict treaty-bound rules.

### `chio-attest-verify`

Existing crate boundary:

- TEE quote verification behind feature gates
- tenant policy loading for expected TEE identity

This crate remains the single source of truth for TEE attestation. TEE quote
chains keep the vendors' classical algorithms; that is boundary-register row 5
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 16). Sigstore, cosign and
Rekor are not Chio mechanisms, and Chio release artifacts are verified against
the release manifest's ML-DSA-87 builder signature and SLH-DSA seal
([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 10.3).
It does not own buyer proof packages or cross-kernel treaty DSSE. The public
`chio attest` namespace may expose both families, but the crate boundaries stay
separate:

- `chio attest buyer ...` routes to `chio-attest-buyer`
- `chio release verify ...` checks a release against the release manifest
- `chio attest runtime-quote ...` routes to `chio-attest-verify`

### `chio-runtime`

Target module boundary, now present as a Chio-named explicit API boundary over
the historical runtime core while the implementation split continues:

- live admission profile, trust floor, trusted verifiers, peer weights, runtime
  evidence manifests, proof regeneration, and local orchestration reports
- no public Chio command naming
- no schema-invalid runtime policy accepted by Rust defaults

The facade exposes operation-owned runtime admission through a hook bound to a
qualified SQLite source and a provisioned destination authority. Admission occurs
inside kernel execution. Standalone admission and pheromone evaluation commands
are not exposed; signing commands prepare inputs for the kernel-owned path.

## Public CLI Model

The final public CLI is:

```text
chio federation authority ...
chio federation treaty ...
chio attest buyer verify ...
chio attest buyer packet ...
chio release verify ...
chio attest runtime-quote verify ...
chio attest buyer verify-proof ...
chio runtime proof ...
chio runtime ops ...
chio pheromone query ...
```

Retired command behavior:

- the final public CLI has no retired product command tree
- proof-package verification lives under `chio attest buyer verify-proof`
- bulk migration or byte-inspection tooling lives in a separate migration tool,
  not under the main public command tree
- active commands emit only Chio-native schema IDs

Hard cutover is cleaner than broad public backwards compatibility. Existing
callers that produce old artifacts should break loudly and move to Chio-native
commands.

## Schema and Artifact Naming

Final naming policy:

- New schema IDs use `chio.*`.
- New schema files live under Chio-native directories such as
  `spec/schemas/chio-pheromone/v1` and future `spec/schemas/chio-federation/v1`,
  `spec/schemas/chio-attest/v1`, and `spec/schemas/chio-runtime/v1`.
- `artifactKind` values in `spec/schemas/registry.json` use Chio-native names.
- Every schema semantic change requires three tracked changes in the same
  patch: schema file, registry entry, and `spec/schemas/MANIFEST.sha256`.
- Gate scripts must fail when a schema exists but is untracked, unregistered,
  or absent from the manifest.
- JSON schema is authoritative for external documents. Rust structs must use
  `deny_unknown_fields` for live policy documents, and defaults must be present
  in schema as explicit defaults or be rejected.

Signed artifact policy:

- active attest, federation, runtime, and pheromone artifacts use Chio-native
  schema IDs
- registry entries backed by retired schema roots are removed from the active
  registry
- active verifiers reject retired proof schema IDs instead of silently accepting
  them
- migrations regenerate fixtures and signed material through Chio-native
  emitters rather than preserving old IDs

Current enforcement: `scripts/check-chio-schema-registry.sh` fails any active
Chio schema file that is not tracked by Git, any active Chio schema file absent
from `registry.json` or `MANIFEST.sha256`, any registry entry that points at
the retired schema root, and any active Chio schema text that permits retired
schema IDs.

## Runtime Admission

Runtime admission is verifier-owned and fail-closed:

- trust floor comes from receiver-owned runtime policy and
  `chio.runtime.trust-floor-state.v1`
- peer weights are receiver-owned and pinned to a reputation epoch
- runtime policy must be schema-valid before serde
- no implicit defaults in Rust can authorize a missing field
- runtime reports carry the policy hash, schema IDs, verifier roots, and
  failure codes used for the decision
- runtime evidence manifests bind every file and signed artifact used to
  regenerate proof

`chio runtime` is not a synonym for "local fixture runner". It is the local
authority surface for live admission decisions.

## Buyer Proof

Buyer proof has two distinct APIs:

- Full review: package, hydrated DSSE bytes, trust bundle, verification context,
  and strict treaty-bound verification. This path may return `accepted: true`.
- Hash-only packet verification: packet plus hashes and reports. This path is a
  diagnostic preflight only and must return `accepted: false` unless the
  hydrated DSSE hash was supplied by the full review path after actual DSSE
  bytes were verified.

Required semantics:

- `verification_state = "unresolved"` means `accepted = false`.
- `verification_state = "hash_resolved"` means hydrated DSSE was available and
  matched the packet hash.
- Admission report claims about `bilateral_dsse` are never enough by
  themselves.
- CLI report output must surface unresolved DSSE plainly.
- The standalone buyer-packet CLI path must not look equivalent to full buyer
  review.

Supply-chain and runtime attestation are separate from buyer proof. They remain
owned by `chio-attest-verify` and appear under separate `chio attest
supply-chain` and `chio attest runtime-quote` subcommands.

## Federation, Treaty, and DSSE

Final federation architecture has four signed materials:

- treaty scope: participant set, treaty IDs, subject classes, validity window,
  required ladder manifest refs
- governance ladder manifest: action class, mode, destructive flag,
  consistency model, co-sign requirements, evidence requirements
- ladder intersection: co-signed intersection of participants' ladders
- strict bilateral DSSE: per-action receipt envelope signed by both kernels

Invariants:

- Destructive action classes cannot be `crdt_commutative`, neither when
  computing nor when loading an intersection.
- A strict DSSE must include treaty binding, subject, lease, governance receipt,
  consistency anchor, and pinned signers.
- Kernel-native DSSE must preserve runtime treaty material. Synthesizing generic
  DSSE from defaults is not acceptable for cross-kernel buyer proof.
- Mismatched request, signer, lease, governance, treaty, or subject material
  fails closed before DSSE emission or buyer acceptance.
- Package-carried trust material never overrides verifier-owned trust bundles.

## Historical Verification Boundary

Active emitters, schemas, commands, fixtures, and docs use Chio names. Verifiers
may still recognize deprecated schema IDs when checking old signed artifacts
because historical verification must preserve exact bytes and schema IDs already
present in signed receipts. That compatibility path is read-only and does not
authorize new artifact emission.

## Required Validation Gates

For architecture-only changes:

- `git diff --check`
- em dash scan on edited docs

For implementation phases:

- `cargo fmt --all -- --check`
- `git diff --check`
- touched-file em dash scan
- focused unit tests for each invariant changed
- relevant gate scripts, including schema/manifest gates
- `cargo clippy --workspace -- -D warnings` before merging broad Rust changes

No broad cargo gate is required for this document-only architecture pass.

## Non-Goals

- Do not preserve public Chio compatibility for new artifacts.
- Do not rewrite bytes inside historical signed artifacts.
- Do not put reputation weighting inside `chio-pheromone`.
- Do not let naming work hide trust-boundary fixes.

## Risks

- Release qualification can still drift because schema, registry, and manifest
  discipline is enforced by focused gates rather than one complete release
  qualification suite.
- New runtime policy loaders must keep schema validation before serde parsing;
  direct parsing outside the validated path can reintroduce silent omissions.
- A hard CLI cutover will break callers. That break is acceptable for new
  emitters because compatibility shims are more dangerous than explicit
  migration.
- Retired schema roots are removed from the active registry; the remaining risk
  is new emitters accidentally writing retired IDs.
