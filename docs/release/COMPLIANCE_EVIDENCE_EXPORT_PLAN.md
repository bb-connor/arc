# Compliance Evidence Export Plan

## Goal

Produce a turnkey export that a regulated operator can hand to an auditor and
independently verify without a running Chio node.

The first implementation target is a filesystem package generated from local
SQLite state. Remote trust-control export can follow the same manifest shape
later.

## Initial Implementation Boundary

### Authenticated package continuation (October 3, 2026)

The current package producer requires an existing private `--kernel-seed-file`
(a 32-byte ML-DSA-87 seed). It signs `export-envelope.json` using
`SignedExportEnvelope`: an ML-DSA-87 signature over signing wrapper v2 under
the schema id `chio.evidence_export_commitment.v1`, covering the canonical
manifest digest and the canonical complete
bundle/transparency/federation-policy digest. Every consumed
package file must appear exactly once in the signed manifest. Unsigned legacy
packages require re-export from a trusted source.

`evidence verify` and `evidence import` require `--trust <file>`, a
verifier-owned `chio.verifier-trust.v1` file that pins the deployment's
SLH-DSA cold root (`rpk1.`), obtained independently (trust mode B,
[CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 7.1). The verifier does not
read a flat list of kernel keys. It resolves the package signer and every
tool receipt, child receipt and checkpoint signer through the key log, and
evaluates each key's status at the artifact's anchored log position
(section 10). The offline verifier requires an `archive-verified` result
(section 11): every receipt must be included under a checkpoint with a
consistency proof to a sealed head. A package whose heads lack a valid seal
yields at most `signature-verified` and is refused. Each tool proof also
binds its receipt signer to its checkpoint signer. There is one verification
path for ML-DSA-87; no strict or lenient variant exists. `TODO(pq-code)`: the
trust file schema and the evidence-bundle format (WS2). File reads are bounded to
64 MiB each and the manifest inventory to 256 MiB total; Unix readers refuse
symlink components and non-regular files.

```sh
chio evidence verify --input ./evidence-package --trust ./verifier-trust.json
chio --receipt-db imported.sqlite3 evidence import --input ./evidence-package \
  --trust ./verifier-trust.json
```

Import also requires the existing signed bilateral federation policy attachment.

Pending card a8ac: import verifies only under operator-configured trust; the request carries no `trust` member.
The trust file's optional `checkpoint_trust_anchor` holds a complete
independently obtained `CheckpointPublicationTrustAnchorBinding`. Every publication must match its
identity, anchor identity/reference, certificate reference and profile version;
the binding is covered by the signed payload. Without this input, a package's own
anchor assertion remains `transparency_preview`. This is configured external
trust, not online PKI or transparency discovery. Obtain keys and anchor bindings
through an independent trusted channel, never from the package being verified.

Authenticated remote export collects raw records; the CLI signs locally with
explicit custody and never sends the private seed. Remote import uses the same
verifier before forwarding or storage. Its authenticated service administrator
supplies the independent trust file in the request; the service does
not derive trust from embedded package keys. A receiver-owned persistent trust
roster is a separate deployment policy.

Retained archive reads use the authenticated watermark ledger. Uncheckpointed
tool records are retained explicitly in `uncheckpointed-receipts.ndjson`. Child
records have pinned signatures and envelope coverage; independent child Merkle
proofs and full-bundle certificate remediation remain separate work.

The original first-pass plan below is retained as historical scope.

This plan was the pulled-forward foundation work for the later roadmap item. The
first coding pass shipped:

- one CLI entry point for local export
- one package manifest format
- receipt, child-receipt, checkpoint, and capability-lineage export
- inclusion-proof generation for every exported tool receipt covered by a
  checkpoint
- retention metadata and export query metadata
- optional policy source attachment when the operator provides `--policy-file`

It still explicitly defers:

- remote trust-control export over HTTP
- automatic policy-source recovery when only `policy_hash` is known
- signed package attestations
- compression/encryption modes beyond plain directory or tarball output

## Proposed CLI

```sh
chio evidence export \
  --receipt-db receipts.sqlite3 \
  --kernel-seed-file ./kernel.seed \
  --admin-all \
  --output ./evidence-package \
  --since 1700000000 \
  --until 1700600000 \
  --policy-file ./policy.yaml
```

Optional follow-on flags:

- `--archive-db <path>` include archived receipts/checkpoints in the same package
- `--require-proofs` fail if any exported receipt is not covered by a checkpoint
- `--format dir|tar` output as directory (default) or tarball
- `--capability <id>` restrict export to one delegation chain
- `--agent-subject <key>` restrict export to one operator-visible principal

## Package Layout

```text
evidence-package/
  export-envelope.json
  manifest.json
  receipts.ndjson
  child-receipts.ndjson
  checkpoints.ndjson
  capability-lineage.ndjson
  inclusion-proofs.ndjson
  uncheckpointed-receipts.ndjson
  checkpoint-publications.ndjson
  checkpoint-witnesses.ndjson
  checkpoint-consistency-proofs.ndjson
  checkpoint-equivocations.ndjson
  retention.json
  query.json
  policy/
    source.yaml              # only when --policy-file is provided
    metadata.json
  README.txt
```

## Manifest Contents

`manifest.json` should include:

- package schema version
- generated-at timestamp
- host/kernel public key if available
- receipt database path basename
- archive database basename when used
- query scope (`since`, `until`, `capabilityId`, `agentSubject`)
- counts for each exported artifact
- proof coverage summary:
  - receipts covered by checkpoint proof
  - receipts not yet checkpointed
- hashes of every emitted file

## Data Acquisition Plan

### Receipts

- Reuse `SqliteReceiptStore::query_receipts` for scoped tool receipts.
- Add a child-receipt query path in the exporter module so nested-flow audit
  records are not dropped from the package.

### Checkpoints

- Add a receipt-store helper to list checkpoints whose batches intersect the
  exported receipt seq range.
- Export the signed checkpoint statement and signature exactly as stored.

### Inclusion proofs

- For each exported tool receipt, locate the checkpoint batch covering its seq.
- Rebuild the Merkle leaf set for that checkpoint batch from stored receipt
  bytes.
- Call `build_inclusion_proof` and emit one NDJSON record containing:
  - receipt id
  - seq
  - checkpoint seq
  - leaf index
  - proof path
  - checkpoint root
- If no checkpoint covers the receipt:
  - include a manifest count under `uncheckpointed_receipts`
  - fail only when `--require-proofs` is set

### Policy attachment

- Chio receipts persist `policy_hash`, but not the source policy artifact.
- The first exporter version should accept `--policy-file` and emit:
  - raw source file
  - source hash
  - runtime hash if the CLI can load it through the existing policy loader
- If no policy file is supplied, the package must still export the `policy_hash`
  values already embedded in receipts and checkpoints.

### Retention metadata

- Export the active retention configuration used for the live DB when known.
- If exporting against an archive DB, include archive path metadata. Records
  remain verifiable after a key rotation because key status is evaluated at
  each record's anchored log position.

## Suggested Code Layout

- `crates/kernel/chio-kernel/src/evidence_export.rs`
  - package manifest types
  - inclusion-proof record types
  - local SQLite export helpers
- `crates/products/chio-cli`
  - CLI orchestration
  - output directory/tar writing
  - policy-file attachment handling
- `crates/products/chio-cli/src/main.rs`
  - new `evidence export` subcommand wiring

## Acceptance Criteria For The First Coding Pass

- a local operator can generate a complete evidence package from SQLite
- every exported receipt either has an inclusion proof or is explicitly marked
  uncheckpointed
- package contents verify against stored checkpoint signatures
- nested-flow child receipts are included
- docs explain how the package maps to the Colorado and EU compliance documents

## Immediate Follow-On After First Implementation

1. Add remote trust-control export over authenticated HTTP.
2. Add package verification tooling (`chio evidence verify`).
3. Add signed package manifests for chain-of-custody workflows.
4. Add compliance-specific report views on top of the exported package.

## Tenant-Scoped Disclosure

Tenant-scoped evidence exports (`chio evidence export --tenant <id>`) carry an
explicit `disclosureNotice` field on the manifest with schema
`chio.evidence_export_disclosure_notice.v1`. The notice documents which
cross-tenant aggregate fields the exported checkpoint set inherently reveals.
Admin-all exports do not attach the notice because the operator already
requested cross-tenant visibility.

### What is disclosed and why

`KernelCheckpointBody` is signed by the kernel and covers the full per-batch
Merkle tree. Inclusion-proof verification against the signed checkpoint root
requires the body fields to remain authentic. As a result, even an export
scoped to one tenant retains the following signed-body fields:

- `batch_start_seq`, `batch_end_seq`: full batch seq range across all tenants
- `tree_size`: number of leaves in the batch's Merkle tree (cross-tenant
  count)
- `merkle_root`: the signed root that authenticates the entire batch
- `checkpoint_seq`, `issued_at`, `previous_checkpoint_sha256`: chain identity
  and timing across the cross-tenant checkpoint stream

`CheckpointPublication` records (`checkpoint-publications.ndjson`) mirror
these fields as `entry_start_seq`, `entry_end_seq`, and `log_tree_size`.
Verifiers re-derive them from the signed checkpoint body, so omitting the
file would not narrow the disclosure surface; the published copies are kept
for deterministic verifier ergonomics.

### What is narrowed

- `retention.liveDbSizeBytes` is omitted in tenant-scoped exports because the
  live database aggregates all tenants. It is only populated in admin-all
  exports.
- `retention.oldestLiveReceiptTimestamp` is restricted to the requesting
  tenant's receipts.

### Why option (b) instead of option (a)

A truly cross-tenant-isolated export would require protocol-level per-tenant
subtree proofs (option (a)). The SQLite store does not currently track
tenant-scoped subtree roots, so option (a) cannot be implemented without a
schema and protocol change. Until that lands, tenant exports use option (b):
narrow what is narrowable (retention metadata) and document the inherent
disclosure boundary with a structured, verifiable notice.

The verifier enforces that:

- a tenant-scoped manifest MUST carry the disclosure notice
- an admin-all manifest MUST NOT carry a tenant-scoped disclosure notice
- the notice content MUST match the canonical disclosure boundary for the
  current protocol version (tampering or selective omission is rejected)

## Compliance and product-truth review (October 1, 2026)

The [compliance and product-truth review](../reviews/2026-10-01-compliance-product-truth-review.md) re-verified at `122414b48e` the product defects behind the repository's compliance, security and supply-chain claims: 69 findings, 3 High. Open findings against the export contract:

- **EV6, Medium.** Packages are unsigned and verify against the keys they embed; archived receipts are
  not exported.
- **EV7, Medium.** The trust-anchor state is taken from the package itself.
- **EV13, Low.** Receipt `kernel_key` is not bound to the checkpoint signer during verification.
- **EV18, Note.** Import accepts a federation policy self-signed by its embedded key.
