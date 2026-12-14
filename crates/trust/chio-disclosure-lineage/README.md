# chio-disclosure-lineage

`chio-disclosure-lineage` checks disclosure capsules against supplied lineage,
privacy profiles, leakage ledgers, and crypto-context reports. It exports
artifact types and a verifier report consumed by selective-disclosure workflows.
None of these artifacts is signed, and the verifier makes no cryptographic
claim.

## Usage

```rust
use chio_disclosure_lineage::{verify_disclosure_lineage_bundle, DisclosureLineageBundle};

fn check(bundle: &DisclosureLineageBundle) -> Result<(), Box<dyn std::error::Error>> {
    let report = verify_disclosure_lineage_bundle(bundle)?;
    assert!(report.privacy_profile_verified);
    Ok(())
}
```

## Guarantees

- `verify_disclosure_lineage_bundle` checks schemas, graph structure, reference
  bindings, reveal allowlists, leakage counts, and ledger coverage.
- Graph closure checks declared parents and increasing depths. Node and edge
  digest checks hash supplied identifiers and statement strings.
- The verifier requires a crypto-context report whose verdict and claims are
  well formed and bound to the capsule. It does not authenticate the report,
  execute BBS verification, prove an amount bound, or fetch source receipts.
- The verifier report lists only the lineage and leakage claims it checked
  itself. It never copies a claim from the supplied crypto-context report.

## Status

Bundle checks are structural and run without storage or networking. Privacy
coverage is limited to the supplied reveal set and ledger. Callers must
establish report producer authority, source completeness, and any real
checkpoint inclusion or hidden-predicate proof.

## Related

- [Architecture](ARCHITECTURE.md)
- [Protocol disclosure family](../../../spec/PROTOCOL.md#645-disclosure-and-lineage-family)
- [Selective disclosure](../chio-selective-disclosure/README.md)

## License

[Workspace license](../../../LICENSE)
