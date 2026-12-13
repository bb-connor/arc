//! Integration test for anchor pinning.

use chio_lineage::anchor::{frontier_digest, pin_frontier, AnchoredFrontier};
use chio_lineage::ingest_replay_corpus::{ingest_corpus, CorpusIngestError, CorpusReceiptRow};

fn fixture_graph() -> Result<chio_lineage::schema::LineageGraph, CorpusIngestError> {
    ingest_corpus(
        &chio_core_types::crypto::DisjointRoleKeys::from_pins([]).unwrap_or_else(|e| panic!("{e}")),
        &[CorpusReceiptRow {
            receipt_id: "r1".into(),
            parent_receipt_id: None,
            capability_id: Some("cap.read".into()),
            parent_capability_id: None,
            tool_name: Some("fs.read".into()),
            tenant_id: None,
            recorded_at: Some(1),
            signed_lineage_statement: None,
        }],
    )
}

#[test]
fn deterministic_frontier_hash_through_canonical_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let g = fixture_graph()?;
    let a = frontier_digest(&g);
    let b = frontier_digest(&g);
    assert_eq!(a.hex, b.hex);
    assert_eq!(a.algo, "sha256");
    Ok(())
}

#[test]
fn anchored_frontier_with_signing_member_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let frontier = pin_frontier(&fixture_graph()?);
    let mut wire = serde_json::to_value(&frontier)?;
    assert_eq!(
        serde_json::from_value::<AnchoredFrontier>(wire.clone())?,
        frontier
    );
    wire["signing"] = serde_json::json!("unsigned_soft_dep_absent");
    assert!(serde_json::from_value::<AnchoredFrontier>(wire).is_err());
    Ok(())
}
