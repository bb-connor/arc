//! Disclosure lineage for Chio receipts.
//!
//! BBS projections, proofs and their verification context are deleted. What
//! remains is the unsigned disclosure-lineage surface, re-exported from
//! `chio-disclosure-lineage`. Its verifier checks structure and bindings
//! only and never reports a cryptographic check.

#![forbid(unsafe_code)]

pub use chio_disclosure_lineage::{
    compute_signed_lineage_subgraph_digest, verify_disclosure_lineage_bundle, DisclosureCapsule,
    DisclosureContextCheck, DisclosureContextVerdict, DisclosureCryptoContextReport,
    DisclosureHiddenPredicate, DisclosureLeakageLedger, DisclosureLeakageLedgerEntry,
    DisclosureLineageBundle, DisclosureLineageError, DisclosureLineageVerifierReport,
    DisclosureProfileLeakageBudget, DisclosureSensitivityClass, DisclosureSignedLineageEdge,
    DisclosureSignedLineageNode, DisclosureSignedLineageRedaction,
    DisclosureVerifierPrivacyProfile, SignedLineageSubgraph, TransparencyState,
    DISCLOSURE_CAPSULE_SCHEMA_V1, DISCLOSURE_CRYPTO_CONTEXT_REPORT_SCHEMA_V1,
    DISCLOSURE_LEAKAGE_LEDGER_SCHEMA_V1, DISCLOSURE_LINEAGE_VERIFIER_REPORT_SCHEMA_V1,
    DISCLOSURE_VERIFIER_PRIVACY_PROFILE_SCHEMA_V1, LINEAGE_SIGNED_SUBGRAPH_SCHEMA_V1,
};
