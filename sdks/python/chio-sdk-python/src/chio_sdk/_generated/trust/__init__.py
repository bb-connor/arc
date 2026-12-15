# DO NOT EDIT - regenerate via 'cargo xtask codegen --lang python'.
#
# Source: spec/schemas/chio-wire/v1/**/*.schema.json
# Tool:   datamodel-code-generator==0.34.0 (see xtask/codegen-tools.lock.toml)
# Schema sha256: 5876feceb7fe70926a36c32819eafca5ce52ffec0bcb1807ebd2f4034fd1ad84
#
# Manual edits will be overwritten by the next regeneration; the
# spec-drift CI lane enforces this header on every file
# under sdks/python/chio-sdk-python/src/chio_sdk/_generated/.

from __future__ import annotations

from .agent_passport_presentation_response_schema import ActivityRatio, AverageUtilization, BoundaryPressure, BudgetReductionRate, CancellationRate, Challenge, ChioAgentPassportPresentationResponseSignedBody, CompletionRate, CompositeScore, Credential, CredentialSubject, DelegationHygiene, DenyRatio, Evidence, FitScore, HistoryDepth, IncidentCorrelation, IncompletionRate, LeastPrivilege, Metrics, Passport, Policy, PolicyRef, Proof, Query, Reliability, ResourceStewardship, ScopeReductionRate, Score, Score2, Score3, Specialization, TtlReductionRate
from .fincred_premium_history_body_schema import Artifact, AuditPathItem, Body, ChioFincredPremiumHistoryV1SignedBody, Claims, CommittedLeaf, CredentialSubject, Evidence, IndexProof, Leaf, LowerBoundary, QueryKey, QuotedAmount, SourceCompletenessAttestation, SourceDisclosure, UpperBoundary, Window
from .fincred_settlement_reliability_body_schema import Artifact, AuditPathItem, Body, ChioFincredSettlementReliabilityV1SignedBody, Claims, CommittedLeaf, CredentialSubject, Evidence, IndexProof, IndexProof2, IndexProof3, Leaf, Leaf2, Leaf3, LeafProof, LeafProof1, LowerBoundary, LowerBoundary2, QueryKey, QueryKey2, QueryKey3, Role, SourceArtifactDigest, SourceCompletenessAttestation, SourceDisclosure, SourceEvidenceClass, SourceFamily, UpperBoundary, UpperBoundary2, Window, Window5
from .fincred_source_checkpoint_body_schema import ChioFincredSourceCheckpointV1SignedBody, IndexProof, Leaf, Leaf5, LeafProof, LeafProof3, LowerBoundary, QueryKey, UpperBoundary, Window
from .fincred_source_completeness_attestation_body_schema import AuditPathItem, ChioFincredSourceCompletenessAttestationV1SignedBody, CommittedLeaf, IndexProof, Leaf, LowerBoundary, QueryKey, UpperBoundary, Window
from .fincred_source_member_body_schema import ChioFincredSourceMemberV1SignedBody, QueryKey
from .holder_key_binding_body_schema import ChioHolderKeyBindingV1SignedBody
from .key_binding_certificate_schema import ChioKeyBindingCertificateSignedBody
from .passkey_capability_schema import ChioPasskeyCapabilitySignedBody
from .passport_verifier_policy_schema import ChioPassportVerifierPolicySignedBody, Policy
from .portable_agent_passport_schema import ChioPortableAgentPassportSignedBody
from .portable_negative_event_schema import ChioPortableNegativeEventSignedBody, EvidenceRef
from .portable_reputation_summary_schema import ActivityRatio, AverageUtilization, BoundaryPressure, BudgetReductionRate, CancellationRate, ChioPortableReputationSummarySignedBody, CompletionRate, CompositeScore, DelegationHygiene, DenyRatio, FitScore, HistoryDepth, IncidentCorrelation, IncompletionRate, LeastPrivilege, Reliability, ResourceStewardship, ScopeReductionRate, Score, Scorecard, Specialization, TtlReductionRate, Window
from .public_discovery_transparency_schema import ChioPublicDiscoveryTransparencySignedBody, Entry, ImportGuardrails
from .public_issuer_discovery_schema import ChioPublicIssuerDiscoverySignedBody, ImportGuardrails, PassportStatusDistribution
from .public_verifier_discovery_schema import ChioPublicVerifierDiscoverySignedBody, ImportGuardrails
from .reputation_credential_schema import ActivityRatio, AttributeSources, AverageUtilization, BoundaryPressure, BudgetReductionRate, CancellationRate, ChioReputationCredentialSignedBody, CompletionRate, CompositeScore, CredentialSubject, DelegationHygiene, DenyRatio, EnterpriseIdentityProvenance, Evidence, FitScore, HistoryDepth, IncidentCorrelation, IncompletionRate, LeastPrivilege, Metrics, Query, Reliability, ResourceStewardship, ScopeReductionRate, Score, Score14, Score15, Specialization, TtlReductionRate
from .trust_passport_revocation_root_body_schema import ChioTrustPassportRevocationRootV1SignedBody
from .trust_reputation_import_report_body_schema import ChioTrustReputationImportReportV1SignedBody
from .trust_root_body_schema import ChioTrustRootV1SignedBody, Root
from .trust_scorecard_snapshot_body_schema import ChioTrustScorecardSnapshotV1SignedBody, ComponentScore, FreshnessWindow
from .weights_model_card_body_schema import ChioWeightsModelCardV1SignedBody

__all__ = [
    "ActivityRatio",
    "Artifact",
    "AttributeSources",
    "AuditPathItem",
    "AverageUtilization",
    "Body",
    "BoundaryPressure",
    "BudgetReductionRate",
    "CancellationRate",
    "Challenge",
    "ChioAgentPassportPresentationResponseSignedBody",
    "ChioFincredPremiumHistoryV1SignedBody",
    "ChioFincredSettlementReliabilityV1SignedBody",
    "ChioFincredSourceCheckpointV1SignedBody",
    "ChioFincredSourceCompletenessAttestationV1SignedBody",
    "ChioFincredSourceMemberV1SignedBody",
    "ChioHolderKeyBindingV1SignedBody",
    "ChioKeyBindingCertificateSignedBody",
    "ChioPasskeyCapabilitySignedBody",
    "ChioPassportVerifierPolicySignedBody",
    "ChioPortableAgentPassportSignedBody",
    "ChioPortableNegativeEventSignedBody",
    "ChioPortableReputationSummarySignedBody",
    "ChioPublicDiscoveryTransparencySignedBody",
    "ChioPublicIssuerDiscoverySignedBody",
    "ChioPublicVerifierDiscoverySignedBody",
    "ChioReputationCredentialSignedBody",
    "ChioTrustPassportRevocationRootV1SignedBody",
    "ChioTrustReputationImportReportV1SignedBody",
    "ChioTrustRootV1SignedBody",
    "ChioTrustScorecardSnapshotV1SignedBody",
    "ChioWeightsModelCardV1SignedBody",
    "Claims",
    "CommittedLeaf",
    "CompletionRate",
    "ComponentScore",
    "CompositeScore",
    "Credential",
    "CredentialSubject",
    "DelegationHygiene",
    "DenyRatio",
    "EnterpriseIdentityProvenance",
    "Entry",
    "Evidence",
    "EvidenceRef",
    "FitScore",
    "FreshnessWindow",
    "HistoryDepth",
    "ImportGuardrails",
    "IncidentCorrelation",
    "IncompletionRate",
    "IndexProof",
    "IndexProof2",
    "IndexProof3",
    "Leaf",
    "Leaf2",
    "Leaf3",
    "Leaf5",
    "LeafProof",
    "LeafProof1",
    "LeafProof3",
    "LeastPrivilege",
    "LowerBoundary",
    "LowerBoundary2",
    "Metrics",
    "Passport",
    "PassportStatusDistribution",
    "Policy",
    "PolicyRef",
    "Proof",
    "Query",
    "QueryKey",
    "QueryKey2",
    "QueryKey3",
    "QuotedAmount",
    "Reliability",
    "ResourceStewardship",
    "Role",
    "Root",
    "ScopeReductionRate",
    "Score",
    "Score14",
    "Score15",
    "Score2",
    "Score3",
    "Scorecard",
    "SourceArtifactDigest",
    "SourceCompletenessAttestation",
    "SourceDisclosure",
    "SourceEvidenceClass",
    "SourceFamily",
    "Specialization",
    "TtlReductionRate",
    "UpperBoundary",
    "UpperBoundary2",
    "Window",
    "Window5",
]
