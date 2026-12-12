pub(super) const PROOF_ROOM_BUNDLE_SCHEMA: &str = "chio.proof-room.bundle.v1";
pub(super) const PROOF_ROOM_VERIFIER_REPORT_SCHEMA: &str = "chio.proof-room.verifier-report.v1";
pub(super) const PROOF_ROOM_DOCKER_QUICKSTART_EVIDENCE_SCHEMA: &str =
    "chio.proof.docker-quickstart-evidence.v1";
pub(super) const PROOF_ROOM_RELEASE_TRUTH_SCHEMA: &str = "chio.proof.release-truth.v1";
pub(super) const PROOF_ROOM_FIRST_RUN_CAPABILITY_PROOF_SCHEMA: &str =
    "chio.proof.first-run.capability-proof.v1";
pub(super) const PROOF_ROOM_FIRST_RUN_GUARD_REPORT_SCHEMA: &str =
    "chio.proof.first-run.guard-report.v1";
pub(super) const PROOF_ROOM_FIRST_RUN_TRUST_ROOTS_SCHEMA: &str =
    "chio.proof.first-run.trust-roots.v1";
pub(super) const PROOF_ROOM_FIRST_RUN_COMMAND_LOG_SCHEMA: &str =
    "chio.proof.first-run.command-log.v1";
pub(super) const PROOF_ROOM_RECEIPT_EVIDENCE_SCHEMA: &str = "chio.proof-room.receipt-evidence.v1";
pub(super) const TRANSACTION_REQUEST_DIGEST_SCHEMA: &str = "chio.request.digest.v1";
pub(super) const TRANSACTION_RESPONSE_DIGEST_SCHEMA: &str = "chio.response.digest.v1";
pub(super) const RUNTIME_TERMINAL_RECEIPT_SCHEMA: &str = "chio.runtime.terminal-receipt.v1";
pub(super) const RUNTIME_TRUSTED_TIME_PROOF_SCHEMA: &str = "chio.runtime.trusted-time-proof.v1";
pub(super) const PROOF_ROOM_SIGNATURE_KIND: &str = "detached-dsse";
pub(super) const PROOF_ROOM_DSSE_PAYLOAD_TYPE: &str =
    "application/vnd.chio.proof-room.bundle.v1+json";
pub(super) const PROOF_ROOM_BUNDLE_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/bundle.schema.json"
));
pub(super) const PROOF_ROOM_VERIFIER_REPORT_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/verifier-report.schema.json"
));
pub(super) const PROOF_ROOM_DOCKER_QUICKSTART_EVIDENCE_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/docker-quickstart-evidence.schema.json"
));
pub(super) const PROOF_ROOM_RELEASE_TRUTH_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/release-truth.schema.json"
));
pub(super) const PROOF_ROOM_FIRST_RUN_CAPABILITY_PROOF_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/first-run-capability-proof.schema.json"
));
pub(super) const PROOF_ROOM_FIRST_RUN_GUARD_REPORT_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/first-run-guard-report.schema.json"
));
pub(super) const PROOF_ROOM_FIRST_RUN_TRUST_ROOTS_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/first-run-trust-roots.schema.json"
));
pub(super) const PROOF_ROOM_FIRST_RUN_COMMAND_LOG_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/first-run-command-log.schema.json"
));
pub(super) const PROOF_ROOM_RECEIPT_EVIDENCE_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-proof-room/v1/receipt-evidence.schema.json"
));
pub(super) const TRANSACTION_REQUEST_DIGEST_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-transaction/v1/request-digest.schema.json"
));
pub(super) const TRANSACTION_RESPONSE_DIGEST_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-transaction/v1/response-digest.schema.json"
));
pub(super) const RUNTIME_TERMINAL_RECEIPT_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-runtime/v1/terminal-receipt.schema.json"
));
pub(super) const RUNTIME_TRUSTED_TIME_PROOF_SCHEMA_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/schemas/chio-runtime/v1/trusted-time-proof.schema.json"
));
pub(super) const PROOF_FIXTURE_CATALOG_SCHEMA: &str = "chio.proof-room.fixture-root-catalog.v1";
pub(super) const PROOF_FIXTURE_CATALOG_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../fixtures/proof-room/catalog.json"
));
pub(super) const CLAIM_TRANSACTION_PASSPORT_ROOT_VERIFIED: &str =
    "claim.transaction.passport_root_verified";
pub(super) const CLAIM_PROOF_ROOM_VERIFIER_REPORT_BOUND: &str =
    "claim.proof_room.verifier_report_bound";
pub(super) const CLAIM_PROOF_ROOM_ALLOW_AND_DENY_VISIBLE: &str =
    "claim.proof_room.allow_and_deny_visible";
pub(super) const CLAIM_PROOF_ROOM_RECEIPT_COVERAGE_MATRIX_BOUND: &str =
    "claim.proof_room.receipt_coverage_matrix_bound";
pub(super) const CLAIM_PROOF_ROOM_AUTHORITY_EVIDENCE_BOUND: &str =
    "claim.proof_room.authority_evidence_bound";
pub(super) const CLAIM_RISK_COMPTROLLER_REPORT_BOUND: &str = "claim.risk.comptroller_report_bound";
pub(super) const CLAIM_PREFIX_RUNTIME: &str = "claim.runtime.";
pub(super) const CLAIM_PREFIX_RISK: &str = "claim.risk.";
pub(super) const CLAIM_PREFIX_ENTERPRISE: &str = "claim.enterprise.";
pub(super) const CLAIM_PREFIX_AGENT_WEB: &str = "claim.agent_web.";
pub(super) const CLAIM_PREFIX_TRUST_MARKET: &str = "claim.trust_market.";
pub(super) const CLAIM_PREFIX_PUBLIC_SETTLEMENT: &str = "claim.public_settlement.";
pub(super) const CLAIM_PREFIX_SWARM: &str = "claim.swarm.";
pub(super) const CLAIM_PREFIX_DISCLOSURE: &str = "claim.disclosure.";
pub(super) const CLAIM_PREFIX_COMMERCE: &str = "claim.commerce.";
pub(super) const CLAIM_PREFIX_TRANSACTION: &str = "claim.transaction.";
pub(super) const CLAIM_PREFIX_MARKET: &str = "claim.market.";
pub(super) const AGENT_WEB_STANDARD_WEBHOOKS_SECRET_ENV: &str =
    "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_SECRET";
pub(super) const AGENT_WEB_STANDARD_WEBHOOKS_NOW_UNIX_SECONDS_ENV: &str =
    "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_NOW_UNIX_SECONDS";
pub(super) const AGENT_WEB_STANDARD_WEBHOOKS_MAX_AGE_SECONDS_ENV: &str =
    "CHIO_AGENT_WEB_STANDARD_WEBHOOKS_MAX_AGE_SECONDS";
pub(super) const AGENT_WEB_TRUSTED_KERNEL_KEYS_ENV: &str = "CHIO_AGENT_WEB_TRUSTED_KERNEL_KEYS";
pub(super) const AGENT_WEB_TRUSTED_ENVELOPE_SIDECAR_KEYS_ENV: &str =
    "CHIO_AGENT_WEB_TRUSTED_ENVELOPE_SIDECAR_KEYS";
pub(super) const TRANSACTION_TRUSTED_ROOT_KEYS_ENV: &str = "CHIO_TRANSACTION_TRUSTED_ROOT_KEYS";
pub(super) const TRANSACTION_TRUSTED_CHECKPOINT_KEYS_ENV: &str =
    "CHIO_TRANSACTION_TRUSTED_CHECKPOINT_KEYS";
pub(super) const RUNTIME_TRUSTED_ROOT_KEYS_ENV: &str = "CHIO_RUNTIME_TRUSTED_ROOT_KEYS";
pub(super) const ENTERPRISE_TRUSTED_APPROVAL_KEYS_ENV: &str =
    "CHIO_ENTERPRISE_TRUSTED_APPROVAL_KEYS";
pub(super) const ENTERPRISE_TRUSTED_RISK_COMPTROLLER_KEYS_ENV: &str =
    "CHIO_ENTERPRISE_TRUSTED_RISK_COMPTROLLER_KEYS";
pub(super) const ENTERPRISE_TRUSTED_RECEIPT_KERNEL_KEYS_ENV: &str =
    "CHIO_ENTERPRISE_TRUSTED_RECEIPT_KERNEL_KEYS";
pub(super) const COMMERCE_TRUSTED_PROVIDER_KEYS_ENV: &str = "CHIO_COMMERCE_TRUSTED_PROVIDER_KEYS";
pub(super) const COMMERCE_TRUSTED_EVENT_AUTHORITY_RECEIPT_KERNEL_KEYS_ENV: &str =
    "CHIO_COMMERCE_TRUSTED_EVENT_AUTHORITY_RECEIPT_KERNEL_KEYS";
pub(super) const COMMERCE_TRUSTED_PAYMENT_SIGNER_KEYS_ENV: &str =
    "CHIO_COMMERCE_TRUSTED_PAYMENT_SIGNER_KEYS";
pub(super) const TRUST_MARKET_TRUSTED_AUTHORITY_KEYS_ENV: &str =
    "CHIO_TRUST_MARKET_TRUSTED_AUTHORITY_KEYS";
pub(super) const SWARM_TRUSTED_WITNESS_KEYS_ENV: &str = "CHIO_SWARM_TRUSTED_WITNESS_KEYS";
pub(super) const DISCLOSURE_TRUSTED_LINEAGE_SIGNER_KEYS_ENV: &str =
    "CHIO_DISCLOSURE_TRUSTED_LINEAGE_SIGNER_KEYS";
pub(super) const DISCLOSURE_TRUSTED_CRYPTO_CONTEXT_REPORT_SIGNER_KEYS_ENV: &str =
    "CHIO_DISCLOSURE_TRUSTED_CRYPTO_CONTEXT_REPORT_SIGNER_KEYS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CAPITAL_SIGNER_KEYS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ANCHOR_KERNEL_KEYS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BENEFICIARY_IDENTITY_KEYS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_ORACLE_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ORACLE_KEYS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_BUNDLE_SIGNER_KEYS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BUNDLE_SIGNER_KEYS";
pub(super) const PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_ALLOWED_CHAIN_IDS";
pub(super) const PUBLIC_SETTLEMENT_MAINNET_BLOCKED_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_MAINNET_BLOCKED";
pub(super) const PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_MINIMUM_CONFIRMATIONS";
pub(super) const PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_HEAD_JSON";
pub(super) const PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_INDEPENDENT_CHAIN_RPC_URL";
pub(super) const PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_VERIFIER_NOW_UNIX_SECONDS";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_CONTRACT_PACKAGE_ID";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_REVIEWED_MANIFEST_HASH";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_ROOT_REGISTRY_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ROOT_REGISTRY_RUNTIME_CODEHASH";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_IDENTITY_REGISTRY_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_IDENTITY_REGISTRY_RUNTIME_CODEHASH";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_ESCROW_RUNTIME_CODEHASH";
pub(super) const PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH_ENV: &str =
    "CHIO_PUBLIC_SETTLEMENT_TRUSTED_BOND_VAULT_RUNTIME_CODEHASH";
pub(super) const PUBLIC_SETTLEMENT_REORGED_INDEPENDENT_CHAIN_HEAD_JSON: &str =
    "{\"chain_id\":\"eip155:8453\",\"observed_block_number\":12345678,\"observed_block_hash\":\"0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\",\"latest_block_number\":12345701}";
pub(super) const PROOF_ROOM_TRUSTED_RECEIPT_KERNEL_KEYS_ENV: &str =
    "CHIO_PROOF_ROOM_TRUSTED_RECEIPT_KERNEL_KEYS";
pub(super) const PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS_ENV: &str =
    "CHIO_PROOF_ROOM_TRUSTED_BUNDLE_SIGNER_KEYS";
pub(super) const SOURCE_VERIFIER_CLAIM_PREFIXES: [&str; 11] = [
    CLAIM_PREFIX_RUNTIME,
    CLAIM_PREFIX_RISK,
    CLAIM_PREFIX_ENTERPRISE,
    CLAIM_PREFIX_AGENT_WEB,
    CLAIM_PREFIX_TRUST_MARKET,
    CLAIM_PREFIX_PUBLIC_SETTLEMENT,
    CLAIM_PREFIX_SWARM,
    CLAIM_PREFIX_DISCLOSURE,
    CLAIM_PREFIX_COMMERCE,
    CLAIM_PREFIX_TRANSACTION,
    CLAIM_PREFIX_MARKET,
];
