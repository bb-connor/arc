# skel-w5-control-plane: `chio-control-plane` (trust-control service, issuance, security adapters)

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Search method: `git grep`, `git ls-tree` and `git show` on `origin/main`, inside `crates/platform/chio-control-plane/` only. The crate holds 703 files on main (296 under `src/security`, 268 under `src/trust_control`). Nothing was built, run or checked out.

## 1. Crates

| crate path | purpose | owning card |
|---|---|---|
| `crates/platform/chio-control-plane` | "Trust-control service, client, and shared runtime support for Chio" (`Cargo.toml:3`). Library `chio_control_plane`; `public_entrypoint = true`. | No card owns the whole crate. Parts are owned by w8k, a8q, a8o, a8o-2, a8j, a8ab, a8c, a7i, a8i-1b, w2d, w3r, a1a, a7g, a7h (see the "owned by" column in section 2 and the list below). |

Ownership map: `crate-migration-order.md` line 233 gives family `w5-control-plane` one crate, `chio-control-plane` (wave 5, order 20, 695 files counted there).

Fact from the plan steward (2026-12-12): w5-control-plane renames the comptroller surface report's unsigned response schema to `chio.comptroller.surface-report-response.v1`. Sites on main: route `GET` at `src/trust_control/service_runtime/router.rs:397` to `handle_comptroller_surface_report` (`src/trust_control/receipt_handlers.rs:541`), which returns the unsigned `Json::<ComptrollerSurfaceReport>` at `receipt_handlers.rs:561-562` (built by `build_comptroller_surface_report`, `src/trust_control/reports.rs:74-92`, through `ComptrollerSurfaceReport::from_parts` from `chio_kernel::operator_report`). The schema string itself is not set in this crate; the only literal here is the test assertion `reports.rs:1031` (`"chio.comptroller.surface-report.v1"`). The signed form `build_signed_comptroller_surface_report` (`reports.rs:284-293`, `SignedComptrollerSurfaceReport`, `reports.rs:9`) has only the test caller `reports.rs:1023`. `chio.comptroller.surface-report.v1` is a deleted id (spec section 9.34).

Crate-level facts:
- `Cargo.toml:21`: feature `pq = ["chio-core/pq", "chio-kernel/pq", "chio-store-sqlite/pq"]`. Card a1a deletes this line.
- `Cargo.toml:101`: `rsa = { version = "0.9", features = ["sha2"] }`; `:102`: `p384 = { version = "0.13", features = ["ecdsa", "pkcs8"] }`; `:104`: `x509-cert = "0.2"`; `:134`: `rcgen = "0.13"` (card a7g). These serve the runtime-attestation verifiers in `src/attestation/`.
- `Cargo.toml:56`: `chio-keyring`; `:75`: `chio-signing-remote` (card w3r Part B, the one caller is `trust_control/finding_hosted_profile.rs`).
- `ARCHITECTURE.md:139`: "`FindingMarketConfig::validate` checks canonical non-weak Ed25519 role keys".

What existing cards already own in this crate (from `grep` of the cards folder for `chio-control-plane`, `control_plane` and `trust_control`):
- **w8k** (`w8k-operator-key-cli.md` 3.3): seed loading and generate-on-missing. `lib.rs:386, 471-499, 525-527`; `signing_custody.rs:12-17`; `durable_admission.rs:89, 192, 215`; `certify/commands.rs:91`; `evidence_export.rs:417`; `reputation.rs:40`; `keyring_runtime.rs` seed paths (`:655-679` config, rotation route `:400-461`); `trust_control/service_runtime/init.rs:652`; `trust_control/config_and_public.rs:890, 1322`; `trust_control/report_validation.rs:662, 708`; new `src/key_admin/` and `src/role_seed_source.rs`.
- **a8q**: pinned signers for federation policies and passport verifier policies. `federation_policy.rs:189`; `passport_verifier.rs`; `trust_control/authority_handlers.rs:446-476`; `service_runtime/issuance.rs:559-571`; `receipt_handlers.rs:369`; `passport_handlers.rs:534-566, 633-640, 1787-1796`; `config_and_public.rs:636-649`; `service_types/config.rs`; `service_types/requests.rs:230-290`; `health.rs:209-240`.
- **a8o, a8o-2**: certification checks from pinned certifier keys. `certify/verify.rs`, `certify/types.rs`, `trust_control/certification_handlers.rs:16-127`, `config_and_public/generic_listing.rs:145-191, 357-361`, `health.rs:336-348`, `service_types/config.rs:102`, `service_types/paths.rs:23-40`, `underwriting_and_support/policy_support.rs:188`, `service_runtime/public_registry.rs:19`, `service_runtime/client/operations.rs`.
- **a8j**: cluster peer request envelope. `trust_control/caller_credentials.rs`, `route_authorization.rs`, `service_runtime/router.rs`, `service_runtime/client/auth.rs`, `cluster_and_reports.rs` (tests).
- **a8ab**: receipt admission against enrolled kernel keys. `receipt_handlers.rs:120-137`, `cluster/deltas.rs:788-792`, `cluster/snapshots.rs:388`, `underwriting_and_support/policy_support.rs:3-75, 699-711`, `reports.rs:214-260`, `config_and_public.rs:1515-1575` (SCIM receipt), `issuance/reputation.rs:416`.
- **a8c**: `Keypair::generate()` as a random source. `signed_input.rs:433`, `config_and_public.rs:1205`, `passport_handlers.rs:659-660`.
- **a7i**: web listener; reads `passport_revocation_feed.rs:191-225`, `passport_revocation.rs:141-151`, `signing_custody.rs:11-17`, `certify/registry.rs:52-73`, `passport_verifier.rs`, `report_rendering.rs`, `route_authorization.rs`.
- **a8i-1b**: `server_transport.rs` (TLS key and client CA read).
- **a7h**: ureq 3 in the control client (`service_runtime/client/*`, `frost.rs`, `portable_issuer_fetch.rs`, `public_registry.rs`, `report_rendering.rs`, `remote_admission/recovery/transport.rs`). Transport only, no signing.
- **a7c**: TLS listener tests (`service_runtime/init/tests.rs`). **a7g**: `Cargo.toml:134`, `attestation/tests.rs:72`.
- **a1a**: `Cargo.toml:21`, `ARCHITECTURE.md:169-170`, `README.md:69`, and test files (`durable_admission/payload_maintenance_tests*.rs`, `evidence_export/tests*.rs`, `security/adapters/tests/native_flow/support/capture/output*.rs`, `trust_control/finding_verified_fix_signing_tests.rs:74-86`, `router_tests/recovery_rpc_tests/retained_requests.rs:45`).
- **w2d**: FROST is deleted; `trust_control/frost.rs`, `frost/coordinator.rs` (routes `commitments`, `package`, `shares` deleted; `signatures` added), `json_ingress.rs`, and four `economic_*` files change in wave 5 (`w2d-federation-quorum-roster.md:236`).
- **w3r** Part B: `trust_control/finding_hosted_profile.rs` (`HttpSigningBackend`, `VaultTransitSigningBackend`).
- **w2a, w2b, w2c, w3a** name this crate only as a downstream caller that breaks and is fixed in its own wave: w2a `keyring_runtime.rs`; w2b `reputation.rs`, `revocation_partner.rs`, `trust_control.rs`, `trust_control/passport_handlers.rs`; w2c and w3a: code that builds `KernelConfig`.
- **a8f** reads `signing_custody.rs:29` (`read_private_signing_custody`). **a4b** names the test fixture `lib.rs:958`. **a8n-2** names `Cargo.toml:29` (sqlx). **a8x** names `config_and_public.rs:1268`. **a8w** names `router.rs:619-626`, `route_authorization.rs:602-612`. **a8r** names a test fixture under `security/adapters/tests/`.
- Cards a8a to a8a-7, a8i-1a, a8i-2, a8m, a8p, a8u, a8aa, a8h do not name this crate.

## 2. Crypto sites on origin/main

561 production sites in 110 files; 114 carry an existing card in the "owned by" column. Counts by kind: sign 266, verify 203, key-load 78, key-gen 11, hash-for-id 3.

How the list was made:
- Patterns: the brief's list (`sign\|verify\|Keypair\|SigningKey\|VerifyingKey\|PublicKey\|ed25519\|p256\|p384\|ecdsa\|ring::\|from_seed\|generate\|load_key\|seed\|schema`), narrowed to call sites: `::sign(`, `sign_with_backend`, `sign_wrapped`, `sign_wrapped_for_identity`, `sign_bytes*`, `.seal(`, `create_signed_*`, `build_signed_*`, `issue_signed_*`, `issue_capability*`, `issue_chio_passport_*`, `sign_*(`, `verify_signature`, `verify_wrapped*`, `verify_integrity_embedded_key`, `verify_signed_*`, `Verified*::verify`, `*key.verify(`, `VerifyingKey::new/from_*`, `from_seed_hex`, `Keypair::from_seed`, `Keypair::generate()`, `load_*keypair*`, `read_private_signing_custody`, `*SigningBackend::new`, `Ed25519Backend::new`, `Ed25519RootSigner/Verifier::new`, `DpopProof::sign`, `signed_snapshot`, `token_digest`, and the OID4VP request signer and verifier.
- Excluded: files under `tests/`, `*_tests.rs`, `*/tests.rs`, `*_tests/`, `fixtures`, `test_support`, `active_response_authority/fuzz.rs`, `trust_control/cluster_and_reports.rs` (the whole file is the module `cluster_and_reports_tests`), and every `#[cfg(test)]` or `#[cfg(all(test, ..))]` item inside a production file. Comments, `use` lines and re-export lists are dropped. Words such as "signal", "design" and "assign" are filtered out.
- "kind": sign, verify, key-load (a seed or backend is read or built), key-gen (`Keypair::generate`), hash-for-id. A site that defines a signing or verifying function is listed with the kind of the operation it performs.
- "API or type": the call on the line. "schema id": only when the id or a `*_SCHEMA`/`*_SCHEME` constant appears on the same line.
- Wrapper ids registered inside this crate (string literals in production code, for the research step): `chio.signer-readiness-probe.v1` (`security.rs:89`), `chio.trust.passport-revocation-root.v1` (`passport_revocation_feed.rs:28`), `chio.trust.passport-revocation-leaves.v1` (`:30`), `chio.federated-delegation-policy.v1` (`trust_control/service_types/paths.rs:128`), `chio.passport-presentation-challenge.v1` (`service_types/requests.rs:920`), `chio.certify.check.v1` (`certify/schema.rs:1`), `chio.comptroller.surface-report.v1` (`trust_control/reports.rs:1031`), `chio.authority-seed-handoff.v1` (`keyring_runtime.rs:1288`), `chio.admission-authority-request.v1` and `-response.v1` (`service_types/admission_authority.rs:27`, `service_runtime/admission_authority.rs:108`), `chio.finding.*` ids in `trust_control/finding_*.rs` (about 40), `chio.fiscal.*` (`fiscal_handlers.rs`, `fiscal_runtime_readiness.rs:175`). Most signed types in this crate take their schema id from a `SignedExportPayload` impl in another crate (`chio-credit`, `chio-listing`, `chio-open-market`, `chio-finding`, `chio-credentials`), which is not visible on the line.
- FROST (`trust_control/frost.rs`, `frost/coordinator.rs`): the coordinator's signing steps are `submit_commitment` (`coordinator.rs:352`), `build_package` calling `build_coordinator_signing_package` (`:387-397`), `submit_share` (`:406-413`) and `complete` returning `chio_federation::frost::FrostAuthorizationV1` (`:435-439`); the anchor client decodes signed anchor responses (`frost.rs:264`). Owned by w2d (FROST deleted).

### 2a. `src/trust_control` (the trust-control service)

| site | kind | API or type | schema id (if visible) | owned by |
|---|---|---|---|---|
| `src/trust_control/authority_admission.rs:312` | sign | `issue_capability` |  |  |
| `src/trust_control/authority_admission.rs:318` | sign | `issue` |  |  |
| `src/trust_control/authority_admission.rs:321` | sign | `issue_aggregate_family_root` |  |  |
| `src/trust_control/authority_admission.rs:329` | sign | `issue_aggregate_family_root` |  |  |
| `src/trust_control/authority_admission.rs:333` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/authority_admission.rs:341` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/authority_admission.rs:345` | sign | `issue_capability_with_security_context` |  |  |
| `src/trust_control/authority_admission.rs:354` | sign | `issue_capability_with_security_context` |  |  |
| `src/trust_control/authority_handlers.rs:129` | sign | `issue_capability_blocking` |  |  |
| `src/trust_control/authority_handlers.rs:135` | sign | `issue_capability_blocking` |  |  |
| `src/trust_control/authority_handlers.rs:156` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/caller_credentials.rs:441` | key-load | `load_existing_authority_keypair` |  | a8j |
| `src/trust_control/caller_credentials.rs:544` | sign | `sign_peer_request` |  | a8j |
| `src/trust_control/caller_credentials.rs:552` | key-load | `node_keypair` |  | a8j |
| `src/trust_control/caller_credentials.rs:561` | sign | `sign_cluster_peer_request` |  | a8j |
| `src/trust_control/caller_credentials.rs:1086` | verify | `verify_wrapped_bytes` |  | a8j |
| `src/trust_control/caller_credentials.rs:1423` | sign | `sign_cluster_peer_request` |  | a8j |
| `src/trust_control/caller_credentials.rs:1448` | sign | `sign_wrapped` | `CLUSTER_PEER_SIGNATURE_SCHEME` | a8j |
| `src/trust_control/capital_and_liability.rs:1168` | sign | `issue_signed_credit_facility` |  |  |
| `src/trust_control/capital_and_liability.rs:1171` | sign | `issue_signed_credit_facility_detailed` |  |  |
| `src/trust_control/capital_and_liability.rs:1202` | sign | `issue_signed_credit_bond` |  |  |
| `src/trust_control/capital_and_liability.rs:1205` | sign | `issue_signed_credit_bond_detailed` |  |  |
| `src/trust_control/capital_and_liability.rs:1232` | sign | `issue_signed_credit_loss_lifecycle` |  |  |
| `src/trust_control/capital_and_liability.rs:1239` | sign | `issue_signed_credit_loss_lifecycle_detailed` |  |  |
| `src/trust_control/capital_and_liability.rs:1277` | sign | `build_signed_credit_provider_risk_package` |  |  |
| `src/trust_control/capital_and_liability.rs:1297` | sign | `SignedCreditProviderRiskPackage::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:35` | sign | `issue_signed_liability_quote_request` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:53` | sign | `SignedLiabilityQuoteRequest::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:64` | sign | `issue_signed_liability_quote_response` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:109` | sign | `SignedLiabilityQuoteResponse::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:120` | sign | `issue_signed_liability_placement` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:191` | sign | `SignedLiabilityPlacement::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:202` | sign | `issue_signed_liability_pricing_authority` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:247` | sign | `SignedLiabilityPricingAuthority::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:258` | sign | `issue_signed_liability_bound_coverage` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:343` | sign | `SignedLiabilityBoundCoverage::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:354` | sign | `issue_signed_liability_auto_bind` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:499` | sign | `SignedLiabilityPlacement::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:526` | sign | `SignedLiabilityBoundCoverage::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:538` | sign | `SignedLiabilityAutoBindDecision::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:558` | sign | `issue_signed_liability_claim_package` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:568` | sign | `SignedLiabilityClaimPackage::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:579` | sign | `issue_signed_liability_claim_response` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:589` | sign | `SignedLiabilityClaimResponse::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:600` | sign | `issue_signed_liability_claim_dispute` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:610` | sign | `SignedLiabilityClaimDispute::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:621` | sign | `issue_signed_liability_claim_adjudication` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:632` | sign | `SignedLiabilityClaimAdjudication::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:643` | sign | `issue_signed_liability_claim_payout_instruction` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:655` | sign | `SignedLiabilityClaimPayoutInstruction::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:666` | sign | `issue_signed_liability_claim_payout_receipt` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:676` | sign | `SignedLiabilityClaimPayoutReceipt::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:687` | sign | `issue_signed_liability_claim_settlement_instruction` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:705` | sign | `SignedLiabilityClaimSettlementInstruction::sign` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:716` | sign | `issue_signed_liability_claim_settlement_receipt` |  |  |
| `src/trust_control/capital_and_liability/liability.rs:727` | sign | `SignedLiabilityClaimSettlementReceipt::sign` |  |  |
| `src/trust_control/capital_and_liability/liability/providers.rs:3` | sign | `issue_signed_liability_provider` |  |  |
| `src/trust_control/capital_and_liability/liability/providers.rs:19` | sign | `SignedLiabilityProvider::sign` |  |  |
| `src/trust_control/certification_handlers.rs:141` | sign | `build_signed_generic_namespace` |  | a8o, a8o-2 |
| `src/trust_control/certification_handlers.rs:171` | sign | `issue_signed_generic_trust_activation` |  | a8o, a8o-2 |
| `src/trust_control/certification_handlers.rs:207` | sign | `issue_signed_generic_governance_charter` |  | a8o, a8o-2 |
| `src/trust_control/certification_handlers.rs:225` | sign | `issue_signed_generic_governance_case` |  | a8o, a8o-2 |
| `src/trust_control/certification_handlers.rs:318` | sign | `issue_signed_open_market_penalty` |  | a8o, a8o-2 |
| `src/trust_control/cluster/authority_evidence.rs:115` | verify | `apply_signed_snapshot` |  |  |
| `src/trust_control/cluster/snapshots.rs:71` | sign | `signed_snapshot` |  |  |
| `src/trust_control/cluster/snapshots.rs:146` | sign | `signed_snapshot` |  |  |
| `src/trust_control/cluster/snapshots.rs:236` | key-load | `node_keypair` |  |  |
| `src/trust_control/config_and_public.rs:890` | key-load | `authority_public_key_from_seed_file` |  | w8k |
| `src/trust_control/config_and_public.rs:1051` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/config_and_public.rs:1065` | sign | `create_signed_public_issuer_discovery` |  |  |
| `src/trust_control/config_and_public.rs:1107` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/config_and_public.rs:1111` | sign | `create_signed_public_verifier_discovery` |  |  |
| `src/trust_control/config_and_public.rs:1149` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/config_and_public.rs:1177` | sign | `create_signed_public_discovery_transparency` |  |  |
| `src/trust_control/config_and_public.rs:1205` | key-gen | `Keypair::generate` |  | a8c |
| `src/trust_control/config_and_public.rs:1311` | key-load | `resolve_oid4vp_verifier_signing_key` |  |  |
| `src/trust_control/config_and_public.rs:1315` | key-load | `local_keypair` |  |  |
| `src/trust_control/config_and_public.rs:1322` | key-load | `load_or_create_authority_keypair` |  |  |
| `src/trust_control/config_and_public.rs:1554` | sign | `ChioReceipt::sign` |  | a8ab (SCIM receipt) |
| `src/trust_control/config_and_public/generic_listing.rs:74` | sign | `build_signed_generic_namespace` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:78` | key-load | `resolve_public_registry_signing_key` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:98` | sign | `SignedGenericNamespace::sign` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:145` | sign | `build_signed_generic_listing_from_certification_entry` |  | a8o |
| `src/trust_control/config_and_public/generic_listing.rs:185` | sign | `SignedGenericListing::sign` |  | a8o |
| `src/trust_control/config_and_public/generic_listing.rs:193` | sign | `build_signed_generic_listing_from_public_issuer` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:237` | sign | `SignedGenericListing::sign` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:245` | sign | `build_signed_generic_listing_from_public_verifier` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:284` | sign | `SignedGenericListing::sign` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:292` | sign | `build_signed_generic_listing_from_liability_provider` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:332` | sign | `SignedGenericListing::sign` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:346` | key-load | `resolve_public_registry_signing_key` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:363` | sign | `build_signed_generic_listing_from_certification_entry` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:372` | sign | `build_signed_generic_listing_from_public_issuer` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:377` | sign | `build_signed_generic_listing_from_public_verifier` |  |  |
| `src/trust_control/config_and_public/generic_listing.rs:387` | sign | `build_signed_generic_listing_from_liability_provider` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:86` | key-load | `resolve_public_authority_signing_key` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:92` | key-load | `local_keypair` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:104` | key-load | `load_existing_authority_keypair` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:110` | key-load | `resolve_public_registry_signing_key` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:126` | key-load | `resolve_public_authority_signing_key` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:137` | key-load | `resolve_public_authority_signing_key` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:143` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:148` | key-load | `resolve_public_authority_signing_key` |  |  |
| `src/trust_control/config_and_public/public_authority_read.rs:167` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/credit_and_loss.rs:44` | sign | `SignedExposureLedgerReport::sign` |  |  |
| `src/trust_control/credit_and_loss.rs:58` | sign | `SignedCreditScorecardReport::sign` |  |  |
| `src/trust_control/credit_and_loss.rs:566` | sign | `issue_signed_credit_bond_detailed` |  |  |
| `src/trust_control/credit_and_loss.rs:608` | sign | `SignedCreditBond::sign` |  |  |
| `src/trust_control/credit_and_loss.rs:1102` | sign | `issue_signed_credit_facility_detailed` |  |  |
| `src/trust_control/credit_and_loss.rs:1135` | sign | `SignedCreditFacility::sign` |  |  |
| `src/trust_control/credit_and_loss/loss_lifecycle.rs:438` | sign | `issue_signed_credit_loss_lifecycle_detailed` |  |  |
| `src/trust_control/credit_and_loss/loss_lifecycle.rs:610` | sign | `SignedCreditLossLifecycle::sign` |  |  |
| `src/trust_control/finding_admission_view.rs:64` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_admission_view.rs:113` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_admission_view.rs:164` | verify | `verify_signed_seller_authorization` |  |  |
| `src/trust_control/finding_challenge_coordinator/admission_filing.rs:38` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_challenge_coordinator/claim_sealing.rs:311` | verify | `verify_signed_purchase_record` |  |  |
| `src/trust_control/finding_challenge_coordinator/claim_sealing.rs:350` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_challenge_coordinator/claim_sealing.rs:375` | verify | `verify_signed_purchase_record` |  |  |
| `src/trust_control/finding_challenge_coordinator/constructors.rs:56` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_challenge_coordinator/constructors.rs:57` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_challenge_coordinator/constructors.rs:58` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_challenge_coordinator/enforcement_checks.rs:18` | verify | `verify_signed_market_terms` |  |  |
| `src/trust_control/finding_challenge_coordinator/enforcement_checks.rs:690` | verify | `verify_signed_challenge_outcome` |  |  |
| `src/trust_control/finding_challenge_coordinator/enforcement_settlement.rs:347` | sign | `SignedFindingChallengeEnforcement::sign_with_backend` |  |  |
| `src/trust_control/finding_challenge_coordinator/enforcement_settlement.rs:527` | sign | `SignedOpenMarketPenalty::sign_with_backend` |  |  |
| `src/trust_control/finding_challenge_coordinator/evaluation.rs:224` | sign | `SignedFindingChallengeOutcome::sign_with_backend` |  |  |
| `src/trust_control/finding_challenge_coordinator/finalization.rs:142` | sign | `SignedFindingChallengeEnforcement::sign_with_backend` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:285` | verify | `verify_signed_audit_epoch` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:311` | verify | `verify_signed_audit_round_authorization` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:445` | verify | `verify_signed_market_terms` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:597` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:667` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:681` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:692` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:705` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_challenge_coordinator/governance_pins.rs:719` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_challenge_coordinator/submission.rs:71` | verify | `verify_signed_challenge` |  |  |
| `src/trust_control/finding_challenge_coordinator/uphold_appeal.rs:95` | verify | `verify_signed_challenge` |  |  |
| `src/trust_control/finding_challenge_handlers.rs:362` | verify | `verify_signed_challenge` |  |  |
| `src/trust_control/finding_handlers.rs:871` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers.rs:911` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers.rs:956` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers.rs:1005` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers.rs:1053` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_handlers.rs:1131` | verify | `verify_signed_verifier_report` |  |  |
| `src/trust_control/finding_handlers.rs:1166` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers.rs:1481` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_handlers.rs:1551` | verify | `verify_signed_seller_authorization` |  |  |
| `src/trust_control/finding_handlers/collateral_replay.rs:20` | verify | `verify_signed_bond_backing` |  |  |
| `src/trust_control/finding_handlers/collateral_replay.rs:26` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_handlers/profile_authority.rs:15` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_handlers/profile_authority.rs:55` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_hosted_profile.rs:546` | key-load | `HttpSigningBackend::new` |  | w3r Part B |
| `src/trust_control/finding_hosted_profile.rs:564` | key-load | `VaultTransitSigningBackend::new` |  | w3r Part B |
| `src/trust_control/finding_hosted_profile.rs:1215` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_bundle.rs:69` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_operator_bundle.rs:99` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_bundle.rs:105` | verify | `verify_signed_seller_authorization` |  |  |
| `src/trust_control/finding_operator_bundle.rs:107` | verify | `verify_signed_market_terms` |  |  |
| `src/trust_control/finding_operator_bundle.rs:113` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_operator_bundle.rs:119` | verify | `verify_signed_bond_backing` |  |  |
| `src/trust_control/finding_operator_bundle.rs:125` | verify | `verify_signed_verifier_report` |  |  |
| `src/trust_control/finding_operator_bundle.rs:133` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:243` | verify | `verify_signed_audit_epoch` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:245` | verify | `verify_signed_audit_round_authorization` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:283` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:294` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:438` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_operator_filing_resolver.rs:472` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_operator_profile.rs:304` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_operator_profile.rs:337` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_operator_profile.rs:543` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_operator_purchase.rs:668` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_purchase.rs:669` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_purchase.rs:814` | sign | `SignedBidRequest::sign` |  |  |
| `src/trust_control/finding_operator_purchase.rs:850` | sign | `sign_buyer_ask` |  |  |
| `src/trust_control/finding_operator_purchase.rs:894` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_purchase.rs:895` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_operator_purchase.rs:1388` | sign | `DpopProof::sign` |  |  |
| `src/trust_control/finding_operator_status.rs:58` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_operator_status.rs:79` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:76` | sign | `sign_buyer_ask` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:80` | sign | `sign_wrapped` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:92` | verify | `verify_wrapped` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:303` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:305` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:440` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:544` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:662` | verify | `verify_signed_authority_status` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:782` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:788` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:810` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:855` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:910` | verify | `verify_signed_seller_authorization` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1179` | sign | `SignedReservationReceipt::sign_with_backend` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1216` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1255` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1491` | verify | `verify_signed_bond_backing` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1600` | verify | `verify_signed_purchase_record` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1618` | sign | `SignedFindingPurchaseRecord::sign_with_backend` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1721` | verify | `verify` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1788` | verify | `verify_signed_failed_delivery` |  |  |
| `src/trust_control/finding_purchase_coordinator.rs:1810` | sign | `SignedFindingFailedDelivery::sign_with_backend` |  |  |
| `src/trust_control/finding_purchase_routes.rs:292` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_purchase_routes.rs:336` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_purchase_routes.rs:343` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_purchase_routes.rs:418` | verify | `verify_signed_purchase_record` |  |  |
| `src/trust_control/finding_purchase_routes.rs:450` | verify | `verify_signed_failed_delivery` |  |  |
| `src/trust_control/finding_purchase_routes.rs:1112` | verify | `verify_signed_admission` |  |  |
| `src/trust_control/finding_retraction_resolver.rs:71` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_retraction_resolver.rs:101` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_retraction_resolver.rs:170` | verify | `verify_integrity_embedded_key` |  |  |
| `src/trust_control/finding_status_handlers.rs:202` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_status_handlers.rs:237` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_status_handlers.rs:510` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_status_publisher.rs:67` | key-load | `Ed25519Backend::new` |  |  |
| `src/trust_control/finding_status_publisher.rs:162` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:199` | sign | `SignedExportEnvelope::sign_with_backend` |  |  |
| `src/trust_control/finding_status_publisher.rs:224` | verify | `verify_signature` |  |  |
| `src/trust_control/finding_status_publisher.rs:259` | verify | `verify_signed_status_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:321` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:581` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:584` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:587` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_publisher.rs:662` | sign | `sign_epoch` |  |  |
| `src/trust_control/finding_status_verifier.rs:545` | verify | `verify_signed_status_epoch` |  |  |
| `src/trust_control/finding_verified_fix.rs:228` | key-gen | `Keypair::generate` |  |  |
| `src/trust_control/finding_verified_fix.rs:404` | verify | `verify_signed_profile` |  |  |
| `src/trust_control/finding_verified_fix.rs:407` | verify | `verify_signed_bond_backing` |  |  |
| `src/trust_control/finding_verified_fix.rs:409` | verify | `verify_signed_market_terms` |  |  |
| `src/trust_control/finding_verified_fix.rs:410` | verify | `verify_signed_seller_authorization` |  |  |
| `src/trust_control/finding_verified_fix.rs:459` | verify | `verify` |  |  |
| `src/trust_control/finding_verified_fix.rs:539` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:593` | sign | `sign_finding_verifier_report` |  |  |
| `src/trust_control/finding_verified_fix.rs:686` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:957` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:976` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_verified_fix.rs:1005` | sign | `sign_finding` |  |  |
| `src/trust_control/finding_verified_fix.rs:1051` | sign | `SignedOpenMarketFeeSchedule::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1067` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_verified_fix.rs:1097` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1112` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_verified_fix.rs:1133` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1153` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/finding_verified_fix.rs:1187` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1204` | sign | `SignedGenericListing::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1239` | sign | `SignedListingPricingHint::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1324` | sign | `ChioReceipt::sign_with_backend` |  |  |
| `src/trust_control/finding_verified_fix.rs:1388` | sign | `sign_wrapped_for_identity` |  |  |
| `src/trust_control/finding_verified_fix.rs:1443` | sign | `SignedExportEnvelope::sign` |  |  |
| `src/trust_control/finding_verified_fix.rs:1600` | verify | `verify_signature` |  |  |
| `src/trust_control/fiscal_runtime.rs:119` | verify | `VerifiedFiscalProposal::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:155` | verify | `VerifiedFiscalSchedule::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:166` | verify | `VerifiedFiscalCharter::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:221` | verify | `VerifiedFiscalProposalAdmission::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:237` | verify | `VerifiedFiscalApproval::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:275` | verify | `VerifiedFiscalProposalAdmission::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:292` | verify | `VerifiedFiscalApproval::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:312` | verify | `VerifiedFiscalSchedule::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:336` | verify | `VerifiedFiscalContinuityAdvance::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:372` | verify | `VerifiedFiscalCharter::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:437` | verify | `VerifiedFiscalContinuityAdvance::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:586` | verify | `VerifiedFiscalProposal::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:597` | verify | `VerifiedFiscalProposalAdmission::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:623` | verify | `VerifiedFiscalActivation::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:696` | verify | `VerifiedFiscalActivation::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:711` | verify | `VerifiedFiscalActivation::verify` |  |  |
| `src/trust_control/fiscal_runtime.rs:850` | key-load | `Keypair::from_seed_hex` |  |  |
| `src/trust_control/frost/coordinator.rs:179` | hash-for-id | `token_digest` |  | w2d (FROST deleted, wave 5) |
| `src/trust_control/frost/coordinator.rs:200` | hash-for-id | `token_digest` |  | w2d (FROST deleted, wave 5) |
| `src/trust_control/frost/coordinator.rs:397` | sign | `build_coordinator_signing_package` |  | w2d (FROST deleted, wave 5) |
| `src/trust_control/frost/coordinator.rs:791` | hash-for-id | `token_digest` |  | w2d (FROST deleted, wave 5) |
| `src/trust_control/passport_handlers.rs:558` | verify | `verify_signed_passport_verifier_policy` |  | a8q |
| `src/trust_control/passport_handlers.rs:659` | key-gen | `Keypair::generate` |  | a8c |
| `src/trust_control/passport_handlers.rs:660` | key-gen | `Keypair::generate` |  | a8c |
| `src/trust_control/passport_handlers.rs:729` | verify | `verify_passport_presentation_response_with_policy` |  |  |
| `src/trust_control/passport_handlers.rs:1029` | key-load | `resolve_oid4vp_verifier_signing_key` |  |  |
| `src/trust_control/passport_handlers.rs:1033` | sign | `build_oid4vp_request_transport` |  |  |
| `src/trust_control/passport_handlers.rs:1168` | verify | `verify_signed_oid4vp_request_object_with_any_key` |  |  |
| `src/trust_control/passport_handlers.rs:1436` | verify | `verify_agent_passport` |  | a8q; cutover item CR-9 |
| `src/trust_control/passport_handlers.rs:1450` | verify | `verify_federated_delegation_policy` |  | a8q; cutover item CR-9 |
| `src/trust_control/passport_handlers.rs:1534` | verify | `verify_passport_presentation_response_with_policy` |  | a8q; cutover item CR-9 |
| `src/trust_control/passport_handlers.rs:1799` | sign | `issue_capability` |  |  |
| `src/trust_control/passport_handlers/issuer_authority.rs:67` | key-load | `resolve_public_registry_signing_key` |  |  |
| `src/trust_control/passport_handlers/revocation_feed.rs:81` | key-load | `resolve_public_authority_signing_key_for_status` |  |  |
| `src/trust_control/passport_handlers/revocation_feed.rs:89` | sign | `sign_passport_revocation_root` |  |  |
| `src/trust_control/receipt_handlers.rs:591` | sign | `build_signed_behavioral_feed` |  |  |
| `src/trust_control/report_validation.rs:531` | key-load | `load_existing_authority_keypair` |  |  |
| `src/trust_control/report_validation.rs:662` | key-load | `authority_public_key_from_seed_file` |  | w8k |
| `src/trust_control/report_validation.rs:708` | key-gen | `rotate_authority_keypair` |  | w8k |
| `src/trust_control/reports.rs:103` | sign | `build_signed_behavioral_feed` |  |  |
| `src/trust_control/reports.rs:118` | sign | `SignedBehavioralFeed::sign` |  |  |
| `src/trust_control/reports.rs:121` | sign | `build_signed_runtime_attestation_appraisal_report` |  |  |
| `src/trust_control/reports.rs:130` | sign | `SignedRuntimeAttestationAppraisalReport::sign` |  |  |
| `src/trust_control/reports.rs:133` | sign | `build_signed_runtime_attestation_appraisal_result` |  |  |
| `src/trust_control/reports.rs:142` | sign | `SignedRuntimeAttestationAppraisalResult::sign` |  |  |
| `src/trust_control/reports.rs:157` | verify | `verify_runtime_attestation_record` |  |  |
| `src/trust_control/reports.rs:284` | sign | `build_signed_comptroller_surface_report` |  |  |
| `src/trust_control/reports.rs:293` | sign | `SignedComptrollerSurfaceReport::sign` |  |  |
| `src/trust_control/reports.rs:296` | sign | `build_signed_exposure_ledger_report` |  |  |
| `src/trust_control/reports.rs:304` | sign | `SignedExposureLedgerReport::sign` |  |  |
| `src/trust_control/reports.rs:486` | sign | `build_signed_credit_scorecard_report` |  |  |
| `src/trust_control/reports.rs:505` | sign | `SignedCreditScorecardReport::sign` |  |  |
| `src/trust_control/reports.rs:508` | sign | `build_signed_capital_book_report` |  |  |
| `src/trust_control/reports.rs:517` | sign | `SignedCapitalBookReport::sign` |  |  |
| `src/trust_control/reports.rs:520` | sign | `issue_signed_capital_execution_instruction` |  |  |
| `src/trust_control/reports.rs:527` | sign | `issue_signed_capital_execution_instruction_detailed` |  |  |
| `src/trust_control/reports.rs:537` | sign | `issue_signed_capital_execution_instruction_detailed` |  |  |
| `src/trust_control/reports.rs:550` | sign | `SignedCapitalExecutionInstruction::sign` |  |  |
| `src/trust_control/reports.rs:554` | sign | `issue_signed_capital_allocation_decision` |  |  |
| `src/trust_control/reports.rs:563` | sign | `issue_signed_capital_allocation_decision_detailed` |  |  |
| `src/trust_control/reports.rs:575` | sign | `issue_signed_capital_allocation_decision_detailed` |  |  |
| `src/trust_control/reports.rs:597` | sign | `SignedCapitalAllocationDecision::sign` |  |  |
| `src/trust_control/risk_finance_handlers/attestation.rs:12` | sign | `build_signed_runtime_attestation_appraisal_report` |  |  |
| `src/trust_control/risk_finance_handlers/attestation.rs:35` | sign | `build_signed_runtime_attestation_appraisal_result` |  |  |
| `src/trust_control/risk_finance_handlers/capital.rs:29` | sign | `SignedCapitalBookReport::sign` |  |  |
| `src/trust_control/risk_finance_handlers/capital.rs:62` | sign | `issue_signed_capital_execution_instruction_detailed` |  |  |
| `src/trust_control/risk_finance_handlers/capital.rs:99` | sign | `issue_signed_capital_allocation_decision_detailed` |  |  |
| `src/trust_control/risk_finance_handlers/credit.rs:43` | sign | `SignedCreditScorecardReport::sign` |  |  |
| `src/trust_control/risk_finance_handlers/credit.rs:115` | sign | `issue_signed_credit_facility_detailed` |  |  |
| `src/trust_control/risk_finance_handlers/credit.rs:216` | sign | `issue_signed_credit_bond_detailed` |  |  |
| `src/trust_control/risk_finance_handlers/credit.rs:318` | sign | `issue_signed_credit_loss_lifecycle_detailed` |  |  |
| `src/trust_control/risk_finance_handlers/credit.rs:439` | sign | `SignedCreditProviderRiskPackage::sign` |  |  |
| `src/trust_control/risk_finance_handlers/exposure.rs:32` | sign | `SignedExposureLedgerReport::sign` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:22` | sign | `issue_signed_liability_provider` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:94` | sign | `issue_signed_liability_quote_request` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:125` | sign | `issue_signed_liability_quote_response` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:156` | sign | `issue_signed_liability_placement` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:187` | sign | `issue_signed_liability_pricing_authority` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:218` | sign | `issue_signed_liability_bound_coverage` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:249` | sign | `issue_signed_liability_auto_bind` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:299` | sign | `issue_signed_liability_claim_package` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:330` | sign | `issue_signed_liability_claim_response` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:361` | sign | `issue_signed_liability_claim_dispute` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:402` | sign | `issue_signed_liability_claim_adjudication` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:444` | sign | `issue_signed_liability_claim_payout_instruction` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:476` | sign | `issue_signed_liability_claim_payout_receipt` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:523` | sign | `issue_signed_liability_claim_settlement_instruction` |  |  |
| `src/trust_control/risk_finance_handlers/liability.rs:556` | sign | `issue_signed_liability_claim_settlement_receipt` |  |  |
| `src/trust_control/risk_finance_handlers/reputation.rs:163` | sign | `issue_signed_portable_reputation_summary` |  |  |
| `src/trust_control/risk_finance_handlers/reputation.rs:181` | sign | `issue_signed_portable_negative_event` |  |  |
| `src/trust_control/risk_finance_handlers/underwriting.rs:41` | sign | `SignedUnderwritingPolicyInput::sign` |  |  |
| `src/trust_control/risk_finance_handlers/underwriting.rs:197` | sign | `issue_signed_underwriting_decision_detailed` |  |  |
| `src/trust_control/route_authorization.rs:519` | verify | `verify` |  | a8j |
| `src/trust_control/service_runtime/client/auth.rs:37` | sign | `sign_peer_request` |  | a8j |
| `src/trust_control/service_runtime/client/operations.rs:40` | sign | `issue_capability` |  |  |
| `src/trust_control/service_runtime/client/operations.rs:46` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/service_runtime/client/operations.rs:49` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/service_runtime/init.rs:652` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/trust_control/service_runtime/issuance.rs:96` | sign | `sign_with_admitted_signers` |  |  |
| `src/trust_control/service_runtime/issuance.rs:108` | key-load | `resolve_public_registry_signing_key` |  |  |
| `src/trust_control/service_runtime/issuance.rs:133` | sign | `issue_signed_generic_trust_activation` |  |  |
| `src/trust_control/service_runtime/issuance.rs:137` | sign | `sign_with_admitted_authority` |  |  |
| `src/trust_control/service_runtime/issuance.rs:149` | sign | `SignedGenericTrustActivation::sign` |  |  |
| `src/trust_control/service_runtime/issuance.rs:188` | sign | `issue_signed_generic_governance_charter` |  |  |
| `src/trust_control/service_runtime/issuance.rs:192` | sign | `sign_with_admitted_authority` |  |  |
| `src/trust_control/service_runtime/issuance.rs:204` | sign | `SignedGenericGovernanceCharter::sign` |  |  |
| `src/trust_control/service_runtime/issuance.rs:214` | sign | `issue_signed_generic_governance_case` |  |  |
| `src/trust_control/service_runtime/issuance.rs:218` | sign | `sign_with_admitted_authority` |  |  |
| `src/trust_control/service_runtime/issuance.rs:229` | sign | `SignedGenericGovernanceCase::sign` |  |  |
| `src/trust_control/service_runtime/issuance.rs:269` | sign | `sign_with_admitted_authority` |  |  |
| `src/trust_control/service_runtime/issuance.rs:318` | sign | `SignedOpenMarketFeeSchedule::sign` |  |  |
| `src/trust_control/service_runtime/issuance.rs:368` | sign | `issue_signed_open_market_penalty` |  |  |
| `src/trust_control/service_runtime/issuance.rs:373` | sign | `sign_with_admitted_authority` |  |  |
| `src/trust_control/service_runtime/issuance.rs:377` | verify | `?` |  |  |
| `src/trust_control/service_runtime/issuance.rs:408` | sign | `SignedOpenMarketPenalty::sign` |  |  |
| `src/trust_control/service_runtime/issuance.rs:473` | verify | `?` |  |  |
| `src/trust_control/service_runtime/issuance.rs:571` | verify | `verify_federation_admission_policy_record` |  | a8q |
| `src/trust_control/service_runtime/remote_admission.rs:507` | sign | `SignedAdmissionTerminalProjectionV1::from_verified` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:192` | verify | `validate_issued_capability_response` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:229` | verify | `validate_issued_capability_response` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:287` | sign | `issue_capability` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:293` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:296` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/service_runtime/remote_authority.rs:308` | sign | `issue_capability_with_attestation` |  |  |
| `src/trust_control/service_runtime/reputation.rs:3` | sign | `issue_signed_portable_reputation_summary` |  |  |
| `src/trust_control/service_runtime/reputation.rs:54` | sign | `SignedPortableReputationSummary::sign` |  |  |
| `src/trust_control/service_runtime/reputation.rs:61` | sign | `issue_signed_portable_negative_event` |  |  |
| `src/trust_control/service_runtime/reputation.rs:77` | sign | `SignedPortableNegativeEvent::sign` |  |  |
| `src/trust_control/service_types/requests.rs:261` | verify | `verify_federated_delegation_policy` |  | a8q; cutover item CR-9 |
| `src/trust_control/service_types/requests.rs:281` | verify | `verify_wrapped` |  | a8q; cutover item CR-9 |
| `src/trust_control/underwriting_and_support.rs:981` | sign | `build_signed_underwriting_policy_input` |  |  |
| `src/trust_control/underwriting_and_support.rs:1003` | sign | `SignedUnderwritingPolicyInput::sign` |  |  |
| `src/trust_control/underwriting_and_support.rs:1099` | sign | `issue_signed_underwriting_decision` |  |  |
| `src/trust_control/underwriting_and_support.rs:1108` | sign | `issue_signed_underwriting_decision_detailed` |  |  |
| `src/trust_control/underwriting_and_support.rs:1122` | sign | `issue_signed_underwriting_decision_detailed` |  |  |
| `src/trust_control/underwriting_and_support.rs:1173` | sign | `SignedUnderwritingDecision::sign` |  |  |
| `src/trust_control/underwriting_and_support/policy_support.rs:664` | key-load | `load_existing_authority_keypair` |  | a8ab (3-75); key 655-683 |
| `src/trust_control/underwriting_and_support/policy_support.rs:678` | key-load | `local_keypair` |  | a8ab (3-75); key 655-683 |

### 2b. `src/security` (security adapters, active response, event consumer)

| site | kind | API or type | schema id (if visible) | owned by |
|---|---|---|---|---|
| `src/security.rs:92` | sign | `sign_signer_readiness_probe` |  |  |
| `src/security.rs:101` | sign | `sign_wrapped` | `SIGNER_READINESS_PROBE_SCHEMA` |  |
| `src/security/active_response/executor.rs:685` | sign | `sign_and_append` |  |  |
| `src/security/active_response_authority/client.rs:117` | sign | `sign_request` |  |  |
| `src/security/active_response_authority/client.rs:168` | sign | `sign_request` |  |  |
| `src/security/active_response_authority/client.rs:197` | sign | `sign_wrapped_for_identity` |  |  |
| `src/security/active_response_authority/client.rs:205` | verify | `verify_wrapped_bytes` |  |  |
| `src/security/active_response_authority/client.rs:246` | verify | `verify_wrapped_bytes` |  |  |
| `src/security/active_response_authority/protocol.rs:296` | sign | `sign_wrapped_for_identity` |  |  |
| `src/security/active_response_authority/protocol.rs:304` | verify | `verify_wrapped_bytes` |  |  |
| `src/security/active_response_authority/protocol.rs:368` | sign | `sign_artifact_bundle` |  |  |
| `src/security/active_response_authority/protocol.rs:389` | sign | `sign_artifact_bundle` |  |  |
| `src/security/active_response_authority/protocol.rs:401` | sign | `ActiveResponseArtifactAuthorityAttestation::sign_with_backend` |  |  |
| `src/security/active_response_authority/protocol.rs:415` | verify | `verify_authority_attestation` |  |  |
| `src/security/active_response_authority/validation.rs:69` | verify | `verify_wrapped_bytes` |  |  |
| `src/security/adapters/native_evidence.rs:81` | sign | `build_signed_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:125` | sign | `ChioReceipt::sign_with_backend` |  |  |
| `src/security/adapters/native_evidence.rs:135` | sign | `sign_signer_readiness_probe` |  |  |
| `src/security/adapters/native_evidence.rs:143` | sign | `sign_and_append` |  |  |
| `src/security/adapters/native_evidence.rs:155` | sign | `build_signed_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:160` | verify | `verify_native_security_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:189` | verify | `verify_native_security_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:317` | sign | `sign_and_append` |  |  |
| `src/security/adapters/native_evidence.rs:444` | verify | `verify_native_security_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:528` | verify | `verify_native_security_receipt` |  |  |
| `src/security/adapters/native_evidence.rs:534` | verify | `verify_integrity_embedded_key` |  |  |
| `src/security/adapters/native_flow.rs:258` | verify | `verify_integrity_embedded_key` |  |  |
| `src/security/adapters/receipt_projection.rs:50` | sign | `sign_and_append` |  |  |
| `src/security/adapters/receipt_projection.rs:111` | sign | `sign_and_append` |  |  |
| `src/security/correlation.rs:191` | sign | `sign_and_append` |  |  |
| `src/security/correlation.rs:252` | sign | `sign_and_append` |  |  |
| `src/security/event_consumer/admission.rs:176` | verify | `verify_integrity_embedded_key` |  |  |
| `src/security/event_consumer/admission.rs:193` | verify | `verify_integrity_embedded_key` |  |  |
| `src/security/event_consumer/reservation.rs:232` | verify | `verify_authority_attestation` |  |  |
| `src/security/event_consumer/verification.rs:223` | verify | `verify_trusted_producer` |  |  |
| `src/security/event_consumer/verification.rs:285` | verify | `verify_integrity_embedded_key` |  |  |
| `src/security/response_simulation.rs:234` | sign | `sign_signer_readiness_probe` |  |  |
| `src/security/response_simulation.rs:316` | sign | `ChioReceipt::sign_with_backend` |  |  |

### 2c. Other modules (`lib.rs`, `keyring_runtime.rs`, `certify/`, `attestation/`, `passport_*`, `economic_*`, `fiscal_*`, `issuance/`, `evidence_export.rs`, others)

| site | kind | API or type | schema id (if visible) | owned by |
|---|---|---|---|---|
| `src/attestation/model.rs:37` | verify | `verify_azure_maa_attestation_jwt` |  |  |
| `src/attestation/model.rs:147` | verify | `verify_aws_nitro_attestation_document` |  |  |
| `src/attestation/model.rs:190` | verify | `verify_google_confidential_vm_attestation_jwt` |  |  |
| `src/attestation/model.rs:288` | verify | `verify_signature` |  |  |
| `src/attestation/verification.rs:148` | verify | `?` |  |  |
| `src/attestation/verification.rs:156` | verify | `?` |  |  |
| `src/attestation/verification.rs:305` | verify | `verify_azure_maa_attestation_jwt` |  |  |
| `src/attestation/verification.rs:320` | verify | `verify` |  |  |
| `src/attestation/verification.rs:429` | verify | `verify_google_confidential_vm_attestation_jwt` |  |  |
| `src/attestation/verification.rs:451` | verify | `verify` |  |  |
| `src/attestation/verification.rs:557` | verify | `verify_aws_nitro_attestation_document` |  |  |
| `src/attestation/verification.rs:589` | verify | `verify_p384_cose_signature` |  |  |
| `src/attestation/verification.rs:782` | verify | `verify_p384_cose_signature` |  |  |
| `src/attestation/verification.rs:809` | verify | `verify_certificate_issued_by` |  |  |
| `src/attestation/verification.rs:822` | verify | `verify_certificate_issued_by` |  |  |
| `src/attestation/verification.rs:851` | verify | `verify_certificate_issued_by` |  |  |
| `src/attestation/verification.rs:866` | verify | `verify` |  |  |
| `src/attestation/verification.rs:890` | verify | `P384VerifyingKey::from_sec1_bytes` |  |  |
| `src/certify/artifact.rs:282` | sign | `sign_artifact` |  | a8o |
| `src/certify/artifact.rs:286` | sign | `sign_wrapped` |  | a8o |
| `src/certify/commands.rs:91` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/certify/commands.rs:92` | sign | `sign_artifact` |  | a8o |
| `src/certify/helpers.rs:54` | verify | `verify_signed_certification_check` |  | a8o |
| `src/certify/network.rs:472` | verify | `verify_signed_certification_check` |  | a8o |
| `src/certify/registry.rs:108` | verify | `verify_signed_certification_check` |  | a8o |
| `src/certify/verify.rs:12` | verify | `verify_signed_certification_check` |  | a8o |
| `src/certify/verify.rs:16` | verify | `verify_wrapped` |  | a8o |
| `src/certify/verify.rs:40` | verify | `verify_signed_certification_check` |  | a8o |
| `src/durable_admission.rs:89` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/durable_admission.rs:192` | key-load | `load_existing_authority_keypair` |  | w8k |
| `src/durable_admission.rs:215` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/economic_admission_cancellation.rs:145` | sign | `SignedAdmissionTerminalProjectionV1::from_verified` |  |  |
| `src/economic_admission_cancellation.rs:151` | verify | `verify_integrity_embedded_key` |  |  |
| `src/economic_state_anchor.rs:251` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_anchor.rs:286` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_anchor.rs:296` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_anchor.rs:330` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_anchor/cancellation.rs:15` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_recovery.rs:246` | verify | `verify_economic_state_view` |  |  |
| `src/economic_state_recovery.rs:408` | verify | `verify_economic_state_view` |  |  |
| `src/enterprise_identity_index.rs:250` | verify | `verify` |  |  |
| `src/enterprise_identity_index.rs:277` | verify | `verify` |  |  |
| `src/enterprise_identity_index.rs:397` | verify | `verify` |  |  |
| `src/evidence_export.rs:250` | verify | `verify_federation_policy` |  |  |
| `src/evidence_export.rs:268` | verify | `verify_federation_policy` |  |  |
| `src/evidence_export.rs:269` | verify | `verify_federation_policy` |  |  |
| `src/evidence_export.rs:361` | verify | `verify_federation_policy` |  |  |
| `src/evidence_export.rs:417` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/evidence_export.rs:464` | sign | `sign_wrapped` |  |  |
| `src/evidence_export.rs:469` | verify | `verify_federation_policy` |  |  |
| `src/evidence_export.rs:638` | verify | `verify_decoded_bundle` |  |  |
| `src/evidence_export.rs:650` | verify | `verify_bundle` |  |  |
| `src/evidence_export.rs:878` | verify | `verify_transparency` |  |  |
| `src/federation_policy.rs:147` | verify | `verify_federation_admission_policy_record` |  | a8q |
| `src/federation_policy.rs:169` | verify | `verify_federation_admission_policy_record` |  | a8q |
| `src/federation_policy.rs:180` | verify | `verify_federation_admission_policy_record` |  | a8q |
| `src/federation_policy.rs:189` | verify | `verify_signature` |  | a8q |
| `src/fiscal_runtime_readiness.rs:133` | sign | `sign` |  |  |
| `src/fiscal_runtime_readiness.rs:134` | verify | `VerifiedFiscalRuntimeReadiness::verify` |  |  |
| `src/fiscal_state_anchor.rs:222` | verify | `VerifiedFiscalContinuityCheckpoint::verify` |  |  |
| `src/issuance/attestation.rs:32` | verify | `verify_runtime_attestation_record` |  |  |
| `src/issuance/attestation.rs:41` | verify | `verify_runtime_attestation_record` |  |  |
| `src/issuance/authority.rs:165` | sign | `issue_capability` |  |  |
| `src/issuance/authority.rs:171` | sign | `issue_capability_with_attestation` |  |  |
| `src/issuance/authority.rs:174` | sign | `issue_aggregate_family_root` |  |  |
| `src/issuance/authority.rs:184` | sign | `issue_capability_with_attestation` |  |  |
| `src/issuance/authority.rs:260` | sign | `issue_aggregate_family_root` |  |  |
| `src/issuance/authority.rs:280` | sign | `issue_capability` |  |  |
| `src/issuance/authority.rs:281` | verify | `validate_issued_capability_response` |  |  |
| `src/keyring_runtime.rs:63` | sign | `sign_bytes` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:68` | sign | `sign_bytes` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:73` | sign | `sign_bytes_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:78` | sign | `sign_bytes_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:83` | sign | `sign_bytes_for_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:89` | sign | `sign_bytes_for_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:365` | key-load | `Ed25519Backend::new` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:446` | sign | `OldKeyAuthorization::sign` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:448` | sign | `NewKeyProofOfPossession::sign` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:473` | key-load | `load_existing_authority_keypair_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:563` | key-gen | `Keypair::generate` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:863` | key-load | `load_private_seed_backend` |  | w8k |
| `src/keyring_runtime.rs:980` | key-load | `load_private_seed_backend` |  | w8k |
| `src/keyring_runtime.rs:986` | key-load | `Ed25519Backend::new` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1002` | key-load | `KeyringAuthoritySigningBackend::new_enterprise` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1136` | sign | `ChioReceipt::sign_with_backend` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1179` | key-load | `load_existing_authority_keypair_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1185` | key-load | `Keypair::from_seed_hex` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1220` | key-load | `load_existing_authority_keypair_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1232` | key-load | `load_existing_authority_keypair_with_identity` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1326` | key-load | `Keypair::from_seed_hex` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1433` | key-load | `Keypair::from_seed_hex` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1594` | key-load | `load_private_seed_backend` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1603` | key-load | `Keypair::from_seed` |  | w2a caller; w8k (rotation route 400-461) |
| `src/keyring_runtime.rs:1604` | key-load | `Ed25519Backend::new` |  | w2a caller; w8k (rotation route 400-461) |
| `src/lib.rs:386` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/lib.rs:471` | key-load | `authority_public_key_from_seed_file` |  | w8k |
| `src/lib.rs:475` | key-load | `Keypair::from_seed_hex` |  | w8k |
| `src/lib.rs:481` | key-gen | `rotate_authority_keypair` |  | w8k |
| `src/lib.rs:482` | key-gen | `Keypair::generate` |  | w8k |
| `src/lib.rs:487` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/lib.rs:488` | key-load | `authority_public_key_from_seed_file` |  | w8k |
| `src/lib.rs:491` | key-load | `Keypair::from_seed_hex` |  | w8k |
| `src/lib.rs:494` | key-gen | `Keypair::generate` |  | w8k |
| `src/lib.rs:515` | sign | `issue_capability` |  | w8k |
| `src/passport_revocation_feed.rs:128` | sign | `Ed25519RootVerifier::new` |  | a7i (route); cutover item 139-147 |
| `src/passport_revocation_feed.rs:191` | sign | `sign_passport_revocation_root` |  | a7i (route); cutover item 139-147 |
| `src/passport_revocation_feed.rs:219` | sign | `Ed25519RootSigner::new` |  | a7i (route); cutover item 139-147 |
| `src/passport_revocation_feed.rs:223` | sign | `SignedEpochRoot::sign` |  | a7i (route); cutover item 139-147 |
| `src/passport_revocation_mirror.rs:183` | verify | `verify_signature` |  | cutover item 139-147 |
| `src/passport_revocation_mirror.rs:187` | verify | `verify_fresh_epoch_root` |  | cutover item 139-147 |
| `src/passport_revocation_mirror.rs:242` | verify | `verify_signature` |  | cutover item 139-147 |
| `src/passport_revocation_mirror.rs:290` | verify | `verify_signature` |  | cutover item 139-147 |
| `src/passport_revocation_mirror.rs:404` | verify | `verify_signature` |  | cutover item 139-147 |
| `src/passport_revocation_mirror.rs:408` | verify | `verify` |  | cutover item 139-147 |
| `src/passport_verifier.rs:112` | verify | `verify_signed_passport_verifier_policy` |  | a8q |
| `src/passport_verifier.rs:163` | verify | `verify_signed_passport_verifier_policy` |  | a8q |
| `src/passport_verifier.rs:171` | verify | `verify_signed_passport_verifier_policy` |  | a8q |
| `src/passport_verifier.rs:421` | verify | `verify_agent_passport` |  |  |
| `src/passport_verifier.rs:482` | verify | `verify_agent_passport` |  |  |
| `src/passport_verifier.rs:983` | sign | `issue_chio_passport_sd_jwt_vc` |  |  |
| `src/passport_verifier.rs:1007` | sign | `issue_chio_passport_jwt_vc_json` |  |  |
| `src/passport_verifier.rs:1188` | verify | `verify_passport_presentation_challenge` |  |  |
| `src/passport_verifier.rs:1823` | verify | `verify_agent_passport` |  |  |
| `src/passport_verifier.rs:1891` | key-gen | `Keypair::generate` |  |  |
| `src/reputation.rs:40` | key-load | `load_or_create_authority_keypair` |  | w8k |
| `src/reputation.rs:339` | verify | `verify_signed_passport_verifier_policy` |  | w2b caller; a8q (policy) |
| `src/reputation.rs:357` | verify | `verify_agent_passport` |  | w2b caller; a8q (policy) |
| `src/server_transport.rs:14` | key-load | `read_private_signing_custody` |  | a8i-1b (TLS key read) |
| `src/signed_input.rs:433` | key-gen | `Keypair::generate` |  | a8c |
| `src/signing_custody.rs:12` | key-load | `load_existing_authority_keypair` |  | w8k (a8f reads :29) |
| `src/signing_custody.rs:13` | key-load | `read_private_signing_custody` |  | w8k (a8f reads :29) |
| `src/signing_custody.rs:16` | key-load | `Keypair::from_seed_hex` |  | w8k (a8f reads :29) |
| `src/signing_custody.rs:29` | key-load | `read_private_signing_custody` |  | w8k (a8f reads :29) |

## 3. cutover-wave-items.md entries naming this crate

Line numbers are those of `cards/cutover-wave-items.md` on 2026-12-12.

| lines | heading | entry |
|---|---|---|
| 36 | `## Items` (line 5), bullet "Adversarial suite: the Sigstore attack class" | Names `crates/platform/chio-control-plane/src/policy/loader.rs:44-71`: the runtime policy is an unsigned operator input. |
| 42-49 | `## Items` (line 5), bullet "CR-9, multi-hop delegation path" | "body freeze, then the wave that holds `chio-control-plane`". `chio.federated-delegation-policy.v1` takes `FederationIdentity`; check 1 `trust_control/passport_handlers.rs:1591-1599`; `evidence_export.rs:850`; anchor `trust_control/service_types/requests.rs:400-431` (`build_federated_delegation_anchor_snapshot`); freeze question on synthetic anchor rows in reputation scoring, `reputation.rs:476-490`, `issuance/reputation.rs:305-324`. Not read: `chio-store-sqlite/src/authority.rs:693`. |
| 143-147 | `## Body freeze: two questions from the w1b worker` (line 135), bullet "Passport revocation leaves stay unsigned; the signed root covers them" | Page `passport_revocation_feed.rs:103-107` (no signature); mirror verifies the offered root first (`passport_revocation_mirror.rs:291`); root `chio.trust.passport-revocation-root.v1` under `Revocation`, signed on main by the public authority key (`trust_control/passport_handlers/revocation_feed.rs:79-89`, `passport_revocation_feed.rs:191-225`) through `Ed25519RootSigner`. Consequence for the wave holding `chio-control-plane` and `chio-revocation-oracle`: a dedicated `Revocation` key; the pinned verifier (`passport_revocation_feed.rs:126-129`) and the signer id (hex of the key, `:120-123`) become a `KeyId`. |
| 156 | `## Follow-up from card a7i: forward over the internal listener` (line 154) | Follow-up `a7j-forward-over-internal-listener` (not written): followers forward writes with the control client and the caller's bearer (`trust_control/report_rendering.rs:298-372, 441-500, 594-625`). |
| 237 | `## Tests added for the security-properties page` (line 233) | "[Passport revocation leaves, wave holding `chio-control-plane` and `chio-revocation-oracle`] `capability_key_cannot_sign_the_passport_revocation_root`; `revocation_page_whose_leaves_do_not_rebuild_the_signed_root_is_refused` (property row 10)." |
| 252 | `## Keys generated when a seed is missing (from w3a F9)` (line 250) | `lib.rs:479-490` (`load_or_create_authority_keypair`, used by `durable_admission.rs:89, 215`) writes a new seed when the file is absent; card w8k replaces it with `chio key generate` and a `MissingSeed` refusal. Test `control_plane_without_seed_refuses_to_start`. |
| 256 | `## Per-caller receipt binding (from a8ab)` (line 254) | A `ReceiptsAppend` credential carries no key (`trust_control/caller_credentials.rs:627-633, 782-812`; `credential_roles.rs:25-38`); in the cutover the caller credential binds each kernel host to its Receipt-role `KeyId` and the append route accepts only receipts signed under the caller's own key. |

Also relevant, from card w2d line 236 (not in cutover-wave-items.md): `trust_control/frost.rs`, `frost/coordinator.rs`, `json_ingress.rs` and four `economic_*` files change in wave 5.

## 4. Role-table ids

Rows of `cards/role-table-ruled.md` section 1 whose evidence names this crate (`TC/` = `src/trust_control`, `AR/` = `src/security/active_response_authority`, `liability.rs` = `TC/capital_and_liability/liability.rs`). 40 rows. Columns: id, ruled class, evidence as written in the table.

| id | class | evidence (origin/main) |
|---|---|---|
| `chio.active-response-policy-authority-request.v1` | DELETE (D2) | sign `AR/client.rs:195-207`; only constructor `crates/security/chio-active-response-authority/src/runtime.rs:654` (tests from :328); planner field `crates/platform/chio-control-plane/src/security/orchestration.rs:89` [R2] |
| `chio.active-response-policy-authority-response.v1` | DELETE (D1, flow whole) | sign `AR/protocol.rs:295-306`; verify `AR/client.rs:234-252` |
| `chio.behavioral-feed.v1` | Capability (D4) | `TC/reports.rs:118`; key `TC/underwriting_and_support/policy_support.rs:655-683` |
| `chio.comptroller.surface-report.v1` | DELETE (D1) | `TC/reports.rs:292-293` (test caller `:1023`); `TC/receipt_handlers.rs:561` |
| `chio.declassification-grant.v1` | DELETE (D2) | sign `crates/core/chio-core-types/src/declassification.rs:32-50`; verify `crates/security/chio-flow/src/declassification.rs:305-311` via `engine.rs:714` and `crates/platform/chio-control-plane/src/security/adapters/flow_policy.rs:96` |
| `chio.federated-delegation-policy.v1` | FederationIdentity (CR-9) | `TC/passport_handlers.rs:1591-1599` (w1b read) |
| `chio.finding-status-operator-authorization.v1` | DELETE (D2) | unsigned build `TC/finding_status_verifier.rs:85-105` [R2]; verify `PF/env.rs:529-538` [R2], field `crates/platform/chio-transaction-passport/src/cognition_market.rs:119` |
| `chio.market.auto-bind.v1` | Capability (D4) | `TC/capital_and_liability/liability.rs:476, 538` |
| `chio.market.bound-coverage.v1` | Capability (D4) | `liability.rs:343, 526` |
| `chio.market.claim-adjudication.v1` | Capability (D4) | `liability.rs:629, 632` |
| `chio.market.claim-dispute.v1` | Capability (D4) | `liability.rs:607, 610` |
| `chio.market.claim-package.v1` | Capability (D4) | `liability.rs:565, 568` |
| `chio.market.claim-payout-instruction.v1` | Capability (D4) | `liability.rs:651, 655` |
| `chio.market.claim-payout-receipt.v1` | Capability (D4) | `liability.rs:673, 676` |
| `chio.market.claim-response.v1` | Capability (D4) | `liability.rs:586, 589` |
| `chio.market.claim-settlement-instruction.v1` | Capability (D4) | `liability.rs:696, 705` |
| `chio.market.claim-settlement-receipt.v1` | Capability (D4) | `liability.rs:723, 727` |
| `chio.market.placement.v1` | Capability (D4) | `liability.rs:188, 191, 499` |
| `chio.market.pricing-authority.v1` | Capability (D4) | `liability.rs:244, 247` |
| `chio.market.provider.v1` | Capability (D4) | `TC/capital_and_liability/liability/providers.rs:12-19` |
| `chio.market.quote-request.v1` | Capability (D4) | `liability.rs:50, 53` |
| `chio.market.quote-response.v1` | Capability (D4) | `liability.rs:106, 109` |
| `chio.portable-negative-event.v1` | Capability (D4, reputation) | `TC/service_runtime/reputation.rs:65-77`; verify `CR/portable_reputation.rs:672` |
| `chio.portable-reputation-summary.v1` | Capability (D4, reputation) | `TC/service_runtime/reputation.rs:14-54`; verify `CR/portable_reputation.rs:551` |
| `chio.public-discovery-transparency.v1` | Capability (D4, discovery) | `TC/config_and_public.rs:1149, 1177` |
| `chio.public-issuer-discovery.v1` | Capability (D4, discovery) | `TC/config_and_public.rs:1051, 1065` |
| `chio.public-verifier-discovery.v1` | Capability (D4, discovery) | `TC/config_and_public.rs:1107, 1111` |
| `chio.registry.governance-case.v1` | GovernanceAuthority (D4) | `TC/service_runtime/issuance.rs:108, 229`; verify `chio-open-market/src/authority.rs:44-47` |
| `chio.registry.governance-charter.v1` | GovernanceAuthority (D4) | `TC/service_runtime/issuance.rs:204`; verify `authority.rs:31-36` |
| `chio.registry.listing.v1` | Subject (D5) | venue sign `TC/finding_verified_fix.rs:335-345, 1195-1204`; key `TC/finding_operator_profile.rs:275-280, 292` [R2]; verify `crates/economy/chio-listing/src/util.rs:27-42` [R2] |
| `chio.registry.market-fee-schedule.v1` | OperatorConfig (D5) | venue sign `TC/finding_verified_fix.rs:1040-1051` [R2]; roster `TC/finding_challenge_coordinator.rs:1018-1030` [R2], `TC/finding_handlers.rs:1702` |
| `chio.registry.market-penalty.v1` | GovernanceAuthority (D5) | sign `TC/finding_challenge_coordinator/enforcement_settlement.rs:527`; pin `TC/finding_challenge_coordinator.rs:1006, 1015-1017` [R2] |
| `chio.registry.namespace.v1` | Capability (D4) | `TC/config_and_public/generic_listing.rs:78, 98`; `TC/service_runtime/public_registry.rs:41` |
| `chio.registry.trust-activation.v1` | Capability (D4) | `TC/service_runtime/issuance.rs:149, 167-173`; verify `chio-open-market/src/authority.rs:18-23` |
| `chio.runtime-attestation-evidence.v1` | AttestationAuthority | verify `crates/platform/chio-control-plane/src/attestation/model.rs:283-305`, `crates/economy/chio-appraisal/src/attestation_verification.rs:36-53`; alias refusal `crates/trust/chio-finding-verifier/src/verify.rs:638-645` |
| `chio.runtime-attestation.appraisal-report.v1` | Capability (D4) | `TC/reports.rs:129-130`; verify `chio-finding-verifier/src/verify.rs:1578` |
| `chio.runtime-attestation.appraisal-result.v1` | Capability (D4) | `TC/reports.rs:141-142`; verify `chio-appraisal/src/appraisal.rs:586-592` |
| `chio.signed-security-event.v1` | DELETE (D2; no SecurityEventProducer role) | sign `crates/security/chio-security-kernel/src/tripwire.rs:737`; only builders `crates/platform/chio-control-plane/src/security.rs:373-390` (inside `#[cfg(test)]` from `:264`) and `chio-security-kernel/tests/adapters.rs` [R2]; verify `crates/platform/chio-control-plane/src/security/event_consumer/verification.rs:222-246` [R2] |
| `chio.underwriting.decision.v1` | Capability (D4, underwriting) | `TC/underwriting_and_support.rs:1137, 1173`; verify `CR/financial/validation.rs:416, 442` |
| `chio.underwriting.policy-input.v1` | Capability (D4, underwriting) | `TC/underwriting_and_support.rs:992, 1003`; `TC/risk_finance_handlers/underwriting.rs:22-41` |

From `role-table-ruled.md` section 5 (D4, `Subject` ids that move to `Capability`; signer is the trust-service authority key, `load_behavioral_feed_signing_keypair`, `TC/underwriting_and_support/policy_support.rs:655-683`):

| id | role | signed at |
|---|---|---|
| `chio.credit.exposure-ledger.v1` | Capability | `TC/credit_and_loss.rs:44`, `TC/reports.rs:304`, `TC/risk_finance_handlers/exposure.rs:32` |
| `chio.credit.scorecard.v1` | Capability | `TC/credit_and_loss.rs:58`, `TC/reports.rs:505`, `TC/risk_finance_handlers/credit.rs:43` |
| `chio.credit.bond.v1` | Capability | `TC/credit_and_loss.rs:608` |
| `chio.credit.facility.v1` | Capability | `TC/credit_and_loss.rs:1135` |
| `chio.credit.loss-lifecycle.v1` | Capability | `TC/credit_and_loss/loss_lifecycle.rs:610` |
| `chio.credit.provider-risk-package.v1` | Capability | `TC/capital_and_liability.rs:1297`, `TC/risk_finance_handlers/credit.rs:439` |
| `chio.credit.capital-book.v1` | Capability | `TC/reports.rs:517`, `TC/risk_finance_handlers/capital.rs:29` |
| `chio.credit.capital-instruction.v1` | Capability | `TC/reports.rs:550` |
| `chio.credit.capital-allocation.v1` | Capability | `TC/reports.rs:597` |

Other ids with a role already ruled and a site here:
- `chio.trust.passport-revocation-root.v1`: `Revocation` (w1b 3.4; cutover-wave-items 145-147). Sign `passport_revocation_feed.rs:219-223`; verify `passport_revocation_mirror.rs:404-408` via `:183, 242, 290`.
- `chio.federated-delegation-policy.v1`: `FederationIdentity` (CR-9). Verify `TC/service_types/requests.rs:261-290` (`verify_wrapped` at `:281`).
- `chio.receipt.v1` (`Receipt`, w1b): signed here at `keyring_runtime.rs:1136`, `security/adapters/native_evidence.rs:125`, `security/response_simulation.rs:316`, `TC/finding_verified_fix.rs:1324`, and the SCIM deprovision receipt `TC/config_and_public.rs:1530-1554` (signed with the trust-service authority key; role-table section 8 flags this as one id with two roles).

Deleted ids (spec section 9.34; the brief calls it 9.36) whose code lives here:
- delete: `chio.active-response-policy-authority-request.v1` (sign `src/security/active_response_authority/client.rs:197` in `sign_request` `:168`; self-check `:205`; verify `src/security/active_response_authority/validation.rs:69`; planner field `src/security/orchestration.rs:89`)
- delete: `chio.active-response-policy-authority-response.v1` (sign `src/security/active_response_authority/protocol.rs:296`, self-check `:304`; verify `src/security/active_response_authority/client.rs:246` in `verify_response` `:221`)
- delete: `chio.comptroller.surface-report.v1` (sign `src/trust_control/reports.rs:284-293`, test caller only `:1023`; unsigned route `src/trust_control/receipt_handlers.rs:561`)
- delete: `chio.declassification-grant.v1` (grant path `src/security/adapters/flow_policy.rs:96`, `verify_declassification`)
- delete: `chio.finding-status-operator-authorization.v1` (unsigned build `src/trust_control/finding_status_verifier.rs:85-105`)
- delete: `chio.signed-security-event.v1` (verifier `src/security/event_consumer/verification.rs:222-246`, `verify_trusted_producer` at `:223`; `trusted_event_producers` `src/security/orchestration.rs:957`; test-only builder `src/security.rs:373-390`)

Deleted ids that appear in this crate only in integration tests (`tests/`), with code owned elsewhere: `chio.agent-web-proof-envelope.v1` (`tests/agent_web_interop.rs:205`); `chio.disclosure.crypto-context-report.v1`, `chio.enterprise.approval-case.v1`, `chio.enterprise.control-evidence-map.v1`, `chio.enterprise.data-governance-report.v1`, `chio.enterprise.evidence-export-bundle.v1`, `chio.enterprise.telemetry-projection.v1` (`tests/enterprise_export.rs:289, 1093-1898`); `chio.policy.activation-receipt.v1` and `-signature.v1`, `chio.request.digest.v1`, `chio.runtime.attack-simulation-report.v1`, `chio.runtime.chaos-run-report.v1`, `chio.runtime.execution-lease.v1`, `chio.runtime.revocation-freshness-proof.v1`, `chio.runtime.sandbox-attestation.v1`, `chio.runtime.terminal-receipt.v1`, `chio.runtime.tool-server-ack.v1`, `chio.swarm.route-plan-receipt.v1`, each with its `-signature.v1` (`tests/runtime_security_passport.rs:257-996`); `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` (`tests/trust_market_context.rs:228-309`). The two active-response ids also appear in `src/security/active_response_authority/tests.rs:387-467`.

## 5. Doc references

Lines of `deleted-id-doc-references.md` for this family's deleted ids (path:line:id as listed there):

```text
docs/adr/ADR-0016-authoritative-spend-contract.md:6:chio.comptroller.surface-report.v1
docs/adr/ADR-0016-authoritative-spend-contract.md:86:chio.comptroller.surface-report.v1
docs/reference/AGENT_ECONOMY.md:1336:chio.comptroller.surface-report.v1
docs/reference/AGENT_ECONOMY.md:1347:chio.comptroller.surface-report.v1
docs/reference/RECEIPT_QUERY_API.md:706:chio.comptroller.surface-report.v1
docs/reference/RECEIPT_QUERY_API.md:712:chio.comptroller.surface-report.v1
docs/reference/RECEIPT_QUERY_API.md:767:chio.comptroller.surface-report.v1
docs/reference/RECEIPT_QUERY_API.md:782:chio.comptroller.surface-report.v1
docs/standards/CHIO_OPERATOR_CONTROL_SURFACE_PROFILE.json:66:chio.comptroller.surface-report.v1
spec/CHIO-PQ-1.md:1239:chio.signed-security-event.v1
spec/CHIO-PQ-1.md:1250:chio.active-response-policy-authority-request.v1
spec/CHIO-PQ-1.md:1251:chio.active-response-policy-authority-response.v1
spec/CHIO-PQ-1.md:1352:chio.comptroller.surface-report.v1
spec/CHIO-PQ-1.md:1366:chio.declassification-grant.v1
spec/CHIO-PQ-1.md:1369:chio.finding-status-operator-authorization.v1
spec/schemas/chio-comptroller/v1/surface-report.schema.json:18:chio.comptroller.surface-report.v1
spec/schemas/chio-wire/v1/README.md:70:chio.active-response-policy-authority-request.v1
spec/schemas/chio-wire/v1/README.md:71:chio.active-response-policy-authority-response.v1
spec/schemas/chio-wire/v1/README.md:154:chio.declassification-grant.v1
spec/schemas/chio-wire/v1/README.md:194:chio.finding-status-operator-authorization.v1
spec/schemas/chio-wire/v1/kernel/active-response-policy-authority-request.schema.json:45:chio.active-response-policy-authority-request.v1
spec/schemas/chio-wire/v1/kernel/active-response-policy-authority-response.schema.json:77:chio.active-response-policy-authority-response.v1
spec/schemas/chio-wire/v1/security/declassification-grant-body.schema.json:4:chio.declassification-grant.v1
spec/schemas/registry.json:1065:chio.comptroller.surface-report.v1
spec/schemas/registry.json:1810:chio.signed-security-event.v1
spec/schemas/registry.json:2303:chio.active-response-policy-authority-request.v1
spec/schemas/registry.json:2309:chio.active-response-policy-authority-response.v1
spec/schemas/registry.json:2852:chio.declassification-grant.v1
spec/schemas/registry.json:3111:chio.finding-status-operator-authorization.v1
spec/schemas/signed-artifact-examples/chio.active-response-policy-authority-request.v1/captured-1.json:42:chio.active-response-policy-authority-request.v1
spec/schemas/signed-artifact-examples/chio.active-response-policy-authority-response.v1/captured-1.json:114:chio.active-response-policy-authority-response.v1
spec/schemas/signed-artifact-examples/chio.active-response-policy-authority-response.v1/captured-2.json:47:chio.active-response-policy-authority-response.v1
spec/schemas/signed-artifact-examples/chio.comptroller.surface-report.v1/captured-1.json:46:chio.comptroller.surface-report.v1
spec/schemas/signed-artifact-schemas.json:12:chio.active-response-policy-authority-request.v1
spec/schemas/signed-artifact-schemas.json:19:chio.active-response-policy-authority-response.v1
spec/schemas/signed-artifact-schemas.json:725:chio.declassification-grant.v1
spec/schemas/signed-artifact-schemas.json:729:chio.declassification-grant.v1
spec/schemas/signed-artifact-schemas.json:1653:chio.finding-status-operator-authorization.v1
spec/schemas/signed-artifact-schemas.json:3975:chio.declassification-grant.v1
spec/schemas/signed-artifact-schemas.json:4014:chio.signed-security-event.v1
spec/wire-schemas.lock:98:chio.active-response-policy-authority-request.v1
spec/wire-schemas.lock:103:chio.active-response-policy-authority-response.v1
spec/wire-schemas.lock:1163:chio.comptroller.surface-report.v1
spec/wire-schemas.lock:1378:chio.declassification-grant.v1
spec/wire-schemas.lock:1978:chio.finding-status-operator-authorization.v1
spec/wire-schemas.lock:5618:chio.signed-security-event.v1
```

## 6. Facts the skeleton could not settle

- Section number: the brief's "9.36" is "9.34 Deleted ids" in `CHIO-PQ-1.md` (line 1201); `deleted-id-doc-references.md` also says 9.36.
- The site list is pattern based. Signing that happens inside a callee in another crate (for example `CapabilityAuthority::issue_capability`, `sign_and_append` sinks, `verify_economic_state_view`) is listed at the call here, not traced into the callee.
- Test detection is by path and by `#[cfg(test)]` items; a test helper not behind `cfg(test)` in a production file would be listed as production.
- `passport_verifier.rs:1891` (`KeyId::generate`) and `TC/finding_verified_fix.rs:228` (`checkpoint_key`) call `Keypair::generate()`; neither is in card a8c, and whether `:228` runs in production was not read.
- `src/attestation/` verifies third-party classical signatures (RSA PKCS1v15 and PSS `verification.rs:148-157`, Azure MAA and Google JWT `:305-451`, AWS Nitro P-384 COSE and certificate chain `:557-900`). No card or role-table row covers what PQ means for them.
- `TC/finding_operator_profile.rs:136-156` holds 17 finding-market role keys loaded from seeds (`canonical_keypair`, `:541-543`); their roles in w1b were not looked up.
- `TC/service_types/finding_market_config.rs:58-63, 550-555` and `TC/finding_hosted_profile.rs:1212-1272` refuse any key that is not canonical non-weak Ed25519; no card names them.
- `chio.active-response-artifact-authority-attestation.v1` is signed at `AR/protocol.rs:401` inside the deleted protocol; role-table section 8 says its production path should be re-read.
- `chio.receipt.v1` signed by the trust-service authority key for SCIM deprovision (`TC/config_and_public.rs:1530-1554`) needs a ruling (role-table section 8).
- The `sign_epoch` and `signed_snapshot` sites (`TC/finding_status_*`, `TC/cluster/snapshots.rs`) were not traced to a schema id.
