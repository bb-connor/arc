# skel-w6-cli: the `chio` binary, `chio-cli`

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Owner card: `w6-cli` in `crate-migration-order.md` (`:48`, one crate, 544 hits, size L; crate row `:245`, level 23, the last crate in the order). Paths are relative to `crates/products/chio-cli/` unless they start with `crates/`, `spec/` or `docs/`. Read with `git show` and `git grep` on `origin/main`, one folder at a time. Nothing was built or run. Two sub-readers did section 2: one for `src/cli/dispatch/` (2.1), one for the rest of `src/` (2.2).

## 1. Crates

| crate path | purpose | owning card |
|---|---|---|
| `crates/products/chio-cli` | "CLI binary for the Chio runtime kernel" (`Cargo.toml` description). | `w6-cli` (map). Rule 1 of the map: feature cards that touch an owned crate (for example w8k) layer on after the owner card merges. |

The shared build script `crates/products/proof_fixture_build.rs` (embeds `fixtures/proof-room`) is read by `chio-cli` and `chio-proof-room`. It has no crypto site.

### 1.1 Existing cards that already own parts of `chio-cli`

| card | what it owns in `chio-cli` | phase |
|---|---|---|
| a8a-6 | new `chio capability present / prove / subject-key` (`src/cli/dispatch/capability.rs`, `src/cli/types/capability.rs`, `src/cli/runtime/dpop_authority.rs`); not on main yet | A |
| w8k | new `chio key` group (`src/cli/dispatch/key.rs`, `src/cli/types/key.rs`); `mcp/wrap.rs` fresh kernel key; `mcp/provision.rs`; `session/tests.rs:284-340` | wave 6 |
| a7b | new `chio pki` (`src/cli/dispatch/pki.rs`); not on main yet | A |
| a7c | every TLS listener (`dispatch/api_mcp.rs`, `dispatch/trust.rs`, `runtime.rs`) | A |
| a8o, a8o-2 | certifier signer pin and read routes (`dispatch/certify_cert.rs`, parts of `dispatch/trust.rs`, `finding/operator.rs`, `types/receipt.rs`) | A |
| a8q | federation and passport verifier policy signer pins (`dispatch/did_passport.rs`, `dispatch/receipt_evidence.rs`, parts of `dispatch/trust.rs`, `finding/operator.rs`, `process_host/swarm.rs`) | A |
| a8m | proof bundle signers take a fixed schema id (`proof/collect.rs:1339-1358`, `proof/export.rs:502-536`) | A |
| a8u | anchor proof bundle pin (`dispatch/proof.rs`, `proof/env.rs`) | A |
| a8s | operator files off Sigstore (`dispatch/attest.rs`, `commands/bind.rs`, `doctor/cosign.rs`, `guard/publish.rs`, `chio/dispatch/runtime/signing.rs`) | A |
| a8c | `Keypair::generate()` as RNG (`finding/operator.rs`, `trust/shared.rs`) | A |
| a8d, a8p | Solana fixture lines (`proof/fixture.rs`); workflow kernel signature check (`proof/fixture_runtime_check.rs`) | A |
| a8r | runtime hook verifier keys (`chio/dispatch/runtime/signing.rs`, `process_host/swarm.rs`) | A |
| a8w, w4i | pheromone relay dashboard calls; iroh mount (`chio/dispatch/pheromone/relay.rs`, `iroh_mount.rs`) | A, wave 4 |
| a1a, a1b, a2 | `replay/validate.rs`, `replay/bless.rs`, `execute.rs`, `traffic.rs`, `guards/sign.rs` (floors, alt key types, routing through the signing trait) | A |
| a8a-2, a8b, a8h, a8h-2, a8i-1b, a8i-2, a8k, a8n, a8n-2, a8f, a7e, a7h, a7i | runtime serve paths, OAuth handles, sidecar auth, mTLS, handle store, HTTP clients, trust web listener (`runtime.rs`, `types/runtime.rs`, `dispatch/api_mcp.rs`, `dispatch/finding/*`, `conformance.rs`, `doctor/*`) | A |
| w2a, a8ab | `process_host/keyring.rs`; `trust/receipt/health.rs`, `process_host/state.rs` | wave 2, A |
| c7, c8, c11 | registries in `dispatch/proof`; new `dispatch/release.rs`; release verify | C |

Phase A cards change `chio-cli` on main before the cutover. Except where 2.1 or 2.2 says otherwise, none of them moves a signing site to ML-DSA-87 or a `RoleSigner`.

### 1.2 Top-level commands (`Commands`, `src/cli/types.rs:664`)

`Process`, `Run`, `Check`, `Init`, `Policy`, `Api`, `Mcp`, `Trust`, `Receipt`, `Evidence`, `Certify`, `Did`, `Passport`, `Proof`, `Commerce`, `Workflow`, `Reputation`, `Cert`, `Guard`, `Conformance`, `Federation`, `Attest`, `Runtime`, `Security`, `Pheromone`, `Finding`, `Replay`, `Settle`, `Lineage`, `Doctor`, `Arena`, `Bind`, `Start`, `AuthorityStore`, `AuthorityDeployment`, `ShadowMigrate`, `ProvisionReferenceRuntime`, `Preflight`, `Supervise` (variants at `types.rs:666-1060`). There is no `Key`, `Capability`, `Pki`, `Release` or `Web3` on main.

## 2. Crypto sites on origin/main

Counts: 2.1 has 15 modules and 146 site rows. 2.2 has 25 modules and 172 site rows. The total is 318 rows; some rows cover several lines. No match for `p256`, `p384`, `ecdsa`, `ring::`, `SigningKey` or `VerifyingKey` in `src/cli/dispatch/`. Every Chio key there is `chio_core::Keypair` or `chio_core::PublicKey` (Ed25519 on main). Other key types outside dispatch are named in 2.2 (for example the Ed25519-only check at `src/cli/mcp/cage_policy.rs:808`).

### 2.1 `src/cli/dispatch/`

Read on arc `origin/main` `2949907fc5` with `git grep` and `git show` in `crates/products/chio-cli/src/cli/dispatch/` only. Paths are relative to `crates/products/chio-cli/`. Pattern: `\.sign(\|sign_canonical\|sign_with\|sign_wrapped\|signed_by\|::sign\b\|verify_signature\|\.verify(\|verify_[a-z_]*signature\|verify_wrapped\|Keypair\|SigningKey\|VerifyingKey\|PublicKey::\|from_seed\|seed_file\|seed_hex\|load_[a-z_]*key\|generate()\|ed25519\|p256\|ecdsa\|ring::\|RoleSigner` (424 raw lines), then `verify_[a-z_]*(`, `sign_[a-z_]*(`, `signing_keys`, `trusted_*keys`, `*_key_file` per file. Noise dropped: `String::from_utf8`, `String::new`, atomic `load`/`store`, `assign`. No `p256`, `p384`, `ecdsa`, `ring::`, `SigningKey`, `VerifyingKey` or `RoleSigner` match in this folder. Every key type is `chio_core::Keypair` / `chio_core::PublicKey` (Ed25519 on main).

Files named in the brief that do not exist on main: `dispatch/pki.rs` (a7b creates it), `dispatch/capability.rs` (a8a-6 creates it), `dispatch/key.rs` (w8k creates it), `dispatch/release.rs` (c8 creates it). There is no `dispatch/web3.rs` (cutover-wave-items, CR-8, says the card adds `chio web3`).

Many dispatch arms only forward a seed path or key list to a command implemented outside `dispatch/` (`src/cli/chio/...`, `src/cli/trust/...`, `src/passport*`, `src/cert*`, `src/certify`, `src/admin.rs`, `evidence_export`). Those arms are listed as key-load forwards with the callee name; the signing itself is in the other partial.

#### dispatch/mod.rs: top-level `Commands` routing

Owning cards that cite it: a7b, a7c, a8a-6, a8h-2, w8k (each adds or changes a route).

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/mod.rs:195` | key-load (forward) | global `--authority-seed-file` (`cli.authority_seed_file`), passed to `Process`, `Run`, `Check`, `Api`, `Mcp`, `Trust`, `Cert`, `Reputation`, `Start` at `:213, 235, 260, 274, 284, 299, 327, 333, 425` | none here |
| `src/cli/dispatch/mod.rs:203, 292` | key-load (forward) | `cli.control_authority_trusted_public_keys: Vec<PublicKey>` to `dispatch_mcp` | none here |

#### dispatch/api_mcp.rs: `chio api protect`, `chio mcp serve`, `chio mcp serve-http`

Owning cards that cite it: a7c, a8b, a8h-2, a8i-2, a8k, a8n, a8n-2 (transport, OAuth handles, auth, handle store). None of them converts the seeds below.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/api_mcp.rs:10, 37` | key-load (forward) | `authority_seed_file` to `cmd_api_protect` | none here |
| `src/cli/dispatch/api_mcp.rs:54, 104` | key-load (forward) | `authority_seed_file` to `chio mcp serve` | none here |
| `src/cli/dispatch/api_mcp.rs:136-137, 180-181` | key-load (forward) | `auth_server_seed_file`, `identity_federation_seed_file` to `cmd_mcp_serve_http` | none here |
| `src/cli/dispatch/api_mcp.rs:201` | key-load (forward) | `authority_seed_file` to `cmd_mcp_serve_http` | none here |
| `src/cli/dispatch/api_mcp.rs:62, 210` | verify (trust input) | `control_authority_trusted_public_keys: Vec<chio_core::PublicKey>` | none here |

#### dispatch/attest.rs: `chio attest supply-chain verify`, `chio attest runtime-quote verify`, `chio attest buyer ...`

Owning card: a8s (cites the file); cutover-wave-items "Sigstore leaves Chio" (d) deletes `:83-123` and its clap types in wave 6.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/attest.rs:93-103` | verify | `chio_attest_verify::SigstoreVerifier::with_embedded_root`, `AttestVerifier::verify_bundle` (Sigstore bundle, certificate identity) | report `chio.attest.supply-chain.verify-report.v1` (`:110`, unsigned) |
| `src/cli/dispatch/attest.rs:133` | key-load | `chio_core::crypto::PublicKey::from_hex(kernel_public_key)` | none |
| `src/cli/dispatch/attest.rs:138-139` | hash-for-id | `chio_attest_verify::expect_report_data(&kernel_public_key, &receipt_root)` (TEE report data binds the kernel public key) | none |
| `src/cli/dispatch/attest.rs:166-170` | verify | `verify_runtime_quote_with_backend(.., &kernel_public_key, ..)` | none |
| `src/cli/dispatch/attest.rs:46-79` | verify (forward) | `cmd_chio_attest_buyer_verify`, `_verify_proof`, `_verify_packet` with `--trust-bundle`; implemented outside `dispatch/` | not visible here |

#### dispatch/certify_cert.rs: `chio certify check|verify|registry ...`, `chio cert generate|verify`

Owning cards: a8o (certifier signer pin), a8o-2 (read routes). Neither converts the signing seed.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/certify_cert.rs:21, 30` | key-load (forward) | `--signing-seed-file` to `certify::cmd_certify_check` | `chio.certify.check.v1` (a8o names it; signing is in `certify`) |
| `src/cli/dispatch/certify_cert.rs:33` | verify (forward) | `certify::cmd_certify_verify` | `chio.certify.check.v1` |
| `src/cli/dispatch/certify_cert.rs:178, 192, 206` | key-load (forward) | global `authority_seed_file` to `cert::cmd_cert_generate` and `cmd_cert_generate_with_profile` | not visible here |

#### dispatch/did_passport.rs: `chio did ...`, `chio passport ...`

Owning card: a8q (passport verifier policy signer pin). a8q does not convert the signing seeds.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/did_passport.rs:50, 60` | key-load (forward) | `--signing-seed-file` to `passport::cmd_passport_create` | not visible here |
| `src/cli/dispatch/did_passport.rs:110, 119` | key-load (forward) | `--signing-seed-file` to `passport::verifier::cmd_passport_policy_create` | `chio.passport-verifier-policy.v1` (a8q) |
| `src/cli/dispatch/did_passport.rs:201, 208` | key-load (forward) | `--holder-seed-file` to `cmd_passport_challenge_respond` | not visible here |
| `src/cli/dispatch/did_passport.rs:296, 301` | key-load (forward) | optional `--signing-seed-file` to `cmd_passport_issuance_metadata` | not visible here |
| `src/cli/dispatch/did_passport.rs:314, 323` | key-load (forward) | optional `--signing-seed-file` to `cmd_passport_issuance_offer_create` | not visible here |
| `src/cli/dispatch/did_passport.rs:348, 357` | key-load (forward) | optional `--signing-seed-file` to `cmd_passport_issuance_credential_redeem` | not visible here |
| `src/cli/dispatch/did_passport.rs:397, 408` | key-load (forward) | `--holder-seed-file` to `cmd_passport_oid4vp_respond` | not visible here |
| `src/cli/dispatch/did_passport.rs:75, 128, 223` | verify (forward) | `cmd_passport_verify`, `cmd_passport_policy_verify`, `cmd_passport_challenge_verify` | not visible here |

#### dispatch/receipt_evidence.rs: `chio receipt ...`, `chio evidence export|verify|import|federation-policy create`

Owning card: a8q (federation policy signer pin).

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/receipt_evidence.rs:128-131` | key-load (forward) | `--kernel-seed-file` to `cmd_receipt_checkpoint_create` | not visible here |
| `src/cli/dispatch/receipt_evidence.rs:149, 159` | verify (trust input) | `--trusted-kernel-pubkey` to `cmd_receipt_explain` | none here |
| `src/cli/dispatch/receipt_evidence.rs:193-194` | key-load | `chio_control_plane::load_existing_authority_keypair(&kernel_seed_file)`, passed to `evidence_export::cmd_evidence_export` as the signing key | not visible here |
| `src/cli/dispatch/receipt_evidence.rs:213-216, 224-233` | verify (forward) | `chio_bundle_verify::read_trust_file`, then `cmd_evidence_verify`, `cmd_evidence_import` | not visible here |
| `src/cli/dispatch/receipt_evidence.rs:244, 259` | key-load (forward) | `--signing-seed-file` to `evidence_export::cmd_evidence_federation_policy_create` | `chio.federation-policy.v1` (a8q) |

#### dispatch/trust.rs: `chio trust ...`

Owning cards: a8o, a8q (signer pins on `trust serve`), a7c, a7i (listener). None converts the seeds below. The trace-verify arm belongs to a deleted id (9.34).

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/trust.rs:91` | key-load (forward) | `--fiscal-admission-signing-seed` to `trust serve` | not visible here |
| `src/cli/dispatch/trust.rs:96` | key-load (forward) | global `authority_seed_file` to `trust serve` | not visible here |
| `src/cli/dispatch/trust.rs:68, 107` | verify (trust input) | `capital_authority_keys` to `trust serve` | none here |
| `src/cli/dispatch/trust.rs:320, 335` | key-load (forward) | `authority_seed_file` to `trust appraisal export`, `export-result` | `chio.runtime-attestation.appraisal-report.v1` signed in the trust service (role table: Capability) |
| `src/cli/dispatch/trust.rs:377, 412, 448, 487, 524, 560, 598, 661, 699, 792, 865, 901, 1196, 1231, 1266, 1300` | key-load (forward) | `authority_seed_path` in `SignedQueryBackend` for behavioral-feed, exposure-ledger, credit-scorecard, capital-book export, capital-allocation issue, credit-facility evaluate and issue, credit-bond evaluate and issue, credit loss-lifecycle issue, credit-backtest export, provider-risk-package export, underwriting input export, underwriting decision evaluate, simulate and issue | per command, not visible here |
| `src/cli/dispatch/trust.rs:501, 916, 962, 973, 984, 995, 1006, 1017, 1028, 1039, 1050, 1063, 1076, 1087, 1101, 1113` | key-load (forward) | `authority_seed_file` to capital-instruction issue, liability-provider issue, and the 14 liability-market `*-issue` commands | per command, not visible here |
| `src/cli/dispatch/trust.rs:496-515, 778-796, 1096-1106` | verify (trust input) | `capital_authority_keys` to capital-instruction, capital-allocation, loss-lifecycle and claim-settlement commands | none here |
| `src/cli/dispatch/trust.rs:1373-1383` | verify (forward) | `trust trace-verify --trusted-keys` to `cmd_trust_trace_verify` | `chio.trace-observation.v1` (deleted, 9.34) |
| `src/cli/dispatch/trust.rs:1418, 1428` | key-load (forward) | `--signing-seed-file` to `admin::cmd_trust_federated_delegation_policy_create` | not visible here |

#### dispatch/trust_emergency.rs: `chio trust emergency`

No signature site. `:77` reads a bearer token with `chio_control_plane::read_private_signing_custody`; it is a token file, not a key.

#### dispatch/reputation_guard.rs: `chio reputation local|compare`, `chio guard sign|verify`

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/reputation_guard.rs:11, 31, 52` | key-load (forward) | `authority_seed_file` to reputation local and compare | not visible here |
| `src/cli/dispatch/reputation_guard.rs:132` | sign (forward) | `guards::sign::cmd_guard_sign(&wasm, &key, ..)` (a2 cites `src/guards/sign.rs`) | not visible here |
| `src/cli/dispatch/reputation_guard.rs:133` | verify (forward) | `guards::sign::cmd_guard_verify(&wasm)` | not visible here |

#### dispatch/runtime.rs: `chio runtime sign-trust-input`, `runtime policy sign`, `runtime peer-weights sign`, `runtime pheromone sign-query-report`

Owning card: a8s cites the file. The signing is in `src/cli/chio/dispatch/runtime/signing.rs` (other partial).

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/runtime.rs:7-9` | sign (forward) | `cmd_chio_runtime_sign_trust_input(&body, &signing_seed_file, &out)` | `chio.runtime.verifier-trust-bundle.v1` (a8r table) |
| `src/cli/dispatch/runtime.rs:13-15` | sign (forward) | `cmd_chio_runtime_sign_policy` | `chio.runtime.pheromone-policy.v1` |
| `src/cli/dispatch/runtime.rs:23-25` | sign (forward) | `cmd_chio_runtime_sign_peer_weights` | `chio.runtime.peer-weights.v1` |
| `src/cli/dispatch/runtime.rs:30-32` | sign (forward) | `cmd_chio_runtime_sign_pheromone_query_report` | `chio.pheromone.query-report.v1` |

#### dispatch/pheromone.rs: `chio pheromone receive|query|relay ...`

Owning card: a8w cites `src/cli/chio/dispatch/pheromone/`; w4i cites `iroh_mount.rs`. The pheromone transit ids are deleted (9.34), with `chio pheromone receive` and the relay setup.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/pheromone.rs:7` | verify (forward) | `ChioPheromoneCommands::Receive` | `chio.pheromone-transit-policy.v1` (deleted) |
| `src/cli/dispatch/pheromone.rs:73, 93, 135, 154` | key-load (forward) | `--iroh-transport-key` to relay serve and relay tick | iroh ids (deleted) |
| `src/cli/dispatch/pheromone.rs:129, 148` | key-load (forward) | `--signing-key` to `cmd_chio_pheromone_relay_tick` | `chio.pheromone.relay-http-request.v1` (deleted; not confirmed here) |
| `src/cli/dispatch/pheromone.rs:362, 377` | sign (forward) | `--signing-key` to `cmd_chio_pheromone_relay_alert_assurance_export` | `chio.pheromone.relay-alert-assurance-export-manifest.v1` (deleted) |
| `src/cli/dispatch/pheromone.rs:382-387` | verify (forward) | `cmd_chio_pheromone_relay_alert_assurance_verify` | same |
| `src/cli/dispatch/pheromone.rs:494-509` | sign (forward) | `--signing-key`, `packager_key_id` to archive package create | `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` (deleted) |
| `src/cli/dispatch/pheromone.rs:516-524` | verify (forward) | `cmd_chio_pheromone_relay_alert_assurance_archive_package_verify` | same |

#### dispatch/federation.rs and dispatch/federation/replication.rs: `chio federation authority ...`, `chio federation treaty ...`

No card in `cards/` cites these files.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/federation.rs:44-55` | sign (forward) | `--signing-keys` to `cmd_chio_federation_authority_issue`, `cmd_chio_federation_authority_checkpoint` (implemented outside `dispatch/`) | not visible here |
| `src/cli/dispatch/federation.rs:57-71, 78-115` | verify (forward) | trust-bundle assemble (`peer_pins`), treaty intersect, admit, verify-packet | not visible here |
| `src/cli/dispatch/federation/replication.rs:13-22` | key-load | `chio_core::PublicKey::from_hex(recovery_public_key)`; refuses unless `SigningAlgorithm::Ed25519` and not `is_weak_ed25519()` ("recovery root must be strong Ed25519") | none |
| `src/cli/dispatch/federation/replication.rs:30, 34` | sign (store) | `SqliteCapabilityAuthority::initialize_replication_with_recovery`; prints `anchor.commitment()` | `AuthorityReplicationAnchor` (id not visible here) |
| `src/cli/dispatch/federation/replication.rs:66-71` | key-gen (store) | `authority.rotate()` / `rotate_with_verification_deadline` (issuer rotation inside `chio-store-sqlite`) | none |
| `src/cli/dispatch/federation/replication.rs:77, 83` | key-load | `chio_core::PublicKey::from_hex(issuer)` for retire and revoke | none |
| `src/cli/dispatch/federation/replication.rs:92-93` | key-load | `chio_control_plane::load_existing_authority_keypair(recovery_key)`, then `recover_authority(&recovery)` | none here |
| `src/cli/dispatch/federation/replication.rs:108-117` | verify, hash-for-id | `UntrustedJsonText::decode_signed()`, `anchor.commitment()` compared to an operator digest, `pin_replication_anchor` | `AuthorityReplicationAnchor` |
| `src/cli/dispatch/federation/replication.rs:126-182` | tests | `load_or_create_authority_keypair` (`:130, 143`), `seed_hex` (`:175-176`) | none |

#### dispatch/finding.rs and dispatch/finding/: `chio finding ...`

Owning cards: a8c (`finding/operator.rs:903, 1255-1257`, entropy), a7h (ureq in `challenge.rs`, `operator.rs`, `verified_fix.rs`), a7i (`operator.rs` `web_listen`), a8k (`hosted.rs`), a8o and a8q (`TrustServiceConfig` literals in `operator.rs`). None converts the signers below.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/finding.rs:1020-1022` | verify | `epoch.signer_key != epoch.body.operator_key`, `epoch.verify_signature(&epoch.body.operator_key)` (key carried in the body) | `chio.finding.status-epoch.v1` |
| `src/cli/dispatch/finding.rs:1033` | verify | `chio_finding::verify_status_proof_input` | `chio.finding.status-proof-input.v1` |
| `src/cli/dispatch/finding.rs:217, 224` | key-load (forward) | `--challenger-key` to `challenge.rs` | |
| `src/cli/dispatch/finding/challenge.rs:376, 458-459` | key-load | `load_challenger_keypair` = `chio_control_plane::load_existing_authority_keypair(path)` | |
| `src/cli/dispatch/finding/challenge.rs:380` | verify (key match) | `keypair.public_key() != submission.challenger` refuses | |
| `src/cli/dispatch/finding/challenge.rs:388` | sign | `SignedExportEnvelope::sign(challenge, &keypair)` | `chio.finding.challenge.v1` |
| `src/cli/dispatch/finding/verify.rs:200` | verify | `chio_finding::verify_finding_evidence(&accepted.raw, &trust, &bundle)` with trust roots from `load_trust_roots` (`:462`), incl. `admitted_kernel_keys` (`:140, 330`) | several `chio.finding.*` |
| `src/cli/dispatch/finding/verify.rs:312` | verify | `chio_finding::verify_finding` | `chio.finding.v1` |
| `src/cli/dispatch/finding/verify.rs:571, 610` | verify | `chio_finding::verify_status_proof_input(&proof, authorization, freshness)` | `chio.finding.status-proof-input.v1`, `chio.finding.status-epoch.v1` |
| `src/cli/dispatch/finding/verify.rs:600` | verify | `chio_finding_verifier::verify_status_operator_standing` | not visible here |
| `src/cli/dispatch/finding/verify.rs:875-945` | tests | `Keypair::from_seed(&[42_u8; 32])`, `[43_u8; 32]`, `SignedExportEnvelope::sign` | |
| `src/cli/dispatch/finding/verified_fix.rs:200` | sign (via control plane) | `FindingVerifiedFixDraft::author(&profile, ..)` signs with venue profile keys (role table D5 cites this line) | `chio.registry.listing.v1`, `chio.registry.market-fee-schedule.v1` |
| `src/cli/dispatch/finding/verified_fix.rs:219, 359` | verify | `draft.verify_static(&profile)` | `chio.finding.verified-fix-submission.v1` (not confirmed) |
| `src/cli/dispatch/finding/verified_fix.rs:390-396` | key-load | `profile.authority_status_key()` to `FindingOperatorAuthorityStatusResolver::new` | |
| `src/cli/dispatch/finding/verified_fix.rs:639` | verify | `proof.verify(&market, verification_time)` | finding proof bundle |
| `src/cli/dispatch/finding/verified_fix.rs:1125-1128` | sign | `profile.authority_status_key()`, `SignedExportEnvelope::sign(FindingAuthorityStatus { .. })` | `chio.finding.authority-status.v1` |
| `src/cli/dispatch/finding/operator.rs:110-123` | key-load | `Keypair::from_seed_hex(&seller.signing_seed)` for every seller in the operator profile | |
| `src/cli/dispatch/finding/operator.rs:420` | verify (key match) | `bundle.finding.issuer != seller_key.public_key()` refuses | |
| `src/cli/dispatch/finding/operator.rs:702-767` | key-gen | `GeneratedRoles::generate()`: 18 `Keypair::generate()` (venue, listing, governance_root, authority_status, verifier_report, collateral, purchase, failed_delivery, challenge_evaluator, venue_finalization, market_penalty, settlement_observer, anchor_publisher, audit_authority, audit_randomness_witness, status_feed_operator, fee_schedule_operator, kernel), stored as `seed_hex` in the profile secrets | |
| `src/cli/dispatch/finding/operator.rs:815-830, 885` | key-load (pins) | `FindingAuthorityPin { key_hex: keypair.public_key().to_hex() }`, `fee_schedule_operator_keys` | |
| `src/cli/dispatch/finding/operator.rs:887, 907, 913` | key-gen | buyer `Keypair::generate()`; buyer `signing_seed` and seller `signing_seed` (= `roles.listing.seed_hex()`) written to the profile | |
| `src/cli/dispatch/finding/operator.rs:903` | key-gen (misuse, a8c) | `payload_key_hex: Keypair::generate().seed_hex()` used as a symmetric key | |
| `src/cli/dispatch/finding/operator.rs:1040-1043` | key-load | `profile.authority_status_key()` to the status resolver | |
| `src/cli/dispatch/finding/operator.rs:1255-1257` | key-gen (misuse, a8c) | `random_token` = `Keypair::generate().seed_hex()` | |
| `src/cli/dispatch/finding/hosted.rs:100` | (not a signature) | `load_api_key_pepper()` | |

Test-only matches in `finding/`: `unit_tests.rs` 31 lines, `unit_tests/status_floor.rs` 4, `status_floor_time_tests.rs` 3, `verified_fix_tests.rs` 1; not itemized.

#### dispatch/proof.rs and dispatch/proof/: `chio proof assemble|collect|verify|explain|fixture|serve|export|doctor`

Owning cards: a8m (`collect.rs` `sign_collected_json_artifact` `:1339-1358`, `export.rs` `sign_export_json_artifact` `:516-536` and callers), a8u (`proof.rs`, `env.rs`; anchor bundle pin), a8d (`fixture.rs`, Solana), a8p (`fixture_runtime_check.rs`), c7 (cites the `proof` folder). None converts the keys.

**Signers (production commands).**

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/proof/collect.rs:15, 1289-1311` | key-load | `CHIO_PROOF_COLLECT_BUNDLE_SIGNER_SEED_HEX`, `chio_core::Keypair::from_seed_hex` (`:1298`) | |
| `src/cli/dispatch/proof/collect.rs:338, 395, 1313-1337` | sign | `write_collected_trust_roots`; root `key_id` = public key hex, `key_digest` = `sha256_hex(public_key)` (`:1326-1327`, hash-for-id) | `chio.proof.first-run.trust-roots.v1` |
| `src/cli/dispatch/proof/collect.rs:1339-1358` | sign | `keypair.sign_wrapped(&schema_id, ..)` with the schema read from the document (a8m) | document's `schema` |
| `src/cli/dispatch/proof/collect.rs:436, 1252-1287` | sign | `keypair.sign_exempt(ExemptFormat::DssePae, ..)` over the bundle manifest; `keyid` = public key hex | `chio.proof-room.bundle.v1` (DSSE payload type `application/vnd.chio.proof-room.bundle.v1+json`) |
| `src/cli/dispatch/proof/assemble.rs:120, 125, 137` | sign | `proof_collect_bundle_signer_from_env()`; `issuer` = `did:chio:<public key hex>`; `chio_control_plane::transaction_passport::sign_transaction_passport` | `chio.transaction-passport.v1` |
| `src/cli/dispatch/proof/export.rs:7, 434-450` | key-load | `CHIO_PROOF_EXPORT_BUNDLE_SIGNER_SEED_HEX`, `Keypair::from_seed_hex` (`:443`) | |
| `src/cli/dispatch/proof/export.rs:344, 353, 469-500` | sign | `update_export_trust_roots`, `sign_export_json_artifact` (`:497`); `key_digest` = `sha256_hex(public_key)` (hash-for-id) | `chio.proof.first-run.trust-roots.v1` |
| `src/cli/dispatch/proof/export.rs:355, 502-514` | sign | `update_export_signed_json_artifact(.., PROOF_ROOM_GUARD_REPORT_PATH, ..)` | `chio.proof.first-run.guard-report.v1` (deleted) |
| `src/cli/dispatch/proof/export.rs:516-536` | sign | `keypair.sign_wrapped(&schema_id, ..)` with the schema read from the document (a8m) | document's `schema` |
| `src/cli/dispatch/proof/export.rs:586-610` | sign | `sign_transaction_passport` (`:602`); `issuer` = `did:chio:<public key hex>` | `chio.transaction-passport.v1` |
| `src/cli/dispatch/proof/export.rs:701-729` | sign, key-gen | `signer.unwrap_or_else(chio_core::Keypair::generate)` (`:711`), then `sign_exempt(ExemptFormat::DssePae, ..)` (`:729`) | `chio.proof-room.bundle.v1` |

**Verifiers and trusted-key loads.**

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/proof.rs:858-866` | verify | `transaction_trusted_root_keys_from_env`, `transaction_trusted_checkpoint_keys_from_env`, `verify_transaction_passport_signature` (`:860`) | `chio.transaction-passport.v1` |
| `src/cli/dispatch/proof.rs:905, 1060, 2809-2819` | verify | `verify_runtime_security_family_report` to `chio_control_plane::transaction_passport::verify_runtime_security_claims_with_trust` (`:2819`) | runtime-security ids (deleted) |
| `src/cli/dispatch/proof.rs:947-956` | verify | `trust_market_trusted_authority_keys_from_env`, `verify_trust_market_context` | `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` (deleted) |
| `src/cli/dispatch/proof.rs:985` | verify | `risk::verify_standalone_risk_claim` | `chio.risk.comptroller-report.v1` |
| `src/cli/dispatch/proof.rs:1001-1030, 1168` | verify | `agent_web_verifier_trust_from_env`, `verify_agent_web_interop_with_trust` (`:1018`) | `chio.agent-web-proof-envelope.v1` (deleted) |
| `src/cli/dispatch/proof.rs:1042-1053` | verify | `verify_enterprise_export` with `trusted_receipt_kernel_keys`, `trusted_approval_signer_keys`, `trusted_risk_comptroller_signer_keys` from env | `chio.enterprise.approval-case.v1` and other enterprise ids (deleted) |
| `src/cli/dispatch/proof.rs:1082-1096` | verify | `cognition_market_proof_trust_from_env`, `verify_cognition_market_passport_artifacts_with_external_claims` | `chio.finding.*` |
| `src/cli/dispatch/proof.rs:1104-1141` | verify | `TransactionTrustAnchors { passport_root_signers, checkpoint_signers }`, `verify_passport_root_and_claim_set_artifacts_with_transparency_anchors`, `verify_standalone_minimal_passport_artifacts_with_transparency_anchors` | `chio.transaction-passport.v1`, trust-roots node |
| `src/cli/dispatch/proof.rs:1221-1228` | verify | commerce trusted keys from env, `chio_commerce_order::verify_commerce_order` | commerce ids |
| `src/cli/dispatch/proof.rs:1239-1241` | verify | `disclosure_lineage_verifier_trust_from_env`, `verify_disclosure_lineage_bundle_with_trust` | `chio.lineage.signed-subgraph.v1`, `chio.disclosure.crypto-context-report.v1` (deleted) |
| `src/cli/dispatch/proof.rs:1248-1250` | verify | `swarm_trusted_witness_keys_for_bundle`, `chio_swarm_authority::verify_swarm_authority_bundle` | Swarm ids |
| `src/cli/dispatch/proof.rs:1257-1267` | verify | `public_settlement_verifier_trust_from_env`, `chio_web3::settlement_proof::verify_public_settlement_proof` | `chio.web3-settlement-proof-bundle.v1`, `chio.oracle-conversion-evidence.v1` (deleted) |
| `src/cli/dispatch/proof.rs:2489-2523` | verify | `chio_selective_disclosure::verify_bbs_projection_manifest`, `verify_transparency_inclusion_proof`, `verify_selective_disclosure_with_context` | `chio.bbs-projection.manifest.v1`, `chio.transparency.inclusion-proof.v1` (deleted) |
| `src/cli/dispatch/proof/env.rs:664-687` | key-load | `parse_public_keys`: `chio_core_types::PublicKey::from_hex` (`:682`) for every `CHIO_*_KEYS` variable (`:15-84`) | |
| `src/cli/dispatch/proof/env.rs:316` | verify | `chio_finding::verify_signed_profile(.., &profile_governance_authority_policy.key)` | `chio.finding.challenge-verifier-profile.v1` |
| `src/cli/dispatch/proof/env.rs:461` | verify | `chio_finding::verify_signed_authority_status(.., &status_authority.key)` | `chio.finding.authority-status.v1` |
| `src/cli/dispatch/proof/env.rs:530-538` | verify | `chio_finding::verify_pinned_envelope(.., governance_authority, "status_operator_authorization")` | `chio.finding-status-operator-authorization.v1` (deleted) |
| `src/cli/dispatch/proof/env.rs:1064-1087` | key-load | `PublicSettlementVerifierTrust`: bundle signer, capital signer, anchor kernel, beneficiary identity, oracle keys (`required_public_keys_from_env`) | |
| `src/cli/dispatch/proof/env.rs:1204-1222` | key-load | `runtime_trust_from_env`: `CHIO_RUNTIME_TRUSTED_ROOT_KEYS` | |
| `src/cli/dispatch/proof/env.rs:1251, 1261` | tests | `Keypair::from_seed(&[113_u8; 32])`, `[114_u8; 32]` | |
| `src/cli/dispatch/proof/risk.rs:50-55, 379-381` | verify | `chio_control_plane::risk_comptroller::validate_risk_report_signature(.., trusted_authority_keys)` | `chio.risk.comptroller-report.v1` |
| `src/cli/dispatch/proof/room.rs:5-6`, `proof/doctor.rs:1503`, `proof/fixture_runtime_check.rs:71` | verify | `chio_proof_room::verify_proof_room_bundle` | `chio.proof-room.bundle.v1` (deleted) |
| `src/cli/dispatch/proof/doctor.rs:1546-1597` | verify (schema only) | `verify_docker_quickstart_evidence` | `chio.proof.docker-quickstart-evidence.v1` (deleted, unsigned) |
| `src/cli/dispatch/proof/fixture_runtime_check.rs:50` | verify | `chio_attest_buyer::verify_proof_package_json` (a8p) | not visible here |
| `src/cli/dispatch/proof/fixture_committed_disclosure.rs:51` | verify | `chio_selective_disclosure::verify_selective_disclosure_proof` | not visible here |
| `src/cli/dispatch/proof/assemble.rs:324-336` | schema map | `evidence_role_for_schema` maps ids to roles; no signature | `chio.capability.proof.v1`, `chio.proof.first-run.capability-proof.v1`, `chio.guard.decision.v1`, `chio.proof.first-run.guard-report.v1`, `chio.policy.bundle.v1`, `chio.proof-room.receipt-evidence.v1`, `chio.runtime.terminal-receipt.v1`, `chio.request.digest.v1`, `chio.response.digest.v1`, `chio.trust.root.v1` (all deleted) |

**Fixture generators** (`chio proof fixture ...`, dispatched at `src/cli/dispatch/proof.rs:296`; compiled into the shipped binary, not behind a feature: `chio-cli/Cargo.toml` `[features]` names no fixture feature). Every key is a fixed seed.

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/cli/dispatch/proof/fixture.rs:1239-1241, 3535-3537` | sign | `chio_selective_disclosure::sign_crypto_context_report`, `Keypair::from_seed(&DISCLOSURE_LINEAGE_SIGNATURE_SEED)` | `chio.disclosure.crypto-context-report.v1` |
| `src/cli/dispatch/proof/fixture.rs:5410-5412` | sign | `sign_lineage_subgraph`, same seed | `chio.lineage.signed-subgraph.v1` |
| `src/cli/dispatch/proof/fixture.rs:3402` | sign | `chio_selective_disclosure::sign_projection(.., &bbs_keypair)` | `chio.bbs-projection.manifest.v1` |
| `src/cli/dispatch/proof/fixture.rs:2016-2017, 3265, 4425` | sign | `Keypair::from_seed(&[7u8; 32])`, `ChioReceipt::sign` (`:2017`), `sign_transaction_passport` (`:4440`) | `chio.receipt.v1`, `chio.transaction-passport.v1` |
| `src/cli/dispatch/proof/fixture.rs:2734-2746` | sign | `PUBLIC_SETTLEMENT_BUNDLE_SIGNATURE_SEED`, `fixture_wrapped_signature` | `chio.web3-settlement-proof-bundle.v1` |
| `src/cli/dispatch/proof/fixture.rs:2785-2822` | build (a8d, Solana lane) | anchor proof bundle node, `solana_anchor` member | `chio.anchor-proof-bundle.v1` |
| `src/cli/dispatch/proof/fixture.rs:2886-2887` | sign | `PUBLIC_SETTLEMENT_ANCHOR_SIGNATURE_SEED`, `ChioReceipt::sign` | `chio.receipt.v1` |
| `src/cli/dispatch/proof/fixture.rs:2994-2996` | sign | `chio_web3::anchors::sign_oracle_conversion_evidence`, `PUBLIC_SETTLEMENT_ORACLE_SIGNATURE_SEED` | `chio.oracle-conversion-evidence.v1` |
| `src/cli/dispatch/proof/fixture.rs:3287` | sign | `COMMERCE_PROVIDER_TRUST_SIGNATURE_SEED` (provider passport, reputation snapshot, federation trust bundle, `:3129-3131`) | per file |
| `src/cli/dispatch/proof/fixture.rs:5165-5167` | sign | `Keypair::from_seed(&[62u8; 32])` | `chio.enterprise.approval-case.v1` |
| `src/cli/dispatch/proof/fixture.rs:5192` | sign | `ENTERPRISE_RISK_COMPTROLLER_SIGNATURE_SEED` | `chio.risk.comptroller-report.v1` |
| `src/cli/dispatch/proof/fixture.rs:5208-5238` | sign | `TRUST_MARKET_AUTHORITY_SIGNATURE_SEED`, `sign_wrapped(schema_id, ..)` with the document's schema | `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` |
| `src/cli/dispatch/proof/fixture.rs:1753-1780` | verify | `Keypair::from_seed(&[7u8; 32]).public_key()` as trusted keys, `verify_commerce_order` | commerce ids |
| `src/cli/dispatch/proof/fixture_agent_web.rs:49, 151` | sign | `AGENT_WEB_RECEIPT_KERNEL_SIGNATURE_SEED`, `ChioReceipt::sign` | `chio.receipt.v1` |
| `src/cli/dispatch/proof/fixture_agent_web.rs:291, 347, 410` | sign | `AGENT_WEB_SIDECAR_SIGNATURE_SEED`, `sign_wrapped("chio.agent-web-proof-envelope.v1", ..)` | `chio.agent-web-proof-envelope.v1` |
| `src/cli/dispatch/proof/fixture_finding.rs:149, 194, 188-240` | sign | `Keypair::from_seed(&[seed; 32])`, `VERIFIED_FIX_ISSUER_SEED`, `sign_finding`, `SignedExportEnvelope::sign` for profile, terms, authorization, backing, report, admission | `chio.finding.v1`, `chio.finding.challenge-verifier-profile.v1`, `chio.finding.market-terms.v1`, `chio.finding.seller-authorization.v1`, `chio.finding.bond-backing.v1`, `chio.finding.verifier-report.v1`, `chio.finding.admission.v1` (by body type; not each confirmed) |
| `src/cli/dispatch/proof/fixture_finding_cognition.rs:71, 155, 275, 321, 428, 462` | sign | `sign_transaction_passport`, `SignedExportEnvelope::sign` for profile, status epoch, verifier report, purchase | `chio.transaction-passport.v1`, `chio.finding.*` |
| `src/cli/dispatch/proof/fixture_receipt_evidence.rs:18, 59, 75-78` | sign | `Keypair::from_seed(&[53u8; 32])`, `[29u8; 32]`, `fixture_wrapped_signature(.., RECEIPT_EVIDENCE_SCHEMA, ..)` | `chio.proof-room.receipt-evidence.v1` |
| `src/cli/dispatch/proof/fixture_resign.rs:42` | key-load | `Keypair::from_seed(&[byte; 32])` signer set | |
| `src/cli/dispatch/proof/fixture_resign.rs:169` | verify | `chio_core_types::crypto::verify_wrapped` (finds which fixture key signed) | any |
| `src/cli/dispatch/proof/fixture_resign.rs:185, 198` | sign | `DISCLOSURE_LINEAGE_SIGNATURE_SEED`, `sign_disclosure_crypto_report_json` | `chio.disclosure.crypto-context-report.v1` |
| `src/cli/dispatch/proof/fixture_resign.rs:273, 473` | sign | `chio_transaction_passport::sign_runtime_security_artifact` | runtime-security signature ids, `chio.trust.root.v1`, `chio.swarm.route-plan-receipt-signature.v1` |
| `src/cli/dispatch/proof/fixture_resign.rs:355` | sign | `.sign_wrapped(schema, ..)` | document's schema |
| `src/cli/dispatch/proof/fixture_resign.rs:392-446` | sign | `swarm::sign_swarm_task_graph`, `_route_plan_receipt`, `_join_receipt`, `_continuation_token`, `_revocation_epoch`, `_terminal_graph_receipt`, `_delegation_witness_hop` | Swarm ids |

Test-only matches in `proof/`: `unit_tests.rs` 17 lines, `collect/receipt_schema_tests.rs` 3, `env_input_classes_tests.rs` 2; not itemized.

#### dispatch modules with no crypto site

`lineage.rs`, `market.rs`, `output.rs`, `policy_analysis.rs`, `settle_arena.rs`, `workflow.rs`, `proof/archive.rs`, `proof/artifacts.rs`, `proof/escrow_ledger.rs`, `proof/explain.rs` (calls `verify_transaction_passport_file` only), `proof/serve.rs` (calls `verify_static_proof_bundle` only), `proof/transaction_error.rs`, `proof/fixture_catalog_paths.rs`, `proof/fixture_cleanup.rs`, `proof/fixture_paths.rs`, `proof/fixture_public_settlement_runtime.rs`, `proof/fixture_regenerate.rs`, `finding/status_floor.rs`, `finding/verified_fix_admission_lock.rs`, `finding/verified_fix_npm_runtime.rs`, `finding/verified_fix_repository_sandbox.rs`, `finding/verified_fix_rust_runtime.rs`, `finding/verified_fix_sandbox.rs`: none found with the patterns above.

### 2.2 The rest of `src/`

- Sites are production code unless marked "(test)". Test-only modules (`tests.rs`, `*_tests.rs`, `tests/` folders and `#[cfg(test)]` blocks) are counted per module, not itemized, except where a test builds a key that production code also builds.
- Most `chio-cli` signers call a helper in another crate (`chio_control_plane`, `chio_secret_broker`, `chio_swarm_authority`, `chio_pheromone_relay`, `chio_manifest`, `chio_store_sqlite`). The table names the helper; its sign or verify primitive is in that crate's skeleton.
- `load_existing_authority_keypair`, `load_or_create_authority_keypair`, `rotate_authority_keypair` and `authority_public_key_from_seed_file` are re-exported from `chio_control_plane` (`src/main.rs:47-53`). `load_trusted_kernel_pubkey` and `load_tenant_pubkey` are in `src/cli/replay/validate.rs:173, 207` and re-exported at `src/main.rs:248`.
- Search pattern used, per folder: `'\.sign(\|sign_canonical\|sign_with\|sign_wrapped\|signed_by\|::sign\b\|verify_signature\|\.verify(\|verify_[a-z_]*signature\|verify_wrapped\|Keypair\|SigningKey\|VerifyingKey\|PublicKey::\|from_seed\|seed_file\|seed_hex\|load_[a-z_]*key\|generate()\|ed25519\|p256\|ecdsa\|ring::\|RoleSigner'`, then a second pass with `'::sign(\|sign_[a-z_]*(\|verify_[a-z_]*(\|keypair\|SignedExportEnvelope'`. Hits on `String::` (matched by `ring::`) and atomics `Ordering` were dropped as noise.

#### Runtime signing commands (src/cli/chio/dispatch/runtime/signing.rs)

Command functions `cmd_chio_runtime_sign_trust_input`, `cmd_chio_runtime_sign_policy`, `cmd_chio_runtime_sign_peer_weights`, `cmd_chio_runtime_sign_pheromone_query_report`; clap fields `signing_seed_file` at `src/cli/chio/types/runtime.rs:14, 391, 420, 438`. Cards: a8s adds `bedrock-iam-principals sign` beside these and is the form cutover-wave-items (a) copies for `chio runtime model-card sign`; a8r reads this file (verifier-key requirement on the hook, not the signer); w1b section 11 places the four ids under `OperatorConfig`. No card moves these four signers to a `RoleSigner`.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/chio/dispatch/runtime/signing.rs:14 | key-load | `load_existing_authority_keypair` (seed file) | |
| src/cli/chio/dispatch/runtime/signing.rs:15 | sign | `SignedExportEnvelope::sign(body, &keypair)` | `chio.runtime.verifier-trust-bundle.v1` (per a8r table; not visible here) |
| src/cli/chio/dispatch/runtime/signing.rs:30-31 | key-load, sign | same | `chio.runtime.pheromone-policy.v1` (per a8r) |
| src/cli/chio/dispatch/runtime/signing.rs:48-49 | key-load, sign | same | `chio.runtime.peer-weights.v1` (per a8r) |
| src/cli/chio/dispatch/runtime/signing.rs:72-73 | key-load, sign | same | `chio.pheromone.query-report.v1` (per a8r) |
| src/cli/chio/dispatch/runtime/signing.rs:83 | hash-for-id | `cmd_chio_runtime_peer_weights_hash` | `chio.runtime.peer-weights.v1` body hash |

#### Pheromone relay, directory and assurance (src/cli/chio/dispatch/pheromone/*, except iroh_mount)

Implements `chio pheromone` relay, receive, directory and assurance commands. Cards: a8w owns `relay.rs` (dashboard dead calls only); spec 9.34 deletes the pheromone transit ids, `chio pheromone receive` and the relay setup (Q-A). No card is written for the deletion of this folder.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/chio/dispatch/pheromone/io.rs:44-61 | key-load | `load_relay_signing_key`: `Keypair::from_seed_hex` from a `{kernelId, seedHex}` JSON file (`RelaySigningKeyDocument`, `relay.rs:90-92`) | |
| src/cli/chio/dispatch/pheromone/relay.rs:515, 572-620 | key-load, sign | relay key passed into `chio_pheromone_relay` HTTP delivery tick (`deliver_http_tick`, `:606`) | relay request signing is in `chio-pheromone-relay`; spec 9.34 lists `chio.pheromone.relay-http-request.v1` |
| src/cli/chio/dispatch/pheromone/relay.rs:931 | verify | `chio_federation::pheromone_gossip::verify_pheromone_gossip_batch` | not visible |
| src/cli/chio/dispatch/pheromone/assurance/package.rs:134-135 | key-load, sign | `load_relay_signing_key`; `chio_pheromone_relay::sign_relay_alert_assurance_export_bundle` | not visible; spec 9.34 lists `chio.pheromone.relay-alert-assurance-export-manifest.v1` |
| src/cli/chio/dispatch/pheromone/assurance/package.rs:178 | verify | `verify_relay_alert_assurance_export_bundle` | same |
| src/cli/chio/dispatch/pheromone/assurance/archive.rs:136-137 | key-load, sign | `sign_relay_alert_assurance_archive_package` | not visible; spec 9.34 lists `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` |
| src/cli/chio/dispatch/pheromone/assurance/archive.rs:165, 502 | verify | `verify_relay_alert_assurance_archive_package` | same |
| src/cli/chio/dispatch/pheromone/assurance/reports.rs:42 | verify | same | same |
| src/cli/chio/dispatch/pheromone/directory.rs:193 | verify | `bundle.verify(&trust)` (peer directory bundle) | spec 9.34 lists `chio.pheromone.peer-directory-bundle.v1` |
| src/cli/chio/dispatch/pheromone/runtime.rs:25-29 | verify | `chio_pheromone_runtime::runtime_policy_from_json(.., workflow_trust_bundle.runtime_policy_issuer_public_keys())` in `cmd_chio_pheromone_receive` | `chio.pheromone-transit-policy.v1` (role table row) |
| src/cli/chio/types/pheromone/relay.rs:109, 249 | key-load (doc) | clap help: "Dedicated rotatable ed25519 transport key file" | |

Tests: `relay.rs` `#[cfg(test)]` from `:1075` builds `Keypair::from_seed`, `sign`, `sign_wrapped` fixtures (`:1165-1273`); `io.rs` tests from `:68`; `tests/directory_fixtures.rs` 1 hit.

#### iroh mount (src/cli/chio/dispatch/pheromone/iroh_mount.rs, iroh_mount/)

Owned by card w4i (iroh deletion). 71 pattern hits, mostly comments. Listed only for the count.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/chio/dispatch/pheromone/iroh_mount.rs:227-233 | key-load | `iroh::SecretKey::from_bytes(&seed)` (transport key) | |
| src/cli/chio/dispatch/pheromone/iroh_mount.rs:354, 645, 684, 695 | verify | `bundle.verify_bundle(&trust)` | `chio.federation.transport.iroh.peer-directory-bundle.v1` (spec 9.34) |

#### Buyer attestation and treaty (src/cli/chio/dispatch/buyer.rs, treaty.rs)

Command functions `cmd_chio_attest_buyer_verify_*`, `cmd_chio_federation_treaty_verify_packet`. No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/chio/dispatch/buyer.rs:125 | verify | `chio_attest_buyer::verify_buyer_attestation_review_package_with_proof_replay_json` | not visible |
| src/cli/chio/dispatch/buyer.rs:162 | verify | `chio_attest_buyer::verify_proof_package_json` | not visible |
| src/cli/chio/dispatch/treaty.rs:164 | verify | `chio_attest_buyer::verify_buyer_attestation_packet` | not visible |

Tests: `treaty.rs` `#[cfg(test)]` from `:226` (`Keypair::generate` at `:525-526`).

#### Process host: state and kernel key (src/cli/process_host/state.rs, lifecycle.rs, runner/mod.rs)

Implements the `chio process` host. Cards: a8ab cites `state.rs` (receipt admission against enrolled kernel keys); w2a cites `keyring.rs`. The kernel key comes from `DurableAdmissionRuntime` (`<db>.kernel.seed`, w8k item 9).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/state.rs:461-463 | key-load | `DurableAdmissionRuntime::open_with_clock(..authority.db)`, `authority.kernel_keypair()` | |
| src/cli/process_host/state.rs:464 | key-load | `build_kernel_with_clock(loaded, &key, clock)` (kernel receipt key) | |
| src/cli/process_host/state.rs:506-510 | key-load | `kernel.set_capability_trust_root(governed.authority_public_key()?, ..)` from the keyring | |
| src/cli/process_host/state.rs:656 | key-load | `authority.kernel_keypair()` passed to `swarm::host_routes` | |
| src/cli/process_host/state.rs:714-716 | sign | `receipts.create_next_receipt_checkpoint(1024, &key)` | receipt checkpoint (id in `chio-store-sqlite`) |
| src/cli/process_host/state.rs:417 | key-load | `pub key: Keypair` field | |
| src/cli/process_host/lifecycle.rs:26, 42 | key-load | `issuer: Keypair` field and constructor | |
| src/cli/process_host/runner/mod.rs:172 | key-load | `key: host.authority.kernel_keypair()` for the container runner | |

Tests: `state.rs` `#[cfg(test)]` from `:727` (`Keypair::from_seed(&[73; 32])` at `:780`); `state_clock_tests.rs` 4 hits.

#### Process host: provisioning (src/cli/process_host/provision.rs)

No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/provision.rs:169 | key-gen | `Keypair::generate()` root subject key, production path (no `#[cfg(test)]` in the file) | |
| src/cli/process_host/provision.rs:170-181 | sign | `kernel.issue_aggregate_family_root` / `kernel.issue_capability` for the root key | capability (kernel) |
| src/cli/process_host/provision.rs:205 | key-gen | `Keypair::generate()` per child subject | |
| src/cli/process_host/provision.rs:87 | sign | `CapabilityToken::sign_attenuated(..)` in `child_capability` (`:66-70`, parent key, subject, issuer) | capability |

#### Process host: keyring (src/cli/process_host/keyring.rs)

Card w2a cites this file. `keyring.authority_seed_file` is the governed capability seed (role-table-ruled section 6).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/keyring.rs:23, 31 | key-load | `authority_seed_file: PathBuf`, absolute-path check | |
| src/cli/process_host/keyring.rs:98-102 | key-load | `chio_control_plane::load_keyring_runtime_from_authority_seed_with_clock` | |
| src/cli/process_host/keyring.rs:134 | verify | `evidence.verify(capability, &self.verifier)` | key-log evidence |
| src/cli/process_host/keyring.rs:198-204 | sign | `issue_capability` through the keyring authority | capability |
| src/cli/process_host/keyring.rs:234 | verify | `verify_artifact_signing_evidence` | key-log evidence |

Tests: `keyring/live_tests.rs` 14 hits.

#### Process host: native broker (src/cli/process_host/native_broker.rs, native_broker/)

Three seeds (role-table-ruled section 6): host broker authority seed, keyring capability seed, per-route broker capability issuer seed. Card a7d cites `chio-cli/tests/process_host` for TLS only.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/native_broker/config.rs:11, 94 | key-load | `authority_seed_file`, absolute-path check | |
| src/cli/process_host/native_broker/config.rs:229, 233-262 | key-load | `authority_signer()` -> `read_signer`: `Keypair::from_seed_hex` (`:259`), compared with pin `authority_public_key` (message at `:262`) | |
| src/cli/process_host/native_broker/authority.rs:92-98 | sign | `AuthorityRpcServer::bind(.., config.authority_signer()?, ..)` | `chio.broker-authority-response.v1` (signed in `chio-secret-broker`) |
| src/cli/process_host/native_broker.rs:220 | key-load, sign | `config.authority_signer()` for registration | `chio.broker-register-attempt-authorization.v1` (role table also cites `:248`; not re-read) |
| src/cli/process_host/native_broker.rs:87 | verify | `chio_secret_broker::capability::verify_capability` | `chio.broker-capability.v1` |
| src/cli/process_host/native_broker.rs:112 | sign | `chio_secret_broker::proof::issue_request_proof` | `chio.broker-request-proof.v1` |
| src/cli/process_host/native_broker/preparation.rs:22, 44, 82-83 | key-load | `issuer_seed_file`; `read_signer(&issuer_seed_file, &route.quota.issuer)` | |
| src/cli/process_host/native_broker/preparation.rs:206-245 | sign | `issue_capability(BrokerCapabilityBody { issuer: self.signer.public_key()?, .. }, self.signer)` | `chio.broker-capability.v1` |
| src/cli/process_host/native_broker/preparation.rs:246 | sign | `issue_request_proof` (subject `Keypair`, `:157`) | `chio.broker-request-proof.v1` |

Tests: `config_reader_tests.rs` 5, `preparation_tests.rs` 5.

#### Process host: swarm (src/cli/process_host/swarm.rs, swarm/)

Card a8r cites `swarm.rs`; a8q cites `process_host/swarm.rs`. Issuer is the kernel key (`swarm.rs:322`).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/swarm.rs:263-268 | sign | `issuer.sign_wrapped(SCHEMA, CanonicalBytes)` | `chio.process.swarm-profile.v1` (`:35`) |
| src/cli/process_host/swarm.rs:301-315 | verify | `chio_core::crypto::verify_wrapped(&issuer.public_key(), SCHEMA, ..)` in `load` | `chio.process.swarm-profile.v1` |
| src/cli/process_host/swarm.rs:190 | verify | `chio_swarm_authority::verify_swarm_authority_for_admission(&bundle, &[issuer.public_key()])` | swarm authority bundle |
| src/cli/process_host/swarm.rs:322 | key-load | `authority.kernel_keypair()` in `install` | |
| src/cli/process_host/swarm.rs:347 | verify | `source.verify_exact(active.qualification())` | not visible |
| src/cli/process_host/swarm/graph.rs:118 | sign | `sign_swarm_task_graph` | Swarm (in `chio-swarm-authority`) |
| src/cli/process_host/swarm/graph.rs:151 | sign | `sign_swarm_delegation_witness_hop` | `chio.swarm.delegation-witness-hop-signature.v1` |
| src/cli/process_host/swarm/graph.rs:173 | sign | `sign_swarm_route_plan_receipt` | `chio.swarm.route-plan-receipt.v1` |
| src/cli/process_host/swarm/graph.rs:198 | sign | `sign_swarm_continuation_token` | Swarm |
| src/cli/process_host/swarm/graph.rs:227 | sign | `sign_swarm_revocation_epoch` | Swarm |
| src/cli/process_host/swarm/requests.rs:30 | sign | `ChioReceipt::sign` (bootstrap receipt, `issuer: &Keypair` `:18`) | `chio.receipt.v1` |

Tests: `swarm.rs` `#[cfg(test)]` from `:395` and `:506` (`from_seed`, `sign_wrapped`, `verify_wrapped` at `:512-543`); `swarm_reader_tests.rs` 1.

#### Process host: call and run evidence (src/cli/process_host/call_evidence*, run_evidence*, receipt_evidence.rs, nonce_evidence.rs, runner/container.rs)

Implements `chio process` evidence export and verify (`process_host.rs:292, 323, 348`). No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/process_host/call_evidence.rs:472-473 | key-load, verify | `load_trusted_kernel_pubkey`; `receipt_verify::verify_original_receipt` | `chio.receipt.v1` |
| src/cli/process_host/call_evidence.rs:214 | verify | `.verify(&call, key, observed_at)` | `chio.process.call-observation.v1` (`:32`) |
| src/cli/process_host/call_evidence.rs:417 | verify | `evidence.verify()` | `chio.process.broker-call-observation.v1` (`:33`) |
| src/cli/process_host/call_evidence/broker.rs:43 | verify | `keyring.verify(..)` (key-log evidence) | |
| src/cli/process_host/call_evidence/broker.rs:94, 102 | verify | `chio_secret_broker::capability::verify_capability`, `proof::verify_request_proof` | `chio.broker-capability.v1`, `chio.broker-request-proof.v1` |
| src/cli/process_host/call_evidence/broker.rs:150, 205 | key-load | `PublicKey::from_hex` (signer pins) | |
| src/cli/process_host/call_evidence/broker.rs:157 | verify | `verify_broker_native_launch_evidence` (cage receipts) | |
| src/cli/process_host/call_evidence/export.rs:212 | sign | `ChioReceipt::sign(body, &host.authority.kernel_keypair())` | `chio.receipt.v1` |
| src/cli/process_host/call_evidence/outcomes.rs:85, 107, 146 | verify | `verify_aggregate_invocation_budget`, `verify_swarm_authority_for_admission` | capability, swarm |
| src/cli/process_host/call_evidence/outcomes.rs:368-369 | key-load, verify | `load_trusted_kernel_pubkey`; `verify_original_receipt` | `chio.receipt.v1`; file schema `chio.process.worker-outcomes.v1` (`:24`) |
| src/cli/process_host/call_evidence/outcomes_export.rs:106 | sign | `ChioReceipt::sign(.., kernel_keypair())` | `chio.receipt.v1` |
| src/cli/process_host/call_evidence/outcomes_native.rs:14, 67 | key-load, verify | `PublicKey::from_hex` pins; `verify_native_launch_observation` | |
| src/cli/process_host/run_evidence.rs:99-101 | key-load, verify | `load_trusted_kernel_pubkey`; `verify_original_receipt` | `chio.receipt.v1`; file `chio.process.completed-fanout.v1` (`:28`) |
| src/cli/process_host/run_evidence/export.rs:32, 101 | verify | `verify_swarm_authority_for_admission`, `verify_aggregate_invocation_budget` | |
| src/cli/process_host/run_evidence/export.rs:133, 176 | key-load, sign | `kernel_keypair()`; `sign_swarm_terminal_graph_receipt` | Swarm terminal graph receipt |
| src/cli/process_host/run_evidence/export.rs:197 | sign | `ChioReceipt::sign(body, &key)` | `chio.receipt.v1` |
| src/cli/process_host/run_evidence/native.rs:15, 62, 146 | key-load, verify | `PublicKey::from_hex`; `verify_native_launch_evidence` | |
| src/cli/process_host/run_evidence/verify.rs:62, 71, 122 | verify | `verify_swarm_authority_bundle`, `verify_aggregate_invocation_budget` | |
| src/cli/process_host/run_evidence/verify_calls.rs:56 | verify | `call.receipt_log.verify(&receipt, key, now)` | |
| src/cli/process_host/run_evidence/custody.rs:105 | verify | `evidence.verify()` | |
| src/cli/process_host/receipt_evidence.rs:38, 93 | verify | `proof.verify(..)`; `evidence.verify(receipt, &host.kernel.public_key(), ..)` | |
| src/cli/process_host/nonce_evidence.rs:132 | verify | `verify_operation_execution_nonce_at` | |
| src/cli/process_host/runner/container.rs:31, 627-628 | sign | `SignedContainerLaunchRecord::sign(record, &self.authority.key)` | `chio.process.container-launch.v1` (`chio-process/src/container_launch.rs:10`) |

Tests: `call_evidence/tests.rs` 12, `artifact_reader_tests.rs` 6, `runner/container_tests.rs` 6, `relocation_reader_tests.rs` 3, `stop_control_reader_tests.rs` 1.

#### Process response and receipt verify (src/cli/receipt_verify.rs, process_response_verify.rs)

`chio receipt verify` style helpers used by process host and cage evidence. No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/receipt_verify.rs:18 | key-load | `load_trusted_kernel_pubkey` | |
| src/cli/receipt_verify.rs:81-99 | verify | `verify_original_receipt` -> `replay_cli::verify_receipt(&value, Some(key))` | `chio.receipt.v1` |
| src/cli/process_response_verify.rs:91-92, 126 | key-load, verify | `load_trusted_kernel_pubkey`; `verify_original_receipt` | `chio.receipt.v1` |

#### MCP cage policy and evidence (src/cli/mcp/cage_policy.rs, cage_policy/)

Card w1b section 11 names `cage_policy.rs`. Schema constant `MCP_CAGE_LAUNCH_POLICY_SCHEMA` (`cage_policy.rs:10`).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/mcp/cage_policy.rs:386 | verify | `chio_manifest::verify_manifest(&signed_manifest, &registered_public_key)` | tool manifest |
| src/cli/mcp/cage_policy.rs:502-511 | sign | `signer.sign_wrapped(MCP_CAGE_LAUNCH_POLICY_SCHEMA, ..)`, signer compared with `policy_signer_public_key` (`:504`) | `chio.mcp.cage-launch-policy.v1` |
| src/cli/mcp/cage_policy.rs:720, 805 | key-load | `PublicKey::from_hex` (trusted policy signer) | |
| src/cli/mcp/cage_policy.rs:808 | key-load | refuses unless `SigningAlgorithm::Ed25519` and not `is_weak_ed25519()` | |
| src/cli/mcp/cage_policy.rs:840 | verify | `chio_core::crypto::verify_wrapped(..)` | `chio.mcp.cage-launch-policy.v1` |
| src/cli/mcp/cage_policy.rs:1192-1193 | key-load | `load_existing_authority_keypair(&policy.signer_seed_path)`; `PublicKey::from_hex(trusted_signer_public_key)` (cage receipt signer) | |
| src/cli/mcp/cage_policy/evidence.rs:166-168, 231-233, 376-385, 421 | key-load, verify | `PublicKey::from_hex`; `verify_signed_cage_receipt_with_trusted_key` | cage receipt (id not visible) |
| src/cli/mcp/cage_policy/evidence_start.rs:24-35 | key-load, verify | `PublicKey::from_hex`; `verify_original_receipt`; `verify_policy_bound_enforcement` | `chio.receipt.v1` |

Tests: `cage_policy/tests.rs` 14, `cage_policy/evidence_tests.rs` 11, `cage_receipt_tests.rs` 1.

#### MCP reference-runtime provisioning (src/cli/mcp/provision.rs, provision/)

Implements `chio security provision-reference-runtime` (per w8k). Card w8k, finding 8 "added to scope": the five generated signers move to `RoleSeedDirectory`.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/mcp/provision.rs:498-503 | key-gen | `Keypair::generate()` x5: manifest, policy, migration, receipt, control authority | |
| src/cli/mcp/provision.rs:504, 1025-1036 | key-gen | `persist_signers` writes `seed_hex()` to five seed files | |
| src/cli/mcp/provision.rs:862 | sign | `chio_store_sqlite::sign_enterprise_migration_transition(body, &signers.migration)` | enterprise migration transition |
| src/cli/mcp/provision.rs:898 | sign | `chio_manifest::sign_manifest(&manifest, signer)` | tool manifest |
| src/cli/mcp/provision.rs:1050-1052 | key-load | `load_signer` -> `chio_control_plane::load_existing_authority_keypair` | |
| src/cli/mcp/provision/discovery/launch.rs:25, 57 | key-gen, sign | `Keypair::generate()`; `chio_manifest::sign_manifest` | tool manifest |
| src/cli/mcp/provision/reference_runtime.rs:19 | | report schema constant only | `chio.reference-runtime-provision-report.v1` (unsigned here) |

`discovery/launch.rs` and `discovery/transport.rs` are not named in w8k.

#### MCP wrap (src/cli/mcp/wrap.rs)

`chio mcp wrap`. Card w8k owns `:374` (kernel key) and lists `:439` (agent key) as reported, not in scope.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/mcp/wrap.rs:374 | key-gen | `Keypair::generate()` kernel key every run (w8k) | |
| src/cli/mcp/wrap.rs:439 | key-gen | `Keypair::generate()` in-process agent key | |

Tests: `wrap/product_guard_tests.rs` 3.

#### MCP governed simulation (src/cli/mcp/governed_sim.rs)

No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/mcp/governed_sim.rs:115-117 | key-load | `DurableAdmissionRuntime::open`, `admission.kernel_keypair()` | |
| src/cli/mcp/governed_sim.rs:135, 155 | key-gen | `Keypair::generate()` approver and agent | |
| src/cli/mcp/governed_sim.rs:234 | sign | `GovernedApprovalToken::sign(..)` | governed approval token |

#### MCP manifest (src/cli/mcp/manifest.rs)

2 pattern hits; not classified as signer or verifier on this read.

#### Replay (src/cli/replay.rs, src/cli/replay/*)

`chio replay` (validate, bless, execute, traffic, verify). Cards: a1a and a1b cite `validate.rs` (alt key types); a2 cites `bless.rs`, `execute.rs`, `traffic.rs`, `validate.rs` (route `ed25519_dalek` users through the trait, Phase A).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/replay/validate.rs:122-160 | verify | `verify_tenant_sig`: `ed25519_dalek::Signature::from_bytes`, `VerifyingKey::from_bytes`, `Verifier` over `tenant_sig: ed25519:<base64>` | replay frame (none) |
| src/cli/replay/validate.rs:173 | key-load | `load_tenant_pubkey` (raw 32 bytes or hex) | |
| src/cli/replay/validate.rs:207-223 | key-load | `load_trusted_kernel_pubkey`: `PublicKey::from_hex` (accepts `p256:<hex>` per doc `:206`) | |
| src/cli/replay/validate.rs:285 | verify | `verify_tenant_sig(frame, pk)` | |
| src/cli/replay/verify.rs:34-80 | verify | `verify_receipt`: `action.verify_hash()` (`:60`, hash), `verify_integrity_embedded_key()` (`:80`) then pin compare | `chio.receipt.v1` |
| src/cli/replay.rs:99, 105, 343, 348 | key-load, verify | `load_tenant_pubkey`, `load_trusted_kernel_pubkey`, `verify_receipt`; prints `ed25519:<hex>` signer | |
| src/cli/replay/bless.rs:18 | key-load | `load_tenant_pubkey` | |
| src/cli/replay/execute.rs:121 | key-load | `load_tenant_pubkey` | |
| src/cli/replay/execute.rs:147 | key-gen | `Keypair::generate()` kernel key for the replay kernel | |
| src/cli/replay/execute.rs:376 | key-gen | `Keypair::generate()` agent key | |
| src/cli/replay/traffic.rs:20 | key-load | `load_tenant_pubkey` | |
| src/cli/replay/report.rs:315, 337 | | literal `signer=ed25519:..` strings | |
| src/cli/replay/ndjson.rs:196 | | literal `tenant_sig: ed25519:` | |

Tests (`#[cfg(test)]`): `validate.rs` from `:291`, `bless.rs` from `:73`, `execute.rs` from `:477`, `traffic.rs` from `:237`, `verify.rs` from `:99`, `verdict.rs` from `:121`; they use `ed25519_dalek::SigningKey` directly (`bless.rs:80`, `execute.rs:482`, `traffic.rs:246`, `validate.rs:296`).

#### Trust receipt checkpoint, explain and shared keys (src/cli/trust/*)

`chio trust receipt checkpoint create`, `explain`, and shared seed helpers. Cards: a8ab cites `trust/receipt/health.rs`; a8c cites `trust/shared.rs` (entropy misuse).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/trust/receipt/health.rs:56-69 | key-load | `load_existing_kernel_checkpoint_keypair`: `Keypair::from_seed_hex` | |
| src/cli/trust/receipt/health.rs:120-127 | sign | `cmd_receipt_checkpoint_create`: `store.create_next_receipt_checkpoint(max_batch, &keypair)` | receipt checkpoint |
| src/cli/trust/receipt/explain.rs:31 | key-load | `load_trusted_kernel_pubkey` | |
| src/cli/trust/receipt/explain.rs:762-764 | verify | `verify_integrity_embedded_key()`, `action.verify_hash()` | `chio.receipt.v1` |
| src/cli/trust/receipt/explain.rs:447, 453 | | literal check names `ed25519_verify_org_a_pae`, `..._org_b_pae` | |
| src/cli/trust/shared.rs:14, 81, 102, 158-162 | key-load | `load_existing_authority_keypair` (public key out) | |
| src/cli/trust/shared.rs:57 | key-gen | `Keypair::generate().seed_hex()` written as a seed (a8c) | |
| src/cli/trust/trace_verify.rs:14-17 | key-load, verify | `PublicKey::from_hex` trusted observer keys into `chio_trace_validate::validate_file` (`cmd_trust_trace_verify`) | `chio.trace-observation.v1` |

Tests: `health.rs` from `:249`, `explain.rs` from `:689`/`:899`, `shared.rs` from `:129`.

#### Runtime serve paths (src/cli/runtime.rs, runtime/*)

Serve and sidecar commands. Cards: a8a-2, a8h, a8i-2, a8b, a8n, a8n-2, a8k, a7c, a8a-6 (`runtime/dpop_authority.rs`) all edit `runtime.rs` or `types/runtime.rs`; none moves the kernel key below. w8k item 9 lists `load_or_create_authority_keypair` callers but not these fallbacks.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cli/runtime.rs:174-175, 783-784, 1148-1149 | key-load, key-gen | `.map(DurableAdmissionRuntime::kernel_keypair).unwrap_or_else(Keypair::generate)`: fresh kernel key when no durable admission | |
| src/cli/runtime.rs:340-348 | key-load | `--authority-seed-file` required for durable receipts; `load_existing_authority_keypair(path)` | |
| src/cli/runtime.rs:532-533, 642-643 | key-load | `signer_seed_file: authority_seed_path` into config | |
| src/cli/runtime.rs:715, 730, 1454 | key-load | `PublicKey::from_hex` (issuer pins, keys) | |
| src/cli/runtime.rs:817 | key-gen | `Keypair::generate()` agent key | |
| src/cli/runtime.rs:835 | sign | `chio_kernel::dpop::DpopProof::sign(..)` | DPoP proof |
| src/cli/runtime.rs:1265-1266, 1349-1350 | key-load | `auth_server_seed_file`, `identity_federation_seed_file` paths (`types/runtime.rs:846, 850`) | |
| src/cli/runtime/session_subject.rs:8, 22 | key-load, key-gen | `PublicKey::from_hex(--agent-public-key)`, else `Keypair::generate().public_key()` | |
| src/cli/types/runtime.rs:473 | | clap help "Ed25519 signer public key as ed25519:<base64>" | |

Tests: `runtime.rs` `#[cfg(test)]` at `:18` and from `:1675`; `payload_maintenance_tests.rs` 6.

#### Passport (src/passport.rs, src/passport/verifier.rs, src/passport/http.rs, src/cli/types/passport.rs)

`chio passport create | verify | present | policy | challenge | oid4vp | issuance | status`. Card a8q owns the passport verifier policy signer pin (`chio.passport-verifier-policy.v1`).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/passport.rs:206-207 | key-load | `load_existing_keypair` -> `load_existing_authority_keypair` | |
| src/passport.rs:689 | key-load | `PublicKey::from_hex(subject_public_key)` | |
| src/passport.rs:710 | key-load | `load_or_create_authority_keypair(signing_seed_file)` (creates a seed when missing) | |
| src/passport.rs:724 | sign | `issue_reputation_credential_with_enterprise_identity(&signing_key, ..)` | `chio.reputation-credential.v1` |
| src/passport.rs:780, 950 | verify | `verify_agent_passport(&passport, now)` | agent passport |
| src/passport.rs:314-317, 1186-1197 | key-load | portable signing key from `signing_seed_file` for OID4VCI issuer metadata and credential redeem | portable passport (spec 9.34 lists `chio.portable-agent-passport.v1`) |
| src/passport.rs:1236 | verify | `verify_signed_passport_verifier_policy` | `chio.passport-verifier-policy.v1` |
| src/passport/verifier.rs:19-22 | key-load, sign | `load_or_create_authority_keypair`; `create_signed_passport_verifier_policy` | `chio.passport-verifier-policy.v1` (a8q) |
| src/passport/verifier.rs:66, 164 | verify | `verify_signed_passport_verifier_policy` | same |
| src/passport/verifier.rs:373-375 | key-load, sign | holder `load_existing_keypair`; `respond_to_passport_presentation_challenge` | presentation response |
| src/passport/verifier.rs:459, 474 | verify | `verify_passport_challenge`; `verify_passport_presentation_response_with_policy` | |
| src/passport/verifier.rs:704-707 | key-load, sign | holder key for OID4VP respond | OID4VP presentation |
| src/passport/verifier.rs:285-286 | key-gen | `Keypair::generate().public_key().to_hex()` used as `challenge_id` and `nonce` (random value from a key) | |
| src/cli/types/passport.rs:42, 185, 280, 328, 459, 487, 528 | key-load | clap `signing_seed_file` / `holder_seed_file` | |

Tests: `passport.rs` from `:1269`; `verifier.rs` from `:1072`.

#### Compliance certificate (src/cert.rs, src/cert/)

`chio cert generate | verify | inspect`. No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/cert.rs:65-67 | key-load | `load_existing_authority_keypair(.. or ".chio-authority-seed")` | |
| src/cert.rs:83-84 | sign | `generate_compliance_certificate_with_coverage(.., &keypair, ..)` | compliance certificate (id not visible) |
| src/cert.rs:159 | key-load | `load_trusted_kernel_pubkey` | |
| src/cert.rs:186 | verify | `verify_compliance_certificate(&cert, mode, ..)` | compliance certificate |

Tests: `cert/session_receipts_tests.rs` 10; `cert.rs:316` test seed.

#### Trust admin: federated delegation policy (src/admin.rs)

`cmd_trust_federated_delegation_policy_create` (`chio trust federated-delegation-policy create`). No card (a8q leaves the delegation-policy path unchanged).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/admin.rs:684 | key-load | `load_or_create_authority_keypair(signing_seed_file)` (creates when missing) | |
| src/admin.rs:699-702 | sign | `keypair.sign_wrapped(FEDERATED_DELEGATION_POLICY_SCHEMA, ..)` | `chio.federated-delegation-policy.v1` (`chio-control-plane/src/trust_control/service_types/paths.rs:128`) |
| src/admin.rs:704 | verify | `trust_control::verify_federated_delegation_policy(&policy)` | same |

#### Guard sign and verify (src/guards/sign.rs)

`chio guard sign | verify`. Card a2 routes `guards/sign.rs` off `ed25519_dalek` (Phase A); cutover-wave-items (c) moves guard modules to `GuardModule` and names the wasm-guards crate, not this file.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/guards/sign.rs:23, 48, 204 | key-load | `load_signing_key` -> `ed25519_dalek::SigningKey` from a hex seed file | |
| src/guards/sign.rs:48-60 | sign | `ed25519_dalek::Signer` over the module (sidecar written) | guard module signature |
| src/guards/sign.rs:156 | verify | `verify_signed_module(&wasm_bytes, &signed, &trusted_key)` | guard module signature |

Tests: `#[cfg(test)]` at `:11`, `:15`; test fns from `:291`.

#### Guard publish and doctor cosign (src/guard/publish.rs, src/doctor/cosign.rs, src/commands/bind.rs)

Owned by card a8s (operator files off Sigstore) and cutover-wave-items (a) and (c).

| site | kind | API or type | schema id |
|---|---|---|---|
| src/guard/publish.rs:7-8, 160-162, 183-235 | verify | `SigstoreVerifier`, `GuardPullSigstoreBundleSource`, sigstore bundle, identity regex, OIDC issuer | Sigstore (deleted) |
| src/guard/publish.rs:314-324 | key-load | signer public key parsed as `ed25519:<base64>` or hex | |
| src/doctor/cosign.rs:1-130 | verify (probe) | `CosignProbe`, `.chio/guard-bundle.sigstore.json` freshness | Sigstore |
| src/commands/bind.rs:119 | verify | `verify_model_card_bundle(&verifier, &card_bytes, &bundle, ..)` | model card (becomes `chio.weights.model-card.v1`) |

#### Active-defense migration (src/active_defense_migration.rs)

No card.

| site | kind | API or type | schema id |
|---|---|---|---|
| src/active_defense_migration.rs:401, 510-526 | verify | `verify_registered_manifest`: `chio_core::crypto::verify_wrapped(..)` | not visible |
| src/active_defense_migration.rs:579 | verify | `verify_manifest(&signed, registered_key)` | tool manifest |

Tests: `active_defense_migration_tests.rs` 8.

#### Other top-level and cli files

| site | kind | API or type | schema id |
|---|---|---|---|
| src/did.rs:14 | key-load | `PublicKey::from_hex` (`chio did`) | |
| src/cli/types.rs:95 | key-load | clap value parser `PublicKey::from_hex` | |
| src/cli/types.rs:132 | key-load | global `authority_seed_file: Option<PathBuf>` | |
| src/cli/trust_config_check.rs:53 | key-load | `access.node_keypair()` public key printed | |
| src/cli/types/receipt.rs:195, 211, 276, 340 | key-load | clap `kernel_seed_file`, `signing_seed_file` | |
| src/cli/types/trust.rs:373 | key-load | clap `signing_seed_file` | |
| src/active_response_authority.rs:25 | hash-for-id | `canonical_json_bytes(&manifest)` | not visible |

No crypto site found in: `src/cli/input*` (only `Seed` zeroizing type at `src/cli/input/private.rs:13`), `src/cli/conformance.rs`, `src/cli/doctor.rs`, `src/cli/arena.rs`, `src/cli/security_*.rs`, `src/supervise/`, `src/archive/`, `src/market.rs`, `src/settle.rs`, `src/lineage.rs`, `src/scaffold.rs`, `src/doctor/` other than `cosign.rs`, `src/guard/` other than `publish.rs`. (Hits there were `String::` and atomics.) `src/cli/session/` holds only tests (`tests.rs` 61, `tests/pending_approval.rs` 18, `tests/failure_receipts.rs` 3); w8k deletes `session/tests.rs:284-340`.

## 3. cutover-wave-items.md entries naming this crate

Line numbers are those of `cards/cutover-wave-items.md` as read on 2026-12-12.

- `:48` (under "Federation multi-hop", item "Fact for the lead, from the tests and docs"): `tests/federated_issue.rs:1456` uses one `shared-signer-seed.txt` for both organisations.
- `:57-62`, "Sigstore leaves Chio: four conversions and the deletion":
  - (a) model cards, `:59`: new `chio runtime model-card sign` beside `src/cli/chio/dispatch/runtime/signing.rs`, through an `OperatorConfig` `RoleSigner`; `src/commands/bind.rs:95-126` drops the bundle flags and gains `--trusted-model-card-key`.
  - (b) Bedrock IAM principals, `:60`: `chio runtime bedrock-iam-principals sign` signs through an `OperatorConfig` `RoleSigner` (wave 4).
  - (c) guard modules, `:61`: `src/guard/publish.rs:183-235` and `src/doctor/cosign.rs`.
  - (d) `:62`, wave 6: `src/cli/dispatch/attest.rs:83-123` and its clap types are deleted; `chio release verify` replaces `chio attest supply-chain verify`.
- `:70` "## Wave 6", `:72-79`, "CR-8: deployment promotion approval is an ML-DSA-87 signature": new top-level `chio web3 deployment-approval verify|sign` (`GovernanceAuthority`, schema `chio.web3.deployment-promotion-approval.v1`). Required Rust tests are in `chio-cli` (`:77`). There is no `chio web3` group on main (`:79`). The test names are at `:243`.
- `:107`, in "Wave 3: chio-settle release path": "Restore runbook hook", the `abandon_unsigned` operator command, "name set with the CLI owner in wave 6".
- `:152`, withdrawn beneficiary-binding question: the CLI fills `trusted_beneficiary_identity_keys` from an environment variable (`src/cli/dispatch/proof/env.rs:1064-1085`); the set moves to `KeyId` values.
- `:250-252`, "Keys generated when a seed is missing (from w3a F9)": `chio mcp wrap` makes a fresh kernel key on every run; card w8k replaces it (test `mcp_wrap_without_seed_refuses`).

MASTER-PLAN: `:253` is the wave 6 row "Products, `chio-mcp-remote`, `chio-cli`". `:81` says `rsa` 0.9.10 is used by `chio-cli`.

## 4. Role-table ids

### 4.1 From `src/cli/dispatch/`

| id | role or class | site |
|---|---|---|
| `chio.transaction-passport.v1` | ProofBundleIssuer | sign `proof/assemble.rs:120-137`, `proof/export.rs:602`; verify `proof.rs:860` |
| `chio.proof.first-run.trust-roots.v1` | ProofBundleIssuer | sign `proof/collect.rs:1331, 1339-1353` (via `:395`), key `:1289-1310`; `proof/export.rs:497` |
| `chio.registry.listing.v1` | Subject (D5) | `finding/verified_fix.rs:200` |
| `chio.registry.market-fee-schedule.v1` | OperatorConfig (D5) | `finding/verified_fix.rs:200` (via control plane) |
| `chio.agent-web-proof-envelope.v1` | DELETE (D2) | sign `proof/fixture_agent_web.rs:410`; verify via `proof.rs:1018` |
| `chio.anchor-proof-bundle.v1` | DELETE (unsigned in production) | `proof/fixture.rs:2785-2822` |
| `chio.capability.proof.v1` | DELETE (D2) | `proof/assemble.rs:325` |
| `chio.proof.first-run.capability-proof.v1` | DELETE | `proof/assemble.rs:326` |
| `chio.disclosure.crypto-context-report.v1` | DELETE (D2) | `proof/fixture.rs:1239, 3535`; `proof/fixture_resign.rs:198`; verify via `proof.rs:1240` |
| `chio.enterprise.approval-case.v1` | DELETE (D2) | sign `proof/fixture.rs:5165-5167`; verify via `proof.rs:1042-1051` |
| `chio.finding-status-operator-authorization.v1` | DELETE (D2) | verify `proof/env.rs:530-538` |
| `chio.lineage.signed-subgraph.v1` | DELETE (D2) | sign `proof/fixture.rs:5410`; verify via `proof.rs:1240` |
| `chio.oracle-conversion-evidence.v1` | DELETE (D2) | sign `proof/fixture.rs:2994`; verify via `proof.rs:1267` |
| `chio.policy.activation-receipt-signature.v1`, `chio.runtime.attack-simulation-report-signature.v1`, `chio.trust.root.v1` | DELETE (D2) | sign `proof/fixture_resign.rs:273` |
| `chio.swarm.route-plan-receipt-signature.v1` | DELETE (D2) | sign `proof/fixture_resign.rs:273, 473` |
| `chio.policy.bundle.v1` | DELETE (unsigned) | `proof/assemble.rs:329` |
| `chio.proof-room.bundle.v1` | DELETE (not a wrapper id; DSSE) | `proof/collect.rs:1263-1287`; `proof/export.rs:711-729` |
| `chio.proof-room.fixture-root-catalog.v1` | DELETE (unsigned) | `proof/doctor.rs:826` |
| `chio.proof-room.receipt-evidence.v1` | DELETE (D2) | sign `proof/fixture_receipt_evidence.rs:78`; read `proof/collect.rs:18, 1194` |
| `chio.proof-room.verifier-report.v1` | DELETE (unsigned) | `proof/collect.rs:381` |
| `chio.proof.docker-quickstart-evidence.v1` | DELETE (unsigned) | `proof/doctor.rs:1568, 1597` |
| `chio.proof.first-run.command-log.v1` | DELETE (unsigned) | `proof/doctor.rs:1066` |
| `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` | DELETE (D2) | sign `proof/fixture.rs:5208-5219` |
| `chio.web3-settlement-proof-bundle.v1` | DELETE (D2) | sign `proof/fixture.rs:2734-2745`; verify via `proof.rs:1267` |
| `chio.trace-observation.v1` | DELETE (D3, D2) | `chio trust trace-verify` arm `trust.rs:1373-1383` (command body in `src/cli/trust/trace_verify.rs:18`) |
| `chio.pheromone-transit-policy.v1` | OPEN in role-table-ruled (rec OperatorConfig); deleted in CHIO-PQ-1 9.34 | `pheromone.rs:7` (`Receive` arm) |

### 4.2 From the rest of `src/`

| id | class | site |
|---|---|---|
| `chio.broker-authority-response.v1` | Dispatch | signer bound `src/cli/process_host/native_broker/authority.rs:95`; seed `native_broker/config.rs:11, 229` |
| `chio.broker-capability.v1` | Capability | `src/cli/process_host/native_broker/preparation.rs:206-245`, key `:82-83` |
| `chio.broker-register-attempt-authorization.v1` | Dispatch | `src/cli/process_host/native_broker.rs:220` (`:248` cited by the table, not re-read) |
| `chio.process.container-launch.v1` | Receipt | `src/cli/process_host/runner/container.rs:627-628`; key `runner/mod.rs:172` |
| `chio.process.swarm-profile.v1` | OperatorConfig (D6) | sign `src/cli/process_host/swarm.rs:263-268`; verify `:301-315`; install `:317-323` |
| `chio.swarm.delegation-witness-hop-signature.v1` | Swarm | `src/cli/process_host/swarm/graph.rs:151` |
| `chio.reputation-credential.v1` | Capability (D4) | `src/passport.rs:710` (key), `:724` (sign) |
| `chio.pheromone-transit-policy.v1` | OPEN in the table (rec OperatorConfig); deleted by spec 9.34 | `src/cli/chio/dispatch/pheromone/runtime.rs:8-31` |
| `chio.trace-observation.v1` | DELETE (D3, D2) | `src/cli/trust/trace_verify.rs:14-18` |
| `chio.iroh.revocation-signer-endorsement.v1` | DELETE (D2) | verify reached via `src/cli/chio/dispatch/pheromone/iroh_mount.rs:354` |

### 4.3 Deleted ids (CHIO-PQ-1 section 9.34 in the spec file read; the brief calls it 9.36)

- delete: `chio.agent-web-proof-envelope.v1` (`proof/fixture_agent_web.rs:410`; `proof.rs:1018`)
- delete: `chio.anchor-proof-bundle.v1` (`proof/fixture.rs:2785-2822`)
- delete: `chio.capability.proof.v1` (`proof/assemble.rs:325`)
- delete: `chio.proof.first-run.capability-proof.v1` (`proof/assemble.rs:326`)
- delete: `chio.guard.decision.v1` (`proof/assemble.rs:327`)
- delete: `chio.proof.first-run.guard-report.v1` (`proof/assemble.rs:328`; signed by `proof/export.rs:355`)
- delete: `chio.policy.bundle.v1` (`proof/assemble.rs:329`)
- delete: `chio.request.digest.v1`, `chio.response.digest.v1` (`proof/assemble.rs:333-334`)
- delete: `chio.trust.root.v1` (`proof/assemble.rs:335`; `proof/fixture_resign.rs:273`)
- delete: `chio.proof-room.receipt-evidence.v1` (`proof/collect.rs:18, 1194`; `proof/doctor.rs:7`; `proof/fixture_receipt_evidence.rs:78`; `proof/assemble.rs:331`)
- delete: `chio.runtime.terminal-receipt.v1` (`proof/collect.rs:19`; `proof/assemble.rs:332`)
- delete: `chio.proof-room.bundle.v1` (`proof/collect.rs:8, 1263-1287`; `proof/export.rs:711-729`; `proof/room.rs:5-6`)
- delete: `chio.proof-room.verifier-report.v1` (`proof/collect.rs:9, 381`)
- delete: `chio.proof-room.fixture-root-catalog.v1` (`proof/doctor.rs:826`)
- delete: `chio.proof.docker-quickstart-evidence.v1` (`proof/doctor.rs:8, 1546-1597`)
- delete: `chio.proof.first-run.command-log.v1` (`proof/doctor.rs:1066`)
- delete: runtime-security ids and `verify_runtime_security_claims_with_trust` (`proof.rs:905, 1060, 2809-2819`; `proof/fixture_resign.rs:273, 473`)
- delete: `chio.disclosure.crypto-context-report.v1` (`proof/fixture.rs:1239, 3535`; `proof/fixture_resign.rs:185-198`)
- delete: `chio.lineage.signed-subgraph.v1` (`proof/fixture.rs:5410`; `proof.rs:1239-1241`)
- delete: `chio.bbs-projection.manifest.v1`, `chio.transparency.inclusion-proof.v1` (`proof.rs:2489-2493`; `proof/fixture.rs:3402`)
- delete: `chio.enterprise.approval-case.v1` and the other enterprise ids (`proof/risk.rs:8-12`; `proof/fixture.rs:5165-5167`; `proof.rs:1042-1053`)
- delete: `chio.web3-settlement-proof-bundle.v1`, `chio.web3-settlement-execution-receipt.v1` (`proof/risk.rs:19-20`; `proof/fixture.rs:2734-2746`; `proof.rs:1257-1267`)
- delete: `chio.oracle-conversion-evidence.v1` (`proof/fixture.rs:2994-2996`; `proof/env.rs:82` `CHIO_PUBLIC_SETTLEMENT_TRUSTED_ORACLE_KEYS`)
- delete: `chio.trust.reputation-import-report.v1`, `chio.trust.scorecard-snapshot.v1` (`proof/fixture.rs:5208-5238`; `proof.rs:947-956`)
- delete: `chio.finding-status-operator-authorization.v1` (`proof/env.rs:45-49, 508-545`)
- delete: `chio.swarm.route-plan-receipt-signature.v1` (`proof/fixture_resign.rs:273, 400-401, 473`)
- delete: `chio.trace-observation.v1` (`trust.rs:1373-1390`)
- delete: pheromone transit ids `chio.pheromone-transit-policy.v1`, `chio.pheromone.relay-http-request.v1`, `chio.pheromone.relay-alert-assurance-export-manifest.v1`, `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` (`pheromone.rs:7, 129-154, 362-387, 494-524`; the command bodies are in `src/cli/chio/dispatch/pheromone/`)
- delete: `chio.trace-observation.v1` (`src/cli/trust/trace_verify.rs:4-30`, command `chio trust trace-verify`)
- delete: `chio.pheromone-transit-policy.v1` (`src/cli/chio/dispatch/pheromone/runtime.rs:8-31`, command `chio pheromone receive`)
- delete: `chio.pheromone.peer-directory-bundle.v1` (`src/cli/chio/dispatch/pheromone/directory.rs:193`)
- delete: `chio.pheromone.relay-http-request.v1` (relay key load `src/cli/chio/dispatch/pheromone/io.rs:44-61`, use `relay.rs:515, 606`; signer in `chio-pheromone-relay`)
- delete: `chio.pheromone.relay-alert-assurance-export-manifest.v1` (`src/cli/chio/dispatch/pheromone/assurance/package.rs:135, 178`; id inferred from the function name)
- delete: `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1` (`src/cli/chio/dispatch/pheromone/assurance/archive.rs:137, 165, 502`, `assurance/reports.rs:42`; id inferred from the function name)
- delete: `chio.federation.transport.iroh.peer-directory-bundle.v1` (`src/cli/chio/dispatch/pheromone/iroh_mount.rs:354, 645, 684, 695`; card w4i)
- delete: `chio.iroh.revocation-signer-endorsement.v1` (verifier reached from `src/cli/chio/dispatch/pheromone/iroh_mount.rs:354`; card w4i)
- delete: `chio.portable-agent-passport.v1` (portable signing key paths `src/passport.rs:314-317, 1186-1197`; whether these sign that id was not read)

## 5. Doc references

These are the `deleted-id-doc-references.md` lines for every id in 4.3, at `project/pq-spec` `684c7d931b`. That file says generated files (`spec/schemas/**`, `spec/wire-schemas.lock`, `docs/standards/*_EXAMPLE.json`, `docs/security/trust-boundary-inventory.json`) are regenerated by the deleting card, so those lines are given as a count per id. All other lines are quoted. Many of these ids also have code in `chio-proof-room` (`skel-w5-proof-room.md`) or in economy and platform crates. A line here does not mean `chio-cli` owns it alone.

#### `chio.agent-web-proof-envelope.v1`

Generated-file lines: 10.

```text
spec/CHIO-PQ-1.md:1353:chio.agent-web-proof-envelope.v1
spec/PROTOCOL.md:2509:chio.agent-web-proof-envelope.v1
```

#### `chio.anchor-proof-bundle.v1`

Generated-file lines: 4.

```text
docs/security/toolchain/wire-schema-duplicates.md:121:chio.anchor-proof-bundle.v1
spec/CHIO-PQ-1.md:1315:chio.anchor-proof-bundle.v1
```

#### `chio.capability.proof.v1`

Generated-file lines: 9.

```text
spec/CHIO-PQ-1.md:1275:chio.capability.proof.v1
```

#### `chio.proof.first-run.capability-proof.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:757:chio.proof.first-run.capability-proof.v1
spec/CHIO-PQ-1.md:1275:chio.proof.first-run.capability-proof.v1
```

#### `chio.guard.decision.v1`

Generated-file lines: 9.

```text
spec/CHIO-PQ-1.md:1276:chio.guard.decision.v1
```

#### `chio.proof.first-run.guard-report.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:767:chio.proof.first-run.guard-report.v1
spec/CHIO-PQ-1.md:1276:chio.proof.first-run.guard-report.v1
```

#### `chio.policy.bundle.v1`

Generated-file lines: 3.

```text
spec/CHIO-PQ-1.md:1373:chio.policy.bundle.v1
```

#### `chio.request.digest.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:163:chio.request.digest.v1
spec/CHIO-PQ-1.md:1373:chio.request.digest.v1
```

#### `chio.response.digest.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:787:chio.response.digest.v1
spec/CHIO-PQ-1.md:1374:chio.response.digest.v1
```

#### `chio.trust.root.v1`

Generated-file lines: 11.

```text
spec/CHIO-PQ-1.md:1277:chio.trust.root.v1
```

#### `chio.proof-room.receipt-evidence.v1`

Generated-file lines: 8.

```text
docs/architecture/transparency/GAP-ANALYSIS.md:53:chio.proof-room.receipt-evidence.v1
docs/security/toolchain/wire-schema-duplicates.md:139:chio.proof-room.receipt-evidence.v1
spec/CHIO-PQ-1.md:1277:chio.proof-room.receipt-evidence.v1
spec/PROTOCOL.md:3889:chio.proof-room.receipt-evidence.v1
```

#### `chio.proof-room.bundle.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:133:chio.proof-room.bundle.v1
spec/CHIO-PQ-1.md:1278:chio.proof-room.bundle.v1
spec/PROTOCOL.md:3864:chio.proof-room.bundle.v1
spec/PROTOCOL.md:3871:chio.proof-room.bundle.v1
```

#### `chio.proof-room.verifier-report.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:145:chio.proof-room.verifier-report.v1
spec/CHIO-PQ-1.md:1280:chio.proof-room.verifier-report.v1
spec/PROTOCOL.md:3873:chio.proof-room.verifier-report.v1
```

#### `chio.proof-room.fixture-root-catalog.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:100:chio.proof-room.fixture-root-catalog.v1
spec/CHIO-PQ-1.md:1279:chio.proof-room.fixture-root-catalog.v1
spec/PROTOCOL.md:3884:chio.proof-room.fixture-root-catalog.v1
```

#### `chio.proof.docker-quickstart-evidence.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:151:chio.proof.docker-quickstart-evidence.v1
spec/CHIO-PQ-1.md:1281:chio.proof.docker-quickstart-evidence.v1
spec/PROTOCOL.md:3890:chio.proof.docker-quickstart-evidence.v1
```

#### `chio.proof.first-run.command-log.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:762:chio.proof.first-run.command-log.v1
spec/CHIO-PQ-1.md:1282:chio.proof.first-run.command-log.v1
```

#### `chio.policy.activation-receipt-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1254:chio.policy.activation-receipt-signature.v1
```

#### `chio.policy.activation-receipt.v1`

Generated-file lines: 3.

```text
docs/architecture/transparency/GAP-ANALYSIS.md:46:chio.policy.activation-receipt.v1
docs/security/toolchain/wire-schema-duplicates.md:752:chio.policy.activation-receipt.v1
spec/CHIO-PQ-1.md:1255:chio.policy.activation-receipt.v1
```

#### `chio.runtime.attack-simulation-report-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1256:chio.runtime.attack-simulation-report-signature.v1
```

#### `chio.runtime.attack-simulation-report.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:842:chio.runtime.attack-simulation-report.v1
spec/CHIO-PQ-1.md:1257:chio.runtime.attack-simulation-report.v1
```

#### `chio.runtime.chaos-run-report-signature.v1`

Generated-file lines: 7.

```text
spec/CHIO-PQ-1.md:1258:chio.runtime.chaos-run-report-signature.v1
```

#### `chio.runtime.chaos-run-report.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:847:chio.runtime.chaos-run-report.v1
spec/CHIO-PQ-1.md:1259:chio.runtime.chaos-run-report.v1
```

#### `chio.runtime.execution-lease-signature.v1`

Generated-file lines: 7.

```text
spec/CHIO-PQ-1.md:1260:chio.runtime.execution-lease-signature.v1
```

#### `chio.runtime.execution-lease.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:857:chio.runtime.execution-lease.v1
spec/CHIO-PQ-1.md:1261:chio.runtime.execution-lease.v1
```

#### `chio.runtime.revocation-freshness-proof-signature.v1`

Generated-file lines: 7.

```text
spec/CHIO-PQ-1.md:1262:chio.runtime.revocation-freshness-proof-signature.v1
```

#### `chio.runtime.revocation-freshness-proof.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:927:chio.runtime.revocation-freshness-proof.v1
spec/CHIO-PQ-1.md:1263:chio.runtime.revocation-freshness-proof.v1
```

#### `chio.runtime.sandbox-attestation-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1264:chio.runtime.sandbox-attestation-signature.v1
```

#### `chio.runtime.sandbox-attestation.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:942:chio.runtime.sandbox-attestation.v1
spec/CHIO-PQ-1.md:1265:chio.runtime.sandbox-attestation.v1
```

#### `chio.runtime.terminal-receipt-signature.v1`

Generated-file lines: 7.

```text
docs/security/toolchain/wire-schema-duplicates.md:962:chio.runtime.terminal-receipt-signature.v1
spec/CHIO-PQ-1.md:1266:chio.runtime.terminal-receipt-signature.v1
```

#### `chio.runtime.terminal-receipt.v1`

Generated-file lines: 3.

```text
docs/architecture/transparency/GAP-ANALYSIS.md:47:chio.runtime.terminal-receipt.v1
docs/security/toolchain/wire-schema-duplicates.md:114:chio.runtime.terminal-receipt.v1
spec/CHIO-PQ-1.md:1267:chio.runtime.terminal-receipt.v1
```

#### `chio.runtime.tool-server-ack-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1268:chio.runtime.tool-server-ack-signature.v1
```

#### `chio.runtime.tool-server-ack.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:967:chio.runtime.tool-server-ack.v1
spec/CHIO-PQ-1.md:1269:chio.runtime.tool-server-ack.v1
```

#### `chio.runtime.trusted-time-proof-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1270:chio.runtime.trusted-time-proof-signature.v1
```

#### `chio.runtime.trusted-time-proof.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:211:chio.runtime.trusted-time-proof.v1
spec/CHIO-PQ-1.md:1271:chio.runtime.trusted-time-proof.v1
```

#### `chio.runtime.admission-report.v1`

Generated-file lines: 4.

```text
docs/security/toolchain/wire-schema-duplicates.md:822:chio.runtime.admission-report.v1
spec/CHIO-PQ-1.md:1271:chio.runtime.admission-report.v1
spec/fixtures/shared-security-identifiers.json:40:chio.runtime.admission-report.v1
```

#### `chio.disclosure.crypto-context-report.v1`

Generated-file lines: 9.

```text
docs/security/toolchain/wire-schema-duplicates.md:517:chio.disclosure.crypto-context-report.v1
spec/CHIO-PQ-1.md:1339:chio.disclosure.crypto-context-report.v1
```

#### `chio.lineage.signed-subgraph.v1`

Generated-file lines: 7.

```text
docs/security/toolchain/wire-schema-duplicates.md:722:chio.lineage.signed-subgraph.v1
spec/CHIO-PQ-1.md:1343:chio.lineage.signed-subgraph.v1
spec/PROTOCOL.md:2486:chio.lineage.signed-subgraph.v1
```

#### `chio.bbs-projection.manifest.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:322:chio.bbs-projection.manifest.v1
spec/CHIO-PQ-1.md:1338:chio.bbs-projection.manifest.v1
```

#### `chio.transparency.inclusion-proof.v1`

Generated-file lines: 3.

```text
docs/architecture/transparency/README.md:177:chio.transparency.inclusion-proof.v1
docs/architecture/transparency/README.md:208:chio.transparency.inclusion-proof.v1
docs/security/toolchain/wire-schema-duplicates.md:271:chio.transparency.inclusion-proof.v1
spec/CHIO-PQ-1.md:1344:chio.transparency.inclusion-proof.v1
spec/PROTOCOL.md:3369:chio.transparency.inclusion-proof.v1
```

#### `chio.enterprise.approval-case.v1`

Generated-file lines: 9.

```text
docs/security/toolchain/wire-schema-duplicates.md:65:chio.enterprise.approval-case.v1
spec/CHIO-PQ-1.md:1347:chio.enterprise.approval-case.v1
```

#### `chio.enterprise.control-evidence-map.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:72:chio.enterprise.control-evidence-map.v1
spec/CHIO-PQ-1.md:1348:chio.enterprise.control-evidence-map.v1
```

#### `chio.enterprise.data-governance-report.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:79:chio.enterprise.data-governance-report.v1
spec/CHIO-PQ-1.md:1349:chio.enterprise.data-governance-report.v1
```

#### `chio.enterprise.evidence-export-bundle.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:86:chio.enterprise.evidence-export-bundle.v1
spec/CHIO-PQ-1.md:1350:chio.enterprise.evidence-export-bundle.v1
```

#### `chio.enterprise.telemetry-projection.v1`

Generated-file lines: 3.

```text
docs/security/toolchain/wire-schema-duplicates.md:93:chio.enterprise.telemetry-projection.v1
spec/CHIO-PQ-1.md:1351:chio.enterprise.telemetry-projection.v1
```

#### `chio.web3-settlement-proof-bundle.v1`

Generated-file lines: 16.

```text
docs/security/toolchain/wire-schema-duplicates.md:57:chio.web3-settlement-proof-bundle.v1
spec/CHIO-PQ-1.md:1312:chio.web3-settlement-proof-bundle.v1
spec/PROTOCOL.md:5255:chio.web3-settlement-proof-bundle.v1
spec/PROTOCOL.md:5262:chio.web3-settlement-proof-bundle.v1
```

#### `chio.web3-settlement-execution-receipt.v1`

Generated-file lines: 13.

```text
docs/architecture/transparency/GAP-ANALYSIS.md:51:chio.web3-settlement-execution-receipt.v1
docs/security/toolchain/wire-schema-duplicates.md:49:chio.web3-settlement-execution-receipt.v1
docs/standards/CHIO_CCIP_PROFILE.md:19:chio.web3-settlement-execution-receipt.v1
docs/standards/CHIO_SETTLE_PROFILE.md:44:chio.web3-settlement-execution-receipt.v1
docs/standards/CHIO_WEB3_PROFILE.md:77:chio.web3-settlement-execution-receipt.v1
spec/CHIO-PQ-1.md:1311:chio.web3-settlement-execution-receipt.v1
spec/PROTOCOL.md:5193:chio.web3-settlement-execution-receipt.v1
spec/PROTOCOL.md:5232:chio.web3-settlement-execution-receipt.v1
spec/PROTOCOL.md:5257:chio.web3-settlement-execution-receipt.v1
```

#### `chio.oracle-conversion-evidence.v1`

Generated-file lines: 22.

```text
docs/security/toolchain/wire-schema-duplicates.md:742:chio.oracle-conversion-evidence.v1
docs/standards/CHIO_WEB3_PROFILE.md:75:chio.oracle-conversion-evidence.v1
spec/CHIO-PQ-1.md:1236:chio.oracle-conversion-evidence.v1
spec/PROTOCOL.md:5191:chio.oracle-conversion-evidence.v1
```

#### `chio.trust.reputation-import-report.v1`

Generated-file lines: 9.

```text
spec/CHIO-PQ-1.md:1356:chio.trust.reputation-import-report.v1
```

#### `chio.trust.scorecard-snapshot.v1`

Generated-file lines: 9.

```text
spec/CHIO-PQ-1.md:1357:chio.trust.scorecard-snapshot.v1
```

#### `chio.finding-status-operator-authorization.v1`

Generated-file lines: 4.

```text
spec/CHIO-PQ-1.md:1369:chio.finding-status-operator-authorization.v1
```

#### `chio.swarm.route-plan-receipt-signature.v1`

Generated-file lines: 6.

```text
spec/CHIO-PQ-1.md:1370:chio.swarm.route-plan-receipt-signature.v1
```

#### `chio.trace-observation.v1`

Generated-file lines: 9.

```text
spec/CHIO-PQ-1.md:1241:chio.trace-observation.v1
```

#### `chio.pheromone-transit-policy.v1`

Generated-file lines: 14.

```text
spec/CHIO-PQ-1.md:1246:chio.pheromone-transit-policy.v1
spec/CHIO_PHEROMONE.md:51:chio.pheromone-transit-policy.v1
spec/CHIO_PHEROMONE.md:209:chio.pheromone-transit-policy.v1
```

#### `chio.pheromone.relay-http-request.v1`

Generated-file lines: 0.

#### `chio.pheromone.relay-alert-assurance-export-manifest.v1`

Generated-file lines: 0.

#### `chio.pheromone.relay-alert-assurance-archive-package-manifest.v1`

Generated-file lines: 0.

#### `chio.pheromone.peer-directory-bundle.v1`

Generated-file lines: 13.

```text
spec/CHIO-PQ-1.md:1247:chio.pheromone.peer-directory-bundle.v1
```

#### `chio.federation.transport.iroh.peer-directory-bundle.v1`

Generated-file lines: 0.

#### `chio.iroh.revocation-signer-endorsement.v1`

Generated-file lines: 4.

```text
docs/adr/ADR-0014-iroh-federation-transport.md:60:chio.iroh.revocation-signer-endorsement.v1
spec/CHIO-PQ-1.md:1307:chio.iroh.revocation-signer-endorsement.v1
```

#### `chio.portable-agent-passport.v1`

Generated-file lines: 6.

```text
docs/protocols/PORTABLE-KERNEL-ARCHITECTURE.md:402:chio.portable-agent-passport.v1
spec/CHIO-PQ-1.md:1296:chio.portable-agent-passport.v1
spec/PROTOCOL.md:5493:chio.portable-agent-passport.v1
```

## 6. Facts the skeleton could not settle

- The schema ids signed by forwarded commands (`trust` exports and issues, `passport`, `cert generate`, `receipt checkpoint create`, `federation authority issue|checkpoint`) are in modules outside `dispatch/`; not read here.
- `pheromone.rs:129-148` (`relay tick --signing-key`) was not traced to its schema id.
- `finding/verified_fix.rs:219, 359` (`verify_static`) and `fixture_finding.rs` envelope ids were matched by body type name, not read in `chio-finding`.
- The replication anchor's schema id (`federation/replication.rs:30, 110`) is not visible in `dispatch/`.
- The schema ids signed inside `chio_pheromone_relay`, `chio_attest_buyer`, `chio_swarm_authority` helpers, the cage receipt, the compliance certificate and `GovernedApprovalToken` are not visible in `chio-cli`; they were not read in the helper crates.
- `src/cli/mcp/manifest.rs` (2 hits) and `src/cli/process_host/stop_control.rs` were not classified beyond the grep.
- `native_broker.rs:248` (role-table citation) was not re-read.
- Whether `src/passport.rs:1186-1197` signs `chio.portable-agent-passport.v1` or another OID4VCI credential was not read.
- `chio.portable-agent-passport.v1` is in 4.3 because 2.2 found portable signing key paths at `src/passport.rs:314-317, 1186-1197`. Whether they sign that id was not read, so its doc lines in section 5 may not belong here.
- `src/cli/dispatch/proof/export.rs:711` falls back to `Keypair::generate()` and signs the proof-room DSSE with a fresh key when no signer is set (2.1). No card in `cards/` was found to name this line.
- Every fixture generator (`src/cli/dispatch/proof/fixture*.rs`, fixed seeds) ships in the `chio` binary as `chio proof fixture`, with no Cargo feature gate (2.1).
- Which card writes `chio web3` (CR-8, proposed name `w6-deployment-promotion-approval`) relative to `w6-cli` is not set in the map.
