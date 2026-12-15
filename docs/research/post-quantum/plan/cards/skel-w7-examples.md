# skel-w7-examples: top-level examples/ and arena/

Skeleton by chio-docs, 2026-12-12, from origin/main 2949907fc5. Facts only; research adds design and tests.

Method: `git ls-tree` of `examples/` and `arena/` one level at a time, then `git grep` scoped to one example folder at a time. Strict pattern: `ed25519\|Ed25519\|SigningKey\|VerifyingKey\|Keypair\|nacl\|@noble\|signing_key\|sign_canonical\|verify_signature\|from_seed\|seed_hex\|seed_path\|seed-file\|signing-seed\|private_key\|privateKey\|generateKeyPair\|p256\|ecdsa\|ring::\|\.sign(\|\.verify(\|sign_wrapped\|verify_wrapped\|pk1\.\|cryptography\.hazmat\|ethers\|secp256k1`. Broad pattern (case-insensitive): `signature\|public_key\|publicKey\|trusted.*key\|authority.key\|_seed\|seed_file\|seed-file\|keypair\|signing\|verify`. Lock files, `design`, `assign` and `signal` hits were dropped. Deleted ids were counted with `git grep -c -F -f deleted-ids-clean.txt` per folder (155 ids from CHIO-PQ-1 section 9.34 on `project/pq-spec`).

## 1. Crates and example folders

`examples/` holds 44 folders plus `README.md`, `EXAMPLE_SURFACE_MATRIX.md` and `run-hello-smokes.sh`. `arena/` holds only `arena/scenarios/` (TOML scenarios; `rng_seed` is a PRNG seed, no keys, no signing): none found.

Workspace members (root `Cargo.toml:198-208`): `bilateral-invocation`, `chio-3vendor`, `cross-provider-policy`, `guards/enriched-inspector`, `guards/tool-gate`, `hello-a2a`, `hello-acp`, `hello-mcp`, `hello-tool`, `reference-swarm`, `otel-genai`. `composed-baseline` and `rust-runtime-consumer` declare their own `[workspace]`.

Folders with a crypto site (24):

| path | purpose | owning card |
|---|---|---|
| `examples/chio-3vendor` (Rust, `chio-three-vendor-example`) | "Deterministic Chio three-vendor buyer and auditor proof package"; fixture generator for `fixtures/` (122 JSON files, `fixtures/runtime-spine/verifier.seed`) | a8p edits `fixtures/verifier-report.json` only; a8a-3c lists `fixtures/negative-cases.json` and `fixtures/pheromone/negative-cases.json`; regeneration is wave 8 (cutover-wave-items line 13). Signing code: no card |
| `examples/bilateral-invocation` (Rust) | "Bilateral co-signed invocation demo with a partial local verifier over the resulting DSSE signature-slice envelope" | none |
| `examples/hello-a2a` (Rust) | "Example A2A edge wiring the chio-a2a-edge adapter with receipt-bearing task results" | none |
| `examples/hello-acp` (Rust) | "Example ACP edge wiring the chio-acp-edge adapter with capability-gated prompts" | none |
| `examples/hello-mcp` (Rust) | "Example MCP edge wiring the chio-mcp-edge adapter with receipt-bearing tool calls" | none |
| `examples/hello-tool` (Rust) | "Example Chio tool server exposing a simple greet tool" | none |
| `examples/otel-genai` (Rust, tests only) | "OpenTelemetry GenAI demo for Chio receipt and span lookup" | none |
| `examples/reference-swarm` (Rust and Python) | "An orchestrator and two workers driving the confined reference tools through Chio edges, with the swarm authority verifying the delegation before and after the run" | a7e (HTTP clients in `src/edge.rs`, `src/trust.rs` only). Signing: none |
| `examples/composed-baseline` (Rust, own workspace) | "A receiver-side composition of off-the-shelf parts (pinned peer identity, a signing policy engine, a replay table, a tool server) measured against the same corpora as the Chio cross-organization receiver"; depends on `chio-core-types` for Ed25519 on purpose (`Cargo.toml:25-29`) | a8c (`src/outcome_ledger.rs:243` only). Rest: none |
| `examples/rust-runtime-consumer` (Rust, own workspace) | Consumer copied outside the repo by the package assembler; depends on `chio-core`, `chio-kernel`, `chio-kernel-core`, `chio-store-sqlite`, `chio-swarm-authority` `=0.1.0` from registry `chio-preview` | none |
| `examples/internet-of-agents-web3-network` (Python, Next.js app) | Web3 service-order scenario; PyNaCl identities, Python receipt signer, offline verifier | a8a-3b (`internet_web3/clients.py`), a8h-2 (`scenario/lib.sh:144-160`), a8d (Solana mention only). Signing: none |
| `examples/internet-of-agents-incident-network` (Python) | Incident-response scenario; PyNaCl capability, delegation and approval signing | a8a-3b (`orchestrate.py`), a8h (`scenario/lib.sh`). Signing: none |
| `examples/agent-commerce-network` (Python) | Commerce scenario; declares `pynacl>=1.5.0` (`pyproject.toml:11`) but no file imports it | a8a-3b (`commerce_network/agents.py`), a8h-2. Signing: none (no site) |
| `examples/hello-receipt-verify` (shell, Python) | Offline `chio evidence verify` of a committed package against `verifier-trust.json`, which pins the key of `fixtures/kernel.seed` | a8a-3c lists `test_verify_artifacts.py`. Seed and trust file: none |
| `examples/hello-trust-control` (shell, Python) | Trust service smoke; `--kernel-seed-file` and `chio evidence verify` | a8a-3c (no change). Seed: none |
| `examples/hello-drogon` (shell) | Drogon sidecar smoke; makes a seed with `create_demo_signing_custody` and passes `--authority-seed-file` | a8a-3c, a8a-3d (presentation only). Seed: none |
| `examples/_shared` (shell) | `hello-http-common.sh`: `trust_authority_public_key`, `create_demo_signing_custody`, `issue_demo_capability` | a8a-3a/3b/3c/3d, a8a-6, a8h-2 touch the file for presentation. Key form and seed: none |
| `examples/hello-fastapi` (shell) | Reads the trust authority key into `CHIO_TRUSTED_ISSUER_KEY` (`smoke.sh:47, 59`) | a8a-3b. Key form: none |
| `examples/docker` (Python) | MCP demo entrypoint; checks keys against a 64-hex regex | a7c (README TLS line only). Key form: none |
| `examples/istio-ext-authz` (YAML) | Sidecar deployment with a placeholder `CHIO_SIGNING_KEY` secret | a8a-5 and a8a-3d (header only). Key placeholder: none |
| `examples/langchain` (Python) | Verifies `_meta.chioEvidence` with `chio.mcp.verify_mcp_result` against `CHIO_KERNEL_PUBLIC_KEY` | none |
| `examples/process-starter`, `examples/shared-resource-swarm`, `examples/mini-swe-recovery`, `examples/postgres-job-swarm`, `examples/repository-review` (Python) | Process-host demos; verify receipts by running `chio receipt verify --trusted-kernel-pubkey` | a7d (TLS certificates and `key.der` in postgres-job-swarm and mini-swe-recovery; RSA via openssl, TLS not signature). Receipt verify calls: none |
| `examples/eval-receipt-ingest` (Python) | METR ingest; writes a `test-sha256` placeholder signature (a SHA-256 digest, not a signature) and runs `chio-eval-receipt verify-fixture` | none |

Folders with no crypto site under both patterns: `anthropic-sdk`, `cognition-market-pilot` (README says the market signing key; no key code in the folder), `cross-provider-policy`, `funded-work-model` (`InvalidSignature` revert strings in `claim-traces.json`; README says "no signatures"), `governed-x402-sim`, `guards`, `hello-chi`, `hello-django`, `hello-dotnet`, `hello-elysia`, `hello-express`, `hello-fastify`, `hello-openapi-sidecar`, `hello-spring-boot`, `openai-compatible`, `policies`, `tee-sidecar`, `arena/scenarios`.

## 2. Crypto sites on origin/main

### examples/chio-3vendor (signing code in `src/commands.rs`; `src/lib.rs` re-exports `chio_attest_loopback::*`)

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/commands.rs:174-175` | key-gen, sign | `Keypair::from_seed(&[42; 32])`, `SignedExportEnvelope::sign` (`--sign-transit-policy`) | `PHEROMONE_TRANSIT_POLICY_SCHEMA` (`chio.pheromone-transit-policy.v1`, deleted) |
| `src/commands.rs:249-253` | key-gen, verify | `Keypair::from_seed(&[42; 32])`, `verify_package` (from `chio_attest_loopback`) | proof package |
| `src/commands.rs:314-315` | key-load (write) | `signing_keys_json(&authority_signing_keys_document())` to `local-signing-keys.json`; `write_private_file` `:344` | none |
| `src/commands.rs:371-374` | key-gen | `Keypair::from_seed` seeds 31 (passport), 11 (buyer kernel), 41 (verifier), 42 (runtime issuer) | none |
| `src/commands.rs:403` | sign | `sign_deposit` (`chio_pheromone`) | `PHEROMONE_DEPOSIT_SCHEMA` (`chio.pheromone-deposit.v1`, deleted) |
| `src/commands.rs:497`, `:618` | verify | `verify_pheromone_gossip_frame` | `PHEROMONE_GOSSIP_SCHEMA` |
| `src/commands.rs:584-593` | sign | `SignedExportEnvelope::sign`, trusted `[runtime_issuer_key.public_key()]` | transit policy (deleted) |
| `src/commands.rs:787-793` | sign | `Keypair::sign_wrapped` | `PHEROMONE_OBSERVATION_COST_VERIFIER_ROOT_SCHEMA` (deleted) |
| `src/commands.rs:829-832` | sign | `sign_wrapped` | same (deleted) |
| `src/commands.rs:909-911` | sign | `verifier_key.sign_wrapped` | `PHEROMONE_OBSERVATION_COST_STATEMENT_SCHEMA` (deleted) |
| `src/commands.rs:927-928` | hash-for-id | `sha256_hex(deposit.signature.to_hex())` (`deposit_signature_sha256`) | cost leaf |
| `src/commands.rs:965-977` | key-gen | `Keypair::from_seed` seeds 9 (issuer), 21, 22 (relay peers) | none |
| `src/commands.rs:995`, `:1012`, `:1076` | sign | `sign_relay_directory` to `sign_peer_directory_bundle` (`chio_pheromone_relay`) | `chio.pheromone.peer-directory-bundle.v1` (deleted) |
| `fixtures/runtime-spine/verifier.seed` | key-load | committed seed file | none |
| `fixtures/**/*.json` (122 files) | signed fixtures | output of `generate-chio-three-vendor-fixtures` | see section 4 |

### examples/bilateral-invocation

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/lib.rs:48-49` | key-gen | `Keypair::generate()` (origin, tool host) | none |
| `src/lib.rs:66-74` | key-load | `PeerPinSet`, `PinnedPeer { public_key }` | none |
| `src/lib.rs:107-110` | sign | `InProcessCoSigner::new(.., kp_tool_host.public_key(), ..)` | DSSE co-signing |
| `src/lib.rs:142` | sign, verify | `execute_local_bilateral_invocation_fixture` (`chio_federation`) | bilateral DSSE |
| `src/lib.rs:146-148` | key form | `public_key().to_hex()` | none |
| `src/lib.rs:191` | sign | `ChioReceipt::sign(body, kp)` | `chio.receipt.v1` |

### examples/hello-a2a, hello-acp (same shape)

| site | kind | API or type | schema id |
|---|---|---|---|
| `hello-a2a/src/lib.rs:21-22`; `hello-acp/src/lib.rs:21-22` | key-gen | `Keypair::from_seed(&[75; 32])`, `&[74; 32]` | none |
| `hello-a2a/src/lib.rs:90-92`; `hello-acp/src/lib.rs:85-87` | key-gen | `Keypair::generate()`, `ca_public_keys` | none |
| `hello-a2a/src/lib.rs:139`; `hello-acp/src/lib.rs:135` | key form | `public_key().to_hex()` in manifest | `chio.manifest.v1` |
| `hello-a2a/src/lib.rs:145`; `hello-acp/src/lib.rs:141` | sign | `chio_manifest::sign_manifest` | `chio.manifest.v1` (`TOOL_MANIFEST_SCHEMA`) |
| `hello-a2a/src/lib.rs:147`; `hello-acp/src/lib.rs:143` | verify | `registry.register_public_only(signed, &signer.public_key(), ..)` | `chio.manifest.v1` |
| `hello-a2a/src/lib.rs:155, 180`; `hello-acp/src/lib.rs:151, 176` | key-gen | agent `Keypair::generate()`, `agent_id = public_key().to_hex()` | none |
| `hello-a2a/Cargo.lock:196-568`, `hello-acp/Cargo.lock` same lines, `hello-mcp/Cargo.lock:181-553` | dependency | `ed25519-dalek`, `ed25519` in a per-member lock file | none |

### examples/hello-mcp

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/lib.rs:95`, `:130` | key-gen | manifest `Keypair::generate()`, `public_key().to_hex()` (no `sign_manifest` call) | `chio.manifest.v1` |
| `src/lib.rs:73`, `:135` | key-gen | kernel authority `Keypair::generate()` into `KernelConfig` | none |
| `src/lib.rs:139, 165` | key-gen | agent `Keypair::generate()`, `agent_id` hex | none |

### examples/hello-tool

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/lib.rs:100-101` | key-gen | `Keypair::generate()`, `public_key().to_hex()` into `NativeChioServiceBuilder` | none |
| `src/lib.rs:135` | sign | `chio_manifest::sign_manifest` | `chio.manifest.v1` |
| `src/lib.rs:218-221` (test) | key-gen, sign | same | `chio.manifest.v1` |

### examples/otel-genai

| site | kind | API or type | schema id |
|---|---|---|---|
| `tests/support/mod.rs:115` | key-gen | `signing_keypair: Keypair::generate()` | none |
| `tests/bidirectional_lookup.rs:34` | verify | `receipt.verify_integrity_embedded_key()` | `chio.receipt.v1` |

### examples/rust-runtime-consumer

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/main.rs:52-53` | key-gen | `Keypair::from_seed(&[39; 32])` ("demonstration data", `:2`) | none |
| `src/main.rs:89-91`, called `:146, 154, 176` | verify | `receipt.kernel_key != key().public_key()`, `verify_integrity_embedded_key()` | `chio.receipt.v1` |
| `src/main.rs:103-123` | key-gen | agent `Keypair::generate()`, `agent_id` hex | none |

### examples/reference-swarm

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/authority.rs:117` | key-gen | `Keypair::generate()` | none |
| `src/authority.rs:186` | sign | `sign_swarm_task_graph` (`chio_swarm_authority`) | `chio.swarm.task-graph.v1` |
| `src/authority.rs:215` | sign | `sign_swarm_delegation_witness_hop` | `chio.swarm.delegation-witness-hop-signature.v1` |
| `src/authority.rs:244` | sign | `sign_swarm_route_plan_receipt` | `chio.swarm.route-plan-receipt.v1` |
| `src/authority.rs:269`, `:510` | sign | `sign_swarm_continuation_token` | `chio.swarm.continuation-token.v1` |
| `src/authority.rs:320` | sign | `sign_swarm_join_receipt` | `chio.swarm.join-receipt.v1` |
| `src/authority.rs:333`, `:507` | sign | `sign_swarm_revocation_epoch` | `chio.swarm.revocation-epoch.v1` |
| `src/authority.rs:359`, `:378-447`, `:523` | sign | `sign_terminal_receipt` to `sign_swarm_terminal_graph_receipt` | `chio.swarm.terminal-graph-receipt.v1` |
| `src/authority.rs:460` | verify | `verify_swarm_authority_bundle(&bundle, &self.trusted_keys())` | swarm bundle |
| `src/scenarios/budget_receipts.rs:31` | verify | `receipt.verify_integrity_embedded_key()` | `chio.receipt.v1` |
| `src/scenarios/budget_receipts/tests.rs:7` | key-gen | `Keypair::from_seed(&[19; 32])` | none |
| `process_native_observation.py:58-64, 77-83` | verify (CLI) | `chio receipt verify --trusted-kernel-pubkey <name>-receipt.pub`; reads `trusted_signer_public_key` | `chio.receipt.v1` |
| `process_matrix_evidence.py:563-596, 766-854` | verify (CLI) | `verify_bundle(chio, artifact, trusted_pins)` | not read |

### examples/composed-baseline (Ed25519 used as the comparison baseline)

| site | kind | API or type | schema id |
|---|---|---|---|
| `src/scenario.rs:60-63, 78-81` | key-gen | `Keypair::from_seed` (`[0x11..0x44; 32]`: buyer SVID, buyer issuer, vendor decision, adversary) | none |
| `src/scenario.rs:297` | sign (JWS) | `JoseHeader::ed25519("buyer-issuer-2026")` | none |
| `src/scenario.rs:352` | sign | `signer.sign(&bytes)` (channel signature) | none |
| `src/jose.rs:141` | verify | `PublicKey::verify_strict` over the JWS signing input | none |
| `src/jose.rs:148-152` | sign | `sign_compact`, `Keypair::sign` (EdDSA compact JWS) | none |
| `src/request.rs:188`, `:263-273` | sign | `JoseHeader::ed25519`, `sign_compact` access token | none |
| `src/receiver.rs:296` | sign | `signing_key.sign(record_json)` | none |
| `src/receiver.rs:406` | verify | `peer.svid_key.verify_strict` | none |
| `src/receiver.rs:488` | verify | JWS `.verify(&peer.issuer_key)` | none |
| `src/outcome_ledger.rs:135` | verify | `verify_strict(&canonical, &evidence.signature)` | none |
| `src/outcome_ledger.rs:243` | key-gen, hash-for-id | `sha256_hex(Keypair::generate().public_key().to_hex())` (a8c) | none |
| `src/bin/run_composed_baseline.rs:202` | report text | "Ed25519 and RFC 8785 canonical JSON" | none |
| `tests/receiver_owned_issuer.rs:21, 46, 71, 85` | key-gen, sign | `Keypair::from_seed(&[0x55; 32])`, `JoseHeader::ed25519` | none |

### examples/internet-of-agents-web3-network (Python, PyNaCl)

| site | kind | API or type | schema id |
|---|---|---|---|
| `pyproject.toml:8` | dependency | `pynacl>=1.5.0` | none |
| `internet_web3/capabilities.py:9-10, 28-36` | key-gen | `nacl.signing.SigningKey(sha256("<ns>:<name>:seed"))` (`Identity.deterministic`) | none |
| `internet_web3/capabilities.py:40-47` | key form | hex verify key, `"identity_scheme": "ed25519"`, `seed_hex` | none |
| `internet_web3/capabilities.py:50` | sign | `SigningKey.sign(_canonical(body))` | none |
| `internet_web3/capabilities.py:95, 117, 127` | sign | capability and delegation link `signature` | capability token, delegation link (shape only) |
| `internet_web3/approval.py:45` | sign | `treasury_identity.sign(decision_body)` | none |
| `internet_web3/identity.py:148, 186` | sign | passport `signature`, presentation `holderSignature` | none |
| `internet_web3/subcontracting.py:63, 84` | sign | same for the subcontractor | none |
| `internet_web3/scenario.py:1056-1057` | sign | `identities["settlement-agent"].sign({"dispatch": ..})` inside the dispatch | `chio.web3-settlement-dispatch.v1` (deleted; `scenario.py:981`) |
| `internet_web3/chio_cli.py:14-15, 70-81` | key-load, sign | `_write_seed`, `SigningKey(bytes.fromhex(seed_hex))`, `_sign_json` | none |
| `internet_web3/chio_cli.py:135-142`, called `:277` | sign | `_sign_chio_receipt`: Ed25519 over canonical `{"id", "body"}` in Python | receipt (no wrapper seen) |
| `internet_web3/chio_cli.py:194` | key-gen | `_sign_json(issuer_seed, {"seed": "history"})` to get a public key | none |
| `internet_web3/chio_cli.py:367, 381, 425, 499, 511, 588, 660` | key-load | `--signing-seed-file`, `--holder-seed-file`, `--authority-seed-file` passed to `chio` | none |
| `internet_web3/verify.py:9-11, 190-192` | verify | `nacl.signing.VerifyKey(..).verify` | none |
| `internet_web3/verify.py:268, 289` | verify | capability root and last delegation link | none |
| `internet_web3/verify.py:521, 527` | verify (schema check) | schema string comparison | `chio.web3-settlement-dispatch.v1`, `chio.web3-settlement-execution-receipt.v1` (deleted) |
| `scenario/lib.sh:25-34` | key-gen | inline Python `SigningKey(seed).verify_key` hex | none |
| `scenario/lib.sh:93, 104, 115, 127` | key-load | `--authority-seed-file` (operator, provider, subcontractor, federation) | none |
| `app/tests/fixtures/good-bundle/**` (201 files) | signed fixtures | committed scenario output; e.g. `contracts/web3-settlement-dispatch.json:100`, `web3-settlement-receipt.json:101, 162` | deleted web3 ids |

### examples/internet-of-agents-incident-network (Python, PyNaCl)

| site | kind | API or type | schema id |
|---|---|---|---|
| `incident_network/capabilities.py:11-13` | dependency | `nacl.signing.SigningKey, VerifyKey` | none |
| `incident_network/capabilities.py:30-37` | key form, sign | hex `verify_key`, `seed`, `SigningKey.sign(_canonical(body))` | none |
| `incident_network/capabilities.py:47` | key-gen | `SigningKey.generate()` (`gen_identity`) | none |
| `incident_network/capabilities.py:50-51` | key-load | `SigningKey(seed_hex, encoder=HexEncoder)` (`from_seed`) | none |
| `incident_network/capabilities.py:56-58` | verify | `VerifyKey(pk_hex).verify` (`verify_sig`) | none |
| `incident_network/capabilities.py:124, 135, 166` | sign | delegation link, capability, approval token | none |
| `incident_network/capabilities.py:170-175` | verify | `verify_approval` | none |
| `incident_network/verify.py:80, 103, 159` | verify | capability, delegation chain, approval | none |
| `orchestrate.py:153`, `:294-295` | key-gen, key transport | `gen_identity` per agent; `provider_coordinator_seed_hex` sent in a request payload | none |
| `services/coordinator.py:31, 72-74` | key-load | seed hex from the request payload, `from_seed` | none |
| `services/approval.py:32, 44` | key-load | `from_seed` for the approver | none |
| `services/executor.py:119` | verify | `verify_approval` | none |

### Key-form, seed-file and CLI-verify sites (no in-folder signing)

| site | kind | API or type | schema id |
|---|---|---|---|
| `examples/_shared/hello-http-common.sh:104-119` | key-gen | `create_demo_signing_custody`: `secrets.token_hex(32)` seed file, mode 0600 | none |
| `examples/_shared/hello-http-common.sh:64-83` | key-load | `trust_authority_public_key` reads `publicKey` from the trust service | none |
| `examples/_shared/hello-http-common.sh:142` | key form | `"subjectPublicKey": "00" * 32` (32-byte placeholder) | capability issue request |
| `examples/hello-drogon/smoke.sh:61-62, 88, 100-102` | key-gen, key-load | `create_demo_signing_custody`, `CHIO_TRUSTED_ISSUER_KEY`, `--authority-seed-file` | none |
| `examples/hello-fastapi/smoke.sh:47, 59` | key-load | `CHIO_TRUSTED_ISSUER_KEY` | none |
| `examples/hello-trust-control/smoke.sh:102, 121-125` | key-load, verify (CLI) | `--kernel-seed-file`, `chio evidence verify` | `chio.evidence_export_manifest.v1` (`verify_artifacts.py:159`) |
| `examples/hello-receipt-verify/fixtures/kernel.seed` | key-load | committed kernel seed | none |
| `examples/hello-receipt-verify/verifier-trust.json:3` | key-load | `kernel_keys` pin (`chio.verifier-trust.v1`) | none |
| `examples/hello-receipt-verify/smoke.sh:20, 31` | verify (CLI) | `chio evidence verify --trust` | evidence export |
| `examples/hello-receipt-verify/verify_artifacts.py:105-109` | key-load | requires non-empty `kernel_keys` | none |
| `examples/hello-receipt-verify/fixtures/minimal-evidence/*` | signed fixtures | `export-envelope.json:8` signature (128 hex), `capability-lineage.ndjson:1` subject key hex, receipts | evidence export, `chio.receipt.v1` |
| `examples/docker/mcp_demo_entrypoint.py:24, 49-57, 60-71` | key form | `PUBLIC_KEY = re.compile(r"[0-9a-f]{64}")`; "is not a lowercase Ed25519 public key" (`:51`) | none |
| `examples/docker/mcp_demo_entrypoint.py:187-189, 225, 256` | key-load | `manifest-public-key`, `cage-policy-signer`, authority key | none |
| `examples/istio-ext-authz/00-chio-sidecar-deployment.yaml:106-110, 202-204` | key-load | `CHIO_SIGNING_KEY` secret, `"REPLACE_WITH_ED25519_SIGNING_KEY"` (base64) | none |
| `examples/langchain/run.py:9, 50-53, 82-84` | verify (SDK) | `chio.mcp.verify_mcp_result(.., trusted_signers=[kernel_public_key])`, hex `CHIO_KERNEL_PUBLIC_KEY` | receipt |
| `examples/process-starter/run.py:263-266` | verify (CLI) | `chio receipt verify --trusted-kernel-pubkey` | `chio.receipt.v1` |
| `examples/shared-resource-swarm/run.py:325-328`, `probe_dispatch.py:173-176`, `qualify_native.py:157-160`, `qualify_ownership.py:160, 184-186, 232-235, 252` | verify (CLI) | same; `qualify_ownership.py` asserts a wrong trusted key is refused | `chio.receipt.v1` |
| `examples/mini-swe-recovery/check_authorization.py:76-92` | verify (CLI) | same | `chio.receipt.v1` |
| `examples/postgres-job-swarm/host.py:159-170` (called `live.py:288`, `qualify.py:261`, `qualify_claim_loss.py:233`) | verify (CLI) | same | `chio.receipt.v1` |
| `examples/repository-review/adaptive/qualification_checks.py:138-141` | verify (CLI) | same | `chio.receipt.v1` |
| `examples/repository-review/adaptive/qualification_checks.py:153` | key-load | `SELECT seed_hex FROM process_delegation_keys` (checks seeds do not leak) | none |
| `examples/eval-receipt-ingest/metr/ingest.py:77-78, 82-84` | placeholder sign, verify (CLI) | `"kind": "test-sha256"` SHA-256 digest as signature; `chio-eval-receipt verify-fixture` | eval bundle |

TLS only, not signatures (owned by a7d): `examples/postgres-job-swarm/resources.py:126` and `examples/mini-swe-recovery/broker_campaign.py:290` `private_key_file` `key.der`.

Site count: about 140 rows above (chio-3vendor 15, bilateral-invocation 6, hello-a2a/acp 7 paired, hello-mcp 3, hello-tool 3, otel-genai 2, rust-runtime-consumer 3, reference-swarm 13, composed-baseline 13, web3-network 20, incident-network 12, key-form and CLI 23, plus committed fixture sets).

## 3. cutover-wave-items.md entries naming these folders

- Line 10 to 13, heading item "**Workflow receipt carries no kernel signature**" (section "## Items", line 5). Line 13: "**Wave 8**: regenerate `spec/schemas/signed-artifact-examples/chio.workflow-receipt.v1/captured-1.json` to `captured-4.json`, `crates/trust/chio-attest-loopback/fixtures/*.json`, `examples/chio-3vendor/fixtures/*.json` and the BBS fixtures over a workflow receipt."
- Line 15 to 22, item "**Delete four federation export ids**". Line 22: "No match under ... `examples`, ..." (no example work for these four ids).
- MASTER-PLAN section 6, wave 7 row: "`sdks/`, `fuzz/`, `formal/`, `tests/`, `examples/`"; wave 8 row: regenerated vectors and fixtures.
- No other entry names `examples/` or `arena/`.

## 4. Role-table ids

Role-table ids whose sign or verify site is in these folders. The role tables cite crate sites; the examples are callers. Roles from `w1b-keyset-roles-seal.md` section 3.4 and `role-table-ruled.md`.

- `chio.receipt.v1`, Receipt: sign `bilateral-invocation/src/lib.rs:191`; verify `otel-genai/tests/bidirectional_lookup.rs:34`, `rust-runtime-consumer/src/main.rs:89-91`, `reference-swarm/src/scenarios/budget_receipts.rs:31`, and the CLI verify calls in section 2. Python signing in `internet-of-agents-web3-network/internet_web3/chio_cli.py:135-142`.
- `chio.manifest.v1`, Manifest: sign `hello-a2a/src/lib.rs:145`, `hello-acp/src/lib.rs:141`, `hello-tool/src/lib.rs:135, 221`; verify `hello-a2a/src/lib.rs:147`, `hello-acp/src/lib.rs:143`.
- Swarm ids, Swarm: `chio.swarm.task-graph.v1`, `.continuation-token.v1`, `.join-receipt.v1`, `.route-plan-receipt.v1`, `.terminal-graph-receipt.v1`, `.revocation-epoch.v1`, `chio.swarm.delegation-witness-hop-signature.v1` (`role-table-ruled.md:216`): sign `reference-swarm/src/authority.rs:186-523`; verify `:460`.
- `chio.bilateral.dsse-cosigning.v1`: a message tag, not a signed id (w1b section 3.4, FederationIdentity row); co-signing at `bilateral-invocation/src/lib.rs:107-142`.
- `chio.pheromone.query-report.v1`, `chio.runtime.peer-weights.v1`, `chio.runtime.verifier-trust-bundle.v1`, OperatorConfig: named by `chio-3vendor` fixtures (`fixtures/pheromone/query-report.json`, `peer-weights.json`, `fixtures/verifier-trust-bundle.json`); the writer lines were not read.

Deleted ids (CHIO-PQ-1 section 9.34) whose code lives here:
- delete: `chio.pheromone-deposit.v1` (`examples/chio-3vendor/src/commands.rs:403`; fixtures `fixtures/pheromone/deposit.json:2`, `gossip-batch.json:9`)
- delete: `chio.pheromone-transit-policy.v1` (`examples/chio-3vendor/src/commands.rs:174-175, 584-593`; `fixtures/pheromone/transit-policy.json:129`)
- delete: `chio.pheromone-observation-cost-verifier-root.v1` (`examples/chio-3vendor/src/commands.rs:787-793, 829-832`; `transit-policy.json:32`)
- delete: `chio.pheromone-observation-cost-statement.v1` (`examples/chio-3vendor/src/commands.rs:909-911`; `deposit.json:26`, `gossip-batch.json:33`)
- delete: `chio.pheromone.peer-directory-bundle.v1` (`examples/chio-3vendor/src/commands.rs:995, 1012, 1076`; `fixtures/pheromone/relay/peer-directory-bundle.json:2, 4`, `peer-directory-candidate.json:2, 4`, `peer-directory-state.json:8, 10`)
- delete: `chio.pheromone.relay-alert-assurance-export-manifest.v1` (`examples/chio-3vendor/fixtures/pheromone/relay/alert-assurance/export-bundle/manifest.json:1`; no writer in `src/commands.rs`)
- delete: `chio.attest.selective-disclosure-proof.v1` (`examples/chio-3vendor/fixtures/selective-disclosure-proof.json:2`, `buyer-auditor-proof-package.json:507`; written through `chio_attest_loopback`, `--keep-disclosure`)
- delete: `chio.web3-settlement-dispatch.v1` (`examples/internet-of-agents-web3-network/internet_web3/scenario.py:981, 1056-1057`, `verify.py:521`; `app/tests/fixtures/good-bundle/contracts/web3-settlement-dispatch.json:100`, `web3-settlement-receipt.json:101`)
- delete: `chio.web3-settlement-execution-receipt.v1` (`examples/internet-of-agents-web3-network/internet_web3/scenario.py:1086`, `verify.py:527`; `web3-settlement-receipt.json:162`)

`role-table-questions.md:10`: "Five ids are verified in production, and nothing in `crates`, `sdks`, `tools` or `scripts` signs them. The only signers are `examples/` and the fixtures in `examples/chio-3vendor/fixtures/pheromone/`." Lead ruling Q-A (`role-table-ruled.md:381`) deletes the five under D2, with `chio pheromone receive` and the relay setup.

Not in scope, for the record: `role-table-ruled.md:111` and `:360` cite `examples/revocation_catchup.rs` and `examples/*` of `crates/trust/chio-federation-transport-iroh/`; those are crate examples, owned by w4i (`w4i-iroh-peer-auth.md:165, 169`).

## 5. Doc references

No line of `deleted-id-doc-references.md` is under `examples/` or `arena/`; the list covers `spec/` and `docs/` only. Lines tied to features these examples exercise:
- Pheromone transit (chio-3vendor): `spec/CHIO_PHEROMONE.md` (10 lines); `docs/architecture/CHIO_FINAL_ARCHITECTURE.md:652, 689, 695`; `spec/schemas/chio-pheromone/v1/*` and `spec/schemas/signed-artifact-examples/chio.pheromone-transit-policy.v1/captured-1.json` to `captured-6.json`.
- Web3 settlement (web3-network): `docs/standards/CHIO_WEB3_SETTLEMENT_DISPATCH_EXAMPLE.json`, `CHIO_WEB3_SETTLEMENT_RECEIPT_EXAMPLE.json` (5), `CHIO_WEB3_PROFILE.md` (4), `CHIO_SETTLE_PROFILE.md` (1); `spec/schemas/chio-web3/v1/settlement-dispatch.schema.json`, `settlement-execution-receipt.schema.json`.
- Selective disclosure (chio-3vendor): `spec/schemas/chio-attest/v1/selective-disclosure-proof.schema.json`.

## 6. Facts the skeleton could not settle

- The brief cites CHIO-PQ-1 section 9.36 for deleted ids; on `project/pq-spec` the section is 9.34 ("### 9.34 Deleted ids", line 1201).
- Which code writes `examples/chio-3vendor/fixtures/pheromone/relay/alert-assurance/**` (92 relay files); `src/commands.rs` has no `alert` match.
- Which writer produces `fixtures/runtime-spine/*` and whether `verifier.seed` is read by the generator.
- Whether `chio-3vendor` is regenerated by `cargo xtask regen-signed` (a4) or only by its own `generate-chio-three-vendor-fixtures` binary.
- Whether `internet_web3/chio_cli.py:135-142` (Python receipt signer with no signing wrapper visible) produces receipts that `chio` accepts, and what reads them.
- Whether `rust-runtime-consumer` (registry `chio-preview`, `=0.1.0`) is built in CI, and which preview version the cutover publishes for it.
- Whether the per-member `Cargo.lock` files in `hello-a2a`, `hello-acp`, `hello-mcp` are used by any CI job (cargo ignores them inside the workspace).
- `agent-commerce-network` declares `pynacl` with no importer; whether anything else in the folder needs it.
- Whether `cognition-market-pilot` reaches a signing key through the SDKs (README line 6, 86); no key code in the folder.
- The schema ids of `hello-receipt-verify/fixtures/minimal-evidence/export-envelope.json` and the receipts inside; the files were not parsed.
- The `process_matrix_evidence.py` bundle format and what `trusted_pins` holds.
- Python and TypeScript ML-DSA-87 libraries for the PyNaCl examples: none exists in these folders; the SDK cards' verifier is not yet named here.
