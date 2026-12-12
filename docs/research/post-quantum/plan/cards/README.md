# Task cards

One card per unit of work a single author can finish on one branch. `MASTER-PLAN.md` in the parent folder governs; a card never overrides it. If a card and the plan disagree, stop and ask the plan steward.

Authors write complete code, tests and docs in one pass with no local build loop. The build lane runs the acceptance commands in batches and returns failures.

## House rules for every card

- No backward compatibility: no dual readers, no feature flags that keep an old path, no deprecated aliases, no migration code for old data.
- Fail closed: an unknown key, schema, label or encoding is an error, never a fallback.
- No em dashes in code, comments or docs.
- No tree-wide scans. Search inside one named folder, or use `git grep <pattern> origin/main -- <path>`.
- No cargo builds on the Mac.
- Deleting or renaming a guarded regression test needs `#2054` cited on the same line that names the file, per `scripts/check-regression-tests.sh`.
- Only the wave-8 worker regenerates baselines, manifests and hashes, unless the card says otherwise.
- arc is public. Nothing sensitive goes in a commit, issue or PR.

## Card format

Every card has these sections, in this order.

1. **Goal.** Two or three sentences. What is true on the branch when the card is done.
2. **Branch.** `pq/<item>`, and the branch it starts from.
3. **Files and crates.** Exact paths, re-checked on arc `origin/main`. For each: what changes. Grouped by crate.
4. **Plan corrections that apply.** The rows of master plan section 12 and the rulings of section 5 that bear on this card.
5. **Dependencies and overlaps.** Cards that must merge first; files shared with another card and which card owns each.
6. **Must not change.** Behaviour, files and formats that stay as they are.
7. **Tests.** Tests to add, with file and name. Tests to delete, each with `#2054`.
8. **Acceptance evidence.** The exact commands the build lane runs, and what each must print.
9. **Unverified.** Any path or fact in the card that was not checked on `origin/main`.

## Rule for every card: the lockfile pins

Main pins the sha256 of `Cargo.lock` in `scripts/check-security-ci-contract.py` (line 104), in `deploy/docker/Dockerfile.security-evidence-runner` (line 88) and in `docs/formal/COVERAGE.md`, which `cargo xtask gen proof-coverage` writes and which also hashes the list of workspace `.rs` files. Any branch that changes `Cargo.lock`, or adds or removes a workspace `.rs` file, re-pins all three on the build lane, runs `cargo xtask gen proof-coverage` last, and must pass `python3 scripts/check-security-ci-contract.py`. This applies whether or not the card names the files. Lock-changing PRs merge one at a time; the next one rebases and re-pins. Agreed order on 2026-12-11: a8d, a8c, a8e, a6, a1a, a2. Cards that do not change the lock (a3, a4, a8a-4) merge when green.

## Index

| Card | Item | Status |
|---|---|---|
| `freeze-README.md` | Body freeze: rules for every family, shared step (encodings table, example harness), commands, tranche list, tranche 2 plan in wave order, shared steward items and blockers | Tranche 1, lead diff review and implementation gates pending |
| `f1-key-log.md` | Freeze tranche 1 (M): key-log bodies and envelopes per the w2a ruling; key-authorization body; `log_id` binds the log's role; body-only chain, checkpoint and activation identities; time anchor with one kind; `sealed_heads` held | Tranche 1, lead diff review and implementation gates pending |
| `f1-quorum.md` | Freeze tranche 1 (M): new `quorum/` schemas (certificate, roster, roster link, acceptance, epoch and slot checkpoints); the four key-log leaf domains; FROST files left for w2d | Tranche 1, lead diff review and implementation gates pending |
| `f1-kernel-artifacts.md` | Freeze tranche 1 (M): capability token (`keys` table, closed attenuations), delegation link, root bindings, receipt (`signer`, no BBS, no `disclosure`), kernel checkpoint envelope | Tranche 1, lead diff review and implementation gates pending |
| `f1-approval.md` | Freeze tranche 1 (S): governed approval token, threshold proposal, verified approval set; `KeyId` signers; body-only proposal identity | Tranche 1, lead diff review and implementation gates pending |
| `f1-seal.md` | Freeze tranche 1 (S): `chio.seal.key-delegation.v1` and `chio.seal.operator-enrolment.v1`; exact scope sets per seal-key class | Tranche 1, lead diff review and implementation gates pending |
| `f2-secret-broker.md` | Freeze tranche 2 (wave 5, `chio-secret-broker`, native broker): 12 ids (SecretBroker 7, AuditRunner, Dispatch 2, Capability, Subject); `signerKey` to `signer` KeyId; new `audience` on authority request and register-attempt authorization; signed-bytes digests and the admin `operation_id` defect (F6) | Final per author; not yet reviewed by the steward |
| `f2-trust-service-capability.md` | Freeze tranche 2 (wave 5, trust-service authority key): 20 TrustServiceAttestation and 9 Capability ids (15 `chio.market.*`, 9 `chio.credit.*`, underwriting 2, appraisal 2, behavioral feed); embedded signed artifacts replaced by body-digest references (S-TS1); floats to basis points | Final per author; not yet reviewed by the steward |
| `f2-control-plane-registry.md` | Freeze tranche 2 (wave 5, `chio-control-plane`, `chio-store-sqlite`): 17 surviving ids (discovery, portable reputation, registry and governance, passport revocation root, certify check, attestation evidence, cluster peer); D5 signing paths that stop; readiness probe removed, enterprise migration under OperatorConfig | Final per author; not yet reviewed by the steward |
| `f2-edge-guards.md` | Freeze tranche 2 (wave 4 and `chio-mcp-remote`): 8 ids (http receipt, compliance certificate, three MCP ids, wasm module, tool manifest, Bedrock IAM principals); anchor discovery artifact: delete recommended | Final per author; not yet reviewed by the steward |
| `f2-cli-operator-config.md` | Freeze tranche 2 (wave 6, `chio-cli`): 6 ids frozen (container launch, swarm profile, cage launch policy, verifier trust bundle, model card, deployment promotion approval); 3 pheromone runtime ids removed at cutover | Final per author; not yet reviewed by the steward |
| `f2-proof-bundles.md` | Freeze tranche 2 (wave 5, proof and workflow): 2 ProofBundleIssuer ids, 5 unsigned transaction bodies, workflow vendor gate and 4 risk removals | Final per author; not yet reviewed by the steward |
| `f2-commerce-finding.md` | Freeze tranche 2 (waves 5 and 6, platform finding and commerce signers): 5 `chio.finding.*` ids frozen; 29 placed in another tranche (economy library bodies); 5 unsigned commerce bodies and 26 removal targets | Final per author; not yet reviewed by the steward |
| `a1a-delete-floors-features.md` | A1: floors, backends, features | Released; `pq/a1a` in progress |
| `a8ab-receipt-admission-enrolled-kernel-keys.md` | PHASE A FAST-TRACK on main: receipt admission, replication and every consumer require enrolled kernel keys; signed feeds and checkpoints re-verify each receipt | Steward card 2026-12-12, lead-approved scope; released, jumps the merge queue |
| `a8ac-evidence-import-operator-trust.md` | Phase A fast-track (a8ab priority): evidence import verifies only under operator-configured trust; stored shares used only while trusted | Steward-written 2026-12-12 under the lead's pre-ruling; released |
| `a8ad-sdk-example-key-hygiene.md` | Phase A fast-track: delete chio-bedrock's MAC receipt verifier (public constant key) and the example that sends a seed over HTTP | Steward-written 2026-12-12; released |
| `a8ae-capability-restrictions-fail-closed.md` | Phase A fast-track (lead ruling): every enforcement point enforces or refuses each capability restriction; unknown means deny | Steward-written 2026-12-12 from a read-only survey; lead-approved; split a8ae-1 (URGENT, HTTP delegation links and limits), a8ae-2 (kernel-core), a8ae-3 (webhook and SDKs); released in that order |
| `a8ag-2-rusqlite-revendor-sqlite-3-54.md` | Phase A HIGH (MAIN-GREEN): test retaining rusqlite 0.39 with libsqlite3-sys 0.39 first, SQLite 3.54 (RUSTSEC-2026-0459) | Steward-written 2026-12-12 (lead-approved); released |
| `a8ah-unmaintained-crates.md` | Phase A low (MAIN-GREEN): a8ah-1 jwt via oci-distribution (first), a8ah-2 chrono and chrono-tz (M), a8ah-3 humantime via opentimestamps, a8ah-4 pin-utils | Steward-written 2026-12-12; released at low priority |
| `a8ag-3-rusqlite-0-41-connection-guards.md` | Phase A medium (MAIN-GREEN): rusqlite 0.41 with per-connection step-budget and authorizer guards (arm and disarm a shared cell, poisoned refuses), from fb062950da | Steward-written 2026-12-12; released |
| `a8ai-rust-hygiene-allowlist-split.md` | Phase A low (MAIN-GREEN): split the 64 oversized Rust files (41 re-dated, 23 pending confirmation) by `mod`+`#[path]`, moves only, skipping files the cutover stack has modified | Steward-written 2026-12-12; released at low priority |
| `a8aj-typed-resource-reserved-error.md` | Typed `ResourceReserved { kind }` refusal for a reused treaty continuation or destructive lease; tests for PS-TH-15 and lease replay | S | Steward-written 2026-12-12; ready |
| `a8aa-trusted-key-sets-refuse-empty-at-startup.md` | Follow-up on main: an enabled trust family with an empty `--trusted-*-key` set refuses to start | Steward card 2026-12-12; starts after a8o and a8q merge |
| `a1c-floor-member-refusal-test.md` | Follow-up on main after a1a: a configuration naming a deleted floor member is refused at load (security-properties row 5) | Steward card 2026-12-12; starts when a1a merges |
| `a1b-delete-alt-key-types.md` | A1: alternative key data forms | Cancelled; scope moved to W1a |
| `a2-route-signers.md` | A2 (36 files) | Released; starts when `pq/a1a` compiles |
| `a3-encodings-schema-ref.md` | A3 | PR #2060 review-clean |
| `a4-regen-signed.md` | A4 | PR #2058 review-clean |
| `a4b-unowned-fixture-sets.md` | A4 follow-on | Held until A4 merges |
| `a5-gates-report-only.md` | A5 | PR #2063 review-clean at be941b53c7, pending the contract self-test |
| `a6-suite-crates-crosscheck.md` | A6 | PR #2067 at 2d3a2065ae: lane evidence accepted; waits for lock and re-pin in queue order and the cargo-vet comment |
| `a7a-chio-tls.md` | A7 TLS crate | PR #2065; code read, waiting for the lane build and lock commit |
| `a7b-chio-pki.md` | A7 PKI crate | Final; held until a7a merges |
| `a7c`, `a7d`, `a7e`, `a7f`, `a7h`, `a7i` | A7 joint merge on `pq/a7-joint` | Steward read: a7c, a7d, a7e (one condition), a7f in full or in part; a7h sections 1 to 4. a7i gate closed 2026-12-12 (steward ruling on seven GET writes). Released together when a7a merges |
| `a7g-sqlx-jwt-ring-removal.md` | A7 last step; adds register row 20 | Final; steward read 2026-12-12; after the joint merge |
| `a8a-capability-by-reference.md`, `a8a-2`, `a8a-3` | A8 capability by reference | Final from the author; steward read pending; starts after a8i-2 |
| `a8a-4-capability-lambda-extension.md` | A8 Lambda extension | PR #2059 review-clean |
| `a8c-entropy-misuse.md` | A8 entropy | PR #2057 review-clean |
| `a8d-solana-deletion.md` | A8 Solana settlement lane | PR #2056 review-clean at 2774c3a547 (re-pinned) |
| `a8e-webauthn-rs-bump.md` | A8 WebAuthn | PR #2061 review-clean |
| `a8g-execution-nonce-by-reference.md` | A8 nonce header (deletes the header transport) | Released; `pq/a8g` in progress |
| `a8h-sidecar-evaluate-auth.md` | A8 sidecar credentials, two classes | Released; `pq/a8h` in progress |
| `a8b-opaque-oauth-handles.md` | A8 OAuth handles | Final; released |
| `a8f-federation-derivation-secret.md` | A8 federation derivation secret | Final; released |
| `a8i-1a-verified-caller-type.md`, `a8i-1b-mtls-listener-wiring.md`, `a8i-2-subject-proof.md` | A8 verified caller identity. Chain: a7a, a8i-1a, a8h, a8i-2, a8a; a8i-1b rides in the TLS joint merge | Final from the author; steward read pending; a8i-1a starts after a7a merges |
| `w1a-core-suite-types.md` | Wave 1 | Released; `pq/w1a` in progress |
| `w1b-keyset-roles-seal.md` | Wave 1 (36 recovery checkpoint, 39 after B3, 40 after B2) | Released 2026-12-12 |
| `w0-cutover-frontier.md` | Wave 0: frontier file and workflow | PR #2066; held for the two-branch filter lines (71 marked lines) |
| `a8a-3a` to `a8a-3d` | A8 capability by reference, SDKs by language | Held; joint merge with a8a-2 after a8i |
| `a1a-delete-floors-features.md` | A1 | PR #2064; fail-closed tests read; waiting for the lane |
| `a8a-5-envoy-ext-authz-capability-header.md` | A8 Envoy header carries a handle only | Final; held until a8a merges |
| `a8a-6-cli-present.md` | A8 CLI: `chio capability present` and `chio capability prove` | Written; on `pq/a8a-joint` after a8a-2; steward read pending |
| `a8e-2-openssl-plumbing-removal.md` | A8 OpenSSL build plumbing | Final; held until a8e merges |
| `a8j-cluster-peer-signed-envelope.md` | A8 cluster peer credential moves into a signed body | Final; released; merges before a7h |
| `a8k-mcp-proxy-thumbprint-option.md` | A8 MCP edge proxy-header thumbprints as an explicit option | Final; released |
| `a8l-fastapi-approval-decorator-removal.md` | A8 security fix: delete the presence-only approval decorator | PR #2073 review-clean at 8ca3fa6d94; merges when CI is green |
| `c1`, `c2`, `c3` | Contracts branch: LM-OTS crate, Solidity verifier, escrow and bond | Commissioned |
| `w9a-gate-promotion.md` | Wave 9: bans and gates in enforce mode; the lock freeze starts here | Final |
| `w9-cutover-teardown.md` | Wave 9: remove the frontier and the marked workflow lines; re-pin | Final |
| `a8m-proof-signers-fixed-schema-id.md` | A8 the two CLI proof signers take a fixed schema id | Final; released |
| a8n | One shared store for the capability handle registry and the proof handle store | Not written; a condition of the `0.2.0-alpha.1` tag |
| a8o | A8 security fix: certify check signer pin, and the listing builder refuses an unpinned check | Commissioned; fast-tracked |
| `a8p-drop-workflow-kernel-signature-check.md` | A8 security fix: buyer verifier stops emitting `workflow.kernel_signature` (lead ruling) | HELD: proof-room fixtures pin the report; widen or defer pending the lead |
| `a8q-federation-passport-signer-pins.md` | A8 security fix: signer pins for the two federation policies and the passport verifier policy registry | Released 2026-12-12 (fast-track); trust-file member `federation_policy_keys`, absent or empty refuses |
| `a8o-certify-signer-pin.md` | A8 security fix: certify checks only from pinned certifier keys; listing builder and consume route use the pinned check | Released 2026-12-12 (fast-track) |
| `c1-chio-lms-crate.md` | Contracts: LM-OTS crate | Released 2026-12-12 |
| `c2-lmots-solidity-verifier.md` | Contracts: Solidity verifier, `pq-contracts.yml`, gas script | Released 2026-12-12; starts after c1 merges |
| `c3-escrow-bond-release.md` | Contracts: escrow and bond settle once on LM-OTS; payees claim separately | Released 2026-12-12 (pull-payment revision); starts after c2 merges |
| `c4-release-authorization-crate.md` | Contracts: `chio-web3-release` crate; pins the exact operator key id | Final from author; steward read pending; after c3 |
| `c7-registries-directory-anchor.md` | Contracts: both old registries deleted; a permissionless anchor registry remains; no operator directory (no off-chain reader found); no `ecrecover`, ERC-1271 or EIP-712 left | Written; steward read pending; after c3 |
| `c6-devnet-qualification-parity.md` | Contracts: devnet qualification rewrite, package hashes, eleven gas budgets, contract half of the parity check | Written; steward read pending; after c7 |
| c6, c7 | Contracts: devnet qualification and parity script; registries (`ecrecover` removal) | Commissioned |
| `a8s-operator-files-off-sigstore.md` | Bedrock IAM principals file becomes a Chio-signed envelope with a pinned signer set; tenant policy surface deleted | Released 2026-12-12 (Phase A by lead ruling; normal priority) |
| CR-2 | Workflow receipt kernel signature deletion: body freeze and cutover, no Phase A card | Paragraph with the kernel author |

| `a8r-runtime-config-requires-verifier-keys.md` | A8: an artifact cannot sit on the runtime admission hook without verifier keys (type-enforced) | Released 2026-12-12; queued |
| `cutover-wave-items.md` | Holding file: ruled cutover work whose wave card is not written (CR-2, federation id deletion, model cards and IAM principals onto `OperatorConfig`, Sigstore deletion items, c5) | Open; emptied as wave cards are written |
| `a8o-2-certification-read-routes.md` | A8: certification read routes carry `signerPinned`; underwriting evidence ignores unpinned entries | Released 2026-12-12; stacked on a8o |
| `a8p-1-refuse-zero-vendor-signers.md` | A8 security fix: buyer verifier refuses a workflow receipt with no required vendor co-signature | Released 2026-12-12 |
| `a8t-langgraph-approval-node-removal.md` | A8: delete the LangGraph approval node (latent bypass) | Released 2026-12-12 |
| `a8u-anchor-proof-bundle-signer-pin.md` | Anchor proof bundle verifies only under a pinned kernel key; report stops claiming a chain read | Released 2026-12-12 (normal priority; callers are tests only) |
| `a8v-k8s-webhook-tls13.md` | Kubernetes admission webhook: TLS 1.3 only, refuses to start without a certificate (boundary row 21) | Released 2026-12-12 (FIPS API server finding goes to the lead, no fallback) |
| `a8w-dashboard-dead-pheromone-calls.md` | Dashboard calls to routes the trust service does not have | Commissioned 2026-12-12 |
| `a8x-not-before-clock-skew.md` | A8 bounded 30 s skew on not-before for capability and call-chain time windows (lead, 2026-12-12) | Final (steward); released; normal priority |
| `a8y-durable-lifecycle-checker-wrapper.md` | A8 durable lifecycle checker verifies the wrapped bytes; fixes a red check on main | Final (steward); released |
| `a8n-shared-handle-store.md` | Handle store trait, SQLite store, single-replica enforcement | Final from author; steward read pending; after a8a, a8a-2, a8i-2 |
| `a8n-2-postgres-handle-store.md` | PostgreSQL handle store; condition of the release after the alpha | Final from author; steward read pending; after a8n |
| `a8h-2-deploy-templates-evaluate-credential.md` | Deploy templates and samples supply sidecar credentials from files | Final from author; released when a8h merges |
| `a7i-trust-web-listener.md` | Trust service public-profile web listener (dashboard, third-party routes, bearer reads) | Commissioned 2026-12-12; TLS joint set |
| `role-table-rediff.md` | Table, not a card: every registered signed id, its signer and its role or outcome | In progress; counts provisional until the compiled registry dump |
| `a8a-7-verdict-matrix-drivers-by-reference.md` | A8 verdict-matrix drivers present by reference: local conformance issuer binary (operator seed file, 0600), sidecar target for a8a-6's commands, five drivers present and prove; branch `pq/a8a-7` after the joint merge | Final; steward read 2026-12-12; released after the joint merge |
| `w2a-keyring-revocation-suspend-delegation.md` | Wave 2 `chio-keyring`: status at the anchored log position, provisional `Revoke`/`Retire`, `Suspend`, sealed `Recover`, seal delegations (held on an unassigned id), two verification results | Final; steward read 2026-12-12 against the review bar; released (w2a: seal half held on B1, B2) |
| `w2b-did.md` | Wave 2 `chio-did`: `did:chio:<KeyId>`, resolution through `KeyResolver`; DID document part held for a lead ruling | Final; steward read 2026-12-12; part A released; part B released 2026-12-12 (AKP JWK), separate commit on the same stack |
| `w2c-kernel-core.md` | Wave 2 `chio-kernel-core`: role-resolved verifiers, `Receipt`- and `Checkpoint`-bound signers, `KeyId` in place of hex, body-only identities, 8 Kani harnesses rebuilt; seal half held on the seal-delegation id (B1), passport on its refused id (B3) | Steward-read 2026-12-12 (4 required changes); released at its frontier row; seals held on B1 |
| `w2d-federation-quorum-roster.md` | Wave 2 `chio-federation`: quorum certificate (exactly t ML-DSA signatures, ascending distinct members), roster chain with log inclusion, rotation authority bound by `rotation_scope_id`, retired members, maximum lifetime; FROST and its dependencies deleted; log leaves held on an unassigned leaf kind | Steward-read 2026-12-12 (5 required changes); released up to the log binding; B1 and B2 with the lead |
| `w4i-iroh-peer-auth.md` | Wave 4 iroh (N3): `PeerAuthV1` (ML-DSA-87 `TransportAuth` over the TLS exporter) gates every lane through one closed-ALPN router; gossip lane dropped, blobs gated; iroh 1.7 on a `MLKEM1024`-only `chio-tls` provider; endorsements deleted; security-properties rows 24 to 26. Blocked on B-1: does iroh survive the pheromone cut | DELETION card (lead ruling 2026-12-12: iroh deleted whole); size S; released at wave 4 on a merge train |
| `w3r-remote-signer.md` | N1, wave 3 `chio-signing-remote` on ML-DSA-87: a remote key exists only as a `RoleSigner`; wrapper v2 or its one exempt format only; preflight inside the constructor; per-request nonce; Vault Transit deleted (property rows 4, 9). Part B (hosted profile) at the wave-5 row; hosted-role table held on the role-table re-diff | Final per author; not yet reviewed by the steward |
| `w3s-sealer-process.md` | N2, `chio-sealer` binary and `chio-sealer-ipc` client: OpenSSL 3.5 `pkeyutl` with no `-pkeyopt`, verify before release, closed scope sets per key class, heads from each local store only, kernel and stores do not depend on it (property rows 12, 13, 14, signer half of 15). Cold-root statements held on B1, B2 and the succession id; release body held on Phase C; Part B (receipt-log source) at the wave-5 row | Final per author; not yet reviewed by the steward |
| `c8-project-key-directory.md` | Phase C: project key directory (one cold-root-sealed versioned body), root pin, retire and revoke, directory high-water mark, `chio release directory verify/seal`, ceremony runbook with custody BLOCKED (owner decisions 6, 7); proposes plan correction C8-1 and registration of `chio.project-key-directory.v1` | Paused draft, not reviewed |
| `c9-release-manifest-verify-seal.md` | Phase C: `chio.release-manifest.v1` body, `chio release verify` with per-line sequence high-water mark, `chio release seal` (verifies before OpenSSL signs), shared vector set; proposes C9-1 (per-line sequence) | Paused draft, not reviewed |
| `c10-release-workflow-kms-seal.md` | Phase C: binaries release workflow: manifest, KMS builder signature through OIDC with verify-before-attach, offline seal, `release-publish.yml` gated on both verifiers, cosign removed, `deterministic:1` gate; joint merge with c12 | Paused draft, not reviewed |
| `c11-verify-release-sh.md` | Phase C: `scripts/verify-release.sh` on OpenSSL 3.5 only; agreement test with `chio release verify` on every vector and on mutations | Paused draft, not reviewed |
| c12 | Phase C: npm, PyPI and C++ channels onto the sealed manifest; registry publish after the seal verifies | PAUSED: not yet written |
| `w3c-kernel-adapters.md` | Wave 3 `chio-kernel-browser`, `chio-kernel-mobile`, `chio-cpp-kernel-ffi` on the w2c API: `PortableKernel` instances with role-pinned `pk1.` keys, a `chio.dpop_proof.v1` subject proof checked before every evaluate (shared `no_std` verifier in kernel-core; w2c F8, case 2), `agent_id` off the wire, seeds as wiped bytes, C ABI 2 with every entry inside `catch_unwind`, passport bindings deleted; held items: frozen DPoP body, subject key placement (w2c B2), two DPoP Rust types | Steward-read 2026-12-12 (L); released after w2c, w2-trust and the freeze |
| `w3a-kernel-authorities.md` | Wave 3 `chio-kernel`: KernelAuthorities (six role slots, one key per role, no generated key), role key resolver, atomic reload with frozen signer ids, five threshold issuance tests, CR-6, CR-7, ExemptDsse key, body-only identities; quorum and approval callers split to w3b (specified inside) | Steward-read 2026-12-12; released at its wave 3 row with w3b stacked; D8 moved to chio-core |
| `w5v-verification-results-server.md` | N4, two cards (property rows 20, 22): N4a sidecar `/chio/verify` and `POST /v1/receipts/verify` return `level: signature-verified` bound to the receipt body ref, refusals 422 (waves 4 and 6); N4b offline bundle verifier, exporter and `/v1/evidence/import` archive-verified or refused, per-role trust file, request-supplied trust deleted (bundle-verify row, wave 5; archive path held on B1, bundle format, B-N4-1 crate placement) | Steward-read 2026-12-12; N4a released; N4b part 1 released, part 2 held; B-N4-1 ruled (chio-keylog-verify) |
| `w8k-operator-key-cli.md` | Wave 6 `chio key`: role-bound seed file format, `generate`, `show`, key-log events (enrol, rotate, abort-rotation, retire, revoke, suspend, recover) as prepare, authorize, append, witness; deletes every generate-on-missing seed loader (w3a F9) with `MissingSeed` at startup; bootstrap key binding held for a ruling (K1) | Steward-read 2026-12-12; released at wave 6 as w8k-1 then w8k-2; K1 ruled |
| `w1x-pheromone-transit-deletion.md` | Retire receiver and relay | Verify w4i dependency cut and both locks first |
| `w3-platform.md` | Workflow authority, vendor pins and result digest | Replacement approved, prior path removal waits for buyer proof |
| `w3x-binding-helpers-vector-gen.md` | Helpers, fixture generator and ABI handoff | Land after manifest. ABI 2 and T2-10 approved |
| `w3e-channel-roles.md` | B3 reservation and release signer map | Separate follow-up to the recovery checkpoint |
| `f2-bond-snapshot.md` | B8 immutable vault and authenticated hold evidence | Design approved, live evidence required |
| `w1-sweep.md` | Wave 1 sweep owner card: 33 crates with no signing call. Adversarial corpus labels and Sigstore class deletion, spec-validate text forms, migration-transition text shapes; the shared-definitions rule | Steward-written, lead-accepted and released 2026-12-12 |
| `w2e-economy-leaves.md` | Wave 2 owner card for the 12 `crates/economy` crates of map `w2e`, split w2e-1 (web3-bindings, fincred, listing), w2e-2 (fiscal, finding, appraisal, underwriting), w2e-3 (open-market), w2e-4 (credit, market, web3, autonomy) around w2-trust, w2d and w2b; role-resolved verification everywhere, `SignedBodyRef` replaces every envelope and signature digest (F1 fiscal charter re-sign), six market purchase ids live with lead roles, deletes descriptor, status proof, parametric, oracle and proof-bundle signatures, autonomy aliases, listing search; clearing onto the w2d quorum certificate; row 38 binding pinning in chio-web3; blocks B1 (envelope owner) to B6 | Steward-reviewed 2026-12-12: accepted with rulings B1 to B6 (B1: the envelope change goes to w1a) |
| `w2-trust.md` | Wave 2 owner card for the nine `crates/trust` crates of map `w2-trust`, split w2-trust-1 (revocation-oracle, custody-hw, tee-frame, reputation, disclosure-lineage; pheromone stripped, not migrated), w2-trust-2 (governance), w2-trust-3 (attest-verify, Sigstore deleted, adversarial class removal checked against w1-sweep, TEE report data bound to a `KeyId`), w2-trust-4 (weights, `OperatorConfig` model cards, `model_card_verify` fuzz target); `Revocation` role signer and `VerifiedEpochRoot` with body-keyed mirror dedup and trusted-at-query; passkey capability and issuance deleted; disclosure signatures deleted (D2); blocks B1 to B10 | Steward-reviewed and lead-accepted 2026-12-12 (4 parts; passkeys deleted; B7 unsigned-body approved); released |
| `w2-sweep.md` | Wave 2 sweep owner card for the 26 crates of map `w2-sweep`, split w2-sweep-1 (lineage, decoy, flow, semantic-contracts, recovery, nine no-hit crates; merges before w2-trust-4), w2-sweep-2 (swarm-authority, reference-swarm, eval-receipt, release-evidence, replay-gate), w2-sweep-3 (guard-registry with Sigstore deleted, after w2-trust-3; bundle-verify beside N4b), w2-sweep-4 (finding-market-port, store-postgres, migrator, finding-worker, bilateral-invocation); role-resolved verification, body refs for the swarm graph, witness chain and pool ledger key; deletes the watermark, lineage frontier signature, declassification grant verifier, worker capability and the 12 hosted-store ids; findings F1 to F14; deferred-target ledger entries for quarantine and store-postgres; blocks B1 to B11 | Steward-reviewed 2026-12-12: accepted in 4 parts; B1 recovery split ruled; released |
| `w3a-0-chio-kernel-mechanical.md` | Wave 3 `chio-kernel` owner card (XL; PR-A library, PR-B tests): onto the w1a API with no trust decision changed; three codemods (`backend_to_signer`, `ed25519_predicates`, `key_hex`) plus 102 listed human sites; w2c seam adopted with a minimal `KernelKeyResolver`; w3b approval items 1 and 2 ride as commit 6; findings F-a to F-h (rule 4 versus cargo dev-dependencies, w3a section 5 errors); gated by the listed dependency owners | Steward-reviewed, lead-approved and released 2026-12-12 (PR-A, PR-B) |
| `w3d.md` | Wave 3 owner card for `chio-core` and `chio-credentials` (map `w3d`), split w3d-1 (`chio-core`, S: 18 deleted-id re-exports and deleted crypto names dropped, four unregistered identity-network signed aliases and non-`did:chio` methods deleted, D8 `receipt_body_ref`) and w3d-2 (`chio-credentials`, L, stacked PR-A deletions, PR-B native lane, PR-C JOSE lane); every verifier role-pinned (no embedded key), body-only passport id, credential digest and request ref, `SignedBodyRef` for portable reputation and financial bundles, required challenge and policy, ppm, AKP JWK and `ExemptJws`; deletes the 11 cross-issuer and financial passport ids (Step 1: no outside caller); findings F1 to F10; blocks B1 to B7 (T2-7 freeze, fincred roles, JOSE holder key) | Steward-reviewed 2026-12-12: accepted; B3 separate ExemptJws key approved subject to holder verification; needs freeze T2-7 before w3d-2 |
| `w3e.md` | Link, metering and settlement. w3e-4 owns c5 on the joint branch after contracts and B8. Run it before w3e-3. | Reviewed. D9 migration approved. Sequence c5 before channel changes. |
| `f2-disclosure.md` | N6 whole-receipt presentation and buyer v2 | Proposal only, subject binding and replay need approval |
| `w3-sweep.md` | Eight crates in five parts. Manifest before w3x and FFI after it. | D2, N6, buyer configuration and ABI gates apply |
| `w3e-d9-review.md` | Production kernel signer and public authority setter, with consumer map | Independent review, D9 criteria failed |
| `w3e-economic-review.md` | Economic anchor verification | B2 approved, consumer verification required |
| `w4-guards.md` | Guard admission and reload paths | G1 transport and G2 startup gates |
| `w4-kernel.md` | Runtime admission and process custody | Authority and journal gates |
| `w4-platform.md` | Platform verification and configuration | Profile removal and configuration rulings pending |
| `w4-protocol.md` | Protocol adapters and middleware | Checkpoint, Bedrock and Tower checks |
| `w4-sweep.md` | Anchor, evidence and integration | Public cuts and evidence projections held |
| `w4-trust.md` | Federation, finding and buyer paths | Purchase authority and D2 proof gates |
| `w5-control-plane.md` | Control plane and authority custody | Require independent head and operator sidecar |
| `w5-security.md` | Secret broker authorization | Coordinate kernel request identity |
| `w5-store-sqlite.md` | Durable economic and authority state | Require CAS and retry tests |
| `w5-sweep.md` | Proof room, replay and related packages | B9, verified coverage and custody |
| `w5-tooling.md` | Simulation and tooling | Coordinate econsim retirement |
| `w6-cli.md` | Operator commands and proof export | Coordinate P5 and w8k |
| `w6-products.md` | Canary and replication verification | Independent evidence required |
| `w6-protocol.md` | MCP admission, credential custody and provenance | IdP binding required or refuse |
| `w6-sweep.md` | Authority daemon retirement and arena replay | Coordinate w5 removal and CLI packaging |
| `w7-examples.md` | Examples and standalone comparisons | Comparison format needs ruling |
| `w7-formal.md` | Formal properties, Kani and Loom | Proof execution required |
| `w7-fuzz.md` | Fuzz targets and corpus migration | Require target and seed coverage |
| `w7-sdks.md` | SDK verification and provider effects | Bedrock journaling, Kubernetes chain and ABI tests |
| `w7-tests.md` | Cross-language fixtures and conformance | Generator completeness and external corpus pins |
| `w8-regenerate.md` | Signed fixture regeneration and independent replay | Exhaustive ownership, exclusive writer and attended goldens |
| `f2-credentials.md` | T2-7 holder binding and credentials, before w3d-2 | Binding fields and mandatory sidecar approved, proof literal pending |

## Review bar (chio-lead, 2026-12-12; applies to every card and every PR)

Review as a senior cryptographer and Rust systems engineer. Each card's author and each reviewer checks, and the card or PR says where each is met or why it does not apply:

1. Domain separation of every signed and every hashed thing (distinct schema id or domain string, versioned).
2. Identity over bodies, never signatures: no id, digest, dedup or map key over signature bytes; `Signature` has no `Hash`/`Ord` (w1a).
3. Hedged-signing consequences: no test or logic assumes signing is deterministic outside the KAT build.
4. Constant-time comparison of secrets and MACs; secrets zeroized on drop; no secret in `Debug`.
5. Fail-closed error paths: every error refuses; nothing defaults to allow.
6. A negative test for every security property.
7. Types that make illegal states unrepresentable (verified versus unverified types, closed enums, no stringly-typed roles or schemas).
8. No TOCTOU between verify and use: the verified value is the one used.
9. Replay, downgrade and confused-deputy considered for every authenticated message.

Anything that merely works but is not correct by construction is flagged.

## Crate ownership (chio-lead rule, 2026-12-12)

Every workspace crate on the cutover is owned by exactly one card. That card delivers the crate compiling and tested on the stack, with both the mechanical migration and the semantic changes. A card migrates its crates only after all their workspace dependencies are migrated. The map is `../crate-migration-order.md`, and it gates every further wave card. Feature cards such as w3a and w8k layer on after the owner card.

## Deletion Step 1 (chio-lead rule, 2026-12-12)

Every card that deletes a signed id starts with Step 1. Read every site that `../deleted-id-reachability.md` lists for the id, and the callers of the defining crate's public API. The outcome depends on what Step 1 finds:
- **A production signer** always stops the deletion, and the id goes to chio-lead as a change request.
- **A production verifier** stops a D1 deletion (the flow is live). It does NOT stop a D2 deletion: D2 means verified but never signed in production, and verifying what nobody signs authorizes nothing.
- **A D2 deletion that removes a public SDK or API surface** (for example the Swift `Chio.verifyPassport`): the PR body lists the surface, and it is added to the OWNER-QUESTIONS 19 cuts table.
- **A D2 verifier whose result feeds an authorization or money decision on main today with caller-supplied keys** is a live bug. Report it to chio-lead (the a8ab pattern). The deletion still proceeds.

- **Step 1 also covers non-Rust consumers:** `sdks/`, `examples/`, `docs/demo/`, release scripts and CI workflows. A deleted surface with a package or demo outside the Rust workspace names the card that removes it (steward, after the passkey package was missed, 2026-12-12).

The PR body records the Step 1 result for each id. (chio-lead, 2026-12-12)

## Shared definitions whose users are deleted later (steward rule, 2026-12-12)

A definition in an earlier-wave crate whose only users are deleted in a later wave (a generated error code, a metric name, a schema constant) is removed by the card that removes its last user, in the same PR. That way every step compiles. w9's gates confirm that nothing is left.

## Author queue (lead order, 2026-12-12)

Critical-path order. Each card is started as an author slot frees.
1. `w2e-economy-leaves` (chio-credit, chio-fiscal, chio-market, chio-underwriting, and the other crates/economy defaults except chio-settle).
2. `w3x-binding-helpers-vector-gen` (chio-binding-helpers and the xtask vector generator; author early, land after w3d-1 and manifest).
3. `w3d-core-credentials` (chio-core, chio-credentials).
4. `w3e-settle` (chio-settle, the EVM signing path; row 1 signing external after c5).
5. Wave 4: protocol adapters, guards, chio-http-core, chio-anchor.
6. Wave 5: chio-store-sqlite, chio-proof-room, chio-control-plane.
7. Wave 6: products, chio-mcp-remote, the rest of chio-cli.
8. Wave 7, one card per family: sdks (with N5), fuzz, formal, tests, examples. Wave 8: an XS regen run card.
9. N6, then c12.
