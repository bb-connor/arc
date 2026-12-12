# Chio post-quantum migration: master plan

Date: 2026-12-11. Planned against arc `origin/main` at `2949907fc5`. Status: approved. The owner accepted every default in section 2 on 2026-12-11. Rows 6 and 7 have no default and stay open; they block release signing only.

This file governs. The seven workstream files beside it hold the detail (types, file lists, tests). Where one of them disagrees with this file, this file wins; section 12 lists every such place. Two adversarial reviews (`review-crypto.md`, `review-consistency.md`) found 5 blockers and 35 major problems in the first draft of the plans. All of them are resolved here; section 11 maps each one to its resolution.

Evidence tags used below: **[V]** read on arc `origin/main` by a planner or reviewer at a cited path; **[W]** primary web page opened on 2026-12-11; **[U]** not verified. Nothing was built or run: the Mac's disk is red and the work was read-only.

---

## 1. Summary

- **What changes.** Every signature Chio makes or checks becomes ML-DSA-87. Ed25519, the Ed25519 + ML-DSA-65 hybrid, P-256/P-384, FROST, BBS, X25519 sealing and the three "crypto floor" policy enums are deleted. There is one suite, no algorithm field in any artifact, no feature flag, and no reader for old data.
- **What backs it up.** A hash-based signature (SLH-DSA-SHA2-256s) protects three things only: release manifests, the archive of receipts under sealed checkpoint heads, and a cold root from which a replacement suite can be enrolled. Live authorisation has no second line. That is the cost of "all in" and it cannot be bought back at an affordable size.
- **What stays classical.** Only things a third party controls: chain accounts and consensus, TEE vendor chains, app-store attestation, public WebPKI, GitHub OIDC, package registries. Section 7 is the full register. Browser-facing public listeners use P-384 leaf keys (row 12). At the planning baseline `chio-settle` signs with secp256k1 in `evm/sign.rs`. The c5 change in w3e-4 removes that signing path. Chain-account transaction signing remains external (row 1), with the RPC node or wallet holding the key. Verify this separation before removing the corresponding gate exceptions. The iroh transport, and with it the iroh Ed25519 endpoint key (formerly row 11), is deleted (lead ruling 2026-12-12: no production mount after the pheromone cut; card `w4i`). No Chio-native artifact is signed with any of them. Chio holds no Solana key and signs no Solana transaction: `chio-anchor` `solana.rs` prepares memo text for an external submitter and later checks a reported record by field comparison only, so a recorded `tx_signature` is an unverified string unless someone looks it up on Solana [V, boundary author's read of origin/main]. (Corrected 2026-12-12 on chio-lead's review of the A5 allowlists; the first text named only the P-384 keys.)
- **Size.** About 45 worker-weeks after the cuts in section 4 **[U, my estimate from the consistency review's count of 60 before cuts]**. With four workers, about three months, of which roughly six weeks are a red branch.
- **Shape.** Green preparation PRs on arc main, then one red branch `project/pq-cutover` with a contracts branch feeding it, one merge, then release signing, then the first mirror to chio as `0.2.0-alpha.1`.
- **Biggest risks.** (1) The wasm ML-DSA verifier and the SLH-DSA verifier are unaudited crates released this month. (2) Thirty-seven facts the plan rests on are unverified until someone can build; section 9 gives the cheapest test for each, and twelve of them gate the first week. (3) The key-id change in signed bodies is the true critical path and is not mechanical.

---

## 2. Owner decisions

**Decided 2026-12-11: the owner accepted the default in every row.** Rows 6 and 7 name no default and are still open. The plan proceeds on the default in each row. Rows 1 to 4 change the design if answered differently; rows 5 to 9 block only the step named.

| # | Question | Default the plan uses | Cost of the default | Blocks |
|---|---|---|---|---|
| 1 | Chio-to-Chio TLS key exchange: pure `MLKEM1024`, or the `SECP384R1MLKEM1024` hybrid? | **Pure**, following "all in". | Dropping the hybrid removes the only protection link confidentiality would have if ML-KEM or its implementation fails, and adds no security in return. Signatures get a hash-based second line; key exchange gets none. The crypto reviewer recommends the hybrid as the one stated exception. Switching later is a one-constant change in `chio-tls`. | TLS track, item 2 |
| 2 | One settlement per escrow (remainder refunded), or several receipt-bound partial releases? | **One settlement**, with a single LM-OTS key. | Partial release exists in the contract today [V `contracts/src/ChioEscrow.sol:230-262`] and would be removed. Keeping it means a Merkle verifier, a leaf counter and stateful-key hazards in audited Solidity. | Contracts branch |
| 3 | What does Chio claim about its security level? | **"ML-DSA-87 signatures over a 128-bit-collision hash layer."** Not "category 5". | The honest claim is weaker-sounding. Every Merkle root, content id and key id is SHA-256. | Spec and docs |
| 4 | Keep the iroh transport if it cannot negotiate pure `MLKEM1024`? **Superseded 2026-12-12: iroh is deleted whole (no production mount after the pheromone cut; card `w4i`).** | **Delete it** in that case. No hybrid fallback on one transport only. | Loses the peer-to-peer lanes until iroh supports the group. Experiment 13 answers this in a day. | Wave 4 |
| 5 | External audit of the pinned `ml-dsa` and `slh-dsa` versions and the on-chain verifier: when? | **Before any long-lived key is generated or any escrow funded.** | Delays the first real key ceremony, not the code. | First key ceremony |
| 6 | Which KMS account holds the release-builder key? | None chosen. | | Release signing |
| 7 | Who holds the cold project root and the release-seal key, and how many copies? | None chosen. | | Release signing |
| 8 | The 0.1.0 npm, PyPI and crates.io packages are published and marked deprecated [V `CHANGELOG.md:10-13`]. Yank, or leave? | Leave, deprecated. I did not check the registries. | | First mirror |
| 9 | Run a catch-up mirror of arc to chio before the work starts? | **No.** The mirror freezes at the first preparation PR and reopens at `0.2.0-alpha.1`. | chio stays at its October state for about three months. | Nothing |

---

## 2a. Lead decisions after the A0 experiments

Made by chio-lead on 2026-12-11 under the owner's delegation, from `a0-results.md`. They amend the sections named.

**D1. Database links are a boundary, not a Chio-to-Chio link** (amends 5.4, section 7). sqlx 0.8.6 cannot take a restricted rustls config, and managed Postgres does not speak pure ML-KEM-1024. The database server belongs to the operator.

- sqlx switches to `tls-rustls-aws-lc-rs`. That removes `ring` and gives rustls's default groups, with `X25519MLKEM768` preferred. A classical group can still be negotiated if the server offers nothing else.
- sqlx-core is not patched or vendored, and no tunnel is added.
- The docs recommend a private network or a local socket for the database. They also tell operators to run PostgreSQL built against OpenSSL 3.5 or later so the hybrid group is offered. sqlx gives no way to check the negotiated group, so this weakness is documented, not enforced.
- The TLS-constructor gate allowlists sqlx's provider by name. Register row 17.

**D2. iroh stays** (settles owner decision 4; amends 5.3). iroh 1.7 with `tls-aws-lc-rs` negotiates pure `MLKEM1024`, so the delete trigger did not fire. Conditions:

- (a) Every endpoint injects the restricted provider through `Builder::crypto_provider`. The default provider never offers `MLKEM1024`.
- (b) QUIC cipher suites are `[AES-256-GCM, AES-128-GCM]`. RFC 9001 requires AES-128-GCM for Initial packets. This is a QUIC-only exception. Register row 18.
- (c) No n0 relays and no DoH: disabled or self-hosted, because the injected provider also governs their TLS.
- (d) Peer authentication is an ML-DSA-87 signature over the TLS exporter, bound above the transport, extending ADR-0014's bound transport key. The Ed25519 endpoint key is an addressing label with no security weight. Register row 11 is reworded to "classical key held, no security reliance".
- (e) `PeerAuthV1` gates every iroh lane, gossip and blobs included. A lane that cannot be gated is dropped. Ed25519-only admission is not allowed anywhere.

**D3. Engineering fixes accepted** (amend section 3, section 8 and the cards named).

- RustCrypto `signature::Signer` on `ml-dsa` and `slh-dsa` keys is deterministic. Production code calls the hedged entry points; the trait is kept out of non-KAT builds, and a gate fails on its use. (Wave 1)
- `opt-level = 3` profile overrides in dev and test for the ML-DSA, SLH-DSA and aws-lc crates, and a 4 MiB test thread stack. Without them the portable verifier is about 130 times slower and overflows the stack. (A6, Wave 1)
- cargo-deny bans are versioned, never `version = "*"`, which lets prereleases through. The other three divergences in `a0-results.md` row 36 are fixed in A5.
- `ring` arriving through `jsonwebtoken` in `chio-custody-hw` is dropped or moved to aws-lc. (TLS track)
- `chio-tls` asserts at startup that the provider and key-exchange groups are the expected ones, because reqwest silently falls back when rustls versions differ. (TLS track)
- Seals use OpenSSL's hedged default and never pass `deterministic:1`.
- KATs are generated by `fips204` or `ml-dsa`. aws-lc-rs has no deterministic signing in its Rust API and is covered by sigVer and cross-verification.

Experiments 6, 7 and 8 ran on workstation2 later on 2026-12-11 and all confirmed (`a0-results.md`). One case was not checked: HelloRetryRequest for a client that offers `[X25519, MLKEM1024]`; card a7a tests it.

---

## 2b. External audit scope (owner decision 5)

The audit before any long-lived key is generated covers at least:

- **First priority (lead ruling 2026-12-12):** RustCrypto `ml-dsa` at the pinned version together with the crates it signs through: `module-lattice`, `keccak`, `shake` and `sponge-cursor`. From w1a on, `ml-dsa` is a production dependency of `chio-core-types` and the signing core of every Chio artifact. On the cutover branch w1a moves these five crates' cargo-vet **exemptions** to `safe-to-deploy` in place, with the lead's justification; that is an exemption, not an audit, and it does not replace this review.
- RustCrypto `slh-dsa` at the pinned version, and the on-chain LM-OTS verifier.
- The crates that entered the tree with `webauthn-rs` 0.6.3 through `crypto-glue` (card a8e, lead decision 2026-12-11). They replaced OpenSSL at the WebAuthn boundary and are held under cargo-vet exemptions, not audits: 40 new packages, among them `rsa` 0.10.0, `p256` 0.14, `p384` 0.14, `p521`, `ecdsa` 0.17, `aes-gcm` 0.11, `aes-kw`, `argon2`, `md5`, `sha1`, `x509-cert` 0.3 and the prerelease `kbkdf` 0.1.0-rc.1. The 59 exemptions added to `supply-chain/config.toml` on `pq/a8e` are the list.
- The two generations of `p256` and `p384` (0.13 and 0.14) now in the lock.
- `rsa` is in the lock twice: 0.9.10 (already on main, used by `chio-control-plane`, `chio-cli` and `chio-mcp-remote` to verify third-party JWTs and attestation) and 0.10.0 (new, through `crypto-glue`). Outside test code, nothing in the tree performs an RSA private-key operation (checked on `pq/a8e`, 2026-12-11). The existing `deny.toml` ignore for RUSTSEC-2023-0071 rests on that fact and must name the WebAuthn boundary as verify-only too. A non-test RSA private-key operation anywhere removes the ground for the ignore.

---

**Inputs for the auditors.** `audit-inputs/ml-dsa-0.1.3.md` and `audit-inputs/slh-dsa-0.2.0.md` are agent-written source inventories of the two unaudited RustCrypto crates (provenance, surface, features used, hazards found). They are not audits and are not review records; they exist so the external auditors start from a list of known hazards. Both crates are held under cargo-vet exemptions, not audits (lead ruling 2026-12-12: agents do not write audit entries). Recording either as audited (`safe-to-deploy` as an audit entry, not an exemption) needs a real review and is a human decision.

## 3. The suite, `chio-pq-1`

| Topic | Decision |
|---|---|
| Signature | **ML-DSA-87** (FIPS 204), pure, hedged, empty context. A failed entropy draw is an error. Deterministic signing exists only in the KAT test build. The KAT signer uses the external pure interface (`ML-DSA.Sign`, empty context, `rnd` fixed to 32 zero bytes), never `Sign_internal`, which is what the old `pq-kat` feature called. |
| Signed bytes | **Signing wrapper v2, 152 bytes:** `"chio.signing-wrapper.v2\0"` (24) ‖ SHA-512(schema id) (64) ‖ SHA-512(canonical body) (64). |
| Exempt formats | JWS signing input and DSSE PAE only. `SigningMessage::exempt` validates shape at run time: JWS input is base64url with exactly one `.`; PAE starts with `DSSEv1 `; anything starting with the wrapper prefix is refused. A key enrolled for an exempt format is refused for every wrapper schema, and the reverse. |
| Key identity | **`KeyId`** = SHA-256(`"chio.key-id.v1\0"` ‖ private kind constant ‖ key bytes); 64 lowercase hex in JSON and SQLite, `bytes32` on chain. Signed bodies carry key ids. Full keys travel once, in a key directory or an unsigned `keys` side table that is re-hashed on load; two different keys for one id reject the whole set. |
| Why 32 bytes is enough | An honest key needs second-preimage resistance. A key owner who builds two keys with one id gains nothing, because ML-DSA hashes the public key into the message representative (FIPS 204 §3.1 [W]). This argument is written next to the type. |
| Hashes | SHA-256 for every identifier and digest outside the wrapper: key ids, Merkle trees, content ids, roster digests, trust pins. SHA-512 only inside the wrapper. **This overturns my earlier ruling** that roster and pin digests use SHA-512: a SHA-512 digest over SHA-256 member ids buys nothing, and one digest family is simpler. The 128-hex validators go. |
| Encodings | `pk1.<base64url>` (3,460 chars), `sig1.<base64url>` (6,175 chars), `rpk1.`, `rsig1.`. SQLite stores raw BLOBs. No kind byte in binary forms, no `KeyKind` enum, no `kind` member or column: the label and the Rust type say which key it is. |
| Private keys | The 32-byte FIPS 204 seed. Expanded keys are never stored. |
| Hash-based seal | **SLH-DSA-SHA2-256s** (FIPS 205), own key and signature types, never a `Signer`. It signs the subject's own 152-byte wrapper. There is no `RootSealBody` and no `chio.root-seal.v1` schema. |
| Key exchange | ML-KEM-1024 inside TLS 1.3 only, in aws-lc only. **No `chio-seal` crate, no HPKE, no KEM key types.** Nothing in any plan consumes them. |
| On chain | LM-OTS `LMOTS_SHA256_N32_W4` (RFC 8554 §4), contracts only, one key per escrow or bond (decision 2). Named exception; never used for a Chio-native artifact. |
| Symmetric | Unchanged: ChaCha20-Poly1305, HKDF, HMAC-SHA-256. |
| Agility | None at run time. A future suite adds a new label and a new type, enrolled by a `chio.suite-succession.v1` statement signed by the cold root. |
| Implementations | std: **aws-lc-rs** signs and verifies ML-DSA; post-sign verification uses aws-lc. wasm32 and `no_std`: RustCrypto **`ml-dsa`**, exact-pinned. SLH-DSA: **OpenSSL 3.5 signs** on the sealing host; RustCrypto **`slh-dsa`** verifies only and handles no secret. `fips204` and `fips205` are dev-only oracles in `chio-pq-crosscheck`. `fips203`, `hpke`, `ml-kem` are not dependencies. |
| Sizes | Key 2,592 B, signature 4,627 B, seal 29,792 B. About 6 KB per receipt, 25 KB for a depth-3 capability, 46 KB for a sealed checkpoint head. |
| Speed | 0.2 to 0.4 ms sign, 0.1 ms verify, 1 to 2 ms in wasm **[U]**; measured after wave 1 and written into `bench/budgets.toml`. |

### 3.1 Core API (`chio-core-types`)

- `Keypair`: `generate()` **infallible** (aborts on OS RNG failure, as `OsRng` does today; this keeps 3,864 call sites [V] source-compatible), `from_seed`, `sign_wrapped`, `sign_exempt`.
- `Signer` trait: `public_key`, `sign` (fallible; remote signers live behind it).
- `AuthorityRole` (closed enum, complete before wave 1) and `RoleSigner: Signer` live **in `chio-core-types`**, because crates at depth 1, 2 and 5 need them. A `RoleSigner` refuses any wrapper whose schema digest (bytes 24..88) is not in its role's set.
- **Execution nonces have their own role, `Dispatch`**, covering `chio.execution_nonce.v1`, `chio.operation_execution_nonce.v1` and the caller dispatch authorization (rows 5 and 7 of the WS2 artifact table, which that file assigns to `Receipt`). They do not share the `Receipt` role. These artifacts authorise a live execution; a receipt is evidence. Receipt keys are epoch keys enrolled without a seal, and a holder of one must not be able to mint a dispatch authorisation. Steward ruling 2026-12-11.
- **Closed target of 40 authority roles (ARC #2054).** `Receipt`, `Dispatch`, `Capability`, `Checkpoint`, `ActiveResponse`, `FindingPool`, `Revocation`, `KeyLogOperator`, `KeyLogAuditor`, `KeyLogWitness`, `KeyLogTimeAnchor`, `SemanticRootRecovery`, `FlowRecovery`, `KeyLogRecovery`, `AuthorityRecovery`, `Manifest`, `GuardModule`, `CaptureFrame`, `Swarm`, `StopRoot`, `ClusterPeer`, `Subject`, `QuorumMember`, `EpochAnchor`, `SlotAnchor`, `FederationIdentity`, `ReleaseBuilder`, `GovernanceAuthority`, `OperatorConfig`, `SecretBroker`, `AttestationAuthority`, `ProofBundleIssuer`, `AuditRunner`, `TrustServiceAttestation`, `ChannelFunding`, `ChannelReservation`, `ChannelReleasePublisher`, `EconomicAnchor`, `ExemptJws`, `ExemptDsse`. There is no seal role and no PKI role: seals are a separate key type, and `chio-pki` signs X.509 outside `Signer`. A schema id has one role, with exactly two exceptions that every role may sign, each only about the signing key's own custody (the statement's key id must equal the signer's): `chio.key-log.key-authorization.v1` (bootstrap, rotation, retire and revoke authorizations, which main signs under `chio.key-log.event.v1` today) and `chio.keyring.artifact-signature.v1` (the keyring's fence statement). `chio.key-log.event.v1` is signed by `KeyLogRecovery` only. The schema ids per role are in card `w1b-keyset-roles-seal.md`; ids with no identified signer stay refused until the body freeze.
- **Change requests against the frozen list, ruled by chio-lead 2026-12-12 after the freeze-list read.** CR-1: a 29th role, `GovernanceAuthority`, signs `chio.governance-receipt.v1`; it must not share `Capability`, or a lease-key holder could approve its own destructive step. D2 replaces the old workflow signer with `chio.workflow.vendor-attestation.v1` under Subject. Require buyer proof before removing the prior signed id. No-enum-change assignments: `chio.evidence_export_commitment.v1` and `chio.compliance.certificate.v1` to `Receipt`; `chio.certify.check.v1` to `Subject`; the six `chio.finding.effect.*` ids, `chio.evidence_export_manifest.v1` and the other `chio.certify.*` ids are unsigned tags with no row; `chio.enterprise.evidence-export-bundle.v1` stays refused (no production signer). CR-3 assigned `OperatorConfig` these six ids before the pheromone cut. Remove policy, peer weights and query report with that cut and retain the other three from this list (`chio.runtime.verifier-trust-bundle.v1`, `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1`, `chio.mcp.cage-launch-policy.v1`, `chio.root-policy.v1`); each verifier keeps its own pin, and the role stops a kernel's hot signing key from signing the configuration that checks it. Nothing on main loads operator-supplied runtime artifacts or verifier keys: the process host sets none, and the only caller that sets them is the loopback harness, which makes the artifacts and the key itself. Card a8r makes it impossible to put an artifact on the admission hook without a non-empty key list; a production loader is an owner question. Further assignments: `chio.federation-open-admission-policy.v1` and `chio.federation-policy.v1` to `FederationIdentity` once pinned by a8q; the two agent passport presentation responses and the passport verifier policy to `Subject`; `chio.portable-agent-passport.v1` stays refused; model cards were first ruled a third-party cosign item and that ruling was reversed on 2026-12-12: no third party ships them, so they carry an ML-DSA-87 signature under `OperatorConfig` (new schema id, configured trusted publisher keys, fail closed), and Sigstore is deleted completely as section 5.6 says, with no deny-gate exception. CR-5 adds `chio.bedrock.iam-principals.v1` to `OperatorConfig` (the Bedrock adapter's IAM principals file, off its Sigstore bundle). The tenant policy file that lists Sigstore identities and `chio attest supply-chain verify` are deleted with Sigstore. The four federation export ids with no signer and no caller (activation-exchange, qualification-matrix, quorum-report, reputation-clearing) are deleted with their schemas, examples, registry rows and standards-profile examples in the wave that owns `chio-federation`. The CR numbers in this paragraph describe the original assignments. The closed list above governs. `GovernanceAuthority` means "an authority approves a consequential action" (lead, 2026-12-12); it signs `chio.governance-receipt.v1` and, by CR-8, `chio.web3.deployment-promotion-approval.v1`: the approval that unlocks a non-testnet contract deployment, today a security-owner ECDSA signature in `contracts/scripts/promote-deployment.mjs`. After the wave 6 card the script verifies through the `chio` binary against a pinned key and refuses when none is configured.
- **Registry transition.** At `4a714068aa`, 33 roles include one shared Recovery role. Replace its 20 rows by seven SemanticRootRecovery, twelve FlowRecovery and one KeyLogRecovery assignments. The separate offline kernel root signs only `chio.authority-recovery.v1` as AuthorityRecovery (CR-7). The recovery checkpoint at `9897f9d648` has 33 - 1 + 4 = 36 roles. Keep that checkpoint intact. B3 separately adds the funding, reservation and release publisher roles in role-table-ruled, giving 39 at `c18fb537ed`. B2 adds EconomicAnchor separately for 40, restoring three pending economic ids to single-role status. Use the unsigned canonical batch preimage for v2 checkpoint identity, reverify evidence separately and enforce single-use compare-and-swap. Require both distinct reservation signers over the same canonical body. Require disjoint resolver sets and pairwise negative tests including Capability. The live registry must prove this target before freeze acceptance.
- **Bootstrap (K7).** Derive the log id from the unsigned Genesis body without a log id. Verify the independently pinned cold root's out-of-log enrolment of the distinct bootstrap key for that id before accepting the bootstrap authorization or Genesis. See f1-key-log and f1-seal.
- Roles are enforced **where trust is decided** too: every verifier entry point takes the expected role and resolves keys per role. The SDK verifier requires `trustedIssuers`. A missing or wrong-role key returns the same `UnresolvedSigner { role }` from role-local lookup, without global lookup or verifier invocation.
- `KeySet`, `KeyResolver::resolve(&KeyId) -> Option<PublicKey>`.
- Deleted: `SigningAlgorithm`, `SigningBackend`, `Ed25519Backend`, `HybridBackend`, `pq.rs`, the three floor enums, features `pq`, `pq-kat`, `fips`, `JwsAlgorithm` (moves to the boundary crate `chio-mcp-remote`, admitting classical algorithms and ML-DSA-87 only).

---

## 4. Scope

**In.** Everything needed to remove classical cryptography from what Chio controls, and the redesigns that removal forces (key ids in bodies, quorum certificates, capability-by-reference, opaque token handles, salted-hash disclosure, release signing).

**Out, tracked as separate projects.** Each is defensible; together they would double the work and none removes a classical primitive.

| Item | Why out |
|---|---|
| Mobile hardware ML-DSA keys, custody levels, Expo bridge | The existing helpers are dead code; deleting them is the migration. |
| Real TEE chain validation | A pre-existing bug at a classical boundary. |
| Sealed key files, `CustodyKeySource`, sealed SQLite seeds | Custody weakness independent of the algorithm. |
| `AwsKmsSigner`, `Pkcs11Signer` backends | Only the release builder needs a KMS, and a workflow step calls it. |
| Witness cosignatures on receipt-log checkpoints | New transparency feature. |
| `chio key *` CLI family | Only flag renames are required. |
| OpenTimestamps SPV verifier | The `require_public_witness` claim is withdrawn from the spec until it exists. Rekor is still deleted. |
| XChaCha20 nonce change, broker subkey split | Symmetric hardening. |
| RFC 7662 introspection | No second party exists. |
| Attested key release | The self-quote gate is removed in preparation with no replacement in this migration. The plan says so once, here. |
| `tls.classical_exceptions[]`, `fips-module` feature, three-tier PKI, `did:web` / `did:key` / `did:jwk` inputs | No named user. Deleted, not deferred. |

---

## 5. Design rulings

### 5.1 Keys, seals and revocation

This replaces my earlier ruling, which the crypto review showed would let one forged signature void the whole archive.

**Key structure per deployment**

1. **Cold root** (SLH-DSA, offline). Signs only: delegation of scoped seal keys, enrolment of operator keys, and suite succession.
2. **Checkpoint-seal key** (SLH-DSA, warm, delegated). Its delegation carries a closed, exact scope set: `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}`, so it seals both receipt-log and key-log checkpoint heads (lead ruling 2026-12-12, card w2a). A delegation naming any other scope is refused, and a test pins the set. The sealer rule applies to each scope separately: each head is taken from its own local log store. Seals a checkpoint head about hourly, at shutdown and on demand. It runs in a separate sealer process, not in the kernel. **Compromise consequence:** one compromised checkpoint-seal key can forge seals over both kinds of checkpoint, so it can make a forged receipt-log head and a forged key-log head (and with it a forged `Recover` or a confirmed forged revocation) look sealed. It is revoked by the cold root like any seal key, and seals at or after the revocation position are refused. Both grant and revoke must bind the K7 log id of the independently trusted checkpoint. Match revocation to the original delegation by its complete body digest, including the log id. Forbid log id and effective position on both release actions.
3. **Operator key** (ML-DSA, enrolled under the cold root). The cold-root-enrolled bootstrap key authorizes Genesis. A separate checkpoint operator signs log heads. Rotation requires both leaf authorizations.
4. **Leaf keys** (ML-DSA: receipt epoch keys, capability authority, TLS, transport auth). Enrolled by the operator key (a Genesis event in the `bootstrap` slot) and rotated with no seal. A Rotate event carries two key authorizations: the old key's (`old_key` slot, proving possession of the key being retired) and the new key's (`new_key` slot, proof of possession). A lost old key goes through Recover under the recovery quorum, never through Rotate (steward ruling 2026-12-12, matching card w2a). A seal here would add nothing: an attacker who can forge ML-DSA forges under keys already enrolled.

**Sealer rule (normative).** A sealer takes its subject from an independent source: the local log store for heads, a human for releases and operator keys. It never seals a signed message received over the network. Every seal is verified before release.

**Two trust modes.** A verifier either pins role keys directly (no key log, no seal; this is what tests and single-node dev use) or pins a cold root and uses the key directory. Nothing else.

**Revocation**

1. A key's status is evaluated **at the artifact's anchored position in the log**, not now. A revocation carries a log position and denies artifacts anchored after it.
2. An artifact proven under a sealed head that precedes the revocation stays valid.
3. An unsealed `Revoke` or `Retire` is **provisional**. The next sealed root confirms it or drops it. That is how a forged revocation is undone without re-using a key id [V `chio-keyring/src/state.rs:872-876` forbids re-use].
4. New event **`Suspend`**: signed by the recovery quorum's ML-DSA keys, unsealed, stops new signatures under the active key being honoured until a sealed `Recover`. This is the emergency path; today the active key cannot be revoked at all [V `state.rs:725-748`].
5. `AbortRotation` stays unsealed; it needs both the active and pending keys or the recovery quorum [V `state.rs:677-724`].

**Why archive verification needs two proofs (lead ruling 2026-12-12, card w2a; do not merge them).** An artifact's log position comes from a time anchor signed by an ML-DSA key. After a lattice break that key can be forged, and a new artifact can be anchored at an old, sealed position, backdating it before a revocation. So the key log alone proves only a key's status (`KeyStatusArchiveVerified`). An artifact is archive-verified only when its own hash is included in an SLH-DSA-sealed log at or before that position. That inclusion is hash-based and survives a lattice break. The artifact-level type is constructible only from both proofs. A later change that derives it from the anchor alone reopens backdating.

**Receipt checkpoints (S-S4).** Both signatures cover the canonical checkpoint including `receipt_key_log` with the Receipt log's `log_id`, `checkpoint_hash` and positive u53 `tree_size`. Require the latest witnessed consistent local head at sealing. Without it, refuse checkpoint issuance. Prove that exact head in sealed history. Never replace it with a later head. Use tree sizes (checked leaf index plus one) within this log only. For bound position p require grant <= p < revoke when revoked and p <= artifact anchor. Keep independent receipt inclusion and key-status proofs. No archive promotion until both validate.

**Two verification results**, in the spec and every SDK: *signature-verified*, and *archive-verified* (consistency proof to a sealed head). The offline bundle verifier requires the second. No API returns a bare success for the first. This is what makes stripping a seal detectable.

**What the seal delivers, stated exactly.** (a) Releases cannot be forged. (b) Receipts under a sealed head stay provable after a lattice break. (c) A root survives from which a new suite can be enrolled. It does not protect live authorisation. The threat model, `spec/SECURITY.md` and the `root_seal_stripping` threat are written to these three points.

### 5.2 Receipts, checkpoints, capabilities (kernel)

- Signer field is named `signer` in receipts and checkpoints; `issuer`, `subject`, `delegator`, `delegatee` in capabilities; `agent_key_id` in DPoP. All are `KeyId`.
- `KernelAuthorities` gives each authority its own `RoleSigner`. It lands in the cutover at wave 3, not on main beforehand, so fixtures are regenerated once.
- **Capability over HTTP.** Tokens no longer fit in a header. `POST /v1/capabilities/present` takes the token in the body and returns a **random 32-byte handle**, stored hashed, valid only for the caller that presented it. Every presentation carries a single-use proof signed by the token's subject key, so possession is proven once; the handle then binds to the presenter's mTLS certificate when there is one, otherwise to the subject key, and each use without mTLS carries a fresh proof (cards a8a, a8i-2; lead ruling 2026-12-12). A bearer session never binds. The presentation route answers every refusal with one status and body. `X-Chio-Capability` carries that handle. A content hash may identify a token; it never authorises one. The `chio_capability` query-parameter fallback at `chio-tower/src/evaluator.rs:331` is deleted.
- DPoP proofs travel in the request body [V `kernel_service.rs:676`; the MCP edge carrier is experiment 34].
- OAuth access tokens are opaque 32-byte handles bound to the grant's `cnf` and checked on every lookup. The store holds claims, not a JWS signed and verified by the same process.
- Selective disclosure: BBS is deleted, and the receipt body has no `disclosure` member (ASSUMPTIONS ruling, 2026-12-12: parameters stay in the clear unless the owner chooses salted commitments; superseded text removed 2026-12-12 at the body freeze).

### 5.3 Federation

- **Quorum certificate** replaces FROST: exactly `t` ML-DSA signatures from distinct members, ascending `member_id`, schema `chio.quorum.authorization.v1`. Signatures are independent and never aggregated, so rogue-key attacks do not apply.
- **Roster chain is in the log.** Epoch checkpoints and completed-slot checkpoints are leaves of the witnessed, sealed log. Chain walking and historical verification require an inclusion proof for each link and that the predecessor precedes the successor. A rotation certificate's `issued_at` must fall inside the predecessor's validity window. A member removed by a rotation has its key id recorded as retired in the link and is refused afterwards. Rosters have a maximum lifetime.
- **Claim:** consistency rests on the anchors and the log; authorisation rests on the quorum. Single-key anchors are accepted on that basis.
- No confidential key distribution remains, so nothing is sealed to a recipient.
- **iroh:** a third provider in `chio-tls`, `MLKEM1024` only. The Ed25519 endpoint key is a dial address, not an identity; `PeerAuthV1` (exporter-bound mutual ML-DSA) runs above it. No 0-RTT and no application data before `PeerAuthV1` completes. `directoryDigest` must be the verifier's current directory version or within a stated staleness bound. Under D2 (d) the Ed25519 key carries no security weight, so `PeerAuthV1` must gate every lane, gossip and blobs included; a lane that cannot be gated behind it is not used. Decision 4 applies if the pure group fails.

### 5.4 Transport and identity

- **`chio-tls`** is the only place a TLS config is built. `Profile::Chio`: TLS 1.3, `MLKEM1024`, ML-DSA-87 certificates. `Profile::External`: TLS 1.3, `X25519MLKEM768` or `SECP384R1MLKEM1024` required, WebPKI. A gate fails the build on any other constructor.
- **`chio-pki`**: root and leaf, ML-DSA-87, 7-day leaves, on `rcgen` ≥ 0.14.12.
- `ureq` 2 leaves the tree in the TLS joint merge. `ring` leaves the lock at wave 4, when card `w4i` deletes iroh; after card a7g the iroh family is the only path that still brings it in (card a7g, section 9).
- **`did:chio:<KeyId>`** is the only DID method. RFC 9964 JOSE (`AKP`, `ML-DSA-87`, `kid` = `KeyId`) for Chio-issued JWTs. The credential proof `type` is a fixed constant with no year in it.
- Standards status [W]: `draft-ietf-tls-mlkem-11` is in the RFC Editor queue; `draft-ietf-tls-mldsa-06` is on stream hold. Both ends are Chio's, so a stalled draft breaks nothing. rustls 0.23.49 exports `MLKEM1024`.

**Scope of the Chio profile (lead ruling, 2026-12-12).** The Chio profile (TLS 1.3, pure ML-KEM-1024, ML-DSA-87 certificates) is for links between Chio's own Rust processes: control client, cluster peers, kernel hosts to the trust service, broker adapters. Every surface a non-Rust client or a browser can reach uses the public profile (hybrid key exchange, ordinary certificate) and has a boundary register row; Chio-native ML-DSA signatures on the payloads carry post-quantum authenticity there. This scopes owner decision 1; it does not change it. Reason: at the runtime floors the SDKs pin, no non-Rust TLS stack completes a Chio-profile handshake (ASSUMPTIONS.md, assumption 11). Revisit when the pure ML-KEM and ML-DSA TLS drafts are RFCs and the SDK runtimes support them.

**Trust service listeners (lead ruling, 2026-12-12; card a7i).** `chio trust serve --listen` and the internal listener use the Chio profile. A separate `--web-listen` listener, always the public profile and with its own certificate, carries the dashboard, the routes that take no Chio credential (wallets, browsers, third parties) and the bearer-authenticated read routes the dashboard and the SDK receipt-query clients call. No operator write, admin, kernel-host or metrics route is on it: every route not marked web answers 404 there, by a table-driven test. Without `--web-listen` there is no browser or third-party surface and startup logs say so. The Docker start script refuses when both listeners are enabled and only one certificate is supplied.

### 5.5 Chain and third-party boundary

- Escrow and bond release are authorised on chain by an LM-OTS signature. The key is bound off chain by an ML-DSA-signed offer. `EscrowTerms` gains `releaseKeyOfferDigest` so `escrowId` commits to the exact offer; the beneficiary verifies the offer before performing. HKDF `info` uses fixed-width fields. The release secret store is keyed to the master secret's identity, so a master secret restored next to an empty store can sign for nothing issued before, and restoring an earlier copy of the store's database is refused (card c1). A whole-volume snapshot restore is not detected; after any restore every issued and unsigned key is abandoned, and the escrow or bond pays out at its deadline. WS6 owns that store.
- On-chain messages are Keccak digests carrying type hash, chain id and contract address. `ecrecover`, EIP-712 release signing, `permit` and the Solana path are deleted.
- No algorithm fields in Chio-native evidence bodies (`classical: true`, `peer_leaf_key_alg` and the like are cut). A body records the third-party artifact's digest and its register tag. `max_classical_root_ttl_secs` stays as the one behavioural control.

### 5.6 Release signing

- A release manifest carries the builder's ML-DSA signature (KMS key, reached from the release workflow) and an SLH-DSA seal from a delegated release-seal key.
- **Project key directory, owned by WS6:** a flat file. For each release key: the enrolment statement bytes, and the cold project root's SLH-DSA signature over its wrapper. `verify-release.sh` is then a handful of `openssl pkeyutl -verify` calls with OpenSSL 3.5 and `sha256sum` (experiment 18 proves or kills this claim).
- Rollback protection is the manifest's sequence number, enforced by the verifier.
- The root pin reaches users through docs and installers served over WebPKI. That bootstrap is a register row.
- Sigstore, cosign and Rekor are deleted. Registry-native provenance is labelled non-load-bearing.

---

## 6. Schedule

One size scale: **S** under a day, **M** about three days, **L** a week or more.

### Phase A: on arc main, green PRs

The mirror to chio freezes at A1. None of these depends on ML-DSA.

| # | Item | Size | Owner |
|---|---|---|---|
| A0 | Tracking issue (cited by every regression-test deletion); run experiments 1 to 9, 13, 23, 36 on workstation2 or in CI | M | WS7 |
| A1 | Delete floors, the hybrid, ML-DSA-65, P-256 and P-384 signing backends, features `pq`/`pq-kat`/`fips` in eleven manifests [V]. The P-256, P-384 and hybrid key and signature data forms stay on main, parsed and never verified, and are deleted in wave 1 (card W1a), because the required Kani lane builds its fixtures on the P-256 key type (lead decision 2026-12-11; card A1b cancelled). **Same PR:** compliance-certificate schema and codegen losing `crypto_floor`; `chio-tee-fips.yml` steps and the contract checks that pin them; threat `pq_signature_downgrade` with its test and evidence; the self-quote gate in `boot.rs`; `pq` features in WS6's crates; `accepts_hybrid_signatures` | L | WS1 with WS2, WS5, WS7 |
| A2 | Route every direct classical-crate signer through the signing trait | L | WS2, WS3 |
| A3 | Add `spec/schemas/crypto-encodings.v1.schema.json` as the canonical table of key, signature and `did:chio` patterns, with a committed site map (148 schema files, 261 sites [V]). Schema files keep inline patterns; a required `--check` fails unless every site is byte-equal to its canonical definition, and `--write` re-stamps all sites. The cutover edits the table and runs `--write`. No loosened interval. Steward ruling 2026-12-11: stamped patterns in place of a cross-file `$ref`, because codegen, about 12 test registries, one production validator and the Python and TypeScript validators have no resolver for it. Digest patterns are out of scope | M | WS5 |
| A4 | `cargo xtask regen-signed --check\|--write`: regenerates into a temp tree with the KAT signer and diffs | M | WS7 |
| A5 | Gates in report-only mode, allowlists filled from main | M | WS7 |
| A6 | Suite crates as dev-dependencies of `chio-pq-crosscheck` only; exact pins; cargo-vet entries; vendored ACVP and Wycheproof vectors. No removals yet | M | WS1 |
| A7 | **TLS track**: `chio-tls`, `chio-pki`, every client and server switched in one merge, `ring` and `ureq` 2 removed. Shares only the vendored aws-lc-rs with the signature work | L + L | WS4 |
| A8 | Capability-by-reference transport; opaque OAuth handles; entropy-misuse fixes (`Keypair::generate()` used as an RNG); Solana deletion; `webauthn-rs` bump | M each | WS5 (`chio-tower`), WS4, WS2, WS6 |

### Phase B: `project/pq-cutover`, red, one merge

A workflow on `project/**` reads a committed frontier file and runs `cargo test -p` for every crate below it. **A wave is done when its crates' tests pass**, not when they compile. Only the wave-8 worker regenerates baselines, manifests and hashes.

**Crate ownership (chio-lead, 2026-12-12).** Every workspace crate on the cutover is owned by exactly one card, which delivers it compiling and tested on the stack: mechanical migration plus semantic changes. A card migrates its crates only after all their workspace dependencies are migrated. The map, in topological order with owner cards, is `crate-migration-order.md`.

| Wave | Content | Depth | Workers |
|---|---|---|---|
| 1 | `chio-core-types`: suite module, wrapper v2, core types, `KeyId`, `KeySet`, `RoleSigner`, seal types; remove `ed25519-dalek`; `chio-test-support` helpers | 0-1 | 1 (WS1) |
| **Freeze** | **Body freeze**: every signed body, `keys` placement per envelope, and the role of every schema id, delivered as schema files | | WS2 with WS1; WS3, WS4, WS6 supply their rows |
| 2 | `chio-kernel-core`, `chio-keyring` (provisional revocation, `Suspend`, delegations), `chio-did`, `chio-federation` (quorum certificate, roster chain), economy leaves | 2-8 | 4 |
| 3 | Prioritize w3x design. Land `chio-core` (w3d-1), then `chio-manifest` (w3-sweep-2), then `chio-binding-helpers` and the xtask vector generator (w3x), then FFI. Other work includes `chio-credentials`, `chio-settle`, `chio-kernel` with `KernelAuthorities` | 9-12 | 2 |
| SDK start | SDKs begin against generated vectors: Rust KAT signer writes, Go reproduces byte for byte, Python and Node verify | | WS5 |
| 4 | Protocol adapters, `chio-anchor`, guards, `chio-http-core`, iroh deletion (`w4i`) | 13-17 | 3 |
| 5 | `chio-store-sqlite` (311 length limits on key, signature and id columns, each listed in `cards/skel-w5-store-sqlite.md`, plus 155 on JSON and proof columns; the earlier figure of 371 is withdrawn, 2026-12-12), `chio-proof-room`, `chio-control-plane` | 18-20 | 2 |
| 6 | Products, `chio-mcp-remote`, `chio-cli` | 21-23 | 2 |
| C | **`project/pq-contracts`**, branched after wave 1, merged into the cutover before wave 8: `chio-lms`, the Solidity verifier, escrow and bond changes | | WS6 |
| 7 | `sdks/`, `fuzz/`, `formal/`, `tests/`, `examples/` | | 4 |
| 8 | `regen-signed --write`: vectors, 7,312 proof-room fixture files, goldens, corpus seeds | | 1, on workstation2 |
| 9 | Spec, IETF draft, CLAIMS, threat model, docs (drafting starts at wave 1) | | 2, with chio-docs |

Named cutover item (lead ruling 2026-12-11): the cross-operator relay and federation HTTP links, which card a7e builds on the External profile, move to the Chio profile in wave 4, once the federation directory delivers peer roots. Wave 9 does not close while one of them is still External.

Named gate, lock freeze (lead ruling 2026-12-12, enforced by chio-lead): from the gate-promotion card (`w9a-gate-promotion.md`) until the cutover PR merges to main, no PR that changes `Cargo.lock` or the workspace `.rs` file set merges to main, and the last merge of main into the cutover branch happens before w9a starts. w9a builds the ban wrappers, skips and duplicate baseline from the branch lockfile, and the teardown (`w9-cutover-teardown.md`) re-pins the three lockfile digests once; a lock change in that window makes all of them wrong. `pq-gates.yml` runs in enforce mode on the cutover branch from w9a until the teardown deletes it. (Start moved from the teardown to w9a by steward ruling 2026-12-12.)

### Phase C: on main after the merge, before the mirror

Release signing (project root ceremony, KMS builder key, `verify-release.sh`), satellites (eight repos), then `scripts/mirror-to-chio.sh` and `0.2.0-alpha.1`. **Release gate (lead ruling 2026-12-12):** card a8n with single-replica enforcement lands before `0.2.0-alpha.1` is tagged (revised 2026-12-12). a8n puts the capability handle registry, the proof handle store and the caller-proof nonces behind one store trait with a SQLite backing that gives one replica durability across restarts. A SQLite file is not shared between hosts, and an unshared store fails open for replay (a nonce consumed at one replica has never been seen by another), so until card a8n-2 lands `chio api protect` refuses to start when `--declared-replicas` is above 1, whether or not a handle database is set, and the multi-host deploy templates pin exactly one replica. Declaring fewer replicas than are running is operator misconfiguration and the docs say plainly that it allows proof replay. a8n-2 (the same trait over PostgreSQL) is a condition of the release after the alpha. OAuth tokens are not in a8n; they get their own later card. Follow-ups in this phase: refresh the vendored Alpine closure of the security evidence runner image so that `openssl-dev` leaves it (card `a8e-2-openssl-plumbing-removal.md` deliberately keeps it; 203 committed archives, manifest, provenance, lock, two Dockerfile digests and the contract list change together); and a dry run of the macOS release rows without the prepared OpenSSL before the first release candidate. **No release before Phase C (lead ruling 2026-12-12):** no release ships from main and `0.2.0-alpha.1` is not cut until cards c8 to c11 (and c12) have landed. Until then three release gaps are known on main: no rollback protection, signatures made before approval, and the sidecar image tag moving early (c8 and c10, section 3.0).

### Ownership of items no plan claimed

| Item | Owner |
|---|---|
| `RoleSigner`, `AuthorityRole` hosting | WS1 |
| Role assignment for every schema id; body freeze; key-directory and evidence-bundle spec text; DPoP `agent_key_id`; scoped enrolment of seal keys; sealer process | WS2 |
| Federation epoch and slot checkpoints as log leaves | WS3, on WS2's log |
| Disclosure logic | WS4 |
| Capability-by-reference including `chio-tower` | WS5 |
| Sidecar `/chio/verify` (and `POST /v1/receipts/verify`) returns the two verification results of 5.1, never a bare `valid` boolean; found by chio-docs 2026-12-12 against HTTP-SUBSTRATE 2.4 | WS5, in the wave that moves `chio-api-protect` |
| Unassigned signers found by chio-docs 2026-12-12, on the freeze list: agent passport keys, signed configuration files, model cards | WS2 with WS1, before the body freeze |
| Selective disclosure: resolved (ASSUMPTIONS ruling, 2026-12-12: no `disclosure` member; owner question open) | (closed) |
| LM-OTS secret store; project key directory; release runbook | WS6 |
| `deny.toml`, all gates, the boundary register file, the single schedule, cargo-vet budget per track | WS7 |

---

**Schedule fact: the body freeze is about three times the planned scope (2026-12-12).** A re-diff of the 415 signed-artifact ids registered on main against the role rows found about 177 live ids without a role, against the 54 the roles card deferred to the freeze. Each is refused by every role signer until it has a row, so the gap fails closed. The lead's criterion per id: delete it when nothing signs it in production and nothing verifies it outside tests; otherwise place it in an existing role with the same key holder; reopen the enum only where the key holder is distinct and a compromise of an existing role must not reach the artifacts, with one role per such holder. The table is `cards/role-table-rediff.md`. The freeze is re-estimated when that table is complete.

## 7. Boundary register

One file, owned by WS7; the classical-crypto gate uses its row tags as its allowlist vocabulary. Rows 1 to 10 are in `ws6-third-party-boundary.md` section 3 with containment and residual risk.

| # | Classical dependency | Controlled by |
|---|---|---|
| 1 | secp256k1 account signatures, including the account that submits `release` and `anchor` transactions | Ethereum, Base |
| 2 | Chain consensus and sequencing, including Solana for the `chio-anchor` memo lane (a timestamp memo; Chio verifies no Ed25519 signature there) | Ethereum, Base, Solana |
| 3 | ERC-20 token contracts | Token issuers |
| 4 | Price-feed signatures in `chio-link` | Oracle networks |
| 5 | TEE quote chains | AMD, Intel, AWS, Azure, Google |
| 6 | (unassigned: WebAuthn and passkeys are scheduled for removal at cutover; no production surface. chio-lead, 2026-12-12) | none |
| 7 | App Attest, Play Integrity | Apple, Google |
| 8 | GitHub Actions OIDC to the builder KMS; trusted publishing | GitHub, registries |
| 9 | Registry signatures and provenance | Registries, Sigstore |
| 10 | Bitcoin proof-of-work via OpenTimestamps (no signature) | Bitcoin |
| 11 | Deleted 2026-12-12: the iroh transport is removed (card `w4i`), so Chio holds no iroh key | (none) |
| 12 | Public WebPKI chains, and the **P-384 leaf keys Chio generates** for browser-facing listeners | CAs, browsers |
| 13 | Hybrid groups offered to third parties in `Profile::External` | Peers |
| 14 | External IdP JWT algorithms | IdPs |
| 15 | KMS and Vault transport: server authentication is classical WebPKI, so a forged certificate reads a KEK | Cloud providers |
| 16 | Distribution of the release root pin, installers and docs | WebPKI, GitHub |
| 17 | Database links: TLS to the operator's Postgres through sqlx with default groups (D1) | Operator, database vendor |
| 18 | AES-128-GCM for QUIC Initial packets on iroh links (D2; a protocol requirement, not a classical public-key dependency) | RFC 9001 |
| 19 | OID4VP wallet key-binding algorithms: a third-party wallet proves key binding with the classical algorithm it supports (lead ruling 2026-12-11; the row is defined in CHIO-PQ-1 section 15) | Wallet vendors |
| 20 | AWS SDK links (STS, KMS, Bedrock and the rest): the stable AWS SDK takes no custom rustls provider, so these links cannot go through `chio-tls` (lead ruling 2026-12-11). Card a7g measures and records the provider and key-exchange groups the SDK ends up with | AWS |
| 21 | TLS to the Kubernetes admission webhook (`sdks/k8s/webhooks`): kube-apiserver chooses the handshake and the cluster's webhook configuration chooses the classical certificate chain. The admission decision does not rest on it: the webhook verifies the ML-DSA-87 capability itself. Listener is TLS 1.3 only after card a8v | Cluster operator, Kubernetes distribution |
| 22 | Trust service web listener (`chio trust serve --web-listen`): TLS 1.3 with a hybrid ML-KEM group and a classical WebPKI certificate, because browsers, wallets and third-party clients cannot speak the Chio profile. It serves only the third-party protocol routes, the dashboard files and the bearer-authenticated read routes the dashboard and the SDK receipt-query clients call (listed in card a7i); on those, confidentiality rests on the hybrid key exchange and the caller is authenticated by a bearer, so an attacker who can forge the classical certificate in real time can read and replay that bearer for those read routes. No operator write, admin, kernel-host, peer or metrics route is served there (table-driven test in card a7i). Off unless `--web-listen` is given | WebPKI; closes when browsers accept ML-DSA certificates |
| 23 | External DID resolvers reading `did:chio` documents: the verification method is a `JsonWebKey` with the JOSE `AKP` key type and `alg` `ML-DSA-87` (IETF draft-ietf-cose-dilithium, revision 11, sent to the RFC Editor in November 2025; the card worker confirms and cites the published RFC number). A resolver that does not know `AKP` fails closed and gets no key. Chio's own resolver reads only this form (lead ruling 2026-12-12, card w2b). | Third-party DID resolvers; closes for each resolver when it supports `AKP` |

Recorded residual, not a classical dependency: 256-bit hashes bind at 128-bit collision strength (decision 3).

---

## 8. Verification and gates

- **Known answers.** NIST ACVP sigGen and sigVer for ML-DSA-87 and SLH-DSA-SHA2-256s, plus Wycheproof, on every verifier: aws-lc, RustCrypto, OpenSSL (through Node and pyca), Go. If aws-lc-rs cannot take a supplied `rnd` (experiment 1), sigGen runs on the portable backend and Go, and aws-lc is covered by sigVer and cross-verification.
- **Differential.** `chio-pq-crosscheck` on x86-64, aarch64 and wasm32. The wasm verifier is fuzzed against aws-lc with structured mutation of valid signatures (hint encoding, `z` bounds, `c~`). Arbitrary bytes never reach those paths.
- **Negative vectors.** A body with an `algorithm` member, a v1 wrapper, an Ed25519 key, a seal-stripped head presented for archive verification, a forged unsealed `Revoke` against a receipt under an earlier sealed head, a provisional revocation omitted from the next sealed root, a roster link with no log inclusion, a content hash presented as a capability handle.
- **Formal.** `ASSUME-ED25519` is replaced by `ASSUME-MLDSA` and `ASSUME-SLHDSA`. Kani keeps the wrapper and exempt-format disjointness obligation. Lean and TLA+ models are believed abstract over the scheme (experiment 31).
- **Timing.** dudect on ML-DSA signing is informational.
- **Gates, WS7 only:** `deny.toml` bans (`ed25519-dalek`, `frost-*`, `ring`, `p256`, `p384`, `x25519-dalek`, `bls12_381`, `hpke`, `ml-kem`, `openssl`, and the crates `sigstore` and `tough` (lead ruling 2026-12-12; the cosign tool in release workflows stays as boundary rows 8 and 9; the ban enforces once a8s and the Sigstore module deletion have removed the last user)), `check-classical-crypto.py` with the register as allowlist, a feature gate, SDK dependency check, vector completeness against `registry.json`, the TLS-constructor gate.
- **Pins.** Exact versions for `ml-dsa`, `slh-dsa`, rustls and aws-lc-rs; any bump is a reviewed change with the full ACVP and Wycheproof run. `ml-dsa` 0.1.3 is two days old and rustls 0.23.49 was released today [W].
- **Review.** The owner is the second reviewer for the body freeze and the gate allowlists; agents do not review each other's baselines. **How this applies while the owner is away (chio-lead, 2026-12-12):** chio-lead does the lead review of each freeze tranche when the steward flags it. The waves then build against that tranche on the cutover branch, where the work is red and reversible. The owner's second review of the freeze baseline and the gate allowlists is a hard gate on the cutover PR to main: it is a w9 checklist item and a pending review in `OWNER-QUESTIONS.md`. Any format change that review requires goes through the waves before the cutover merges. No agent takes the owner's place as second reviewer.

---

## 9. Unverified assumptions

The full table of 37, each with its cheapest experiment and what it blocks, is section (c) of `review-consistency.md`. Experiment 4 (HPKE) no longer matters. These gate the first week and run in A0:

| # | Assumption | Blocks |
|---|---|---|
| 1 | Vendored aws-lc-rs 1.18.1 ML-DSA-87 signing is hedged and keeps the seed | Wave 1 |
| 2 | `ml-dsa` 0.1.3 builds `no_std` for wasm32 | A6 |
| 3 | `slh-dsa` 0.2.0 verifies SHA2-256s in about 1 ms | Wave 1 |
| 5 | Vendored aws-lc-rs satisfies rustls 0.23.49 for `MLKEM1024` and ML-DSA-87 certificates | A7 |
| 6, 7 | rustls loads seed-only ML-DSA keys; `rcgen` issues ML-DSA-87; a pure handshake completes | A7 |
| 8, 9 | reqwest, ureq 3 and sqlx accept the `chio-tls` config | A7 |
| 13 | iroh without `ring`, negotiating pure `MLKEM1024` | Decision 4 |
| 17 | Go `SignDeterministic` equals the Rust KAT output byte for byte | Vector freeze |
| 18 | `openssl pkeyutl` verifies pure ML-DSA-87 over a raw 152-byte message, and SLH-DSA-SHA2-256s; **and signs SLH-DSA-SHA2-256s hedged** | Sealer, release signing |
| 23 | Test wall time with ML-DSA in the dev profile | Wave 2 |
| 36 | cargo-deny `wrappers` and feature bans behave as assumed | A5 |

Also unverified: the 2030 and 2035 dates in NIST IR 8547 (one PDF read, not re-checked); that the 0.1.0 packages are live on the registries; every speed figure.

---

## 10. Definition of done

**Cutover merge.** Each line is a command that succeeds or prints nothing on arc main.

- `cargo deny check bans advisories licenses sources` passes with the section 8 bans.
- `python3 scripts/check-classical-crypto.py` passes; every allowlist entry carries a register tag.
- `git grep -nE 'crypto_floor|CryptoFloor|allow_classical|allow_hybrid|pq_required|HybridBackend|SigningAlgorithm|signing-wrapper\.v1|MlDsa65|ML_DSA_(44|65)|KeyKind' origin/main -- crates sdks spec tests fuzz formal xtask scripts` prints nothing.
- `git grep -nE '^(pq|pq-kat|fips) *=' origin/main -- '**/Cargo.toml'` prints nothing.
- `git grep -nE 'ed25519-dalek|frost-(ed25519|core)|hpke|ml-kem|fips203' origin/main -- Cargo.toml 'crates/**/Cargo.toml'` prints nothing; `fips204` and `fips205` appear only in the `chio-pq-crosscheck` manifest.
- `test ! -e crates/security/chio-seal`.
- `cargo test -p chio-pq-crosscheck` passes on x86-64, aarch64 and wasm32; ACVP reports zero skipped ML-DSA-87 and SLH-DSA-SHA2-256s cases.
- `cargo xtask regen-signed --check` passes; `sha256sum -c tests/bindings/vectors/MANIFEST.sha256` passes; vector completeness reports every registry id covered.
- The negative vectors of section 8 exist and pass in Rust and every SDK.
- `scripts/check-threat-coverage.sh`, `check-formal-proofs.sh`, `run-kani-manifest.sh`, `check-portable-kernel.sh` pass; `pq_signature_downgrade` is gone.
- The four required CI contexts are green on the merge commit; nightly, fuzz, sanitizers, Miri, SDK parity and the bench lane have each run once and are green; `grep -c 'provisional = true' bench/budgets.toml` prints 0.
- `spec/ietf/CLAIMS.md` names the merge commit as its baseline and states the security claim of decision 3.

**First mirror.** In addition:

- Decisions 5 to 8 are answered.
- The cold project root exists, the release keys are enrolled, and `verify-release.sh` verifies a real release artifact on a machine with only OpenSSL 3.5.
- `scripts/mirror-to-chio.sh --dry-run` succeeds and the greps above print nothing on the filtered tree.

---

## 11. Review findings and where each is resolved

| Finding | Resolution |
|---|---|
| B1 unsealed revocation voids the archive | 5.1 revocation rules; `Suspend` |
| M1 cold root signing hourly; no sealer rule | 5.1 key structure; sealer rule |
| M2 seal is no hedge for enrolment | 5.1 "what the seal delivers"; leaf keys unsealed |
| M3 roster chain has no fork choice | 5.3 roster chain in the log |
| M4, R1 `chio-seal` has no consumer | Cut; section 3, section 10 |
| M5 unaudited crates in signing paths | Section 3 implementations; decision 5 |
| M6 content hash as bearer credential | 5.2 random bound handle |
| X1 `RoleSigner` placed too high | 3.1 |
| S1 three schedules | Section 6 is the only one |
| S2 A1 cannot be green | A1 rescoped |
| O1 project key directory unowned | 5.6; WS6 |
| C1 fallible `generate()` | 3.1 infallible |
| X2 to X8 contradictions | 5.2 field names; WS5's SDK minimums and vector contract stand; 5.3 iroh; section 3 hashes; gates WS7 only |
| O2 to O9 unowned work | Ownership table in section 6; O6 is out of scope (section 4) |
| S3 to S8 sequencing | Per-wave tests; generator first in wave 3; A3 by stamped patterns; Phase C; two-key model in 5.1 |
| R2, R3, R7 discriminators | Section 3 encodings; 3.1; 5.5 |
| R4 scope creep | Section 4 |
| U1, U2 | 5.6 flat directory; 5.1 two verification results |
| E1 effort | One scale; section 1 size |
| m1 to m12 | m1, m2 in section 3; m3 in section 4; m4 in section 3; m5 in section 3; m6 in 5.6; m7 in 5.3; m8 decision 2; m9 in 5.5; m10 in section 8; m11, m12 in 5.2 |

---

## 12. Where the workstream files are superseded

Workers read the workstream file for detail and apply these corrections.

| File | Superseded parts |
|---|---|
| `ws1-core-suite.md` | Delete `chio-seal`, all KEM types, `KeyKind`, kind bytes, `kem1.`, `chio.root-seal.v1`, `RootSealBody`, the `fips203` oracle, `SUITE` constant, `fips-module` feature. `generate()` infallible. `RoleSigner` and `AuthorityRole` are hosted here. `ml-dsa` is not in the std signing path. Seals are signed by OpenSSL. Roster and pin digests are SHA-256. Revocation text in 1.3 is replaced by 5.1. |
| `ws2-kernel-authorities.md` | Its phases A, B, C are replaced by section 6. Revocation and seal rules replaced by 5.1. `KernelAuthorities` lands at wave 3. Out: C4 backends, C5 sealed files, C8 CLI family, witness cosignatures. `kind` members and column removed. Field name is `signer`. New owned items per the ownership table. The capability handle is random and bound to the presenter, never derived from token content (5.2). Leaf-key enrolment and rotation are unsealed (5.1, lead ruling 2026-12-11). `RootSeal` is not an `AuthorityRole`. Execution nonces and the caller dispatch authorization move from `Receipt` to the `Dispatch` role (3.1). |
| `ws3-federation-threshold.md` | Roster chain gains log inclusion and ordering (5.3). No hybrid fallback on iroh. `roster_digest` is SHA-256. iroh auth conditions in 5.3. Every digest in this file that is SHA-512 becomes SHA-256, `roster_digest` included. `PeerAuthV1` gates every lane (D2). |
| `ws4-transport-identity.md` | Lands on main as A7, before the cutover. Out: `classical_exceptions`, three-tier PKI, `did:web`/`did:key`/`did:jwk`, introspection, stored JWS, XChaCha20 change, `HandshakeFacts`, ML-DSA-44/65 in `JwsAlgorithm`, "algorithm-agile". `External` groups cut to two. Disclosure salt fixed per 5.2. Pins are SHA-256. The credential proof `type` has no year in its name. sqlx is not vendored or patched (D1). |
| `ws5-sdks-spec-vectors.md` | `X-Chio-Capability` carries a bound random handle, not a content hash. `trustedIssuers` required. Two verification results. Mobile hardware keys out. SDK work starts after the generator in wave 3. |
| `ws6-third-party-boundary.md` | LM-OTS single key per decision 2 (LMS tree only if the owner keeps partial release). Offer digest in terms. Flat project key directory. Out: TEE chain validation, OpenTimestamps SPV verifier, passkey presence record. No `classical` fields. Register moves to WS7's file with rows 11 to 16. Out: mobile ML-DSA device keys. There is no separate seal body: the seal signs the subject's wrapper (section 3). Release keys are enrolled in the flat project key directory that WS6 owns, not in WS2's deployment directory (5.6). Register has 18 rows. |
| `ws7-verification-rollout.md` | Phases and waves replaced by section 6. Definition of done replaced by section 10. No `chio-seal` or HPKE lines. `openidconnect` leaves with Sigstore and needs no wrapper entry. Tests gate each wave. |

---

## 13. What was not done

- No code was built, run or changed. Every implementation fact about a crate version comes from documentation or a registry page.
- Most `path:line` citations in the workstream files were not re-checked. The consistency reviewer checked 21 claims: 17 held, 2 were wrong (both corrected here) and 2 could not be checked.
- The chio mirror, the satellites, the Lean, Kani and TLA+ artifacts, and contracts other than `ChioEscrow.sol` were not reviewed in depth.
- Side-channel behaviour of every implementation is unexamined.
- The affected algorithm family in the 2026-12-05 joint statement is still unnamed by any primary source. This plan does not depend on which it is.
