# Consistency and implementability review of the seven PQ plans

Reviewed: `BRIEF.md` and `ws1` to `ws7` in this folder, against arc `origin/main` `2949907fc5`. Code was read only through `git -C /Users/connor/backbay/chio/arc <grep|show|ls-tree> origin/main`. No builds, no web. Evidence format: plan file and section, or `path:line` on arc `origin/main`.

Ranks: **BLOCKER** (the merged plan cannot work as written), **MAJOR** (resolve before implementation starts), **MINOR**, **NOTE**.

Totals: 4 BLOCKER, 29 MAJOR, 30 MINOR, 7 NOTE.

## Index of BLOCKER and MAJOR findings

| ID | Rank | Title |
|---|---|---|
| X1 | BLOCKER | `RoleSigner` and `AuthorityRole` are defined above the crates that must use them |
| S1 | BLOCKER | Three different "Phase A" lists; WS2 Phase C and most WS3/4/6 work is in no wave |
| S2 | BLOCKER | Preparation item A1 cannot pass CI on main as scoped |
| O1 | BLOCKER | No plan owns the project key directory that release verification and the first mirror depend on |
| C1 | MAJOR | `Keypair::generate()` becomes fallible in WS1; WS2 and WS7 size the work as source-compatible |
| X2 | MAJOR | Receipt signer field has two names (`kernel_key`, `signer`) and two SQL forms |
| X3 | MAJOR | Runtime minimums and allowed SDK libraries differ between WS1, WS5 and WS7 |
| X4 | MAJOR | Vector contract: WS7 and WS1 require Python to reproduce signature bytes; WS5 shows it cannot |
| X5 | MAJOR | TLS: iroh cannot use the `Chio` provider, WS3's own constructor breaks WS4's gate, hybrid fallback breaks the owner's rule |
| X6 | MAJOR | WS7 still plans for a WS3 sealing envelope that WS3 deleted |
| X7 | MAJOR | Gate ownership ruling not reflected: five plans add gates and edit `deny.toml`, with conflicting lists |
| X8 | MAJOR | Trust-pin digests: WS4 and WS6 pin by SHA-256 against the SHA-512 ruling |
| O2 | MAJOR | Receipt `disclosure` field and `disclosure_seed` storage are claimed by nobody |
| O3 | MAJOR | Capability-by-id: kernel and `chio-tower` side unowned; id definition clashes with the existing token id |
| O4 | MAJOR | DPoP `agent_key_id` change unowned; all three plans guess at transport |
| O5 | MAJOR | LMS leaf state and release master secret are assigned to WS2; WS2 does not mention them |
| O6 | MAJOR | Attested key release, the stated replacement for the self-quote gate, is built by nobody |
| O7 | MAJOR | Role assignment for the schema registry is unsized and the role enum cannot cover WS3/4/6 schemas |
| O8 | MAJOR | Scoped enrolment of SLH-DSA keys (release seal), and a sealed chain for federation checkpoints, are requested from WS2 and absent there |
| O9 | MAJOR | Spec text for the key directory, evidence bundle and `keys` placement has no author; WS5 blocks on WS2 bodies that WS2 does not schedule |
| S3 | MAJOR | Tests do not run until wave 8 and the cutover PR gives no CI signal |
| S4 | MAJOR | "SDKs can start after wave 1 against frozen vectors" is false; the generator sits at depth 11 and 23 |
| S5 | MAJOR | WS2 C5 reuses the FROST custody construction that WS3 deletes |
| S6 | MAJOR | A3 (remove schema patterns on main) is a transitional state, not end state |
| S7 | MAJOR | Release signing and its owner decisions are on the critical path of the first mirror and are in no definition of done |
| S8 | MAJOR | Checkpoint-seal key: hourly online sealing contradicts offline root custody; dev and test bootstrap is undefined |
| R1 | MAJOR | `chio-seal`, ML-KEM key types and `chio.kem-key-binding.v1` have zero consumers |
| R2 | MAJOR | Algorithm discriminators survive under other names (`KeyKind`, `kind`, binary kind byte) |
| R3 | MAJOR | `JwsAlgorithm` stays in `chio-core-types` and gains ML-DSA-44/65, against WS6's claim and WS7's gate |
| R4 | MAJOR | Scope creep: about a third of the L items are not required to remove classical cryptography |
| U1 | MAJOR | `verify-release.sh` "about 30 lines of POSIX shell" cannot verify directory enrolment |
| U2 | MAJOR | "Sealed checkpoint head" has no signed class marker, so seal stripping is undetectable at the artifact |
| E1 | MAJOR | S/M/L scales differ per plan; the total is about 60 worker-weeks, so the cutover branch is not short-lived |

---

## 1. Cross-plan contradictions

### 1.1 Table of shared names

| Concept | Defined in | Definition | Used differently in |
|---|---|---|---|
| `Signer` (Rust) | WS1 1.5 | `public_key`, `sign(SigningMessage)`, `sign_for(&KeyId, ..)` | WS2 1.1 same. WS5 1.5 SDK `Signer { keyId, publicKey, sign(152 bytes) }` cannot sign exempt formats (intended). |
| `RoleSigner`, `AuthorityRole` | WS2 1.1, in `chio-kernel/src/kernel/authorities.rs`, `#[non_exhaustive]`, 17 variants plus `RootSeal` (WS2 7) | wrapper around `Arc<dyn Signer>` with `sign_wrapped(schema_id, body)` | WS1 8a: "closed enum owned by WS2" inside the `chio-core-types` registry. WS2 1.4: `CheckpointSigningContext { signer: &RoleSigner }` in `chio-kernel-core`. WS3 11: federation consumes `RoleSigner`. See X1. |
| `Keypair` | WS1 1.5 | `generate() -> Result<Self>`, `sign_exempt -> Result`, `seed_bytes -> Zeroizing` | WS2 0, 8 and WS7 0 assume today's signatures survive. See C1. |
| `KeyId` | WS1 0 | SHA-256(`"chio.key-id.v1\0"` ‖ kind ‖ key), 64 hex | Same derivation in WS2, WS4, WS5, WS6. Storage differs inside WS2 1.8 (`BLOB(32)` then "read as hex TEXT"). JWT `kid` in WS4 3.1 is an RFC 7638 thumbprint, a second identifier for the same key. |
| `KeyKind` / `kind` | WS1 1.5 `enum KeyKind { Signing, Root, Kem }` | kind byte in the `KeyId` preimage and in binary encodings | WS2 1.5 key file `kind: "signing" \| "root"`, `chio_keys.kind INTEGER`; WS4 4.1 "kind 0x01 = ML-DSA-87". See R2. |
| `KeySet` | WS1 1.5 | `BTreeMap<KeyId, PublicKey>`, re-hash on insert | Consistent in WS2, WS3, WS4, WS5. |
| `KeyResolver` | WS1 1.5 | `resolve(&KeyId) -> Option<PublicKey>` | WS4 4.1 builds `DidChio::resolve` on it. WS3 2.5 adds its own `QuorumRosterLinkResolver`. Nothing resolves a `RootPublicKey`, which WS6 2.5 (release-seal key "enrolled in the key directory") and WS5 1.5 (`rootKeys`) need. |
| `RootSeal` | WS1 1.3 | detached SLH-DSA-SHA2-256s over `RootSealBody`, `root_key: KeyId` | WS2 1.4: `seal: Option<RootSeal>`. WS6 2.5: delegated, scoped key. WS3 2.5: not on rosters; WS1 6 interface row still says "`RootSeal` for roster and epoch roots". |
| Root key custody | WS1 1.3 "their own pinned root keys" | separate keys for directory roots and checkpoint heads | WS2 1.4/1.6: one `RootPublicKey` in `KeyLogPolicy`, "offline or dedicated sealing host", yet sealing hourly in-process. See S8. |
| Receipt signer field | WS1 1.5 | `kernel_key` changes type to `KeyId` | WS2 1.3: renamed `signer`; SQL `signer_key_id`. WS5 1.7 keeps `kernel_key`. See X2. |
| Checkpoint body | WS1 item 6 | `kernel_key` type change only | WS2 1.4 adds `log_id`, `receipt_signers`, renames to `signer`. |
| Signing wrapper v2 | WS1 1.2 | 152 bytes, SHA-512 | Consistent everywhere. WS2 1.1 still writes "the wrapper binds `SHA-256(schema_id)`" under "exists". |
| Wire labels | WS1 0 | `pk1.` `sig1.` `rpk1.` `rsig1.` `kem1.` | Consistent. DSSE `sig` is standard base64 (WS3 4); JOSE is raw base64url (WS4 0.1). Both are exempt formats. |
| Trust-pin digest | Ruling; WS3 2.5 | SHA-512 for pinned trust digests | WS4 1.3/1.7: PKI root and leaf pins are DER SHA-256. WS6 2.4: `vendor_root_sha256`. See X8. |
| Domain strings | WS7 4.6: `chio.<area>.<payload>.v<N>` plus NUL | | NUL present: `chio.key-id.v1\0`, `chio.seal.v1\0`, `chio.quorum.roster.digest.v1\0`, `chio.sd.salt.v1\0`, `chio.attest.report-data.v1\0`, `chio.device-key-binding.v1\0`. NUL absent: `chio.seal.commit.v1`, `chio.sd.leaf.v1` (WS4 4.4), `chio.authority-seed.v1` (WS2 1.1, used as HKDF salt), `chio.web3.escrow-release.v1` (WS6 2.1, salt). |
| New schema ids | each plan | | Hyphen and underscore styles mix: existing `chio.dpop_proof.v1`, `chio.checkpoint_statement.v1`; new `chio.key-file.v1`, `chio.log.witness-statement.v1`, `chio.quorum.roster-acceptance.v1`. WS3 2.4 names both `chio.quorum.authorization-body.v1` and `chio.quorum.authorization.v1` and registers only the second. |
| Node minimum | WS5 1.3: 24.15 | | WS1 6: 24.6+. WS7 4.4: 24.6+. |
| Python `cryptography` | WS5 1.3: ≥ 48 | | WS1 6: 47+. WS7 3, 4.4: 47+. |
| TS library | WS5 1.3: `node:crypto` only | | WS1 6 and WS7 4.4 also allow `@noble/post-quantum`. |
| aws-lc-rs / rustls | WS1: vendored 1.18.1 | | WS4 item 1: rustls 0.23.49, rebase fork to 1.19.0 if needed. WS7 R7: stay on 1.18.1 for the cutover. |
| Internal TLS group | WS4 D2: `MLKEM1024` only | | WS3 5.2, Q3: fallback `SECP384R1MLKEM1024`. WS7 4.1: "PQ key-exchange group first", which implies others follow. |
| TLS provider constructor | WS4 1.3: only `chio-tls` | | WS3 5.2: `IR/src/tls.rs::federation_crypto_provider()`. |
| `chio-seal` | WS1 1.4 | HPKE over ML-KEM-1024 | WS3 0: not used. WS4 2: not used. WS2 7: asks WS4 for "the KEK wrapping primitive"; WS4 points back to WS1. No consumer. |
| Key directory | WS2 (keyring key log plus `chio_keys` table) | per deployment, per role | WS4 1.7 enrols a certificate hash in it. WS6 2.5 enrols release keys with a scope and ships a "directory proof" with every release. WS7 5 adds a "pinned high-water mark". |
| Vault Transit backend | WS2 C4: retarget to `ml-dsa` | | WS1 2: delete. WS4 1.4/9: "Ed25519 by the vendor's API", third-party signer boundary. |
| `openssl` crates | WS6 6: banned outright after `webauthn-rs` 0.6 | | WS4 7.1 and WS7 4.1: banned with wrappers `webauthn-rs-core`, `webauthn-attestation-ca`. |
| Device-key binding challenge | WS5 1.4: SHA-256(`"chio.device-key-binding.v1\0"` ‖ key_id ‖ nonce) | | WS6 2.6: SHA-256(device ML-DSA key ‖ challenge), no tag, full key. |
| `report_data` key | WS6 2.4: "the kernel's ML-DSA-87 key" | | WS2 2: "its Receipt key id". Under WS2 the kernel has one key per role. |
| Capability id | WS5 1.6: SHA-256 of the token's canonical JSON | | `spec/HTTP-SUBSTRATE.md:184`: `capability_id` is the "Capability token ID" today. |
| Error codes | WS5 1.2: `invalid_public_key`, `invalid_signature`, `unknown_key`; delete `unsupported_algorithm`, `signature_algorithm_mismatch` | | WS7 3: legacy encodings "rejected as unknown". WS1 deletes `Error::SignatureAlgorithmMismatch` only. |
| Phase labels | WS7 1: A1 to A6 | | WS2 4: its own A1 to A6 with different content. See S1. |
| S/M/L | WS1 3: days. WS7 2: file counts | | WS2 to WS6: undefined. See E1. |

### 1.2 Findings

**X1 [BLOCKER] `RoleSigner` and `AuthorityRole` are defined above the crates that must use them.** WS2 1.1 puts both in `chio-kernel` (depth 12). WS1 8a needs the role enum inside the `chio-core-types` registry (depth 1). WS2 1.4 puts `&RoleSigner` in `CheckpointSigningContext`, which lives in `chio-kernel-core` (`crates/kernel/chio-kernel-core/src/evidence_verify/builders.rs:8-11`; that crate depends only on `chio-core-types` and `chio-security-types`). WS2 C3 and WS3 11 need it in `chio-keyring` (depth 2) and `chio-federation` (depth 5; `chio-kernel` depends on `chio-federation`). None of this compiles. Also `RoleSigner::sign_wrapped(schema_id, body)` is not a `Signer`, so it cannot be passed to WS1's `X::sign(body, &dyn Signer)`. Fix: put `AuthorityRole` and the role lookup in `chio-core-types` next to the registry. Make the role check one function over wrapper bytes 24..88 (WS1 1.5 already specifies the digest comparison) and make `RoleSigner` a `Signer` that calls it. Then artifact constructors need no second entry point.

**X2 [MAJOR] Receipt and checkpoint signer field has two names.** WS1 1.5 and WS5 1.7 keep `kernel_key` and change its type. WS2 1.3/1.4 rename it `signer` and the column `signer_key_id`; WS1 1.5 argues that `length(kernel_key) = 64` "stays valid" (`caller_execution_ledger.sql:13` confirmed). WS2 1.8 first specifies `key_id BLOB PRIMARY KEY CHECK(length(key_id) = 32)` and three bullets later says key ids are 64-hex TEXT. Fix: one name (`signer`) in bodies, schemas and vectors; key ids are 64-hex TEXT in SQLite; delete the BLOB(32) text.

**X3 [MAJOR] Runtime minimums and allowed libraries differ.** See table. WS7's `check-sdk-crypto-deps.py` (4.4) would admit `@noble/post-quantum`, Node 24.6 and `cryptography` 47, all of which WS5 1.3 rejects with reasons. Fix: WS5's values are the only ones (Node ≥ 24.15, `cryptography` ≥ 48, `node:crypto` only, Go 1.27); WS1 6 and WS7 3/4.4 are corrected.

**X4 [MAJOR] Vector contract.** WS7 3 and 4.5 keep "an independent generator that must byte-reproduce the committed vectors" in Python, and WS1 item 13 regenerates through `scripts/gen-signing-wrapper-vectors.py`. WS5 0.4/1.8 shows pyca has no deterministic mode, so Python cannot emit signature bytes; the Rust `kat` signer writes them, Python verifies, Go reproduces. WS7 11 lists this as open; WS5 closed it. Fix: adopt WS5 1.8; delete WS1 item 13's generator step; WS7 4.5 reads "reproduced by Go, verified by Python".

**X5 [MAJOR] TLS for iroh.** (a) WS3 5.2 builds its own provider in `IR/src/tls.rs`; WS4 1.3 forbids any `rustls::crypto::*` outside `chio-tls` and gates it with `check-tls-constructors.sh`. (b) WS3 11 asks WS4 for "the provider constructor (reused in `IR/src/tls.rs`)"; WS4 1.4 says iroh "cannot use `chio-tls`". (c) The `Chio` provider verifies only `ML_DSA_87` (WS4 1.3), while iroh authenticates an Ed25519 raw public key (WS3 5.1), so the `Chio` provider would fail every iroh handshake. (d) WS3 Q3 accepts `SECP384R1MLKEM1024` as fallback; WS4 D2 and the brief ("no hybrid", both ends are Chio's) do not. Fix: `chio-tls` exposes a third provider for iroh (`kx = [MLKEM1024]`, signature list = Ed25519 only, documented as a dial-address check), and iroh is the one allowlisted caller. No hybrid fallback: if pure `MLKEM1024` does not negotiate on `noq`, WS3 5.5's deletion applies.

**X6 [MAJOR] WS7 plans for a WS3 sealing envelope that no longer exists.** WS7 3 (fuzz: "the WS3 sealing-envelope target"), 6 ("replaced by WS3's sealing vectors and an independent verifier"), 12 ("the quorum protocol and sealing envelope"), 3 (`ASSUME-MLKEM` "if any registered property depends on sealed shares"), R8 (threshold design may slip). WS3 0.3: no DKG, no sealing, no ML-KEM. WS1 6 also still offers WS3 "`chio-seal` for share distribution" and 5 says "WS3 should keep sealed secrets short-lived". Fix: strike these; the FROST fuzz target and vectors are deleted with nothing in their place; add WS3's three decode targets (WS3 9).

**X7 [MAJOR] Gate ownership ruling not reflected.** Ruling: WS7 owns every gate. WS2 V10 (CI grep), WS3 9 and item 11 (`deny.toml:328-332`, grep gate), WS4 item 11 (`deny.toml:126-140`, `check-tls-constructors.sh`, grep gate 7.4), WS5 item 18 (`check-no-classical-sdk.sh`, which duplicates WS7 4.2 mode 2 and 4.4), WS6 item 14 and 6 (`deny.toml`, workflow check) each create gates. Their contents conflict: `openssl` (WS6 bans, WS4/WS7 wrap); `secp256k1` (WS6 bans, WS7 wraps `chio-settle`); `sigstore` (WS6 deletes, WS7 keeps it as a wrapper for `p256` and `ecdsa`); `openidconnect` appears in five WS7 wrapper rows but its only parent in `Cargo.lock` is `sigstore`, so it leaves with it; WS3's `x25519` grep would fail on WS4's `X25519MLKEM768` in the `External` profile; WS2 V10 bans `seed_hex` while WS2 7 requires `Keypair::seed_hex` from WS1 and WS5 keeps `mint_signing_seed_hex`. Fix: WS2 to WS6 gate items become inputs. WS7 4.1 is recomputed after WS6's deletions: no wrappers for `sigstore`, `openidconnect`, `chio-anchor`, `chio-settle`, `openssl`.

**X8 [MAJOR] Trust pins by SHA-256.** Ruling: pinned trust digests are SHA-512. WS4 D4, 1.3 (`root_sha256: Option<[u8; 32]>`, `PinnedLeaf` by DER SHA-256, `leaf_pin: Option<[u8; 32]>`), WS4 1.7 (root hash enrolled in the key directory) and WS6 2.4 (`vendor_root_sha256`) pin by SHA-256. Fix: the orchestrator states the rule once ("a digest a verifier pins as a root of trust is SHA-512; `KeyId`, Merkle, content ids, on-chain `bytes32` and standard-fixed thumbprints stay SHA-256") and WS4's pins move to SHA-512. See also R5 (`root_sha256` is redundant with the configured root file).

**X9 [MINOR] `bls12_381` vs `bls12_381_plus`.** WS1 4 bans `bls12_381`; the lock has `bls12_381_plus` (WS7 13.6). Fix: WS7's name.

**X10 [MINOR] BBS conditionals.** WS7 4.1 and 4.3 say "if WS4 deletes BBS"; WS4 D9 deletes it. Fix: unconditional.

**X11 [MINOR] Device binding challenge and `report_data` key.** See table. Fix: WS5's tagged form over `KeyId` for both mobile systems; `report_data` binds the Receipt-role `KeyId` and WS6's `bound_key` says so.

**X12 [MINOR] WS7's header-limit test contradicts WS5.** WS7 3 adds "one conformance test per HTTP surface that a depth-3 capability ... is carried without hitting a header limit". WS5 1.6: a token never travels in a header. Fix: the test asserts a header carrying a token is refused.

**X13 [MINOR] JWT `kid`.** WS4 3.1 uses the RFC 7638 thumbprint; every other Chio surface names the key by `KeyId`. `kid` is free-form. Fix: `kid` = `KeyId` hex; the thumbprint is used only where a standard requires it (`cnf.jkt`).

**X14 [MINOR] Vault Transit.** Three positions (table). Fix: WS2's (retarget to `ml-dsa`), TLS profile `External`.

**X15 [MINOR] WS7 rollout labels the satellite `chio-conformance` "(vectors)".** WS5 1.8: it holds no vectors. Fix: remove the label; order the satellite after `chio-bridge`.

**X16 [MINOR] Domain-string and schema-id style.** See table. Fix: every hash or KDF domain tag ends in NUL and is used as `info`, not `salt`; new schema ids use the hyphen form; WS3 registers one authorization id.

**X17 [MINOR] WS7's crosscheck definition of done names aws-lc-rs on wasm32.** WS7 10: "`cargo test -p chio-pq-crosscheck` passes on x86-64, aarch64 and wasm32 (aws-lc-rs, RustCrypto and the `fips20x` oracles agree)". aws-lc-rs does not build for `wasm32-unknown-unknown` (WS1 1.6). Fix: on wasm32 the job compares the portable backend with the committed KAT outputs.

**X18 [MINOR] `chio-pq-crosscheck` has no WS1 change-list item.** WS1 1.6 names it; WS1 3 has no row; WS7 wave 0 lists it. Fix: WS7 wave 0 owns it explicitly.

**X19 [NOTE] WS1's revocation wording is narrower than the ruling.** WS1 0/1.3 mention revocation only; the ruling and WS2 9 include retire and abort-rotation. Fix: copy WS2 9's list into the merged text.

**X20 [NOTE] Stale size in WS3 2.4.** "signatures are 3.3 KB each" is the ML-DSA-65 figure. All other sizes in the seven plans check out arithmetically (labels, patterns in WS5 1.2, LMS sizes in WS6 2.1, capability and roster totals).

---

## 2. Ownership gaps and overlaps

**O1 [BLOCKER] The key directory that releases depend on has no owner.** WS6 2.5 needs a project-level directory: builder and release-seal keys enrolled with a scope, a "directory proof" shipped with each release, a root `KeyId` pinned in the CLI and installers, and monotonicity. WS2 designs a per-deployment, per-role key log (`chio-keyring`, 1.5) that resolves ML-DSA keys; it has no release roles, no SLH-DSA enrolment, no scope field and no export format for a proof. WS4 1.7 wants to enrol a certificate hash there, which is not a key. WS7 5 adds a "pinned high-water mark" that nobody stores. WS7 8.4 publishes "signed binaries" for `0.2.0-alpha.1` while WS6 6 bans `cosign` in workflows, so the first mirror cannot ship until this exists. Fix: the orchestrator assigns one owner (recommended WS2 for the type, WS6 for the project instance) and adds one work item: `KeyLogEvent` enrolment of a `RootPublicKey` with a `scope` (closed list: `release-manifest`), a self-contained proof format (events, key-log checkpoint, its `RootSeal`), and where the pinned root lives in the CLI. WS4's certificate-hash enrolment is dropped (pin the root file).

**O2 [MAJOR] Receipt `disclosure` field.** WS1 item 7 deletes `bbs_projection_version` and `bbs_signature` (`crates/core/chio-core-types/src/receipt/body.rs:98,103` confirmed). WS4 10.6 proposes "WS2 adds the field ... WS4 supplies the type ... from `chio-selective-disclosure`". WS2 has no item, says "body fields unchanged" (1.3), and does not store `disclosure_seed`. The type cannot come from `chio-selective-disclosure` (depth 11) into `chio-core-types` (depth 1). Fix: WS1 item 7 replaces the two BBS fields with `disclosure: Option<{ projection_version, message_count, root }>` defined in `chio-core-types`, in the same change; WS2 gets an explicit item for `disclosure_seed` storage beside the receipt row; WS4 item 19 implements commit and verify.

**O3 [MAJOR] Capability presentation.** WS5 1.6: "WS2 owns the kernel side of `present`". WS2 6: "WS4/WS5 move DPoP proofs and capability tokens to the request body". The header is read in `crates/protocol/chio-tower/src/evaluator.rs:328`, a protocol crate in nobody's table. WS5 defines the id as a hash of the token; `spec/HTTP-SUBSTRATE.md:184,484` already defines `capability_id` as the token's own id. The design also leaves open what happens when `present` reaches one sidecar replica and the id is used at another. Fix: one item, owner WS5, covering `chio-tower`, `chio-api-protect` and the SDK middlewares; reuse the existing token id; state that presentation state is per sidecar and a miss returns a distinct "present first" denial. This item does not depend on the primitive and should land on main in preparation (section 4).

**O4 [MAJOR] DPoP.** WS4 3.2 asks WS2 to replace `agent_key` with `agent_key_id` (`crates/kernel/chio-kernel/src/dpop.rs:104` confirmed) and says transport "is WS2's to confirm". WS2 lists DPoP only as table row 17 and assigns transport to WS4/WS5. WS5 1.6 gives a rule but no mechanism. On `origin/main` the proof is a message field (`crates/protocol/chio-tower/src/kernel_service.rs:676`, generated `KernelDpopProof` in `sdks/go/chio-go-http/types.go:14428`); I found no DPoP header in `chio-tower`, `chio-http-core` or `spec/HTTP-SUBSTRATE.md`. Fix: add the field change to WS2 A6; record that the proof already travels in the message body and no transport change is needed, after one grep of the MCP edge confirms it.

**O5 [MAJOR] LMS custody.** WS1 9 ("WS2 owns that store") and WS6 2.1, 8 assign the persist-before-sign leaf store and the release master secret to WS2. WS2 does not contain the string "LMS". Fix: add a WS2 item (or move it to WS6 item 5, which already says "LMS signer with persisted leaf state"): table `(escrow_id, q, message_digest, signature)`, write-ahead and fsync before release, crash test from WS6 6.

**O6 [MAJOR] Attested key release.** WS2 2 deletes the self-quote gate and says the replacement "belongs to `chio-attest-verify` and WS6"; its own part is "an optional attestation document to forward" on `CustodyKeySource`. WS6 2.4 says the kernel "loads its ML-DSA key from custody (WS2)" and offers a verification receipt on the key-log entry. Nobody implements release-on-attestation, and the WS2 hook has no caller and no receiver. The gate itself cannot outlive A1: its body is conditional on `crypto_floor.allows_hybrid()` (`crates/kernel/chio-kernel/src/boot.rs:183-215`). Fix: say plainly that the control is removed and not replaced in this migration; delete the forwarding hook (R6); keep WS6's verification receipt as the only attestation artifact.

**O7 [MAJOR] Role assignment.** WS1 8a (size S) adds an `authority_role` to every registered schema; WS2 V1 asserts exhaustiveness at compile time. `spec/schemas/registry.json` has 706 artifacts; WS2 0 estimates "about 275" from the Rust registry (two groups, `signed_artifact/schema_specs.rs:10-13`; I could not count them). WS2's enum is kernel-centric: it has no role for quorum members, slot and epoch anchors, transport auth, credential issuers, passports, release builder, attestation verifier, settlement operator. `RootSeal` is in the enum, but `RoleSigner` wraps `dyn Signer` (ML-DSA) and a root seal is signed by `RootKeypair`. Fix: size the assignment as M, owned jointly; each of WS3, WS4 and WS6 supplies roles for its schemas before wave 1 closes; drop `RootSeal` from the enum; make the enum closed (WS1's word), since a new role is a spec change.

**O8 [MAJOR] Requests to WS2 that WS2 does not carry.** (a) Scoped enrolment of the release-seal key (WS6 2.5; see O1). (b) "A sealed checkpoint chain that can record epoch checkpoints and Completed slot checkpoints" (WS3 2.5, 11). (c) A receipt or egress-evidence field for `HandshakeFacts`, and session fields `authn_alg` / `classical_boundary` (WS4 9). (d) Key-log entry carrying an attestation verification receipt (WS6 8). (e) Key-log roots as an OpenTimestamps input (WS6 8). Fix: accept or reject each explicitly. Recommended: accept (b) by appending those checkpoints to the receipt log as ordinary receipts so the existing sealed heads cover them; reject (c) (see R7); accept (d) as an ordinary receipt reference; accept (e).

**O9 [MAJOR] Spec and body ownership.** WS5 item 5 and item 1 depend on "final receipt, capability, delegation-link, checkpoint, seal and DPoP bodies (WS2)" and "where `keys` sits on each transport envelope". WS2 has no item that fixes these before implementation; its checkpoint body arrives in C2, after the swap. No plan writes spec text for the key directory, the offline evidence bundle (WS2 1.4 lists its contents, WS5 only "add root seals" to §4.5) or `docs/security/cryptography.md`, which WS7 8.6 cites in the changelog. Spec rewriting is claimed by WS2 C9, WS3 11, WS4 20, WS5 17, WS6 7/14 and WS7 wave 9. Fix: a wave-1 design deliverable, owned by WS2 with WS1, freezes every signed body and the `keys` placement as schema files before wave 2; WS5 item 17 is the single spec owner and the others hand it text.

**O10 [MINOR] `chio-swarm-authority`.** WS3 6 assigns it to WS1 and WS4. WS4 item 17 does not list it, yet it parses self-certifying DIDs (`crates/kernel/chio-swarm-authority/src/verifier/witness.rs:18,249`). WS2 A5 converts its signers only. Fix: add it to WS4 item 17; it sits at depth 2, so it is wave 2.

**O11 [MINOR] Floors outside WS2's crates.** WS1 2 counts floor references in `chio-credit` (7 files) and `chio-conformance` (8). WS2 A1's crate list omits both; WS3 item 7 touches `chio-credit` for FROST names only. Economy crates other than web3, settle and anchor (WS7 counts 71 classical files in the group) have no named owner. Fix: A1's list is the full set of crates WS1 2 names; wave-2 workers own the rest by folder.

**O12 [MINOR] `pq` features and floor tests in WS6 crates.** WS6 4 deletes the `pq` feature in `chio-attest-verify` and `chio-custody-hw`, `v318_migration.rs`, `migration.rs`, `cosign_under_crypto_floor.rs` in its cutover items 8, 12, 13. The ruling puts all `pq` and floor deletion in preparation (features confirmed at `chio-attest-verify/Cargo.toml:46`, `chio-custody-hw/Cargo.toml:33`, `chio-guard-registry/Cargo.toml:26`, `chio-bundle-verify/Cargo.toml:33`). Fix: move them into A1.

**O13 [MINOR] Fixture and vector regeneration has three claimants.** WS1 item 13, WS5 items 3, 5, 16, WS7 A4 and wave 8, plus WS2 V3 and WS3 9 "checked into `tests/bindings/vectors`". Fix: WS5 owns vector content and generators; WS7 owns `regen-signed` and wave 8; WS1 item 13 shrinks to normative text; WS2 and WS3 supply bodies, not files.

**O14 [MINOR] Published 0.1.x artifacts.** `CHANGELOG.md:10-13`: the `v0.1.0` GitHub release, 0.1.0 npm and PyPI packages and "the `chio-*` 0.1.x crates on crates.io" exist and are deprecated. WS6 7 infers crates are not published; WS7 8.3 says "no crates.io publication". No plan decides whether to yank them. Fix: owner decision (see decisions list).

**O15 [MINOR] SDK reachability of the `Chio` TLS profile.** WS4 Q2 asks WS5 to test each SDK against the `chio-tls` test server before WS4 item 4 merges. WS5 has no such item. Fix: add it to WS5, or state that SDK to sidecar links are loopback plaintext and out of the profile.

**O16 [MINOR] `chio-lms` audit.** WS6 7 makes an external audit of `ChioLms.sol` a mainnet blocker; WS7 7's audit scope excludes "Solidity business logic unrelated to key binding" and never names LMS. Fix: add `chio-lms` and `ChioLms.sol` to the scope statement.

**O17 [NOTE] SLH-DSA in Python and Go.** WS5 1.3 resolves this by not exporting sealed verification there. That is coherent only if U2 is fixed, because an unsealed checkpoint verification must not read as full verification.

---

## 3. Claims about the code

| # | Claim (plan) | Verdict | What is true on `origin/main` |
|---|---|---|---|
| 1 | TS, Python and Go SDKs already sign the 88-byte wrapper (WS5 0.1) | HELD | `sdks/typescript/chio-ts/src/invariants/crypto.ts:121-146`; `sdks/python/chio-py/src/chio/invariants/signing.py:11,67-77`; `sdks/go/chio-go/invariants/signing.go:12,42-49`. |
| 2 | Core wrapper is 88 bytes, SHA-256, prefix v1 (WS1 1.2) | HELD | `crates/core/chio-core-types/src/crypto/wrapper.rs:1-24`. |
| 3 | About 1,500 files name `Keypair`; 446 to 540 non-test (brief, WS1, WS2, WS7) | HELD as sizing | 1,524 files under `crates`; 468 or 560 non-test depending on the exclusion filter. Per crate: `chio-kernel` 185 (WS2 says 180), `chio-control-plane` 199, `chio-store-sqlite` 133, `chio-cli` 113. |
| 4 | Keeping `Keypair`'s method names keeps about 1,450 files source-compatible (WS2 8; WS7 0 "mostly mechanical") | WRONG against WS1 | `generate()` returns `Self` today (`crypto.rs:150`); WS1 1.5 makes it `Result<Self>`. 3,864 call sites in 662 files under `crates`. `sign_exempt` returns `Signature` today (`crypto.rs:203`), 69 call lines. See C1. |
| 5 | Verifiers pin three single-key Ed25519 authorities, not a group key (WS3 1.1) | HELD | `crates/trust/chio-federation/src/frost/trust.rs:55-110`: roots keyed by (role, key id), Ed25519 enforced, `verify_roster` under the `Roster` role. |
| 6 | The self-quote gate receives the PQ seed as an argument (WS2 2) | HELD | `crates/kernel/chio-kernel/src/boot.rs:183-189`. The whole gate is skipped unless `crypto_floor.allows_hybrid()`, so it cannot survive A1. |
| 7 | Both escrow release paths rest on secp256k1 (WS6 0.1) | HELD | One-leaf proof at `crates/economy/chio-settle/src/evm/prepare.rs:320-324`; `ecrecover` at `contracts/src/ChioEscrow.sol:446`, `settlementKey` at `:222`; publisher by `msg.sender` in `ChioRootRegistry.sol`. |
| 8 | OpenTimestamps proofs are inspected, not verified (WS6 0.4) | HELD | `crates/economy/chio-anchor/src/bitcoin.rs:160-217` checks digest algorithm, start digest and that a height is listed; `witness/ots.rs:203-209` always returns the advisory-only error. |
| 9 | TEE chains are checked by byte equality (WS6 1.1) | HELD | `chain_terminates_at_root` at `sev_snp.rs:420-440`, `tdx.rs:302`, `nitro.rs:515`. |
| 10 | Depths: `chio-federation` 5, `chio-core` 9, `chio-kernel` 12, store 18, control plane 20, CLI 23 (WS7 0) | HELD | Recomputed from normal dependencies in all 165 manifests: 5, 9, 12, 18, 20, 23; maximum 23. Also: `chio-kernel-core` 2, `chio-keyring` 2, `chio-binding-helpers` 11, `chio-selective-disclosure` 11, `chio-tower` 15. I count 81 direct normal dependents of `chio-core-types`, not 113 (WS7 may include dev-dependencies). |
| 11 | v0.1.0 packages were published and are deprecated (WS7 0) | HELD, and it contradicts WS6 7 and WS7 8.3 | `CHANGELOG.md:10-13`. `Cargo.toml:298` has `rust_registry_public_crates = []`. `releases.toml` does not record registry publications. |
| 12 | SQLite caps: `length(kernel_key) = 64`; issuer 4,129; migration-state caps 8,192 and 16,384; 51 caps between 4,096 and 65,536 (WS1, WS2 1.8) | HELD | `caller_execution_ledger.sql:13`; `admission_operation_nonce.sql:6,27`; `enterprise_migration_state.rs:39-40`. My count of `length(x) BETWEEN 1 AND n` with n in that range is 56; 371 such constraints of any size, which is the real scope of WS2 C7. |
| 13 | Features to delete: `pq` in ten manifests, `pq-kat` in two, `fips` in two (WS1 2, WS7 4.3) | HELD | Confirmed by grep of `crates/*/*/Cargo.toml`. Eleven manifests in total, not twelve. `delegation` is declared in `chio-core-types`, `chio-kernel` and `chio-revocation-oracle`; WS1 deletes only the first. |
| 14 | Capability tokens travel in `X-Chio-Capability` (WS5 0.2) | HELD | `crates/protocol/chio-tower/src/evaluator.rs:328-329`; `spec/HTTP-SUBSTRATE.md:483-484`. |
| 15 | BBS material is inside the signed receipt body in `chio-core-types` (WS1 2, WS4 4.4) | HELD | `receipt/body.rs:98,103,142,210,258`. |
| 16 | DPoP is a native artifact with an embedded `agent_key` (WS4 3.2) | HELD | `crates/kernel/chio-kernel/src/dpop.rs:86-116`. |
| 17 | `CheckpointSigningContext { keypair: &Keypair }` is the single checkpoint entry (WS2 8) | HELD, with a consequence | It is in `chio-kernel-core` (`evidence_verify/builders.rs:8-11`), which is why X1 holds. |
| 18 | `openidconnect` is a boundary parent needing wrapper entries (WS7 4.1) | WRONG | Its only parent in `Cargo.lock` is `sigstore`; no workspace manifest names it. It leaves with WS6's Sigstore deletion. |
| 19 | `chio-store-sqlite` has a FROST custody AEAD to reuse (WS2 1.5, tagged [I]) | HELD, but stranded | `FrostCustodyKey` at `frost_store/mod.rs:50`; WS3 3.1 deletes it. See S5. |
| 20 | DPoP proofs ride in an HTTP header today (implied by WS2 6, WS4 3.2, WS5 1.6) | COULD NOT CHECK; evidence against | No DPoP header in `chio-tower`, `chio-http-core` or `HTTP-SUBSTRATE.md`; the proof is a request field (`kernel_service.rs:676`). MCP edge not read. |
| 21 | Rust registry holds about 275 ids (WS2 0) vs 706 (WS7 4.5) | COULD NOT CHECK | `registry.json` has 706 artifacts (parsed). The Rust list is a const of two groups; not counted. |

---

## 4. Sequencing

**S1 [BLOCKER] The plans do not share one schedule.** WS7 1 defines Phase A as A1 to A6 and Phase B as waves 0 to 9. WS2 4 defines its own A1 to A6, B and C with different content and says WS7 receives "the phase A / B / C ordering". WS2 A4 (`KernelAuthorities`, L, "the critical path") is scheduled before the swap but depends on WS1 8a (cutover wave 1); WS2 A6 (key ids) depends on WS1 item 6 (cutover wave 1). Doing A4 on main also changes which key signs every checkpoint, so every signed fixture is regenerated twice. WS7's waves are a compile-through: they contain none of WS2 C1 to C9, WS3 items 4 to 6 and 9, WS4 items 2 to 20, WS6 items 1 to 13, and none of the new crates `chio-tls`, `chio-pki`, `chio-lms`. Yet WS7 10 requires the results (sealed vectors, `root_seal_stripping` tests, `chio-seal`, bans that only pass after WS4 and WS6). Fix: the orchestrator rewrites one schedule. Recommended placement is in section 4.1.

**S2 [BLOCKER] A1 cannot be green on main as scoped.** WS7 A1 and WS1 item 0 delete floors, hybrid, P-256/P-384 and the `pq`/`fips` features. On main this also requires, in the same PR: (a) the compliance-certificate schema and example losing `crypto_floor` (WS5 item 1 schedules it in the cutover; WS5 itself says "schema and type change in one PR") and codegen for four languages; (b) `chio-tee-fips.yml` steps that pass `--features pq` and the contract checks that pin that workflow (WS7 6 lists them as deletions but in no phase; it is called from `ci.yml`); (c) threat `pq_signature_downgrade`, its conformance test and evidence, which cite the deleted tests (WS7 5, unscheduled), or `check-threat-coverage.sh` fails; (d) the self-quote gate, `boot.rs` and its test (claim 6); (e) the `pq` features and migration tests in WS6's crates (O12); (f) `accepts_hybrid_signatures` (WS5 1.7); (g) the regression-test deletion guard issue (WS7 2); (h) regeneration of any signed fixture containing a compliance certificate. WS1 and WS2 size A1 as M, WS7 as L. Fix: A1 is one L item with that explicit contents list and one owner; it is the first thing to plan in detail.

**S3 [MAJOR] No test feedback until wave 8.** WS7 2: "Tests go green in wave 8, not before", and the draft PR "is expected red until wave 6". `ci.yml` runs only for PRs to main (`ci.yml:24-28` confirmed) and builds the whole workspace, so it fails at the first broken crate and says nothing about the crates behind the frontier. Fifty-plus worker-weeks of edits would be checked only by `cargo check`. Fix: a branch workflow on `project/**` (the trigger exists in `chio-tee-fips.yml:27`) that reads a committed frontier file and runs `cargo test -p` for every crate below it, with unit tests that generate their own keys. Fixture-dependent tests are tagged and join as their generator compiles. A wave is done when its crates' tests pass, not when they compile.

**S4 [MAJOR] Vectors before the generator.** WS7 wave 7: "SDKs can start after wave 1 against frozen vectors". The signed vectors come from `chio-binding-helpers/tests/vector_fixtures.rs` (depth 11, wave 3) and `xtask` (listed in wave 7), need WS2's final bodies (O9), and WS5 items 7 to 10 depend on item 5. Proof-room fixtures need `chio-cli` (depth 23). Fix: move `chio-binding-helpers` and the xtask generator to the front of wave 3; SDK work starts after that and after the body freeze; only WS5 items 2 and 3 start early.

**S5 [MAJOR] Stranded consumer.** WS2 C5 reuses the FROST custody AEAD in `chio-store-sqlite` for sealed seeds; WS3 3.1 deletes `FrostCustodyKey` and both AAD schemas in its item 5, and both land in wave 5. Fix: if C5 stays in scope, extract the construction into a custody module first; otherwise (R4) C5 leaves the migration and nothing is stranded.

**S6 [MAJOR] A3 is a transitional state.** WS7 A3 removes `{128}` and `{64}` patterns from 388 schema files on main, leaving key and signature fields unvalidated until the cutover re-adds exact patterns. WS7 1 claims every Phase A item "is part of the end state on its own". This one is not. Fix: on main, introduce `spec/schemas/chio-crypto/v1/encodings.schema.json` (WS5 item 1) holding today's Ed25519 patterns and point every member at it by `$ref`. The cutover then edits one file. Same end shape, no loosened interval.

**S7 [MAJOR] Release signing is on the first mirror's critical path.** WS7 8.4 publishes signed binaries at `0.2.0-alpha.1`. WS6 items 9 and 10 (L + M) replace cosign, depend on `RootSeal`, the project key directory (O1), a KMS signer (WS2 C4, not listed as a dependency of WS6 item 9), and three owner decisions (which KMS account, who holds the seal key, root key ceremony). None is in WS7 10. Fix: add them to the definition of done for the mirror (not for the cutover merge) and put the owner decisions at the top of the list in section (b).

**S8 [MAJOR] Checkpoint-seal key custody and bootstrap.** WS2 1.4 seals a head every hour and at shutdown from a task inside the kernel process; WS2 1.6 keeps `RootKeypair` on "an offline or dedicated sealing host" because no KMS offers the parameter set. WS1 1.3 says directory roots and checkpoint heads are sealed by "their own pinned root keys"; WS2 pins one. Separately, every `Genesis` and `Rotate` needs a sealed key-log checkpoint, so a first boot, a receipt-epoch rotation and each of the 104 test sites that build a `KernelConfig` (WS2 4) would need an SLH-DSA signature (0.5 to 1.5 s optimised, far more in a debug build, WS7 R1). "Pre-signed root seals" cannot cover keys generated per test. Fix: decide two root keys per deployment, a cold directory root and an online checkpoint-seal key, both pinned; state that a verifier which pins role keys directly needs no key log and no seal, and make that the dev and test path; `KernelAuthorities::derive` stays seal-free.

**S9 [MINOR] Wave 0 is not all preparation.** WS7 lands wave 0 (WS1 item 1) in Phase A, but item 1 includes "Remove `ed25519-dalek` from core-types" and moving `fips204` to dev-only, which break main before the swap. Fix: Phase A adds the new crates as dev-dependencies of `chio-pq-crosscheck` only; the removals are wave 1.

**S10 [MINOR] cargo-vet cost is unplanned.** New or bumped trees: `ml-dsa`, `slh-dsa`, `ml-kem`, `hpke`, `rcgen` 0.14, `ureq` 3, `reqwest` pin, iroh 1.0 to 1.7 (and gossip, blobs), `webauthn-rs` 0.6, `dcap-qvl`, `sev`, vendored `sqlx-core`. cargo-vet is a required context (WS7 0). Fix: one item per track with its exemption list.

**S11 [MINOR] WS4's "items 4 to 8 land together" has no slot.** WS4 9 needs servers and clients to switch profile in one merge; the waves spread them over 4, 5 and 6. Harmless on a single branch, but the TLS track does not depend on the signature swap at all. Fix: see 4.1.

**S12 [NOTE] Self-quote gate ordering.** The gate goes in A1 (forced, claim 6) and the verification receipt arrives in WS6 item 8 after WS6 item 1 (L). The interval has no attestation control. Acceptable with no users; the merged plan should say so once.

### 4.1 Is one cutover branch realistic?

Not at the size the seven plans add up to (E1). It is realistic if the red branch carries only what cannot be green without the primitive swap. Recommended shape:

1. **On main, green PRs, before the branch** (none depends on ML-DSA): A1 as rescoped in S2; A2; the encodings `$ref` consolidation (S6); `regen-signed`; gates in report-only mode; capability-by-id transport (O3); entropy-misuse fixes (`Keypair::generate()` used as an RNG, WS2 1.2, WS4 3.1); the whole TLS track (WS4 items 1 to 11: `chio-tls`, `chio-pki`, ring and ureq 2 removal), which only shares the vendored aws-lc-rs with WS1; at-rest fixes; Solana deletion; `webauthn-rs` bump.
2. **`project/pq-cutover`, red, one merge:** WS1 items 1 to 9 (minus `chio-seal`), the body freeze (O9), compile-through waves 2 to 6 with per-wave tests (S3), quorum certificates (WS3 items 1 to 8), keyring and checkpoint seals (WS2 C2, C3, C6, C7), `did:chio` and credentials (WS4 16 to 19), SDK swap, vectors, fixtures, spec.
3. **`project/pq-contracts`, branched from the cutover after wave 1 and merged back before wave 8:** WS6 items 3, 4, 5, 7. It must merge into the cutover, not after it, because `chio-anchor/src/evm/hashing.rs` rejects non-Ed25519 keys today and the web3 tests would otherwise fail on main.
4. **On main after the merge, before the mirror:** release signing (S7), remote-signer backends, satellites. After the mirror or as separate projects: everything in R4.

So the smallest set of long-lived branches is two: the cutover and the contracts branch that feeds it.

---

## 5. Rule violations and things to cut

**R1 [MAJOR] `chio-seal` and the KEM surface have no consumer.** WS3 0.3 uses no ML-KEM outside TLS; WS4 2 adds no sealing; WS2 7 only asks "if a custody key must be wrapped to a recipient"; WS5's mobile wrap is symmetric. Yet WS1 items 1 and 9, `KemKeypair`, `KemPublicKey`, `kem1.`, `KeyKind::Kem`, `chio.kem-key-binding.v1`, the `hpke` and `ml-kem` dependencies, `fips203`, the HPKE draft vector, two dudect harnesses, a fuzz decoder, `ASSUME-MLKEM` and two WS7 definition-of-done lines exist for it. It also rests on an Internet-Draft and an unverified crate capability. Cut all of it. ML-KEM appears only inside rustls.

**R2 [MAJOR] Algorithm discriminators under other names.** Ruling: no algorithm enum in Chio-native types. WS1 1.5 ships `pub enum KeyKind`; WS1 0 prefixes binary keys and signatures with a kind byte; WS2 1.5 puts `kind` in `chio.key-file.v1` and `chio.public-key.v1` and a `kind INTEGER` column in `chio_keys`; WS4 4.1 calls the DID "algorithm-agile". The label (`pk1.` vs `rpk1.`) and the Rust type already say which key it is. Fix: the kind byte is a private associated constant used only inside `KeyId` derivation; no public enum, no `kind` member, no binary tag (a typed BLOB column needs none); `chio_keys` holds signing keys and root keys are pinned config. Drop "algorithm-agile" from WS4.

**R3 [MAJOR] `JwsAlgorithm`.** WS4 10.2 keeps `chio_core_types::root_authority::jwk::JwsAlgorithm` with classical members and adds ML-DSA-44 and -65 for external IdPs (3.3). WS6 6 states "No boundary crate needs a classical type re-exported from `chio-core-types`". WS7 4.2 and 10 fail the build on `ML_DSA_44`, `MlDsa65`, `ML_DSA_65`. No IdP issues ML-DSA tokens today, so the two extra parameter sets are speculative. Fix: move the JWK and JWS types out of `chio-core-types` into the boundary crate (`chio-mcp-remote`), with their wire schema; admit classical algorithms and ML-DSA-87 only.

**R4 [MAJOR] Work that is not needed to remove classical cryptography.** Each is defensible; together they roughly double the migration. Recommended: out of this migration, tracked separately, unless the owner says otherwise.

| Item | Plan | Size | Why it is not migration work |
|---|---|---|---|
| Mobile hardware ML-DSA keys, three custody levels, Expo bridge | WS5 item 13, 1.4 | L | WS5 0.3: the existing helpers are dead code. Deleting them is the migration; hardware keys are a new feature. |
| Real TEE chain validation | WS6 item 1 | L | A pre-existing verification bug at a classical boundary. It adds classical verification code. |
| Sealed key files, `CustodyKeySource`, sealed SQLite seed | WS2 C5 | L | Plaintext seeds are a custody weakness independent of the algorithm. |
| `AwsKmsSigner`, `Pkcs11Signer` | WS2 C4 | M + M | New backends. Only the release builder needs KMS, and a workflow step can call it. `Pkcs11Signer` has no consumer and WS2 6 already offers to drop it. |
| Witness cosignatures on receipt-log checkpoints, shared witness statement | WS2 C2 (part) | part of L | New transparency feature. |
| `chio key *` CLI family | WS2 C8 | M | Only flag renames are required. |
| OpenTimestamps SPV verifier | WS6 item 2 | M (see E3) | Needed only because Rekor is deleted; the alternative is to drop the `require_public_witness` claim until it exists. |
| XChaCha20 nonce change, broker subkey split | WS4 item 12 | S | Symmetric hardening. |
| Opaque OAuth handles plus RFC 7662 introspection | WS4 item 14 | M | The opaque handle is forced by size. Introspection has no named consumer: the issuer and the resource server are one process (WS4 3.1). |
| Passkey presence record, TTL caps, Play Integrity key config | WS6 item 13 (part) | part of M | Policy hardening at a boundary. |

**R5 [MINOR] Single-use options and tiers.** `fips-module` feature (WS1 1.6): no user, untested (WS4 Q4), needs its own CI lane (WS7 R7). `ChioTrust::Roots.root_sha256: Option<..>` (WS4 1.3): pins the same file the operator configures. Three-tier PKI with an issuing CA (WS4 1.7): two tiers suffice with 7-day leaves. `SUITE: &str = "chio-pq-1"` (WS1 1.5): appears in no artifact. `#[non_exhaustive]` on `AuthorityRole`. WS4 3.1's 16 KB header limit "so that a third-party IdP's future ML-DSA bearer JWT can still be presented". `DidChio` for root keys (WS4 4.1). Cut each.

**R6 [MINOR] Hooks with no implementation behind them.** `CustodyKeySource` "optional attestation document to forward" (WS2 2); role enforcement "at the signer service" (WS2 1.6) when the repo ships only the client. Cut the first; for the second, specify it as a requirement on operators' signers, not code.

**R7 [MINOR] Constant-valued or consumer-less evidence fields in signed artifacts.** `classical: true` in `chio.attestation-verification.v1` (WS6 2.4; no vendor signs PQ), `presence.classical` (WS6 2.6; only ES256 is advertised), `HandshakeFacts` in receipts with `peer_leaf_key_alg` (WS4 1.3; no stated reader), `authn_alg` / `classical_boundary` (WS4 3.3). These are algorithm members in Chio-native bodies, and WS5's negative vector rejects a body with an `algorithm` member. Fix: record the third-party artifact's digest and the boundary tag from WS6's register; no algorithm fields. Keep `max_classical_root_ttl_secs` as the one behavioural control.

**R8 [MINOR] Classical exceptions.** WS4 1.6 `tls.classical_exceptions[]` (admits `SECP384R1`, 90-day cap) and 3.3 `classical_exception` for ES256/EdDSA are expiring config that keeps a classical path. They concern third parties, so the brief allows them, but no peer that needs one is named ("Model-provider APIs were not checked"). Fix: ship `External` without the exception mechanism; add it when a named peer fails. ES256 from an IdP is either on the provider's `algs` list or not.

**R9 [MINOR] Boundary register is incomplete.** WS6 3 has ten rows and says "WS3 and WS4 add rows". They did not. Missing: iroh Ed25519 endpoint key and handshake (WS3 5.4); public WebPKI chains including the P-384 leaf key Chio itself generates for public listeners (WS4 1.6); hybrid groups offered to third parties in `External`; external IdP JWT algorithms (WS4 3.3); Vault/OpenBao and KMS transport; C2SP ML-DSA-44 cosignatures as accepted evidence (WS1 1.1, WS2 1.4); the EOA key that submits `release` and `anchor` transactions (WS6 row 1 names "relayer" but `chio-settle` drops `secp256k1`; confirm what signs transactions afterwards). WS7 4.2 uses the register as its allowlist vocabulary, so the gate cannot be written until it is complete.

**R10 [MINOR] `ChioSignature2026`.** WS4 4.2 gives the native credential proof a year-stamped `type`. It is a second suite identifier beside the `sig1.` label and a place a verifier must remember to refuse other values. Fix: keep `type` only because the VC data model requires it, as a fixed constant without a year, checked for equality.

**R11 [NOTE] Two production ML-DSA backends behind a feature.** WS1 1.6 (`aws-lc` feature, portable always compiled, run-time cross-verify). This is a deliberate dual implementation, not a classical path, and the justification is stated. Keep, but it is the one place the "single code path" goal is knowingly traded away; WS7 R5 carries the risk.

---

## 6. Unimplementable or unverifiable items

**U1 [MAJOR] `verify-release.sh`.** WS6 2.5 step 1, "check the enrolment under the pinned root", means parsing canonical JSON key-log events, verifying an ML-DSA key-log checkpoint, a Merkle inclusion and an SLH-DSA seal, and extracting raw key bytes from PEM to recompute a `KeyId`, in "about 30 lines of POSIX shell". The directory proof format does not exist (O1). Fix: define the proof as a flat file a shell script can check (for each release key: the enrolment statement bytes, its ML-DSA signature and the root's SLH-DSA seal, each verifiable by one `openssl pkeyutl -verify` over a 152-byte wrapper), and re-estimate the script honestly. Until then the claim "needs only OpenSSL and `sha256sum`" is unproven.

**U2 [MAJOR] Seal stripping on checkpoints.** WS7 5 `root_seal_stripping`: "`verify_sealed` is the only accept path for the three sealed classes". A checkpoint head is "sealed" only by the presence of the seal (WS2 1.4: `seal: Option<RootSeal>`, attached later, absent on most checkpoints). Remove the seal and it is a valid ordinary checkpoint. WS5's Python and Go SDKs verify exactly that. Fix: define two verification results in the spec and every SDK: "signature-verified" and "archive-verified (consistency proof to a sealed head)". The offline bundle verifier requires the second; no API returns a bare success for the first.

**U3 [MINOR] Items too vague to start.** WS2 row 34 (control-plane artifacts, "not read file by file"); WS2 C7 ("regenerate every length CHECK": 371 constraints exist, claim 12); WS4 item 8 AWS SDK connector ("Unverified"); WS6 item 9 "key enrolment runbook"; WS7 A4 "fails if any signed byte in the tree was not produced by it" (no mechanism given; proposed: `regen-signed --check` regenerates into a temp tree with the `kat` signer and diffs); WS7 5 threat evidence "from real `cargo mutants` runs" for seven threats (no time budget); WS5 item 19 satellites (eight repos, "L in total").

**U4 [MINOR] Verification steps that cannot run in the stated environment.** Device tests on an OS 26 Apple device, a KeyMint 5 Android device and an older Android device (WS5 4): no device lane exists. Base Sepolia fork tests (WS6 6): need network and an RPC secret in CI. OpenBao container and a PKCS#11 3.2 soft token (WS2 V6): availability unverified. OpenSSL 3.5 and nginx interop jobs (WS4 7.1): runner image unverified. aws-lc on wasm32 (X17). "Reviewed by a second person" (WS7 7) and "a second reviewer diffs each baseline" (WS7 R4): the workers are agents; name who. Three or four build directories on workstation2 (WS7 9): disk unconfirmed. Local builds on the Mac are refused when diskguard is red, so every experiment in table (c) runs on workstation2 or in CI.

**U5 [NOTE] ACVP hedged vectors on aws-lc-rs.** WS7 3 runs "deterministic and hedged sigGen with supplied `rnd`" against both production backends. WS1 1.1 says the vendored aws-lc-rs API has no context parameter and its hedging is "read from docs, not tested"; whether it accepts `rnd` at all is unknown. If not, sigGen KATs run on the portable backend and Go only, and aws-lc-rs is covered by sigVer plus cross-verification.

The full list of unverified assumptions is table (c).

---

## 7. Size and effort honesty

**E1 [MAJOR] Scales and total.** WS1 defines S/M/L in days (under a day, a few days, a week or more). WS7 defines them in file counts. WS2 to WS6 do not define them. The same work has three sizes: floor and hybrid deletion is M in WS1 item 0, M in WS2 A1, L in WS7 A1. Counting WS1 to WS6 change lists: 20 L, 50 M, 25 S. On WS1's scale (7, 3, 0.5 days) that is about 300 worker-days, about 60 worker-weeks, before waves 8 and 9 (7,312 fixture files; 302 doc and 194 spec files), cargo-vet, review and audit. With four workers that is four months of a red branch and a frozen main. WS7 1 calls the branch "short-lived". Fix: one scale (WS1's, in days); apply R1 and R4 (removes about 7 L and 6 M); use the branch shape in 4.1.

**C1 [MAJOR] `Keypair` API changes are not costed.** WS1 1.5 makes `generate()` fallible (3,864 call sites in 662 files), `sign_exempt` fallible (69 lines), `seed_bytes`/`seed_hex` return `Zeroizing`. WS2 8 and WS7 0 size the swap on the opposite assumption. Fix: keep `generate()` infallible (abort on OS RNG failure, which is what `OsRng` does today) and keep `Signer::sign` as the fallible path; or schedule the codemod in Phase A where it is green under Ed25519. Recommended: the first.

**E3 [MINOR] Individual underestimates.** WS1 8a role column S (O7: M, cross-workstream). WS6 item 2 OpenTimestamps M: a header-chain verifier with proof-of-work, difficulty and depth rules is a small SPV client, L. WS6 item 3 LMS M: two new implementations of a signature scheme (Rust `no_std` and Solidity) plus vectors, differential tests and an audit, L. WS3 items 1 to 4 each M for "about 12,500 lines deleted and 10,500 reshaped" (WS3 7). WS4 item 8 M: vendoring a patched `sqlx-core` and an AWS SDK connector that is "unverified". WS5 item 1 "L, mechanical" for 388 schema files plus four codegen targets. WS2 6: 144 kernel test files with hard-coded vectors, "not estimated". WS7 wave 8 "zero hand edits": only if A3's literal removal is complete, and WS7 does not count the test files with inline hex.

**E4 [MINOR] Unestimated.** Test wall time after the swap (WS7 R1 says measure; no fallback if it is 10 times slower). Role assignment for up to 706 ids. cargo-vet (S10). The body freeze (O9). Mutation runs for threat evidence. The CLAIMS re-review (WS7 5).

**E5 [NOTE] Consistent where it matters.** WS1 item 6 and WS2 A6 both rate the key-id change L and non-mechanical, and WS7 13.4 agrees. That is the true critical path of the cutover and the plans agree on it.

---

## (a) Reconciled glossary

| Concept | Name | Encoding or shape | Owner (crate) |
|---|---|---|---|
| Signature scheme | ML-DSA-87, pure, hedged, empty context | 2,592 B key, 4,627 B signature | WS1 (`chio-core-types`) |
| Signed bytes | signing wrapper v2 | 152 B: `"chio.signing-wrapper.v2\0"` ‖ SHA-512(schema id) ‖ SHA-512(body) | WS1 |
| Local key | `Keypair` | 32-byte seed; `generate()` infallible; `from_seed`, `sign_wrapped`, `sign_exempt` | WS1 |
| Signer abstraction | `Signer` | `public_key`, `sign`, `sign_for` | WS1 |
| Role scoping | `AuthorityRole` (closed enum), `RoleSigner: Signer` | check on wrapper bytes 24..88 against the role's schema digests | WS1 hosts in `chio-core-types`; WS2 defines roles; WS3/4/6 supply their rows |
| Key identity | `KeyId` | SHA-256(`"chio.key-id.v1\0"` ‖ private kind constant ‖ key); 64 lowercase hex in JSON and SQLite; `bytes32` on chain | WS1 |
| Public key text | `pk1.<base64url>` | 3,460 chars | WS1; schema file WS5 |
| Signature text | `sig1.<base64url>` | 6,175 chars; SQLite BLOB of the raw 4,627 B | WS1; WS5 |
| Key side table | `keys` / `KeySet` | array of `pk1.` strings, unique, re-hashed on load | WS1 type; WS2 fixes placement per envelope; WS5 schema |
| Key lookup | `KeyResolver` | `resolve(&KeyId) -> Option<PublicKey>` | WS1 |
| Signer field in bodies | `signer` (receipt, checkpoint); `issuer`, `subject`, `delegator`, `delegatee` (capability); `agent_key_id` (DPoP) | `KeyId` | WS1 types; WS2 bodies |
| Root seal | `RootSeal`, `RootKeypair`, `RootPublicKey`, `RootSignature` | SLH-DSA-SHA2-256s; `rpk1.` 91 chars; `rsig1.` 39,729 chars; own types, not a `Signer`, not a role | WS1 |
| Sealed classes | key-directory enrolment and rotation; sealed checkpoint heads; release manifests | both signatures required; revoke, retire, abort-rotation effective on ML-DSA alone, one-way | WS2 (first two), WS6 (third) |
| Root keys per deployment | directory root (cold), checkpoint-seal key (online), both pinned | `RootPublicKey` | WS2 |
| Release seal key | delegated SLH-DSA key, scope `release-manifest`, enrolled under a sealed directory root | | WS6; enrolment type WS2 |
| Key directory | deployment: `chio-keyring` key log plus `chio_keys` table. Project: one instance for release keys | proof format to be defined (O1) | WS2; project instance WS6 |
| Trust-pin digest | SHA-512, 128 hex | roster digest, iroh directory digest, PKI root pin | ruling; WS3, WS4 |
| Content and Merkle hashes | SHA-256 | unchanged | |
| Threshold authorization | quorum certificate | exactly `t` `sig1.` signatures, ascending `member_id`, schema `chio.quorum.authorization.v1` | WS3 (`chio_federation::quorum_cert`) |
| Internal TLS | `Profile::Chio` | TLS 1.3, `MLKEM1024` only, ML-DSA-87 certificates | WS4 (`chio-tls`) |
| Third-party TLS | `Profile::External` | TLS 1.3, PQ or hybrid group required, WebPKI | WS4 |
| iroh TLS | third provider in `chio-tls` | `MLKEM1024` only; Ed25519 raw key as dial address; `PeerAuthV1` above it | WS4 hosts; WS3 uses |
| Internal PKI | `chio-pki` | root and leaf, ML-DSA-87 | WS4 |
| Sealing | none | `chio-seal` cut | |
| On-chain release | LMS `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W4` | 56 B key, 2,348 B signature; contracts only | WS6 (`chio-lms`), including the leaf-state store |
| JOSE | RFC 9964 `ML-DSA-87`, `AKP`; `kid` = `KeyId` | exempt format | WS4; types in the boundary crate |
| DSSE | standard envelope, `sig` standard base64, `keyid` = `KeyId` | exempt format | WS3 |
| DID | `did:chio:<KeyId>` | | WS4 (`chio-did`) |
| Selective disclosure | `disclosure { projection_version, message_count, root }` in the receipt body | salted SHA-256 Merkle | type WS1 (`chio-core-types`); logic WS4 |
| Capability over HTTP | existing token id in `X-Chio-Capability`; token presented once in a body | | WS5, including `chio-tower` |
| SDK crypto | Node ≥ 24.15 `node:crypto`; `cryptography` ≥ 48; Go 1.27 `crypto/mldsa`; Rust core elsewhere | | WS5 |
| Vector signing | Rust `kat` signer writes; Go reproduces; Python verifies | `tests/bindings/vectors/` | WS5 |
| Error codes | `invalid_public_key`, `invalid_signature`, `unknown_key`; none named "unsupported" | | WS5 |
| Gates | `deny.toml`, `check-classical-crypto.py`, feature gate, SDK deps, vector completeness, TLS constructors | | WS7 only |
| Schedule | Phase A (main), cutover waves, contracts branch | sizes in days | WS7 only |

## (b) Decisions the orchestrator must make, in order

1. **Scope.** Does the migration include the R4 items? Recommended: no; list them as follow-up projects. This decides the size of everything else.
2. **Cut `chio-seal` and all KEM types (R1)?** Recommended: yes.
3. **Where do `AuthorityRole` and `RoleSigner` live, and is role separation part of the cutover (X1, S1)?** Recommended: in `chio-core-types`; role separation lands inside the cutover at wave 3, not on main beforehand, to avoid a second fixture regeneration.
4. **`Keypair::generate()` infallible or `Result` (C1)?** Recommended: infallible.
5. **One schedule (S1, S2, 4.1).** Recommended: Phase A as listed in 4.1 with A1 rescoped; one red branch plus a contracts branch that merges into it; TLS on main first.
6. **Body freeze (O9).** Who fixes every signed body and `keys` placement before wave 2? Recommended: WS2 with WS1, delivered as schema files; field name `signer` (X2).
7. **Key directory for releases (O1, U1) and root-key model (S8).** Recommended: two pinned root keys per deployment; one project directory instance owned by WS6 on WS2's type; flat proof format.
8. **Owner decisions that block the first mirror (S7):** which KMS account holds the builder key; who holds the release-seal key and how many copies; whether to yank or leave the deprecated 0.1.x packages on npm, PyPI and crates.io (O14); catch-up mirror before Phase A (WS7 8.1).
9. **iroh (X5).** Keep with a third `chio-tls` provider and no hybrid fallback, or delete. Recommended: run experiment 13 in table (c) first; delete if pure `MLKEM1024` fails.
10. **aws-lc-rs and rustls versions.** Recommended: experiment 5 decides; if rustls 0.23.49 needs 1.19.0, re-review the fork once, before wave 1, not during the cutover.
11. **Remove algorithm discriminators (R2, R3, R7).** Recommended: yes to all three.
12. **Trust-pin rule (X8).** Recommended wording in X8.
13. **Self-quote gate (O6).** Recommended: state that it is removed without a replacement in this migration.
14. **Disclosure field owner (O2), capability transport owner (O3), DPoP field owner (O4), LMS store owner (O5).** Recommended: WS1, WS5, WS2, WS6 respectively.
15. **SDK minimums and vector contract (X3, X4).** Recommended: WS5's.
16. **Classical exceptions (R8).** Recommended: not in the first version.
17. **Two verification result levels (U2).** Recommended: yes, in spec and every SDK.
18. **One size scale and a re-estimate (E1).** Recommended: days; re-estimate after decisions 1 to 3.

## (c) Unverified assumptions

All experiments run on workstation2 or in CI. "Blocks" names the first place the answer is needed.

| # | Assumption | Source | Cheapest experiment | Blocks |
|---|---|---|---|---|
| 1 | Vendored aws-lc-rs 1.18.1 ML-DSA-87 signing is hedged; seed import retains the seed; a deterministic or `rnd`-taking call is reachable | WS1 1.1, 5, item 2 | One test in `third_party/aws-lc-rs-chio`: sign twice, compare; grep the fork for a deterministic entry point | Wave 1; KAT design (U5) |
| 2 | RustCrypto `ml-dsa` 0.1.3 exposes an `rnd`-taking entry point, builds `no_std` for wasm32, and can be compiled out under `cfg(kani)` | WS1 5; WS7 13.7 | `cargo check -p chio-pq-crosscheck --target wasm32-unknown-unknown` with a 20-line harness | Wave 0 |
| 3 | `slh-dsa` 0.2.0 implements SHA2-256s with hedged signing; verify cost about 1 ms | WS1 1.3 | Same harness plus one criterion bench | Wave 1 (root seals) |
| 4 | `hpke` crate supports KEM `0x0042`; feature names for classical KEMs | WS1 1.4; WS7 11 | Read the crate manifest | Nothing if R1 is accepted |
| 5 | Vendored aws-lc-rs 1.18.1 satisfies rustls 0.23.49 for `MLKEM1024` and ML-DSA-87 certificates | WS4 Q3 | Bump rustls in a scratch branch, `cargo check -p chio-http-serve` | TLS track item 1 |
| 6 | rustls loads seed-only PKCS#8 ML-DSA keys; `rcgen` 0.14.12 issues ML-DSA-87 certificates | WS4 1.1, 1.7 | One in-process handshake test | TLS track item 2 |
| 7 | A TLS 1.3 handshake with `kx = [MLKEM1024]` and ML-DSA-87 CertificateVerify completes in rustls; OpenSSL 3.5 names for the group and sigalg | WS4 7.1 | Same test; `openssl s_client -groups MLKEM1024` | TLS track item 2 |
| 8 | reqwest 0.13.x preconfigured-TLS hook takes a rustls `ClientConfig`; ureq 3.6 `unversioned_rustls_crypto_provider` | WS4 1.5 | Compile a 10-line client each | TLS track items 6, 7 |
| 9 | sqlx ignores the process-default provider | WS4 1.5 (read for 0.9.1; workspace is 0.8.6, `Cargo.toml:446`) | Read `sqlx-core` 0.8.6 `tls_rustls.rs` in the cargo registry; no build | TLS track item 8 |
| 10 | AWS SDK accepts a custom rustls config through the smithy connector | WS4 1.5 | ClientHello capture test | TLS track item 8 |
| 11 | Go `crypto/tls`, Node and Python TLS can complete a `Chio`-profile handshake | WS4 Q2 | One client per language against the item-2 test server | WS4 item 4, if any SDK link uses TLS |
| 12 | Kani cannot finish concrete ML-DSA-87 verification | WS7 3 | Run the existing harness once with the portable verifier, 30-minute cap | Wave 3 formal work |
| 13 | iroh 1.7 with `tls-aws-lc-rs` does not link `ring`; `noq` negotiates pure `MLKEM1024`; Ed25519 raw-key auth works with a restricted provider; exporter is available | WS3 5.5, 10 | `cargo tree -i ring` on a scratch bump; two-endpoint test | Wave 4 iroh; decision 9 |
| 14 | securesystemslib `ml-dsa-87/1` verifies a pure, empty-context signature over PAE | WS3 4 | 15-line Python script | Nothing (interop claim only) |
| 15 | Node 24.15 `node:crypto`: ML-DSA-87 raw seed and raw public import, hedged by default, SLH-DSA-SHA2-256s verify | WS5 1.3, 5 | 15-line Node script against one ACVP vector | WS5 item 7 |
| 16 | `cryptography` ≥ 48 wheels have `MLDSA87PrivateKey.from_seed_bytes` and no deterministic mode | WS5 0.4, 1.3 | venv plus 5 lines | WS5 item 3 |
| 17 | Go 1.27 `SignDeterministic` output equals the Rust `kat` output byte for byte | WS5 1.8 | One vector, one `go test` | Vector freeze |
| 18 | `openssl pkeyutl -verify` checks pure ML-DSA-87 with empty context over a raw 152-byte message, and SLH-DSA-SHA2-256s; raw key bytes are extractable from PEM in shell | WS6 2.5 | Shell script against one KAT | WS6 item 9 (U1) |
| 19 | AWS KMS `ML_DSA_SHAKE_256` with `MessageType = RAW` is pure, empty-context ML-DSA-87; reachable from GitHub OIDC | WS2 1.7; WS6 7 | Create one key, sign 152 bytes, verify in the core | Release signing (S7) |
| 20 | Vault Transit / OpenBao `ml-dsa-87` is pure; a maintained Rust PKCS#11 3.2 binding and soft token exist | WS2 1.7, 6 | OpenBao container round trip | WS2 C4 |
| 21 | Android Keystore ML-DSA-87 signs hedged, empty context, 4,627 B on vendor TEEs; Secure Enclave hardware requirements | WS5 5 | Device test | WS5 item 13 (out of scope under R4) |
| 22 | Signing and verification costs (0.2 to 0.4 ms sign, 0.1 ms verify, 1 to 2 ms wasm) | WS1 1.7, all [U] | Criterion run after wave 1 | Budgets (WS7 3); queue sizing (WS2 C1) |
| 23 | Workspace test wall time stays usable with ML-DSA in the dev profile and 3,864 `generate()` calls | WS7 R1 | Time `cargo test -p chio-kernel-core` before and after on the branch | Start of wave 2 |
| 24 | Browser wasm stays inside the 300 to 400 KB budget with `ml-dsa` and `slh-dsa` verify; peak stack is acceptable | WS5 5; WS2 6 | Build `chio-kernel-browser`, run twiggy | WS5 item 11 |
| 25 | `dcap-qvl` 0.7.x and `sev` provide the chain validation WS6 needs and build in the workspace | WS6 7 | `cargo check` in a scratch crate | WS6 item 1 (out of scope under R4) |
| 26 | `webauthn-rs` 0.6.x removes OpenSSL and keeps the API used | WS6 2.6 | `cargo tree -i openssl-sys` after bump | WS6 item 13; the `openssl` ban |
| 27 | LMS verification costs 150k to 350k gas; `ChioLms.sol` is about 80 lines | WS6 2.1, 7 | Foundry gas snapshot of a prototype | Contracts branch |
| 28 | ACVP and Wycheproof file names; coverage of ML-DSA-87 and SLH-DSA-SHA2-256s | WS7 3, 11 | Fetch the two directory listings | Wave 0 |
| 29 | The Merkle leaf is the full signed receipt envelope | WS2 1.3 [I] | Read `receipt_store/support/checkpoint_projection.rs:660` | WS2 C2 |
| 30 | No store-layer code binds the rotation authorization to the rotated scope | WS3 1.1 [I] | Grep `FS/rotation*.rs` for `scope_id` | WS3 item 3 |
| 31 | Lean and TLA+ models are abstract over the scheme | WS2 V9, WS7 3 [I] | Read the two Lean files | Wave 7 formal |
| 32 | `check-security-ci-contract.py` pins `chio-tee-fips.yml` content in a way A1 must update | WS7 11 | Read the script | A1 (S2) |
| 33 | Nothing off chain reads `getEntityAddress`; the `chio-link` oracle row is accurate | WS6 7 | Two greps under `crates/economy` | WS6 item 4 |
| 34 | DPoP proofs do not travel in an HTTP header today | WS2 6, WS4 3.2, this review | Grep `chio-mcp-remote` for the carrier | O4 |
| 35 | The Rust schema registry and `registry.json` list the same ids (275 vs 706) | WS2 0; WS7 4.5 | Print `SCHEMA_COUNT` in a test | O7; WS7 4.5 |
| 36 | cargo-deny `wrappers` and `[[bans.features]]` behave as WS7 4.1 assumes with `all-features = true` | WS7 4.1 [W] | One `cargo deny check bans` on a scratch `deny.toml` | Phase A gates |
| 37 | workstation2 holds three or four build directories | WS7 9 | `diskguard status` there | Phase B staffing |

## (d) What I did not review

- Cryptographic soundness of the suite, the quorum protocol, the roster chain, the LMS construction and the salted-Merkle disclosure. A separate crypto review exists; I checked consistency and implementability only.
- Every [W] web fact in the plans (library versions, RFC numbers, KMS capabilities, platform APIs). None was re-opened.
- The inventory report `chio-pq-migration-report.md`.
- The chio mirror repo and all satellites.
- Most line anchors. I verified the 21 claims in section 3 and the dependency depths; the remaining several hundred `path:line` citations were taken as given.
- `spec/` and `docs/` content, `formal/`, `.kani`, fuzz targets, and CI workflows beyond the trigger blocks of `ci.yml` and `chio-tee-fips.yml`.
- Contract code beyond the greps cited; `ChioBondVault.sol` and the identity registry were not read.
- Whether transaction submission in `chio-settle` survives removal of the `secp256k1` crate (R9).
- The exact count of the Rust schema registry and the MCP-edge DPoP carrier (claims 20, 21).
