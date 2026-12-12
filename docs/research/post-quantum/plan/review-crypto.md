# Adversarial cryptographic review of the Chio post-quantum plan

Reviewer: independent, not involved in the seven plans. Date: 2026-12-11. Code read only through `git -C /Users/connor/backbay/chio/arc ... origin/main`. No builds.

Evidence tags: **[C]** code read by me on arc `origin/main` at the cited path:line. **[P]** a plan's own text (file, section). **[W]** primary web page opened today through a fetch agent; URL in section 6. **[M]** from memory, not confirmed at a primary source today.

Result in one paragraph: the primitive choices are defensible. The defects are in what is built around them. One rule (unsealed revocation) destroys the property the root seal exists to provide. The seal's custody and its claimed purpose contradict each other. The roster chain has no fork choice except one key. One crate (`chio-seal`) has no user. One transport change turns a public hash into a bearer credential. Findings: 1 BLOCKER, 6 MAJOR, 12 MINOR, 8 NOTE.

---

## 1. Verdict per decision

| # | Decision | Verdict | Findings |
|---|---|---|---|
| 1 | ML-DSA-87, pure, hedged, empty context, 152-byte wrapper | **Sound with changes** | m1, m2, n1, n2, n3 |
| 2 | `KeyId` in signed bodies, keys in a directory or side table | **Sound with changes** | m3, m4, n4 |
| 3 | SLH-DSA root seal; unsealed revocation | **Unsound as written** (the primitive is fine, the rules are not) | B1, M1, M2, m5, m6 |
| 4 | Quorum certificate and roster chain | Certificate: **sound**. Roster chain: **sound with changes** | M3, n5 |
| 5 | TLS 1.3, pure `MLKEM1024`, ML-DSA-87 certificates; iroh exporter auth | **Sound with changes**; the pure group is a security loss the owner must be told about | m7, section 5 |
| 6 | `chio-seal` (ML-KEM-1024 HPKE from a draft) | **Do not build it** | M4 |
| 7 | LMS on chain | **Sound with changes**; a smaller construction probably does the job | m8, m9 |
| 8 | aws-lc-rs + RustCrypto `ml-dsa`/`slh-dsa`, oracles, sign-then-verify, seed-only keys | **Sound with changes** | M5, m10, n6 |
| 9 | Salted-hash disclosure; `did:chio` as a hash; opaque handles | Disclosure and DID: **sound with changes**. Capability-by-hash header: **unsound** | M6, m11, m12, n7 |
| 10 | Everything else | see section 4 | m3, m12, n8 |

One-line "sound" items, so they are not padded below:

- Pure (not pre-hash) ML-DSA, hedged, with a failed entropy draw being an error: sound.
- Seed-only private keys: sound. `PqdsaKeyPair::from_seed` exists in the vendored crate [C `third_party/aws-lc-rs-chio/src/pqdsa/key_pair.rs:175`].
- Rogue-key attacks on the quorum certificate: not applicable, the signatures are independent and never aggregated.
- Duplicate signers: closed by strictly ascending `member_id` plus unique key ids in the roster.
- "Exactly t": sound. It bounds verification cost and the stored blob. It rejects nothing an honest coordinator produces.
- Unanimous acceptance by the new roster's own members: sound, and not a liveness problem. The proposer picks the members; a member who will not accept is simply not seated.
- Replay across scopes, epochs, actions and slots: closed by the body fields (`scope_id`, `roster_digest`, `key_epoch`, `domain`, `action_digest`, resource triple) and the separate acceptance schema.
- `AbortRotation` unsealed: safe. It needs both the active and the pending key, or the recovery quorum [C `crates/security/chio-keyring/src/state.rs:677-724`], so a thief of the old key alone cannot keep that key alive.
- Verify-before-release of every seal, hedged `opt_rand`: sound against the known fault attacks on SPHINCS-type signatures [M].
- Rejecting threshold ML-DSA, hash-based aggregation, HashML-DSA, X-Wing, SP 800-230 parameter sets (still an initial public draft [W]): all correct.
- Exporter-bound mutual ML-DSA authentication over iroh: the construction is sound (role, both identities, ALPN and the exporter are signed). Two conditions in m7.

---

## 2. Findings

### BLOCKER

**B1. Unsealed revocation lets one forged ML-DSA signature void the whole archive, permanently. The seal on checkpoint heads then protects nothing.**

- Evidence.
  - The rule [P ws2 §9, ws1 §1.3]: `Revoke` and `Retire` take effect on an ML-DSA signature alone; "nothing unsealed can reinstate a key".
  - The code the rule sits on: `Revoke` is authorised by the active key alone [C `chio-keyring/src/state.rs:725-748`, `verify_active_key_authorization` at :736]. A revoked key verifies nothing, at any time: `KeyStatus::Pending | Retired | Revoked => false` in `verification_key_for_artifact` [C `state.rs:855-864`]. A key id can never be introduced twice [C `state.rs:872-876`, `DuplicateIdentifier`], so "fresh sealed enrolment" cannot bring the same key back.
  - Therefore: an attacker who can forge under the active operator key (a lattice break, or plain theft of that one key) issues one `Revoke` per historical key. Every receipt and checkpoint those keys signed fails step 4 of the offline verification in ws2 §1.4, whether or not a sealed head covers it. The plan's own claim, "one hash-based signature over a chain head makes the whole archive up to that head survive a complete lattice break" [P ws1 §1.3], is false.
  - The rule also does not deliver its stated purpose. The active key cannot be revoked at all: "active key cannot be retired or revoked without recovery" [C `state.rs:728-733`]. Removing a compromised active key is `Recover`, which the ruling makes a sealed root ceremony. The case the ruling was written for still waits on the offline root.
- Fix.
  1. Verify against the key's status **at the artifact's anchored time**, not its current status. A revocation carries a point in the log; it denies artifacts anchored after that point.
  2. An artifact whose inclusion is proven under a sealed head that precedes the revocation stays valid. This is the rule ws6 §2.5 already states for release manifests; make it the general rule.
  3. An unsealed revocation is **provisional**. The next sealed root either confirms it or drops it. That is how a forged revocation is undone without re-using a key id.
  4. Add one unsealed, authority-reducing event for the real emergency: `Suspend` of the active key, authorised by the recovery quorum's ML-DSA signatures, which stops new signatures being honoured until a sealed `Recover`.
  5. Tests: a forged unsealed `Revoke` of a retired key does not change the verdict on a receipt under an earlier sealed head; a provisional revocation omitted from the next sealed root lapses.

### MAJOR

**M1. The root seal key is required to be cold and to sign every hour, and nothing says what a sealer checks before it seals.**

- Evidence.
  - Mandatory seal on every key-directory enrolment and rotation, and on checkpoint heads hourly, at shutdown and on demand [P ws1 §1.3, ws2 §1.4].
  - The same text keeps the root "cold" and "offline" [P ws1 §1.3 item 3, ws2 §1.6, §9]. ws2 §1.4 item 5 gives the verifier one pinned `RootPublicKey`.
  - The ruling forbids a delegated key for heads: "sealed by their own pinned root keys, never by a delegated key" [P ws1 §1.3].
  - Receipt keys are "local epoch keys" whose authority "comes from the key log" [P ws2 §1.3]. Under the rule, every receipt-key epoch and every new kernel instance needs a root ceremony.
  - No plan states what a sealer verifies. If it seals any subject that carries a valid ML-DSA signature, the seal is exactly as strong as ML-DSA and the second scheme adds nothing.
- Consequence. In practice the root key goes onto a networked host and seals automatically. The "hedge" becomes a second key file next to the first.
- Fix.
  - One cold root key. It signs only: delegation of scoped seal keys, enrolment of operator (issuing) keys, and a suite-succession statement.
  - A **delegated, warm** checkpoint-seal key, scoped to `chio.checkpoint_statement.v1`, exactly as the release-seal key is scoped. Overturn the "never delegated" ruling.
  - Normative sealer rule: a sealer takes its subject from an independent source (the local log store for heads, a human for releases and operator keys), never from a signed message received over the network.
  - Routine enrolment and rotation of leaf keys (receipt epoch keys, TLS, transport auth) on the operator's ML-DSA signature alone. See M2 for why the seal adds nothing there.

**M2. The seal is described as a hedge against a lattice break. For key enrolment it is not one, and the plans' statement of the threat is wrong.**

- Evidence. "If ML-DSA falls, a forged enrolment forges everything" [P ws1 §1.3]. An attacker who can forge ML-DSA does not need to enrol a key. They forge under the keys already enrolled.
- What an attacker with an ML-DSA break gets under this design, concretely:
  - Any receipt, capability token, delegation link, DPoP proof and checkpoint, under live enrolled keys. Capabilities are authority, so this is full live authorisation.
  - Any quorum certificate and any successor roster (M3), so all seven federation actions.
  - Any revocation (B1), so denial of service and, as written, destruction of the archive.
  - Impersonation of every Chio TLS endpoint and iroh peer (ML-DSA certificates and `PeerAuthV1`), every Chio-issued JWT and credential.
  - A forged `chio.web3.escrow-release-key.v1` offer, so a depositor funds an escrow whose release key and beneficiary are the attacker's. Existing escrows are safe (LMS).
  - A builder signature on a release manifest. Not a release: the SLH-DSA seal still stands.
  - Not obtainable: a new sealed directory root, a sealed head, a sealed release.
- So the seal delivers three real things, and only these: (a) releases cannot be forged, (b) receipts under a sealed head stay provable (once B1 is fixed), (c) a root survives from which a replacement suite can be enrolled. It delivers no protection for live authorisation. The cold-root approval of operator keys is a useful two-key control against ordinary key theft; call it that.
- Fix. Rewrite the claim in ws1 §1.3, `spec/SECURITY.md` and the threat `root_seal_stripping` to the three points above. State plainly that under the owner's constraints live authorisation has no second line. Add a `chio.suite-succession.v1` statement signed by the cold root, since (c) is the only way back after a break and no plan defines it.

**M3. The roster chain has no fork choice except a single ML-DSA anchor key, and historical verification accepts a long-range fork.**

- Evidence.
  - `verify_roster_chain` checks digest, key table, acceptances, epoch + 1, scope and the rotation certificate [P ws3 §2.5]. It checks no time, no anchor and no log inclusion.
  - Historical verification "has no upper time bound" and needs only the proof, the roster link and anchor-signed slot checkpoints [P ws3 §1.1, §2.5; C `chio-federation/src/frost/trust.rs:60-104` confirms the anchors are single keys per role].
  - "Members may keep a key across epochs" [P ws3 §2.5]. There is no forward security.
  - Attack: `t` member keys of any past epoch (retired, later stolen) sign a `RosterRotate` to an attacker roster at epoch k+1. The chain to the pinned genesis is valid. With one anchor key, past or present, the attacker signs matching slot checkpoints and produces "historical" authorisations that verify.
  - The negative test "rotation certificate from the correct scope but a superseded epoch" [P ws3 §9] cannot be implemented by an offline chain walk: nothing in a link orders the governance scope's epochs against the rotated scope's.
  - Quorum sizes 2-of-3 and 3-of-5 intersect in one member. One equivocating member plus the anchor gives two completed authorisations for one slot. This is inherited from FROST, not new, but ws3 §2.2 says the anchor "can no longer introduce a forged" roster, which overstates what the chain gives.
  - The fix is already half-named: ws3 §2.5 asks WS2 for epoch and completed-slot checkpoints in the sealed checkpoint chain. It is an "interface request", not a rule.
- Fix.
  - Make it normative. Epoch checkpoints and completed-slot checkpoints are leaves of the witnessed, sealed log. Chain walking and historical verification require an inclusion proof for each link's epoch checkpoint, and that the predecessor's precedes the successor's in the log.
  - The rotation certificate's `issued_at` must fall inside the predecessor's validity window and the authorising governance roster must be the one whose epoch checkpoint is latest in the log before it. This gives the missing order.
  - A member who leaves a roster must not be accepted in a later certificate under the old key: on any rotation that removes a member, the remaining members' keys may persist, the removed key id is recorded as retired in the link, and verifiers refuse it afterwards.
  - State the claim: consistency rests on the anchors and the log; authorisation rests on the quorum.

**M4. `chio-seal` has no consumer. It is dead code on an Internet-Draft and an unaudited KEM.**

- Evidence.
  - WS3: "No confidential key distribution remains in federation"; "no `chio-seal` use" [P ws3 §0, §11, §12]. WS4: "No feature in WS4's scope needs it today, and none is added" [P ws4 §2]. WS2 mentions ML-KEM only conditionally ("if a custody key must be wrapped to a recipient") and its KEK sources are all symmetric [P ws2 §1.5, §7]. WS5 and WS6 do not mention it (grep of all plans).
  - WS1 still builds it "for share distribution" [P ws1 §6] and WS7's definition of done requires the crate to exist [P ws7 §10].
  - The dependency: HPKE KEM `0x0042` is registered to the individual draft `draft-connolly-cfrg-hpke-mlkem-04`; `draft-ietf-hpke-pq` is at -05 (2026-07-06), a WG document that expires 2027-01-07, IESG state "I-D Exists"; no KEM row above `0x0030` cites an RFC [W]. The construction runs on RustCrypto `ml-kem` 0.3.7, three releases in two days [W].
- Fix. Delete from the plan: the `chio-seal` crate, `hpke`, RustCrypto `ml-kem`, the `fips203` oracle, `KeyKind::Kem`, the `kem1.` label, `chio.kem-key-binding.v1`, `chio.seal.v1`, the commitment construction, the HPKE vector, the ML-KEM half of the cross-check job, and the WS7 done-item. ML-KEM then exists in exactly one place, inside TLS, in one implementation (aws-lc). If a sealing need appears later, the draft will be an RFC by then.

**M5. The hedge is signed by the least-reviewed code in the system, and an unaudited crate is put in every server's signing path.**

- Evidence.
  - `slh-dsa` 0.2.0 was released 2026-12-03 and its README says "never been independently audited" [W]. It is the only production signer and verifier for root seals, the keys the design calls most valuable [P ws1 §0, §1.6]. Its only cross-check is `fips205`, one maintainer, no audit statement [W].
  - `ml-dsa` 0.1.3 was released 2026-12-09, same warning [W]. With feature `aws-lc` on, every `Keypair::sign` on std also runs its verifier [P ws1 §1.6 rule 2]. A false reject there is a signing outage; the fault it is meant to catch is equally caught by aws-lc's own verify.
  - It signs with secret keys in the browser kernel (`sign_receipt`, `mint_signing_seed_hex`) [P ws5 §1.5]. RustSec lists one timing advisory against it, RUSTSEC-2025-0144, patched in 0.1.0-rc.3 [W]. WS1 says "three advisories"; I could confirm one.
  - Verification divergence between ML-DSA implementations is a live bug class: `libcrux-ml-dsa` has four 2026 advisories, three in verification edge cases [W].
- Fix.
  - Root-seal **signing** moves to OpenSSL 3.5 on the sealing host. `verify-release.sh` already depends on OpenSSL 3.5 for SLH-DSA verification [P ws6 §2.5], so this adds no new trust. `slh-dsa` stays as a verifier only, where it handles no secret.
  - Post-sign verification on std uses aws-lc. Cross-implementation agreement stays where it belongs, in CI.
  - The wasm verifier is tested with structured differential fuzzing against aws-lc (mutate valid signatures field by field: hint encoding, `z` bounds, `c~`), plus Wycheproof. "Arbitrary bytes on both backends" [P ws1 §4] never reaches the interesting paths.
  - Exact-version pins with cargo-vet entries for `ml-dsa` and `slh-dsa`; an external audit of the pinned versions before any key that matters is generated, not "before external launch".

**M6. `X-Chio-Capability` becomes the SHA-256 of the token. A public content hash is then a bearer credential.**

- Evidence.
  - "`X-Chio-Capability` carries a capability id: the 64-hex SHA-256 of the token's canonical JSON. The sidecar resolves it from tokens it issued, or from a token the client presented once" [P ws5 §1.6].
  - Proof of possession is optional per capability: `dpop_required: Option<bool>` [C `crates/core/chio-core-types/src/capability/scope.rs:119`].
  - Today the header carries the token itself [C `spec/HTTP-SUBSTRATE.md:481-483`]. A token is a secret to anyone who has not been given it. Its hash is, by design, an identifier: it will appear in logs, lineage tables and evidence. Anyone who learns it can invoke the capability at any sidecar that has it cached, without ever holding the token.
- Fix. Choose one, and say which in the spec:
  1. `present` returns a random 32-byte handle, stored hashed, valid only on the authenticated session or mTLS identity that presented the token; or
  2. by-reference use always requires a proof of possession under `capability.subject`, whatever `dpop_required` says.
  A content hash may identify a token. It must never authorise one.

### MINOR

**m1. Disjointness of wrapper and exempt-format signatures is a CI convention, not a run-time invariant, and the empty context means nothing else separates them.**
- Evidence: `SigningMessage::exempt(format, bytes)` accepts any bytes [C `crypto/wrapper.rs:106-112`]; `Keypair::sign_exempt(&self, format, bytes)` is public [C `crypto.rs:202`]. The "byte 23" argument holds only if the bytes really are a JWS input.
- Fix: validate shape in `exempt`: JWS input is base64url characters with exactly one `.`; DSSE PAE starts with `DSSEv1 `. Reject anything that starts with the wrapper prefix. Ten lines, plus a Kani obligation.

**m2. Role separation is enforced where signing happens, not where trust is decided, and the role set is incomplete.**
- Evidence: `RoleSigner` refuses on the signer side [P ws2 §1.1]; an attacker with a stolen receipt key does not call `RoleSigner`. The SDK verifier's `trustedIssuers` is optional [P ws5 §1.5]. `AuthorityRole` has no role for quorum members, epoch and slot anchors, iroh transport auth, the JOSE issuer, DSSE co-signing, the release builder or the PKI [P ws2 §1.1 against ws3 §2.5, §5.3; ws4 §3.1; ws6 §2.5]. AWS KMS offers `EXTERNAL_MU` [P ws2 §1.7], under which a KMS cannot enforce "152-byte wrapper only".
- Fix: every verifier entry point takes the expected role and resolves trust per role; `trustedIssuers` is required. Complete the enum before WS1 item 8a. A key enrolled for an exempt format is refused for every wrapper schema and the reverse. KMS key policies deny `EXTERNAL_MU`.

**m3. `did:web`, `did:key` and `did:jwk` "compatibility inputs" survive. `did:web` puts WebPKI under an identity claim.**
- Evidence: ws4 §4.1 keeps them "when the resolved key is ML-DSA" [C `spec/PROTOCOL.md:286-289`]. A `did:web` binding is whoever controls DNS and a classical certificate. It is in no boundary register. It is also a compatibility path under a no-compatibility rule.
- Fix: delete all three.

**m4. `KeyId` is 32 bytes while the plans argue elsewhere that trust digests need SHA-512. Pick one position.**
- Evidence: wrapper digests are SHA-512 because "a category-5 signature over a 128-bit-collision digest is a category-2 binding" [P ws1 §1.2]. `roster_digest` is SHA-512 because a proposer "could prepare two rosters with one digest" [P ws3 §2.5]. The roster's members are 32-byte SHA-256 `KeyId`s, every Merkle root, content id, `authorization_id`, capability id and key-log `Hash` is SHA-256. The stated reason for 64 hex is that old SQL `length = 64` checks keep working [P ws1 §1.5, ws2 §1.8], which is a compatibility argument.
- Analysis: 32 bytes is enough. An honest key needs second-preimage resistance (2^256 classical, 2^128 Grover). A key owner who builds two keys with one id gains nothing, because ML-DSA hashes the public key into the message representative and has exclusive ownership (FIPS 204 §3.1 and the design-rationale bullet on BUFF [W]). The inconsistency is in the argument, and `roster_digest` at SHA-512 buys nothing while it sits over SHA-256 ids.
- Fix: write the real argument next to `KeyId`. Then either move every pinned trust digest to SHA-512, or (recommended) keep SHA-256 for every identifier and digest outside the wrapper and delete the 128-hex validators. Stop calling the system category 5 (n3).

**m5. `RootSeal` is more structure than it needs, and its root key id is outside the signed body.**
- Evidence: `RootSeal { body, root_key: KeyId, signature }` with `root_key` unsigned; `sealed_at` is self-asserted and binds nothing; `subject_signer` repeats a key id the subject body already carries [P ws1 §1.3].
- Fix: the SLH-DSA key signs the subject's own 152-byte wrapper. No `RootSealBody`, no `chio.root-seal.v1`. Scope comes from the delegation (M1). Rollback protection comes from the subject's sequence number, which the verifier must enforce for all three classes, not only releases.

**m6. "About 30 lines of POSIX shell" cannot check enrolment under a sealed directory root, and the root pin is bootstrapped over WebPKI.**
- Evidence: step 1 of `verify-release.sh` is "check the enrolment under the pinned root" [P ws6 §2.5]. That is a sealed key-log checkpoint, an inclusion proof and canonical JSON. The pin itself comes from docs and installers served over classical TLS; no register row says so.
- Fix: ship a delegation statement signed directly by the cold root (M1), so the shell check is two `openssl pkeyutl -verify` calls. Add the bootstrap of the root pin to the register.

**m7. iroh peer authentication needs two stated conditions.**
- Fix: (a) no 0-RTT and no application data before `PeerAuthV1` completes on a fully established TLS 1.3 handshake; (b) `directoryDigest` must be the verifier's current directory version or one inside a stated staleness bound, not "a version it holds", or a revoked transport key stays usable. Also say in the register that admission to the iroh-gossip and iroh-blobs lanes rests on Ed25519 alone [P ws3 §5.4].

**m8. LMS: a smaller construction probably does the job; decide before auditing a Merkle verifier.**
- Evidence: partial release exists today [C `contracts/src/ChioEscrow.sol:230-262`, `bool partial` in the type hash at :13], which is the only reason for 32 leaves. The catastrophic failure of the plan's design is leaf reuse [P ws6 §2.1].
- Options, smallest first:
  1. **One settlement per escrow.** A single LM-OTS key (RFC 8554 §4, same published vectors). No tree, no leaf index, no bitmap; signer state is one record. The contract pays the signed amount and refunds the rest in the same call.
  2. **Monotone releases without binding `receiptHash` on chain.** A hash chain (PayWord): terms commit to `H^N(s)`, revealing `H^(N-k)(s)` releases k units. A 32-byte "signature", no one-time-key hazard at all, because revealing more only releases more. It cannot bind a receipt hash.
  3. **Several releases, each bound to a receipt.** LMS as planned.
- Fix: the owner answers Q3. If LMS stays: the contract requires `q == releaseCount` (sequential) instead of a bitmap; the signer's state store is keyed to the master secret's identity so a restored database backup cannot re-arm leaves; `release_master_secret` is one symmetric secret behind every escrow and needs its own custody row.

**m9. The offer binds less than the text implies, and the chain does not point at it.**
- Evidence: the operator's ML-DSA offer binds terms and LMS key; only the depositor is told to verify it [P ws6 §2.1]. A depositor can create an escrow that names an operator's `operatorKeyId` with a release key of its own. `EscrowTerms` has no offer digest. The HKDF `info` is a bare concatenation.
- Fix: the beneficiary also verifies the offer before performing. Add `releaseKeyOfferDigest` to `EscrowTerms` so `escrowId` commits to the exact signed offer. Encode `info` with fixed widths.

**m10. Version churn in the pinned crates.** `ml-dsa` 0.1.3 is two days old, `ml-kem` had three releases on 2026-12-08/09, rustls 0.23.49 was released today [W]. Fix: pin exact versions in wave 0 and treat any bump as a reviewed change with the full ACVP and Wycheproof run.

**m11. The disclosure salt derivation is circular as written, and the presenting key is not named.**
- Evidence: `salt_i = HKDF(seed, info = ... || receipt_id || i)` and the root goes into the receipt body [P ws4 §4.4]. The receipt id is derived from the body: `bbs_projection_version`, one of the two fields being replaced, is in `ChioReceiptIdInput` [C `receipt/body.rs:183-235`].
- Fix: drop `receipt_id` from `info`; the seed is already per-receipt random. State that `disclosure` sits in the signing body outside the id input, like `bbs_signature` today [C `receipt/signing.rs:94-104`]. The presentation signature must be made by the key named as subject in the signed receipt; say so, or anyone holding a disclosure package can present it.

**m12. Opaque OAuth handles: keep the sender constraint, drop the machinery nobody uses.**
- Evidence: the handle maps to a stored ML-DSA JWS "so the grant is a signed, auditable record", with RFC 7662 introspection for "other parties", while the authorisation and resource server are one process [P ws4 §3.1]. A signed JWT in a header was already a bearer token, so theft is no worse than before, provided the existing `mtls_thumbprint_sha256` binding is checked at lookup. The plan does not say it is.
- Fix: bind the handle to the `cnf` of the grant and check it on every lookup. Store claims, not a JWS signed and verified by the same process. Build introspection when a second party exists. "Constant-time lookup" of a hash of a 256-bit random value is unnecessary.

### NOTE

- **n1. ML-DSA-87 is defensible, not required.** Its only hard reason is CNSA 2.0, which the SHA-256 hash layer does not meet anyway. ML-DSA-65 would be an equally sound choice at 70% of the size. Keep 87; the argument "the margin has to live in the parameter set" is fair when there is one scheme.
- **n2. The empty context is forced, and that is acceptable.** The vendored aws-lc-rs signs with `sign(&self, msg, signature)`, no context [C `pqdsa/key_pair.rs:239`]. The cost is that separation from X.509, JWS and DSSE uses of ML-DSA is by message prefix only. With m1 and m2 that is enough. I did not re-read RFC 9881 or RFC 9964.
- **n3. Signing a digest pair loses one BUFF property and adds a hash assumption.** Exclusive ownership and key binding are intact: ML-DSA still hashes the public key into `mu`, and the signer's `KeyId` is in the signed body. Message-boundness now rests on SHA-512 collision resistance. Non-resignability is gone in the literal sense: anyone holding a 152-byte wrapper can sign it under their own key without knowing the body. Nothing in the plans relies on a signature as proof of knowledge of the body; add a sentence to the spec so nothing ever does. The system's collision level is 128 bits (category 2) everywhere outside the wrapper; say that, once.
- **n4. `KeySet` and equality.** Specify that two different keys presented for one `KeyId` reject the whole set. `PublicKey` equality and the verify memo should compare key bytes, not ids.
- **n5. `valid_until` bounds anchor rollback** [P ws3 §2.5] but no plan gives a roster lifetime. Give a maximum.
- **n6. Many ML-DSA verifiers must agree.** aws-lc, RustCrypto, OpenSSL (through Node and pyca), Go, CryptoKit, Android Keystore, each KMS. Wycheproof on every one is the minimum; WS5 has it for the SDKs.
- **n7. `did:chio` as `KeyId`: sound.** Loss of unlinkability from dropping BBS is stated honestly.
- **n8. XChaCha20-Poly1305** [P ws4 §2] adds a second AEAD for a nonce-space reason unrelated to this migration. Fine on its merits; it should be a separate change.

---

## 3. Where an owner constraint costs security

1. **Pure `MLKEM1024` in Chio-to-Chio TLS.** One sentence for the owner: *dropping the hybrid group removes the only protection the confidentiality of Chio links would have if ML-KEM or its implementation fails, and it adds no security in exchange.* Signatures get a hash-based second line in three places; key establishment gets none, and no non-lattice KEM is standardised. What rides on it: bearer handles, capability tokens without proof of possession, brokered secrets.
2. **All-in, one signature scheme.** Live authorisation has no second line (M2). This is inherent: a hash-based signature per receipt or per capability is not affordable.
3. **No compatibility** costs nothing cryptographically. It is the reason this migration can be clean.

---

## 4. Item 10: classical claims, shims, primitive count

**Classical primitives carrying a claim outside the boundary register** (ws6 §3 is the only register; it says WS3 and WS4 "add rows", and they do not):

- `did:web` resolution over WebPKI (m3).
- Distribution of the release root pin, installers and docs over WebPKI and GitHub (m6).
- Custody: the KEK from a cloud KMS `Decrypt` call and every remote signature travel over the `External` TLS profile, whose server authentication is classical [P ws2 §1.5, ws4 §1.6]. A forged KMS certificate reads the KEK.
- The iroh endpoint key as the only admission control on two lanes (m7).
- Chio-operated public listeners with P-384 leaf keys [P ws4 §1.6]. Forced by browsers, but it is a classical private key Chio holds.
- External IdP JWTs and the `SECP384R1` exception path [P ws4 §1.6, §3.3].

Fix: one register, in one file, owned by WS7, with these rows added.

**Places that break the no-shim rule:**

- `did:web` / `did:key` / `did:jwk` compatibility inputs (m3).
- `tls.classical_exceptions[]` [P ws4 §1.6]: a configuration switch that admits a classical-only key exchange. It is a third-party boundary, so it may be allowed, but it is exactly "a feature flag that keeps a classical path alive". Owner question Q6.
- WS3's fallback to `SECP384R1MLKEM1024` on iroh [P ws3 Q3] contradicts WS4's D2. One answer for all transports (Q1).
- The 64-hex `KeyId` justified by old SQL constraints, and ws2 §1.8 saying both `BLOB(32)` and "read that as the hex column" (m4).
- Stored JWS plus introspection for a second party that does not exist (m12).
- Not violations: the `v2` wrapper label, the `JwsAlgorithm` enum for external IdP keys, registry-native provenance labelled non-load-bearing.

**Primitive count in the planned end state** (what Chio builds or operates, not what a third party forces):

| Kind | Planned | After this review |
|---|---|---|
| Signature schemes | ML-DSA-87, SLH-DSA-SHA2-256s, LMS + LM-OTS (SHA-256) | ML-DSA-87, SLH-DSA-SHA2-256s, LM-OTS (or a hash chain) |
| ML-DSA implementations in production | aws-lc, RustCrypto (verify and sign), plus platform stacks | same; RustCrypto verify-only on std, out of the signing path |
| SLH-DSA implementations | RustCrypto sign + verify | OpenSSL sign, RustCrypto verify |
| KEM constructions | ML-KEM-1024 in TLS (aws-lc); ML-KEM-1024 in HPKE (RustCrypto); four hybrid or smaller groups for `External` | ML-KEM-1024 in TLS; `External` list cut to `X25519MLKEM768` and `SECP384R1MLKEM1024` |
| Hashes with a security role | SHA-256, SHA-512 (wrapper and roster digests), SHA-384 (TLS), SHAKE/SHA-3 (inside FIPS 203/204), Keccak-256 (EVM), HKDF-SHA-256 and HKDF-SHA-512, HMAC-SHA-256 | same minus SHA-512 trust digests outside the wrapper |
| AEADs | ChaCha20-Poly1305, XChaCha20-Poly1305, AES-256-GCM (TLS) | unchanged |
| Dev oracles | `fips203`, `fips204`, `fips205` | `fips204`, `fips205` |

Removable without losing a security property: the whole `chio-seal` stack (M4), the LMS Merkle layer (m8, if Q3 allows), `RootSealBody` and its schema (m5), the 128-hex digest family (m4), `SECP256R1MLKEM768` and `MLKEM768` from the `External` list.

---

## 5. TLS and iroh detail (decision 5)

- Pure ML-KEM in TLS: `draft-ietf-tls-mlkem-11`, Informational, IESG state "RFC Ed Queue", `mlkem1024 = 0x0202`, Recommended = N [W]. WS4's statement held.
- ML-DSA in TLS 1.3: `draft-ietf-tls-mldsa-06`, RFC Editor status "blocked: Stream Hold", `mldsa87 = 0x0906`, Recommended = N [W]. WS4's statement held. Risk: the document can stall; both ends are Chio's, so a stall does not break anything.
- rustls 0.23.49 (released today) with aws-lc-rs exports `MLKEM1024` as a selectable static, not in the defaults; ML-DSA certificates are on by default since 0.23.44 [W]. The claim that rustls offers the group held.
- aws-lc-rs 1.18.0 made the ML-DSA API stable; latest is 1.19.0 [W]. Held. The vendored fork's patch is DES/AES hygiene and does not touch ML-DSA or ML-KEM [C `third_party/aws-lc-rs-chio/CHIO-PATCH.md`].
- Not verified: whether Go's `crypto/tls`, `noq` or a custom iroh relay can negotiate `0x0202` (WS4 Q2, WS3 unknowns). If one cannot, the choice is the P-384 hybrid or no transport. Decide Q1 before that test, not after.

---

## 6. External facts checked today (2026-12-11)

| Fact | Source | Result |
|---|---|---|
| `draft-ietf-tls-mlkem` -11, Informational, RFC Ed Queue; 0x0200/0x0201/0x0202; Recommended N | https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ | verified |
| `draft-ietf-tls-mldsa` -06, RFC Ed Queue, "blocked: Stream Hold"; 0x0904/0x0905/0x0906 | https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ | verified |
| IANA TLS registry rows for the above | https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml | could not verify verbatim (page truncated) |
| rustls 0.23.49 latest; `kx_group` statics include `MLKEM768`, `MLKEM1024`, `SECP384R1MLKEM1024`; ML-DSA certificates default since 0.23.44 | https://github.com/rustls/rustls/releases ; https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html | verified |
| aws-lc-rs 1.19.0 latest; ML-DSA stable from 1.18.0 | https://github.com/aws/aws-lc-rs/releases | verified |
| `draft-ietf-hpke-pq` -05 of 2026-07-06, WG document, "I-D Exists" | https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ | verified |
| HPKE KEM 0x0042 = ML-KEM-1024, reference `draft-connolly-cfrg-hpke-mlkem-04`; registry updated 2026-11-10 | https://www.iana.org/assignments/hpke/hpke.xhtml | verified |
| RFC 9180 revision (`draft-ietf-hpke-hpke-06`) in RFC Ed Queue | https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/ | verified |
| `hpke` 0.15.2 has `MlKem1024` behind feature `mlkem` | https://docs.rs/hpke/latest/hpke/kem/index.html | verified |
| `ml-dsa` 0.1.3 (2026-12-09); `slh-dsa` 0.2.0 (2026-12-03); both "never been independently audited" | https://crates.io/api/v1/crates/ml-dsa ; https://github.com/RustCrypto/signatures/tree/master/ml-dsa ; .../slh-dsa | verified |
| RustSec advisories for `ml-dsa`: one, RUSTSEC-2025-0144 (timing, patched >= 0.1.0-rc.3) | https://rustsec.org/packages/ml-dsa.html | verified; WS1's "three" not confirmed |
| `libcrux-ml-dsa`: four 2026 advisories | https://rustsec.org/packages/libcrux-ml-dsa.html | verified |
| `aws-lc-sys` 2026 advisories: five, none on ML-DSA or ML-KEM | https://rustsec.org/packages/aws-lc-sys.html | verified |
| `fips204` 0.5.0 (2026-10-23), no audit statement | https://crates.io/api/v1/crates/fips204 ; https://github.com/integritychain/fips204 | verified |
| CMVP #5595 "AWS-LC 4 Cryptographic Module (dynamic)" lists ML-DSA and ML-KEM | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 | verified (page truncated) |
| FIPS 204 §3.1: "Beyond unforgeability, ML-DSA is designed to satisfy additional security properties"; ML-DSA signs `mu`, a hash of the public-key hash and `M`, "to obtain beyond unforgeability (BUFF) properties" | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf | verified in the PDF text |
| BUFF papers (ePrint 2020/1525, 2023/1634, 2024/591) | eprint.iacr.org | could not verify (HTTP 403). The claim that Dilithium has exclusive ownership, message-bound signatures and non-resignability is from memory [M] and from the FIPS 204 sentence above. I make no BUFF claim for SLH-DSA |
| SP 800-230 is an initial public draft (2026-04-13) | https://csrc.nist.gov/pubs/sp/800/230/ipd | verified |
| SP 800-208 is final (2020-10); its hardware-module condition | https://csrc.nist.gov/pubs/sp/800/208/final | status verified; the condition text not read |
| RustSec pages for `ml-kem`, `slh-dsa`, `fips204`, `aws-lc-rs` | rustsec.org/packages/... | HTTP 404; no advisory information either way |

## 7. Plan claims about code that I spot-checked

| Claim | Where | Held? |
|---|---|---|
| Wrapper today is 88 bytes, prefix + SHA-256 + SHA-256, registered ids only | `crypto/wrapper.rs:1-7,18-21,33-39` | yes |
| Exempt formats are a closed enum (JWS input, DSSE PAE) | `crypto/wrapper.rs:93-99` | yes; but bytes are unvalidated (m1) |
| Post-sign self-verification exists | `crypto.rs:873-889` | yes |
| Vendored aws-lc-rs ML-DSA has `from_seed` and no context parameter | `pqdsa/key_pair.rs:175,239` | yes |
| Keyring has Genesis, Rotate, AbortRotation, Retire, Revoke, Recover | `chio-keyring/src/event.rs:216-240` | yes |
| "Revoke ... only remove authority" and can take effect without the root | `state.rs:725-748,855-864` | **no**: cannot revoke the active key; a revoked key voids all history (B1) |
| Receipt id is content-derived from the body, not the signature | `receipt/body.rs:183-241`, `receipt/signing.rs:94-104` | yes; this is what makes m11 circular |
| FROST verifiers pin single-key roles, not the group key | `chio-federation/src/frost/trust.rs:60-104` | yes |
| Capability header carries the whole token today | `spec/HTTP-SUBSTRATE.md:481-483` | yes |
| Partial release exists on chain | `contracts/src/ChioEscrow.sol:13,230-262` | yes |

---

## 8. Close

### (a) The five changes I would insist on

1. **Fix revocation (B1).** Status at anchored time, artifacts under an earlier sealed head survive, unsealed revocations are provisional, add `Suspend` for the active key.
2. **Rebuild the seal's key structure and its claim (M1, M2, M5).** One cold root that signs delegations, operator-key enrolment and suite succession. Delegated, scoped, warm seal keys for heads and releases. A sealer rule. No seal on routine leaf-key rotation. Seals signed with OpenSSL, not an unaudited crate.
3. **Put the roster chain in the log (M3).** Epoch and completed-slot checkpoints as log leaves, inclusion and order checked in chain walking and historical verification.
4. **Delete `chio-seal` and everything that exists only for it (M4).**
5. **No content hash as a credential (M6),** and validate exempt-format bytes at run time (m1).

### (b) Questions only the owner can answer

| # | Question | Recommended answer | Reason |
|---|---|---|---|
| Q1 | Chio-to-Chio TLS: pure `MLKEM1024`, or `SECP384R1MLKEM1024` as the single group? | The P-384 hybrid, as the one stated exception to "no classical", on every transport including iroh | A hybrid is never weaker than ML-KEM alone, key establishment has no hash-based fallback, and the P-384 code is in the binary anyway for third-party peers. If purity matters more, keep the pure group and record the sentence in section 3 |
| Q2 | Must removing a compromised **active** key work without the offline root? | Yes: add the unsealed `Suspend` event (B1) | Otherwise the ruling's purpose is not met |
| Q3 | Does an escrow need several releases, each bound to a receipt hash on chain? | No: one settlement per escrow, remainder refunded, with a single LM-OTS key | Removes the Merkle verifier, the leaf bitmap and most of the state hazard from audited Solidity |
| Q4 | May seal keys for checkpoint heads be delegated and warm? | Yes | The alternative is a "cold" root that signs hourly |
| Q5 | Are single-key epoch and slot anchors acceptable as the root of consistency? | Yes for now, with their checkpoints in the witnessed, sealed log | Quorum-signing the anchors is a larger design; the log closes the long-range attack |
| Q6 | Keep `tls.classical_exceptions[]`? | Delete it until a named peer needs it | It is a switch that keeps a classical path alive, with no user today |
| Q7 | What does Chio claim about security level? | "ML-DSA-87 signatures over a 128-bit-collision hash layer", not "category 5" | It is what the design delivers (m4, n3) |
| Q8 | When are `ml-dsa`, `slh-dsa` and the on-chain verifier audited? | Before any long-lived key is generated or any escrow is funded | An audit after keys exist cannot un-leak them |

### (c) What I did not review

- WS5 and WS7 were read by keyword, not line by line. SDK platform cryptography (Node, pyca, Go, CryptoKit, Android Keystore) and KMS behaviour were not checked at source.
- Contracts other than the `ChioEscrow.sol` function list; `chio-link`; iroh and store-layer code; the swarm authority; the Lean, Kani and TLA+ artifacts.
- Side-channel behaviour of any implementation; nothing was built or run.
- RFC 9881, RFC 9964, RFC 8554 and SP 800-208 body text; the BUFF papers (HTTP 403); the IANA TLS registry rows verbatim.
- Performance and size figures in the plans, which the plans themselves mark unmeasured.
- Whether pure `MLKEM1024` negotiates on `noq`, Go `crypto/tls` or an iroh relay.
- The current behaviour of `capability_id` in `ChioHttpRequest`; M6 is a finding against the planned design, not against today's code.
