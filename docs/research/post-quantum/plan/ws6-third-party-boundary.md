# WS6: The third-party boundary (web3, attestation, hardware custody, release signing)

Plan against arc `origin/main` `2949907fc5`, aligned to WS1's suite `chio-pq-1` (ML-DSA-87, signing wrapper v2, `KeyId`, SLH-DSA-SHA2-256s root seal). Section 9 lists the conflicts with WS1. Code facts are marked VERIFIED (read at path:line on that ref) or INFERRED. External facts were opened on 2026-12-11 unless marked SNIPPET.

## 0. Position

Four findings change the shape of this workstream.

1. **Both escrow release paths rest entirely on secp256k1 today.** The "Merkle" path is not hash-rooted: the client publishes a one-leaf tree whose root is the release leaf itself (VERIFIED `crates/economy/chio-settle/src/evm/prepare.rs:313-324`), and a root is accepted because `msg.sender` is the operator EOA or its delegate (VERIFIED `contracts/src/ChioRootRegistry.sol:133-176,297`). The signature path is `ecrecover` against `settlementKey` (VERIFIED `contracts/src/ChioEscrow.sol:199-228,435-449`).
2. **No chain Chio targets can verify ML-DSA today**, and the route through a ZK proof is closed. Details in 1.2.
3. **TEE quote chains are not validated.** The inventory's report is confirmed and is worse than stated. Details in 1.1.
4. **OpenTimestamps proofs are inspected, not verified.** The code checks the start digest and that a Bitcoin attestation height is present. It never executes the operation chain or checks a block header, and the witness client always returns an "advisory-only" error (VERIFIED `crates/economy/chio-anchor/src/bitcoin.rs:160-217`, `witness/ots.rs:164-211`).

The plan therefore: authorises fund movement with a hash-based signature the EVM can check today; makes OpenTimestamps a real verifier; fixes chain validation before touching attestation semantics; moves release verification to ML-DSA with an SLH-DSA root; and removes Sigstore, Rekor and Solana code from what Chio ships.

## 1. Facts the design rests on

### 1.1 Code (arc `origin/main`)

| Fact | Evidence |
|---|---|
| SEV-SNP, TDX and Nitro "chain" checks are `chain.last() == root` byte equality. No certificate signature is checked. The leaf may be a raw SEC1 key instead of a certificate. Validity window and TCB status come from caller-supplied collateral. | VERIFIED `crates/trust/chio-attest-verify/src/sev_snp.rs:216-241,420-440`, `nitro.rs:165-195,515-535`, `tdx.rs:124-154,302-322`, `tee_signature.rs:48-66` |
| The TDX verifier checks the quote signature directly under the PCK leaf key. Real DCAP quotes are signed by a QE attestation key certified through a QE report, so this verifier only fits the fixture corpus. | VERIFIED `tdx.rs:166-181`; the DCAP statement is INFERRED from the DCAP format |
| A second Nitro verifier in the control plane does check issuer signatures. | VERIFIED `crates/platform/chio-control-plane/src/attestation/verification.rs:557-584,796-851` |
| Azure MAA and Google CVM JWTs accept RS256/PS256 from a fetched JWKS. | VERIFIED same file `:114-153,305-319,429-450` |
| `bundle_rekor_inclusion_verified` is hard-coded `false`. The guard registry's strict path requires it to be `true`. | VERIFIED `chio-attest-verify/src/sigstore/bundle_verify.rs:64-66`, `crates/guards/chio-guard-registry/src/verify.rs:273-279`. INFERRED: the strict Sigstore guard path cannot admit anything |
| The anchor Rekor witness verifies a P-256 signed entry timestamp against a pinned key. Its Merkle check compares against the root the proof itself asserts, and is skipped when absent. | VERIFIED `crates/economy/chio-anchor/src/witness/rekor.rs:428-466,599-670` |
| The kernel gate takes a classical keypair and refuses to derive the PQ key until a quote over the classical key verifies. | VERIFIED `crates/kernel/chio-kernel/src/boot.rs:183-215` |
| `report_data` is `SHA-256(hex(kernel_pk) ‖ receipt_root)` zero-padded to 64 bytes. | VERIFIED `chio-attest-verify/src/quote.rs:151-172` |
| The passkey capability is signed through `&dyn SigningBackend::sign_wrapped` under `chio.passkey-capability.v1`. | VERIFIED `crates/trust/chio-custody-hw/src/mint.rs:28,38-61` |
| The pinned Play Integrity key is a synthetic fixture whose private key is committed. | VERIFIED `chio-custody-hw/src/attestation/google_root.rs:9-17,25-45` |
| `webauthn-rs` is pinned `=0.5.2` (OpenSSL-backed). | VERIFIED `Cargo.toml:450-451`, `chio-custody-hw/Cargo.toml:20-28` |
| The settlement bundle signature already goes through `verify_wrapped`; `ed25519-rfc8785-v1` survives only in the spec. The code requires the signature; the spec calls it optional. | VERIFIED `crates/economy/chio-web3/src/settlement_proof.rs:181-243`, `spec/PROTOCOL.md:5028` |
| Operator key hash is `keccak256(raw Ed25519 key)`, and other algorithms are rejected. | VERIFIED `chio-anchor/src/evm/hashing.rs:7-24`, `chio-web3/src/anchors.rs:136-151` |
| The Solana lane hands the receipt's Ed25519 signature to the native Ed25519 program. | VERIFIED `chio-settle/src/solana.rs:13,225-227` |
| Releases are signed keyless with cosign v2.4.1 in six workflows and in the satellite action. | VERIFIED `.github/workflows/release-binaries.yml:544-608`, `release-npm.yml:740-782`, `release-pypi.yml:399-442`, `sidecar-image.yml:311-329`, `sbom.yml:118-208`, `slsa.yml:77,99`; `chio-ci-actions` `1b272c8` `publish-chio/action.yml:302-325` |

### 1.2 External

- **Ethereum.** No PQ signature precompile is live. EIP-8051 (ML-DSA) is Draft. EIP-8355 (ML-DSA-44/65/87) was declined for Hegotá. Hegotá carries EIP-8141 frame transactions with a native Keccak hash-based verifier (leanSPHINCS), and the Ethereum Foundation favours Q1 2027, with final scope to be decided on 2026-12-17. EIP-8151 would restrict `ecrecover` and raise its gas cost. (eips.ethereum.org/EIPS/eip-8081, eip-8141, eip-8051, eip-8355, eip-8151; blog.ethereum.org/2026/12/08/pqai-2)
- **Base / OP Stack.** Only P256VERIFY exists. Base's roadmap (2026-12-04) targets native verification of "NIST-standardized" PQ signatures and an `ecrecover` deprecation timeline in Q1 2027. No scheme, address or testnet date is published. (base.org/blog/post-quantum-roadmap, docs.base.org precompiles)
- **Solidity ML-DSA.** ZKNOX ETHDILITHIUM measures 8.1M gas for NIST ML-DSA-44 on main and about 0.93M on an experimental branch. ML-DSA-65/87 exist only on experimental branches. It is unaudited and says not to use it in production. (github.com/ZKNoxHQ/ETHDILITHIUM)
- **ZK wrapping.** The Ethereum Foundation said on 2026-12-06 that BN254 "should now be treated as insecure, including against classical attackers". On-chain SNARK verifiers that wrap to BN254 are therefore not an option. (blog.ethereum.org/2026/12/06/bn254-security-warning)
- **EIP-7702.** Final, but the secp256k1 key can always re-delegate, so it does not remove the classical key. (eip-7702)
- **USDC.** v2.2 `permit` has a `bytes signature` overload that uses ERC-1271 when the signer has code. (circlefin/stablecoin-evm `SignatureChecker.sol`)
- **OpenTimestamps.** The op set is append, prepend, reverse, hexlify, SHA-1, RIPEMD-160, SHA-256, Keccak-256. There are no signature ops. Calendars and the server repo are live. (opentimestamps/python-opentimestamps `core/op.py`)
- **Transparency witnesses.** C2SP `tlog-cosignature` defines ML-DSA-44 cosignatures (signed-note type `0x06`), but no production witness runs them and the witness network is experimental. Sigsum is Ed25519-only. (C2SP `signed-note.md`, `tlog-cosignature.md`; witness-network.org)
- **Sigstore.** No cosign release supports ML-DSA (latest v3.1.6); a draft PR adds ML-DSA-44 only. The public PQ instance is targeted for mid-2027 and will not include a PQ Fulcio. `sigstore-rs` 0.15.1 has no PQ. (blog.sigstore.dev/pqc-sigstore, sigstore/cosign#5270)
- **Tools that verify PQ today.** OpenSSL 3.5 LTS (ML-DSA-44/65/87 and SLH-DSA through `pkeyutl -verify`). minisign 2.0.1 (2026-12-08) defaults to SLH-DSA with an unstated parameter set. OpenSSH 10.6 has only the `mldsa44-ed25519` hybrid.
- **Key custody.** AWS KMS has `ML_DSA_44/65/87`. Google Cloud KMS has ML-DSA and `SLH_DSA_SHA2_128S` at software protection level. Azure has none. No shipping consumer token holds ML-DSA. Apple CryptoKit has `SecureEnclave.MLDSA65/87` from OS 26.
- **TEE vendors.** None signs evidence with a PQ algorithm. AMD's ABI 1.58 lists only ECDSA P-384, and its live ASK/ARK are RSA-4096. Intel states intent only. Nitro is ES384 with a root valid to 2049. Azure MAA and Google Confidential Space are RS256. TPM 2.0 v185 specifies ML-DSA attestation keys, but no shipping TPM was found.
- **WebAuthn.** RFC 9964 assigns ML-DSA-44/65/87 the COSE ids -48/-49/-50. WebAuthn L3 and CTAP 2.3 have no PQ content, and FIDO MDS lists no certified ML-DSA authenticator. One provider (1Password desktop) creates ML-DSA passkeys. Safari answers an ML-DSA-only request with ES256 (secondary source). `webauthn-rs` 0.6.3 dropped OpenSSL and has no ML-DSA.
- **Mobile.** Android 17 Keystore supports ML-DSA-65/87 on supported devices. App Attest (P-256 leaf, P-384 root to 2045) and Play Integrity (ES256, A256KW) have no PQ roadmap.

Not confirmed: whether secp256k1 is covered by the 2026-12-05 disclosure; Hegotá's date and final scope; Base's scheme; the Solana Foundation post (HTTP 429, SNIPPET); the minisign parameter set; any PQ plan at npm, PyPI or GitHub.

## 2. Target design

### 2.1 EVM contracts

**Rule.** Chio's contracts contain no `ecrecover`, no ERC-1271 call and no `msg.sender` check that decides where escrowed funds go. After creation, an escrow's funds move in exactly two ways: to its fixed beneficiary on a valid hash-based signature under a key fixed in its terms, or to its depositor after the deadline. No admin, registry entry or account can change either.

**Release authoriser: LMS (RFC 8554, NIST SP 800-208), one small key per escrow.** This diverges from the provisional suite, deliberately: ML-DSA cannot be verified on today's chains at acceptable cost or assurance, while LMS needs only SHA-256, has NIST approval and published test vectors, and verifies in a short loop.

- Parameters: `LMS_SHA256_M32_H5` with `LMOTS_SHA256_N32_W4`. Public key 56 bytes (`I` 16 bytes, root `T[1]` 32 bytes, two typecodes). Signature 2,348 bytes. 32 one-time signatures per escrow, which bounds partial releases at 32.
- Cost (estimate, to be measured in CI): about 500 SHA-256 precompile calls on average and 1,005 at worst, so roughly 150k to 350k gas plus 2.4 KB of calldata.
- Statefulness is the known hazard of LMS, and the control for it is off chain: the custody store persists `(escrowId, q, messageDigest)` before a signature leaves the signer, and returns the stored signature for a repeated digest (persist-before-sign, WS2).
- The contract's 32-bit `usedLeaves` bitmap rejects a reused leaf index `q`, but it does not prevent the key leak. If the signer ever signs two different messages at one leaf, an observer of both signatures can forge a third message for that leaf and land it first. The bitmap only bounds the result: one message per leaf, at most the escrow's remaining balance, paid to its fixed beneficiary.
- Hash dependence: release authorisation rests on SHA-256 (LMS and LM-OTS) and on Keccak-256 (the message digest and `escrowId`). A collision or second preimage in either breaks it.
- Rejected alternatives. SLH-DSA-SHA2-128s on chain: about 2,000 hashes and a 7,856-byte signature, near 1M gas, with no audited verifier; its statelessness buys nothing once the contract enforces one-time use. Solidity ML-DSA: cost and audit status in 1.2. ZK proof: BN254. Smart accounts with a PQ module: they protect an account's own transactions, not Chio's release rule, and no audited module exists. The existing Merkle path: it is hash-based only below a root that a secp256k1 account publishes.

```solidity
struct EscrowTerms {
    bytes32 capabilityId; address depositor; address beneficiary; address token;
    uint256 maxAmount; uint256 deadline;
    bytes32 operatorKeyId;           // WS1 KeyId of the operator ML-DSA-87 key
    bytes16 releaseKeyId;            // LMS I
    bytes32 releaseKeyRoot;          // LMS T[1]
}
function createEscrow(EscrowTerms calldata terms) external returns (bytes32 escrowId);
function release(bytes32 escrowId, bytes32 receiptHash, uint256 amount, bytes calldata lmsSignature) external;
function refund(bytes32 escrowId) external;   // after deadline, pays depositor
```

- LMS message: `keccak256(abi.encode(keccak256("ChioEscrowRelease(uint256 chainId,address escrow,bytes32 escrowId,bytes32 receiptHash,uint256 amount)"), block.chainid, address(this), escrowId, receiptHash, amount))`. `escrowId` already commits to every term, including the release key.
- `release` is permissionless and always pays `terms.beneficiary`. The caller check (VERIFIED `ChioEscrow.sol:357-359`) is removed because it authenticates with secp256k1 and adds nothing once the operator's signature fixes the amount.
- `createEscrowWithPermit` is deleted. `paused` gates `createEscrow` only (there is no directory and no operator gate). Today pause blocks release but not refund (VERIFIED `:174,207,268`), so a forged admin key could hold releases until the deadline and return the funds to the depositor.
- `ChioBondVault` gets the same treatment: `BondTerms` carries a release key, and `releaseBond` / `impairBond` verify an LMS signature over `(chainId, vault, vaultId, action, evidenceHash, slashAmount, distributionHash)` in place of `msg.sender == operator` plus a published root (VERIFIED `ChioBondVault.sol:177-183,225-232`).

**Off-chain binding.** The operator derives each key from one HKDF call: `okm = HKDF-SHA-512(release_master_secret, salt = "chio.web3.escrow-release.v1", info = chainId ‖ contract ‖ capabilityId ‖ depositor ‖ nonce)`, 48 bytes, with `seed = okm[0..32]` and the LMS identifier `I = okm[32..48]`. `I` is therefore unique per escrow and never reused across keys (WS1 request). Leaves follow RFC 8554 Appendix A generation. It issues `chio.web3.escrow-release-key.v1`: the full terms plus the LMS public key, signed with the operator's ML-DSA-87 key over signing wrapper v2. The depositor's client resolves the operator `KeyId` through the key directory and verifies that signature before it funds the escrow. The chain cannot check the binding, and it does not need to: the party who chooses the terms is the party whose funds are at risk.

**Operator key id.** `edKeyHash` becomes `operatorKeyId`, and it is WS1's `KeyId` adopted as is: `SHA-256("chio.key-id.v1\0" ‖ kind byte ‖ key bytes)` over the operator's 2,592-byte ML-DSA-87 key, stored as `bytes32`. No web3-specific derivation exists, so the value on chain is the same value that appears in receipts, checkpoints and the key directory. 256 bits is enough here: an attack needs a second preimage against a fixed key (2^128 under Grover), and a collision only lets an operator equivocate between two keys it already owns. The chain never recomputes the id. The on-chain type string, storage field, events, ABI and Rust names all change to `operatorKeyId`.

**Identity registry is deleted and not replaced** (steward ruling 2026-12-12, by evidence; card c7 section 4). Every off-chain reader of the registry on main mirrors the on-chain operator gate, which is removed; no reader looks up a binding by key id. An operator's key is pinned by `KeyId` in configuration or taken from the escrow terms. An earlier version of this section proposed a `ChioOperatorDirectory`; that is withdrawn.

**Root publication becomes `ChioAnchorRegistry`, permissionless.** `anchor(operatorKeyId, checkpointSeq, merkleRoot, treeSize)` records `block.timestamp` under the hash of its arguments, first write wins. Publisher authentication, delegates and on-chain sequencing are deleted. No contract consumes roots any more, so a root needs no authority: its only meaning is "this value was on chain by time T", and a verifier accepts it only after it has verified the ML-DSA checkpoint signature off chain. A forged publisher signature therefore contains itself. It can add entries, at its own cost, and cannot remove or pre-empt anyone's. Two roots for one sequence number are visible rather than prevented, and the signed checkpoints are the evidence of equivocation. Cross-anchoring to Bitcoin (2.2) is the timestamp that does not rest on chain signatures.

**What stays classical on EVM** is in the boundary register, rows 1 to 4.

### 2.2 Solana, Bitcoin, Rekor

- **Solana: delete** the settlement lane and the anchor lane. An ML-DSA receipt has nothing to give the Ed25519 program, and Solana has no PQ verification on mainnet.
- **OpenTimestamps becomes the PQ-safe timestamp anchor**, and becomes real:
  - Execute the operation chain from `SHA-256(super_root)`. Allow only `append`, `prepend` and `SHA-256`; reject SHA-1, RIPEMD-160, Keccak, reverse and hexlify.
  - Compare the result with the Merkle root of the attested block header.
  - Authenticate the header by a header chain with proof-of-work from a compiled-in checkpoint, or from an operator-configured header source. Require a configurable depth (default 6).
  - The claim is "existed before block time T, given SHA-256 and Bitcoin proof-of-work". No signature is involved. Calendars are transport and affect availability only.
  - Anchored inputs: receipt-log super-roots, key-log roots (WS2) and release manifests (2.5).
- **Rekor witness: delete.** No transparency log offers a production PQ cosignature today. `require_public_witness` is satisfied by a verified Bitcoin attestation. When a witness network runs C2SP ML-DSA cosignatures, add it as additive evidence; ML-DSA-44 from third-party witnesses never substitutes for the operator's own signature.

### 2.3 Settlement bundle

Schema `chio.web3-settlement-proof-bundle.v2`; no v1 reader.

- `bundle_signature` is required: `{ signer: KeyId, signature: "sig1.…" }` over signing wrapper v2 with schema id `chio.web3-settlement-proof-bundle.v2`. The signer's key is resolved through the verifier's key set, not carried in the signed body. The spec identifier `ed25519-rfc8785-v1` is deleted and not replaced: there is one suite, `chio-pq-1`, and no artifact carries an algorithm member.
- `Web3SettlementPath` collapses to one variant. Dual-sign evidence (`settlement_key`, `operator_epoch`) is replaced by `release_authorization { lms_public_key, leaf_index, message_digest, release_key_offer_digest }` and `operator_key_id`.
- The verifier checks the ML-DSA-signed release-key offer, recomputes the LMS message, and matches the on-chain release event.
- `bitcoin_anchor`, when present, is verified per 2.2 and is the only anchor that yields the public-witness claim.

### 2.4 TEE attestation

**Claim.** An attestation is freshness-bounded evidence that, at verification time, a quote validating under a named vendor root bound a given Chio ML-DSA key and receipt root. It is never an authority and is never re-verified later as a basis for trust. The durable artifact is a Chio signature.

- **Fix validation first.**
  - SEV-SNP: full VCEK/VLEK → ASK → ARK path validation (`sev` crate's chain verification, or `rustls-webpki` with RSA-PSS and P-384), TCB taken from the report.
  - TDX: `dcap-qvl` 0.7.x (QE report, PCK chain, TCB info, CRLs).
  - Nitro: one verifier in `chio-attest-verify`, with path validation from the control-plane implementation.
  - Delete the raw-SEC1 leaf path, the caller-supplied validity window and caller-supplied TCB status. Fixtures become real certificate chains built with `rcgen`.
- **Binding.** `report_data = SHA-512("chio.attest.report-data.v1\0" ‖ KeyId ‖ receipt_root ‖ verifier_nonce)`, all 64 bytes. `KeyId` is the 32-byte id of the kernel's ML-DSA-87 key.
- **Verification receipt.** `chio.attestation-verification.v1 { tee_kind, quote_sha256, vendor_root_sha256, vendor_algorithms, classical: true, tcb_status, bound_key, receipt_root, nonce, verified_at, max_age_seconds }`, signed by the verifier's ML-DSA-87 key over wrapper v2 (`bound_key` is a `KeyId`), appended to the receipt log, and so covered by the Bitcoin anchor. Consumers accept only this receipt and only inside `max_age_seconds` (default 24 h). A raw quote presented without a receipt, or after its window, is reported as `evidence_expired`.
- **Self-quote gate: delete.** A classical quote must not gate loading a post-quantum key. The kernel loads its ML-DSA key from custody (WS2). A TEE deployment attaches a verification receipt to its key-log entry, and admission policy may require one that is fresh.
- **Azure MAA and Google CVM** feed the same receipt type with `vendor_algorithms: ["RS256"]`. Add an RSA modulus floor of 2048 bits.
- **Policy.** Remove `pq`, `fips204` and the crypto-floor fixtures from `chio-attest-verify`.

### 2.5 Release signing

The verification a user is told to perform is post-quantum and needs only OpenSSL 3.5 or later and `sha256sum`.

- **Two signatures of two schemes, both required** (WS1's sealed-artifact rule for release manifests).
  - `builder`: an ML-DSA-87 key, non-exportable, in a cloud KMS that only the tagged release workflow may use. It signs wrapper v2 over the manifest under schema id `chio.release-manifest.v1`.
  - `release seal`: a WS1 `RootSeal` (`chio.root-seal.v1`, SLH-DSA-SHA2-256s, 29,792 bytes) over that signed manifest, made by a maintainer on a machine that CI cannot reach. The seal is the human approval step.
  - CI reaches the KMS through GitHub OIDC, which is RS256. The seal is what keeps that classical step from being enough to ship a release, and it also means a break of ML-DSA alone cannot forge a release.
- **Keys and enrolment.** Both keys are entries in WS2's key directory, whose roots are themselves sealed. The release-seal key is a dedicated SLH-DSA key, not the key-directory root key, so the directory root stays cold and is used only for enrolment and rotation. Its enrolment is scoped to the subject schema `chio.release-manifest.v1` and is revocable through the directory (ruling, section 9). The CLI, the installers and the docs pin the directory root `KeyId`.
- **Manifest.** `chio-<version>.release.json` MUST be shipped as RFC 8785 canonical JSON, and the shipped file bytes are the signed body: nobody re-canonicalises before hashing. It lists every artifact with `sha256`, `sha512` and size: archives, npm tarballs, wheels and sdists, `.crate` files, OCI manifest digests, SBOMs and the Homebrew archive digests. Shipped beside it: the builder signature, the seal, the two public keys as PEM, the directory proof that enrols them, and an `.ots` proof once confirmed.
- **Verify with stock tools.** `verify-release.sh` is about 30 lines of POSIX shell over OpenSSL 3.5 and `sha256sum`:
  1. Recompute each key's `KeyId` and check the enrolment under the pinned root.
  2. Build the 152-byte wrapper: the 24-byte prefix, `SHA-512(schema_id)`, `SHA-512(manifest bytes)`.
  3. `openssl pkeyutl -verify` the builder signature over the wrapper (pure ML-DSA-87, empty context).
  4. Check that the seal body names the SHA-512 of that wrapper and the builder's `KeyId`, build the seal's wrapper, and verify the SLH-DSA signature.
  5. `sha256sum -c` the artifact.

  `chio release verify` does the same and enforces directory-root monotonicity.
- **Rotation.** Builder and seal keys live at most 13 months and rotate through sealed directory roots. Revocation takes effect on its ML-DSA signature alone (WS1 rule). A manifest whose Bitcoin timestamp predates a key's revocation stays valid.
- **Channels.**

| Channel | PQ verification | What stays classical |
|---|---|---|
| GitHub binaries | manifest + both signatures | transport |
| npm, PyPI | tarball/wheel digest in manifest; `sha512` matches lockfile integrity | registry signatures and provenance |
| crates | `.crate` digest matches `Cargo.lock` checksum | crates.io has no signatures |
| Containers | deploy by digest listed in manifest; signature stored as an OCI referrer | registry transport |
| Homebrew | formula digests generated from the manifest; `chio release verify --self` after install | tap delivery |
| Guard modules | publisher ML-DSA-87 signature over the module manifest (wrapper v2) | none |

- **Sigstore.** Removed from everything Chio ships and from every documented verification step: the cosign sidecars, container cosign signatures, `chio-attest-verify`'s Sigstore module and its four vendored forks. Registry-native provenance (npm `--provenance`, PyPI attestations, the SLSA generator) stays as a classical, non-load-bearing public record, labelled as such. Rejected: keeping cosign beside the PQ signature, because a second documented recipe is the one users will run. Rejected as primary: minisign 2.0.1 (three days old, parameter set unstated) and OpenSSH signatures (hybrid with Ed25519 only).

### 2.6 WebAuthn, App Attest, Play Integrity

- A passkey assertion is a live user-presence signal. It is verified once, against a server-issued single-use challenge no older than 120 s, at mint time. The capability it yields is signed by the issuer's ML-DSA key (confirmed, 1.1), lives at most 10 minutes by default (hard cap 1 h), and records `presence { method: "webauthn", cose_alg, classical, verified_at }` so policy can refuse classical presence for chosen scopes.
- Refused: RS256 credentials; any later re-verification of a stored assertion as authority; any use of a passkey public key as a Chio identity.
- `webauthn-rs` moves to 0.6.x, which removes OpenSSL from the workspace graph. `pubKeyCredParams` advertises ES256 only until the relying-party library can verify COSE -48/-49/-50. Hand-writing an ML-DSA assertion verifier for one provider is rejected for now.
- App Attest and Play Integrity are device-integrity evidence at enrolment, under the same rule as TEE quotes: verify once, issue an ML-DSA-signed verification receipt, never re-trust the raw artifact.
  - Delete the pinned fixture key from non-test code. Play Integrity verification keys come from operator configuration, and the verifier fails closed without them.
  - Mobile device keys move to ML-DSA where the platform has it (WS5). The App Attest `clientDataHash` and the Play Integrity nonce bind `SHA-256(device ML-DSA key ‖ challenge)`.
- The TS passkey package only builds requests and names no algorithm (VERIFIED `sdks/typescript/packages/passkey/src/request.ts`); no change beyond types.

## 3. Boundary register

This is the complete answer to "are we fully post-quantum?" for this workstream. WS3 and WS4 add rows for iroh, WebPKI and external IdPs.

| # | Classical dependency | Controlled by | Chio claim that touches it | Containment | Residual risk | Removable when |
|---|---|---|---|---|---|---|
| 1 | secp256k1 transaction signatures on EVM accounts (depositor, relayer, contract admin) | Ethereum, Base | Escrow funding; the escrow and bond pause switch and token allowlist; price feed registration | No Chio contract authenticates fund movement by account, and none holds an operator table. The admin of the escrow and of the bond vault can pause creation and edit the token allowlist; it cannot block, redirect or delay a release, a settlement, a claim, a refund or a withdrawal | A forged depositor key spends that depositor's own tokens. A forged admin key stops new escrows and bonds from being created and can allow or disallow a token for new ones; funds already held are unaffected | The chain ships PQ accounts (EIP-8141 or Base's equivalent) and the accounts migrate |
| 2 | Chain consensus and sequencing (BLS12-381 validators, secp256k1 batcher and proposer keys) | Ethereum, Base | "Release happened"; "root was on chain at time T"; inclusion before the deadline | Evidence value comes from ML-DSA signatures and the Bitcoin anchor. Funds return to the depositor at the deadline | Censorship until the deadline; a forged chain view. If consensus is forged, all state on that chain is untrustworthy | L1 and L2 consensus are PQ |
| 3 | ERC-20 token contract (holder keys, issuer admin keys, `permit`) | Token issuer | Value held in escrow | `permit` entry point deleted. Token allowlist | Issuer or holder key forgery moves or freezes the token itself | Issuer migrates (Circle has announced intent) |
| 4 | Price-feed signatures consumed by `chio-link` (INFERRED: Chainlink and Pyth networks; not read in depth) | Oracle networks | Oracle conversion evidence | Evidence is re-signed by a Chio ML-DSA oracle key and bounded by freshness and circuit breakers | A forged feed inside the freshness window misprices a conversion | Oracle networks migrate |
| 5 | TEE quote chains: AMD (P-384, RSA-4096), Intel (P-256), AWS Nitro (P-384), Azure MAA (RS256), Google (RS256) | Hardware and cloud vendors | "This kernel key ran in this measured environment" | Freshness-bounded evidence turned into an ML-DSA verification receipt. Never gates key loading | A vendor-key forger can fake an attested environment inside the freshness window | Vendor ships PQ evidence signing. None has announced a date |
| 6 | WebAuthn authenticators (ES256) | Authenticator and platform vendors | "A user was present" | Single-use challenge, 120 s window, ML-DSA-signed capability of at most 1 h, presence recorded as classical | A forger of the credential key can mint short-lived capabilities for that user's scopes | RP library and platform authenticators support COSE -48/-49/-50 |
| 7 | Apple App Attest (P-256, P-384 root), Google Play Integrity (ES256, A256KW) | Apple, Google | "Enrolled from a genuine app on a genuine device" | Enrolment-time evidence turned into an ML-DSA receipt. Device identity is an ML-DSA key | A forged attestation enrols a fake device | Apple and Google publish PQ attestation |
| 8 | GitHub Actions OIDC (RS256) to the KMS that holds the builder key; trusted publishing to npm and PyPI | GitHub, registries | "This release was built by the release workflow" | A maintainer's SLH-DSA release seal is also required. Both keys are enrolled under sealed key-directory roots. Manifests timestamped on Bitcoin | A forged OIDC token can publish an unsigned-by-Chio package to a registry, or obtain a builder signature that is useless alone | GitHub and registries offer PQ workload identity |
| 9 | Registry signatures and provenance (npm ECDSA P-256, PyPI and GitHub attestations through Sigstore) and delivery by Homebrew tap, crates.io, GHCR | Registries, Sigstore | None. Chio's claim is the manifest | Docs direct users to the manifest. Digests match lockfiles | A user who skips verification trusts the registry and its transport | Registries adopt PQ signatures. Sigstore targets mid-2027 |
| 10 | Bitcoin, as used by OpenTimestamps | Bitcoin network | "Existed before block time T" | Verification uses only SHA-256 and proof-of-work. No signature is checked | Rests on honest majority hash power, not on a signature scheme | Not a classical-signature dependency; listed for completeness |
| 21 | TLS to the Kubernetes admission webhook: the handshake kube-apiserver chooses and the classical certificate chain the cluster's webhook configuration trusts (`sdks/k8s/webhooks/server.go:190-198`). Numbered 21 to follow the master plan's table | The cluster operator and the Kubernetes distribution | "This admission request came from the API server", and the confidentiality of the capability token in the request | The admission decision does not rest on the link: the webhook verifies the ML-DSA-87 capability itself against pinned kernel keys (`w7-k8s-webhook-mldsa-verifier`) and fails closed. Card a8v makes the listener TLS 1.3 only, which lets a current API server negotiate a hybrid ML-KEM group, and removes the plain-HTTP start | A forger of the webhook's serving certificate can impersonate the webhook to the API server and admit or deny pods in namespaces that enforce it; an API server on an old or FIPS-restricted build negotiates a classical key exchange, so a recorded capability token is exposed later (it is short-lived and bound to the admission context) | Kubernetes distributions issue post-quantum serving certificates and negotiate ML-KEM by default |

One non-suite post-quantum primitive is introduced: LMS (SHA-256) for on-chain release authorisation. It also depends on Keccak-256.

Recorded residual, not a classical dependency: `receiptHash`, `escrowId`, Merkle roots, on-chain anchors and OpenTimestamps digests are 256-bit hashes, so they bind what they reference at 128-bit collision strength (NIST category 2), below the category-5 binding of an ML-DSA-87 signature to its own body.

## 4. What gets deleted

- **Contracts.**
  - `ChioIdentityRegistry.sol` and `ChioRootRegistry.sol` as written, including delegates, entity records and EIP-712.
  - Every `ecrecover`, `SECP256K1_HALF_ORDER` and ERC-1271 use.
  - `releaseWithSignature`, the `*WithProof*` family, `createEscrowWithPermit`.
  - `lib/ChioMerkle.sol`, `IERC20Permit.sol`, `mocks/Mock1271Admin.sol`.
  - The `edKeyHash` and `settlementKey` fields, and the committed ABI artifacts in both `contracts/artifacts` and `chio-web3-bindings/artifacts`.
- **chio-settle.** `evm/sign.rs:154-231` (digest and secp256k1 signing), the `secp256k1` dependency (`Cargo.toml:30,54`), the `DualSign*` types (`evm/types.rs:151-275`), `Web3SettlementPath::DualSignature`, `singleton_typed_proof`, and `solana.rs`.
- **chio-anchor.** `witness/rekor.rs` and `witness/rekor/`, `solana.rs`, the `p256` dependency, delegate handling in `evm/`, and the Ed25519 guard in `evm/hashing.rs`.
- **chio-attest-verify.** `sigstore/`, `sigstore-root/`, `src/bin/tuf-rebake.rs`; the `pq` feature and `fips204` dependency; tests `v318_migration.rs`, `migration.rs`, `sigstore_negative.rs`; the three `chain_terminates_at_root` functions; raw-key acceptance in `tee_signature.rs`; dependencies `sigstore`, `tough`, `sigstore_protobuf_specs`.
- **Vendored.** `third_party/sigstore-{crypto,merkle,trust-root,verify}-chio` and their `[patch]` and workspace entries (`Cargo.toml:248-262`).
- **Kernel (with WS2).** `load_kernel_signing_backend_after_self_quote`, `KernelSelfQuoteVerifier`, `KernelBootError::SelfQuoteRejected`.
- **Guard registry.** `GuardSigstoreVerifier`, `verify_dual_mode`, `GuardVerificationKind`, the Rekor fields, the OCI Sigstore referrer path; tests `cosign_under_crypto_floor.rs`, `cosign_verify_paths.rs`, `oci_referrer_sigstore.rs`.
- **Custody.** The fixture key and private key in `google_root.rs` outside `cfg(test)`, the `pq` feature, RS256 acceptance, and the `webauthn-rs` exceptions in `deny.toml:153-175`.
- **CI.** The cosign steps listed in 1.1, `release-identity-check.yml`, `tuf-rebake.yml`, the `.sig`/`.pem` sidecar handling, and the cosign steps in `chio-ci-actions/publish-chio/action.yml:302-325`.
- **Spec.** `spec/PROTOCOL.md:5028` and the dual-signature and Merkle-release sections.

## 5. Change list (ordered)

| # | Item | Touches | Size | Depends on |
|---|---|---|---|---|
| 1 | Real chain validation for SEV-SNP, TDX, Nitro; one Nitro verifier; fixtures as real chains | `chio-attest-verify/src/{sev_snp,tdx,nitro,tee_signature}.rs`, `chio-control-plane/src/attestation/verification.rs:557-851` | L | none; do first |
| 2 | OpenTimestamps verifier: op execution, header chain, depth | `chio-anchor/src/bitcoin.rs:98-217`, `witness/ots.rs:164-211` | M | none |
| 3 | LMS: Rust sign/verify (`no_std`) and `ChioLms.sol` | new `crates/economy/chio-lms`, new `contracts/src/lib/ChioLms.sol` | M | WS1 acceptance of the exception (section 9) |
| 4 | Contracts: `ChioEscrow`, `ChioBondVault`, `ChioAnchorRegistry`; scripts, deployments, ABI artifacts | `contracts/src/*`, `contracts/scripts/*`, `contracts/deployments/*`, `chio-web3-bindings` | L | 3 |
| 5 | Off-chain EVM: key commitment, release-key offer, LMS signer with persisted leaf state, single release path | `chio-web3/src/{anchors.rs:136-151,identity.rs,settlement.rs:208,445}`, `chio-anchor/src/evm/*`, `chio-settle/src/evm/*` | L | 3, 4; WS1 `KeyId`; WS2 custody of the master secret |
| 6 | Delete Solana and Rekor lanes; public-witness claim from Bitcoin only | `chio-settle/src/solana.rs`, `chio-anchor/src/{solana.rs,witness.rs,witness/rekor*}` | S | 2 |
| 7 | Settlement bundle v2 and spec text | `chio-web3/src/settlement_proof*.rs`, `spec/PROTOCOL.md` | M | 5; WS1 wrapper v2 and `KeyId`; WS5 schemas |
| 8 | Attestation verification receipt, SHA-512 `report_data`, freshness policy; delete the self-quote gate | `chio-attest-verify/src/{quote.rs:151-172,policy.rs}`, `chio-kernel/src/{boot.rs,kernel/signing_authority.rs:83-118}`, `chio-attest-buyer*` | M | 1; WS2 |
| 9 | Release tooling: manifest format, `chio release sign/seal/verify`, `verify-release.sh`, key enrolment runbook | `chio-cli`, new `scripts/verify-release.sh`, new `docs/install/RELEASE-VERIFICATION.md` | L | WS1 `RootSeal` and wrapper v2; WS2 key directory; owner decisions in section 7 |
| 10 | Workflows and satellite action move to the manifest; cosign steps removed; Homebrew formula generated from the manifest | `.github/workflows/{release-*,sidecar-image,sbom,slsa}.yml`, `packaging/homebrew/chio.rb.tmpl`, `chio-ci-actions` | M | 9 |
| 11 | Guard registry: ML-DSA publisher signature only. Required test: a correctly signed module is admitted end to end (`correctly_signed_module_is_admitted`), plus the refusals listed in `cards/cutover-wave-items.md` | `chio-guard-registry/src/verify.rs`, `chio-wasm-guards/src/manifest.rs:282-337` | M | WS1 |
| 12 | Remove the Sigstore stack | `chio-attest-verify`, `third_party/sigstore-*`, root `Cargo.toml` | M | 10, 11 |
| 13 | Custody: `webauthn-rs` 0.6.x, algorithm policy, presence record, TTL caps, Play Integrity keys from config, device-key binding | `chio-custody-hw/src/{verifier.rs,issuer.rs,capability.rs,attestation/*}`, `Cargo.toml:450-451`, `deny.toml` | M | WS5 device keys |
| 14 | Boundary register in docs; CI gates from section 6 | `docs/security/`, `deny.toml`, CI | S | all |

Items 1, 2, 3 and 9 are independent and can start at once.

## 6. Verification

- **LMS.** RFC 8554 Appendix F vectors in both Rust and Solidity. A differential test: Rust signs random messages at every leaf and the contract verifies. Negative tests: wrong `q`, truncated path, altered typecode, reused leaf. Property test that the signer never emits two signatures for one `(escrow, q)` with different digests across a simulated crash. A gas snapshot test with a ceiling. A fuzz target on signature parsing.
- **Contracts.**
  - Invariants: funds leave only to the beneficiary with a valid signature or to the depositor after the deadline; released ≤ deposited; no admin call changes an existing escrow.
  - Fork tests on Base Sepolia for create, partial release, final release and refund.
  - A test that a paused contract still releases.
  - Gate: `ecrecover`, `isValidSignature`, `permit` and `msg.sender ==` do not appear in `contracts/src` outside `createEscrow`, `lockBond` and the admin modifier.
- **OpenTimestamps.** Real mainnet proofs as fixtures. Negative tests: a proof with a RIPEMD-160 op, a wrong header, insufficient depth, a header that fails proof-of-work. Extend the existing Kani harnesses in `chio-anchor/src/kani_public_harnesses.rs` to the op executor.
- **Attestation.** Vendor sample quotes with real chains, plus `rcgen` chains for negative tests: wrong issuer, expired intermediate, a leaf equal to the root, a raw-key leaf, revoked TCB. A test that a quote alone never satisfies policy, and that a receipt older than `max_age_seconds` is rejected. Keep `tests/adversarial_suite.rs` and `cross_backend_conformance.rs`, re-based on real chains.
- **Release.** A drill in CI on every release candidate: verify with stock OpenSSL 3.5 in a clean container, with no Chio binary. A test that re-canonicalising each shipped manifest is a no-op. Negative drills: a seal by the release-seal key over a non-manifest schema, a release seal by a key not enrolled for releases, builder signature without a seal, a seal over a different manifest, an expired or unenrolled key, a directory-root rollback, an altered artifact. A yearly key-rotation rehearsal.
- **Custody.** Replay, stale challenge, RS256 credential, TTL above the cap, missing Play Integrity keys. The existing replay, audience and revocation tests stay.
- **Gates.** `deny.toml` bans `secp256k1`, `sigstore`, `tough`, `openssl`, `openssl-sys` and `webauthn-rs` below 0.6. `p256`, `p384` and `rsa` are allowed only in `chio-attest-verify` and `chio-custody-hw`, through the `wrappers` allowlist in WS1's `deny.toml` bans. No boundary crate needs a classical type re-exported from `chio-core-types`. A workflow check fails on `cosign` in `.github/workflows`. A spec-drift check fails on `ed25519` in the web3 sections.

## 7. Risks and open questions

Decisions made here:

- LMS on chain, not ML-DSA, with one small key per escrow.
- Permissionless release and permissionless anchoring.
- Sigstore removed from runtime and from documented verification.
- Solana and Rekor deleted.
- The self-quote gate deleted.

Risks:

1. **Custom on-chain verifier.** `ChioLms.sol` is new security-critical Solidity. Answer: about 80 lines against a NIST-approved scheme with public vectors, and it needs an external audit before mainnet.
2. **LMS signer state.** Leaf reuse leaks key material. The contract bounds the damage to one escrow and one beneficiary. The persisted-before-sign rule belongs to WS2's custody store.
3. **Platform change under the contracts.** Base may ship an ML-DSA precompile in Q1 2027, and Hegotá may land. Neither breaks this design, since it uses no `ecrecover`. Recommended answer: do not switch to ML-DSA on chain when it arrives unless measured cost beats LMS. An ML-DSA-87 key and signature are 7,219 bytes of calldata, which is about 462k gas at the EIP-7976 floor of 64 gas per byte before any verification cost, against 2,348 bytes for LMS. The draft precompiles price ML-DSA-87 verification at 13,500 to 27,000 gas, and no Solidity verifier for ML-DSA-87 exists outside experimental branches.
4. **Vendor chain libraries.** `dcap-qvl` and `sev` at the versions needed were not built here. Item 1 may grow.
5. **A seal on every release slows automation and puts an SLH-DSA key in regular use.** Accepted; the seal step fits the existing draft-release stage.

Open questions, with recommended answers:

- **Which KMS holds the builder key?** AWS KMS `ML_DSA_87` (its `ML_DSA_SHAKE_256` signing algorithm must be confirmed as pure, empty-context ML-DSA over a raw 152-byte message; WS2 checks this per provider). It needs an owner account decision.
- **Who holds the release-seal key, and how many copies?** Owner decision; the minimum is two encrypted offline copies in separate places.
- **Rust LMS implementation.** Write it in-tree against RFC 8554 unless WS1 approves an existing crate. Crate maturity was not checked.
- **Does anything off chain read `getEntityAddress`?** Not found in the three contracts read; the Rust callers were not searched. If something does, it moves to the ML-DSA binding certificate.
- **Are crates published to crates.io?** No `cargo publish` appears in the release workflows read (INFERRED: not published).
- **Is the `chio-link` oracle row accurate?** That crate was not read in depth.

## 8. Interfaces to other workstreams

- **From WS1.**
  - `KeyId` (operator id on chain, `report_data` preimage, bundle signer).
  - Signing wrapper v2 and the `Signer` trait for every artifact this plan adds.
  - `RootSeal` and `verify_sealed` for release manifests.
  - Acceptance of LMS as a named exception, and answers to the other items in section 9.
- **From WS2.**
  - Custody for the release master secret and the per-escrow leaf state.
  - Enrolment of the builder and release-seal keys in the key directory.
  - The key-log entry that carries an attestation verification receipt.
  - Removal of the self-quote gate from boot.
  - ML-DSA checkpoint signatures that anchor verification relies on.
  - Key-log roots as an OpenTimestamps input.
- **From WS3.** Nothing required. If federation peers cosign checkpoints, those are the witnesses that replace Rekor.
- **From WS4.** TLS for calendar, JWKS and KMS calls; rows for WebPKI and IdPs in the boundary register.
- **From WS5.** Mobile device keys on ML-DSA where the platform supports it; schema and vector updates for the bundle v2, the release-key offer, the attestation verification receipt and the presence record; regenerated contract bindings.
- **To WS7.** The gates in section 6, the release-verification drill, the Base Sepolia fork job, the contract audit as a release blocker for mainnet, and the boundary register text for public docs.
- **Provided to all.** `verify_bitcoin_anchor` as the one PQ-safe timestamp primitive; the `chio.attestation-verification.v1` receipt; `chio release verify`.

## 9. Conflicts with WS1 (all settled by orchestrator ruling, 2026-12-11)

Adopted without change: ML-DSA-87 for every Chio signature in this workstream; pure, hedged, empty context; signing wrapper v2; `KeyId` as the on-chain operator id and in `report_data`; SHA-256 for Merkle and content hashes; C2SP ML-DSA-44 cosignatures as third-party evidence that never counts toward a quorum.

1. **LMS on chain. Settled: accepted.** WS1 accepts LMS as a named, on-chain-only exception to `chio-pq-1`, for escrow and bond release and nothing else, pending adversarial review. WS1 rejects stateful schemes for root seals; here each key is scoped to one escrow and persist-before-sign is the control. WS1's two requests are applied: the identifier `I` comes from the same HKDF output as the seed, and the operator key is committed on chain as `KeyId` with no separate derivation.
2. **Delegated release-seal key. Settled: accepted.** The release seal is made by a dedicated SLH-DSA key that a sealed key-directory root enrols, so the directory root stays cold. The delegation is scoped to release manifests only: a verifier rejects a seal by this key over any other subject schema, and rejects a release seal by any key not enrolled for that purpose. The key is revocable through the directory.
3. **On-chain LMS messages are not the signing wrapper. Settled: accepted as inherent to the EVM.** The message is a Keccak-256 digest of ABI-encoded fields. Every such digest keeps a domain separator (the type hash) and the chain id, plus the contract address.
4. **The manifest's shipped bytes are the canonical body. Settled: accepted, and normative.** A release manifest MUST be shipped as RFC 8785 canonical JSON, and signers and verifiers MUST hash the shipped bytes without re-canonicalising. A test asserts that re-canonicalising every shipped manifest is a no-op.
5. **128-bit collision binding for on-chain and anchored hashes. Settled: recorded as a residual.** See the note under the boundary register.
