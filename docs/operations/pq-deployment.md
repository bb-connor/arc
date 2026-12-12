# Deploying Chio on the chio-pq-1 suite

This guide is the end-to-end deployment reference for a Chio deployment on
the single post-quantum suite `chio-pq-1`. It covers keys, the sealer, the
cold root, TLS, capability handles, trusted signer sets and the checks that
refuse at startup.

- The normative text is [spec/CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md).
- What changes for an operator at the cutover is in
  [PQ-CUTOVER-OPERATOR-NOTES.md](PQ-CUTOVER-OPERATOR-NOTES.md). This guide
  does not repeat it. Read it first.
- Each property and the test that enforces it are in
  [security/security-properties.md](../security/security-properties.md).

## How to read this guide

- "(card x)" names a card file `x-*.md` in
  `docs/research/post-quantum/plan/cards/`. MASTER-PLAN, ASSUMPTIONS and
  OWNER-QUESTIONS are files in `docs/research/post-quantum/plan/`.
- A section number alone, such as "CHIO-PQ-1 section 14", refers to the
  spec.
- Most behaviour here is specified and not built. CHIO-PQ-1 sections 11, 12
  and 14 say so for their parts. `TODO(pq-code)` marks code that is not
  written.
- "Pending: X" marks a decision that is not made. X is what decides it. This
  guide never guesses a command, flag, path or default.

---

## 1. Keys by process

### 1.1 Rules that apply to every key

- Every Chio signing key is ML-DSA-87. It is stored only as its 32-byte seed
  (card w1a; security-properties section 2).
- TLS private keys from `chio pki` are the 54-byte seed-only PKCS#8 form
  (card a7b section 3). They are TLS keys only and never sign a Chio
  artifact (card a7b section 6).
- Every key is enrolled for exactly one role. A key enrolled for one role
  never verifies an artifact of another role (CHIO-PQ-1 section 8).
- The cold root and the seal keys are SLH-DSA-SHA2-256s. They have no role
  and never act as a role signer (CHIO-PQ-1 section 7.2).
- X.509 certificates are signed outside the role signer and have no role
  (CHIO-PQ-1 section 8).
- A verifier uses one of two trust modes. Mode A pins role keys and yields at
  most `signature-verified`. Mode B pins the cold root and resolves keys
  through the key directory (CHIO-PQ-1 section 7.1).
- A single-node deployment MAY derive one seed per role from one root seed
  with HKDF-SHA-512. Production deployments use independent keys per role
  (CHIO-PQ-1 section 8.1). Pending: the command that performs the
  derivation; no card names one.
- Pending: the command that generates an ML-DSA-87 role-key seed file. No
  card names one. The cards name only signing commands that read a seed file
  (section 1.10 below).

### 1.2 Rotation and revocation of role keys

Each key log serves exactly one role (CHIO-PQ-1 section 11, key log item 1).
The key-log events are closed (CHIO-PQ-1 section 11; card w2a;
PROTOCOL section 4.6):

| Event | Authorised by | Sealed | Effect |
|---|---|---|---|
| `Genesis` | Bootstrap key authorization | No | The first key becomes `Active`. |
| `Rotate` | Old-key and new-key key authorizations | No | The new key becomes `Pending`. A witnessed activation commit makes it `Active`. |
| `AbortRotation` | Both the active and the pending key, or the recovery quorum | No | The pending rotation ends. |
| `Retire` | Active-key key authorization | No, provisional | The named key becomes `Retired`. |
| `Revoke` | Active-key key authorization | No, provisional | The named key becomes `Revoked`. |
| `Suspend` | Recovery quorum only | No | The active key becomes `Suspended`. |
| `Recover` | Recovery quorum, a new-key proof of possession and a witnessed activation commit | Yes | A new key becomes `Active`. The replaced key becomes `Revoked`. |

- A leaf key is enrolled by the operator key (`Genesis`, bootstrap slot). It
  is rotated with old-key and new-key key authorizations and no seal. There
  is no operator co-signature on a rotation (CHIO-PQ-1 section 7.2; card
  w2a).
- A lost key never goes through `Rotate`, because `Rotate` needs the old
  key. Replace it with `Recover` under the recovery quorum (card w2a).
- `Revoke` and `Retire` never name the active key. They are provisional
  until a sealed head at or after their position covers them (PROTOCOL
  section 4.6).
- Use `Suspend` to stop an active key in an emergency. Only a sealed
  `Recover` lifts it (CHIO-PQ-1 section 11, Suspend and Recover).
- No event returns a `Revoked`, `Retired` or `Suspended` key to `Active`. A
  key id is never re-used (CHIO-PQ-1 section 11).

**Incident: a stolen leaf key.** Whoever holds a leaf key can rotate it to a
key of their own, because a rotation needs only the old and new keys. The
operator key cannot stop this. The response belongs to the recovery quorum
(card w2a; MASTER-PLAN section 5.1):

1. If the attacker's rotation is still pending, end it with
   `AbortRotation` under the recovery quorum.
2. Otherwise `Suspend` the active key. Only the recovery quorum can
   suspend, and `Revoke` never names the active key.
3. Issue a sealed `Recover` that activates a new key held by the operator.
   The replaced key becomes `Revoked`.
4. Artifacts anchored before the attacker's first event keep their status.
   Review artifacts anchored after it.
- Pending: the command or API an operator uses to append each event. No card
  names one.
- A seal key is revoked by the cold root. A verifier refuses its seals made
  after the revocation's position (CHIO-PQ-1 section 11, delegations
  item 5).
- A root-signed TLS leaf lives at most 7 days. Chio PKI has no revocation
  list, so a short life is the only revocation (card a7b section 4).
- A pinned self-signed leaf is revoked by changing the pin (card a7b
  section 4).

### 1.3 Kernel

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Receipt epoch key | Receipt | ML-DSA-87 | Kernel (CHIO-PQ-1 section 9.1) | Pending: role-key generation command | Key-log events (section 1.2) |
| Checkpoint key | Checkpoint | ML-DSA-87 | Kernel, a separate key from the receipt key (CHIO-PQ-1 section 9.4) | Pending: as above | Key-log events |
| Finding-pool receipt key | FindingPool | ML-DSA-87 | Kernel, `finding_pool_receipt_authority` (CHIO-PQ-1 section 9.6) | Pending: as above | Key-log events |
| Dispatch key | Dispatch | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.2). It is never a Receipt key. | Pending: as above | Key-log events |
| Bilateral DSSE key | ExemptDsse | ML-DSA-87 | Kernel, a dedicated key new for every kernel (CHIO-PQ-1 section 9.30) | Pending: as above | Key-log events. Treaty epoch records and trust bundles list it (CHIO-PQ-1 section 9.30). |

- The kernel holds no seal key. Checkpoint issuance does not wait for the
  sealer (CHIO-PQ-1 section 10.2; security-properties section 4, proposed
  test `kernel_process_holds_no_seal_key`).
- A kernel's own signing key never signs configuration (CHIO-PQ-1
  section 8).
- Kernel hosts reach the trust service over the Chio profile (CHIO-PQ-1
  section 14). Pending: the kernel host's client certificate set-up; no card
  names it.

### 1.4 Trust service (`chio trust serve`)

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Control listener TLS key | None (X.509) | ML-DSA-87 | `--tls-key` file, mode 0600 (cards a7b, a7c) | `chio pki issue-leaf` under a root from `chio pki init-root` (card a7b) | Re-issue within 7 days (card a7b section 4) |
| Internal listener TLS key | None (X.509) | ML-DSA-87 | Pending: the certificate option for `internal_listen`; card a7i names the listener, not its certificate | `chio pki issue-leaf` (card a7i section 3, `docs/security/http-transport.md` row) | Re-issue within 7 days |
| Web listener TLS key | None (X.509) | P-384 (classical, register row 12) | `--web-tls-key` (card a7i) | `chio pki public-csr`, then a public CA signs the request (cards a7b, a7c) | Pending: no source states a rotation procedure |
| Capability authority key | Capability | ML-DSA-87 | Trust service authority seed or authority database | Pending: as section 1.3 | Key-log events. Pending: role-table re-read (card role-table-part1, Q1) |
| Revocation key | Revocation | ML-DSA-87 | Trust service, a dedicated key that is not the authority key (CHIO-PQ-1 section 9.7) | Pending: as section 1.3 | Key-log events. Partners pin it by `KeyId` (CHIO-PQ-1 section 9.7). `TODO(pq-code)`: specified, not built. |
| Cluster peer key | ClusterPeer | ML-DSA-87 | Each cluster node (CHIO-PQ-1 section 9.18) | Pending: as section 1.3 | Key-log events |

- Peer requests carry the signature in a bounded body envelope (card a8j).
- The trust service also holds the trusted signer sets of section 6.

### 1.5 Sidecar (`chio api protect`)

| Key or secret | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Listener TLS key | None (X.509) | ML-DSA-87 with `--tls-profile chio`; P-384 with `--tls-profile public` | `--tls-key` (card a7c) | `chio pki issue-leaf` or `chio pki public-csr` (card a7c section 3) | Re-issue (section 1.2) |
| Authority signing seed | Pending: role table | ML-DSA-87 | Authority seed file; templates mount it as the `chio-authority-seed` secret (card a8h-2) | Pending: as section 1.3 | Pending: role table |
| Evaluate credential and control token | Not keys | 32 random bytes as 64 hex | One file each, mounted as secrets (card a8h-2) | `openssl rand -hex 32` (card a8h-2, ruling 1) | Pending: no source states a procedure |
| Handle database | Not a key | None | `--handle-db` file, mode 0600 (section 5) | Created by the sidecar (card a8n) | Not applicable |

- Client certificates for mTLS are checked against `--tls-client-ca`. On a
  `chio` listener they are ML-DSA-87 leaves from `chio-pki`; on a `public`
  listener they come from an operator or public CA (card a8i-1b).
- A conformance issuer seed file (mode exactly 0600) is configured only on a
  sidecar under test, never in production (card a8a-7; ASSUMPTIONS,
  "Conformance issuer").

### 1.6 Sealer

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Checkpoint-seal key | None (seal key) | SLH-DSA-SHA2-256s | Warm, in the separate sealer process (CHIO-PQ-1 section 7.2) | Pending: card N2 | Delegated by the cold root. The cold root revokes it (CHIO-PQ-1 section 7.2). |

Section 2 covers the sealer.

### 1.7 Secret broker and host broker

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Local adapter TLS key | None (X.509) | ML-DSA-87, self-signed | Adapter `private_key_file`, raw PKCS#8 DER, mode 0600. The certificate goes in the broker's `certificate_der` (card a7d) | `chio pki pinned-leaf` (cards a7b, a7d) | A new run and a configuration change before `not_after`. Revoked by changing the pin (card a7d). |
| Host broker authority key | Dispatch (`chio.broker-authority-response.v1`, `chio.broker-register-attempt-authorization.v1`); pinned as `authority_public_key`, and not the capability seed (card role-table-ruled, section 6) | ML-DSA-87 | The chio-cli host's `native_broker.authority_seed_file` (card role-table-ruled, section 6) | Pending: as section 1.3 | Pending: as section 1.3 |

- The broker's client to third-party destinations uses the External profile
  and holds no client key (card a7d section 1).
- The broker daemon's sealed identity key signs the broker's receipts,
  audit comparisons, authority requests and privileged audit challenges
  under SecretBroker. The external audit runner signs
  `chio.broker-audit-runner-authorization.v1` under AuditRunner, pinned as
  `trusted_audit_runner` (card role-table-ruled; CHIO-PQ-1 sections 9.31
  and 9.34).

### 1.8 Federation node

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Federation identity key | FederationIdentity | ML-DSA-87 | The organisation (CHIO-PQ-1 section 9.24) | Pending: as section 1.3. `chio evidence federation-policy create` prints the signer key (card a8q). | Key-log events. Own keys stay trusted after rotation for the delegation policy (CHIO-PQ-1 section 9.24). |
| Roster member key | QuorumMember | ML-DSA-87 | A roster member, distinct from every kernel key (CHIO-PQ-1 section 9.20) | Pending: role table | A roster rotation retires a removed member's key id (MASTER-PLAN section 5.3; card w2d) |
| Epoch anchor key | EpochAnchor | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.21) | Pending | Key-log events |
| Slot anchor key | SlotAnchor | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.22) | Pending | Key-log events |
| Transport auth key | TransportAuth | ML-DSA-87 | Each key directory entry's `transport_auth_key` (CHIO-PQ-1 section 9.23) | Pending | Key-log events |
| Directory issuer key | DirectoryIssuer | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.25) | Pending | Key-log events |
| iroh endpoint key | None | Ed25519 (classical, register row 11) | iroh endpoint | Pending: no source names it | Pending: no source names it |

- An anchor key that is also a member key of a verified roster is refused
  (card w2d, trust store).
- The iroh endpoint key is an addressing label with no security weight.
  `PeerAuthV1` gates every lane (CHIO-PQ-1 section 16).

### 1.9 Release builder

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Release builder key | ReleaseBuilder | ML-DSA-87 | A KMS key that only the tagged release workflow can use (CHIO-PQ-1 section 9.26) | Pending: KMS account (OWNER-QUESTIONS item 17; MASTER-PLAN section 2, row 6) | Enrolled in the project key directory (CHIO-PQ-1 section 7.4). Pending: rotation, Phase C release cards. |
| Release-seal key | None (seal key) | SLH-DSA-SHA2-256s | Release sealing host (CHIO-PQ-1 section 7.2) | Pending: holder and copies (OWNER-QUESTIONS item 17; MASTER-PLAN section 2, row 7) | Delegated by the cold root with scope `{chio.release-manifest.v1}` (CHIO-PQ-1 section 7.2) |

- The workflow reaches the KMS key through GitHub Actions OIDC (register
  row 8). Pending: assumption 19, that AWS KMS `ML_DSA_SHAKE_256` with
  `MessageType = RAW` is pure ML-DSA-87 (ASSUMPTIONS row 19).
- The project key directory holds, for each release key, the enrolment
  statement bytes and the cold project root's SLH-DSA signature
  (CHIO-PQ-1 section 7.4). `TODO(pq-code)`: its file name and layout.

### 1.10 Other key holders the sources name

| Holder | Key | Role | Source |
|---|---|---|---|
| Key-log operator (`chio-keyring`) | Key-log operator key | KeyLogOperator | CHIO-PQ-1 section 9.8 |
| Key-log auditor, not the operator | Auditor key | KeyLogAuditor | CHIO-PQ-1 section 9.9 |
| Key-log witness | Witness key. Pending: custody | KeyLogWitness | CHIO-PQ-1 section 9.10 |
| Time signer | Dedicated time-anchor key, pinned in `artifact_time_public_keys` | KeyLogTimeAnchor | CHIO-PQ-1 section 9.11 |
| Recovery quorum | Recovery keys; a pinned recovery root signs `chio.authority-recovery.v1` | Recovery | CHIO-PQ-1 section 9.12 |
| Operator | Operator key, ML-DSA-87, may be in a KMS or HSM | None stated | CHIO-PQ-1 section 7.2 |
| Local operator | Configuration signing keys | OperatorConfig | CHIO-PQ-1 section 9.28 |
| Approver of a consequential action | Governance key | GovernanceAuthority | CHIO-PQ-1 section 9.27 |
| Agent, passport holder or vendor | Subject identity key | Subject | CHIO-PQ-1 section 9.19 |
| MCP edge (`chio mcp serve-http`) | Derivation secret, not a signing key | None | card a8f |

- The operator key is enrolled under the cold root. `TODO(pq-code)`: the
  enrolment schema id (card w2a, item B2). Until it lands, the key-log policy
  pins the operator key directly (CHIO-PQ-1 section 11, delegations item 7).
- Signing commands that read a seed file:
  - `chio runtime model-card sign --body <card.json> --signing-seed-file <path> --out <file>`
    (cutover-wave-items, Sigstore item (a)).
  - `chio runtime bedrock-iam-principals sign --body <PATH> --signing-seed-file <PATH> --out <PATH>`
    (card a8s).
  - `chio web3 deployment-approval sign --body <file> --signing-seed-file <path> --out <file>`
    (cutover-wave-items, CR-8).
- A subject seed file must not be readable by group or other. Every command
  that reads `--subject-seed-file` refuses such a file (card a8a-6).
  `chio capability subject-key --subject-seed-file <path>` prints the public
  key (card a8a-6). Pending: the command that creates a subject seed.
- The MCP edge's `--identity-federation-seed-file` holds a typed 32-byte
  derivation secret with the prefix `chio-federation-secret-v1:`. The edge
  creates it with mode 0600 if it is missing and refuses a signing seed file
  (card a8f).

### 1.11 The three classical keys

Chio holds exactly three classical private keys and signs no Chio-native
artifact with any of them (CHIO-PQ-1 section 16):

- the P-384 leaf keys of browser-facing listeners (register row 12);
- the secp256k1 chain-account key that signs `release` and `anchor`
  transactions (register row 1);
- the iroh Ed25519 endpoint key (register row 11).

Chio holds no Solana key (CHIO-PQ-1 section 16). On-chain release keys and
the release secret store are in the cutover notes, section 5.

---

## 2. The sealer

### 2.1 What the sources fix

- The checkpoint sealer runs as a separate process from the kernel.
  Checkpoint issuance does not wait for it (CHIO-PQ-1 section 10.2, item 4).
- It takes each head from its own local log store: a receipt-log head from
  the local receipt-log store, a key-log head from the local key-log store
  (CHIO-PQ-1 section 7.2). It refuses a key-log head that is not in that
  store (CHIO-PQ-1 section 11, delegations item 4).
- It never seals a signed message it received over the network
  (CHIO-PQ-1 section 10.2, item 2).
- It verifies every seal before the seal leaves the sealing process. A
  faulted hash-based signature can leak key material (CHIO-PQ-1
  section 10.2, item 3).
- A store verifies a seal before it stores it (CHIO-PQ-1 section 11, sealed
  key-log heads).
- Seals are hedged. The sealer never requests deterministic SLH-DSA signing,
  for example OpenSSL's `deterministic:1` option (CHIO-PQ-1 section 10.2,
  item 5; MASTER-PLAN section 2a, D3).
- It seals a checkpoint head about hourly, at clean shutdown, and on demand
  before evidence export (CHIO-PQ-1 section 10.1).
- For releases and operator keys, the subject comes from a human operator
  (CHIO-PQ-1 section 10.2, item 1).

### 2.2 Scope sets

Each seal-key delegation carries a closed, exact scope set (CHIO-PQ-1
section 7.2; card w2a, B3):

| Seal key | Scope set |
|---|---|
| Checkpoint-seal key | `{chio.checkpoint_statement.v1, chio.key-log.checkpoint.v1}` |
| Release-seal key | `{chio.release-manifest.v1}` |

- A verifier refuses a delegation whose set is empty or names any other
  scope (CHIO-PQ-1 section 7.2).
- A verifier refuses a seal whose key is not delegated with the subject's
  schema id, is not yet delegated at the subject's position, or is revoked
  (CHIO-PQ-1 section 7.2).
- The sealer rule applies to each scope separately (CHIO-PQ-1 section 7.2).
- Compromise: one checkpoint-seal key can forge seals over both kinds of
  head, and so a forged `Recover` or a forged revocation. The cold root
  revokes it (CHIO-PQ-1 section 7.2).

### 2.3 Until the delegation id lands

`TODO(pq-code)`: the seal-delegation schema id (card w2a, item B1). Until it
is assigned:

- a verifier refuses every seal on a key-log head (CHIO-PQ-1 section 11,
  delegations item 6);
- every result is `signature-verified` (CHIO-PQ-1 section 12, item 6);
- no `Recover` takes effect (CHIO-PQ-1 section 11, delegations item 6).

A `Recover` waits for a seal. If the sealer is down, a suspended key stays
suspended by design (card w2a, section 9).

### 2.4 Running the sealer

Card N2 specifies the sealer process (security-properties-tests, "New cards
needed"). It is still being written. It uses OpenSSL 3.5 SLH-DSA
(security-properties-tests, N2).

- Pending: card N2. The binary or command name.
- Pending: card N2. Its configuration and flags.
- Pending: card N2. Where the seal key is stored and how it is loaded.
- Pending: card N2. How it reaches the local receipt-log and key-log stores.
- Pending: card N2. How the hourly schedule and on-demand seals are set.
- Pending: card N2 and the Phase C release cards. Whether one process seals
  both checkpoint heads and releases.

---

## 3. Cold-root custody

Custody is blocked on OWNER-QUESTIONS item 17, "KMS account and key
holders". It asks who holds the cold project root and the release-seal key,
and with how many copies. It has no default (OWNER-QUESTIONS item 17;
MASTER-PLAN section 2, rows 6 and 7).

### 3.1 What the sources fix

- The cold root is an SLH-DSA-SHA2-256s key held offline (CHIO-PQ-1
  section 7.2).
- It signs three statement kinds and nothing else (CHIO-PQ-1 section 7.2;
  section 11, delegations item 1):
  1. delegations of scoped seal keys;
  2. enrolments of operator keys;
  3. suite succession (`chio.suite-succession.v1`, CHIO-PQ-1 section 13).
- A verifier refuses a checkpoint head sealed directly by the cold root
  (CHIO-PQ-1 section 11, delegations item 1).
- A cold-root statement carries only the cold root's SLH-DSA signature
  (CHIO-PQ-1 section 10.1).
- A mode B verifier pins the cold root's public key (`rpk1.`) (CHIO-PQ-1
  section 7.1). The key-log policy pins the cold root and the set of seal
  keys it has delegated (CHIO-PQ-1 section 11, key log item 2).
- The cold project root signs the project key directory's enrolment
  statements. The release-seal key does not (CHIO-PQ-1 section 7.2).
- An external audit of the pinned `ml-dsa` and `slh-dsa` versions comes
  before any long-lived key is generated (MASTER-PLAN section 2, row 5).

### 3.2 Pending

- Pending: OWNER-QUESTIONS item 17. Holders and number of copies.
- Pending: OWNER-QUESTIONS item 17. Storage medium and location.
- Pending: card N2 (signer half) and the Phase C release cards. The tool
  that generates the cold root and signs cold-root statements.
- Pending: the Phase C release cards. The ceremony procedure.
- Pending: no source states it. Whether the deployment cold root and the cold
  project root are one key.
- Pending: the body freeze. Delegation expiry (CHIO-PQ-1 section 11,
  delegations item 5).
- Pending: no source states it. How a compromised or lost cold root is
  replaced.
- `TODO(pq-code)`: the delegation and enrolment schema ids (card w2a,
  items B1 and B2).

---

## 4. TLS for each listener

### 4.1 The two profiles

| Profile | Used for | Key exchange | Certificates | Source |
|---|---|---|---|---|
| Chio (`Profile::Chio`) | Links between Chio's own Rust processes: the control client, cluster peers, kernel hosts to the trust service, broker adapters | TLS 1.3, `MLKEM1024` only | ML-DSA-87 from `chio-pki`, 7-day leaves | CHIO-PQ-1 section 14 |
| Public (`Profile::External`) | Every surface a non-Rust client or a browser can reach | TLS 1.3, `X25519MLKEM768` or `SECP384R1MLKEM1024` | WebPKI; P-384 leaf keys for browser-facing listeners | CHIO-PQ-1 section 14; register rows 12 and 13 |

- `chio-tls` is the only place a TLS configuration is built. At startup it
  asserts the provider and key-exchange groups (CHIO-PQ-1 section 14;
  card a7a).
- SDKs and browsers use the public profile. An `https://` sidecar URL works
  only against a listener started with `--tls-profile public` (card a7c,
  SDK README sentence; OWNER-QUESTIONS item 11).
- Outbound External-profile clients trust the Mozilla root set plus roots
  the operator passes. They do not read the operating system's store
  (CHIO-PQ-1 section 14). Pending: the option names (cards a7a and a7e).

### 4.2 Listeners

| Listener | Profile | Certificate and flags | Source |
|---|---|---|---|
| `chio trust serve --listen` (control) | Chio, always | `--tls-cert` and `--tls-key`. `--tls-profile public` is refused here. | card a7i; card a7c |
| Trust service internal listener (`internal_listen` in the access configuration) | Chio | Pending: the certificate option; card a7i names `chio pki issue-leaf` for it | card a7i section 1 |
| `chio trust serve --web-listen` (web) | Public, always | `--web-tls-cert`, `--web-tls-key` and `--web-advertise-url`, a public CA certificate | card a7i; register row 22 |
| `chio api protect` and `chio start` | Chosen by `--tls-profile chio` or `--tls-profile public`, required when TLS is configured | `--tls-cert`, `--tls-key`; `--tls-client-ca` for mTLS | cards a7c, a8i-1b |
| `chio mcp serve-http` | Chosen by `--tls-profile`, required when TLS is configured | `--tls-cert`, `--tls-key` | card a7c |
| Secret broker adapter listener | Chio, with a SHA-256 pin | Pinned self-signed leaf (section 4.4) | card a7d |
| Cluster peers, iroh endpoints | Chio | iroh: `MLKEM1024` only; n0 relays and DNS-over-HTTPS off or self-hosted | CHIO-PQ-1 section 14 |
| Kubernetes admission webhook | TLS 1.3 only, Go defaults (hybrid `X25519MLKEM768`) | `TLS_CERT_FILE` and `TLS_KEY_FILE`, a certificate the cluster operator supplies | card a8v; register row 21 |
| `chio finding operator` web listener (`chio finding operator init --web-listen`) | Plaintext, as its control listener | None. Card a7i adds no TLS to this profile. | card a7i section 3 |

Database links and AWS SDK links are boundaries, not Chio listeners
(register rows 17 and 20). The cutover notes, section 2, cover them.

### 4.3 The trust service web listener

- It serves the dashboard, the routes that take no Chio credential, and the
  bearer-authenticated read routes card a7i lists. No operator write, admin,
  kernel-host, peer or metrics route is on it. Every other route answers 404
  there (CHIO-PQ-1 section 14; card a7i).
- Without `--web-listen` there is no browser or third-party surface. Startup
  logs say so (card a7i section 1).
- `--advertise-url` is the control listener's URL. `--web-advertise-url` is
  the base URL third parties are told. It is required with `--web-listen`
  (card a7i, "Two advertised URLs").
- `--web-listen` without `--web-tls-cert` and `--web-tls-key` is refused,
  unless `--allow-plaintext` is set behind a protecting proxy (card a7i
  section 3).
- A failed web bind is a startup error (card a7i sections 6 and 7).
- Register row 22 states the residual: on the bearer read routes, an
  attacker who can forge the classical certificate in real time can read and
  replay the bearer (MASTER-PLAN section 7, row 22).
- SCIM create and delete stay on the control listener. An external identity
  provider cannot reach them (OWNER-QUESTIONS item 12).

The Docker entry script `deploy/docker/chio-trust-serve.sh` reads
`CHIO_WEB_LISTEN`, `CHIO_WEB_TLS_CERT`, `CHIO_WEB_TLS_KEY` and
`CHIO_WEB_ADVERTISE_URL`. It refuses with exit 64 when (card a7i section 3):

1. one of `CHIO_WEB_TLS_CERT` and `CHIO_WEB_TLS_KEY` is set without the
   other, or either is set without `CHIO_WEB_LISTEN`;
2. both listeners are enabled and only one certificate pair is supplied;
3. `CHIO_WEB_TLS_CERT` equals `CHIO_TLS_CERT`;
4. `CHIO_WEB_LISTEN` is set without `CHIO_WEB_ADVERTISE_URL`.

### 4.4 Certificates

All four commands are defined in card a7b section 3. Key files are created
with mode 0600 and never overwritten.

| Command | Makes | Validity |
|---|---|---|
| `chio pki init-root --common-name <name> --out-cert <path> --out-key <path>` | ML-DSA-87 root | Default 365 days, at most 2 years (card a7b; the card marks this bound as its own choice) |
| `chio pki issue-leaf --root-cert <path> --root-key <path> --dns <name> --ip <addr> --usage server\|client\|both --out-cert <path> --out-key <path>` | ML-DSA-87 leaf. The certificate file is the leaf PEM then the root PEM, ready for `--tls-cert`. | Default 7 days, at most 7 |
| `chio pki pinned-leaf --dns <name> --ip <addr> --out-cert <path> --out-key <path>` | Self-signed ML-DSA-87 leaf. Prints only its SHA-256 pin. | Default 30 days, 1 to 90 |
| `chio pki public-csr --dns <name> --out-key <path> --out-csr <path>` | P-384 key and certificate request for a browser-facing listener | Set by the CA |

**The pinned broker leaf.** Card a7b section 4 sets the rule: "A pinned
self-signed leaf is revoked directly, by changing the pin in the
configuration that holds it, so the 7-day cap buys nothing there and would
force a weekly edit by hand. It may live up to 90 days, with 30 as the
command's default." The recorded ruling reads: "a pinned self-signed leaf
may live 30 days by default, 90 at most; the seven-day cap stays on every
root-signed leaf" (ASSUMPTIONS, "Secret broker certificate").

Card a7d gives the command for a broker adapter:

```
chio pki pinned-leaf --ip 127.0.0.1 --validity-days 30 --out-cert adapter.der --out-key adapter.key
```

- `adapter.der` goes into the broker's `certificate_der`. `adapter.key` is
  the adapter's `private_key_file` (card a7d).
- Rotate with a new run and a configuration change before `not_after`
  (card a7d).
- The stated weakness, from card a7d: "A stolen adapter key works until the
  pin is changed."
- The client checks dates before the pin, so an expired pinned certificate
  is refused even when its pin matches (card a7d, test
  `local_adapter_refuses_an_expired_pinned_certificate`).

### 4.5 The admission webhook

- The listener accepts TLS 1.3 only. Go's default groups stand, so the
  hybrid group stays on (card a8v section 3).
- It refuses to start without `TLS_CERT_FILE` and `TLS_KEY_FILE`, with the
  error `webhook_tls_unconfigured`. It never serves plain HTTP (card a8v
  section 3).
- The cluster's webhook configuration chooses the classical certificate
  chain. The admission decision does not rest on it: the webhook verifies
  the ML-DSA-87 capability itself (MASTER-PLAN section 7, row 21).
- `TODO(pq-code)`: the register tag for row 21 (CHIO-PQ-1 section 16).
- Anyone who can read a pod can copy its capability annotation onto another
  workload. RBAC on pod read is the only control (OWNER-QUESTIONS item 7).

---

## 5. Capability handles

The presentation flow (`POST /v1/capabilities/present`, `X-Chio-Capability`,
proof handles) is in the cutover notes, section 3. This section covers how to
deploy the store behind it.

### 5.1 One sidecar replica

- Run exactly one replica of a protected service until card a8n-2 lands
  (card a8n; MASTER-PLAN section 6, Phase C release gate).
- `chio api protect` refuses to start when `--declared-replicas` is above 1,
  with or without a handle database (card a8n section 3.6). The error starts
  with `handle_store_single_replica_only`.
- The multi-host deploy templates pin exactly one replica (MASTER-PLAN
  section 6, Phase C).
- Card a8n gives the warning in these words: "Run exactly one replica of a
  protected service. `--declared-replicas` is your statement and Chio cannot
  check it. If more replicas are running than you declare, a captured caller
  proof can be replayed once to each extra replica, and handles work only on
  the replica that issued them."
- A rolling update that runs the old and the new instance at the same time
  is such a misdeclaration (card a8n section 3.8).
- Pending: card a8n-2. The PostgreSQL store that allows more than one
  replica. It is a condition of the release after the alpha (MASTER-PLAN
  section 6).
- OAuth access tokens are not in this store. They get their own later card
  (card a8n).

### 5.2 The handle database

`chio api protect --handle-db <path>` (card a8n section 3.6).

- What it is, from card a8n: "SQLite file that keeps capability handles,
  proof handles and proof nonces across a restart of this one replica. It
  does not allow a second replica."
- Mode, from card a8n: "The file is created with mode `0600` on Unix."
- What it stores, from card a8n: "It holds capability tokens in clear
  (accepted by the steward 2026-12-12); the handles themselves are not in
  it." Each record is keyed by the SHA-256 hash of the handle (card a8n
  section 3.4; card a8a).
- Path: there is no default. The ECS template uses
  `/var/lib/chio/handles.db`, on the same local volume as the receipt store
  (card a8n section 3.7).
- Put it on the local volume of that one instance, never on a network
  filesystem (card a8n section 3.7). Cloud Run has no durable local disk, so
  its template sets no handle database (card a8n section 3.7).
- A store that fails refuses requests. There is no in-memory fallback
  (card a8n section 3.3).
- A file of another schema, a foreign database, an empty path, `:memory:` or
  a `file:` URI is refused at open, and the sidecar does not start (card a8n
  sections 3.3 and 3.6).

### 5.3 Handle lifetime

A handle lives for the shorter of the token's expiry and the configured
lifetime. The lifetime defaults to 900 seconds and may be lowered to 30 but
not raised (card a8a, "Lifetime"; card a8a-2). The setting is
`capability_handle_ttl_secs` or `CHIO_CAPABILITY_HANDLE_TTL_SECS`
(cutover notes, section 3).

---

## 6. Trusted signer sets

### 6.1 Rules shared by every set

- Each flag is repeatable. It has no environment variable, no file form and
  no default (card a8o; card a8q).
- The check order is: an empty set refuses, a signer outside the set
  refuses, then the signature is checked. The pin runs first, so an
  untrusted key costs no verification work (card a8q).
- Refusals start with `<family>_trusted_signers_unconfigured` or
  `<family>_signer_untrusted` (cutover-wave-items, Sigstore item;
  CHIO-PQ-1 section 9.28).
- Registry entries from an unpinned signer stay readable and deletable but
  are never applied (card a8q; card a8o).
- A set loads when empty. It then refuses every artifact of its kind
  (card a8q, "optional must never mean unpinned"). The trusted kernel set
  is stricter: an empty set refuses start when receipt append or
  replication is enabled (card a8ab).
- Pending: the key text form after the body freeze. Cards a8o and a8q take
  hex keys. cutover-wave-items moves the sets to `KeyId` values.

### 6.2 The sets

| Flag or config member | Pins (role, schema id) | Read by | Empty set | Source |
|---|---|---|---|---|
| `--trusted-certification-key` (`trusted_certification_keys`) | Subject, `chio.certify.check.v1` | `chio trust serve`; `chio certify verify`; `chio certify registry publish`, `publish-network` and `consume` in local mode; the eleven local `chio trust` report subcommands without `--control-url` | Refuses every check: `certification_trusted_signers_unconfigured`. Read routes report `signerPinned` false for every entry. | cards a8o, a8o-2; CHIO-PQ-1 section 9.19 |
| `--trusted-federation-admission-policy-key` (`trusted_federation_admission_policy_keys`) | FederationIdentity, `chio.federation-open-admission-policy.v1` | `chio trust serve`; `chio trust federation-policy upsert` in local mode | Refuses: `federation_admission_policy_trusted_signers_unconfigured` | card a8q; CHIO-PQ-1 section 9.24 |
| `--trusted-federation-policy-key` (`trusted_federation_policy_keys`) | FederationIdentity, `chio.federation-policy.v1` | `chio trust serve`; `chio evidence export` with `--federation-policy-file` | Refuses: `federation_policy_trusted_signers_unconfigured` | card a8q |
| `federation_policy_keys` in the trust file | FederationIdentity, `chio.federation-policy.v1` | The offline bundle verifier. 0 to 64 keys; a key in it may not hold another trust-file role. | Absent or empty refuses a package that carries a federation policy | card a8q; CHIO-PQ-1 section 9.24 |
| `--trusted-passport-verifier-policy-key` (`trusted_passport_verifier_policy_keys`) | Subject, `chio.passport-verifier-policy.v1` | `chio trust serve`; every `chio passport` command that takes `--verifier-policies-file` and stores or applies a registry policy | Refuses: `passport_verifier_policy_trusted_signers_unconfigured` | card a8q; CHIO-PQ-1 section 9.19 |
| `--trusted-model-card-key` (`trusted_model_card_keys`) | OperatorConfig, `chio.weights.model-card.v1` | The bind path that has no policy file | Refuses: `model_card_trusted_signers_unconfigured` | cutover-wave-items, Sigstore item (a) |
| `--trusted-bedrock-iam-principals-key` (`trusted_iam_principals_keys`) | OperatorConfig, `chio.bedrock.iam-principals.v1` | The host binary of the Bedrock adapter | Refuses before any file is read | card a8s |
| `--trusted-guard-module-key` (`trusted_guard_module_keys`) | GuardModule, `chio.wasm-module.v1` | The guard host | Refuses: `guard_module_trusted_signers_unconfigured`. A guard with no pinned signer does not load. | cutover-wave-items, Sigstore item (c) |
| `--trusted-deployment-approval-key` | GovernanceAuthority, `chio.web3.deployment-promotion-approval.v1` | `chio web3 deployment-approval verify` | Refuses before the approval file is opened: `deployment_approval_trusted_signers_unconfigured` | cutover-wave-items, CR-8 |
| `--trusted-kernel-key` (repeatable, with a config-file equivalent) | The kernel keys whose tool receipts the trust service accepts. The service's own authority key is in the set only if listed. | `chio trust serve`: receipt append (`POST /v1/receipts/tools`), cluster replication, and every receipt consumer (receipt analytics, shared evidence, the behavioral feed, underwriting input). `chio trust receipt checkpoint create` requires the flag too. | Consumers return `TrustedKernelSetEmpty`, never an empty report. Start is refused if append or replication is enabled (`EmptyTrustSet`). | card a8ab |
| `--trusted-anchor-kernel-key` (`trusted_kernel_keys`) | The kernel key that signed the bundle's receipt and checkpoint | Pending: a host binary. Card a8u names the flag and adds none, because no binary calls the verifier. | The library refuses every bundle: `anchor_kernel_trusted_signers_unconfigured` | card a8u |
| `trusted_verifier_keys` (runtime admission hook) | OperatorConfig, the four runtime configuration artifacts | The runtime admission hook. Pending: how a process host loads them (OWNER-QUESTIONS item 8) | Construction fails: `runtime_trusted_verifier_keys_unconfigured` | card a8r; CHIO-PQ-1 section 9.28 |

Other pins the sources name:

- The federated delegation policy's signer must be one of this
  organisation's own FederationIdentity keys. An empty own-key set is
  refused (CHIO-PQ-1 section 9.24).
- A workflow receipt with an empty required-vendor list is an error
  (card a8p-1).
- A partner mirror pins the Revocation feed key,
  `passport_revocation_root_verifier` (CHIO-PQ-1 section 9.7).
- The key-log policy pins the time-anchor key in `artifact_time_public_keys`.
  An empty map is refused (CHIO-PQ-1 section 9.11).
- SDK verifiers take the trusted issuers for each role as a required
  argument. There is no default trust set (CHIO-PQ-1 section 8). Card N5 is
  commissioned for the SDK test (security-properties section 3).

---

## 7. Startup and load-time refusals

Each line is a condition that stops a process, a command or a load. Each is
specified and not yet built unless its card says otherwise.

- [ ] A policy or configuration with a crypto-floor member is refused at
  load (card a1c; card a1a).
- [ ] A Chio-profile endpoint given a P-384 private key refuses it (card a7a,
  `chio_server_refuses_p384_private_key`).
- [ ] The broker adapter listener refuses a key that is not ML-DSA-87
  (card a7d).
- [ ] `chio pki issue-leaf` refuses a root key that is not the 54-byte
  seed-only ML-DSA-87 PKCS#8 form (card a7b, amendment 5).
- [ ] `chio pki issue-leaf --validity-days 8` and `chio pki pinned-leaf
  --validity-days 91` exit non-zero and write no file (card a7b).
- [ ] `chio pki` refuses to overwrite a key file. A failed run leaves no
  orphan key (card a7b).
- [ ] `chio-tls` refuses a configuration or process default it did not
  build (card a7a).
- [ ] `chio api protect`, `chio start` and `chio mcp serve-http` with TLS and
  no `--tls-profile` are refused (card a7c).
- [ ] `chio trust serve --tls-profile public` is refused (card a7i).
- [ ] `--web-listen` without `--web-tls-cert` and `--web-tls-key`, and
  without `--allow-plaintext`, is refused (card a7i).
- [ ] `--web-listen` without `--web-advertise-url` is refused (card a7i).
- [ ] A web listener bind failure is a startup error (card a7i).
- [ ] The Docker entry script refuses the four mismatched certificate
  settings with exit 64 (card a7i).
- [ ] The admission webhook without `TLS_CERT_FILE` and `TLS_KEY_FILE`
  refuses to start: `webhook_tls_unconfigured` (card a8v).
- [ ] `chio trust serve` with receipt append or cluster replication enabled
  and no `--trusted-kernel-key` refuses to start: `EmptyTrustSet` (card
  a8ab).
- [ ] `chio api protect` with `--declared-replicas` above 1 refuses to
  start: `handle_store_single_replica_only` (card a8n).
- [ ] A handle database that cannot be opened, or is of another schema,
  stops the sidecar (card a8n).
- [ ] A handle lifetime outside 30 to 900 seconds stops the sidecar
  (card a8a; cutover notes, section 3).
- [ ] A sidecar credential set both in the environment and by file refuses
  to start (card a8h-2, ruling 4).
- [ ] A subject seed file readable by group or other is refused before it is
  read (card a8a-6).
- [ ] A signing seed file given as the MCP edge's federation derivation
  secret is refused (card a8f).
- [ ] A runtime admission hook with a configuration artifact and no trusted
  verifier keys cannot be constructed (card a8r).
- [ ] A guard module with no pinned signer does not load (cutover-wave-items,
  Sigstore item (c)).
- [ ] A trust file that lists one key under `federation_policy_keys` and
  another role is refused (card a8q).
- [ ] A key-log policy with an empty `artifact_time_public_keys` map is
  refused (CHIO-PQ-1 section 9.11).
- [ ] A key-log policy for the ExemptJws or ExemptDsse role is refused
  (CHIO-PQ-1 section 11, key log item 1).

These refuse at use, not at startup. A process starts with them in place:

- An empty trusted signer set loads and refuses every artifact of its kind
  (card a8q; section 6).
- A seal under a delegation with an empty or out-of-scope set, or under a key
  with no delegation, is refused at verification (CHIO-PQ-1 section 7.2;
  card w2a).
- A broker adapter certificate that does not match the pin, or has expired,
  fails the handshake (cards a7b and a7d).
- A key enrolled for one role never verifies an artifact of another role
  (CHIO-PQ-1 section 8).

## Receipt trust on the trust service

Card a8ab, on `main` once it merges. A stored tool receipt counts only when
its kernel key is in the trust service's current `--trusted-kernel-key` set.

- Receipt append and cluster replication refuse, before storage, a receipt
  whose kernel key is not in the set. The signature is verified under the
  enrolled key, not under the key the receipt embeds.
- Every consumer filters by the current set at query time. A kernel
  removed from the set drops out of every later report. Receipts stored
  under keys outside the set, including those stored before this change,
  are excluded with no migration.
- Before the behavioral feed or a checkpoint is signed, each included
  receipt's signature is verified again under its trusted key.
- The SCIM deprovision path no longer writes a kernel receipt.
