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

- Every Chio role signing key is ML-DSA-87. It is stored only as its 32-byte seed
  (card w1a; security-properties section 2).
- TLS private keys from `chio pki` are the 54-byte seed-only PKCS#8 form
  (card a7b section 3). They are TLS keys only and never sign a Chio
  artifact (card a7b section 6).
- Each role key is enrolled for exactly one role. A key enrolled for one role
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
- `chio key generate --role <ROLE> --out <PATH>` generates a role-key seed
  file (card w8k). `--role` takes a role name from CHIO-PQ-1 section 8 in
  `snake_case` (for example `receipt`, `capability`, `checkpoint`,
  `key_log_operator`), or `key_log_bootstrap` for the bootstrap
  key. Any other value is refused (card w8k).
- `generate` never creates the parent directory and never overwrites. An
  existing path, including a dangling symlink, is refused with
  `refusing to overwrite <path>`. The file is created with mode 0600. The
  command prints `key_id`, `binding`, `public_key` and `seed_file`, never the
  seed (card w8k).
- Every Chio signing seed file has one form, one line of ASCII (card w8k):

  ```
  chio-seed.v1 <binding> <64 lowercase hex>
  ```

  The binding is a role name or `key_log_bootstrap`. It is a label, not key
  material. It stops a seed from being loaded into another role's slot. The
  parser is exact: CRLF, a trailing space, upper-case hex, a second line or a
  missing newline is refused as malformed (card w8k).
- For `chio key` operations that take a seed directly, pass its file path.
  No `chio key` command takes a seed from an argument value, an environment
  variable or standard input. A seed file with any group or other mode bit,
  a symlink, more than one link or another owner is refused before a byte is
  read (card w8k).
- No process creates a signing key at startup. A missing seed file is a
  `MissingSeed` refusal that names the `chio key generate` command (card
  w8k; section 7).
- `chio key show --seed-file <PATH>` prints a seed file's `key_id`,
  `binding` and `public_key`. `chio key show --public-key <pk1.>
  [--keyring-config <PATH>]` prints a public key's `key_id`, and with
  `--keyring-config` the log's role and the key's status at the head
  (card w8k).
- `chio key` runs on Unix hosts only. On any other host every `chio key`
  command exits 2 (card w8k).

### 1.2 Rotation and revocation of role keys

Each key log serves exactly one role (CHIO-PQ-1 section 11, key log item 1).
The key-log events are closed (CHIO-PQ-1 section 11; card w2a;
PROTOCOL section 4.6):

| Event | Authorised by | Sealed | Effect |
|---|---|---|---|
| `Genesis` | Bootstrap key authorization | No | Creates the log at size 1 after verifying operator enrolment. |
| `Rotate` | Old-key and new-key key authorizations | No | The new key becomes `Pending`. A witnessed activation commit makes it `Active`. |
| `AbortRotation` | Both the active and the pending key, or the recovery quorum | No | The pending rotation ends. |
| `Retire` | Active-key key authorization | No, provisional | The named key becomes `Retired`. |
| `Revoke` | Active-key key authorization | No, provisional | The named key becomes `Revoked`. |
| `Suspend` | Recovery quorum only | No | The active key becomes `Suspended`. |
| `Recover` | Recovery quorum, a new-key proof of possession and a witnessed activation commit | Yes | A new key becomes `Active`. The replaced key becomes `Revoked`. |

**Bootstrap order (K7).** Pin the cold root independently. Before accepting
the first entry, verify the following in order.

1. Check the role and derive the log id from the canonical unsigned Genesis
   body. Genesis does not carry a log id.
2. Verify the cold root's operator enrolment against the derived id and
   the policy's `bootstrap_key`. This statement lives outside the log.
   It has no enrolment position and adds no leaf.
3. Verify the bootstrap slot signature over `event_body_hash` under the
   enrolled bootstrap key. Only then accept Genesis at tree size 1.

Stop if trust is missing or revoked, if the role, key or log id differs,
or if identities are duplicated. The checkpoint operator must use a
distinct key.

- A leaf key is enrolled by the operator key (`Genesis`, bootstrap slot). It
  is rotated with old-key and new-key key authorizations and no seal. There
  is no operator co-signature on a rotation (CHIO-PQ-1 section 7.2; card
  w2a).
- The bootstrap slot is signed by the policy's bootstrap key, seed binding
  `key_log_bootstrap`. That key is the operator key that the cold root
  enrols (card w2a, item B2, `chio.seal.operator-enrolment.v1`). It is
  distinct from the KeyLogOperator key that signs the key-log heads, and the
  policy refuses the same key in both places (card w8k, steward ruling K1).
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
- A seal key is revoked by the cold root. A verifier refuses its seals made
  after the revocation's position (CHIO-PQ-1 section 11, delegations
  item 5).
- A root-signed TLS leaf lives at most 7 days. Chio PKI has no revocation
  list, so a short life is the only revocation (card a7b section 4).
- A pinned self-signed leaf is revoked by changing the pin (card a7b
  section 4).

**Appending an event.** Authorizers often sit on different hosts, and the
members of a recovery quorum always do. So each event takes three steps:
prepare, authorize on each authorizer's host, then append. Every step checks
again what the step before it did (card w8k).

1. Prepare, on the log host:
   `chio key <event> --keyring-config <PATH> [event options] --out <EVENT.json>`.
   It builds the unsigned event body at the next position of the local log
   and writes a prepared-event file (`chio.key-log.prepared-event.v1`, mode
   0644, public). It prints the `event_body_hash` and signs nothing
   (card w8k).
2. Authorize, on each authorizer's host:
   `chio key authorize --event <EVENT.json> --policy <POLICY.json> --slot <SLOT> --seed-file <PATH> [--authorizer-id <ID>] --out <AUTH.json>`.
   `--policy` is the public `chio.key-log.policy.v1` document. Before it
   signs, it refuses a prepared event for another log, a recomputed
   `event_body_hash` that differs, a slot the operation does not take, a
   seed whose binding is not the slot's binding, and a seed whose key is not
   the slot's key. It writes one detached authorization
   (`chio.key-log.detached-authorization.v1`) (card w8k).
3. Append, on the log host while the owning service is stopped:
   `chio key append --keyring-config <PATH> --event <EVENT.json> --authorization <AUTH.json>... [--provision]`.
   It takes the single-writer lock and refuses if a service holds it. It
   refuses a stale prepared event and never rebases it. Replay runs every
   authorization rule before anything is written. `--provision` is required,
   and only accepted, for a `Genesis` on a store that does not exist. It
   prints `appended sequence=<n> checkpoint=<hash> stage=pending` and exits
   3: the event is durable but not witnessed (card w8k).
4. `chio key witness --keyring-config <PATH>` collects witness signatures on
   the head checkpoint. For a `Rotate`, or a `Recover` whose seal is present,
   it then writes the activation commit. It exits 0 at `witnessed` or
   `activated`, and 3 below the threshold (card w8k).
5. `chio key status --keyring-config <PATH>` prints each key's id, status
   and positions, marks each `Revoke` and `Retire` `provisional` or
   `sealed`, and prints the head stage (card w8k).

| Command | Event | Event options | `--slot` values |
|---|---|---|---|
| `chio key enrol` | `Genesis` | `--public-key <pk1.>`; `--verify-until` optional | `bootstrap` (binding `key_log_bootstrap`) |
| `chio key rotate` | `Rotate` | `--public-key <pk1.>` of the new key | `old-key` and `new-key` |
| `chio key abort-rotation` | `AbortRotation` | none | `old-key` and `new-key`, or `recovery` up to the threshold |
| `chio key retire` | `Retire` | `--key-id <hex>` of a non-active key | `active-key` |
| `chio key revoke` | `Revoke` | `--key-id <hex>` of a non-active key; `--reason` | `active-key` |
| `chio key suspend` | `Suspend` | `--reason` | `recovery` up to the threshold, nothing else |
| `chio key recover` | `Recover` | `--public-key <pk1.>` of the replacement | `recovery` up to the threshold, and `new-key` |

Source: card w8k, event table. Until the seal delegation id lands (section
2.3), `chio key witness` on a `Recover` prints
`recover waits for a seal: SealDelegationUnavailable` and exits 3
(card w8k).

- Exit codes for every `chio key` command: 0 done, 1 refused, 2 usage, 3
  appended but not yet witnessed (card w8k).
- Each signature a command makes prints one line:
  `signed schema=<schema id> body_sha512=<128 hex> key_id=<64 hex> role=<role name | any-role>`.
  A command that signs nothing prints `signed nothing` (card w8k).
- `append` and `witness` sign the checkpoint, the pending enterprise receipt
  and the activation commit with the KeyLogOperator seed named by the
  keyring configuration's `operator_seed_file_path` (card w8k).
- The trust service's seed-file authority has no admin rotation route. It
  answers 409 and points to `chio key rotate`. The keyring-backed authority
  keeps its live admin rotation route (card w8k).

These are separate command examples from card w8k. Replace `pk1....` with
the public key printed by the corresponding generation command. The
cold-root ceremony remains pending (section 3.2).

```
# New role key (on the host that will hold it)
chio key generate --role receipt --out /etc/chio/seeds/receipt.seed
# Prepare Genesis on the log host
chio key enrol --keyring-config receipt-log.json --public-key pk1.... --out enrol.json
```

Obtain and verify the cold-root enrolment for the derived log id and
bootstrap key before proceeding. Stop if it cannot be verified.

```
chio key authorize --event enrol.json --policy receipt-policy.json --slot bootstrap --seed-file bootstrap.seed --out enrol.bootstrap.json
chio key append --keyring-config receipt-log.json --event enrol.json --authorization enrol.bootstrap.json --provision
chio key witness --keyring-config receipt-log.json
```

For a log that already has a verified operator enrolment:

```
# Rotate: old and new key holders each authorize; no operator co-signature
chio key generate --role receipt --out /etc/chio/seeds/receipt.next.seed
chio key rotate --keyring-config receipt-log.json --public-key pk1.... --out rotate.json
chio key authorize --event rotate.json --policy receipt-policy.json --slot old-key --seed-file /etc/chio/seeds/receipt.seed --out rotate.old.json
chio key authorize --event rotate.json --policy receipt-policy.json --slot new-key --seed-file /etc/chio/seeds/receipt.next.seed --out rotate.new.json
chio key append --keyring-config receipt-log.json --event rotate.json --authorization rotate.old.json --authorization rotate.new.json
chio key witness --keyring-config receipt-log.json
# then point the kernel's receipt seed at receipt.next.seed and reload (w3a atomic reload)
```

For an emergency suspension, prepare the event on the log host. Send the
prepared file to each quorum member for authorization on their own host:

```
chio key suspend --keyring-config receipt-log.json --reason "suspected compromise" --out suspend.json
# Example for one recovery member
chio key authorize --event suspend.json --policy receipt-policy.json --slot recovery --authorizer-id r1 --seed-file r1.seed --out suspend.r1.json
```

### 1.3 Kernel

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Receipt epoch key | Receipt | ML-DSA-87 | Kernel (CHIO-PQ-1 section 9.1) | `chio key generate --role receipt` (card w8k) | Key-log events (section 1.2) |
| Checkpoint key | Checkpoint | ML-DSA-87 | Kernel, a separate key from the receipt key (CHIO-PQ-1 section 9.4) | `chio key generate --role checkpoint` (card w8k) | Key-log events |
| Finding-pool receipt key | FindingPool | ML-DSA-87 | Kernel, `finding_pool_receipt_authority` (CHIO-PQ-1 section 9.6) | `chio key generate --role <role>` (card w8k) | Key-log events |
| Dispatch key | Dispatch | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.2). It is never a Receipt key. | `chio key generate --role dispatch` (card w8k) | Key-log events |
| Bilateral DSSE key | ExemptDsse | ML-DSA-87 | Kernel, a dedicated key new for every kernel (CHIO-PQ-1 section 9.28) | `chio key generate --role exempt_dsse` (card w8k) | Key-log events. Treaty epoch records and trust bundles list it (CHIO-PQ-1 section 9.28). |

- In the "Generated by" cells of sections 1.3 to 1.8, `<role>` is the
  Role column's name in the `snake_case` form `--role` takes, and every
  command also takes `--out <PATH>` (card w8k).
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
| Capability authority key | Capability | ML-DSA-87 | `--authority-seed-file` for the seed-file backend (card w8k section 3.3) | `chio key generate --role capability` (card w8k) | Key-log events (section 1.2) |
| Trust-service attestation key | TrustServiceAttestation (reports, credit records and liability-market records; CHIO-PQ-1 section 9.36) | ML-DSA-87 | Trust service, separate from the Capability authority key. Pending: how the service loads this key | `chio key generate --role trust_service_attestation` (card w8k, CHIO-PQ-1 section 8) | Key-log events |
| Revocation key | Revocation | ML-DSA-87 | Trust service, a dedicated key that is not the authority key (CHIO-PQ-1 section 9.7) | `chio key generate --role <role>` (card w8k) | Key-log events. Partners pin it by `KeyId` (CHIO-PQ-1 section 9.7). `TODO(pq-code)`: specified, not built. |
| Cluster peer key | ClusterPeer | ML-DSA-87 | Each cluster node (CHIO-PQ-1 section 9.18) | `chio key generate --role <role>` (card w8k) | Key-log events |

- Peer requests carry the signature in a bounded body envelope (card a8j).
- The trust service also holds the trusted signer sets of section 6.

### 1.5 Sidecar (`chio api protect`)

| Key or secret | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Listener TLS key | None (X.509) | ML-DSA-87 with `--tls-profile chio`; P-384 with `--tls-profile public` | `--tls-key` (card a7c) | `chio pki issue-leaf` or `chio pki public-csr` (card a7c section 3) | Re-issue (section 1.2) |
| Authority signing seed | Pending: role table | ML-DSA-87 | Authority seed file; templates mount it as the `chio-authority-seed` secret (card a8h-2) | `chio key generate --role <role>` (card w8k), once the role table names the role | Pending: role table |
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
| Host broker authority key | Dispatch (`chio.broker-authority-response.v1`, `chio.broker-register-attempt-authorization.v1`); pinned as `authority_public_key`, and not the capability seed (card role-table-ruled, section 6) | ML-DSA-87 | The chio-cli host's `native_broker.authority_seed_file` (card role-table-ruled, section 6) | `chio key generate --role dispatch` (card w8k) | Pending: as section 1.3 |

- The broker's client to third-party destinations uses the External profile
  and holds no client key (card a7d section 1).
- The broker daemon's sealed identity key signs the broker's receipts,
  audit comparisons, authority requests and privileged audit challenges
  under SecretBroker. The external audit runner signs
  `chio.broker-audit-runner-authorization.v1` under AuditRunner, pinned as
  `trusted_audit_runner` (card role-table-ruled; CHIO-PQ-1 sections 9.29
  and 9.32).

### 1.8 Federation node

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Federation identity key | FederationIdentity | ML-DSA-87 | The organisation (CHIO-PQ-1 section 9.23) | `chio key generate --role <role>` (card w8k). `chio evidence federation-policy create` prints the signer key (card a8q). | Key-log events. Own keys stay trusted after rotation for the delegation policy (CHIO-PQ-1 section 9.23). |
| Roster member key | QuorumMember | ML-DSA-87 | A roster member, distinct from every kernel key (CHIO-PQ-1 section 9.20) | `chio key generate --role <role>` (card w8k) | A roster rotation retires a removed member's key id (MASTER-PLAN section 5.3; card w2d) |
| Epoch anchor key | EpochAnchor | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.21) | `chio key generate --role <role>` (card w8k) | Key-log events |
| Slot anchor key | SlotAnchor | ML-DSA-87 | Pending: role table (CHIO-PQ-1 section 9.22) | `chio key generate --role <role>` (card w8k) | Key-log events |

- An anchor key that is also a member key of a verified roster is refused
  (card w2d, trust store).

### 1.9 Release builder

| Key | Role | Algorithm | Where it lives | Generated by | Rotated or revoked by |
|---|---|---|---|---|---|
| Release builder key | ReleaseBuilder | ML-DSA-87 | A KMS key that only the tagged release workflow can use (CHIO-PQ-1 section 9.24) | Pending: KMS account (OWNER-QUESTIONS item 17; MASTER-PLAN section 2, row 6) | Enrolled in the project key directory (CHIO-PQ-1 section 7.4). Pending: rotation, Phase C release cards. |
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
| Key-log recovery quorum | Independent quorum member keys for key-log events | KeyLogRecovery (pending registry review) | CHIO-PQ-1 section 9.12 |
| Authority recovery root | Pinned offline key for authority recovery | AuthorityRecovery (pending registry review) | Card w3a, CR-7 |
| Operator | Operator key, ML-DSA-87, may be in a KMS or HSM. It is the key-log bootstrap key; its seed binding is `key_log_bootstrap`, not a role (card w8k) | None stated | CHIO-PQ-1 section 7.2 |
| Local operator | Configuration signing keys | OperatorConfig | CHIO-PQ-1 section 9.26 |
| Approver of a consequential action | Governance key | GovernanceAuthority | CHIO-PQ-1 section 9.25 |
| Agent, passport holder or vendor | Subject identity key | Subject | CHIO-PQ-1 section 9.19 |
| MCP edge (`chio mcp serve-http`) | Derivation secret, not a signing key | None | card a8f |

- The operator key is enrolled under the cold root by a
  `chio.seal.operator-enrolment.v1` statement (B2), registered at the body
  freeze (CHIO-PQ-1 section 3.1). `TODO(pq-code)`: its body, from the
  freeze. A direct pin of the bootstrap key alone cannot establish the
  cold-root enrolment required by section 1.2.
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
  key (card a8a-6). `chio key generate --role subject --out <path>` creates
  a subject seed file (card w8k).
- The MCP edge's `--identity-federation-seed-file` holds a typed 32-byte
  derivation secret with the prefix `chio-federation-secret-v1:`. The edge
  creates it with mode 0600 if it is missing and refuses a signing seed file
  (card a8f).

### 1.11 The two classical keys

Chio holds exactly two classical private keys and signs no Chio-native
artifact with either of them (CHIO-PQ-1 section 16):

- the P-384 leaf keys of browser-facing listeners (register row 12);
- the secp256k1 chain-account key that signs `release` and `anchor`
  transactions (register row 1).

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

For checkpoint seals, verify the log id on the grant and revocation against
the trusted key log and the checkpoint. Verify the revocation digest against
the complete original grant wrapper. Release-seal statements omit log id
and position. Never apply a revocation by key alone.

Before sealing a receipt checkpoint, verify its `receipt_key_log` against
the latest trusted, witnessed local Receipt head. Both signatures must
cover its log id, checkpoint hash and positive tree size. When replaying
history, prove this exact coordinate. A receipt count or a newer head
cannot fill a gap. Refuse a position before the grant, at or after
revocation, or beyond the artifact anchor. Keep archive promotion disabled
until the reviewed implementation passes these checks.

### 2.3 Until the delegation id lands

A seal key is delegated by a `chio.seal.key-delegation.v1` statement (B1),
registered at the body freeze (CHIO-PQ-1 section 3.1). `TODO(pq-code)`: its
body, from the freeze. Until it is built:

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
- `TODO(pq-code)`: the bodies of `chio.seal.key-delegation.v1` (B1) and
  `chio.seal.operator-enrolment.v1` (B2), from the body freeze.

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
| Cluster peers | Chio | `MLKEM1024` only | CHIO-PQ-1 section 14 |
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
- Once card a7i lands, the `--ready-http` readiness probe of the
  reference-runtime systemd units moves to the web listener's `/health`
  over TLS (plan steward, 2026-12-12).
- Register row 22 states the residual: on the bearer read routes, an
  attacker who can forge the classical certificate in real time can read and
  replay the bearer (MASTER-PLAN section 7, row 22).
- SCIM create and delete stay on the control listener. An external identity
  provider cannot reach them (OWNER-QUESTIONS item 12).

#### Trust web deployment checks (A7I draft)

Keep rollout on hold until the listeners, deployment assets and clients
pass together. The supervisor at `50fc5f0c5b` rejects the old plain HTTP
probe before launching `trust serve`. Deployment candidate `27c2bf5d24`
moves the reference unit to `https://127.0.0.1:8942/health`. The URL
check requires HTTPS, the exact path `/health` and no query string.
It cannot establish which service answers the probe.

The unit binds control to loopback on 8940 and web on 8942. Check that
the web certificate covers the IP address `127.0.0.1`. A DNS name of
`localhost` alone is insufficient. The unit supplies `web-ca` through
`CHIO_TLS_EXTRA_ROOTS` to the supervisor and unsets it for the service
process. Verify both the probe's trust chain and the service's separate
trust configuration. The unit advertises a loopback origin. Remote
clients need a reachable HTTPS origin with a matching certificate.

| Deployment surface | Candidate configuration | Acceptance check |
| --- | --- | --- |
| `deploy/docker/chio-trust-serve.sh` | For TLS, pass the four web settings below together. Leave web disabled when unconfigured. | Inspect the executed arguments with web disabled and with two distinct certificate pairs. Require exit 64 for invalid combinations. |
| `deploy/docker/Dockerfile` | Declare 8942 beside 8940 for the trust image. | Verify the intended port mapping separately. An exposed port alone does not start or publish the listener. |
| `deploy/reference-runtime/systemd/chio-trust-control.service` | Configure web TLS and point `security supervise --ready-http` at the web listener's HTTPS `/health`. | Verify the certificate for the probe hostname. Reject plain HTTP without fallback. A deployment with web disabled cannot use this probe. |
| Dashboard and SDKs | Use the reachable web origin. | Check the [six authorized reads](../security/http-transport.md#trust-service-listeners), tenant isolation and a 404 for control-only paths. |

Treat `--web-listen` as a bind socket. Give clients the HTTPS origin
from `--web-advertise-url`. Check reachability from a client, then verify
that issuer metadata, wallet endpoints and signed verifier identities
use this origin. Keep cluster addressing on `--advertise-url`. A healthy
listener alone does not show that the receipt snapshot is ready. Check
`receiptQuerySnapshot.state` before querying.

The candidate Docker entry script `deploy/docker/chio-trust-serve.sh` reads
`CHIO_WEB_LISTEN`, `CHIO_WEB_TLS_CERT`, `CHIO_WEB_TLS_KEY` and
`CHIO_WEB_ADVERTISE_URL`. It refuses with exit 64 when (card a7i section 3):

1. one of `CHIO_WEB_TLS_CERT` and `CHIO_WEB_TLS_KEY` is set without the
   other, or either is set without `CHIO_WEB_LISTEN`;
2. both listeners are enabled and only one certificate pair is supplied;
3. the two certificate paths name the same file, including a symlink alias;
4. `CHIO_WEB_LISTEN` is set without `CHIO_WEB_ADVERTISE_URL` or the
   advertised URL is supplied without a listener.

Keep the control TLS profile set to `chio`. The candidate rejects
`CHIO_TLS_PROFILE=public` on control. Do not use the demo or explicit
plaintext cases as evidence for the TLS deployment.

At `27c2bf5d24`, `scripts/tests/chio-trust-serve.test.sh` checks the
entrypoint arguments and reference unit text. Confirm the effective
arguments on the running service separately. The script sets the verifier
database and passport status file under `/var/lib/chio/`. The reference
unit uses `/var/lib/chio-trust-control/`. Check that the intended service
identity can access the correct persistent directory after restart.

| Docker setting | CLI option | Example value |
| --- | --- | --- |
| `CHIO_WEB_LISTEN` | `--web-listen` | `0.0.0.0:8942` |
| `CHIO_WEB_TLS_CERT` | `--web-tls-cert` | `/run/chio/web-chain.pem` |
| `CHIO_WEB_TLS_KEY` | `--web-tls-key` | `/run/chio/web-key.pem` |
| `CHIO_WEB_ADVERTISE_URL` | `--web-advertise-url` | `https://receipts.example.com` |

For web startup, verify that an unavailable passport verifier, OID4VP
or revocation store stops startup. Remove a test store after startup
and require 503 from affected reads without recreating it. Check that
status resolution can read while a separate writer holds a transaction.
Keep these checks separate from the TLS readiness probe.

The read-only oracle candidate `dcc65a8d49` separates startup initialization
from request handling. In `crates/trust/chio-revocation-oracle/tests/sqlite.rs`,
`read_only_never_creates_or_stamps_a_database` checks missing and empty
databases. `read_only_replays_during_a_write_and_refuses_mutations` checks
the last committed root during an uncommitted deletion, rejection of
direct writes and refusal before a mutation callback runs. At the HTTP
boundary, `web_get_routes_never_create_a_store` checks the missing oracle
first. Require 503 with `trust_web_store_unavailable: passport_revocation`
and no replacement file. Then check the four verifier reads independently.

#### Candidate test coverage

These tests are present in source at `50fc5f0c5b`. Confirm their
execution on the integrated build and test the deployed unit separately.
CLI paths below start at `crates/products/chio-cli/src/cli/`. Service
paths start at `crates/platform/chio-control-plane/src/trust_control/service_runtime/`.

| Source | Test | Evidence to check |
| --- | --- | --- |
| CLI `security_supervise.rs` | `ready_probe_against_plain_http_is_refused` | Reject the unit's old HTTP URL and accept the example HTTPS URL in argument validation. This test opens no connection. |
| CLI `dispatch/trust.rs` | `trust_serve_web_listen_needs_an_advertise_url`, `trust_serve_web_listen_without_a_certificate_is_refused` | Require a web origin and reject implicit plaintext. Explicit proxy mode does not relax the supervisor's HTTPS rule. |
| Service `init/tests.rs` | `three_listeners_negotiate_their_profiles`, `no_web_listen_binds_two_listeners`, `web_bind_failure_is_a_startup_error` | Check TLS profile negotiation on all three listeners, the two-listener configuration and a failed web bind. |
| Service `init/tests.rs` | `missing_web_store_configuration_refuses_startup` | Missing passport verifier configuration must stop startup. Check unavailable OID4VP and revocation stores separately. |
| Service `router_tests/passport_revocation_feed.rs` | `web_get_routes_never_create_a_store`, `status_resolve_holds_no_write_lock` | Check 503 and no file recreation on five reads after removal. Check status resolution with a competing writer separately. |
| Service `router_tests/listener_split_tests.rs` | `dashboard_is_served_on_web_only`, `every_route_not_marked_web_is_404_on_the_web_router` | Only web serves the dashboard. Excluded paths must return 404. |
| Service `router_tests/receipt_query_snapshot_tests.rs` | `receipt_query_with_a_bearer_works_on_web` | Receipt query returns 200 with the fixture bearer and 401 without it on both routers. Check tenant isolation separately. |

#### Passport wallet checks

Before enabling the [wallet commands](../reference/AGENT_PASSPORT_GUIDE.md#remote-wallet-routing-proposed-listener-split),
check the following test cases against the integrated CLI. These names
come from candidate `5cf05b6e46` under `crates/products/chio-cli/`.
They describe test coverage only.

| Source | Test | Expected observation |
| --- | --- | --- |
| `tests/passport_wallet.rs` | `web_url_is_a_leaf_option`, `issuance_token_is_local_only` | Only the five documented commands accept the web option. Token export stays local. |
| `tests/passport_wallet.rs` | `web_rejects_each_control_setting_before_io`, `web_rejects_local_registries_and_saved_tokens_before_io` | Mixed settings fail before opening missing inputs. |
| `tests/passport_wallet.rs` | `web_rejects_ambient_token_before_opening_external_roots` | For metadata with both an inherited control token and a missing external root file, report the wallet conflict first. |
| `tests/passport_wallet.rs` | `web_refuses_control_pins_and_inherited_control_configuration` | Reject explicit current or historical authority pins and inherited control settings. |
| `tests/passport_wallet.rs` | `missing_external_roots_stop_help_parse_errors_and_ordinary_commands` | An unreadable configured `CHIO_TLS_EXTRA_ROOTS` file still stops help, parse errors and ordinary commands with exit 2. |
| `tests/passport_wallet.rs` | `control_status_resolve_requires_authentication_before_connecting`, `web_requires_https_even_on_loopback_before_io` | Refuse unauthenticated control status and plaintext web URLs. |
| `src/passport/wallet/tests.rs` | `rejects_metadata_substitutions_and_wrong_format_before_code`, `bearer_only_reaches_credential_once_and_requests_match_local_shapes` | Reject a substituted endpoint before disclosing the code. Check bearer placement and request counts in the accepted exchange. |
| `src/passport/wallet/tests.rs` | `failures_never_redirect_replay_or_echo_secrets`, `public_status_encodes_one_segment_without_bearer` | Refuse redirects and replay, keep secrets out of errors and send no bearer on public status. |
| `src/passport/wallet/tests.rs` | `web_status_binds_requested_id_and_validates_state_even_when_missing`, `required_lifecycle_accepts_only_the_presented_passport_and_subject` | Check the requested ID even on a missing record, reject subject swaps and deny missing status when active lifecycle is required. |

The CLI tests above use missing files to check ordering. The exchange
tests use a loopback mock. Use the following checks for the separate
HTTPS integration step.

#### Split HTTPS wallet tests

At `0f138821ca`, three cases in `crates/products/chio-cli/tests/passport.rs`
use `tests/passport/wallet_service.rs` in the same crate. The fixture
starts a trust service on separate loopback ports and generates a
temporary web CA using OpenSSL. Confirm the runner can bind loopback
and has `openssl` on its path. Keep these temporary roots out of
deployment configuration.

1. Check each listener with its intended client. The control client
   uses the Chio root. The External client reads issuer metadata with
   the web root. Keep each profile fixed and swap only the root.
   Require connection failure in both directions.
2. Check the CLI environments separately. The control command receives
   `--control-tls-root` and a deployment credential with all caller
   scopes. Check least privilege separately. The web command
   starts with a cleared environment and uses `CHIO_TLS_EXTRA_ROOTS`
   for the fixture web CA. Its explicit `--web-url` selects the issuer.
3. Require a result for each named case on the reviewed build.

| Test | Expected observation |
| --- | --- |
| `passport_issuance_remote_roundtrip_uses_public_metadata_and_remote_registry` | Metadata and the control-issued offer identify the web issuer. Redemption returns the expected credential format and subject. |
| `passport_oid4vci_remote_metadata_and_fail_closed_profile_validation` | Check the advertised credential endpoint. Refuse an unsupported configuration, then redeem the same offer with the correct configuration and check the saved subject. |
| `passport_issuance_remote_requires_published_status_and_exposes_public_resolution` | Refuse an offer before publication. After publication, verify the public status URL, active status and the passport ID and resolution URL attached to the credential. |

These cases exercise public status. Separately check authenticated
control status, refusal without anonymous fallback and issuer path
binding. Keep deployment on hold pending reviewed runtime results.
A lockfile update or a successful metadata check cannot establish that
any of these tests ran.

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
  CHIO-PQ-1 section 9.26).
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
| `--trusted-federation-admission-policy-key` (`trusted_federation_admission_policy_keys`) | FederationIdentity, `chio.federation-open-admission-policy.v1` | `chio trust serve`; `chio trust federation-policy upsert` in local mode | Refuses: `federation_admission_policy_trusted_signers_unconfigured` | card a8q; CHIO-PQ-1 section 9.23 |
| `--trusted-federation-policy-key` (`trusted_federation_policy_keys`) | FederationIdentity, `chio.federation-policy.v1` | `chio trust serve`; `chio evidence export` with `--federation-policy-file` | Refuses: `federation_policy_trusted_signers_unconfigured` | card a8q |
| `federation_policy_keys` in the trust file | FederationIdentity, `chio.federation-policy.v1` | The offline bundle verifier. 0 to 64 keys; a key in it may not hold another trust-file role. | Absent or empty refuses a package that carries a federation policy | card a8q; CHIO-PQ-1 section 9.23 |
| `--trusted-passport-verifier-policy-key` (`trusted_passport_verifier_policy_keys`) | Subject, `chio.passport-verifier-policy.v1` | `chio trust serve`; every `chio passport` command that takes `--verifier-policies-file` and stores or applies a registry policy | Refuses: `passport_verifier_policy_trusted_signers_unconfigured` | card a8q; CHIO-PQ-1 section 9.19 |
| `--trusted-model-card-key` (`trusted_model_card_keys`) | OperatorConfig, `chio.weights.model-card.v1` | The bind path that has no policy file | Refuses: `model_card_trusted_signers_unconfigured` | cutover-wave-items, Sigstore item (a) |
| `--trusted-bedrock-iam-principals-key` (`trusted_iam_principals_keys`) | OperatorConfig, `chio.bedrock.iam-principals.v1` | The host binary of the Bedrock adapter | Refuses before any file is read | card a8s |
| `--trusted-guard-module-key` (`trusted_guard_module_keys`) | GuardModule, `chio.wasm-module.v1` | The guard host | Refuses: `guard_module_trusted_signers_unconfigured`. A guard with no pinned signer does not load. | cutover-wave-items, Sigstore item (c) |
| `--trusted-deployment-approval-key` | GovernanceAuthority, `chio.web3.deployment-promotion-approval.v1` | `chio web3 deployment-approval verify` | Refuses before the approval file is opened: `deployment_approval_trusted_signers_unconfigured` | cutover-wave-items, CR-8 |
| `--trusted-kernel-key` (repeatable) | The kernel keys whose tool receipts the trust service accepts. The service's own authority key is in the set only if listed. | `chio trust serve`: receipt append (`POST /v1/receipts/tools`), cluster replication, and every receipt consumer (receipt analytics, shared evidence, the behavioral feed, underwriting input). `chio trust receipt checkpoint create` requires the flag too. | Consumers return `TrustedKernelSetEmpty`. A receipt store or cluster replication requires at least one enrolled key at startup (section 7). | card a8ab |
| `--trusted-anchor-kernel-key` (`trusted_kernel_keys`) | The kernel key that signed the bundle's receipt and checkpoint | Pending: a host binary. Card a8u names the flag and adds none, because no binary calls the verifier. | The library refuses every bundle: `anchor_kernel_trusted_signers_unconfigured` | card a8u |
| `trusted_verifier_keys` (runtime admission hook) | OperatorConfig: `chio.runtime.verifier-trust-bundle.v1` | The runtime admission hook. Pending: how a process host loads them (OWNER-QUESTIONS item 8) | Construction fails: `runtime_trusted_verifier_keys_unconfigured` | card a8r; CHIO-PQ-1 section 9.26 |

Destructive admission in `chio-runtime-core` is gated by a
GovernanceAuthority-signed destructive-action approval: a durable single-use
nonce, a closed action-class enum, and expiry at most 15 minutes after
`issued_at` (CHIO-PQ-1 section 9.26; lead ruling). One key signs it; a quorum
is OWNER-QUESTIONS item 22. Until the gate is built, destructive admission
refuses with `DestructiveAdmissionGateUnavailable` (OWNER-QUESTIONS item 19).

Other pins the sources name:

- The federated delegation policy's signer must be one of this
  organisation's own FederationIdentity keys. An empty own-key set is
  refused (CHIO-PQ-1 section 9.23).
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
- [ ] Refuse Genesis if the bootstrap key and checkpoint operator key
  are swapped or identical, the log id or role has changed, or the
  cold-root enrolment is missing or revoked (K7).
- [ ] Reject a key-log recovery authorization signed by the authority
  recovery root, and the converse. Neither a Capability key nor an ordinary
  lifecycle signature authorizes authority recovery (CR-7).
- [ ] Configure a receipt store or cluster replication on `chio trust serve`
  without `--trusted-kernel-key`. Startup must fail with
  `receipt admission and cluster replication require at least one --trusted-kernel-key`
  (card a8ab, `TRUSTED_KERNEL_KEYS_REQUIRED`).
- [ ] Start a reporting kernel with `--control-url` and neither source of
  stable key material. Expect `EphemeralKernelKeyWithControlUrl`. Supply
  both sources and expect `SeedFileWithDurableAdmission` (card a8ab).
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
- [ ] A process whose role seed file is missing refuses to start with
  `MissingSeed` and names `chio key generate --role <role> --out <path>`.
  No process creates a signing key (card w8k).
- [ ] A seed file whose binding is not the role it is loaded for is refused
  (card w8k).
- [ ] A seed file in any other form than `chio-seed.v1`, such as a bare
  64-hex line or 32 raw bytes, is refused as malformed (card w8k).
- [ ] `chio mcp wrap --strict-execution-nonce` without `--kernel-seed-dir`
  refuses (card w8k).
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

### Provision the kernel and enrol its public key

The following checks describe the a8ab implementation branch. Recheck the
key encoding at cutover. The branch takes hex public keys on
`--trusted-kernel-key`. The seed format in section 1.1 is a cutover target.

1. For `chio check`, `chio run`, `chio mcp serve` and `chio mcp serve-http`
   reporting to `--control-url`, choose exactly one source of the receipt
   signing key. Either enable durable admission or supply the global
   `--kernel-seed-file <PATH>` pointing at an existing private file owned by
   the service user, mode 0600. The process host binds its stores to
   `--state` and refuses this override.
2. On `chio trust serve`, repeat `--trusted-kernel-key` for each enrolled
   kernel **public** key. The service never adds its authority key
   implicitly. Never transfer a kernel seed to the trust service.
3. Supply the set to local reports that read stored receipts and to
   `chio trust receipt checkpoint create` too. Without it the local read
   fails before accessing receipts. A service consumer with an empty set
   returns HTTP 409.
4. Before switching stores, preserve any required records externally.
   Card a8ab requires a fresh receipt database for the changed catalog.
   There is no backfill for an old catalog.

### What happens when the set changes

- Append and replication check signatures against enrolled keys before
  storage. Append refuses an unenrolled key or invalid signature with
  HTTP 403.
- Reports filter by the current set. Removing a key excludes its historical
  receipts from later reports without deleting the stored records.
- The behavioral feed and checkpoint builder recheck signatures. One
  untrusted receipt invalidates the entire checkpoint range. A checkpoint
  cannot skip a row to make the range pass.
- The SCIM deprovision path no longer writes a kernel receipt.

### Implementation evidence

These are source references on the a8ab branch at `5e272f204b`. They identify tests to run
when validating a build. They do not establish a passing run.

| Check | Source under `crates/platform/` | Test |
|---|---|---|
| Missing stable key | `chio-control-plane/src/kernel_signing_key_tests.rs` | `control_url_without_a_stable_kernel_key_refuses_to_start` |
| Conflicting key sources | `chio-control-plane/src/kernel_signing_key_tests.rs` | `kernel_seed_file_beside_durable_admission_is_refused` |
| Empty set at startup | `chio-control-plane/src/trust_control/service_types/config.rs` | `append_route_and_replication_refuse_to_start_with_an_empty_kernel_set` |
| Local report without keys | `chio-control-plane/src/trust_control/receipt_admission_tests.rs` | `local_report_without_a_trusted_kernel_key_is_refused` |
| Untrusted row inserted outside admission | `chio-store-sqlite/src/receipt_store/tests/kernel_trust.rs` | `receipt_inserted_directly_under_an_unenrolled_key_is_absent_from_every_consumer` |
| All-or-nothing checkpoint | `chio-store-sqlite/src/receipt_store/tests/kernel_trust.rs` | `checkpoint_range_with_one_untrusted_receipt_is_refused_whole` |
