# Operator notes for the chio-pq-1 cutover

These notes are for people who run Chio. They list what an operator must do,
or must expect, when moving to a release built on the single post-quantum
suite `chio-pq-1`. The normative text is [spec/CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md).

`TODO(pq-code)` marks an option name or behaviour that a card fixes. These
notes describe the target deployment. A candidate revision identifies a
source snapshot, without implying that it has merged or shipped.

## 1. Nothing from an earlier release is read

The suite has no reader for data written under an earlier release, so a new
deployment starts clean:

- **Keys.** Generate independent ML-DSA-87 role keys. Store each role key
  as its 32-byte seed in the [role-bound seed file](pq-deployment.md).
  Keep the SLH-DSA cold root and seal keys separate. A public TLS listener
  may use a P-384 certificate key only for TLS.
- **Key text.** Preserve the exact bytes of `pk1.` public keys and `sig1.`
  signatures. Never trim, re-pad or case-fold text. The decoder checks
  total byte length before the expected label, then canonical unpadded
  base64url including unused bits, decoded length and key validity.
  See `crates/core/chio-core-types/src/crypto/wire.rs` at `4a714068aa` and
  `wrong_label_padding_whitespace_and_case_are_refused` in
  `tests/crypto_wire_bounds.rs` in that crate.
- **Stores.** Receipt, capability, authority and key-log stores from an
  earlier release do not open. Export anything you need to keep before you
  upgrade. The export is not re-importable; keep it as an external record.
- **Capabilities and passports.** Re-issue them. Tokens signed under an
  earlier release do not verify.
- **Configuration.** Remove crypto-floor settings (`pq_required`,
  `allow_hybrid`, `allow_classical`, `crypto_floor`) and any algorithm
  selection. A configuration that contains them is refused at load time.

## 2. TLS

- **Select a listener profile.** For TLS on `chio api protect`, `chio start`
  and `chio mcp serve-http`, set `--tls-cert`, `--tls-key` and an explicit
  `--tls-profile` (card a7c). Choose `chio` for Rust peers using TLS 1.3,
  pure `MLKEM1024` and ML-DSA-87 certificates. Choose `public` for browsers
  and third-party clients using hybrid exchange, WebPKI and a P-384 leaf.
  See [listener profiles](../security/http-transport.md).
- **Trust roots for outbound TLS.** Card a7e specifies the Mozilla roots
  plus an optional PEM bundle at the path in `CHIO_TLS_EXTRA_ROOTS` for
  external clients. The bundle must contain 1 to 64 certificates and fit
  in 2 MiB. A corporate root in the operating system store alone does not
  qualify. Confirm that the deployed client implements a7e before relying
  on this setting.
- **Database links.** The database driver negotiates its default groups.
  It prefers `X25519MLKEM768` but can fall back to a classical group if the
  server offers nothing else, and the negotiated group cannot be checked.
  Reach the database over a private network or a local socket, and run a
  database server built against OpenSSL 3.5 or later so the hybrid group is
  offered. This is boundary-register row 17.
- **AWS SDK links.** The AWS SDK cannot take Chio's TLS configuration. Those
  links use the SDK's own provider. This is boundary-register row 20.
  `TODO(pq-code)`: the negotiated provider and groups, card a7g.
- **Trust service listeners.** `chio trust serve --listen` (the control
  listener) and the internal listener use the Chio profile, so only Chio's
  own Rust processes reach them. Require rejection of `--tls-profile public`
  on control before deployment. At `0f138821ca`, the CLI test
  `trust_serve_refuses_the_public_profile_on_listen` in
  `crates/products/chio-cli/src/cli/dispatch/trust.rs` checks the
  listener configuration. Verify the negotiated profiles separately.
  Add `--web-listen`, `--web-tls-cert`, `--web-tls-key` and
  `--web-advertise-url` if browsers, wallets, third parties or SDK
  receipt-query clients must reach the service. Without it there is no such
  surface.
  - The web listener carries the dashboard, the routes that take no Chio
    credential, and the bearer-authenticated read routes. No operator write,
    admin, kernel-host or metrics route is served there.
  - SCIM provisioning (create and delete user) is an operator write, so it
    stays on the control listener. An external identity provider cannot
    reach it after the cutover.
  - Operator writes forward over control. Public passport challenge
    forwarding uses an authenticated internal peer route (card a7i).
  - Check the [listener tests](pq-deployment.md#candidate-test-coverage)
    and [split HTTPS wallet tests](pq-deployment.md#split-https-wallet-tests)
    against the same build. Keep control settings out of the wallet
    process, including an inherited `CHIO_CONTROL_TOKEN`. Verify both
    directions of the wrong-root check before relying on the split.
  `TODO(pq-code)`: verify the three listeners against the integrated build.
- **Kubernetes admission webhook.** Set both `TLS_CERT_FILE` and
  `TLS_KEY_FILE`. Missing either stops startup with
  `webhook_tls_unconfigured`. The webhook requires TLS 1.3.
  At a8v revision `557792effc`, the tests in
  `sdks/k8s/webhooks/admission_test.go` cover refusal without a certificate
  (`TestRunServerRefusesWithoutCertificate`), rejection of TLS 1.2
  (`TestTLS12ClientIsRefused`) and acceptance of TLS 1.3
  (`TestTLS13ClientIsServed`).

## 3. Tokens and capabilities over HTTP

- **Capability presentation.** A client sends a capability token once, in a
  request body, to `POST /v1/capabilities/present`. The body is an envelope
  with two members, `{"capability": <token object>, "caller_proof": "<proof>"}`.
  The envelope is capped
  at 128 KiB and the token at 64 KiB. It receives a random
  32-byte handle, written `caph1.` followed by 64 lowercase hex characters,
  and sends that handle in `X-Chio-Capability` afterwards. The handle works
  only for the verified source that presented it: the mTLS peer certificate,
  or a proof of possession under the capability's subject key, which is then
  required on every request. A bearer token, API key, cookie or plain session
  does not count. A deployment with neither mutual TLS nor proof of
  possession cannot present a capability, so every unsafe request is denied.
  There is no loopback or development exemption.
  A handle lives at most 900 seconds. It lasts until the token expires or
  until the configured lifetime ends, whichever is sooner. The lifetime
  defaults to 900 seconds. You may lower it to as little as 30 seconds, but
  you may not raise it. In `chio api protect` set `capability_handle_ttl_secs`
  or `CHIO_CAPABILITY_HANDLE_TTL_SECS`. A value outside 30 to 900 stops the
  sidecar at startup. Tokens never travel in headers, and the `chio_capability` query
  parameter is gone.
  Update reverse proxies and gateways that inspected or forwarded the old
  header contents.
- **DPoP and subject proofs** never travel in a header. A client sends a
  per-request proof to `POST /v1/proofs/present`, in the body
  `{"caller_proof": "<base64url of the canonical proof>"}`. It gets `201`
  with `{"proof_handle", "expires_at"}`. The proof handle is `prfh1.`
  followed by 64 lowercase hex characters. It is single use, lives at most
  60 seconds, and is bound to the method, path, query and body digest. The
  next request carries it in the `x-chio-proof-handle` header. In sidecar
  mode the routes are `/chio/proofs/present` and `/chio/proofs/authority`,
  and the proof is in the envelope body.
  - A proof is accepted only for a capability that the same subject key has
    already presented to that process.
  - `GET /v1/proofs/authority` is unauthenticated. A client compares its
    value with its own configured value and refuses on any difference.
  - Configure the replay authority for each client in a file. Pass it with
    `--replay-authority-file` or `CHIO_DPOP_REPLAY_AUTHORITY_FILE`. It has
    no default, and the client commands never fetch it.
  - Run exactly one sidecar replica, including during updates. A local
    SQLite store can preserve handles across restarts but cannot coordinate
    replicas. A second live instance can accept a replay even if the
    declared count is one. `TODO(pq-code)`: verify that a8n refuses
    `--declared-replicas` above one, with or without a handle database.
  - Scripts use two commands. `HANDLE=$(chio capability present ...)` runs
    once. `PROOF=$(chio capability prove ...)` runs directly before each
    request. The request sends `X-Chio-Capability: $HANDLE` and
    `x-chio-proof-handle: $PROOF`. The group is `capability` because
    `chio proof` already names bundle verification.
  - `TODO(pq-code)`: cards a8a-6 and a8i-2 specify these routes and
    commands. They are specified and not yet shipped.
- **Local OAuth.** On a8b (`bc38bb45f2`), enable the embedded authorization
  server with `chio mcp serve-http --auth-local-server`. Its opaque handles
  live in the issuing process. Route a client back to that edge and obtain
  a fresh token after restart or failover. A grant normally requires sender
  binding. The explicit `--auth-allow-unbound-local-tokens` exception works
  only on a loopback listener. The local server publishes no JWKS.
  See the [MCP authorization audit](../security/mcp-edge-authorization-audit.md).
- **Size.** A receipt is about 6 KB and a capability at delegation depth 3 is
  about 25 KB. Raise request-body limits on proxies in front of Chio if they
  are below 256 KiB.

## 4. Keys, seals and evidence

- **One key per role.** Each authority role has its own key. A single-node
  deployment may derive all role keys from one root seed. Production
  deployments use independent keys.
- **Recovery.** Pin separate keys for key-log quorum actions, authority
  recovery, semantic root recovery and flow recovery. Losing the authority
  recovery pin must stop recovery even if the signature would otherwise
  verify. Never substitute a Capability key. See
  `recovery_and_capability_refuse_every_cross_role_signature` and
  `missing_recovery_root_refuses_valid_signature_after_reload` in
  `crates/core/chio-core-types/tests/role_signer.rs` at `9897f9d648`.
- **Cold root.** Before accepting Genesis, derive the log id from its
  canonical unsigned body. Verify the bootstrap key's out-of-log enrolment
  for that id under the independently pinned offline cold root. Check the
  bootstrap signature and accept Genesis at tree size one. Keep a separate
  checkpoint operator key.
- **Key-log inclusion.** At `1bad984995`, check the following cases in
  `crates/security/chio-keyring/tests/` on the reviewed build. Keep the
  [synthetic hash checks](../../spec/vectors/pq/check_leaf_domains.py)
  separate from runtime evidence.
  - In `leaf.rs`, `key_event_leaf_presented_as_a_federation_leaf_fails_inclusion`
    uses a rotation after Genesis. Require acceptance as a key event and
    refusal under each quorum kind or without a domain.
  - In `leaf_domain_matrix.rs`, `same_body_proves_only_its_committed_kind_at_each_index`
    fixes the path at each of four positions. Require all four matches
    and refusal of all twelve ordered substitutions.
  - `interior_node_with_a_valid_sibling_is_never_a_typed_leaf` checks
    that a valid path for a subtree digest cannot turn that digest into
    a leaf body. `changing_body_path_root_or_index_invalidates_membership`
    covers a changed body, sibling or root and an index equal to tree size.
  - Authenticate the checkpoint and verify the required seal separately.
    These tests supply their own roots.
- **Checkpoint sealer.** Run the sealer separately. At sealing, check the
  latest trusted local Receipt log head against the witnessed history.
  Both signatures must cover the same log id, checkpoint hash and positive
  tree size in `receipt_key_log`. Receipt count cannot replace tree size.
  The seal key needs a grant for that specific log. Its valid interval
  includes the grant position and excludes the revocation position.
- **Verification results.** Preserve the exact signed head and its
  consistency proof to sealed history for offline verification. A later
  head or a grant issued after the artifact cannot establish that the
  original checkpoint was covered. The synthetic delegation vectors
  exercise log binding only. Require real signatures, inclusion and
  consistency proofs, cold-root verification and historical revocation
  checks before accepting `archive-verified`. Release seals have a separate
  scope.
- **Revocation.** An unsealed revocation is provisional until the next
  sealed head. For an emergency stop of an active key, use `Suspend`, signed
  by the recovery quorum.
- **Passport revocation feed.** Feed pages stay unsigned. A partner mirror
  verifies the signed root (`chio.trust.passport-revocation-root.v1`),
  replays the leaves, and refuses unless the rebuilt tree equals the signed
  root. Before the cutover the trust service's public authority key signs
  the root. After it, a dedicated key in the Revocation role signs it. So
  partners pin a new key, and the feed names its signer by `KeyId`, not by
  the hex public key. `TODO(pq-code)`: specified, not built (cutover item).
- **Key-log time anchors.** `chio.key-log.artifact-time-anchor.v1` is
  signed by a dedicated key that the key-log policy pins. After the cutover
  that key holds the KeyLogTimeAnchor role. Neither a key-log operator key
  nor the routed signing key can sign an anchor.
- **Mobile.** No Chio key is held in a phone's secure hardware. The host
  application supplies a software seed.

### 4.1 Provision custody before starting a service

The following wave 5 to 7 requirements describe the cutover target.
The source comparisons identify gaps in earlier revisions. They do not
certify a deployment.

- Provision a separate key directory for each process and pin revocation
  roots independently. Missing credentials must stop startup. Never
  generate a replacement kernel authority on demand. Use the shared
  bounded reader that clears its temporary seed buffers after use.
- Enrol the Capability signer externally. Keep only its generation and
  `KeyId` as the signing reference in SQLite and update both atomically.
  Keep AuthorityRecovery offline. A database copy must not confer signing
  authority. At `2949907fc5`, `chio-store-sqlite/src/authority.rs` still
  stores `seed_hex`. Treat old database files and backups as secrets.
- For every checkpoint batch, obtain the current Checkpoint signer and
  independently verify the Receipt log head again. Do this for foreground
  and background writers, including a cache hit. A signer retained across
  rotation cannot establish current authority.
- For a keyring transition, verify the original KeyLogOperator signature
  in a separate sidecar. A distinct Receipt key signs the outer trace,
  which references the canonical inner body. Bind the event and stage on
  first write. On retry, verify stored evidence and return that committed
  result only for the same body. Reject conflicts. Never compare freshly
  generated signature bytes to decide whether an operation already ran.
  At `2949907fc5`, `chio-control-plane/src/keyring_runtime.rs` still uses
  the operator backend for both signatures and compares whole encodings.
- Replay only mediated `Allow` and `Deny` outcomes with verified coverage.
  Keep failures outside that evidence set until native signed failure
  evidence exists.

### 4.2 Configure the secret broker

Pin the route's Capability issuer, the daemon's SecretBroker identity and
the host's Dispatch authority independently. Use separate AuditRunner
credentials. Check the configured route, tenant, destination, audience
and lifetime before execution. The broker role tests at `9897f9d648` in
`crates/core/chio-core-types/tests/role_signer.rs` include
`secret_broker_key_is_refused_for_every_other_role` and
`audit_runner_key_is_refused_for_every_other_role`. They cover role
separation only.

- **Check both audiences.** The daemon's authority request must address
  the pinned Dispatch key. The host's register-attempt authorization must
  address the intended SecretBroker key. Check the response against the
  original request, operation, time and verified authority.
- **Verify the caller.** Require a public-key proof even on loopback.
  Use the verified capability subject as the caller identity. Reject a
  duplicate `callerPublicKey`. Require exactly one Subject key in the
  execute request's `keys` table and recompute its id before checking the
  proof. Never take an issuer, daemon or host pin from that table.
- **Preserve field meanings.** Authorization, payload and control-response
  bytes use bounded arrays of byte values. Respect each field's own
  limit. In particular, `chio-secret-broker/src/authority_ipc.rs` at
  `2949907fc5` limits the control authorization to 65,536 bytes.
  `quotas[].keyId` names a quota, not a cryptographic identity.
- **Reauthorize retries.** Check the current trusted context even for an
  operation already in the ledger. Atomically reserve the authenticated
  request id before dispatch. A retry cannot repeat an effect. Identify
  nested authority and control records by canonical bodies, preserving
  signed evidence separately. Use the approval token body digest defined
  by `chio.governed-approval-token-digest.v2` in card f1-approval and
  verify signatures independently.

### 4.3 Check evidence before relying on it

- **Proof room (P4).** Require a signed trust-root list with 1 to 16 sorted,
  unique `dsse_signer_ids`. Accept only the intersection with independently
  pinned ExemptDsse keys and the exact payload type
  `chio.proof-room.bundle.v1`. Never reuse a ProofBundleIssuer key.
- **Guard reload.** Verify the pinned signer of the `SignedWasmModule`
  and the actual module bytes on every load and reload. An unsigned
  admission report cannot authorize a module.
- **Finding purchases.** Check the FindingPool reservation separately
  from the Subject-signed purchase record. Pin the configured purchase
  authority independently of the buyer. Check both keys' status and
  verify buyer and payer consent independently. Hold acceptance until
  the coordinator, profile, challenge and offline verifier agree.
- **Canary and replication.** Run the canary once against a job authorized
  independently by the market server. Require independent measurements
  at the replication target before attesting. Refuse when unavailable.
  At `2949907fc5` the canary provisions its own row and the market server
  copies the source projection into the target and fills counters with
  zero. Neither qualifies as independent evidence.
- **Protocol adapters.** Accept external provider algorithms only at
  registered protocol boundaries. There is no general EdDSA or ES256
  exception for a Chio signature. Retain the verified identity-provider
  binding or refuse the operation.
- **SDK and webhook checks.** Before a Bedrock call, configure an explicit
  Receipt signer and an independent verifier. If receipt issuance or
  verification fails after the provider acted, record the unresolved
  effect and refuse replay. At Kubernetes admission verify the entire
  delegated capability chain against independent trust. Reject a missing
  parent, cycle or scope expansion. The TLS tests in section 2 do not
  establish these checks.

### 4.4 Native process outcome evidence

The manual review candidate `f90a3a6b6e` checks out the separate source
`f047ae723992c576f23aaa146cf2acb7364f11df`. Review the workflow on the
default branch before any dispatch. Its job requires the upstream repository
and `refs/heads/main`. A draft branch alone cannot run this job. Check
the pinned source and a clean checkout. Keep the review isolated from
untrusted inputs and secrets. Only the lead can authorize dispatch.

Require native Linux x86_64, Docker, a working native cage and temporary
rollback anchors on tmpfs under `/dev/shm`. The candidate uses Ubuntu
24.04. Verify that the privileged discovery test
`privileged_discovery_enforces_identity_filesystem_deadline_and_cleanup`
passed exactly once and the digest of the campaign's `chio-cage-init`
matches the qualified helper. A host refusal or skipped test leaves
the evidence unqualified.

Use the digest-pinned `worker_base` from
`crates/products/chio-cli/tests/fixtures/process-worker-outcomes/provenance.json`
with `examples/reference-swarm/QualificationWorker.Dockerfile`.
Both campaigns invoke `/opt/chio/process-observe-worker.py`. Check the
five input digests in `scripts/review-native-outcomes.py` and require the
actual linux/amd64 image id in both reports.

| Campaign | Launches | Expected terminal evidence |
| --- | ---: | --- |
| Budget | 4 | Absent for every launch |
| Clean exit | 2 | Present for both launches |

Check full enforcement, including Landlock filesystem and network status
and seccomp. Match each prepared target to the built probe digest. Compare
each retained outcome, launch-policy pins file and kernel public key with
the corresponding capture. The recapture script checks each outcome
against the campaign runtime id, provisioned launch-policy keys and
campaign kernel public key. Those inputs come from the same campaign.
Matching them does not establish independent deployment trust. The helper stages six files in the disposable
checkout. Keep raw state and private keys out of logs and uploads.

After capture the reviewer runs each exact test in the `chio` binary
target. These commands illustrate the two checks in the qualified job.
They do not run a campaign.

```sh
set -eu
for test_name in \
  retained_crash_outcomes_bind_actual_launches_without_inventing_exits \
  clean_exit_outcome_verifies_its_actual_launch_exit
do
  cargo test --locked -p chio-cli --bin chio --features real-linux-enforcement \
    "process_host::call_evidence::outcomes::native::tests::${test_name}" \
    -- --exact --format pretty
done
```

The filename `outcomes_native.rs` maps to `outcomes::native`. Require one
named success and a summary of one pass, zero failures and zero ignored
for **each** command. A zero-test exit can look successful. Record the
reviewed source, tool digests, worker base, input hashes, image id and
six fixture digests from the final summary. This review leaves
`m5_acceptance_complete` false. It neither publishes replacement fixtures
nor establishes release qualification.

## 5. Contracts

This section covers the escrow, bond vault and anchor contracts. The
normative text is section 15 of the spec. `TODO(pq-code)`: specified, not
built. Cards c1, c2, c3, c4 and c7 build it.

- **Release keys.** Each escrow and each bond gets its own LM-OTS release
  key. The key signs one release or one settlement, and nothing else.
- **The signed offer.** The operator binds each release key with an
  ML-DSA-87-signed offer. The terms commit to the offer as
  `releaseKeyOfferDigest`, and name the operator's key as `operatorKeyId`.
  The chain does not check the offer.
  - A depositor verifies the offer before funding. It pins the operator
    `KeyId` from its own configuration.
  - A beneficiary verifies the offer before performing. It pins the
    `operatorKeyId` it reads from the terms on chain, and checks that the
    on-chain terms equal the offered terms.
- **Bond allocation.** Match the configured operator to the verified offer
  and finalized vault terms. Reject an operator change for an immutable
  vault. Pin the seller and observer separately. Require authenticated
  evidence for the held amount on the same chain, contract, vault,
  allocation, denomination and finalized snapshot. Reject absent, stale
  or mismatched evidence. Never substitute zero. Historical confirmation
  uses the original pins and terms and must never dispatch the action again.
- **The release secret store.** The operator keeps one store per master
  secret. It records each issued key and the one message each key signs. It
  refuses a database file restored from an earlier copy. A whole-volume
  snapshot restore is not detected, and after any restore every issued and
  unsigned key is abandoned. Those escrows and bonds then return their funds
  after their deadlines. Never restore the store to sign again.
  `TODO(pq-code)`: the command that abandons unsigned keys, card c1.
- **Pause.** Pause blocks creation only. Release, settlement and every
  payment call keep working while the contract is paused.
- **Bonds settle once.** A bond has one settlement. That settlement carries
  the whole slash distribution, for up to 16 beneficiaries. A bond can no
  longer be impaired several times before release.
- **Payees claim.** Settling moves no tokens. It records what each payee is
  owed. Each payee then collects by a separate claim call. Anyone may send
  the call, and it pays only the recorded payee. A payee that cannot receive
  tokens today does not block anyone else, and can claim later. The
  depositor or principal collects the remainder by its own call. Update
  monitoring and reconciliation that expected settlement to move tokens.
- **Signed messages.** Every on-chain message is a Keccak digest with a type
  hash, the chain id and the contract address. `ecrecover`, EIP-712 release
  signing and `permit` are deleted. Approve the token before creating an
  escrow; there is no permit path. The Solana settlement path is deleted.
  The `chio-anchor` Solana memo lane stays (boundary register row 2).
- **Registries.** The identity registry is deleted and not replaced. Remove
  its address and any operator registration step from deployment
  configuration. The root registry is replaced by `ChioAnchorRegistry`.
  Anyone may anchor a checkpoint root there, and a repeat anchor keeps the
  first time. There are no delegate publishers and no on-chain sequence
  check. An anchor proves only when a root was first seen. A verifier also
  needs the ML-DSA-87-signed checkpoint for that root.
- **New deployment.** The contracts change their interfaces. Deploy the new
  contract set.

### Economic anchor checks

Independently pin the EconomicAnchor identity, namespace, key and epoch.
Verify the signed anchor view, state batch and effect dispatch commitment.
The version 2 checkpoint identifies the canonical unsigned batch in its
own domain. Recheck the signed evidence before a single-use atomic
compare-and-swap. Reject a stale predecessor or replay. Concurrent attempts
must have at most one winner.

### Channel reservations and workflow purchases

These are cutover requirements pending implementation and independent
review. The channel funding authority, reservation authority and release
publisher need separate pins. Require both the payer and reservation
authority signatures under their own domains on identical canonical
reservation bytes. Verify the ordered party bindings and replay context.
A missing signature, shared key or substituted payer invalidates the pair.

For a workflow purchase, bind the expected workflow and capability to the
canonical result excluding signatures and sidecars. Check each required
vendor against its independently pinned identity and enforce the full
threshold policy. Reject duplicate, foreign or unpinned signers. Keep the
existing buyer path until positive and negative buyer tests qualify the
replacement.

For a buyer presentation, verify the workflow, grant and complete ordered
receipt set. Independently check every receipt and the common Subject
signature, audience and short-lived verifier challenge. Exercise two
concurrent submissions and replay after restart. At most one may succeed.
Missing durable nonce storage must block acceptance.

### Finding purchases on hold

Before reserve, omit buyer acceptance and payer debit authorization in
turn, including when the parties coincide. Require refusal without a
reservation in both cases. Repeat with a sponsor lacking a mandate.
For admission, substitute a reservation ID, operation or timestamp,
expire each authorization separately and withhold required status
evidence. Require refusal for every variant. Check the independently
pinned FindingPool time evidence separately from the Subject signature
on the purchase. Verify that the original signed evidence survives
reload and offline verification. Keep purchase disabled pending review
of the evidence contract and these tests.


### Proof Room, broker and SDK checks

Keep exact SHA-256 file commitments for the passport and trust roots.
Check authority against separate pins. Supply ExemptDsse and ProofBundleIssuer
keys through separate role-bound private file inputs. Never pass raw secret
values in environment variables.

Use the following regression checks from the fixture verifier at
`e151aa7d4a` as a baseline. Keep the fixture keys isolated from real
trust configuration.

| Check | Existing test | Expected result |
| --- | --- | --- |
| Substitute a bundle-supplied trust root, refresh the hashes and sign again | [`rejects_detached_signature_trusted_only_by_bundle_supplied_roots`](../../crates/products/chio-proof-room/src/tests/core.rs) | `proof-room.signature.signer-untrusted` |
| Remove the manifest reference to the trust roots | [`rejects_detached_signature_without_trust_roots`](../../crates/products/chio-proof-room/src/tests/core.rs) | `proof-room.signature.trust-roots-missing` |
| Compare generated and committed trees, then generate twice | [`minimal_passport_fixtures_are_current` and `minimal_passport_generation_is_deterministic`](../../crates/products/chio-proof-room/tests/minimal_passport_fixtures.rs) | Identical bytes. Leave the ignored fixture writer disabled. |

Before cutover, separately reject empty, duplicate, unsorted or 17-entry
signer lists, the wrong payload type and cross-role key reuse. Require
positive checks at both limits (1 and 16) with independently pinned signers.
Fixture reproducibility alone cannot qualify the new signer policy.

In the joint kernel, adapter and broker
test (W3a, W4 and W5), require exact transport argument integrity. For a
durable operation, verify its evidence and derive identity from its canonical
unsigned body. Exercise changed arguments and a freshly signed retry of
the same body. A new signature alone cannot create another operation.

Run the same authorization cases in Go, Python and TypeScript for signing
and verification. Accept an eligible schema under its assigned authority.
Refuse wrong-role, unclassified, unsigned, exempt and pending-removal ids,
including `chio.federation.transport.peer-auth.v1`. Reject generic access
to own-custody statements and require positive typed custody controls.
When the W4i removal integrates, remove the obsolete peer-auth exception
and confirm that no stale registry or SDK entry remains. Never add a DSSE
wrapper example.

Use isolated test keys and domains for the composed baseline. Label the
ML-DSA-87 comparison as non-JWS and remeasure it. Incident and evaluation
hashes carry no signing authority.

## 6. Releases

Before W8, review only the manifest schema, registry metadata, synthetic
captures and role checks. Run the [shared identity cases](../../spec/vectors/pq/release-line.json)
through both verifiers when available. Keep production verification,
signing, the ceremony and publication in Phase C.

The planned `verify-release.sh` uses OpenSSL 3.5 or later. It checks
the builder's ML-DSA-87 signature, the SLH-DSA release seal and the manifest
sequence number. Registry signatures and provenance are not load-bearing. See
[install/VERIFY.md](../install/VERIFY.md).
