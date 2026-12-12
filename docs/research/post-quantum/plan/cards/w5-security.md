# W5-security: secret broker signing, replay and durable identity

Wave 5, level 19, one crate. Status: Q1-Q8 approved by lead at 23:43 ET for #2054. Implementation gated by section 5. The 249 map hits size the mechanical pass. The semantic work also covers nested signed artifacts, the durable ledger and the native process boundary. Keep these changes on one branch.

Evidence: [V] source read on ARC `2949907fc5` unless another ref is shown. [R] plan or lead design. [U] unverified. See `skel-w5-security.md` for the file inventory and `f2-secret-broker.md` for the wire tables. No runtime result is claimed here.

## 1. Goal

The broker accepts only purpose-bound ML-DSA-87 artifacts under independently configured trust and the verified capability subject. Re-signing the same approved action cannot change its identity, replay an effect or bypass verification on a ledger hit. The daemon, authority, MCP client and audit verifier enforce the same bindings.

## 2. Branch

`pq/w5-security` from `project/pq-cutover` after section 5 prerequisites. Record the exact base and freeze commits. Keep one owner for the library, binaries, tests and broker-owned SQLite schemas.

## 3. Files and crates

Only `crates/security/chio-secret-broker`, plus the mandatory pins and frontier row. Paths below are relative to its `src/` unless qualified. Use the committed `plan/tools/codemods/backend_to_signer.py`, `ed25519_predicates.py` and `key_hex.py` in that order on this crate alone. Review every refusal manually. A mechanical `Signer` replacement cannot decide custody, role or whether text names a key or carries one.

### 3.1 Signer and verifier assignments

[V] The twelve production wrapper signing sites and their rows in `9897f9d648:crates/core/chio-core-types/src/signed_artifact/roles.rs` are below. Row names are exact. The signer is the holder that drives the helper, which need not be the daemon.

| Schema | Role | Signing site | Registry line |
|---|---|---|---|
| `chio.broker-capability.v1` | Capability | `capability.rs:18` | 49 |
| `chio.broker-request-proof.v1` | Subject | `proof.rs:68` | 295 |
| `chio.broker-authority-request.v1` | SecretBroker | `authority_ipc.rs:668` | 349 |
| `chio.broker-authority-response.v1` | Dispatch | `authority_ipc.rs:757` | 36 |
| `chio.broker-register-attempt-authorization.v1` | Dispatch | `registration.rs:179` | 37 |
| `chio.broker-execution-receipt.v1` | SecretBroker | `receipt.rs:313` | 351 |
| `chio.broker-execution-failure-receipt.v1` | SecretBroker | `receipt.rs:382` | 350 |
| `chio.broker-admin-mutation-receipt.v1` | SecretBroker | `provision.rs:100` | 347 |
| `chio.broker-admin-control-receipt.v1` | SecretBroker | `provision.rs:219` | 346 |
| `chio.broker-audit-runner-authorization.v1` | AuditRunner | `audit.rs:294` | 371 |
| `chio.broker-audit-comparison.v1` | SecretBroker | `audit.rs:791` | 348 |
| `chio.broker-privileged-audit-challenge.v1` | SecretBroker | `privileged_audit.rs:313` | 352 |

[R] The 36-role checkpoint at `9897f9d648` precedes B3. B3 at `c18fb537ed` has 39 with ChannelFunding, ChannelReservation and ChannelReleasePublisher. B2 adds EconomicAnchor for the approved target of 40. Recheck the full registry on the actual base. Keep all twelve assignments and deny all three channel roles and EconomicAnchor here. Governed approvals are a separate Subject artifact (line 165). No other string from skeleton section 4b gains signing authority. Stop if a new signed schema appears.

Use `RoleSigner` bound once per identity, a constant role and schema at each signing and verification entry, and `RoleKeyResolver` scoped to the expected route, tenant and purpose. Require `ensure_schema_role` then key resolution before signature verification. Return `UnresolvedSigner { role }` on a missing or wrong-role key without global search or verifier invocation (W1A). Refuse an invalid signature after resolution separately. Preserve sanitized outer errors. Never verify under a key chosen by the incoming envelope alone.

- `daemon_runtime.rs:293-305,584-598,644-652`, `encrypted_blob_backend.rs:72-122`, `bin/chio-secret-brokerd.rs:72-126`. Retain separate inherited descriptors, owner checks, seals and single consumption. The 32-byte signing seed feeds `Keypair::from_seed` (`9897f9d648`, core `crypto.rs:346-354`). Provision a fresh key and require its public key equal the configured broker pin before exposing its SecretBroker signer. Keep the credential master key separate. Preserve zeroization and unsupported-target refusal. Keep the audit runner distinct from the broker, authority, issuer, admin subject and approvers. Reject cross-role key reuse on startup and atomic reload.
- `kernel_admission/registration.rs:84-92,241-260`, `registration.rs:149-208`, `ipc_client.rs`. Replace the backend adapter with a generation-pinned Dispatch signer. Capture the authority key in the participant binding. Sign the typed body once via `sign_wrapped_for_identity` (`9897f9d648`, core `crypto.rs:476-505,530-541`, `crypto/role.rs:383-397`). Preserve the selector lease around signing. A mismatch before signing, during signing or in the returned outcome must not dispatch. Never silently reselect a new authority.
- `bin/chio-broker-mcp.rs:23-33` and `prepared_mcp.rs`. Decode the public receipt-signer pin as `pk1.` via the core decoder. Use 64 lowercase hex only for KeyId. Verify broker receipts under SecretBroker. Keep adapter transport with a7d.

### 3.2 Execute, registration and authority exchange

1. `protocol.rs:330-425,507`, `capability.rs:40-63`, `proof.rs:76-130`, `service/authorization.rs:32-62`, `kernel_admission.rs:156-165`, `audit.rs:1052-1066`. Apply f2 sections 3.1-3.3. Verify the pinned route issuer, configured audience string, lifetime, destination and adapter. The capability's audience remains an identifier. Replace the duplicate caller key with the verified subject id and require exactly one rehashed subject entry in execute `keys`. Reject duplicate JSON names before map construction. Verify the Subject proof, request fields, nonce TTL and freshness against that same validated object. Never accept the side table for issuer, daemon or authority resolution.
2. `registration.rs:92-147,210-264`, `daemon.rs:600-620`, `kernel_admission/registration.rs:141-171`, `service/authorization.rs:378-383`. Require Dispatch signer and the intended daemon's SecretBroker id as signed audience. Preserve action, tenant, registration digest and inclusive skew checks, including checked upper bound. Reject zero issue time. Keep the v2 registration and execute projections from f2 section 3.6. Do not confuse the request-only digest in `service/request_digest.rs:21` with the complete registration binding.
3. `authority_ipc.rs:190-211,330,569-605,692-728,799`, `privileged_audit.rs:502`, `audit.rs:1230-1243`. The current exchange helper supplies `request.body.broker` as its own trusted broker [V]. Require independent broker and authority pins on every live and offline path. At `privileged_audit.rs:455-508` carry `trustedAuthority` as KeyId only. Treat the embedded key id, verification time and skew as claims. Compare to independent trust and time evidence, enforcing the 30-second ceiling in `authority_ipc.rs:38,241,513`, even though the legacy bundle allows 60. Check signed Dispatch audience, request id, operation-specific result or closed rejection, digest and time on both legs. Keep `VerifiedAuthorityExchange` private-field and non-deserializable as at lines 135-146. Apply f2's negative trait assertions without deriving Deserialize on verified evidence.
4. Before the live server invokes its handler, atomically reserve the authenticated request id within the trusted broker and authority namespace across all corresponding workers. Bound the durable set, retain entries through the inclusive validity interval (at least twice skew from first acceptance), and fail closed on rollback, saturation, storage failure or ambiguous completion. No eviction of live entries. Reopening the service cannot allow replay. Historical verification checks evidence without consuming a live nonce. In `sqlite.rs:146-185,567-628,1001-1069` change **both** attempt and nonce `proof_key_id` columns to non-null BLOB with type and 32-byte length checks. Bind the same binary KeyId on insert, query and reload. Preserve composite uniqueness and transactional hold state transitions.

### 3.3 Body identity and governed retries

Apply the twelve distinct SHA-256 domains of f2 section 3.1.4 with one zero delimiter and canonical body. Verify every artifact before relying on its digest. Keep signed bytes for evidence and exact transport verification only. For issue responses change the digest together at `daemon.rs:471` and `provision.rs:926-931,976,1372`, including persisted and cached completion validation. Reverify the original response against the expected command and route before reuse. Apply the identity changes together to `receipt.rs`, `provision.rs`, `audit.rs`, `privileged_audit.rs`, `daemon.rs`, `service/failure.rs`, `service/ipc/response.rs`, `service/custody/execution.rs`, `kernel_admission/capture/{authority,delivery}.rs`, RPC and SQLite consumers. Carry through f2 findings F1-F12 including failure fallbacks, typed admin control operation, runner intent, nonce rows and receipt uniqueness.

[V] `provision.rs:682-716` currently returns an existing operation before fresh verification. Lines 1105-1153 and 1200-1222 hash raw authorization bytes. Switching just the digest would let a lookup return on matching bodies without authenticating the presented approvals. Use one verified authorization projection for both lookup and insert. Verify every Subject signature, expected policy, intent, eligible approvers, threshold, unique key and token identities, request and proposal binding. Use the f1-approval section 4 token digest v2. Sort a **copy** of token digests for the authorization digest so the consumed approval-id and token-digest pairs at line 744 stay matched. Use both v2 admin domains in f2 F6. Atomically bind operation to tenant, intent and approval context. Reauthorize every retry before lookup, including retries returning an existing operation or pending status. Use current trusted time, independent route and tenant pins, current policy and revocation state. Reject expired or revoked authority, mismatched context, invalid signatures or ambiguous state even on an exact body match. Compare stored authorization, token consumption and intent to the verified request atomically. Only the same authorized operation may reuse its consumption record. Never issue a second effect. Historical audit uses separately verified evidence and cannot authorize a retry.

## 4. Plan corrections that apply

MASTER-PLAN sections 3, 5.1, 5.2 and 12 govern. Use native wrapper v2, exact KeyId fields, role-specific custody and signature-only verification levels. Never claim archival verification from a broker signature. No algorithm member, alternate decoder, old database reader, global fallback or symmetric subkey project. Keep the original evidence separate from identity. Use core length-first, exact-label, canonical unpadded base64url, decoded-length and key validity checks. No normalization.

## 5. Dependencies and overlaps

[V] `Cargo.toml:14-82` names all four bins. Wait for normal edges `chio-core-types`, `chio-security-types`, `chio-secure-ipc`, `chio-store-sqlite`, Apple `chio-file-custody`, and optional `chio-kernel`, `chio-manifest`, `chio-mcp-adapter` in the profiles that use them. Consume a7d for TLS, w2a for the keyring test harness, f1-approval and T2-10 f2-secret-broker for schemas and vectors. F2 owns schema edits. W5 owns Rust changes here. W6 CLI owns `crates/products/chio-cli/src/cli/process_host/native_broker{.rs,/}` including route keys, registration audience and RPC store provisioning. W7 owns SDK proof builders. W8 owns final signed baselines. Coordinate the replay-store interface with W6 before public API changes.

**Lead ruling, 23:43 ET.** Apply all eight F2 decisions. Keep affected paths closed until the exact typed projection vectors, storage integration and frame capacity evidence are available.

| Gate | Required implementation and evidence |
|---|---|
| F2 Q1-Q3, Q7-Q8 | Accept the two new audience pins, remove `callerPublicKey` (redundant equality in `protocol.rs:412`), require one execute subject key, keep the table in 3.1 and use `chio.governed-approval-token-digest.v2` from f1-approval. |
| F2 Q4-Q6 | Keep bounded JSON byte arrays and noncryptographic quota names. Enforce both item and encoded frame limits (`protocol.rs:15`, `chio-secure-ipc/src/lib.rs:45`, 1,048,576 bytes). Check the encoded request size and bound the worst-case encoded response before effects. Validate the actual response before release. Delete `LoopbackBearer` in tandem with f2. Production already requires public-key proof (`protocol.rs:330-361`). |
| Nested identity | `authority_ipc.rs:40-60,88-126` embeds a signed execute request and opaque control bytes. `daemon.rs:455-471,693-710` passes signed authorization and may hash a signed capability response. Stripping only the outer signature is insufficient. Freeze a typed, versioned identity projection for both directions. Preserve the original signed transport and verify every nested signature. Replace nested execute with its v2 registration projection, authorization with the verified admin digest, and signed issue results with the capability body digest. Pin control operation, tenant, command body and response type. Reject unknown payloads. Keep the existing refusal in `kernel_admission/capture/authority.rs:188-192`. |
| Snapshot and audit identity | `kernel_admission/live_authority.rs:111-154` serializes a signed parent returned by `crates/kernel/chio-kernel/src/kernel/validation/lineage.rs:9-34`. Freeze a new native parent liveness domain over a verified signature-free parent and ordered delegation body references plus audience, store, epoch, commit cut and verification time. Preserve the mixed-cut refusal at lines 75-97. `kernel_admission/registration.rs:171` sources authority metadata from the operation's request binding. Confirm its producer is signature-free. `audit.rs:1324-1355` consumes four exchange digests. Recompute all four from verified projections. Publish independent vectors before unblocking these paths. |
| Retry and capacity | Enforce 3.3 on every retry and integrate the durable replay store in 3.2 with W6. The control authorization cap is 65,536 bytes (`authority_ipc.rs:74`), so demonstrate the largest supported approval set fits after encoding or obtain a bounded format ruling. No silent threshold reduction or limit increase. |

**Kernel dependency.** `kernel_admission.rs:130-133,197-200` binds signed execute bytes to the kernel argument hash and supplemental authorization digest. Kernel `crates/kernel/chio-kernel/src/supplemental_quota.rs:344-370,692` independently checks the latter and binds the arguments into the supplemental request hash. Preserve byte-for-byte transport verification. Coordinate with the kernel owner to prove these transport commitments cannot become durable operation, quota, authorization or replay identity through derived hashes. Require paired vectors where re-signing changes the exact wire commitment but preserves the authorized effect and nonce identity. Reject substituted wire bytes against the original commitment. P5 approved at 00:01 ET. Require the [joint W3a/W4/W5 checks](w4-kernel.md) on one integrated commit before acceptance. Include restart after a successful effect and retries with fresh authorization, changed signatures and stale wire commitments.

**Dev edges.** The broker's dev-only edge to `chio-control-plane` at line 71 is reciprocal with `crates/platform/chio-control-plane/Cargo.toml:121-125`. Migrate both production libraries before the committed-tree test gate. If blocked, use only the lane probe in `crate-migration-order.md` rule 4. Record blocked targets and require the later owner to rerun both packages. This card also owns the earlier `chio-finding-market-store-postgres` retest (its Cargo.toml:28-29, map line 288). No committed manifest workaround.

## 6. Must not change

Preserve tenant isolation, process and descriptor custody, existing nonce, migration, credential mutation and dispatch fences, denial-on-unknown behavior and separate capture, dispatch and completion states. Never retry an unknown provider outcome as a new action. Keep credential plaintext and signing seeds out of IPC, evidence, errors and Debug. Maintain independent route issuer and host authority pins. Do not disable production validation to fit test fixtures.

## 7. Tests

Add `tests/freeze_bodies.rs` with every broker test of f2 section 7. For private internals place equivalent assertions beside the code. Re-sign the same canonical body twice through the hedged signer and verify both independently. Assert equal identities without requiring equal signatures. Retain the f2 negative trait checks for all signed envelopes and containing types. No guarded test deletion proposed.

| File | Added test and assertion |
|---|---|
| `tests/freeze_bodies.rs` | `broker_roles_match_exact_registry`: each row succeeds with its own key, the other 39 roles fail on the 40-role target, and a same-role foreign route fails. Missing or wrong-role pins never invoke the verifier. Invalid signatures on resolved keys fail independently. |
| `tests/freeze_bodies.rs` | `nested_resignatures_preserve_authority_and_audit_identity`: change only signatures on proof, capability, parent, link, admin and RPC objects independently. Reject a changed operation, target, authorization context or invalid nested signature even after a cache hit. |
| `tests/daemon_runtime.rs`, `tests/inherited_fd_custody.rs` | `broker_seed_pin_and_runner_are_disjoint`, `broker_rejects_wrong_seed_length_or_reused_descriptor`. Reject a bad reload without replacing the trusted generation. |
| `authority_ipc.rs` | `exchange_refuses_self_asserted_broker_even_with_valid_authority_reply`, `replay_reservation_is_atomic_across_restart`. Two workers, one request id, at most one handler invocation. Retest at the skew boundary, after restart, at capacity and after clock rollback. Historical evidence verification has no ledger effect. |
| `registration.rs` | `registration_window_and_recipient_are_exact`: both skew endpoints, one beyond each, arithmetic overflow, swapped route, tenant or action. Retain `kernel_admission/registration.rs:268` rotation regression. |
| `provision.rs` | `retry_authenticates_presented_approvals_before_returning_existing_operation`: invalid signature on identical bodies, reordered and re-signed valid approvals, expired or revoked approval on a cache hit, changed tenant or intent, policy mismatch, missing independent pin, concurrent completion and crash recovery. Assert original operation id and one effect on a valid retry. |
| `sqlite.rs` | `proof_id_binary_round_trip_and_nonce_uniqueness`: reject text, short and long BLOBs in both tables. A re-signed proof cannot consume the nonce twice after reopen. |
| `tests/production_surfaces.rs` | `broker_wire_limits_include_signature_and_array_overhead`: verify boundaries after encoding, including a dual-fault length and label case. Reject loopback proof mode in every profile. Accept quota names outside the cryptographic KeyId grammar. Assert rejected inputs make zero handler calls. |

Retain `credential_dispatch_tests.rs`, `kernel_admission/tests/kernel.rs`, `process_boundary_tests/native_cutpoints.rs` and `tests/no_secret_crossing.rs`. Exercise registration, capture, interruption after provider effect and lost completion. Keep all real Linux prerequisites explicit.

## 8. Acceptance evidence

Worker lane only. Run on the integrated base from the ARC root. Require Linux x86_64 for the confinement cases (`process_boundary_tests/native_cutpoints.rs:274-284`). Record exact SHA, per-command exit, pass, ignored and filtered counts, and any required lane-only probe separately.

```sh
cargo check --locked -p chio-secret-broker --lib --bins
cargo check --locked -p chio-secret-broker --lib --bins --all-features
cargo test --locked -p chio-secret-broker --test freeze_bodies
cargo test --locked -p chio-secret-broker --all-targets
cargo test --locked -p chio-secret-broker --all-targets --features kernel-admission
cargo test --locked -p chio-secret-broker --all-targets --features native-mcp
cargo test --locked -p chio-secret-broker --all-targets --features real-linux-enforcement
cargo clippy --locked -p chio-secret-broker --all-targets --all-features -- -D warnings
cargo fmt -p chio-secret-broker -- --check
cargo test --locked -p chio-finding-market-store-postgres --lib --test worker_lease_api --example agent_jobs
cargo test --locked -p chio-finding-market-store-postgres --features postgres-integration --test postgres_store
cargo xtask gen proof-coverage
python3 scripts/check-security-ci-contract.py
git diff --check
```

Each exits zero. Require actual execution of the named tests, no new ignored failures and no unexpected output from format or diff checks. Record the Linux fixture and PostgreSQL availability separately. Missing prerequisites leave those checks open. Apply README lockfile and proof pins when adding the test file. Run the f2 schema gates and require the package frontier row green. W6 host interoperability and W8 regenerated vector replay remain separate receipts.

## 9. Unverified

This is a source review, not build evidence. The production sealed-fd issuer, external audit runner and SDK writer inventory, largest real approval envelope, final T2-10 fields, nested digest vectors, replay store wiring and cross-platform results remain unverified. Read the actual worker base before landing. Keep any missing evidence in section 5 visible in the implementation PR.
