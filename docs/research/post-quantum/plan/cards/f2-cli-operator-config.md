# F2 CLI and operator configuration: body freeze, tranche 2

- **freeze-README rows covered:** T2-11 (`chio-runtime/`, `chio-wire/v1/runtime/`: the verifier trust bundle; the model-card row), T2-12 (`chio-wire/v1/process/`, the cage launch policy under `chio-wire/v1/security/`), T2-13 (`chio.web3.deployment-promotion-approval.v1`).
- **Waves served:** 6 (`chio-cli` signs every id here), with verifiers in wave 3 (`chio-runtime-core`, `chio-weights`), wave 4 (`chio-policy`) and wave 6 (`chio-cli`).
- **Owning crates (tranche 2 convention 5: the crate holding the production signing call):** `crates/products/chio-cli` for all ids. Body types live in `crates/kernel/chio-process` (container launch), `crates/kernel/chio-runtime-core` (trust bundle), `crates/trust/chio-weights` (model card) and `chio-cli` itself (swarm profile, cage launch policy, deployment approval).
- **Ref read:** arc `origin/main` at `2949907fc5`, with `git show` and `git grep` in named folders. Nothing built or run.
- **Evidence tags:** **[V]** read on `origin/main`; **[R]** from a ruling or card in this folder, named; **[U]** not verified.
- **Status:** Final per author; not yet reviewed by the steward.

Ids in this card: 9 assigned, **6 frozen**, **3 sent back** (section "For the steward", item 1).

| id | role | result |
|---|---|---|
| `chio.process.container-launch.v1` | `Receipt` | frozen, 3.2 |
| `chio.process.swarm-profile.v1` | `OperatorConfig` (D6) | frozen, 3.3 |
| `chio.mcp.cage-launch-policy.v1` | `OperatorConfig` (CR-3) | frozen, 3.4 |
| `chio.runtime.verifier-trust-bundle.v1` | `OperatorConfig` (CR-3) | frozen, 3.5 |
| `chio.weights.model-card.v1` | `OperatorConfig` (new id) | frozen, 3.6 |
| `chio.web3.deployment-promotion-approval.v1` | `GovernanceAuthority` (CR-8, new id) | frozen, 3.7 |
| `chio.runtime.pheromone-policy.v1` | `OperatorConfig` (CR-3) | **sent back: probable DELETE with pheromone transit** |
| `chio.runtime.peer-weights.v1` | `OperatorConfig` (CR-3) | **sent back: probable DELETE with pheromone transit** |
| `chio.pheromone.query-report.v1` | `OperatorConfig` (CR-3) | **sent back: probable DELETE with pheromone transit** |

## 1. Goal

On the freeze branch every id frozen here has a closed body schema and envelope schema under `spec/schemas/`, with no algorithm member, no full public key inside a signed body, signer identity as a `KeyId`, a named body-digest domain, the binding members its threats need, and valid and invalid examples. The six role rows are present in w1b's role table. The wave 3, 4 and 6 cards that move the Rust follow these schemas.

## 2. Branch

`pq/freeze-f2-cli-operator-config`, from `project/pq-cutover` after the freeze-README section 4 shared step (encodings table, site map, markers, example harness). One PR. It may land in any order with the other tranche 2 cards, except that 3.4 references the tool-manifest body frozen by `f2-edge-guards` (section 5).

## 3. Files and crates

### 3.0 Files touched

| Path | Change |
|---|---|
| `spec/schemas/chio-wire/v1/process/container-launch.schema.json` | Generator-owned body [V `signed-artifact-schemas.json` entry, no overrides]. Changed only through `overrides` in `spec/schemas/signed-artifact-schemas.json` and the examples below. |
| `spec/schemas/chio-wire/v1/process/container-launch-envelope.schema.json` (new) | Hand-written envelope `{record, signer, signature}` (3.2). Added as `envelopeSchemaFile` of the entry. |
| `spec/schemas/chio-wire/v1/process/swarm-profile.schema.json` | Generator-owned body. Overrides and examples (3.3). The committed file is stale against the Rust struct (finding F6). |
| `spec/schemas/chio-wire/v1/process/swarm-profile-envelope.schema.json` (new) | Envelope `{body, signer, signature}`. |
| `spec/schemas/chio-wire/v1/security/mcp-cage-launch-policy-body.schema.json` | Generator-owned, has `overrides` today [V]. New overrides (3.4). |
| `spec/schemas/chio-wire/v1/security/mcp-cage-launch-policy-v1.schema.json` | Envelope, hand-written [V entry `envelopeSchemaFile`]: `signer_public_key` goes; `signer`, `keys`, `manifest_signature` added (3.4). |
| `spec/schemas/chio-wire/v1/runtime/runtime-verifier-trust-bundle-body.schema.json` | Generator-owned body; overrides (3.5). |
| `spec/schemas/chio-runtime/v1/verifier-trust-bundle.schema.json` | Envelope, hand-written [V]: `signerKey` goes, `signer` added, `keyId` leaves the body, the local `hex` def goes (3.5). |
| `spec/schemas/chio-wire/v1/weights/model-card-body.schema.json` (new), `spec/schemas/chio-wire/v1/weights/model-card.schema.json` (new) | New id `chio.weights.model-card.v1`: registry row in `signed-artifact-schemas.json`, body and envelope (3.6). |
| `spec/schemas/model-card.v1.json` | The cosign-era card schema named in `chio-weights/src/card.rs:6, 151` [V]; deleted in favour of the body above [U: path not opened]. |
| `spec/schemas/chio-wire/v1/web3/deployment-promotion-approval-body.schema.json` (new), `.../deployment-promotion-approval.schema.json` (new) | New id `chio.web3.deployment-promotion-approval.v1` (3.7). The `web3/` directory name is a proposal [U: whether `chio-wire/v1/web3/` exists]. |
| `spec/schemas/signed-artifact-examples/<id>/freeze-1.json` and, where needed, `freeze-2.json` | One per frozen id (hand-written, freeze-README section 5). Captured examples of these ids that hold a `signerKey`/`signer_public_key` are deleted (they fail the new schema). |
| `spec/schemas/chio-wire/v1/{process,security,runtime,weights,web3}/examples/` with `schemas.json`, `valid/`, `invalid/`, `invalid-expectations.json` | The valid and invalid examples of section 7, with `{path, keyword}` pins. |
| `spec/schemas/registry.json`, `MANIFEST.sha256`, generated SDK outputs | Regenerated by freeze-README section 5 commands only. |
| `crates/core/chio-core-types/src/signed_artifact/roles.rs` (w1b) | Rows for the two new ids land with their registration (w1b section 11 [R]); the other four rows exist from w1b. Owned by w1b; listed here so the freeze PR and the role rows agree. |

### 3.1 Shared envelope

Tranche 2 convention 1: `SignedExportEnvelope<T>` (`crates/core/chio-core-types/src/receipt/lineage.rs:465-475` [V]: `body`, `signer_key: PublicKey`, `signature`, `camelCase`, `deny_unknown_fields`) becomes `{ "body": T, "signer": keyId, "signature": signature }`. `signerKey` is deleted. The verifier resolves `signer` through its pinned `RoleKeyResolver` for the schema's role and refuses an unknown id before verifying. Of the ids frozen here, 3.5, 3.6 and 3.7 use this envelope. 3.2, 3.3 and 3.4 keep their own envelope shapes and change only the signer member (convention 1, second sentence).

All schemas: `additionalProperties: false` on every object; keys `$ref` `crypto-encodings.v1.schema.json#/$defs/keyId`, signatures `#/$defs/signature`, travelling keys `#/$defs/publicKey`. SHA-256 digests are `^[0-9a-f]{64}$`. Integers are `minimum 0`, `maximum 9007199254740991` unless the table says otherwise.

### 3.2 `chio.process.container-launch.v1`

(a) **Role:** `Receipt`. Signed by the process host's kernel key: `SignedContainerLaunchRecord::sign(record, &self.authority.key)` (`crates/products/chio-cli/src/cli/process_host/runner/container.rs:627-628` [V]), key `host.authority.kernel_keypair()` (`runner/mod.rs:172` [V]). Row source: role-table-ruled ("Process host kernel key; signed, never verified") [R]. Note: `SignedContainerLaunchRecord::verify` exists (`crates/kernel/chio-process/src/container_launch.rs:116-133` [V]) but no production caller was found in `chio-cli` [V grep]; the record is consumed only through `worker_profile()` (`container.rs:704` [V]).

(b) **Body** (`ContainerLaunchRecord`, `crates/kernel/chio-process/src/container_launch.rs:22-43` [V], `deny_unknown_fields`, snake_case member names):

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.process.container-launch.v1` | yes | none |
| `process_id` | string | 1..256 | yes | cap added (main: non-empty only, `:53`) |
| `attempt` | integer | 1..4294967295 (u32, `:27`) | yes | bound added (main: `!= 0`, `:54`) |
| `image_id` | string | pattern `^sha256:[0-9a-f]{64}$` | yes | pattern moved into schema (main checks in `validate`, `:55`) |
| `container_id` | string | `^[0-9a-f]{64}$` | yes | pattern into schema (`:56`) |
| `engine_identity` | string | 1..256 | yes | cap added |
| `profile_digest` | string | `^[0-9a-f]{64}$` | yes | pattern into schema (`:58`) |
| `inspected_config_digest` | string | `^[0-9a-f]{64}$` | no (present iff `state` is `fully_enforced`) | pattern into schema |
| `state` | string | closed enum `rejected`, `bootstrap_failed`, `fully_enforced` | yes | narrowed: `CageEnforcementState` also has `unsupported`, `exited` (`crates/security/chio-cage-plan/src/enforcement.rs:14-20` [V]), which `validate` refuses (`container_launch.rs:91`); the schema states the refusal |
| `started_at` | string | RFC 3339 UTC, maxLength 64 | no (present iff `fully_enforced`) | cap added |
| `failed_at_unix_ms` | integer | default integer bound | no (present iff not `fully_enforced`) | none |
| `failure_class` | string | closed enum `profile_mismatch`, `start_failed`, `start_unconfirmed` (`:13-18`) | no | enum into schema |

The state-shape rule (`:65-94`) is an `if`/`then` rule; typify drops it (freeze-README section 5), so `ContainerLaunchRecord::validate` carries it and the invalid examples pin it. No algorithm member and no key member exist in the body today.

**Envelope** (`SignedContainerLaunchRecord`, `:98-104` [V]): `{ "record": body, "signer": keyId, "signature": signature }`, `deny_unknown_fields`. Change: `signer: PublicKey` becomes `signer: KeyId`.

(c) **`keys`:** none. The kernel's `Receipt` key is resolved through the verifier's pinned `RoleKeyResolver` for `Receipt`.

(d) **Identity:** `record_sha256` in `LaunchRef` = SHA-256(`"chio.process.container-launch.body-digest.v1"` || 0x00 || canonical `record`). Main hashes the whole signed envelope, signature included (`SignedContainerLaunchRecord::sha256`, `container_launch.rs:135-140` [V]; used at `:153-155`). Finding F1.

(e) **Binding members:**
- audience: absent. The record is evidence written into the host's own journal (`journal.rs:91-93` [V]) and attributed to one worker; no second party consumes it as authority.
- purpose: carried by the schema id through the wrapper; nothing more needed.
- subject KeyId: absent. The subject is the `(process_id, attempt)` pair, not a key.
- expiry: absent. Evidence of a past launch does not expire.
- sequence: `attempt` already orders launches for one `process_id` (doc comment `:20-21`); the uniqueness of `(process_id, attempt)` is a journal rule [U: whether the journal refuses a second record for one pair].
- Replay of an old record into a later worker profile is the threat. The fix is the body digest in `LaunchRef` plus `process_id` and `attempt` in the body, which the binding already checks against the running process [U: `bind_worker_profile` not read].

(f) **Wire type:** body and envelope `#[serde(deny_unknown_fields)]` (both are today). `SignedContainerLaunchRecord` derives `Eq`, `PartialEq` only (`:98`) [V]; it gains `assert_not_impl_any!(SignedContainerLaunchRecord: Hash, Ord, PartialOrd)`. Generated wire types for the body hold no signature.

(g) **Negative tests** (wave 3 `chio-process`, wave 6 `chio-cli`): `container_launch_record_digest_excludes_the_signature` (two signatures over one record give one `record_sha256`); `container_launch_envelope_with_a_public_key_signer_is_refused`; `container_launch_record_with_state_unsupported_or_exited_is_refused`; `container_launch_record_with_unknown_member_is_refused`; `container_launch_record_signed_by_a_capability_key_does_not_verify_as_receipt`.

### 3.3 `chio.process.swarm-profile.v1`

(a) **Role:** `OperatorConfig` (D6, role-table-ruled section 7 [R]). On main `provision` signs with `issuer` (`crates/products/chio-cli/src/cli/process_host/swarm.rs:263-268` [V]), and `install` verifies against `authority.kernel_keypair()` (`:301-306, 315-316` [V]) while `host_routes` verifies against `issuer` (`:369` [V]). D6 consequence: provision signs through an `OperatorConfig` `RoleSigner`, and `install` and `host_routes` resolve the signer through the pinned `OperatorConfig` key, never the kernel key.

(b) **Body** (`ProfileBody`, `swarm.rs:74-83` [V], `deny_unknown_fields`, snake_case):

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | const `chio.process.swarm-profile.v1` | yes | none |
| `runtime_id` | string | 1..512 (`MAX_ADMISSION_IDENTIFIER_BYTES`, `crates/kernel/chio-kernel/src/admission_operation.rs:98` [V]) | yes | cap added |
| `record_sha256` | string | `^[0-9a-f]{64}$` | yes | domain added: SHA-256(`"chio.process.host-record-digest.v1"` || 0x00 || canonical record); main uses a bare `sha256_hex` (`:91-95, 248`) |
| `admission` | object `RuntimeAdmissionProfile` (`crates/kernel/chio-runtime-core/src/types.rs:15-24` [V], camelCase, `deny_unknown_fields`) | members below | yes | see below |
| `admission.schema` | string | const `chio.runtime.admission-profile.v1` [U: constant value not opened] | yes | const added |
| `admission.profileId` | string | 1..256 | yes | cap |
| `admission.localKernelId` | string | pattern `^kernel:[0-9a-f]{64}$` | yes | **changes**: main writes `kernel:<public key hex>` (`swarm.rs:200`); becomes `kernel:<KeyId>` |
| `admission.verifierId` | string | pattern `^did:chio:[0-9a-f]{64}$` | yes | **changes**: main writes `did:chio:<public key hex>` (`:201`); becomes `did:chio:<KeyId>` (MASTER-PLAN 5.4 [R]) |
| `admission.issuedAtUnixMs`, `admission.expiresAtUnixMs` | integer | default bound; `expiresAtUnixMs > issuedAtUnixMs` (Rust check) | yes | none |
| `binding` | object `RuntimeParticipantAuthorityBindingV1` (`crates/kernel/chio-kernel/src/admission_operation/runtime_participant.rs:55-61` [V]) | `runtime_authority_id`, `qualification_id`, each 1..512 | yes | schema corrected: the committed schema names `expectation_id` (finding F6) |
| `routes` | object, `propertyNames` 1..256, values `Route` | maxProperties 256 (one per connected manifest; proposed cap) | yes | cap added |
| `routes.*.bridge` | string | closed enum `mcp`, `chio` (`swarm.rs:118, 125`) | yes | enum added |
| `routes.*.protocol_target` | string | pattern `^(mcp|chio)://sha256/[0-9a-f]{64}$` | yes | pattern added |
| `routes.*.selected_route` | string | pattern `^(mcp|chio):.{1,256}$` | yes | pattern added |
| `routes.*.manifest_sha256` | string | `^[0-9a-f]{64}$` | yes | value changes with the manifest body (the manifest's `public_key` member becomes a KeyId in `f2-edge-guards`); domain `"chio.process.route-manifest-digest.v1"` added |

**Envelope** (`SignedProfile`, `swarm.rs:85-90` [V]): `{ "body", "signer": keyId, "signature" }`, `deny_unknown_fields`. Change: `signer` is new (main carries no signer member, so the verifier key is chosen by the caller: two different keys at `:315` and `:369`, finding F7).

(c) **`keys`:** none; `OperatorConfig` key pinned by the host configuration.

(d) **Identity:** SHA-256(`"chio.process.swarm-profile.body-digest.v1"` || 0x00 || canonical body). Main computes no profile id.

(e) **Binding members:**
- audience: present through `admission.localKernelId` (the one kernel that may install it) and `runtime_id` with `binding`; `install` must refuse a profile whose `localKernelId` is not this kernel's `kernel:<KeyId>` (new check; main sets the kernel's id from the profile, `swarm.rs:351`, finding F8).
- purpose: schema id.
- subject KeyId: absent; the subject is the host record, bound by `record_sha256`.
- expiry: present, `admission.expiresAtUnixMs`.
- sequence: absent. Rollback to an older profile file is bounded by `record_sha256` (must equal the current host record) and by the qualification check (`:330-332`); a version counter adds nothing while the host record pins the content.

(f) **Wire type:** `ProfileBody`, `SignedProfile` keep `deny_unknown_fields`; `SignedProfile` derives no `Hash`/`Ord` today [V] and gains the `assert_not_impl_any!`.

(g) **Negative tests** (wave 6 `chio-cli`): `swarm_profile_signed_by_the_kernel_key_is_refused_at_install`; `swarm_profile_signed_by_the_kernel_key_is_refused_by_host_routes`; `swarm_profile_with_no_pinned_operator_config_key_refuses_before_reading_the_file`; `swarm_profile_for_another_local_kernel_is_refused`; `swarm_profile_with_a_public_key_verifier_id_is_refused`; `expired_swarm_profile_is_refused`; `swarm_profile_with_an_unknown_route_bridge_is_refused`.

### 3.4 `chio.mcp.cage-launch-policy.v1`

(a) **Role:** `OperatorConfig` (CR-3 [R]). Signed by `ProvisionedCagePolicyFactory::signed_policy_bytes` (`crates/products/chio-cli/src/cli/mcp/cage_policy.rs:499-520` [V]) with a key that must equal the committed policy trust root (`:504`); verified by `decode_cage_policy` against the operator's pinned trust root (`:816-860` [V]).

(b) **Body** (`McpCageLaunchPolicy`, `cage_policy.rs:207-220` [V], `deny_unknown_fields`, snake_case). Nested structs `:222-327` [V].

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `manifest` | object: the tool-manifest **body** as frozen by `f2-edge-guards` (`chio.manifest.v1`) | that card's bounds | yes | **replaces `signed_manifest`** (a whole `SignedManifest`, signature included, `:211`); the manifest signature moves to the envelope (below) |
| `manifest_signer` | string `keyId` | | yes | **replaces `registered_public_key: PublicKey`** (`:212`) |
| `operator_ceilings.read_paths`, `.write_paths`, `.forbidden_paths`, `runtime.runtime_files` | array of absolute path strings, existing override pattern [V body schema], maxLength 4096 each | maxItems 256, `uniqueItems` (sets, `:233-240`) | yes | maxItems and maxLength added |
| `operator_ceilings.network_destinations` | array of `{host 1..253, port 1..65535}` (existing overrides [V]) | maxItems 256 | yes | maxItems |
| `operator_ceilings.environment_variables` | array, existing override pattern [V] | maxItems 256 | yes | maxItems |
| `operator_ceilings.native_syscall_profiles` | array of strings, closed enum from `chio_manifest::NativeSyscallProfile` [U: variants not listed] | maxItems 16 | yes | enum to be listed by the PR author from the Rust enum |
| `runtime.cage_init_path`, `runtime.target_path`, `runtime.working_directory` | string, absolute path pattern | maxLength 4096 | yes | caps |
| `runtime.cage_init_binding_digest`, `runtime.target_binding_digest` | string | `^[0-9a-f]{64}$` | yes | pattern into schema (main checks at `:462-463`) |
| `runtime.target_argv` | array of string | maxItems 256, each maxLength 4096 | yes | caps |
| `runtime.execution_identity` | `{uid, gid, supplementary_gids}` (`chio_cage::ExecutionIdentity`) | uid, gid 0..4294967294 [U: exact range of the Rust validate]; `supplementary_gids` items 1..4294967294 (existing override), maxItems 32 | yes | caps |
| `limits.*` | four integers (`:255-261`) | default bound | yes | none |
| `receipt.database_path`, `receipt.signer_seed_path`, `receipt.rollback_anchor_root` | absolute path strings, maxLength 4096 | | first two yes, last no | caps |
| `receipt.receipt_signer` | string `keyId` | | yes | **replaces `trusted_signer_public_key: String`** (hex of a full key, `:322`, read with `PublicKey::from_hex` at `:1193`) |
| `receipt.capability_id` | string | 1..256 | yes | cap |
| `receipt.tenant_id` | string | 1..256 | no | cap |
| `enterprise_migration.state_database_path` | string path | maxLength 4096 | yes | cap |
| `enterprise_migration.deployment_id` | string (`RecordId`) | 1..256 [U: `RecordId` cap] | yes | cap |
| `enterprise_migration.trusted_transition_signers` | array of `keyId` | 1..16, ascending, unique (`:654-660`) | yes | **changes**: `PublicKey` items become `KeyId`; sort order by KeyId bytes, not by `to_hex()` of the key |
| `enterprise_migration.head` | object `EnterpriseMigrationHead` (`key {deployment_id, scope_kind, scope_id, control}`, `transition_digest`) | `transition_digest`: today an array of integers (byte array) [V body schema]; frozen as `^[0-9a-f]{64}$` text | yes | **changes** form of `transition_digest`; whether it is a body digest is f2-control-plane-registry's call (it owns `chio.enterprise-migration-transition.v1`) |
| `broker` | object `CageBrokerBinding` (`:264-271`): `inherited_fd` (integer 0..2147483647, no), `socket_path` (absolute path, maxLength 100 per `:291`, no), `authentication_digest` (`^[0-9a-f]{64}$`, yes), `expected_peer_identity` (`chio_cage::BrokerPeerIdentity`, `pid` >= 1 [U: other members]) | | no | caps into schema; exactly one of `inherited_fd`, `socket_path` [U: whether main enforces this] |

**Envelope** (`SignedMcpCageLaunchPolicy`, `:199-205` [V]): `{ "body", "signer": keyId, "signature", "manifest_signature": signature, "keys": KeySet }`, `deny_unknown_fields`.
- `signer_public_key` (`:203`) is deleted; `signer` is the `OperatorConfig` KeyId.
- `manifest_signature` is the tool-manifest signature that main nested inside the body. The launcher rebuilds the signed manifest as `{manifest, signer: manifest_signer, signature: manifest_signature}` and verifies it as `chio.manifest.v1` under the `Manifest` role, as `verify_manifest` does at provision (`:386`).

(c) **`keys`:** an envelope side table (w1b `KeySet`, re-hashed on load, two keys for one id refuse the set), `maxProperties` 18. It serves `manifest_signer` (1), `receipt.receipt_signer` (1) and `enterprise_migration.trusted_transition_signers` (up to 16). Reason: the launcher must verify the manifest, receipts and migration transitions offline from this one file, and main carried those full keys inside the body. The operator's signature covers the KeyIds; a key in the table counts only when its id is named in the body, and the table never names a key the body does not (refused: `extra key`). The operator's own key is pinned by the CLI flag, never taken from the table.

(d) **Identity:** SHA-256(`"chio.mcp.cage-launch-policy.body-digest.v1"` || 0x00 || canonical body). It replaces every use of `sha256_hex(signed_policy_bytes)` (`:134, 160, 786` [V]), which hash the whole signed file, signature included (finding F2). The component digests of `cage_launch_contract_digests` (`:625-647` [V]) take the manifest by its `chio.manifest.v1` body digest, not the `SignedManifest` (finding F3), and the policy signer by its KeyId, not the serialized key (`:631`).

(e) **Binding members:**
- audience: the tool server, by `manifest.server_id`, which the launch factory already compares with the expected server (`:57, 125` [V]).
- purpose: schema id.
- subject KeyId: `manifest_signer`, the registered manifest key; the launch refuses a manifest signed by any other key.
- expiry: absent on main and not added. The policy is a local file the operator re-signs on change; its freshness is bound by the enterprise migration `head`, which the ledger checks (`:672-700`). Flagged for the steward (item 6) because an old signed policy file for the same server stays valid forever.
- sequence: carried by `enterprise_migration.head` (the ledger refuses a policy whose head does not match the stored state). Adequate against rollback only where a migration ledger is configured, which the body makes required.

(f) **Wire type:** every struct here is `deny_unknown_fields` today [V]. `SignedMcpCageLaunchPolicy` derives `Clone, Debug` only; it gains `assert_not_impl_any!(..: Hash, Ord, PartialOrd)`. The `BTreeSet<PathBuf>` members serialize as sorted arrays, which `uniqueItems` mirrors.

(g) **Negative tests** (wave 6 `chio-cli`): `cage_policy_digest_excludes_the_policy_signature`; `cage_launch_contract_digest_is_unchanged_when_the_manifest_is_resigned`; `cage_policy_with_a_public_key_in_the_body_is_refused`; `cage_policy_keys_table_with_a_key_not_named_in_the_body_is_refused`; `cage_policy_keys_table_with_a_mislabelled_key_is_refused`; `cage_policy_manifest_signed_by_a_key_other_than_manifest_signer_is_refused`; `cage_policy_signed_by_the_manifest_or_receipt_key_is_refused` (role refusal); `cage_policy_trust_root_flag_accepts_only_pk1_text` (replaces the Ed25519 weak-key check at `:804-814`); `cage_policy_with_unsorted_transition_signers_is_refused`.

### 3.5 `chio.runtime.verifier-trust-bundle.v1`

(a) **Role:** `OperatorConfig` (CR-3 [R]). Signed by `chio runtime sign-trust-input` (`crates/products/chio-cli/src/cli/chio/dispatch/runtime/signing.rs:7-19` [V]) with a key from `--signing-seed-file` loaded by `load_existing_authority_keypair`; verified by the runtime admission check against `trusted_verifier_keys` (`crates/kernel/chio-runtime-core/src/admission.rs:60-83` [V]). Per CR-3 [R], no production code loads it on main (only the loopback harness); card a8r makes an artifact without a key list impossible.

(b) **Body** (`RuntimeVerifierTrustBundle`, `types.rs:44-59` [V], camelCase, `deny_unknown_fields`):

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `schema` | string | const | yes | none |
| `verifierId` | string | 1..256 | yes | cap |
| `keyId` | | | | **deleted.** A free label matched against `RuntimeTrustedVerifierKey.key_id` (`admission.rs:70`); the envelope `signer` KeyId replaces it, and `RuntimeTrustedVerifierKey` keys by KeyId (wave 3) |
| `version` | integer | 1..default max | yes | none |
| `previousHashSha256` | string | `^[0-9a-f]{64}$` | yes when `version` > 1 (Rust check, `admission.rs:93`) | value changes to the body digest (d) |
| `trustBundleSha256`, `verificationContextSha256`, `revocationCheckpointSha256` | string | `^[0-9a-f]{64}$` | yes | none |
| `revocationAuthorityRoots` | array of `keyId` | 1..16, unique | yes | **changes** from free strings (envelope schema: `minLength 1` only [V]); main checks only that it is non-empty (`admission.rs:101`) and reads nothing else (finding F9) |
| `issuedAtUnixMs`, `expiresAtUnixMs` | integer | default; `expires > issued` (Rust) | yes | none |

**Envelope:** tranche 2 shared form `{body, signer, signature}`; `signerKey` and the local `hex` def go (`spec/schemas/chio-runtime/v1/verifier-trust-bundle.schema.json` [V]).

(c) **`keys`:** none; `trusted_verifier_keys` pin full keys per verifier (they become `OperatorConfig`-role entries keyed by KeyId).

(d) **Identity:** SHA-256(`"chio.runtime.verifier-trust-bundle.body-digest.v1"` || 0x00 || canonical body). Main's `runtime_verifier_trust_bundle_sha256` (`crates/kernel/chio-runtime-core/src/hash.rs:44-50` [V]) is already over the body only, with no domain; the domain is added. It is the floor's `latest_bundle_sha256` and the next version's `previousHashSha256`.

(e) **Binding members:** audience `verifierId` (present, checked against the pin, `admission.rs:68-70`); purpose: schema id; subject: the trust bundle and verification context, by digest (present); expiry present; sequence `version` plus `previousHashSha256`, with the persisted floor refusing rollback and same-version mismatch (`admission.rs:127-162` [V]). All needed; none added.

(f) **Wire type:** `SignedRuntimeVerifierTrustBundle` is `SignedExportEnvelope<..>`, which derives `PartialEq, Eq` only (`lineage.rs:463`); the assertion goes on the generic envelope (w1a / f1-kernel-artifacts own it).

(g) **Negative tests** (wave 3 `chio-runtime-core`): `trust_bundle_signer_not_in_the_pinned_operator_config_set_is_refused`; `trust_bundle_signed_by_a_receipt_key_is_refused`; `trust_bundle_with_signer_key_member_is_refused`; `trust_bundle_with_empty_revocation_roots_is_refused` (existing behaviour, now also schema); `trust_bundle_version_below_floor_is_refused`; `trust_bundle_same_version_other_body_is_refused`; `trust_bundle_body_digest_uses_its_domain`.

### 3.6 `chio.weights.model-card.v1` (new id)

(a) **Role:** `OperatorConfig` (w1b section 11, cutover-wave-items Sigstore item (a) [R]). Signed by the new `chio runtime model-card sign` in `chio-cli` (`.../dispatch/runtime/signing.rs` neighbourhood [R]); verified by `verify_signed_model_card` in `crates/trust/chio-weights/src/bundle.rs` (replacing `verify_model_card_bundle`, `:71-91` [R]) against `trusted_model_card_keys`.

(b) **Body** (`ModelCard`, `crates/trust/chio-weights/src/card.rs:154-176` [V], `deny_unknown_fields`, snake_case):

| Member | JSON type | Bound | Required | Change from main |
|---|---|---|---|---|
| `card_version` | string | const `"1"` (`CARD_VERSION_V1`, `:38`) | yes | none |
| `weights_hash` | string | `^[0-9a-f]{64}$` | yes | none (already SHA-256, `:200`) |
| `allowed_capability_set` | array of string, sorted unique (`StringSet`, `:46-47`) | maxItems 256, each 1..256 | yes | caps added |
| `banned_tools` | array of string, sorted unique | maxItems 256, each 1..256 | yes | caps |
| `training_data_class` | string | 1..256 | yes | cap |
| `issuer` | string | 1..2048 | yes | cap. Signed text that authenticates nothing; main's check that it equals the certificate identity (`bundle.rs:79` [R]) is deleted, not replaced |
| `issued_at`, `expires_at` | string | RFC 3339 UTC, pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$` | yes | **narrowed**: whole seconds, `Z` only. chrono may emit fractional seconds (`DateTime<Utc>`, `:173-175`); the wave card truncates at construction so signer and verifier agree byte for byte |

**Envelope:** shared form `{body, signer, signature}` (cutover-wave-items (a): `SignedExportEnvelope<ModelCard>`, one JSON file [R]). The cosign bundle file goes.

(c) **`keys`:** none; `trusted_model_card_keys` (config) or `--trusted-model-card-key` (flag) pin full keys.

(d) **Identity:** SHA-256(`"chio.weights.model-card.body-digest.v1"` || 0x00 || canonical body). Any lineage or bind record that names a card names this digest, never the envelope or a cosign bundle digest.

(e) **Binding members:** audience absent (a card is a publisher statement for any kernel that pins the publisher); purpose: schema id; subject: `weights_hash`, checked against the loaded weights (present); expiry `expires_at` (present); sequence absent: a re-issued card is a new statement, and the kernel's pinned key set is the control. Not added: a model name or version member; the weights hash is the artifact identity (cutover-wave-items adversarial case "different artifact name or version" applies to the guard-module and manifest cases; for the card, the case is "weights hash differs").

(f) **Wire type:** `ModelCard` derives `PartialEq, Eq` (`:153`); no signature inside. Envelope as 3.5.

(g) **Negative tests:** the eight names of cutover-wave-items [R]: `model_card_signed_by_a_trusted_key_is_accepted_and_binds`; `model_card_with_no_trusted_key_refuses_before_the_file_is_read`; `model_card_signed_outside_the_trusted_set_is_refused`; `model_card_with_one_changed_body_byte_is_refused`; `model_card_signed_under_another_role_is_refused`; `model_card_whose_weights_hash_differs_from_the_presented_weights_is_refused`; `weights_policy_required_with_an_empty_key_list_fails_to_load`; `leftover_cosign_bundle_never_makes_an_unsigned_model_card_acceptable`. Added here: `model_card_with_fractional_seconds_is_refused`.

### 3.7 `chio.web3.deployment-promotion-approval.v1` (new id)

(a) **Role:** `GovernanceAuthority` (CR-8, MASTER-PLAN 3.1 [R]). Signed by the new `chio web3 deployment-approval sign` through a `GovernanceAuthority` `RoleSigner`; verified by `chio web3 deployment-approval verify`, called by `contracts/scripts/promote-deployment.mjs` (cutover-wave-items "Wave 6" [R]). Replaces the ECDSA security-owner check at `promote-deployment.mjs:343-362` [R].

(b) **Body** (cutover-wave-items "Wave 6" [R]; no Rust struct on main):

| Member | JSON type | Bound | Required |
|---|---|---|---|
| `schema` | string | const `chio.web3.deployment-promotion-approval.v1` | yes |
| `chain_id` | string | CAIP-2 `^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$` | yes |
| `deployment_manifest_sha256` | string | `^[0-9a-f]{64}$` | yes |
| `contract_package_sha256` | string | `^[0-9a-f]{64}$` | yes |
| `assurance_artifact_sha256` | string | `^[0-9a-f]{64}$` | yes |
| `approver` | string | 1..256 (label, authenticates nothing) | yes |
| `approved_at` | integer | unix seconds, default bound | yes |
| `expires_at` | integer | unix seconds; `> approved_at` (Rust) | yes |
| `nonce` | string | `^[0-9a-f]{64}$` (32 random bytes) | yes |

All members required, unknown members refused (ruling [R]). The three `_sha256` digests are SHA-256 over the raw file bytes (the command recomputes them from the files, never from text input [R]); they are file digests, not body digests, and take no domain.

**Envelope:** shared form `{body, signer, signature}`.

(c) **`keys`:** none; `--trusted-deployment-approval-key` (repeatable, no default) pins full keys.

(d) **Identity:** SHA-256(`"chio.web3.deployment-promotion-approval.body-digest.v1"` || 0x00 || canonical body), for logs and the promotion record.

(e) **Binding members:** audience `chain_id` plus the three digests (one exact promotion on one chain); purpose: schema id (confused deputy: a `Capability` or `OperatorConfig` key cannot sign it, w1b test [R]); subject: the deployment manifest digest; expiry `expires_at` (equal to `--at` refuses [R]); sequence absent: replaying an approval within its window re-authorizes the same promotion, which is idempotent; `nonce` only makes two approvals for one promotion distinct. The verifier keeps no nonce store; stated so nobody reads replay protection into `nonce`.

(f) **Wire type:** new Rust types in `chio-cli` with `deny_unknown_fields`; envelope as 3.5.

(g) **Negative tests:** the names of cutover-wave-items "Wave 6" [R]: `deployment_approval_with_no_trusted_key_refuses_before_opening_the_file`; `deployment_approval_signer_outside_the_set_is_refused`; `deployment_approval_for_another_chain_is_refused`; `deployment_approval_with_a_changed_manifest_is_refused`; `deployment_approval_with_a_changed_contract_package_is_refused`; `deployment_approval_with_a_changed_assurance_artifact_is_refused`; `expired_deployment_approval_is_refused`; `deployment_approval_expiring_at_the_check_time_is_refused`; `deployment_approval_under_another_id_does_not_verify`; `valid_deployment_approval_is_accepted`; script test `promote_script_refuses_without_a_verified_approval`. Added: `deployment_approval_with_an_unknown_member_is_refused`.

## 4. Plan corrections that apply

- MASTER-PLAN section 3 (KeyId hex, `pk1.`, `sig1.`, wrapper v2, SHA-256 outside the wrapper) and 3.1 (CR-3, CR-8, `OperatorConfig`, `GovernanceAuthority`, model-card reversal) [R].
- MASTER-PLAN 5.2 (signer fields are `KeyId`) and 5.4 (`did:chio:<KeyId>`) [R].
- role-table-ruled: D6 (swarm profile to `OperatorConfig`, signing path change); Q-A (pheromone transit deleted); TransportAuth removed, target enum 36 after the three-way Recovery split and CR-7 `AuthorityRecovery` [R].
- w1b section 11: model-card and deployment-approval rows land with their registration at the freeze [R].
- cutover-wave-items: Sigstore item (a); "Wave 6" CR-8; "Hedged signing breaks identity hashes"; "Generated wire types over signature text derive Hash and Ord" [R].
- freeze-README rules 1 to 9 [R].

## 5. Dependencies and overlaps

- **f1-kernel-artifacts:** owns `SignedExportEnvelope` in `chio-core-types`; tranche 2 convention 1 (`signer` KeyId replaces `signerKey`) must match what it freezes for that type. Conflict check listed under For the steward.
- **f2-edge-guards:** owns `chio.manifest.v1`. 3.4 embeds its manifest body and moves its signature to `manifest_signature`.
- **f2-control-plane-registry:** owns `chio.enterprise-migration-transition.v1`, whose head digest 3.4 carries.
- **Wave cards:** wave 3 `chio-process` (3.2 digest), wave 3 `chio-runtime-core` (3.5, and the pheromone removal if ruled), wave 3 `chio-weights` and wave 4 `chio-policy` (3.6), wave 6 `chio-cli` (all signers; 3.3, 3.4, 3.7 verifiers), w8k (`chio key` seed handling) for `load_existing_authority_keypair`.
- **Card a8r** (runtime config requires verifier keys) and **a8s** (operator files off Sigstore): already on main or queued; this card does not change their pins.

## 6. Must not change

- `chio.runtime.admission-profile.v1` and `chio.runtime.pheromone-policy-decision.v1` are not signed ids here.
- The trust floor rules (`admission.rs:127-162`): rollback, same-version mismatch, previous-hash chain.
- The cage policy canonical-file rule (`decode_cage_policy` refuses non-canonical bytes, `:832-838`).
- The model-card kernel binding rules in `card.rs:1-27` (subset containment, banned tools, expiry).

## 7. Tests

Per-id negative tests are in 3.2(g) to 3.7(g). Role tests for w1b `tests/role_signer.rs` (most exist by name in w1b):
- `operator_config_signs_exactly_its_schemas` gains `chio.weights.model-card.v1` (w1b [R]); if the three pheromone ids are deleted it loses `chio.runtime.pheromone-policy.v1`, `chio.runtime.peer-weights.v1`, `chio.pheromone.query-report.v1`.
- `capability_and_receipt_roles_refuse_each_operator_config_schema` (loops the same list).
- `capability_and_operator_config_roles_refuse_the_deployment_promotion_approval` (w1b [R]).
- `governance_authority_signs_exactly_its_schemas` (renamed from `..._only_the_governance_receipt`, w1b [R]).
- New: `operator_config_signs_the_swarm_profile_and_receipt_role_refuses_it`; `receipt_role_signs_the_container_launch_and_operator_config_refuses_it`.

Example tests (freeze-README section 4): per frozen id one valid example and invalid examples pinned at: `/signerKey` or `/signer_public_key` present (`additionalProperties`); `/signer` not 64 hex (`pattern`); `/body/keyId` present in the trust bundle (`additionalProperties`); `/state` = `exited` (`enum`); `/routes/x/bridge` = `ftp` (`enum`); `/body/issued_at` with fractional seconds (`pattern`); `/keys` with 19 entries (`maxProperties`); deployment approval missing `/body/nonce` (`required`).

## 8. Acceptance evidence

The freeze-README section 5 commands, in order, all green. Then, each must print nothing:

```
git grep -nE '"signerKey"|"signer_public_key"|"registered_public_key"|"trusted_signer_public_key"' HEAD -- spec/schemas/chio-wire/v1/process spec/schemas/chio-wire/v1/security/mcp-cage-launch-policy-body.schema.json spec/schemas/chio-wire/v1/security/mcp-cage-launch-policy-v1.schema.json spec/schemas/chio-runtime/v1/verifier-trust-bundle.schema.json spec/schemas/chio-wire/v1/runtime/runtime-verifier-trust-bundle-body.schema.json
git grep -nE '"(algorithm|alg|suite|suiteId)"' HEAD -- spec/schemas/chio-wire/v1/process spec/schemas/chio-wire/v1/weights spec/schemas/chio-wire/v1/web3
git grep -n 'expectation_id' HEAD -- spec/schemas/chio-wire/v1/process/swarm-profile.schema.json
```

And `python3 scripts/gen-signed-artifact-schemas.py --check` lists `chio.weights.model-card.v1` and `chio.web3.deployment-promotion-approval.v1` with one `freeze-1.json` each.

## 9. Unverified

- `chio_manifest::NativeSyscallProfile` variants, `chio_cage::ExecutionIdentity` and `BrokerPeerIdentity` exact members and ranges, `RecordId` cap: not opened; the PR author lists them from the Rust types.
- `CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA` value not opened.
- Whether `bind_worker_profile` checks `process_id` and `attempt` of the launch record; whether the journal refuses a second record per `(process_id, attempt)`.
- `spec/schemas/model-card.v1.json` path (named in a doc comment only).
- Whether a `spec/schemas/chio-wire/v1/web3/` or `weights/` directory exists; the paths in 3.0 are proposals.
- Whether `Record` (hashed into `record_sha256`) holds any signature bytes; `manifests` are unsigned `ToolManifest` bodies (`state.rs:129` [V]); the rest of `Record` was not read.
- The meaning of `revocationAuthorityRoots` values (no reader beyond the emptiness check was found in `chio-runtime-core/src` [V grep]).

## Findings on main

Identity or comparison over signed bytes:

- **F1.** `SignedContainerLaunchRecord::sha256` hashes the whole envelope, signature included (`crates/kernel/chio-process/src/container_launch.rs:135-140`), and that value is the `record_sha256` of the worker profile's `LaunchRef` (`:150-157`). With hedged signing, re-signing one record gives a different reference. Fix: 3.2(d), body digest under `chio.process.container-launch.body-digest.v1`.
- **F2.** The cage launch policy is identified by `sha256_hex` of the whole signed file, signature included: `compose_cage_required_launch_with_prepared_broker` (`crates/products/chio-cli/src/cli/mcp/cage_policy.rs:134`), the launch-factory contract (`:160`), `load_native_mcp_launch` (`:786`). Fix: 3.4(d).
- **F3.** `cage_launch_contract_digests` hashes the nested `SignedManifest`, signature included (`:632`), and `resolve_launch_manifest_registry` compares the policy's signed manifest with the admitted one byte for byte, signatures included (`:880-893`). Two honest signatures over one manifest never compare equal. Fix: compare the manifest body digest and the signer KeyId (3.4(b), (d)).
- **F4.** `trusted_transition_signers` are ordered by `to_hex()` of the full key (`:657`); `to_hex` is deleted by w1a. Fix: order by KeyId.

Other defects:

- **F5.** The cage policy trust root must be "strong Ed25519" (`parse_cage_policy_trust_root`, `:804-814`); w1a deletes `algorithm()` and `is_weak_ed25519()`. Fix: parse `pk1.` text, no algorithm check.
- **F6.** The committed `spec/schemas/chio-wire/v1/process/swarm-profile.schema.json` names `binding/expectation_id`, but the Rust binding has `runtime_authority_id` and `qualification_id` (`crates/kernel/chio-kernel/src/admission_operation/runtime_participant.rs:57-61`). The schema was captured from an older body; the generator did not catch the drift.
- **F7.** The swarm profile is verified against two different keys: the kernel key at install (`swarm.rs:315-316`) and `issuer` in `host_routes` (`:369`). Fixed by D6: one pinned `OperatorConfig` key for both.
- **F8.** `install` takes the kernel's federation local id from the profile (`swarm.rs:351`) instead of checking that the profile names this kernel. Fix: 3.3(e).
- **F9.** `revocationAuthorityRoots` is required non-empty (`chio-runtime-core/src/admission.rs:101`) and read nowhere else in `src`: a signed member that authenticates nothing.
- **F10.** `chio runtime sign-*` load the signing key with `load_existing_authority_keypair` (`signing.rs:13, 29, 47, 70`), the same loader used for the capability authority seed. CR-3's point is that a kernel's hot key must not sign its configuration; the wave 6 card wraps it in an `OperatorConfig` `RoleSigner` and the docs stop suggesting the authority seed.
- **F11 (float members).** `RuntimePeerWeight.weight: f64` (`types.rs:70`) and `RuntimePheromonePolicyRule.threshold_total_strength: f64` (`types.rs:100`) are floats inside signed bodies; canonical JSON of floats is fragile across languages. Moot if item 1 below deletes both ids.

## For the steward

1. **Three ids sent back as probable DELETE (Q-A knock-on).** `chio.pheromone.query-report.v1` is produced only by `chio pheromone query` over the `chio-pheromone-runtime` SQLite store (`crates/products/chio-cli/src/cli/chio/dispatch/pheromone/runtime.rs:60-80` [V]), which only `chio pheromone receive` fills (`:8-57` [V]); role-table-ruled (owner rule) says `chio-pheromone-runtime` is deleted with transit under Q-A. The CLI's signing command also validates the report through the pheromone runtime's advisory parser (`signing.rs:62-69` [V]). `chio.runtime.pheromone-policy.v1` and `chio.runtime.peer-weights.v1` are verified only together with a query report (`crates/kernel/chio-runtime-core/src/pheromone_policy.rs:30-68` [V]: a policy without a query report is refused, `missing_runtime_pheromone_advisory`). With the query report gone, neither can ever pass. Recommendation: DELETE all three with transit (D1, flow whole), plus `RuntimePheromonePolicy*`, `RuntimePeerWeights`, `evaluate_runtime_pheromone_policy`, the three `chio runtime sign-*` commands and `chio runtime peer-weights-hash` (`signing.rs:25-100`). **Ruling needed:** `pheromone_policy.rs:30-34` refuses every destructive admission that lacks all three artifacts (`runtime_pheromone_required_for_destructive`). Deleting the ids must either delete that requirement or keep destructive admission refused; the author recommends deleting the requirement with the ids, because no production loader supplies them (CR-3 text), so main already refuses every destructive runtime admission on that path.
2. **`chio.treaty-epoch.v1`** (OperatorConfig; struct in `chio-runtime-core`; only `crates/kernel/chio-runtime-harness/src/treaty.rs:61-90` signs, per cutover-wave-items [R]) belongs in freeze-README T2-2 (federation), as that table already lists it. Its schema is `spec/schemas/chio-runtime/v1/treaty-epoch.schema.json` [V registry]. With no production signer it is a D2 candidate; the lead ruled it a row, so it is frozen, not deleted, unless the lead says otherwise.
3. **`chio.root-policy.v1`** (OperatorConfig; signed in `chio-core-types/src/root_authority/root_policy.rs:480-490` [R w1b]) belongs in T2-4 (`spec/schemas/chio-wire/v1/root_authority/root-policy-body.schema.json` [V]). Tranche 1 does not list it; T2-4 does.
4. **Convention check with f1-kernel-artifacts:** tranche 2 freezes `SignedExportEnvelope` as `{body, signer, signature}`. If f1 freezes another member name or keeps a full key, 3.5 to 3.7 follow f1 and this card is amended.
5. **3.4 changes the cage policy envelope beyond the convention** (adds `manifest_signature` and `keys`). Reason: keeping the nested `SignedManifest` puts a signature inside a signed body, which breaks rule 5 for every digest over the body (F2, F3). Please confirm.
6. **Cage launch policy has no expiry** on main. An old signed policy for the same server stays valid while the migration head matches. The author did not add `expires_at` (no threat beyond what the head bounds); the steward may want one for parity with the runtime configs.
7. **Container launch role.** Ruled `Receipt` (kernel key). It is local evidence that no one verifies in production (3.2(a)); if nothing will ever verify it, a D1 read may delete the signature and keep the record unsigned. Not changed here.

## Review bar

1. **Domain separation:** every frozen id has its own schema id in the wrapper and a named body-digest domain (3.2(d) to 3.7(d)); the two new swarm digests get their own domains (3.3(b)).
2. **Identity over bodies:** F1 to F3 fixed by body digests; envelopes gain `assert_not_impl_any!` (each (f)).
3. **Hedged signing:** F1 and F3 were the deterministic-signing assumptions; tests `container_launch_record_digest_excludes_the_signature` and `cage_launch_contract_digest_is_unchanged_when_the_manifest_is_resigned` pin the fix.
4. **Constant-time, zeroize, Debug:** n/a to schemas; no secret member in any frozen body (`receipt.signer_seed_path` is a path, not a seed).
5. **Fail closed:** unknown members, unknown signer ids, empty trusted sets and extra side-table keys refuse (each (g)); item 1 asks for the destructive-admission rule explicitly.
6. **Negative test per property:** each (g) and section 7.
7. **Illegal states:** closed enums (`state`, `failure_class`, `bridge`), KeyId instead of free key strings, `keys` table only for named ids. The `if`/`then` shape rules stay in Rust and are pinned by invalid examples.
8. **No TOCTOU:** the cage policy is read once, verified, and the verified body is used (`decode_cage_policy` returns the body); the model card and approval commands recompute digests from the files they were given (3.7(b)).
9. **Replay, downgrade, confused deputy:** each (e); role refusals in section 7; no algorithm member anywhere, so no downgrade surface.
