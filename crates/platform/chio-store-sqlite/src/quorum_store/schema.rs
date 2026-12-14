//! Fresh quorum collection schema. The store holds no secret: members sign
//! in their own custody and the coordinator keeps only signed outputs.
pub(super) const QUORUM_STORE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS quorum_collection_sessions (
    session_id TEXT PRIMARY KEY CHECK (
        typeof(session_id) = 'text'
        AND length(session_id) = 64 AND instr(session_id, char(0)) = 0 AND octet_length(session_id) <= 256 AND session_id NOT GLOB '*[^0-9a-f]*'
    ),
    authorization_slot_id TEXT NOT NULL UNIQUE CHECK (
        typeof(authorization_slot_id) = 'text'
        AND length(authorization_slot_id) = 64
        AND instr(authorization_slot_id, char(0)) = 0
        AND octet_length(authorization_slot_id) <= 256
        AND authorization_slot_id NOT GLOB '*[^0-9a-f]*'
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text' AND length(scope_id) BETWEEN 1 AND 256
        AND instr(scope_id, char(0)) = 0 AND octet_length(scope_id) <= 1024
    ),
    key_epoch INTEGER NOT NULL CHECK (key_epoch > 0),
    authorization_id TEXT NOT NULL CHECK (
        typeof(authorization_id) = 'text'
        AND length(authorization_id) = 64
        AND instr(authorization_id, char(0)) = 0
        AND octet_length(authorization_id) <= 256
        AND authorization_id NOT GLOB '*[^0-9a-f]*'
    ),
    signing_message_digest TEXT NOT NULL CHECK (
        typeof(signing_message_digest) = 'text'
        AND length(signing_message_digest) = 64
        AND instr(signing_message_digest, char(0)) = 0
        AND octet_length(signing_message_digest) <= 256
        AND signing_message_digest NOT GLOB '*[^0-9a-f]*'
    ),
    roster_digest TEXT NOT NULL CHECK (
        typeof(roster_digest) = 'text'
        AND length(roster_digest) = 64 AND instr(roster_digest, char(0)) = 0 AND octet_length(roster_digest) <= 256 AND roster_digest NOT GLOB '*[^0-9a-f]*'
    ),
    coordinator_id TEXT NOT NULL CHECK (
        typeof(coordinator_id) = 'text' AND length(coordinator_id) BETWEEN 1 AND 128
        AND instr(coordinator_id, char(0)) = 0 AND octet_length(coordinator_id) <= 128
    ),
    resource_fence INTEGER NOT NULL CHECK (resource_fence > 0),
    authorization_body_json BLOB NOT NULL CHECK (
        typeof(authorization_body_json) = 'blob' AND length(authorization_body_json) BETWEEN 1 AND 65536
    ),
    bound_checkpoint_id TEXT NOT NULL CHECK (
        typeof(bound_checkpoint_id) = 'text'
        AND length(bound_checkpoint_id) = 64
        AND instr(bound_checkpoint_id, char(0)) = 0
        AND octet_length(bound_checkpoint_id) <= 256
        AND bound_checkpoint_id NOT GLOB '*[^0-9a-f]*'
    ),
    bound_checkpoint_json BLOB NOT NULL CHECK (
        typeof(bound_checkpoint_json) = 'blob' AND length(bound_checkpoint_json) BETWEEN 1 AND 65536
    ),
    state TEXT NOT NULL CHECK (
        state IN ('collecting', 'certificate_ready', 'completed', 'burned')
    ),
    row_version INTEGER NOT NULL CHECK (row_version > 0),
    -- At most 255 members, each a member id and one 6,175-byte sig1 text.
    signatures_json BLOB NOT NULL CHECK (
        typeof(signatures_json) = 'blob' AND length(signatures_json) BETWEEN 2 AND 2097152
    ),
    -- The federation crate bounds a completed authorization at 4 MiB.
    authorization_blob BLOB CHECK (
        authorization_blob IS NULL
        OR (typeof(authorization_blob) = 'blob' AND length(authorization_blob) BETWEEN 1 AND 4194304)
    ),
    signer_set_digest TEXT CHECK (
        signer_set_digest IS NULL
        OR (typeof(signer_set_digest) = 'text' AND length(signer_set_digest) = 64
            AND instr(signer_set_digest, char(0)) = 0 AND octet_length(signer_set_digest) <= 256
            AND signer_set_digest NOT GLOB '*[^0-9a-f]*')
    ),
    availability_receipt TEXT CHECK (
        availability_receipt IS NULL
        OR (typeof(availability_receipt) = 'text' AND length(availability_receipt) BETWEEN 1 AND 256
            AND instr(availability_receipt, char(0)) = 0 AND octet_length(availability_receipt) <= 256)
    ),
    burn_reason TEXT CHECK (
        burn_reason IS NULL
        OR (typeof(burn_reason) = 'text' AND length(burn_reason) BETWEEN 1 AND 256
            AND instr(burn_reason, char(0)) = 0 AND octet_length(burn_reason) <= 256)
    ),
    coordinator_worker_id TEXT NOT NULL CHECK (coordinator_worker_id <> ''),
    coordinator_lease_id TEXT NOT NULL CHECK (coordinator_lease_id <> ''),
    coordinator_owner_epoch INTEGER NOT NULL CHECK (coordinator_owner_epoch > 0),
    lease_expires_at_unix_ms INTEGER NOT NULL CHECK (lease_expires_at_unix_ms > 0),
    source_store_uuid TEXT NOT NULL CHECK (source_store_uuid <> ''),
    source_lease_id TEXT NOT NULL CHECK (source_lease_id <> ''),
    source_owner_epoch INTEGER NOT NULL CHECK (source_owner_epoch > 0),
    created_at_unix_ms INTEGER NOT NULL CHECK (created_at_unix_ms > 0),
    updated_at_unix_ms INTEGER NOT NULL CHECK (updated_at_unix_ms >= created_at_unix_ms),
    record_digest TEXT NOT NULL CHECK (
        typeof(record_digest) = 'text'
        AND length(record_digest) = 64 AND instr(record_digest, char(0)) = 0 AND octet_length(record_digest) <= 256 AND record_digest NOT GLOB '*[^0-9a-f]*'
    ),
    CHECK (
        (state = 'collecting'
         AND authorization_blob IS NULL AND signer_set_digest IS NULL
         AND availability_receipt IS NULL AND burn_reason IS NULL)
        OR
        (state IN ('certificate_ready', 'completed')
         AND authorization_blob IS NOT NULL AND signer_set_digest IS NOT NULL
         AND availability_receipt IS NOT NULL AND burn_reason IS NULL)
        OR
        (state = 'burned' AND burn_reason IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS quorum_collection_sessions_scope_epoch
ON quorum_collection_sessions(scope_id, key_epoch, state);

-- Member side: one authorization per (slot, member), never reset by a
-- session or an epoch.
CREATE TABLE IF NOT EXISTS quorum_member_sign_once (
    slot_id TEXT NOT NULL CHECK (
        typeof(slot_id) = 'text'
        AND length(slot_id) = 64 AND instr(slot_id, char(0)) = 0 AND octet_length(slot_id) <= 256 AND slot_id NOT GLOB '*[^0-9a-f]*'
    ),
    member_id TEXT NOT NULL CHECK (
        typeof(member_id) = 'text' AND length(member_id) BETWEEN 1 AND 64
        AND instr(member_id, char(0)) = 0 AND octet_length(member_id) <= 64
        AND member_id NOT GLOB '*[^!-~]*'
    ),
    authorization_id TEXT NOT NULL CHECK (
        typeof(authorization_id) = 'text'
        AND length(authorization_id) = 64
        AND instr(authorization_id, char(0)) = 0
        AND octet_length(authorization_id) <= 256
        AND authorization_id NOT GLOB '*[^0-9a-f]*'
    ),
    recorded_at_unix_ms INTEGER NOT NULL CHECK (recorded_at_unix_ms > 0),
    source_store_uuid TEXT NOT NULL CHECK (source_store_uuid <> ''),
    source_lease_id TEXT NOT NULL CHECK (source_lease_id <> ''),
    source_owner_epoch INTEGER NOT NULL CHECK (source_owner_epoch > 0),
    record_digest TEXT NOT NULL CHECK (
        typeof(record_digest) = 'text'
        AND length(record_digest) = 64 AND instr(record_digest, char(0)) = 0 AND octet_length(record_digest) <= 256 AND record_digest NOT GLOB '*[^0-9a-f]*'
    ),
    PRIMARY KEY (slot_id, member_id)
);

-- Drains one (scope, epoch) of live collections before the epoch anchor
-- advances. A staged or anchored row refuses new claims for that epoch.
CREATE TABLE IF NOT EXISTS quorum_roster_rotations (
    rotation_id TEXT PRIMARY KEY CHECK (
        typeof(rotation_id) = 'text'
        AND length(rotation_id) = 64 AND instr(rotation_id, char(0)) = 0 AND octet_length(rotation_id) <= 256 AND rotation_id NOT GLOB '*[^0-9a-f]*'
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text' AND length(scope_id) BETWEEN 1 AND 256
        AND instr(scope_id, char(0)) = 0 AND octet_length(scope_id) <= 1024
    ),
    key_epoch INTEGER NOT NULL CHECK (key_epoch > 0),
    state TEXT NOT NULL CHECK (state IN ('staged', 'anchored', 'discarded')),
    state_version INTEGER NOT NULL CHECK (state_version BETWEEN 1 AND 2),
    burn_summary_json BLOB NOT NULL CHECK (
        typeof(burn_summary_json) = 'blob' AND length(burn_summary_json) BETWEEN 1 AND 16777216
    ),
    burn_root TEXT NOT NULL CHECK (
        typeof(burn_root) = 'text'
        AND length(burn_root) = 64 AND instr(burn_root, char(0)) = 0 AND octet_length(burn_root) <= 256 AND burn_root NOT GLOB '*[^0-9a-f]*'
    ),
    anchored_checkpoint_id TEXT CHECK (
        anchored_checkpoint_id IS NULL
        OR (typeof(anchored_checkpoint_id) = 'text' AND length(anchored_checkpoint_id) = 64
            AND instr(anchored_checkpoint_id, char(0)) = 0 AND octet_length(anchored_checkpoint_id) <= 256
            AND anchored_checkpoint_id NOT GLOB '*[^0-9a-f]*')
    ),
    anchored_checkpoint_json BLOB CHECK (
        anchored_checkpoint_json IS NULL
        OR (typeof(anchored_checkpoint_json) = 'blob' AND length(anchored_checkpoint_json) BETWEEN 1 AND 65536)
    ),
    source_store_uuid TEXT NOT NULL CHECK (source_store_uuid <> ''),
    source_lease_id TEXT NOT NULL CHECK (source_lease_id <> ''),
    source_owner_epoch INTEGER NOT NULL CHECK (source_owner_epoch > 0),
    created_at_unix_ms INTEGER NOT NULL CHECK (created_at_unix_ms > 0),
    updated_at_unix_ms INTEGER NOT NULL CHECK (updated_at_unix_ms >= created_at_unix_ms),
    record_digest TEXT NOT NULL CHECK (
        typeof(record_digest) = 'text'
        AND length(record_digest) = 64 AND instr(record_digest, char(0)) = 0 AND octet_length(record_digest) <= 256 AND record_digest NOT GLOB '*[^0-9a-f]*'
    ),
    CHECK (
        (state = 'staged' AND state_version = 1
         AND anchored_checkpoint_id IS NULL AND anchored_checkpoint_json IS NULL)
        OR
        (state = 'anchored' AND state_version = 2
         AND anchored_checkpoint_id IS NOT NULL AND anchored_checkpoint_json IS NOT NULL)
        OR
        (state = 'discarded' AND state_version = 2
         AND anchored_checkpoint_id IS NULL AND anchored_checkpoint_json IS NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS quorum_roster_rotations_live_scope
ON quorum_roster_rotations(scope_id)
WHERE state = 'staged';

CREATE UNIQUE INDEX IF NOT EXISTS quorum_roster_rotations_anchored_epoch
ON quorum_roster_rotations(scope_id, key_epoch)
WHERE state = 'anchored';

CREATE TABLE IF NOT EXISTS quorum_roster_links (
    roster_digest TEXT PRIMARY KEY CHECK (
        typeof(roster_digest) = 'text' AND length(roster_digest) = 64 AND instr(roster_digest, char(0)) = 0
        AND octet_length(roster_digest) = 64 AND roster_digest NOT GLOB '*[^0-9a-f]*'
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text' AND length(scope_id) BETWEEN 1 AND 256
        AND instr(scope_id, char(0)) = 0 AND octet_length(scope_id) <= 1024
    ),
    key_epoch INTEGER NOT NULL CHECK (key_epoch > 0),
    predecessor_roster_digest TEXT CHECK (
        predecessor_roster_digest IS NULL OR (typeof(predecessor_roster_digest) = 'text' AND length(predecessor_roster_digest) = 64 AND instr(predecessor_roster_digest, char(0)) = 0
        AND octet_length(predecessor_roster_digest) = 64 AND predecessor_roster_digest NOT GLOB '*[^0-9a-f]*')
    ),
    link_blob BLOB NOT NULL CHECK (
        typeof(link_blob) = 'blob' AND length(link_blob) BETWEEN 2 AND 1048576
    ),
    rotation_action_json BLOB CHECK (
        rotation_action_json IS NULL
        OR (typeof(rotation_action_json) = 'blob' AND length(rotation_action_json) BETWEEN 2 AND 65536)
    ),
    source_store_uuid TEXT NOT NULL CHECK (source_store_uuid <> ''),
    source_lease_id TEXT NOT NULL CHECK (source_lease_id <> ''),
    source_owner_epoch INTEGER NOT NULL CHECK (source_owner_epoch > 0),
    recorded_at_unix_ms INTEGER NOT NULL CHECK (recorded_at_unix_ms > 0),
    record_digest TEXT NOT NULL CHECK (
        typeof(record_digest) = 'text' AND length(record_digest) = 64 AND instr(record_digest, char(0)) = 0
        AND octet_length(record_digest) = 64 AND record_digest NOT GLOB '*[^0-9a-f]*'
    ),
    CHECK ((key_epoch = 1) = (predecessor_roster_digest IS NULL)),
    CHECK ((key_epoch = 1) = (rotation_action_json IS NULL))
);

CREATE INDEX IF NOT EXISTS quorum_roster_links_scope_epoch
    ON quorum_roster_links(scope_id, key_epoch);

CREATE TABLE IF NOT EXISTS quorum_active_rosters (
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text' AND length(scope_id) BETWEEN 1 AND 256
        AND instr(scope_id, char(0)) = 0 AND octet_length(scope_id) <= 1024
    ),
    key_epoch INTEGER NOT NULL CHECK (key_epoch > 1),
    roster_digest TEXT NOT NULL CHECK (
        typeof(roster_digest) = 'text' AND length(roster_digest) = 64 AND instr(roster_digest, char(0)) = 0
        AND octet_length(roster_digest) = 64 AND roster_digest NOT GLOB '*[^0-9a-f]*'
    ),
    epoch_checkpoint_id TEXT NOT NULL UNIQUE CHECK (
        typeof(epoch_checkpoint_id) = 'text' AND length(epoch_checkpoint_id) = 64 AND instr(epoch_checkpoint_id, char(0)) = 0
        AND octet_length(epoch_checkpoint_id) = 64 AND epoch_checkpoint_id NOT GLOB '*[^0-9a-f]*'
    ),
    rotation_id TEXT NOT NULL UNIQUE REFERENCES quorum_roster_rotations(rotation_id),
    activated_at_unix_ms INTEGER NOT NULL CHECK (activated_at_unix_ms > 0),
    PRIMARY KEY (scope_id, key_epoch)
);

CREATE TABLE IF NOT EXISTS quorum_projection_commits (
    projection_key TEXT NOT NULL CHECK (projection_key <> ''),
    projection_sequence INTEGER NOT NULL CHECK (projection_sequence > 0),
    projection_type TEXT NOT NULL CHECK (
        projection_type IN ('collection', 'sign_once', 'rotation', 'roster_link')
    ),
    mutation_kind TEXT NOT NULL CHECK (mutation_kind <> ''),
    record_digest TEXT NOT NULL CHECK (
        typeof(record_digest) = 'text'
        AND length(record_digest) = 64
        AND instr(record_digest, char(0)) = 0
        AND octet_length(record_digest) <= 256
        AND record_digest NOT GLOB '*[^0-9a-f]*'
    ),
    previous_chain_digest TEXT NOT NULL CHECK (
        typeof(previous_chain_digest) = 'text'
        AND length(previous_chain_digest) = 64
        AND instr(previous_chain_digest, char(0)) = 0
        AND octet_length(previous_chain_digest) <= 256
        AND previous_chain_digest NOT GLOB '*[^0-9a-f]*'
    ),
    chain_digest TEXT NOT NULL CHECK (
        typeof(chain_digest) = 'text'
        AND length(chain_digest) = 64
        AND instr(chain_digest, char(0)) = 0
        AND octet_length(chain_digest) <= 256
        AND chain_digest NOT GLOB '*[^0-9a-f]*'
    ),
    store_uuid TEXT NOT NULL CHECK (store_uuid <> ''),
    store_lease_id TEXT NOT NULL CHECK (store_lease_id <> ''),
    store_owner_epoch INTEGER NOT NULL CHECK (store_owner_epoch > 0),
    PRIMARY KEY (projection_key, projection_sequence)
);

CREATE UNIQUE INDEX IF NOT EXISTS quorum_projection_commits_chain
ON quorum_projection_commits(chain_digest);

CREATE TRIGGER IF NOT EXISTS quorum_collection_sessions_no_delete
BEFORE DELETE ON quorum_collection_sessions
BEGIN
    SELECT RAISE(ABORT, 'quorum collection tombstones cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS quorum_collection_sessions_transition
BEFORE UPDATE ON quorum_collection_sessions
WHEN NEW.session_id <> OLD.session_id
  OR NEW.authorization_slot_id <> OLD.authorization_slot_id
  OR NEW.scope_id <> OLD.scope_id
  OR NEW.key_epoch <> OLD.key_epoch
  OR NEW.authorization_id <> OLD.authorization_id
  OR NEW.signing_message_digest <> OLD.signing_message_digest
  OR NEW.roster_digest <> OLD.roster_digest
  OR NEW.coordinator_id <> OLD.coordinator_id
  OR NEW.resource_fence <> OLD.resource_fence
  OR NEW.authorization_body_json <> OLD.authorization_body_json
  OR NEW.bound_checkpoint_id <> OLD.bound_checkpoint_id
  OR NEW.bound_checkpoint_json <> OLD.bound_checkpoint_json
  OR NEW.row_version <> OLD.row_version + 1
  OR NEW.source_store_uuid <> OLD.source_store_uuid
  OR NEW.source_owner_epoch < OLD.source_owner_epoch
  OR NEW.created_at_unix_ms <> OLD.created_at_unix_ms
  OR NEW.updated_at_unix_ms < OLD.updated_at_unix_ms
  OR NOT (
      (NEW.coordinator_worker_id = OLD.coordinator_worker_id
       AND NEW.coordinator_lease_id = OLD.coordinator_lease_id
       AND NEW.coordinator_owner_epoch = OLD.coordinator_owner_epoch
       AND NEW.lease_expires_at_unix_ms >= OLD.lease_expires_at_unix_ms)
      OR
      ((NEW.coordinator_worker_id <> OLD.coordinator_worker_id
        OR NEW.coordinator_lease_id <> OLD.coordinator_lease_id)
       AND NEW.coordinator_owner_epoch = OLD.coordinator_owner_epoch + 1
       AND NEW.lease_expires_at_unix_ms > OLD.lease_expires_at_unix_ms)
  )
  OR NOT (
      (OLD.state = 'collecting' AND NEW.state = 'collecting'
       AND NEW.authorization_blob IS NULL AND NEW.signer_set_digest IS NULL
       AND NEW.availability_receipt IS NULL AND NEW.burn_reason IS NULL)
      OR
      (OLD.state = 'collecting' AND NEW.state IN ('certificate_ready', 'completed')
       AND NEW.signatures_json = OLD.signatures_json
       AND NEW.authorization_blob IS NOT NULL AND NEW.signer_set_digest IS NOT NULL
       AND NEW.availability_receipt IS NOT NULL AND NEW.burn_reason IS NULL)
      OR
      (OLD.state IN ('certificate_ready', 'completed')
       AND NEW.state IN ('certificate_ready', 'completed')
       AND NOT (OLD.state = 'completed' AND NEW.state = 'certificate_ready')
       AND NEW.signatures_json = OLD.signatures_json
       AND NEW.authorization_blob = OLD.authorization_blob
       AND NEW.signer_set_digest = OLD.signer_set_digest
       AND NEW.availability_receipt = OLD.availability_receipt
       AND NEW.burn_reason IS NULL)
      OR
      (OLD.state IN ('collecting', 'certificate_ready') AND NEW.state = 'burned'
       AND NEW.signatures_json = OLD.signatures_json
       AND NEW.authorization_blob IS OLD.authorization_blob
       AND NEW.signer_set_digest IS OLD.signer_set_digest
       AND NEW.availability_receipt IS OLD.availability_receipt
       AND NEW.burn_reason IS NOT NULL)
      OR
      (OLD.state = 'burned' AND NEW.state = 'burned'
       AND NEW.signatures_json = OLD.signatures_json
       AND NEW.authorization_blob IS OLD.authorization_blob
       AND NEW.signer_set_digest IS OLD.signer_set_digest
       AND NEW.availability_receipt IS OLD.availability_receipt
       AND NEW.burn_reason = OLD.burn_reason)
  )
BEGIN
    SELECT RAISE(ABORT, 'invalid quorum collection transition');
END;

CREATE TRIGGER IF NOT EXISTS quorum_member_sign_once_immutable
BEFORE UPDATE ON quorum_member_sign_once
BEGIN
    SELECT RAISE(ABORT, 'quorum sign-once records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS quorum_member_sign_once_no_delete
BEFORE DELETE ON quorum_member_sign_once
BEGIN
    SELECT RAISE(ABORT, 'quorum sign-once records are immutable');
END;

CREATE TRIGGER IF NOT EXISTS quorum_roster_rotations_no_delete
BEFORE DELETE ON quorum_roster_rotations
BEGIN
    SELECT RAISE(ABORT, 'quorum rotation records cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS quorum_roster_rotations_transition
BEFORE UPDATE ON quorum_roster_rotations
WHEN NEW.rotation_id <> OLD.rotation_id
  OR NEW.scope_id <> OLD.scope_id
  OR NEW.key_epoch <> OLD.key_epoch
  OR NEW.burn_summary_json <> OLD.burn_summary_json
  OR NEW.burn_root <> OLD.burn_root
  OR NEW.source_store_uuid <> OLD.source_store_uuid
  OR NEW.source_owner_epoch < OLD.source_owner_epoch
  OR NEW.created_at_unix_ms <> OLD.created_at_unix_ms
  OR NEW.updated_at_unix_ms < OLD.updated_at_unix_ms
  OR NOT (OLD.state = 'staged' AND NEW.state IN ('anchored', 'discarded') AND NEW.state_version = 2)
BEGIN
    SELECT RAISE(ABORT, 'invalid quorum rotation transition');
END;

CREATE TRIGGER IF NOT EXISTS quorum_roster_links_immutable
BEFORE UPDATE ON quorum_roster_links
BEGIN
    SELECT RAISE(ABORT, 'quorum roster links are immutable');
END;

CREATE TRIGGER IF NOT EXISTS quorum_roster_links_no_delete
BEFORE DELETE ON quorum_roster_links
BEGIN
    SELECT RAISE(ABORT, 'quorum roster links are append-only');
END;

CREATE TRIGGER IF NOT EXISTS quorum_active_rosters_immutable
BEFORE UPDATE ON quorum_active_rosters
BEGIN
    SELECT RAISE(ABORT, 'quorum roster activations are immutable');
END;

CREATE TRIGGER IF NOT EXISTS quorum_active_rosters_no_delete
BEFORE DELETE ON quorum_active_rosters
BEGIN
    SELECT RAISE(ABORT, 'quorum roster activations are append-only');
END;

CREATE TRIGGER IF NOT EXISTS quorum_projection_commits_immutable
BEFORE UPDATE ON quorum_projection_commits
BEGIN
    SELECT RAISE(ABORT, 'quorum projection commits are immutable');
END;

CREATE TRIGGER IF NOT EXISTS quorum_projection_commits_no_delete
BEFORE DELETE ON quorum_projection_commits
BEGIN
    SELECT RAISE(ABORT, 'quorum projection commits are immutable');
END;
"#;
