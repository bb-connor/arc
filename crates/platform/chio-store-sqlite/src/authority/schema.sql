CREATE TABLE IF NOT EXISTS authority_state (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                signer_key_id TEXT NOT NULL
                    CHECK (typeof(signer_key_id) = 'text'
                       AND length(signer_key_id) = 64
                       AND length(CAST(signer_key_id AS BLOB)) = 64
                       AND instr(signer_key_id, char(0)) = 0
                       AND signer_key_id NOT GLOB '*[^0-9a-f]*'),
                generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
                rotated_at INTEGER NOT NULL CHECK (typeof(rotated_at) = 'integer' AND rotated_at >= 0),
                observed_ms INTEGER NOT NULL CHECK (typeof(observed_ms) = 'integer' AND observed_ms >= 0) DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS authority_trusted_keys (
                key_id TEXT NOT NULL PRIMARY KEY
                    CHECK (typeof(key_id) = 'text'
                       AND length(key_id) = 64
                       AND length(CAST(key_id AS BLOB)) = 64
                       AND instr(key_id, char(0)) = 0
                       AND key_id NOT GLOB '*[^0-9a-f]*'),
                generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation > 0),
                activated_at INTEGER NOT NULL CHECK (typeof(activated_at) = 'integer' AND activated_at >= 0),
                lifecycle_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS authority_cluster_fence (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                leader_url TEXT,
                election_term INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                authority_generation INTEGER NOT NULL DEFAULT 0,
                authority_rotated_at INTEGER NOT NULL DEFAULT 0
            );


            CREATE TABLE IF NOT EXISTS authority_budget_anchor_commits (
                commit_sequence INTEGER PRIMARY KEY CHECK (commit_sequence > 0),
                previous_chain_digest TEXT NOT NULL,
                chain_digest TEXT NOT NULL UNIQUE,
                anchor_set_digest TEXT NOT NULL,
                leader_url TEXT NOT NULL CHECK (leader_url <> ''),
                election_term INTEGER NOT NULL CHECK (election_term > 0),
                committed_at INTEGER NOT NULL CHECK (committed_at >= 0),
                signer_key_id TEXT NOT NULL
                    CHECK (typeof(signer_key_id) = 'text'
                       AND length(signer_key_id) = 64
                       AND length(CAST(signer_key_id AS BLOB)) = 64
                       AND instr(signer_key_id, char(0)) = 0
                       AND signer_key_id NOT GLOB '*[^0-9a-f]*'),
                signature TEXT NOT NULL
                    CHECK (typeof(signature) = 'text'
                       AND length(signature) = 6175
                       AND length(CAST(signature AS BLOB)) = 6175
                       AND instr(signature, char(0)) = 0
                       AND substr(signature, 1, 5) = 'sig1.'
                       AND substr(signature, 6) NOT GLOB '*[^A-Za-z0-9_-]*'
                       AND substr(signature, -1) IN ('A', 'Q', 'g', 'w'))
            );

            CREATE TRIGGER IF NOT EXISTS authority_budget_anchor_commits_immutable
            BEFORE UPDATE ON authority_budget_anchor_commits
            BEGIN
                SELECT RAISE(ABORT, 'budget anchor commitment is immutable');
            END;

            CREATE TRIGGER IF NOT EXISTS authority_budget_anchor_commits_no_delete
            BEFORE DELETE ON authority_budget_anchor_commits
            BEGIN
                SELECT RAISE(ABORT, 'budget anchor commitment is immutable');
            END;

CREATE TABLE IF NOT EXISTS authority_replication (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            anchor_json TEXT NOT NULL,
            head_commitment TEXT NOT NULL,
            chain_json TEXT NOT NULL,
            latest_envelope_json TEXT,
            observed_ms INTEGER NOT NULL CHECK (observed_ms >= 0)
        );
        CREATE TRIGGER IF NOT EXISTS authority_replication_anchor_immutable
        BEFORE UPDATE OF anchor_json ON authority_replication
        BEGIN SELECT RAISE(ABORT, 'authority replication anchor is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS authority_replication_no_delete
        BEFORE DELETE ON authority_replication
        BEGIN SELECT RAISE(ABORT, 'authority replication anchor is immutable'); END;
