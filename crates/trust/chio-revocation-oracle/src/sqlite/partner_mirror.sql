CREATE TABLE IF NOT EXISTS chio_partner_revocation_mirror (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    partner_id TEXT NOT NULL CHECK (length(partner_id) BETWEEN 1 AND 64),
    signed_root TEXT,
    signer_key_id BLOB NOT NULL,
    CHECK (length(signer_key_id) = CASE WHEN signed_root IS NULL THEN 0 ELSE 32 END)
) STRICT;
CREATE TABLE IF NOT EXISTS chio_partner_revocation_conflicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at_unix_ms INTEGER NOT NULL,
    reason TEXT NOT NULL,
    accepted_root TEXT,
    offered_root TEXT NOT NULL,
    offered_root_body_ref BLOB NOT NULL CHECK (length(offered_root_body_ref) = 32),
    signer_key_id BLOB NOT NULL CHECK (length(signer_key_id) = 32),
    UNIQUE (offered_root_body_ref, signer_key_id)
) STRICT;
