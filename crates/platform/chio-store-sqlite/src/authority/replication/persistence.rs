use super::*;
use chio_kernel::authority::replication::{validate_state, MAX_AUTHORITY_CHAIN};
use serde::{de::DeserializeOwned, Serialize};

#[derive(PartialEq, Eq)]
pub(super) struct ReplicationState {
    pub anchor: AuthorityReplicationAnchor,
    pub commitment: String,
    pub chain: Vec<SignedAuthorityTransition>,
    pub latest: Option<SignedAuthoritySnapshot>,
    pub observed_ms: u64,
}

pub(in crate::authority) fn read_snapshot(
    connection: &Connection,
) -> Result<AuthoritySnapshot, AuthorityStoreError> {
    let (key_id, generation, rotated_at) =
        SqliteCapabilityAuthority::read_public_state_from_connection(connection)?;
    let snapshot = AuthoritySnapshot {
        key_id,
        generation,
        rotated_at,
        trusted_keys: SqliteCapabilityAuthority::read_trusted_key_snapshots(connection)?,
    };
    validate_state(&snapshot)?;
    Ok(snapshot)
}

impl ReplicationState {
    // Structural consistency only. The caller authenticates the anchor,
    // transitions and envelope against the independently enrolled policy.
    fn validate_structure(&self) -> Result<(), AuthorityStoreError> {
        if self.chain.len() > MAX_AUTHORITY_CHAIN {
            return Err(refused("authority chain limit exceeded"));
        }
        let anchor_digest = self.anchor.commitment()?;
        let mut generation = self.anchor.snapshot.generation;
        let mut head = anchor_digest.clone();
        let mut rotated_at = self.anchor.snapshot.rotated_at;
        let mut key_id = self.anchor.snapshot.key_id;
        for transition in &self.chain {
            let body = &transition.body;
            generation = generation
                .checked_add(1)
                .ok_or_else(|| refused("authority generation exhausted"))?;
            if body.generation != generation
                || body.rotated_at < rotated_at
                || body.previous_commitment != head
                || body.anchor_digest != anchor_digest
                || body.stream_id != self.anchor.stream_id
            {
                return Err(refused("invalid persisted authority transition"));
            }
            head = transition.commitment()?;
            rotated_at = body.rotated_at;
            key_id = body.key_id;
        }
        authority_generation(generation)?;
        authority_sqlite_integer(rotated_at, "rotation time")?;
        if self.commitment != head {
            return Err(refused("authority head commitment differs from history"));
        }
        if let Some(latest) = &self.latest {
            validate_state(&latest.snapshot)?;
            let proof = latest
                .proof
                .as_ref()
                .ok_or_else(|| refused("authority envelope is missing its proof"))?;
            // Transition bodies remain stable across randomized signatures.
            if latest.snapshot.generation != generation
                || latest.snapshot.key_id != key_id
                || latest.snapshot.rotated_at != rotated_at
                || proof.signer != key_id
                || proof.anchor_digest != anchor_digest
                || proof.stream_id != self.anchor.stream_id
                || proof.chain_commitment != head
                || proof.transitions.len() != self.chain.len()
                || proof
                    .transitions
                    .iter()
                    .zip(&self.chain)
                    .any(|(left, right)| left.body != right.body)
            {
                return Err(refused(
                    "authority envelope differs from replication history",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn read_replication(
    connection: &Connection,
) -> Result<Option<ReplicationState>, AuthorityStoreError> {
    let row = connection
        .query_row(
            "SELECT anchor_json, head_commitment, chain_json, latest_envelope_json, observed_ms
         FROM authority_replication WHERE singleton_id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(anchor, commitment, chain, latest, observed)| {
        let state = ReplicationState {
            anchor: decode(&anchor)?,
            commitment,
            chain: decode(&chain)?,
            latest: latest.as_deref().map(decode).transpose()?,
            observed_ms: authority_unsigned(observed, "replication clock floor")?,
        };
        state.validate_structure()?;
        Ok(state)
    })
    .transpose()
}

pub(super) fn require_replication(
    connection: &Connection,
) -> Result<ReplicationState, AuthorityStoreError> {
    read_replication(connection)?
        .ok_or_else(|| refused("authority replication requires an out-of-band pinned anchor"))
}

pub(super) fn insert_anchor(
    connection: &Connection,
    anchor: &AuthorityReplicationAnchor,
    now: UnixMillis,
) -> Result<(), AuthorityStoreError> {
    if read_snapshot(connection)? != anchor.snapshot {
        return Err(refused("authority bootstrap state differs from anchor"));
    }
    let commitment = anchor.commitment()?;
    write_authority_row(
        connection,
        "INSERT INTO authority_replication(singleton_id, anchor_json, head_commitment, chain_json, observed_ms)
         VALUES (1, ?1, ?2, '[]', ?3)",
        params![encode(anchor)?, commitment, authority_sqlite_integer(now.get(), "replication clock floor")?],
    )?;
    let stored = require_replication(connection)?;
    if stored.anchor != *anchor
        || !stored.chain.is_empty()
        || stored.latest.is_some()
        || stored.observed_ms != now.get()
    {
        return Err(refused("authority anchor was not persisted exactly"));
    }
    Ok(())
}

pub(super) fn write_replication(
    connection: &Connection,
    state: &ReplicationState,
) -> Result<(), AuthorityStoreError> {
    state.validate_structure()?;
    write_authority_row(
        connection,
        "UPDATE authority_replication SET head_commitment = ?1, chain_json = ?2,
         latest_envelope_json = ?3, observed_ms = ?4
         WHERE singleton_id = 1 AND observed_ms <= ?4 AND anchor_json = ?5",
        params![
            state.commitment,
            encode(&state.chain)?,
            state.latest.as_ref().map(encode).transpose()?,
            authority_sqlite_integer(state.observed_ms, "replication clock floor")?,
            encode(&state.anchor)?
        ],
    )?;
    // Readback must preserve the exact signatures just written.
    if require_replication(connection)? != *state {
        return Err(refused(
            "authority replication state was not persisted exactly",
        ));
    }
    Ok(())
}

pub(in crate::authority) fn persist_snapshot(
    connection: &Connection,
    snapshot: &AuthoritySnapshot,
) -> Result<(), AuthorityStoreError> {
    // Verified transitions may change a lifecycle and append issuers, but
    // cannot remove a previous issuer or rewrite its activation record.
    validate_state(snapshot)?;
    let previous = read_snapshot(connection)?;
    if snapshot.generation <= previous.generation || snapshot.rotated_at < previous.rotated_at {
        return Err(refused("authority generation or rotation time regressed"));
    }
    let added = snapshot
        .trusted_keys
        .get(previous.trusted_keys.len()..)
        .ok_or_else(|| refused("authority history was truncated"))?;
    if added.first().is_some_and(|key| {
        key.generation <= previous.generation || key.activated_at < previous.rotated_at
    }) {
        return Err(refused("authority history contains a backdated key"));
    }
    let retained = previous.trusted_keys.iter().zip(&snapshot.trusted_keys);
    if retained.clone().any(|(old, next)| {
        old.key_id != next.key_id
            || old.generation != next.generation
            || old.activated_at != next.activated_at
    }) {
        return Err(refused("authority key activation history changed"));
    }
    for (old, next) in retained {
        if old.lifecycle != next.lifecycle {
            write_authority_row(
                connection,
                "UPDATE authority_trusted_keys SET lifecycle_json = ?1
                 WHERE key_id = ?2 AND generation = ?3 AND activated_at = ?4 AND lifecycle_json = ?5",
                params![
                    encode_lifecycle(&next.lifecycle)?,
                    old.key_id.to_hex(),
                    authority_generation(old.generation)?,
                    authority_sqlite_integer(old.activated_at, "activation time")?,
                    encode_lifecycle(&old.lifecycle)?
                ],
            )?;
        }
    }
    for key in added {
        persist_trusted_key(
            connection,
            key.key_id,
            key.generation,
            key.activated_at,
            &key.lifecycle,
        )?;
    }
    write_authority_row(
        connection,
        "UPDATE authority_state SET signer_key_id = ?1, generation = ?2, rotated_at = ?3
         WHERE singleton_id = 1 AND signer_key_id = ?4 AND generation = ?5 AND rotated_at = ?6",
        params![
            snapshot.key_id.to_hex(),
            authority_generation(snapshot.generation)?,
            authority_sqlite_integer(snapshot.rotated_at, "rotation time")?,
            previous.key_id.to_hex(),
            authority_generation(previous.generation)?,
            authority_sqlite_integer(previous.rotated_at, "rotation time")?
        ],
    )?;
    if read_snapshot(connection)? != *snapshot {
        return Err(refused("authority snapshot was not persisted exactly"));
    }
    Ok(())
}

pub(super) fn decode<T: DeserializeOwned>(text: &str) -> Result<T, AuthorityStoreError> {
    Ok(chio_core::canonical::UntrustedJsonText::from_wire(
        text.as_bytes(),
        MAX_AUTHORITY_WIRE_BYTES,
    )?
    .decode_signed()?)
}
pub(super) fn encode<T: Serialize>(value: &T) -> Result<String, AuthorityStoreError> {
    let text = serde_json::to_string(value).map_err(chio_core::error::Error::from)?;
    if text.len() > MAX_AUTHORITY_WIRE_BYTES {
        return Err(refused("authority replication record too large"));
    }
    Ok(text)
}
