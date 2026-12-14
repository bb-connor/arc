use chio_core_types::merkle::MerkleConsistencyProof;
use chio_core_types::{canonical_json_bytes, Hash, MerkleTree};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::seal::SealedHead;
use crate::{
    KeyLogPolicy, KeyLogState, KeyringError, Result, SealEvidence, SignedKeyActivationCommit,
    SignedKeyLogCheckpoint, SignedKeyLogEvent, WitnessedActivationSet,
};

/// The most checkpoints, events or activation commits one synchronization
/// page carries. A page is bounded by bytes first: it holds whole events up
/// to [`crate::MAX_CANONICAL_RECORD_BYTES`], and the reader resumes from the
/// page's last checkpoint. This cap applies to each page, never to the log.
pub const MAX_SYNC_ITEMS: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogPin {
    pub checkpoint_sequence: u64,
    pub tree_size: u64,
    pub checkpoint_hash: Hash,
    pub root_hash: Hash,
    pub signing_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogSyncResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_checkpoint_hash: Option<Hash>,
    #[serde(deserialize_with = "deserialize_bounded_sync_vec")]
    pub checkpoints: Vec<SignedKeyLogCheckpoint>,
    #[serde(deserialize_with = "deserialize_bounded_sync_vec")]
    pub event_envelopes: Vec<SignedKeyLogEvent>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_nonempty_bounded_sync_vec"
    )]
    pub activation_commits: Vec<SignedKeyActivationCommit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency_proof: Option<MerkleConsistencyProof>,
    /// The highest seal over this page's history, with its checkpoint, so
    /// a reader that lacks it can verify and retain it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<SealEvidence>,
}

fn deserialize_bounded_sync_vec<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct SyncVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T> Visitor<'de> for SyncVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 4096 synchronization records")
        }

        fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if sequence
                .size_hint()
                .is_some_and(|size| size > MAX_SYNC_ITEMS)
            {
                return Err(serde::de::Error::custom(
                    "synchronization record count exceeds 4096",
                ));
            }
            let mut values =
                Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(MAX_SYNC_ITEMS));
            while let Some(value) = sequence.next_element()? {
                if values.len() == MAX_SYNC_ITEMS {
                    return Err(serde::de::Error::custom(
                        "synchronization record count exceeds 4096",
                    ));
                }
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(SyncVisitor(std::marker::PhantomData))
}

fn deserialize_nonempty_bounded_sync_vec<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let values = deserialize_bounded_sync_vec(deserializer)?;
    if values.is_empty() {
        return Err(serde::de::Error::custom(
            "activation_commits must contain at least one record when present",
        ));
    }
    Ok(values)
}

impl KeyLogSyncResponse {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let response: Self = crate::from_bounded_json(bytes)?;
        response.validate_bounds()?;
        Ok(response)
    }

    pub fn validate_bounds(&self) -> Result<()> {
        if self.checkpoints.len() > MAX_SYNC_ITEMS
            || self.event_envelopes.len() > MAX_SYNC_ITEMS
            || self.activation_commits.len() > MAX_SYNC_ITEMS
        {
            return Err(KeyringError::Canonical(
                "key-log synchronization response exceeds item limit".to_string(),
            ));
        }
        if chio_core_types::canonical_json_bytes(self)?.len() > crate::MAX_CANONICAL_RECORD_BYTES {
            return Err(KeyringError::Canonical(
                "key-log synchronization response exceeds 1048576 bytes".to_string(),
            ));
        }
        // Typed callers can construct vectors that the persistent decoder refuses.
        for checkpoint in self
            .checkpoints
            .iter()
            .chain(self.seal.iter().filter_map(|seal| seal.checkpoint.as_ref()))
        {
            checkpoint.check_witness_order()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedKeyLog {
    pub events: Vec<SignedKeyLogEvent>,
    pub checkpoints: Vec<SignedKeyLogCheckpoint>,
    pub activation_commits: Vec<SignedKeyActivationCommit>,
    pub state: KeyLogState,
    pub pin: KeyLogPin,
}

struct RetainedKeyLog<'a> {
    events: &'a [SignedKeyLogEvent],
    checkpoints: &'a [SignedKeyLogCheckpoint],
    activation_commits: &'a [SignedKeyActivationCommit],
}

struct SyncVerification<'a> {
    retained: RetainedKeyLog<'a>,
    response: &'a KeyLogSyncResponse,
    policy: &'a KeyLogPolicy,
    now: u64,
    require_witness_quorum: bool,
    enforce_response_bounds: bool,
    sealed_through: Option<SealedHead>,
}

pub(crate) fn verify_sync_update(
    retained_events: &[SignedKeyLogEvent],
    retained_checkpoints: &[SignedKeyLogCheckpoint],
    retained_commits: &[SignedKeyActivationCommit],
    response: &KeyLogSyncResponse,
    policy: &KeyLogPolicy,
    now: u64,
    require_witness_quorum: bool,
    sealed_through: Option<SealedHead>,
) -> Result<VerifiedKeyLog> {
    verify_sync_update_inner(SyncVerification {
        retained: RetainedKeyLog {
            events: retained_events,
            checkpoints: retained_checkpoints,
            activation_commits: retained_commits,
        },
        response,
        policy,
        now,
        require_witness_quorum,
        enforce_response_bounds: true,
        sealed_through,
    })
}

pub(crate) fn verify_retained_history(
    events: &[SignedKeyLogEvent],
    checkpoints: &[SignedKeyLogCheckpoint],
    commits: &[SignedKeyActivationCommit],
    policy: &KeyLogPolicy,
    now: u64,
    require_witness_quorum: bool,
    sealed_through: Option<SealedHead>,
) -> Result<VerifiedKeyLog> {
    verify_sync_update_inner(SyncVerification {
        retained: RetainedKeyLog {
            events: &[],
            checkpoints: &[],
            activation_commits: &[],
        },
        response: &KeyLogSyncResponse {
            base_checkpoint_hash: None,
            checkpoints: checkpoints.to_vec(),
            event_envelopes: events.to_vec(),
            activation_commits: commits.to_vec(),
            consistency_proof: None,
            seal: None,
        },
        policy,
        now,
        require_witness_quorum,
        enforce_response_bounds: false,
        sealed_through,
    })
}

fn verify_sync_update_inner(verification: SyncVerification<'_>) -> Result<VerifiedKeyLog> {
    let SyncVerification {
        retained:
            RetainedKeyLog {
                events: retained_events,
                checkpoints: retained_checkpoints,
                activation_commits: retained_commits,
            },
        response,
        policy,
        now,
        require_witness_quorum,
        enforce_response_bounds,
        sealed_through,
    } = verification;
    if enforce_response_bounds {
        response.validate_bounds()?;
    }
    if !synchronization_shape_is_valid(
        retained_events.len(),
        retained_checkpoints.len(),
        response.event_envelopes.len(),
        response.checkpoints.len(),
    ) {
        return Err(KeyringError::InvalidCheckpoint(
            "synchronization ranges are not contiguous",
        ));
    }

    match retained_checkpoints.last() {
        Some(base) => {
            if response.base_checkpoint_hash != Some(base.checkpoint_hash()?) {
                return Err(KeyringError::InvalidCheckpoint(
                    "synchronization base checkpoint mismatch",
                ));
            }
        }
        None => {
            if response.base_checkpoint_hash.is_some() || response.consistency_proof.is_some() {
                return Err(KeyringError::InvalidCheckpoint(
                    "genesis synchronization has an unexpected base",
                ));
            }
        }
    }

    let mut events = retained_events.to_vec();
    events.extend(response.event_envelopes.iter().cloned());
    let mut checkpoints = retained_checkpoints.to_vec();
    checkpoints.extend(response.checkpoints.iter().cloned());
    let mut activation_commits = retained_commits.to_vec();
    activation_commits.extend(response.activation_commits.iter().cloned());

    for checkpoint in &checkpoints {
        policy.validate_checkpoint_time(checkpoint.body.issued_at, now)?;
        if require_witness_quorum {
            checkpoint.verify_witnesses(&policy.witness_keys)?;
        } else {
            checkpoint.verify_witness_signatures(&policy.witness_keys)?;
        }
    }
    for activation in &activation_commits {
        policy.validate_checkpoint_time(activation.body.committed_at, now)?;
    }

    if let Some(base) = retained_checkpoints.last() {
        let candidate = checkpoints.last().ok_or(KeyringError::InvalidCheckpoint(
            "synchronization candidate is absent",
        ))?;
        if candidate.body.tree_size > base.body.tree_size {
            let proof =
                response
                    .consistency_proof
                    .as_ref()
                    .ok_or(KeyringError::InvalidCheckpoint(
                        "growing synchronization omitted consistency proof",
                    ))?;
            if proof.old_size != base.body.tree_size || proof.new_size != candidate.body.tree_size {
                return Err(KeyringError::InvalidCheckpoint(
                    "consistency proof size mismatch",
                ));
            }
            proof.verify(&base.body.root_hash, &candidate.body.root_hash)?;
        } else if response.consistency_proof.is_some() {
            return Err(KeyringError::InvalidCheckpoint(
                "non-growing synchronization supplied consistency proof",
            ));
        }
    }

    let history = WitnessedActivationSet::verify_complete(
        &events,
        &checkpoints,
        &activation_commits,
        policy,
    )?;
    let state = KeyLogState::replay_sealed(events.iter(), &history, policy, sealed_through)?;
    let candidate = checkpoints.last().ok_or(KeyringError::InvalidCheckpoint(
        "synchronization candidate is absent",
    ))?;
    let pin = KeyLogPin {
        checkpoint_sequence: candidate.body.checkpoint_sequence,
        tree_size: candidate.body.tree_size,
        checkpoint_hash: candidate.checkpoint_hash()?,
        root_hash: candidate.body.root_hash,
        signing_epoch: state.signing_epoch(),
    };
    Ok(VerifiedKeyLog {
        events,
        checkpoints,
        activation_commits,
        state,
        pin,
    })
}

/// The next synchronization page after `base`, or from genesis without one.
///
/// The page carries whole events with their checkpoints, as many as fit in
/// [`crate::MAX_CANONICAL_RECORD_BYTES`] and at most [`MAX_SYNC_ITEMS`]. Its
/// last checkpoint is the cursor: the reader pins it and asks again. With no
/// event left after `base`, the page carries only the activation commits
/// the reader lacks. One record that does not fit alone in a page is
/// refused. The caller has verified the history; this only cuts it.
pub(crate) fn synchronization_page(
    base: Option<&KeyLogPin>,
    events: &[SignedKeyLogEvent],
    checkpoints: &[SignedKeyLogCheckpoint],
    activation_commits: &[SignedKeyActivationCommit],
    seals: &[SealEvidence],
) -> Result<KeyLogSyncResponse> {
    if events.is_empty() || events.len() != checkpoints.len() {
        return Err(KeyringError::StateInvariant(
            "key log cannot produce a synchronization response",
        ));
    }
    let (checkpoint_start, event_start, commit_start, base_checkpoint_hash) = match base {
        Some(pin) => {
            let checkpoint_index =
                usize::try_from(pin.checkpoint_sequence).map_err(|_| KeyringError::NumericRange)?;
            let checkpoint =
                checkpoints
                    .get(checkpoint_index)
                    .ok_or(KeyringError::InvalidCheckpoint(
                        "synchronization pin is unknown",
                    ))?;
            let expected_signing_epoch = u64::try_from(
                activation_commits
                    .iter()
                    .filter(|commit| commit.body.checkpoint_sequence <= pin.checkpoint_sequence)
                    .count(),
            )
            .map_err(|_| KeyringError::NumericRange)?;
            if checkpoint.checkpoint_hash()? != pin.checkpoint_hash
                || checkpoint.body.tree_size != pin.tree_size
                || checkpoint.body.root_hash != pin.root_hash
                || pin.signing_epoch > expected_signing_epoch
            {
                return Err(KeyringError::InvalidCheckpoint(
                    "synchronization pin does not match durable history",
                ));
            }
            (
                checkpoint_index
                    .checked_add(1)
                    .ok_or(KeyringError::NumericRange)?,
                usize::try_from(pin.tree_size).map_err(|_| KeyringError::NumericRange)?,
                usize::try_from(pin.signing_epoch).map_err(|_| KeyringError::NumericRange)?,
                Some(pin.checkpoint_hash),
            )
        }
        None => (0, 0, 0, None),
    };

    let maximum_page_end = synchronization_page_end(event_start, events.len())?;
    if maximum_page_end <= event_start {
        return commit_only_page(
            base_checkpoint_hash,
            activation_commits,
            commit_start,
            page_seal(seals, checkpoints, checkpoints.len())?,
        );
    }
    // Whole events and their checkpoints, while their own bytes fit. The
    // response adds framing, the consistency proof and activation commits,
    // so this end is an upper bound; bisection below it finds the largest
    // end whose response fits. The page size grows with its end.
    let mut record_bytes = 0_usize;
    let mut upper = event_start;
    while upper < maximum_page_end {
        let checkpoint_index = checkpoint_start
            .checked_add(upper - event_start)
            .ok_or(KeyringError::NumericRange)?;
        let event = events.get(upper).ok_or(KeyringError::NumericRange)?;
        let checkpoint = checkpoints
            .get(checkpoint_index)
            .ok_or(KeyringError::NumericRange)?;
        let event_bytes = canonical_json_bytes(event)?.len();
        let checkpoint_bytes = canonical_json_bytes(checkpoint)?.len();
        record_bytes = record_bytes
            .checked_add(event_bytes)
            .and_then(|total| total.checked_add(checkpoint_bytes))
            .ok_or(KeyringError::NumericRange)?;
        if record_bytes > crate::MAX_CANONICAL_RECORD_BYTES {
            break;
        }
        upper += 1;
    }
    let tree = if event_start > 0 {
        Some(MerkleTree::from_hashes(
            events
                .get(..upper)
                .ok_or(KeyringError::NumericRange)?
                .iter()
                .map(SignedKeyLogEvent::merkle_leaf_hash)
                .collect::<Result<Vec<_>>>()?,
        )?)
    } else {
        None
    };
    let mut lower = event_start
        .checked_add(1)
        .ok_or(KeyringError::NumericRange)?;
    let mut response = None;
    while lower <= upper {
        let candidate_end = lower + (upper - lower) / 2;
        let candidate = build_sync_response_page(
            events,
            checkpoints,
            activation_commits,
            tree.as_ref(),
            SyncPageWindow {
                checkpoint_start,
                event_start,
                commit_start,
                base_checkpoint_hash,
                page_end: candidate_end,
            },
            seals,
        )?;
        if canonical_json_bytes(&candidate)?.len() <= crate::MAX_CANONICAL_RECORD_BYTES {
            response = Some(candidate);
            lower = candidate_end
                .checked_add(1)
                .ok_or(KeyringError::NumericRange)?;
        } else {
            upper = candidate_end.saturating_sub(1);
        }
    }
    let response = response.ok_or_else(|| {
        KeyringError::Canonical(
            "one key-log synchronization record exceeds the 1048576-byte page limit".to_string(),
        )
    })?;
    response.validate_bounds()?;
    Ok(response)
}

/// The page for a reader that holds every event: the activation commits it
/// lacks, as many as fit.
fn commit_only_page(
    base_checkpoint_hash: Option<Hash>,
    activation_commits: &[SignedKeyActivationCommit],
    commit_start: usize,
    seal: Option<SealEvidence>,
) -> Result<KeyLogSyncResponse> {
    let mut commit_end = commit_start
        .checked_add(MAX_SYNC_ITEMS)
        .map_or(activation_commits.len(), |end| {
            end.min(activation_commits.len())
        });
    loop {
        if commit_end == commit_start && commit_start < activation_commits.len() {
            return Err(KeyringError::Canonical(
                "one key-log activation commit exceeds the 1048576-byte page limit".to_string(),
            ));
        }
        let response = KeyLogSyncResponse {
            base_checkpoint_hash,
            checkpoints: Vec::new(),
            event_envelopes: Vec::new(),
            activation_commits: activation_commits
                .get(commit_start..commit_end)
                .ok_or(KeyringError::NumericRange)?
                .to_vec(),
            consistency_proof: None,
            seal: seal.clone(),
        };
        if canonical_json_bytes(&response)?.len() <= crate::MAX_CANONICAL_RECORD_BYTES {
            response.validate_bounds()?;
            return Ok(response);
        }
        commit_end = commit_start + (commit_end - commit_start) / 2;
    }
}

struct SyncPageWindow {
    checkpoint_start: usize,
    event_start: usize,
    commit_start: usize,
    base_checkpoint_hash: Option<Hash>,
    page_end: usize,
}

/// One candidate page. `tree` covers at least the candidate's events and is
/// present whenever the page extends a base.
fn build_sync_response_page(
    events: &[SignedKeyLogEvent],
    checkpoints: &[SignedKeyLogCheckpoint],
    activation_commits: &[SignedKeyActivationCommit],
    tree: Option<&MerkleTree>,
    window: SyncPageWindow,
    seals: &[SealEvidence],
) -> Result<KeyLogSyncResponse> {
    let SyncPageWindow {
        checkpoint_start,
        event_start,
        commit_start,
        base_checkpoint_hash,
        page_end,
    } = window;
    let checkpoint_end = checkpoint_start
        .checked_add(page_end.saturating_sub(event_start))
        .ok_or(KeyringError::NumericRange)?;
    let candidate_checkpoint_sequence = checkpoints
        .get(checkpoint_end.saturating_sub(1))
        .ok_or(KeyringError::InvalidCheckpoint(
            "synchronization candidate is absent",
        ))?
        .body
        .checkpoint_sequence;
    let commit_end = activation_commits
        .partition_point(|commit| commit.body.checkpoint_sequence <= candidate_checkpoint_sequence);
    let consistency_proof = if event_start > 0 && event_start < page_end {
        let tree = tree.ok_or(KeyringError::StateInvariant(
            "a page after a base needs the event tree",
        ))?;
        Some(MerkleConsistencyProof {
            old_size: u64::try_from(event_start).map_err(|_| KeyringError::NumericRange)?,
            new_size: u64::try_from(page_end).map_err(|_| KeyringError::NumericRange)?,
            audit_path: tree.consistency_proof_between(event_start, page_end)?,
        })
    } else {
        None
    };
    Ok(KeyLogSyncResponse {
        base_checkpoint_hash,
        checkpoints: checkpoints
            .get(checkpoint_start..checkpoint_end)
            .ok_or(KeyringError::NumericRange)?
            .to_vec(),
        event_envelopes: events
            .get(event_start..page_end)
            .ok_or(KeyringError::NumericRange)?
            .to_vec(),
        activation_commits: activation_commits
            .get(commit_start..commit_end)
            .ok_or(KeyringError::NumericRange)?
            .to_vec(),
        consistency_proof,
        seal: page_seal(seals, checkpoints, checkpoint_end)?,
    })
}

/// The highest seal over the first `end` checkpoints, carrying its
/// checkpoint.
fn page_seal(
    seals: &[SealEvidence],
    checkpoints: &[SignedKeyLogCheckpoint],
    end: usize,
) -> Result<Option<SealEvidence>> {
    let Some(seal) = seals
        .iter()
        .filter(|seal| {
            usize::try_from(seal.head.checkpoint_sequence).is_ok_and(|index| index < end)
        })
        .max_by_key(|seal| seal.head.checkpoint_sequence)
    else {
        return Ok(None);
    };
    let checkpoint = seal.retained_checkpoint(checkpoints)?.clone();
    Ok(Some(SealEvidence {
        checkpoint: Some(checkpoint),
        ..seal.clone()
    }))
}

fn synchronization_shape_is_valid(
    retained_event_count: usize,
    retained_checkpoint_count: usize,
    response_event_count: usize,
    response_checkpoint_count: usize,
) -> bool {
    retained_event_count == retained_checkpoint_count
        && response_event_count == response_checkpoint_count
        && retained_event_count
            .checked_add(response_event_count)
            .is_some_and(|count| count > 0)
}

pub(crate) fn synchronization_page_end(start: usize, total: usize) -> Result<usize> {
    start
        .checked_add(MAX_SYNC_ITEMS)
        .ok_or(KeyringError::NumericRange)
        .map(|end| end.min(total))
}

#[cfg(test)]
#[path = "sync_paging_tests.rs"]
mod paging_tests;

#[cfg(test)]
mod tests {
    use super::{synchronization_page_end, synchronization_shape_is_valid, MAX_SYNC_ITEMS};

    #[test]
    fn synchronization_limit_applies_to_each_page_not_retained_history() -> crate::Result<()> {
        assert!(synchronization_shape_is_valid(
            MAX_SYNC_ITEMS,
            MAX_SYNC_ITEMS,
            1,
            1,
        ));
        assert_eq!(
            synchronization_page_end(0, MAX_SYNC_ITEMS + 1)?,
            MAX_SYNC_ITEMS,
        );
        assert_eq!(
            synchronization_page_end(MAX_SYNC_ITEMS, MAX_SYNC_ITEMS + 1)?,
            MAX_SYNC_ITEMS + 1,
        );
        Ok(())
    }

    #[test]
    fn synchronization_shape_rejects_mismatched_and_empty_ranges() {
        assert!(synchronization_shape_is_valid(2, 2, 1, 1));
        assert!(!synchronization_shape_is_valid(2, 2, 0, 1));
        assert!(!synchronization_shape_is_valid(2, 1, 1, 1));
        assert!(!synchronization_shape_is_valid(0, 0, 0, 0));
    }
}
