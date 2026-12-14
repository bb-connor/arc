//! Per-session journal for the Chio runtime.
//!
//! This crate provides an append-only, hash-chained journal that tracks
//! request history, cumulative data flow (bytes read/written), delegation
//! depth, and tool invocation sequence within a single session.
//!
//! The journal persists across requests within a session and is available
//! to all guards. Entries are tamper-evident: each entry includes a SHA-256
//! hash of the previous entry, forming a hash chain.
//!
//! # Design
//!
//! - **Append-only**: entries can only be added, never modified or removed.
//! - **Hash-chained**: each entry hashes the previous entry's hash for
//!   tamper detection.
//! - **Thread-safe**: the journal is wrapped in a `Mutex` for safe concurrent
//!   access from multiple guards.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Errors produced by the session journal.
#[derive(Debug, thiserror::Error)]
pub enum SessionJournalError {
    /// The journal's internal lock was poisoned.
    #[error("session journal lock poisoned")]
    LockPoisoned,

    /// A record field was empty, padded, or contained control characters.
    #[error("session journal record field {field} must be non-empty, unpadded, and control-free")]
    InvalidRecordField { field: &'static str },

    /// Hash chain integrity check failed.
    #[error("hash chain integrity violation at entry {index}: expected {expected}, got {actual}")]
    IntegrityViolation {
        index: usize,
        expected: String,
        actual: String,
    },
}

// ---------------------------------------------------------------------------
// Journal entry
// ---------------------------------------------------------------------------

/// A single entry in the session journal.
///
/// Each entry records a tool invocation along with data flow metrics and
/// a hash link to the previous entry for tamper detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Monotonically increasing sequence number within the session (0-based).
    pub sequence: u64,
    /// SHA-256 hash of the previous entry's canonical representation.
    /// The first entry uses the zero hash (64 hex zeros).
    pub prev_hash: String,
    /// SHA-256 hash of this entry's canonical representation (computed on append).
    pub entry_hash: String,
    /// Unix timestamp (seconds) when this entry was recorded.
    pub timestamp_secs: u64,
    /// The tool that was invoked.
    pub tool_name: String,
    /// The server that hosted the tool.
    pub server_id: String,
    /// The agent that made the invocation.
    pub agent_id: String,
    /// Bytes read during this invocation.
    pub bytes_read: u64,
    /// Bytes written during this invocation.
    pub bytes_written: u64,
    /// Delegation depth at the time of invocation.
    pub delegation_depth: u32,
    /// Whether the invocation was allowed or denied.
    pub allowed: bool,
}

/// The zero hash used as prev_hash for the first entry.
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn update_len_prefixed(hasher: &mut Sha256, value: &str) {
    let bytes = value.as_bytes();
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Compute the SHA-256 hash of an entry's canonical fields (excluding entry_hash).
fn compute_entry_hash(entry: &JournalEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.sequence.to_le_bytes());
    update_len_prefixed(&mut hasher, &entry.prev_hash);
    hasher.update(entry.timestamp_secs.to_le_bytes());
    update_len_prefixed(&mut hasher, &entry.tool_name);
    update_len_prefixed(&mut hasher, &entry.server_id);
    update_len_prefixed(&mut hasher, &entry.agent_id);
    hasher.update(entry.bytes_read.to_le_bytes());
    hasher.update(entry.bytes_written.to_le_bytes());
    hasher.update(entry.delegation_depth.to_le_bytes());
    hasher.update([u8::from(entry.allowed)]);
    hex::encode(hasher.finalize())
}

fn validate_record_field(value: &str, field: &'static str) -> Result<(), SessionJournalError> {
    if value.trim().is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(SessionJournalError::InvalidRecordField { field });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cumulative stats
// ---------------------------------------------------------------------------

/// Cumulative data flow statistics for a session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CumulativeDataFlow {
    /// Total bytes read across all invocations in the session.
    pub total_bytes_read: u64,
    /// Total bytes written across all invocations in the session.
    pub total_bytes_written: u64,
    /// Total number of tool invocations recorded.
    pub total_invocations: u64,
    /// Maximum delegation depth seen in the session.
    pub max_delegation_depth: u32,
}

/// Immutable guard-read snapshot captured under one journal lock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionJournalSnapshot {
    /// Session identifier for the journal that produced this snapshot.
    pub session_id: String,
    /// Number of entries present when the snapshot was captured.
    pub entry_count: usize,
    /// Hash of the most recent entry, or the zero hash for an empty journal.
    pub head_hash: String,
    /// Cumulative data flow state.
    pub data_flow: CumulativeDataFlow,
    /// Ordered tool invocation sequence.
    pub tool_sequence: Vec<String>,
    /// Per-tool invocation counts.
    pub tool_counts: HashMap<String, u64>,
    /// The tool name of the current consecutive run (the last tool recorded), or
    /// `None` if nothing has been recorded. Cumulative and O(1): it survives ring
    /// eviction so a same-tool streak longer than `journal_entry_cap` is still
    /// counted in full.
    pub current_streak_tool: Option<String>,
    /// Length of the current consecutive run of `current_streak_tool`. Resets to
    /// 1 whenever a different tool is recorded, so it stays bounded semantically
    /// (a single running count, not a growing collection).
    pub current_streak_len: u64,
}

// ---------------------------------------------------------------------------
// Session journal (inner, not thread-safe)
// ---------------------------------------------------------------------------

/// Default entry-ring capacity when a journal is created without an explicit
/// budget, single-sourced from the process memory budget
/// ([`chio_kernel::MemoryBudgetConfig`]'s `journal_entry_cap`) rather than a
/// duplicated literal, so lowering the budget lowers this cap. The `entries` and
/// `tool_sequence` rings are bounded; `data_flow` stays cumulative and
/// `tool_counts` is cumulative but distinct-key bounded (see
/// [`default_journal_tool_counts_cap`]).
fn default_journal_entry_cap() -> usize {
    chio_kernel::MemoryBudgetConfig::defaults().journal_entry_cap
}

/// Default distinct-tool-name cap for the cumulative `tool_counts` map,
/// single-sourced from the process memory budget
/// ([`chio_kernel::MemoryBudgetConfig`]'s `journal_tool_counts_cap`) so lowering
/// the budget lowers this cap.
fn default_journal_tool_counts_cap() -> usize {
    chio_kernel::MemoryBudgetConfig::defaults().journal_tool_counts_cap
}

/// Fold an evicted entry's hash into the running head hash so the dropped prefix
/// stays committed after eviction.
fn fold_head_hash(prev: Option<&str>, evicted_entry_hash: &str) -> String {
    let mut hasher = Sha256::new();
    update_len_prefixed(&mut hasher, prev.unwrap_or(""));
    update_len_prefixed(&mut hasher, evicted_entry_hash);
    hex::encode(hasher.finalize())
}

/// Inner journal state (not thread-safe -- wrapped by `SessionJournal`).
#[derive(Debug)]
struct JournalInner {
    /// The capacity-bounded ring of retained entries.
    entries: chio_bounded::Ring<JournalEntry>,
    /// Running fold over the hashes of entries evicted from the ring, so the
    /// chain stays committed after the prefix is dropped. `None` until the first
    /// eviction.
    evicted_head_hash: Option<String>,
    /// Monotonic sequence counter, independent of the (bounded) ring length so
    /// sequence numbers never repeat after eviction.
    next_sequence: u64,
    /// Cumulative data flow stats.
    data_flow: CumulativeDataFlow,
    /// Tool invocation sequence (tool names in order), bounded to the entry cap.
    tool_sequence: chio_bounded::Ring<String>,
    /// Per-tool invocation counts (cumulative). The counts survive entry-ring
    /// eviction so the behavioral-sequence guard can answer "was this tool ever
    /// invoked", but the set of DISTINCT keys is bounded fail-closed by
    /// `tool_counts_cap`. See `record` for the overflow rule.
    tool_counts: HashMap<String, u64>,
    /// Maximum number of distinct tool names retained in `tool_counts`. Once
    /// reached, a previously-unseen tool name is dropped from the cumulative
    /// counts (fail-closed): a dependent required-predecessor check then treats
    /// it as never-invoked and denies. Already-seen tools keep
    /// counting so legitimate (registry-bounded) predecessor checks stay
    /// correct across ring eviction.
    tool_counts_cap: usize,
    /// The tool name of the current consecutive run, or `None` before the first
    /// record. Together with `current_streak_len` this is an O(1), bounded
    /// cumulative streak counter (last-tool plus consecutive-count) that survives
    /// entry-ring eviction, so a `max_consecutive` check can be enforced even when
    /// the streak is longer than `journal_entry_cap` and the older part of the
    /// streak has been evicted from `tool_sequence`.
    current_streak_tool: Option<String>,
    /// Length of the current consecutive run of `current_streak_tool`. Reset to 1
    /// when a different tool is recorded, so it never accumulates unboundedly as a
    /// collection: it is a single running scalar.
    current_streak_len: u64,
}

impl JournalInner {
    fn new(entry_cap: usize, tool_counts_cap: usize) -> Self {
        Self {
            entries: chio_bounded::Ring::with_capacity(entry_cap, chio_bounded::SizeGauge::new()),
            evicted_head_hash: None,
            next_sequence: 0,
            data_flow: CumulativeDataFlow::default(),
            tool_sequence: chio_bounded::Ring::with_capacity(
                entry_cap,
                chio_bounded::SizeGauge::new(),
            ),
            tool_counts: HashMap::new(),
            tool_counts_cap,
            current_streak_tool: None,
            current_streak_len: 0,
        }
    }

    fn last_hash(&self) -> &str {
        self.entries
            .iter()
            .last()
            .map(|e| e.entry_hash.as_str())
            .unwrap_or(ZERO_HASH)
    }

    /// The externally visible head hash. Before any eviction this is the most
    /// recent retained entry hash; once the ring has evicted a prefix, the head
    /// folds the running `evicted_head_hash` together with the retained tail so
    /// the exported head still commits to the dropped prefix. This keeps the
    /// snapshot/`head_hash()` commitment consistent with the full pre-eviction
    /// sequence, so an audit can detect truncation or tampering of the evicted
    /// prefix.
    fn exported_head_hash(&self) -> String {
        match self.evicted_head_hash.as_deref() {
            None => self.last_hash().to_string(),
            Some(evicted) => fold_head_hash(Some(evicted), self.last_hash()),
        }
    }

    fn snapshot(&self, session_id: &str) -> SessionJournalSnapshot {
        SessionJournalSnapshot {
            session_id: session_id.to_string(),
            entry_count: self.entries.len(),
            head_hash: self.exported_head_hash(),
            data_flow: self.data_flow.clone(),
            tool_sequence: self.tool_sequence.iter().cloned().collect(),
            tool_counts: self.tool_counts.clone(),
            current_streak_tool: self.current_streak_tool.clone(),
            current_streak_len: self.current_streak_len,
        }
    }
}

// ---------------------------------------------------------------------------
// Session journal (thread-safe public API)
// ---------------------------------------------------------------------------

/// Thread-safe, append-only, hash-chained session journal.
///
/// Create one per session and share it (via `Arc<SessionJournal>`) with all
/// guards that need session-aware context.
pub struct SessionJournal {
    inner: Mutex<JournalInner>,
    session_id: String,
}

impl std::fmt::Debug for SessionJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionJournal")
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// Parameters for recording a journal entry.
#[derive(Debug, Clone)]
pub struct RecordParams {
    /// The tool that was invoked.
    pub tool_name: String,
    /// The server hosting the tool.
    pub server_id: String,
    /// The agent making the request.
    pub agent_id: String,
    /// Bytes read during this invocation.
    pub bytes_read: u64,
    /// Bytes written during this invocation.
    pub bytes_written: u64,
    /// Current delegation depth.
    pub delegation_depth: u32,
    /// Whether the invocation was allowed.
    pub allowed: bool,
}

impl SessionJournal {
    fn lock_inner(&self) -> Result<MutexGuard<'_, JournalInner>, SessionJournalError> {
        self.inner
            .lock()
            .map_err(|_| SessionJournalError::LockPoisoned)
    }

    /// Create a new empty journal for the given session using the DEFAULT process
    /// memory budget caps.
    ///
    /// Session-aware guards that hold a CONFIGURED process memory budget should
    /// prefer [`Self::from_memory_budget`] so lowering `journal_entry_cap` (or
    /// `journal_tool_counts_cap`) actually tightens each per-session journal
    /// instead of every caller silently retaining the compiled-in default.
    pub fn new(session_id: String) -> Self {
        Self::with_caps(
            session_id,
            default_journal_entry_cap(),
            default_journal_tool_counts_cap(),
        )
    }

    /// Create a new empty journal whose entry-ring and distinct-tool-name caps come
    /// from a CONFIGURED process memory budget. Threading the operator's
    /// [`chio_kernel::MemoryBudgetConfig`] (rather than a fresh `defaults()` read
    /// inside [`Self::new`]) means lowering `journal_entry_cap` /
    /// `journal_tool_counts_cap` on the process budget actually bounds each
    /// per-session journal, so a multi-session workload stays within the configured
    /// budget instead of every session retaining the default 4096 entries.
    pub fn from_memory_budget(
        session_id: String,
        budget: &chio_kernel::MemoryBudgetConfig,
    ) -> Self {
        Self::with_caps(
            session_id,
            budget.journal_entry_cap,
            budget.journal_tool_counts_cap,
        )
    }

    /// Create a new empty journal with an explicit entry-ring capacity and the
    /// default distinct-tool-name cap. The `entries` and `tool_sequence` rings
    /// are bounded to `entry_cap`; `data_flow` stays cumulative and
    /// `tool_counts` is cumulative but distinct-key bounded.
    pub fn with_entry_cap(session_id: String, entry_cap: usize) -> Self {
        Self::with_caps(session_id, entry_cap, default_journal_tool_counts_cap())
    }

    /// Create a new empty journal with explicit entry-ring and distinct-tool-name
    /// caps. `entry_cap` bounds the `entries` and `tool_sequence` rings;
    /// `tool_counts_cap` bounds the number of DISTINCT tool names retained in the
    /// cumulative `tool_counts` map fail-closed.
    pub fn with_caps(session_id: String, entry_cap: usize, tool_counts_cap: usize) -> Self {
        Self {
            inner: Mutex::new(JournalInner::new(entry_cap, tool_counts_cap)),
            session_id,
        }
    }

    /// Return the session identifier.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Append a new entry to the journal.
    ///
    /// The entry is hash-chained to the previous entry. Returns the
    /// sequence number of the new entry.
    pub fn record(&self, params: RecordParams) -> Result<u64, SessionJournalError> {
        validate_record_field(&params.tool_name, "tool_name")?;
        validate_record_field(&params.server_id, "server_id")?;
        validate_record_field(&params.agent_id, "agent_id")?;

        let mut inner = self.lock_inner()?;

        let sequence = inner.next_sequence;
        inner.next_sequence = inner.next_sequence.saturating_add(1);
        let prev_hash = inner.last_hash().to_string();
        let timestamp_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let tool_name = params.tool_name;
        let mut entry = JournalEntry {
            sequence,
            prev_hash,
            entry_hash: String::new(),
            timestamp_secs,
            tool_name: tool_name.clone(),
            server_id: params.server_id,
            agent_id: params.agent_id,
            bytes_read: params.bytes_read,
            bytes_written: params.bytes_written,
            delegation_depth: params.delegation_depth,
            allowed: params.allowed,
        };
        entry.entry_hash = compute_entry_hash(&entry);

        // Update cumulative stats.
        inner.data_flow.total_bytes_read = inner
            .data_flow
            .total_bytes_read
            .saturating_add(params.bytes_read);
        inner.data_flow.total_bytes_written = inner
            .data_flow
            .total_bytes_written
            .saturating_add(params.bytes_written);
        inner.data_flow.total_invocations = inner.data_flow.total_invocations.saturating_add(1);
        inner.data_flow.max_delegation_depth = inner
            .data_flow
            .max_delegation_depth
            .max(params.delegation_depth);

        // Update tool sequence and counts. tool_sequence is a bounded ring; the
        // cumulative tool_counts survive ring eviction so the "ever invoked"
        // predecessor check stays correct. The distinct-key set
        // is bounded fail-closed by tool_counts_cap: an already-seen tool keeps
        // counting, but once the cap is reached a previously-unseen tool name is
        // NOT inserted, so a dependent required-predecessor check treats it as
        // never-invoked and denies (fail-closed). This bounds the one long-lived
        // per-session collection a ring cannot bound, without breaking the
        // cumulative predecessor semantics for the naturally registry-bounded
        // legitimate tool set. The append-only entry, sequence ring, and
        // data-flow totals above are unaffected by the overflow.
        let _ = inner.tool_sequence.push(tool_name.clone());

        // Maintain the cumulative consecutive-run counter (O(1), bounded scalar).
        // This survives entry-ring eviction so a `max_consecutive` policy is
        // enforced even when the streak is longer than `journal_entry_cap` and the
        // older part of the streak has been evicted from `tool_sequence`
        // (fail-closed): the guard consults this counter, not the truncated ring
        // tail.
        if inner.current_streak_tool.as_deref() == Some(tool_name.as_str()) {
            inner.current_streak_len = inner.current_streak_len.saturating_add(1);
        } else {
            inner.current_streak_tool = Some(tool_name.clone());
            inner.current_streak_len = 1;
        }

        if inner.tool_counts.contains_key(&tool_name) {
            if let Some(count) = inner.tool_counts.get_mut(&tool_name) {
                *count = count.saturating_add(1);
            }
        } else if inner.tool_counts.len() < inner.tool_counts_cap {
            inner.tool_counts.insert(tool_name, 1);
        }

        if let Some(evicted) = inner.entries.push(entry) {
            // Fold the evicted prefix into a running head hash so the chain
            // remains committed after the prefix is dropped.
            let folded = fold_head_hash(inner.evicted_head_hash.as_deref(), &evicted.entry_hash);
            inner.evicted_head_hash = Some(folded);
        }

        Ok(sequence)
    }

    /// Return a snapshot of the cumulative data flow statistics.
    pub fn data_flow(&self) -> Result<CumulativeDataFlow, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.data_flow.clone())
    }

    /// Return a coherent snapshot of guard-facing journal state.
    ///
    /// The snapshot captures cumulative data flow, tool sequence, tool counts,
    /// entry count, and head hash while holding one journal lock. Guards that
    /// need more than one view should prefer this method over multiple getters.
    pub fn snapshot(&self) -> Result<SessionJournalSnapshot, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.snapshot(&self.session_id))
    }

    /// Return the ordered tool invocation sequence (bounded to the entry cap).
    pub fn tool_sequence(&self) -> Result<Vec<String>, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.tool_sequence.iter().cloned().collect())
    }

    /// Return per-tool invocation counts.
    pub fn tool_counts(&self) -> Result<HashMap<String, u64>, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.tool_counts.clone())
    }

    /// Number of DISTINCT tool names currently retained in the cumulative
    /// `tool_counts` map. Bounded above by the journal's `tool_counts_cap`.
    /// Exposed so a telemetry exporter or the kernel's
    /// bounded-structure registry can observe how close the per-session
    /// distinct-key set is to saturation once the journal is wired into a live
    /// dispatch path.
    pub fn tool_counts_len(&self) -> Result<usize, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.tool_counts.len())
    }

    /// Return the number of entries in the journal.
    pub fn len(&self) -> Result<usize, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.entries.len())
    }

    /// Return whether the journal is empty.
    pub fn is_empty(&self) -> Result<bool, SessionJournalError> {
        Ok(self.len()? == 0)
    }

    /// Return a clone of the retained journal entries (bounded to the entry cap).
    pub fn entries(&self) -> Result<Vec<JournalEntry>, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.entries.iter().cloned().collect())
    }

    /// Return the most recent N entries (or all retained if fewer than N exist).
    pub fn recent_entries(&self, n: usize) -> Result<Vec<JournalEntry>, SessionJournalError> {
        let inner = self.lock_inner()?;
        let all: Vec<JournalEntry> = inner.entries.iter().cloned().collect();
        let start = all.len().saturating_sub(n);
        Ok(all[start..].to_vec())
    }

    /// Verify the integrity of the hash chain.
    ///
    /// Returns `Ok(())` if all entries are correctly chained, or an error
    /// indicating where the chain breaks.
    pub fn verify_integrity(&self) -> Result<(), SessionJournalError> {
        let inner = self.lock_inner()?;

        let entries: Vec<&JournalEntry> = inner.entries.iter().collect();
        for (index, entry) in entries.iter().enumerate() {
            // Check prev_hash linkage.
            let expected_prev = if index == 0 {
                if inner.evicted_head_hash.is_some() {
                    // The oldest retained entry links into the evicted prefix,
                    // which we no longer hold; that prefix is committed via
                    // evicted_head_hash. Accept this boundary link and verify only
                    // the entry hash.
                    entry.prev_hash.as_str()
                } else {
                    ZERO_HASH
                }
            } else {
                entries[index - 1].entry_hash.as_str()
            };

            if entry.prev_hash != expected_prev {
                return Err(SessionJournalError::IntegrityViolation {
                    index,
                    expected: expected_prev.to_string(),
                    actual: entry.prev_hash.clone(),
                });
            }

            // Recompute entry hash to detect tampering.
            let recomputed = compute_entry_hash(entry);
            if entry.entry_hash != recomputed {
                return Err(SessionJournalError::IntegrityViolation {
                    index,
                    expected: recomputed,
                    actual: entry.entry_hash.clone(),
                });
            }
        }

        Ok(())
    }

    /// Return the exported head hash: the most recent entry hash before any
    /// eviction, or (once a prefix has been evicted) a fold of the evicted
    /// prefix and the retained tail, so the head stays committed to the full
    /// sequence across eviction (or the zero hash if empty).
    pub fn head_hash(&self) -> Result<String, SessionJournalError> {
        let inner = self.lock_inner()?;
        Ok(inner.exported_head_hash())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
