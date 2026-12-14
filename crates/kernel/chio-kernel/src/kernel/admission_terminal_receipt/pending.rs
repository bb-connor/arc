//! Process-local handoff of originals for terminal receipt publication.
//! Only the first claimant can retain an original. Losing this table on
//! shutdown leaves no authority to reconstruct an original from the outbox.

use std::collections::btree_map::{BTreeMap, Entry, OccupiedEntry};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use super::{
    DeliveredTerminal, OriginalTerminal, MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION,
};
use crate::admission_operation::MAX_ADMISSION_IDENTIFIER_BYTES;
use crate::kernel::KernelError;

const _: () = assert!(std::mem::size_of::<DeliveredTerminal>() < 512);

#[derive(Default)]
pub(in crate::kernel) struct PendingTerminals(Table<OriginalTerminal, DeliveredTerminal>);

#[must_use = "dropping an unfilled terminal slot releases its reservation"]
pub(in crate::kernel) struct TerminalSlot(Claim<OriginalTerminal, DeliveredTerminal>);

pub(super) enum Observation<T, D> {
    Retained(Arc<T>),
    Confirmed(Arc<D>),
}

pub(super) type TerminalObservation = Observation<OriginalTerminal, DeliveredTerminal>;

impl PendingTerminals {
    /// Choose one snapshot of the slot. A concurrent acknowledgement cannot
    /// leave a reader between the pending and confirmed views.
    pub(super) fn observe(&self, operation_id: &str) -> Result<TerminalObservation, KernelError> {
        self.0.observe(operation_id)
    }

    pub(in crate::kernel) fn reserve(
        &self,
        operation_id: &str,
    ) -> Result<TerminalSlot, KernelError> {
        self.0.reserve(operation_id).map(TerminalSlot)
    }

    pub(super) fn get(&self, operation_id: &str) -> Result<Arc<OriginalTerminal>, KernelError> {
        self.0.get(operation_id)
    }

    /// Snapshot retained originals for this pass without reserving or consuming them.
    pub(super) fn retained(&self) -> Result<Retained<OriginalTerminal>, KernelError> {
        self.0.retained()
    }

    /// Recheck the exact original after a possible acknowledgement or ID reuse.
    pub(super) fn still_retained(
        &self,
        operation_id: &str,
        original: &Arc<OriginalTerminal>,
    ) -> Result<bool, KernelError> {
        self.0.still_retained(operation_id, original)
    }

    pub(super) fn confirm(
        &self,
        operation_id: &str,
        original: &Arc<OriginalTerminal>,
        proof: DeliveredTerminal,
    ) -> Result<bool, KernelError> {
        self.0.confirm_once(
            operation_id,
            original,
            proof,
            DeliveredTerminal::same_delivery,
        )
    }

    pub(super) fn confirmed(
        &self,
        operation_id: &str,
    ) -> Result<Option<Arc<DeliveredTerminal>>, KernelError> {
        self.0.confirmed(operation_id)
    }
}

impl TerminalSlot {
    pub(super) fn retain(
        &self,
        operation_id: &str,
        original: Arc<OriginalTerminal>,
    ) -> Result<(), KernelError> {
        self.0.retain(operation_id, original)
    }
}

type Retained<T> = Vec<(Arc<str>, Arc<T>)>;

// An operation can hold a pending original or a read-only commitment, never
// both. Only a successful confirmation can append to the independent FIFO.
enum Slot<T, D> {
    Reserved,
    Retained(Arc<T>),
    Confirmed(Arc<D>),
}

struct Entries<T, D = ()> {
    slots: BTreeMap<Arc<str>, Slot<T, D>>,
    order: VecDeque<Arc<str>>,
}

impl<T, D> Entries<T, D> {
    fn pending_len(&self) -> Result<usize, KernelError> {
        self.slots
            .len()
            .checked_sub(self.order.len())
            .ok_or_else(|| KernelError::Internal("terminal receipt queue is inconsistent".into()))
    }
}

struct Table<T, D = ()>(Arc<Mutex<Entries<T, D>>>);

impl<T, D> Default for Table<T, D> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Entries {
            slots: BTreeMap::new(),
            order: VecDeque::new(),
        })))
    }
}

fn lock<T, D>(table: &Mutex<Entries<T, D>>) -> Result<MutexGuard<'_, Entries<T, D>>, KernelError> {
    table
        .lock()
        .map_err(|_| KernelError::Internal("pending terminal receipt lock poisoned".into()))
}

impl<T, D> Table<T, D> {
    fn reserve(&self, operation_id: &str) -> Result<Claim<T, D>, KernelError> {
        if operation_id.is_empty() || operation_id.len() > MAX_ADMISSION_IDENTIFIER_BYTES {
            return Err(KernelError::Internal(
                "invalid terminal receipt operation ID".into(),
            ));
        }
        let mut entries = lock(&self.0)?;
        if entries.pending_len()? >= MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION {
            return Err(KernelError::Internal(
                "pending terminal receipt capacity exhausted".into(),
            ));
        }
        let id = Arc::<str>::from(operation_id);
        let Entry::Vacant(entry) = entries.slots.entry(Arc::clone(&id)) else {
            return Err(KernelError::Internal(
                "terminal receipt operation already reserved".into(),
            ));
        };
        entry.insert(Slot::Reserved);
        Ok(Claim {
            table: Arc::downgrade(&self.0),
            id,
        })
    }

    fn get(&self, operation_id: &str) -> Result<Arc<T>, KernelError> {
        match self.observe(operation_id)? {
            Observation::Retained(held) => Ok(held),
            Observation::Confirmed(_) => Err(KernelError::Internal(
                "terminal receipt original unavailable".into(),
            )),
        }
    }

    fn observe(&self, operation_id: &str) -> Result<Observation<T, D>, KernelError> {
        let entries = lock(&self.0)?;
        match entries.slots.get(operation_id) {
            Some(Slot::Retained(held)) => Ok(Observation::Retained(Arc::clone(held))),
            Some(Slot::Confirmed(proof)) => Ok(Observation::Confirmed(Arc::clone(proof))),
            _ => Err(KernelError::Internal(
                "terminal receipt original unavailable".into(),
            )),
        }
    }

    /// Only filled slots participate. The reservation limit bounds the allocation
    /// and BTreeMap traversal preserves operation ID order. Callers receive owned
    /// handles so that no store or publication work runs under this lock.
    fn retained(&self) -> Result<Retained<T>, KernelError> {
        let entries = lock(&self.0)?;
        let mut snapshot = Vec::new();
        snapshot
            .try_reserve_exact(entries.pending_len()?)
            .map_err(|_| {
                KernelError::Internal("pending terminal receipt snapshot allocation failed".into())
            })?;
        for (id, original) in entries.slots.iter() {
            if let Slot::Retained(held) = original {
                snapshot.push((Arc::clone(id), Arc::clone(held)));
            }
        }
        Ok(snapshot)
    }

    fn still_retained(&self, operation_id: &str, original: &Arc<T>) -> Result<bool, KernelError> {
        let entries = lock(&self.0)?;
        Ok(
            matches!(entries.slots.get(operation_id), Some(Slot::Retained(held)) if Arc::ptr_eq(held, original)),
        )
    }

    fn confirmed(&self, operation_id: &str) -> Result<Option<Arc<D>>, KernelError> {
        let entries = lock(&self.0)?;
        Ok(match entries.slots.get(operation_id) {
            Some(Slot::Confirmed(proof)) => Some(Arc::clone(proof)),
            _ => None,
        })
    }

    #[cfg(test)]
    fn confirm(&self, operation_id: &str, original: &Arc<T>, proof: D) -> Result<(), KernelError> {
        self.confirm_once(operation_id, original, proof, |_, _| false)
            .map(|_| ())
    }

    // True records the transition. An identical, already recorded delivery
    // makes no progress and never refreshes the FIFO. Compare outside the lock.
    fn confirm_once(
        &self,
        operation_id: &str,
        original: &Arc<T>,
        proof: D,
        same_delivery: impl FnOnce(&D, &D) -> bool,
    ) -> Result<bool, KernelError> {
        let proof = Arc::new(proof);
        let retired = {
            let mut entries = lock(&self.0)?;
            let id = match entries.slots.get_key_value(operation_id) {
                Some((id, Slot::Retained(held))) if Arc::ptr_eq(held, original) => Arc::clone(id),
                Some((_, Slot::Confirmed(delivered))) => {
                    let delivered = Arc::clone(delivered);
                    drop(entries);
                    if same_delivery(&delivered, &proof) {
                        return Ok(false);
                    }
                    return Err(KernelError::Internal(
                        "terminal receipt original mismatch".into(),
                    ));
                }
                _ => {
                    return Err(KernelError::Internal(
                        "terminal receipt original mismatch".into(),
                    ))
                }
            };

            // Allocate before changing ownership. At capacity the oldest
            // confirmation frees exactly one place, regardless of reads.
            let evicted = if entries.order.len()
                == MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION
            {
                let oldest = entries.order.pop_front();
                oldest.and_then(|key| entries.slots.remove_entry(&key))
            } else {
                entries.order.try_reserve(1).map_err(|_| {
                    KernelError::Internal("terminal receipt confirmation allocation failed".into())
                })?;
                None
            };
            let previous = entries
                .slots
                .insert(Arc::clone(&id), Slot::Confirmed(proof));
            entries.order.push_back(id);
            (previous, evicted)
        };
        // Release both the pending original and any displaced proof outside the lock.
        drop(retired);
        Ok(true)
    }

    #[cfg(test)]
    fn acknowledge(&self, operation_id: &str, original: &Arc<T>) -> Result<(), KernelError> {
        let removed = {
            let mut entries = lock(&self.0)?;
            if !matches!(entries.slots.get(operation_id), Some(Slot::Retained(held)) if Arc::ptr_eq(held, original))
            {
                return Err(KernelError::Internal(
                    "terminal receipt original mismatch".into(),
                ));
            }
            entries.slots.remove(operation_id)
        };
        // Never run payload destruction under the table lock.
        drop(removed);
        Ok(())
    }
}

type Unfilled<'a, T, D> = OccupiedEntry<'a, Arc<str>, Slot<T, D>>;

// The operation ID allocation distinguishes a stale owner after FIFO eviction.
struct Claim<T, D> {
    table: Weak<Mutex<Entries<T, D>>>,
    id: Arc<str>,
}

impl<T, D> Claim<T, D> {
    fn unfilled<'a>(&self, entries: &'a mut Entries<T, D>) -> Option<Unfilled<'a, T, D>> {
        match entries.slots.entry(Arc::clone(&self.id)) {
            Entry::Occupied(entry)
                if Arc::ptr_eq(entry.key(), &self.id) && matches!(entry.get(), Slot::Reserved) =>
            {
                Some(entry)
            }
            _ => None,
        }
    }

    fn retain(&self, operation_id: &str, original: Arc<T>) -> Result<(), KernelError> {
        if self.id.as_ref() != operation_id {
            return Err(KernelError::Internal(
                "terminal receipt operation mismatch".into(),
            ));
        }
        let table = self
            .table
            .upgrade()
            .ok_or_else(|| KernelError::Internal("terminal receipt owner unavailable".into()))?;
        let mut entries = lock(&table)?;
        let entry = self.unfilled(&mut entries).ok_or_else(|| {
            KernelError::Internal("terminal receipt slot is stale or already filled".into())
        })?;
        *entry.into_mut() = Slot::Retained(original);
        Ok(())
    }
}

impl<T, D> Drop for Claim<T, D> {
    fn drop(&mut self) {
        let Some(table) = self.table.upgrade() else {
            return;
        };
        let Ok(mut entries) = table.lock() else {
            return;
        };
        if let Some(entry) = self.unfilled(&mut entries) {
            entry.remove();
        }
    }
}

#[cfg(test)]
mod tests;
