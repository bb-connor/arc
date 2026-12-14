//! Process-local handoff of originals for terminal receipt publication.
//! Only the first claimant can retain an original. Losing this table on
//! shutdown leaves no authority to reconstruct an original from the outbox.

use std::collections::btree_map::{BTreeMap, Entry, OccupiedEntry};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use super::{OriginalTerminal, MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION};
use crate::admission_operation::MAX_ADMISSION_IDENTIFIER_BYTES;
use crate::kernel::KernelError;

#[derive(Default)]
pub(in crate::kernel) struct PendingTerminals(Table<OriginalTerminal>);

#[must_use = "dropping an unfilled terminal slot releases its reservation"]
pub(in crate::kernel) struct TerminalSlot(Claim<OriginalTerminal>);

impl PendingTerminals {
    pub(in crate::kernel) fn reserve(
        &self,
        operation_id: &str,
    ) -> Result<TerminalSlot, KernelError> {
        self.0.reserve(operation_id).map(TerminalSlot)
    }

    pub(super) fn get(&self, operation_id: &str) -> Result<Arc<OriginalTerminal>, KernelError> {
        self.0.get(operation_id)
    }

    pub(super) fn acknowledge(
        &self,
        operation_id: &str,
        original: &Arc<OriginalTerminal>,
    ) -> Result<(), KernelError> {
        self.0.acknowledge(operation_id, original)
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

// None is an unfilled reservation. Each successful reserve installs a fresh
// key allocation. Its identity distinguishes owners across reuse of the ID.
type Entries<T> = BTreeMap<Arc<str>, Option<Arc<T>>>;
struct Table<T>(Arc<Mutex<Entries<T>>>);

impl<T> Default for Table<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

fn lock<T>(table: &Mutex<Entries<T>>) -> Result<MutexGuard<'_, Entries<T>>, KernelError> {
    table
        .lock()
        .map_err(|_| KernelError::Internal("pending terminal receipt lock poisoned".into()))
}

impl<T> Table<T> {
    fn reserve(&self, operation_id: &str) -> Result<Claim<T>, KernelError> {
        if operation_id.is_empty() || operation_id.len() > MAX_ADMISSION_IDENTIFIER_BYTES {
            return Err(KernelError::Internal(
                "invalid terminal receipt operation ID".into(),
            ));
        }
        let mut entries = lock(&self.0)?;
        if entries.len() >= MAX_TERMINAL_RECEIPT_RECOVERY_OPERATIONS_PER_ACTIVATION {
            return Err(KernelError::Internal(
                "pending terminal receipt capacity exhausted".into(),
            ));
        }
        let id = Arc::<str>::from(operation_id);
        let Entry::Vacant(entry) = entries.entry(Arc::clone(&id)) else {
            return Err(KernelError::Internal(
                "terminal receipt operation already reserved".into(),
            ));
        };
        entry.insert(None);
        Ok(Claim {
            table: Arc::downgrade(&self.0),
            id,
        })
    }

    fn get(&self, operation_id: &str) -> Result<Arc<T>, KernelError> {
        lock(&self.0)?
            .get(operation_id)
            .and_then(Clone::clone)
            .ok_or_else(|| KernelError::Internal("terminal receipt original unavailable".into()))
    }

    fn acknowledge(&self, operation_id: &str, original: &Arc<T>) -> Result<(), KernelError> {
        let removed = {
            let mut entries = lock(&self.0)?;
            if !matches!(entries.get(operation_id), Some(Some(held)) if Arc::ptr_eq(held, original))
            {
                return Err(KernelError::Internal(
                    "terminal receipt original mismatch".into(),
                ));
            }
            entries.remove(operation_id)
        };
        // Never run payload destruction under the table lock.
        drop(removed);
        Ok(())
    }
}

struct Claim<T> {
    table: Weak<Mutex<Entries<T>>>,
    id: Arc<str>,
}

impl<T> Claim<T> {
    fn unfilled<'a>(
        &self,
        entries: &'a mut Entries<T>,
    ) -> Option<OccupiedEntry<'a, Arc<str>, Option<Arc<T>>>> {
        match entries.entry(Arc::clone(&self.id)) {
            Entry::Occupied(entry)
                if Arc::ptr_eq(entry.key(), &self.id) && entry.get().is_none() =>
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
        *entry.into_mut() = Some(original);
        Ok(())
    }
}

impl<T> Drop for Claim<T> {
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
