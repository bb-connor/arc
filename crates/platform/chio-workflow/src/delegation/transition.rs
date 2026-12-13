//! Trusted root creation and local accounting checks over a caller-supplied
//! snapshot. No check here grants dispatch rights or reserves funds.

use super::{types::*, DelegationError as Error, Result};

/// Children a single slot may hold.
pub const MAX_CHILDREN_PER_SLOT: u64 = 64;
/// Slots a single root may hold, including the root.
pub const MAX_SLOTS_PER_ROOT: u64 = 4096;

/// Persisted state of one slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotState {
    pub slot: WorkSlot,
    pub parent: Option<String>,
    pub root: String,
    pub allocated: u64,
}

impl SlotState {
    /// Validate stored state read back from an allocator store.
    pub fn validate(&self) -> Result<()> {
        self.slot.validate()?;
        if self.allocated > self.slot.contract.max_units {
            return Err(Error::Invalid("stored allocation".into()));
        }
        identifier(&self.root)?;
        if let Some(parent) = &self.parent {
            identifier(parent)?;
            if parent == &self.slot.id {
                return invalid("self-referential parent");
            }
        }
        if self.parent.is_none() != (self.root == self.slot.id) {
            return Err(Error::Invalid("stored allocation root".into()));
        }
        Ok(())
    }

    /// Check whether an additional slot would fit this snapshot's limits.
    /// The counts exclude the proposed child. This cannot create a child.
    pub fn validate_child_bounds(
        &self,
        child: &WorkSlot,
        children: u64,
        root_slots: u64,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        child.validate()?;
        live(self.slot.contract.expires_at, now)?;
        live(child.contract.expires_at, now)?;
        self.slot.contract.permits_child(&child.contract)?;
        if child.id == self.slot.id || child.id == self.root {
            return Err(Error::Conflict);
        }
        if children >= MAX_CHILDREN_PER_SLOT
            || root_slots >= MAX_SLOTS_PER_ROOT
            || child.contract.max_units > self.slot.contract.max_units - self.allocated
        {
            return Err(Error::Bounds);
        }
        Ok(())
    }

    fn root(slot: WorkSlot) -> Self {
        Self {
            root: slot.id.clone(),
            slot,
            parent: None,
            allocated: 0,
        }
    }
}

/// Digest the immutable root and slot in their allocator namespace.
pub fn allocation_digest(namespace: &str, root: &SlotState, row: &SlotState) -> Result<String> {
    hash(namespace)?;
    root.validate()?;
    row.validate()?;
    if root.parent.is_some()
        || row.root != root.slot.id
        || (row.slot.id == root.slot.id && row.slot != root.slot)
    {
        return Err(Error::Invalid("stored allocation root".into()));
    }
    binding_digest(&("chio.work-allocation.v1", namespace, &root.slot, &row.slot))
}

/// Outcome of a root creation.
pub enum RootOutcome {
    Existing,
    Insert(Box<SlotState>),
}

/// Trusted owner configuration creating a root slot.
pub fn create_root(slot: WorkSlot, existing: Option<&SlotState>) -> Result<RootOutcome> {
    slot.validate()?;
    match existing {
        Some(row) if row.parent.is_none() && row.slot == slot => {
            row.validate()?;
            Ok(RootOutcome::Existing)
        }
        Some(_) => Err(Error::Conflict),
        None => Ok(RootOutcome::Insert(Box::new(SlotState::root(slot)))),
    }
}
