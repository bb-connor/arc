//! Bounded refusal for one recovery pass. Inventory faults are still fatal.
use super::KernelError;

#[derive(Default)]
pub(super) struct Failures {
    count: usize,
    first: Option<(String, KernelError)>,
}

impl Failures {
    pub(super) fn record(&mut self, id: &str, error: KernelError) -> Result<(), KernelError> {
        self.count = self.count.checked_add(1).ok_or_else(|| {
            KernelError::Internal("terminal receipt recovery failure count overflowed usize".into())
        })?;
        if self.first.is_none() {
            self.first = Some((id.to_owned(), error));
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<(), KernelError> {
        if let Some((operation_id, error)) = self.first {
            return Err(KernelError::Internal(format!(
                "one or more terminal receipt outboxes remain unfinished: {} failed, first operation {operation_id}: {error}", self.count
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
