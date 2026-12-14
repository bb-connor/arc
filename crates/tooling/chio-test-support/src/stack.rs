//! Run a closure on a thread with a large stack.
//!
//! ML-DSA-87 keeps its expanded keys and working vectors on the stack in the
//! portable backend. The default 2 MiB test thread is not always enough, so
//! tests that touch that backend run their body through [`on_big_stack`].

/// Stack size for [`on_big_stack`]: 4 MiB.
pub const BIG_STACK_BYTES: usize = 4 * 1024 * 1024;

/// Run `f` on a new thread with a [`BIG_STACK_BYTES`] stack and return its
/// value. A panic inside `f` is resumed on the calling thread, so the test
/// fails with the original message. A thread that cannot start panics.
#[track_caller]
pub fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = match std::thread::Builder::new()
        .name("chio-big-stack".to_string())
        .stack_size(BIG_STACK_BYTES)
        .spawn(f)
    {
        Ok(handle) => handle,
        Err(error) => panic!("spawn big-stack thread: {error}"),
    };
    match handle.join() {
        Ok(value) => value,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(test)]
mod tests {
    use super::on_big_stack;

    #[test]
    fn on_big_stack_runs_and_returns() {
        let sum = on_big_stack(|| {
            let big = [7u8; 5 * 512 * 1024];
            big.iter().map(|byte| u64::from(*byte)).sum::<u64>()
        });
        assert_eq!(sum, 7 * 5 * 512 * 1024);
    }
}
