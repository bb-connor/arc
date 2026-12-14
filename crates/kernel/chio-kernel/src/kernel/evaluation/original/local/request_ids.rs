//! One bit per host-assigned request number. A set bit is terminal even if
//! evaluation is cancelled or denied. No TTL, eviction, or release operation.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::admission_operation::MAX_ADMISSION_IDENTIFIER_BYTES;

const WORD_BITS: usize = core::mem::size_of::<u64>() * 8;
const MAX_REQUESTS: usize = 1 << 23; // At most one MiB per kernel.

pub(super) struct RequestIds {
    prefix: String,
    capacity: usize,
    used: Vec<AtomicU64>,
}

impl RequestIds {
    pub(super) fn new(prefix: &str, capacity: usize) -> Option<Self> {
        if !(1..=MAX_REQUESTS).contains(&capacity)
            || prefix.is_empty()
            || prefix.len() > MAX_ADMISSION_IDENTIFIER_BYTES - (capacity - 1).to_string().len()
            || prefix.trim() != prefix
            || prefix.chars().any(char::is_control)
        {
            return None;
        }
        let words = capacity.div_ceil(WORD_BITS);
        let mut used = Vec::new();
        used.try_reserve_exact(words).ok()?;
        used.resize_with(words, || AtomicU64::new(0));
        Some(Self {
            prefix: prefix.to_owned(),
            capacity,
            used,
        })
    }

    pub(super) fn reserve(&self, id: &str) -> bool {
        let Some(digits) = id.strip_prefix(&self.prefix) else {
            return false;
        };
        if id.len() > MAX_ADMISSION_IDENTIFIER_BYTES
            || (digits.len() > 1 && digits.starts_with('0'))
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return false;
        }
        let Ok(index) = digits.parse::<usize>() else {
            return false;
        };
        if index >= self.capacity {
            return false;
        }
        let bit = 1u64 << (index % WORD_BITS);
        // Only the previous value of this bit matters. No other state is
        // published by this reservation.
        self.used
            .get(index / WORD_BITS)
            .is_some_and(|word| word.fetch_or(bit, Ordering::Relaxed) & bit == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn reject_aliases_and_overflow_without_spending_the_real_ids() -> Result<(), &'static str> {
        let ids = RequestIds::new("host-", 65).ok_or("valid enrollment")?;
        for id in [
            "host-",
            "other-0",
            "host-+0",
            "host--0",
            "host-00",
            "host-01",
            "host- 1",
            "host-1 ",
            "host-1\n",
            "host-０",
            "host-65",
            "host-127",
            "host-18446744073709551616",
        ] {
            assert!(!ids.reserve(id));
        }
        for n in (0..65).rev() {
            assert!(ids.reserve(&format!("host-{n}")));
        }
        for n in 0..65 {
            assert!(!ids.reserve(&format!("host-{n}")));
        }
        Ok(())
    }

    #[test]
    fn invalid_or_unbounded_enrollment_is_refused() -> Result<(), &'static str> {
        for prefix in ["", " host-", "host- ", "bad\n-prefix"] {
            assert!(RequestIds::new(prefix, 1).is_none());
        }
        assert!(RequestIds::new(&"a".repeat(MAX_ADMISSION_IDENTIFIER_BYTES), 1).is_none());
        for capacity in [0, MAX_REQUESTS + 1, usize::MAX] {
            assert!(RequestIds::new("host-", capacity).is_none());
        }
        let ids = RequestIds::new("host-", MAX_REQUESTS).ok_or("maximum enrollment")?;
        assert_eq!(ids.used.len() * size_of::<AtomicU64>(), 1 << 20);
        assert!(ids.reserve(&format!("host-{}", MAX_REQUESTS - 1)));
        assert!(!ids.reserve(&format!("host-{MAX_REQUESTS}")));
        Ok(())
    }

    #[test]
    fn simultaneous_claims_have_one_winner() -> Result<(), &'static str> {
        let ids = RequestIds::new("host-", 2).ok_or("valid enrollment")?;
        let ready = Barrier::new(8);
        std::thread::scope(|scope| {
            let contenders: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        ready.wait();
                        ids.reserve("host-0")
                    })
                })
                .collect();
            let mut winners = 0;
            for contender in contenders {
                winners += usize::from(contender.join().map_err(|_| "claim failed")?);
            }
            assert_eq!(winners, 1);
            Ok::<_, &'static str>(())
        })?;
        assert!(!ids.reserve("host-0"));
        assert!(ids.reserve("host-1"));
        Ok(())
    }
}
