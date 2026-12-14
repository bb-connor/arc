//! Own the UniFFI bytes allocation from entry through receipt key import.
//! UniFFI's ordinary Vec lift would copy the payload and free the original
//! length-prefixed buffer without wiping it.

use crate::ChioMobileError;
use std::mem;
use uniffi::{Lift, RustBuffer};
use zeroize::{Zeroize, Zeroizing};

const PREFIX_LEN: usize = mem::size_of::<i32>();

/// A single owned allocation. Rust callers supply just the payload. UniFFI
/// callers supply a frame whose prefix stays in the allocation until drop.
pub struct SigningSeed {
    storage: Zeroizing<Vec<u8>>,
    offset: usize,
}

impl From<Vec<u8>> for SigningSeed {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            storage: Zeroizing::new(bytes),
            offset: 0,
        }
    }
}

impl SigningSeed {
    pub(crate) fn bytes(&self) -> &[u8] {
        self.storage.get(self.offset..).unwrap_or_default()
    }
}

impl Drop for SigningSeed {
    fn drop(&mut self) {
        // Wipe the prefix and payload while both are still observable. The
        // Zeroizing<Vec<_>> field also erases the full capacity on drop.
        self.storage.as_mut_slice().zeroize();
        #[cfg(test)]
        let state = (self.bytes().len(), self.storage.iter().all(|b| *b == 0));
        self.storage.clear();
        #[cfg(test)]
        crate::LAST_SEED_WIPE.set(Some((state.0, state.1, self.storage.is_empty())));
    }
}

/// ABI-equivalent to the RustBuffer passed for a UDL bytes argument.
/// The generated lift closure owns this guard even if an earlier argument
/// fails to lift and the seed's own converter is never called.
#[repr(transparent)]
pub struct SeedWire(RustBuffer);

impl SeedWire {
    fn take_frame(&mut self) -> SigningSeed {
        SigningSeed {
            storage: Zeroizing::new(mem::take(&mut self.0).destroy_into_vec()),
            offset: PREFIX_LEN,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_buffer(buffer: RustBuffer) -> Self {
        Self(buffer)
    }

    #[cfg(test)]
    pub(crate) fn panic_on_next_lift() {
        PANIC_ON_LIFT.set(true);
    }
}

impl Drop for SeedWire {
    fn drop(&mut self) {
        // take_frame leaves an empty, allocation-free RustBuffer behind.
        if self.0.capacity() != 0 {
            drop(self.take_frame());
        }
    }
}

fn invalid_frame() -> ChioMobileError {
    ChioMobileError::InvalidSeed {
        message: "invalid signing seed frame".into(),
    }
}

#[cfg(test)]
thread_local! {
    static PANIC_ON_LIFT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// SAFETY: The UDL custom type is an input-only bytes argument. SeedWire is
// transparent over the uniquely owned UniFFI RustBuffer. Exactly one path
// reclaims that allocation. Its four-byte signed big-endian length must
// describe the entire payload before the signer can borrow any bytes.
unsafe impl Lift<crate::UniFfiTag> for SigningSeed {
    type FfiType = SeedWire;

    fn try_lift(mut wire: SeedWire) -> uniffi::Result<Self> {
        let seed = wire.take_frame();
        #[cfg(test)]
        assert!(!PANIC_ON_LIFT.take(), "intentional seed lift panic");
        let (prefix, payload) = seed
            .storage
            .split_first_chunk::<PREFIX_LEN>()
            .ok_or_else(invalid_frame)?;
        if i32::try_from(payload.len()).ok() != Some(i32::from_be_bytes(*prefix)) {
            return Err(invalid_frame().into());
        }
        Ok(seed)
    }

    fn try_lift_from_rust_buffer(buffer: RustBuffer) -> uniffi::Result<Self> {
        Self::try_lift(SeedWire(buffer))
    }

    fn try_read(_buf: &mut &[u8]) -> uniffi::Result<Self> {
        // A nested, borrowed frame cannot transfer ownership for wiping.
        Err(invalid_frame().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LAST_SEED_WIPE;
    use std::mem::ManuallyDrop;
    use uniffi::{RustCallStatus, RustCallStatusCode};

    fn frame(declared: i32, actual: usize) -> RustBuffer {
        let mut bytes = Vec::with_capacity(PREFIX_LEN + actual + 8);
        bytes.extend_from_slice(&declared.to_be_bytes());
        bytes.resize(PREFIX_LEN + actual, 0x59);
        RustBuffer::from_vec(bytes)
    }

    fn assert_wiped(payload_len: usize) {
        assert_eq!(LAST_SEED_WIPE.take(), Some((payload_len, true, true)));
    }

    #[test]
    fn rust_seed_keeps_the_original_allocation_until_wiped() {
        LAST_SEED_WIPE.set(None);
        let data = vec![0x59; 32];
        let original = data.as_ptr();
        let seed = SigningSeed::from(data);
        assert_eq!(seed.bytes().as_ptr(), original);
        assert_eq!(seed.bytes(), &[0x59; 32]);
        drop(seed);
        assert_wiped(32);
    }

    #[test]
    fn lifted_seed_borrows_the_original_payload_and_wipes_the_frame() -> uniffi::Result<()> {
        for len in [0, 31, 32, 33] {
            LAST_SEED_WIPE.set(None);
            let input = frame(i32::try_from(len)?, len);
            let payload = input.data_pointer().wrapping_add(PREFIX_LEN);
            let seed = SigningSeed::try_lift(SeedWire::from_buffer(input))?;
            assert_eq!(seed.bytes().as_ptr(), payload);
            assert_eq!(seed.bytes().len(), len);
            assert!(seed.bytes().iter().all(|b| *b == 0x59));
            assert_eq!(LAST_SEED_WIPE.take(), None);
            drop(seed);
            assert_wiped(len);
        }
        Ok(())
    }

    #[test]
    fn malformed_seed_frames_are_wiped_before_lift_returns() {
        for input in [
            RustBuffer::new(),
            RustBuffer::from_vec(vec![0x59; 3]),
            frame(-1, 32),
            frame(i32::MAX, 1),
            frame(32, 31),
            frame(32, 33),
        ] {
            LAST_SEED_WIPE.set(None);
            let actual = input.len().saturating_sub(PREFIX_LEN);
            let Err(error) = SigningSeed::try_lift_from_rust_buffer(input) else {
                panic!("malformed frame accepted");
            };
            assert!(matches!(
                error.downcast_ref::<ChioMobileError>(),
                Some(ChioMobileError::InvalidSeed { .. })
            ));
            assert_wiped(actual);
        }
    }

    #[test]
    fn nested_decode_refuses_borrowed_seed_bytes() {
        let frame = Zeroizing::new(frame(32, 32).destroy_into_vec());
        let mut input = frame.as_slice();
        assert!(SigningSeed::try_read(&mut input).is_err());
        assert_eq!(input.len(), frame.len());
    }

    // export_for_udl discards the declaration below and emits the FFI shim
    // that calls the ordinary Rust function following it. Use a boolean to
    // trigger an early lift error without passing an invalid string.
    #[uniffi::export_for_udl]
    pub fn seed_lift_probe(first: bool, seed: SigningSeed) -> bool {
        unreachable!()
    }

    fn seed_lift_probe(first: bool, seed: SigningSeed) -> bool {
        first && seed.bytes().len() == 32
    }

    #[test]
    fn earlier_lift_failure_wipes_the_unconsumed_seed() {
        LAST_SEED_WIPE.set(None);
        let mut status = RustCallStatus::default();
        SeedWire::panic_on_next_lift();
        let result = uniffi_chio_kernel_mobile_fn_func_seed_lift_probe(
            2,
            SeedWire::from_buffer(frame(32, 32)),
            &mut status,
        );
        let error = ManuallyDrop::into_inner(status.error_buf).destroy_into_vec();
        assert!(PANIC_ON_LIFT.take(), "seed lift ran after an earlier error");
        assert_eq!(result, 0);
        assert_eq!(status.code, RustCallStatusCode::UnexpectedError);
        assert!(!error.is_empty());
        assert_wiped(32);
    }

    #[test]
    fn panic_during_lift_wipes_the_transferred_frame() {
        LAST_SEED_WIPE.set(None);
        let mut status = RustCallStatus::default();
        SeedWire::panic_on_next_lift();
        let result = uniffi_chio_kernel_mobile_fn_func_seed_lift_probe(
            1,
            SeedWire::from_buffer(frame(32, 32)),
            &mut status,
        );
        let error = ManuallyDrop::into_inner(status.error_buf).destroy_into_vec();
        assert!(!PANIC_ON_LIFT.take(), "seed lift did not run");
        assert_eq!(result, 0);
        assert_eq!(status.code, RustCallStatusCode::UnexpectedError);
        assert!(!error.is_empty());
        assert_wiped(32);
    }
}
