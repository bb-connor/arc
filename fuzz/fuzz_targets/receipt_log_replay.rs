//! Trust-boundary fuzz target for `chio-kernel-core` NDJSON receipt-log decode, signature verify, and chain-invariant check.

#![no_main]

use std::sync::OnceLock;

use chio_core_types::crypto::{Keypair, PublicKey};
use chio_kernel_core::fuzz::fuzz_receipt_log_replay;
use libfuzzer_sys::fuzz_target;

// Pin the W2c test seed independently of the input. Cache only its public key.
static RECEIPT_PIN: OnceLock<PublicKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let pinned = RECEIPT_PIN.get_or_init(|| Keypair::from_seed(&[0x5a; 32]).public_key());
    fuzz_receipt_log_replay(data, pinned);
});
