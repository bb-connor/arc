#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![forbid(unsafe_code)]
//! Browser bindings for the portable Chio kernel.
//!
//! A [`PortableKernelCore`] fixes trusted issuers, receipt signers, replay
//! authority and nonce capacity at construction. Each invocation must prove
//! possession of the signed capability subject. Browser evaluation has no
//! execution guards, so success requires subsequent mediated approval.
//!
//! The wasm adapter uses [`BrowserClock`] and [`WebCryptoRng`]. Host builds
//! use the security clock. Only unit tests inject time. All binding inputs
//! cross the original JSON boundary before any signed field is interpreted.
//! Signing takes a caller-owned byte slice and wipes it on every return.

#![no_std]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "Test and proof fixtures deliberately fail on violated setup invariants."
    )
)]

extern crate alloc;

extern crate std;

const MAX_JSON_INPUT_BYTES: usize = 1024 * 1024;

pub mod clock;
pub mod rng;

#[cfg(any(target_arch = "wasm32", test))]
mod evaluate_input;
mod kernel;
mod pure;
mod wire;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

pub use chio_kernel_core::portable_config::KernelConfigJson;
pub use clock::BrowserClock;
pub use kernel::PortableKernelCore;
pub use pure::{sign_receipt_pure, sign_receipt_relaying_trusted_body_pure};
pub use rng::{WebCryptoRng, WebCryptoRngError};
pub use wire::{
    AdmittedChildBudgetJson, BindingError, CapabilityVerificationJson, EvaluateRequestJson,
    EvaluationVerdictJson, ParentBudgetSnapshotJson, SignReceiptRequestJson, ToolCallRequestJson,
    VerifyCapabilityRequestJson, VerifyReceiptResultJson,
};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
