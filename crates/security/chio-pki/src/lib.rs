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

//! Certificate issuance for the `Chio` TLS profile.
//!
//! One ML-DSA-87 root signs ML-DSA-87 leaves that live at most seven days.
//! There is no middle tier, no other algorithm for the Chio tiers, and no
//! revocation list: a leaf's short life is its revocation. A self-signed
//! ML-DSA-87 leaf for a client that pins it may live up to 90 days.
//!
//! `public_listener_request` writes a P-384 key and a certificate request for
//! a browser-facing listener; that certificate comes from a public or
//! operator CA. The crate builds no TLS configuration (`chio-tls` does) and
//! reads no clock; the caller passes `now` in Unix seconds.

mod error;
mod files;
mod pem;
mod public_listener;
mod root;

#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;

#[cfg(test)]
mod tests;

pub use error::PkiError;
pub use files::{write_private_new, write_public_new};
pub use public_listener::{public_listener_request, PublicListenerRequest};
pub use root::{
    self_signed_leaf, IssuedLeaf, LeafRequest, LeafUsage, RootCa, BACKDATE_SECS,
    LEAF_VALIDITY_MAX_SECS, PINNED_LEAF_VALIDITY_DEFAULT_SECS, PINNED_LEAF_VALIDITY_MAX_SECS,
    ROOT_VALIDITY_DEFAULT_SECS, ROOT_VALIDITY_MAX_SECS,
};
