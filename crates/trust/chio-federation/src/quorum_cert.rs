//! Independent signatures over one body, in member order. A forgery needs
//! signatures under the missing honest keys. No signature or key aggregation
//! takes place. Anchors and the sealed log establish consistency, never quorum.
//! A scope that expires without rotating requires a new genesis pin.
//!
//! Inclusions are read only from [`SealedQuorumLog`], a key log whose head is
//! sealed under a cold-root delegation. A witnessed root or key-status result
//! alone cannot establish log continuity.

// Serde's usual struct visitor also accepts a positional sequence. Forward
// the original map (including duplicates) without a Value conversion. The
// same field list drives serialization and the object-only decoder.
macro_rules! wire_record {
    ($name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? } $(=> $check:ident)?) => {
        #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name { $($(#[$attr])* pub $field: $ty,)* }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                #[derive(serde::Deserialize)]
                #[serde(rename_all = "camelCase", deny_unknown_fields)]
                struct Record { $($(#[$attr])* $field: $ty,)* }
                let chio_core_types::canonical::JsonObject(wire):
                    chio_core_types::canonical::JsonObject<Record> = serde::Deserialize::deserialize(d)?;
                let record = Self { $($field: wire.$field,)* };
                $(record.$check().map_err(serde::de::Error::custom)?;)?
                Ok(record)
            }
        }
    };
}

mod action;
mod log;
mod member;
mod members;
mod registry;
mod roster;
mod rotation;
mod slot;
mod trust;
mod types;
mod verify;
mod wire;

pub use action::*;
pub use log::*;
pub use member::*;
pub use members::*;
pub use registry::*;
pub use roster::*;
pub use rotation::*;
pub use slot::*;
pub use trust::*;
pub use types::*;
pub use verify::*;
pub use wire::Digest32;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::verified_bilateral_test_authorization;
