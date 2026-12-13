//! Verify release offers against an independently selected operator, compare
//! the signed terms with the deposit, and authorize one settlement digest.
//! Callers supply the ledger, time, entropy and transaction transport.

#![forbid(unsafe_code)]

mod bond;
pub mod encoding;
mod error;
mod escrow;
mod offer;
mod schema;

pub use bond::*;
pub use error::ReleaseError;
pub use escrow::*;
pub use schema::{BOND_RELEASE_KEY_OFFER_SCHEMA, ESCROW_RELEASE_KEY_OFFER_SCHEMA};

// Serde's generated struct decoder also accepts positional sequences. Both
// the envelope and the body must arrive as maps with exactly the named fields.
macro_rules! strict_object {
    ($name:ident { $($field:ident : $ty:ty),+ $(,)? }) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields {
                    $($field: $ty,)+
                }

                let Fields { $($field,)+ } = $crate::offer::object(deserializer)?;
                Ok(Self { $($field,)+ })
            }
        }
    };
}
pub(crate) use strict_object;
