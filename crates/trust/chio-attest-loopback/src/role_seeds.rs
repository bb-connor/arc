//! Loopback role seeds, loaded from caller configuration.

use std::collections::BTreeSet;
use std::sync::Arc;

use chio_core_types::canonical::UntrustedJsonText;
use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner};
use serde::Deserialize;

use crate::{ChioPackageError, VENDORS};

pub const LOOPBACK_ROLE_SEEDS_SCHEMA: &str = "chio.attest-loopback.role-seeds.v1";

/// Largest accepted role-seeds document. Twelve role holders (six
/// authorities plus a DSSE and a Receipt seed for each of the three vendors)
/// at 64 hex characters are 768 bytes. Member names, vendor ids and two-space
/// pretty printing bring the committed fixture to 1,319 bytes. 4 KiB leaves
/// headroom for formatting and refuses anything larger.
pub const ROLE_SEEDS_MAX_BYTES: usize = 4 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoleSeedsDocument {
    schema: String,
    lease_authority_seed_hex: String,
    governance_authority_seed_hex: String,
    revocation_authority_seed_hex: String,
    runtime_policy_issuer_seed_hex: String,
    buyer_dsse_seed_hex: String,
    buyer_receipt_seed_hex: String,
    vendors: Vec<VendorSeedsDocument>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VendorSeedsDocument {
    vendor_id: String,
    dsse_seed_hex: String,
    receipt_seed_hex: String,
}

pub(crate) struct VendorRoleSeeds {
    /// ExemptDsse passport key, also the vendor's workflow co-signing key.
    pub(crate) dsse: [u8; 32],
    /// Independent Receipt key for the tool receipts this vendor hosts.
    pub(crate) receipt: [u8; 32],
}

/// Signing seeds for every loopback role holder.
///
/// There is no default: the seeds come from caller configuration through
/// [`LoopbackRoleSeeds::from_json`]. Every role holder needs its own seed.
/// The type is not `Clone`, `Debug` or `Serialize`; seeds leave it only as
/// role-bound signers and the local authority signing-keys document.
pub struct LoopbackRoleSeeds {
    pub(crate) lease_authority: [u8; 32],
    pub(crate) governance_authority: [u8; 32],
    pub(crate) revocation_authority: [u8; 32],
    pub(crate) runtime_policy_issuer: [u8; 32],
    pub(crate) buyer_dsse: [u8; 32],
    pub(crate) buyer_receipt: [u8; 32],
    pub(crate) vendors: Vec<VendorRoleSeeds>,
}

impl LoopbackRoleSeeds {
    /// Parse a `chio.attest-loopback.role-seeds.v1` document. Vendors must
    /// be listed in loopback step order, and no seed may repeat. The decode
    /// is bounded and refuses duplicate members. Its error names only the
    /// refusal rule, never the input, because the input holds seed material.
    pub fn from_json(json: &str) -> Result<Self, ChioPackageError> {
        let document: RoleSeedsDocument =
            UntrustedJsonText::from_wire(json.as_bytes(), ROLE_SEEDS_MAX_BYTES)
                .and_then(|input| input.decode_document())
                .map_err(|error| {
                    ChioPackageError::Json(format!("role seeds refused: {}", error.code()))
                })?;
        if document.schema != LOOPBACK_ROLE_SEEDS_SCHEMA {
            return Err(ChioPackageError::UnsupportedSchema(document.schema));
        }
        if document.vendors.len() != VENDORS.len() {
            return Err(ChioPackageError::Inconsistent(format!(
                "role seeds list {} vendors, loopback has {}",
                document.vendors.len(),
                VENDORS.len()
            )));
        }
        let mut vendors = Vec::with_capacity(VENDORS.len());
        for (fixture, vendor) in VENDORS.iter().zip(&document.vendors) {
            if vendor.vendor_id != fixture.vendor_id {
                return Err(ChioPackageError::Inconsistent(format!(
                    "role seeds vendor {} is out of order, expected {}",
                    vendor.vendor_id, fixture.vendor_id
                )));
            }
            vendors.push(VendorRoleSeeds {
                dsse: seed_from_hex("vendor DSSE", &vendor.dsse_seed_hex)?,
                receipt: seed_from_hex("vendor receipt", &vendor.receipt_seed_hex)?,
            });
        }
        let seeds = Self {
            lease_authority: seed_from_hex("lease authority", &document.lease_authority_seed_hex)?,
            governance_authority: seed_from_hex(
                "governance authority",
                &document.governance_authority_seed_hex,
            )?,
            revocation_authority: seed_from_hex(
                "revocation authority",
                &document.revocation_authority_seed_hex,
            )?,
            runtime_policy_issuer: seed_from_hex(
                "runtime policy issuer",
                &document.runtime_policy_issuer_seed_hex,
            )?,
            buyer_dsse: seed_from_hex("buyer DSSE", &document.buyer_dsse_seed_hex)?,
            buyer_receipt: seed_from_hex("buyer receipt", &document.buyer_receipt_seed_hex)?,
            vendors,
        };
        seeds.ensure_distinct()?;
        Ok(seeds)
    }

    /// The buyer's ExemptDsse passport signer for bilateral envelopes.
    pub fn buyer_dsse_signer(&self) -> RoleSigner {
        role_signer(AuthorityRole::ExemptDsse, &self.buyer_dsse)
    }

    /// The buyer kernel's Receipt signer: it signs the workflow receipt.
    pub fn buyer_receipt_signer(&self) -> RoleSigner {
        role_signer(AuthorityRole::Receipt, &self.buyer_receipt)
    }

    /// The vendor's ExemptDsse passport signer for bilateral envelopes.
    pub fn vendor_dsse_signer(&self, step_index: usize) -> Result<RoleSigner, ChioPackageError> {
        Ok(role_signer(
            AuthorityRole::ExemptDsse,
            &self.vendor(step_index)?.dsse,
        ))
    }

    /// The vendor's Receipt signer, independent of its passport key.
    pub fn vendor_receipt_signer(&self, step_index: usize) -> Result<RoleSigner, ChioPackageError> {
        Ok(role_signer(
            AuthorityRole::Receipt,
            &self.vendor(step_index)?.receipt,
        ))
    }

    pub(crate) fn vendor(&self, step_index: usize) -> Result<&VendorRoleSeeds, ChioPackageError> {
        self.vendors.get(step_index).ok_or_else(|| {
            ChioPackageError::Inconsistent(format!("unknown runtime vendor step {step_index}"))
        })
    }

    fn ensure_distinct(&self) -> Result<(), ChioPackageError> {
        let mut seen = BTreeSet::new();
        let holders = [
            &self.lease_authority,
            &self.governance_authority,
            &self.revocation_authority,
            &self.runtime_policy_issuer,
            &self.buyer_dsse,
            &self.buyer_receipt,
        ]
        .into_iter()
        .chain(
            self.vendors
                .iter()
                .flat_map(|vendor| [&vendor.dsse, &vendor.receipt]),
        );
        for seed in holders {
            if !seen.insert(*seed) {
                return Err(ChioPackageError::Inconsistent(
                    "role seeds must be distinct for every role holder".to_string(),
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn keypair(seed: &[u8; 32]) -> Keypair {
    Keypair::from_seed(seed)
}

pub(crate) fn role_signer(role: AuthorityRole, seed: &[u8; 32]) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair(seed)))
}

fn seed_from_hex(label: &str, seed_hex: &str) -> Result<[u8; 32], ChioPackageError> {
    let invalid =
        || ChioPackageError::Inconsistent(format!("{label} seed must be 64 hex characters"));
    let bytes = seed_hex.as_bytes();
    if bytes.len() != 64 {
        return Err(invalid());
    }
    let mut seed = [0_u8; 32];
    for (slot, pair) in seed.iter_mut().zip(bytes.chunks_exact(2)) {
        let [high, low] = pair else {
            return Err(invalid());
        };
        let high = hex_value(*high).ok_or_else(invalid)?;
        let low = hex_value(*low).ok_or_else(invalid)?;
        *slot = (high << 4) | low;
    }
    Ok(seed)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
