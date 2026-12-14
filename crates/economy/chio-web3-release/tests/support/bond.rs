//! Local bond terms and independently configured operator pins.

use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use chio_core_types::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_lms::{KeyTag, LmsError, MasterSecret, MemoryStateStore, OneTimeSigner};
use chio_web3_release::{
    issue_bond_offer, verify_bond_offer, BondOfferRequest, SignedBondReleaseKeyOffer,
    VerifiedBondOffer,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const ISSUED_AT: u64 = 1_800_000_000;
pub const NONCE: [u8; 32] = [0xad; 32];

pub struct Fixture {
    pub master: MasterSecret,
    pub store: MemoryStateStore,
    pub operator: RoleSigner,
    pub public: PublicKey,
    pub keys: DisjointRoleKeys,
    pub request: BondOfferRequest,
}

impl Fixture {
    // Each test has its own master, even across the two test targets.
    pub fn new(case: u8) -> TestResult<Self> {
        let master = MasterSecret::from_bytes([case; 32])?;
        let store = MemoryStateStore::new(&master);
        let key = Keypair::from_seed(&[0x47; 32]);
        let public = key.public_key();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, public.clone())])?;
        let operator = RoleSigner::new(AuthorityRole::Subject, Arc::new(key));
        let request = BondOfferRequest {
            chain_id: 31_337,
            vault_contract: Address::from([0xab; 20]),
            bond_id: B256::from([0xbc; 32]),
            facility_id: B256::from([0xcd; 32]),
            principal: Address::from([0xde; 20]),
            token: Address::from([0xef; 20]),
            collateral_amount: U256::from(1_000),
            reserve_requirement_amount: U256::from(250),
            expires_at: 1_800_000_600,
            reserve_requirement_ratio_bps: 2_500,
        };
        Ok(Self {
            master,
            store,
            operator,
            public,
            keys,
            request,
        })
    }

    pub fn signer(&self) -> Result<OneTimeSigner<'_>, LmsError> {
        OneTimeSigner::new(&self.master, &self.store)
    }

    pub fn offered(
        &self,
        nonce: [u8; 32],
    ) -> TestResult<(SignedBondReleaseKeyOffer, VerifiedBondOffer)> {
        let signed = issue_bond_offer(
            &self.operator,
            &self.signer()?,
            &self.request,
            nonce,
            ISSUED_AT,
        )?;
        let verified = verify_bond_offer(&self.keys, &self.public.id(), &signed)?;
        Ok((signed, verified))
    }

    pub fn tag(&self, verified: &VerifiedBondOffer) -> KeyTag {
        KeyTag {
            master: self.master.id(),
            identifier: *verified.release_key().identifier(),
        }
    }
}
