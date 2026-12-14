use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, PublicKey, RoleSigner};
use chio_lms::{
    derive_release_key, KeyTag, MasterSecret, MemoryStateStore, OneTimeSigner, ReleaseKeyContext,
    ReleasePurpose,
};
use chio_web3_release::{
    issue_escrow_offer, verify_escrow_offer, EscrowOfferRequest, ReleaseError,
    SignedEscrowReleaseKeyOffer, VerifiedEscrowOffer,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const ISSUED_AT: u64 = 1_750_000_000;

pub struct Fixture {
    pub operator: RoleSigner,
    pub pinned: PublicKey,
    pub keys: DisjointRoleKeys,
    pub master: MasterSecret,
    pub store: MemoryStateStore,
    pub request: EscrowOfferRequest,
    pub nonce: [u8; 32],
}

impl Fixture {
    pub fn new(case: u8) -> TestResult<Self> {
        // Enroll the operator before any offer exists. Test cases get
        // distinct LM-OTS contexts, including when they sign different amounts.
        let identity = Arc::new(Keypair::from_seed(&[0xa1; 32]));
        let pinned = identity.public_key();
        let keys = DisjointRoleKeys::from_pins([(AuthorityRole::Subject, pinned.clone())])?;
        let master = MasterSecret::from_bytes([0x57; 32])?;
        Ok(Self {
            operator: RoleSigner::new(AuthorityRole::Subject, identity),
            pinned,
            keys,
            store: MemoryStateStore::new(&master),
            master,
            request: EscrowOfferRequest {
                chain_id: 8453,
                escrow_contract: Address::from([0xec; 20]),
                capability_id: B256::from([0xca; 32]),
                depositor: Address::from([0xde; 20]),
                beneficiary: Address::from([0xbe; 20]),
                token: Address::from([0xce; 20]),
                max_amount: U256::from(u128::MAX),
                deadline: ISSUED_AT + 86_400,
            },
            nonce: [case; 32],
        })
    }

    pub fn signer(&self) -> Result<OneTimeSigner<'_>, chio_lms::LmsError> {
        OneTimeSigner::new(&self.master, &self.store)
    }

    pub fn issue(&self) -> TestResult<SignedEscrowReleaseKeyOffer> {
        Ok(issue_escrow_offer(
            &self.operator,
            &self.signer()?,
            &self.request,
            self.nonce,
            ISSUED_AT,
        )?)
    }

    pub fn verify(
        &self,
        offer: &SignedEscrowReleaseKeyOffer,
    ) -> Result<VerifiedEscrowOffer, ReleaseError> {
        verify_escrow_offer(&self.keys, &self.pinned.id(), offer)
    }

    pub fn context(&self) -> ReleaseKeyContext {
        ReleaseKeyContext {
            purpose: ReleasePurpose::Escrow,
            chain_id: U256::from(self.request.chain_id).to_be_bytes::<32>(),
            contract: self.request.escrow_contract.into_array(),
            subject: self.request.capability_id.0,
            party: self.request.depositor.into_array(),
            nonce: self.nonce,
        }
    }

    pub fn tag(&self) -> TestResult<KeyTag> {
        let secret = derive_release_key(&self.master, &self.context())?;
        Ok(KeyTag {
            master: self.master.id(),
            identifier: *secret.identifier(),
        })
    }
}
