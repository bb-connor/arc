//! Test custody for signing terminal projections under an original Receipt slot.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, KeySet, Keypair, RoleSigner};

use super::*;
use crate::{AuthorityProfile, KernelAuthorities, KernelAuthoritiesSpec, KernelAuthoritySnapshot};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// One original authority snapshot whose Receipt key the test also holds, so
/// a test can re-sign a tampered body under the same original selection.
pub(crate) struct TestOriginalReceipt {
    receipt: Keypair,
    original: Arc<KernelAuthoritySnapshot>,
}

impl TestOriginalReceipt {
    pub(crate) fn from_seed(seed: u8) -> TestResult<Self> {
        let receipt = Keypair::from_seed(&[seed; 32]);
        let slot = |role, salt: u8| {
            let mut bytes = [seed; 32];
            bytes[0] = salt;
            RoleSigner::new(role, Arc::new(Keypair::from_seed(&bytes)))
        };
        let slots = KernelAuthorities::new(
            KernelAuthoritiesSpec {
                receipt: RoleSigner::new(AuthorityRole::Receipt, Arc::new(receipt.clone())),
                dispatch: slot(AuthorityRole::Dispatch, seed.wrapping_add(1)),
                capability: slot(AuthorityRole::Capability, seed.wrapping_add(2)),
                checkpoint: None,
                finding_pool: None,
                exempt_dsse: None,
            },
            AuthorityProfile::Local,
        )?;
        let original = Arc::new(KernelAuthoritySnapshot::new(
            Arc::new(slots),
            &Default::default(),
            &KeySet::default(),
        )?);
        Ok(Self { receipt, original })
    }

    pub(crate) fn receipt_key(&self) -> &Keypair {
        &self.receipt
    }

    pub(crate) fn receipt_signer(
        &self,
    ) -> Result<ReceiptSigner<'_>, crate::kernel::authorities::KernelAuthoritiesError> {
        self.original.authorities().receipt()
    }

    pub(crate) fn authority(
        &self,
        binding: &AdmissionOperationBindingV1,
        usage: AdmissionAuthorityUse,
    ) -> Result<OriginalAdmissionAuthority, AdmissionOperationStoreError> {
        OriginalAdmissionAuthority::for_test(binding, Arc::clone(&self.original), usage)
    }

    pub(crate) fn sign(
        &self,
        source: &AdmissionOperationV1,
        projection: &AdmissionTerminalProjection,
        capabilities: &AdmissionProjectionCapabilities,
    ) -> TestResult<SignedAdmissionTerminalProjectionV1> {
        let authority = self.authority(source.binding(), AdmissionAuthorityUse::Fresh)?;
        let signer = self.receipt_signer()?;
        Ok(SignedAdmissionTerminalProjectionV1::from_verified(
            source,
            projection,
            capabilities,
            &signer,
            &authority,
        )?)
    }

    pub(crate) fn verify(
        &self,
        binding: &AdmissionOperationBindingV1,
        envelope: &SignedAdmissionTerminalProjectionV1,
    ) -> TestResult<VerifiedAdmissionTerminalProjectionV1> {
        let authority = self.authority(binding, AdmissionAuthorityUse::Fresh)?;
        Ok(envelope.verify(&authority, AdmissionAuthorityUse::Fresh)?)
    }

    pub(crate) fn sign_and_verify(
        &self,
        source: &AdmissionOperationV1,
        projection: &AdmissionTerminalProjection,
        capabilities: &AdmissionProjectionCapabilities,
    ) -> TestResult<VerifiedAdmissionTerminalProjectionV1> {
        let envelope = self.sign(source, projection, capabilities)?;
        self.verify(source.binding(), &envelope)
    }
}
