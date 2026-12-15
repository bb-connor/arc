//! Test custody: distinct role signers for the sidecar and a separate,
//! operator-trusted capability issuer.
use super::*;
use chio_core_types::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_test_support::prelude::*;
use std::io::Write as _;

pub(crate) const RECEIPT: u8 = 0x51;
pub(crate) const DISPATCH: u8 = 0x52;
pub(crate) const CAPABILITY: u8 = 0x53;
/// An external issuer the operator trusts. Never one of the sidecar's keys.
pub(crate) const ISSUER: u8 = 0x54;
/// A checkpoint authority, distinct from every receipt key.
pub(crate) const CHECKPOINT: u8 = 0x55;

pub(crate) fn keypair(seed: u8) -> Keypair {
    Keypair::from_seed(&[seed; 32])
}

pub(crate) fn pin(seed: u8) -> PublicKey {
    keypair(seed).public_key()
}

pub(crate) fn role_signer(role: AuthorityRole, seed: u8) -> RoleSigner {
    RoleSigner::new(role, Arc::new(keypair(seed)))
}

/// The sidecar's three role signers.
pub(crate) fn signers() -> ProtectSigners {
    ProtectSigners::assemble(
        Arc::new(role_signer(AuthorityRole::Receipt, RECEIPT)),
        Arc::new(role_signer(AuthorityRole::Dispatch, DISPATCH)),
        Arc::new(role_signer(AuthorityRole::Capability, CAPABILITY)),
    )
    .test_unwrap()
}

/// Sidecar custody whose Capability slot holds `capability`. The Receipt and
/// Dispatch slots keep their standard distinct keys.
pub(crate) fn signers_with_capability(capability: &Keypair) -> ProtectSigners {
    ProtectSigners::assemble(
        Arc::new(role_signer(AuthorityRole::Receipt, RECEIPT)),
        Arc::new(role_signer(AuthorityRole::Dispatch, DISPATCH)),
        Arc::new(RoleSigner::new(
            AuthorityRole::Capability,
            Arc::new(capability.clone()),
        )),
    )
    .test_unwrap()
}

/// The operator-trusted issuer of test capabilities.
pub(crate) fn issuer() -> RoleSigner {
    role_signer(AuthorityRole::Capability, ISSUER)
}

pub(crate) fn issuer_key() -> PublicKey {
    pin(ISSUER)
}

/// A Checkpoint signer, distinct from the sidecar's Receipt signer.
pub(crate) fn checkpoint_signer() -> RoleSigner {
    role_signer(AuthorityRole::Checkpoint, CHECKPOINT)
}

/// Write the three seed files under `dir` and return the custody that
/// enrolls them.
pub(crate) fn write_custody(dir: &std::path::Path) -> ProtectRoleCustody {
    write_seeds(
        dir,
        &[
            ("receipt", RECEIPT),
            ("dispatch", DISPATCH),
            ("capability", CAPABILITY),
        ],
    );
    custody(dir)
}

/// Custody over one process-wide seed directory holding the standard keys.
pub(crate) fn shared_custody() -> ProtectRoleCustody {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let dir = tempfile::tempdir().test_unwrap();
        write_custody(&dir.path().join("seeds"));
        dir
    });
    custody(&dir.path().join("seeds"))
}

/// Custody of `dir` enrolling the standard test keys.
pub(crate) fn custody(dir: &std::path::Path) -> ProtectRoleCustody {
    ProtectRoleCustody {
        receipt_seed_file: dir.join("receipt.seed"),
        dispatch_seed_file: dir.join("dispatch.seed"),
        capability_seed_file: dir.join("capability.seed"),
        receipt: pin(RECEIPT),
        dispatch: pin(DISPATCH),
        capability: pin(CAPABILITY),
    }
}

/// Write `<role>.seed` files with private permissions.
pub(crate) fn write_seeds(dir: &std::path::Path, seeds: &[(&str, u8)]) {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        for (role, seed) in seeds {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(dir.join(format!("{role}.seed")))?;
            let hex: String = std::iter::repeat_n(format!("{seed:02x}"), 32).collect();
            file.write_all(format!("chio-seed.v1 {role} {hex}\n").as_bytes())?;
        }
        Ok(())
    };
    write().test_unwrap();
}

/// Verify a signed artifact under the fixture's pinned role keys, never under a
/// key the artifact names.
pub(crate) trait VerifiesUnderCustody {
    fn verifies_under_custody(&self) -> bool;
}

impl VerifiesUnderCustody for chio_http_core::HttpReceipt {
    fn verifies_under_custody(&self) -> bool {
        let resolver = signers().receipt_signers().test_unwrap();
        chio_http_core::verify_http_receipt(self, &*resolver).is_ok()
    }
}

impl VerifiesUnderCustody for chio_core_types::receipt::body::ChioReceipt {
    fn verifies_under_custody(&self) -> bool {
        let resolver = signers().receipt_signers().test_unwrap();
        chio_http_core::verify_chio_receipt(self, &*resolver).is_ok()
    }
}

impl VerifiesUnderCustody for chio_core_types::capability::token::CapabilityToken {
    fn verifies_under_custody(&self) -> bool {
        [pin(CAPABILITY), issuer_key()]
            .iter()
            .find(|key| key.id() == self.issuer)
            .is_some_and(|key| matches!(self.verify_signature(key), Ok(true)))
    }
}

/// Check a receipt is an authoritative spend for `nonce` under the sidecar's
/// pinned Receipt and Dispatch keys, with the Dispatch key id as the nonce
/// authority, the way a verifier would. The one helper for every test.
pub(crate) fn authoritative_spend(
    receipt: &chio_core_types::receipt::body::ChioReceipt,
    nonce: &chio_core_types::message::SignedExecutionNonce,
) -> Result<(), chio_core_types::receipt::authoritative_spend::NotAuthoritativeReason> {
    let dispatch = pin(DISPATCH);
    let keys = chio_core_types::crypto::DisjointRoleKeys::from_pins([
        (AuthorityRole::Receipt, pin(RECEIPT)),
        (AuthorityRole::Dispatch, dispatch.clone()),
    ])
    .test_unwrap();
    chio_core_types::receipt::authoritative_spend::is_authoritative_spend_receipt(
        receipt,
        &keys,
        &dispatch.id(),
        nonce,
    )
}

/// Test custody of original admission authorities and tool recoveries.
pub(crate) fn original_admission_custody() -> crate::evaluator::OriginalAdmissionCustody {
    let origins = chio_kernel::test_support::RetainedTestOrigins::new();
    crate::evaluator::OriginalAdmissionCustody {
        authorities: origins.clone(),
        tool_recoveries: origins,
    }
}

/// A proxy with test custody of original admissions, as a durable host installs.
pub(crate) fn proxy(config: crate::proxy::ProtectConfig) -> crate::proxy::ProtectProxy {
    crate::proxy::ProtectProxy::new(config)
        .with_original_admission_custody(original_admission_custody())
}
