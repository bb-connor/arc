//! Shared test authority for replay-corpus integration tests.

use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner, Signer};
use chio_tee_frame::{
    parse, sign_frame_body, verify_tenant_sig, FrameInputs, UnsignedFrame, UnverifiedFrame,
    VerifiedFrame,
};

pub type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

/// The `CaptureFrame` signer for test tenant `seed`.
pub fn tenant_signer(seed: u8) -> RoleSigner {
    RoleSigner::new(
        AuthorityRole::CaptureFrame,
        Arc::new(Keypair::from_seed(&[seed; 32])),
    )
}

/// Sign `inputs` as test tenant `seed`, returning the wire frame.
pub fn signed_frame(seed: u8, inputs: FrameInputs) -> TestResult<UnverifiedFrame> {
    Ok(sign_frame_body(
        UnsignedFrame::build(inputs)?,
        &tenant_signer(seed),
    )?)
}

/// Verify `frame` against an independently pinned test tenant `seed`.
pub fn verify(seed: u8, frame: UnverifiedFrame) -> TestResult<VerifiedFrame> {
    let tenant = tenant_signer(seed).public_key()?;
    let keys = DisjointRoleKeys::from_pins([(AuthorityRole::CaptureFrame, tenant.clone())])?;
    Ok(verify_tenant_sig(frame, tenant.id(), &keys)?)
}

/// Sign `inputs` as test tenant `seed`, then parse and verify the wire bytes.
pub fn verified_frame(seed: u8, inputs: FrameInputs) -> TestResult<VerifiedFrame> {
    let wire = chio_tee_frame::canonicalize(&signed_frame(seed, inputs)?)?;
    verify(seed, parse(&wire)?)
}
