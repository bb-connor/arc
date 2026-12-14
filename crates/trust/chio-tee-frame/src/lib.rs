//! Wire format for Chio TEE replay frames.
//!
//! The Rust types in [`frame`] mirror the v1 JSON schema field-for-field;
//! [`schema`] holds the structural and pattern invariants. The normative
//! wire-level specification is `spec/PROTOCOL.md`.
//!
//! Encoding reuses [`chio_core::canonical::canonical_json_bytes`]
//! (RFC 8785) so a frame signed in Rust round-trips byte-for-byte to
//! verifiers in TypeScript, Python, or Go.
//!
//! Build an [`UnsignedFrame`] from [`FrameInputs`]. A CaptureFrame signer
//! produces an [`UnverifiedFrame`], the same type returned by [`parse`].
//! Only [`verify_tenant_sig`] can promote it to a [`VerifiedFrame`], after
//! resolving the tenant key selected by the host under the CaptureFrame role.

#![forbid(unsafe_code)]

pub mod frame;
pub mod schema;

pub use frame::{
    canonicalize, parse, FrameError, FrameInputs, Otel, Provenance, UnsignedFrame, UnverifiedFrame,
    Upstream, UpstreamSystem, Verdict, VerifiedFrame, MAX_FRAME_BYTES,
};
pub use schema::{
    sign_frame_body, signing_body, validate, verify_tenant_sig, SchemaError, SCHEMA_ID,
    SCHEMA_VERSION, TEE_CAPTURE_FRAME_SCHEMA,
};

/// Frame schema version label. The on-the-wire field [`SCHEMA_VERSION`] is
/// the literal `"1"`; [`FRAME_VERSION`] is the textual schema name.
pub const FRAME_VERSION: &str = "chio-tee-frame.v1";
