//! Portable receipt signing.
//!
//! Wraps `chio_core_types::receipt::body::ChioReceipt::sign` so the kernel
//! core can produce signed receipts without depending on the full
//! `chio-kernel` crate. Every entry point takes a [`ReceiptSigner`], which
//! only a `Receipt`-role [`RoleSigner`] can become, so no other kernel key
//! can sign a receipt through this module.
//!
//! Receipts naming a subject consume a portable [`ReceiptAdmission`] or
//! a purpose-specific host permit. [`NativeReceiptSigner`] records an
//! authorized decision. [`DurableTerminalSigner`] consumes only a verified
//! post-return attempt for a committed durable dispatch. [`NativeCleanupSigner`] only records unfinished
//! cleanup on the original verified grant. [`NativeCancellationReturnSigner`]
//! signs only a live cancellation. [`NativeCancellationSigner`]
//! binds a queued post-dispatch failure to the template reserved before
//! invocation. The free functions accept records without a verified subject.

use alloc::string::ToString;

use chio_core_types::canonical::{CanonicalBytes, CanonicalJsonWitness};
use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped_bytes, verify_wrapped_bytes, AuthorityRole, PublicKey,
    RoleSigner, Signer, SigningOutcome,
};
use chio_core_types::receipt::signing::ReceiptSigningHandle;
use chio_core_types::receipt::{body::ChioReceipt, body::ChioReceiptBody};

mod admission;
#[cfg(test)]
mod admission_terminal_tests;
pub use admission::{
    evaluate_for_receipt, validate_governed_terminal_operator, DurableTerminalBinding,
    DurableTerminalSigner, GovernedCompensationBinding, GovernedCompensationSigner,
    GovernedTerminalBinding, GovernedTerminalSigner, NativeCancellationAdmission,
    NativeCancellationBinding, NativeCancellationPayment, NativeCancellationReturn,
    NativeCancellationReturnSigner, NativeCancellationSigner, NativeCleanupBinding,
    NativeCleanupSigner, NativeReceiptBinding, NativeReceiptSigner, ReceiptAdmission,
    ReceiptOperation,
};

const ADMISSION_TERMINAL_PROJECTION_SCHEMA: &str = "chio.signed-admission-terminal-projection.v1";

/// A signer bound to the `Receipt` role.
///
/// [`ReceiptSigner::new`] refuses a [`RoleSigner`] whose role is not
/// [`AuthorityRole::Receipt`] before any key read. The `RoleSigner` also
/// refuses, by schema digest, every wrapper outside the `Receipt` role, so
/// the role is checked twice by design: once by type here, once at signing.
///
/// Under `cfg(kani)` the proofs build the signer from a model through a
/// crate-private constructor; the role refusal is then established by the
/// `RoleSigner` tests in `chio-core-types` (formal assumption
/// `ASSUME-ROLE-SIGNER-REFUSAL`).
#[derive(Clone, Copy)]
pub struct ReceiptSigner<'a> {
    #[cfg(not(kani))]
    signer: &'a RoleSigner,
    #[cfg(kani)]
    signer: &'a dyn Signer,
}

impl<'a> ReceiptSigner<'a> {
    /// Bind `signer` for receipt signing. Refuses any role but `Receipt`.
    ///
    /// # Errors
    ///
    /// [`ReceiptSigningError::RoleMismatch`] when `signer.role()` is not
    /// [`AuthorityRole::Receipt`].
    pub fn new(signer: &'a RoleSigner) -> Result<Self, ReceiptSigningError> {
        match signer.role() {
            AuthorityRole::Receipt => Ok(Self { signer }),
            role => Err(ReceiptSigningError::RoleMismatch { role }),
        }
    }

    /// Model constructor for the proofs; no other path builds a signer that
    /// is not a `Receipt`-role [`RoleSigner`].
    #[cfg(kani)]
    pub(crate) fn from_model(signer: &'a dyn Signer) -> Self {
        Self { signer }
    }

    /// The signing key's public key.
    ///
    /// # Errors
    ///
    /// [`ReceiptSigningError::SigningFailed`] when the signer cannot report
    /// its key.
    pub fn public_key(&self) -> Result<PublicKey, ReceiptSigningError> {
        self.signer
            .public_key()
            .map_err(|error| ReceiptSigningError::SigningFailed(error.to_string()))
    }

    /// Sign a host-validated terminal projection under its fixed Receipt schema.
    ///
    /// Before calling, the host must validate the typed projection, the fresh
    /// operation authority and this signer's identity against the operation's
    /// original Receipt key. It must also check the returned key against that
    /// independent pin. Canonical bytes alone establish none of those bindings.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptSigningError::SignerKeyMismatch`] if the selected key
    /// changes during signing, or [`ReceiptSigningError::SigningFailed`] if
    /// role validation, key selection, signing or signature verification fails.
    pub fn sign_admission_terminal_projection(
        &self,
        body: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, ReceiptSigningError> {
        self.sign_terminal_statement(ADMISSION_TERMINAL_PROJECTION_SCHEMA, body)
    }

    /// The `Receipt`-role signer, for artifacts whose own crate signs under
    /// a Receipt schema (such as the channel terminal outcome commitment).
    #[cfg(not(kani))]
    #[must_use]
    pub fn role_signer(&self) -> &'a RoleSigner {
        self.signer
    }

    fn sign_terminal_statement(
        &self,
        schema: &'static str,
        body: &CanonicalBytes<CanonicalJsonWitness>,
    ) -> Result<SigningOutcome, ReceiptSigningError> {
        ensure_schema_role(schema, AuthorityRole::Receipt).map_err(signing_error)?;
        let selected = self.public_key()?;
        let outcome = sign_wrapped_bytes(self.as_signer(), schema, body).map_err(signing_error)?;
        // The backend can rotate and return a valid signature under its new
        // key. Keep the identity selected before the signing call.
        if outcome.public_key != selected {
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        verify_wrapped_bytes(&selected, schema, body, &outcome.signature).map_err(signing_error)?;
        Ok(outcome)
    }

    fn as_signer(&self) -> &'a dyn Signer {
        self.signer
    }
}

impl core::fmt::Debug for ReceiptSigner<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReceiptSigner")
    }
}

/// Errors raised by [`sign_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptSigningError {
    /// The [`RoleSigner`] offered to [`ReceiptSigner::new`] is bound to
    /// another role.
    RoleMismatch {
        /// The role the signer is bound to.
        role: AuthorityRole,
    },
    /// The receipt body or signing outcome names a different key from the
    /// one selected for signing.
    SignerKeyMismatch,
    /// Missing or inconsistent operation, tenant or verified capability
    /// evidence for a subject-bearing receipt.
    AdmissionMismatch,
    /// The body's claimed `content_hash` does not match the hash the signer
    /// recomputed over the bound canonical content. WYSIWYS fail-closed gate:
    /// closes render-A / sign-B forgeries. Carries the recomputed and claimed
    /// hashes for audit.
    ContentHashMismatch {
        /// Hash recomputed by the signer over the handle's canonical content.
        recomputed: alloc::string::String,
        /// `content_hash` the caller embedded in the receipt body.
        claimed: alloc::string::String,
    },
    /// The canonical-JSON signing pipeline raised an error (bubbled up
    /// from `chio-core-types::crypto::sign_wrapped`).
    SigningFailed(alloc::string::String),
}

fn signing_error(error: chio_core_types::Error) -> ReceiptSigningError {
    match error {
        chio_core_types::Error::SignerKeyMismatch => ReceiptSigningError::SignerKeyMismatch,
        other => ReceiptSigningError::SigningFailed(other.to_string()),
    }
}

/// Sign evaluated content without a presentation subject. Use
/// [`ReceiptAdmission::sign`] for an admitted, subject-bearing receipt.
///
/// `canonical_content` is the exact byte preimage the receipt's `content_hash`
/// was derived from (for a value output the RFC 8785 canonical JSON; for a
/// stream receipt the concatenated per-chunk digest preimage; for an empty
/// output the literal `null` canonicalization). The signer recomputes
/// `sha256_hex(canonical_content)` *inside the trust boundary* and refuses to
/// sign when it disagrees with `body.content_hash` ([`ReceiptSigningError::ContentHashMismatch`],
/// fail-closed). On the production path a caller cannot render content `A` to
/// a human while submitting a body claiming the hash of content `B`.
///
/// The recompute runs **before** the signer-key check and before any signing
/// work, so a hash mismatch can never reach the signer.
///
/// For the move-only, one-time API that binds a signature to a single evaluated
/// artifact (and cannot be replayed), see [`sign_receipt_with_handle`]; it
/// delegates here after consuming its handle. For the thin transport adapters
/// that relay an already-minted body across an FFI/WASM boundary and therefore
/// do **not** hold the content preimage, see
/// [`sign_receipt_relaying_trusted_body`].
///
/// `body.signer` must equal the signer's key id; otherwise
/// signing is refused with [`ReceiptSigningError::SignerKeyMismatch`] before
/// any signing work.
///
/// # Errors
///
/// - [`ReceiptSigningError::ContentHashMismatch`] when the body's claimed
///   `content_hash` does not match `sha256_hex(canonical_content)`.
/// - [`ReceiptSigningError::AdmissionMismatch`] when a subject is supplied.
/// - [`ReceiptSigningError::SignerKeyMismatch`] when `body.signer` does not
///   name the signer's key id.
/// - [`ReceiptSigningError::SigningFailed`] when the signer identity cannot be
///   read or canonical signing fails.
pub fn sign_receipt(
    body: ChioReceiptBody,
    signer: &ReceiptSigner<'_>,
    canonical_content: &[u8],
) -> Result<ChioReceipt, ReceiptSigningError> {
    let body = check_content(body, canonical_content)?;
    sign_receipt_relaying_trusted_body(body, signer)
}

fn check_content(
    body: ChioReceiptBody,
    canonical_content: &[u8],
) -> Result<ChioReceiptBody, ReceiptSigningError> {
    // Recompute-and-refuse FIRST, inside the trust boundary, before any
    // kernel-key or signing work, so a hash mismatch can never reach the
    // signer. The recomputed hash is the signer's own (sha256 over the bytes
    // the producer evaluated), never the caller's asserted `content_hash`.
    let recomputed = chio_core_types::crypto::sha256_hex(canonical_content);
    if recomputed != body.content_hash {
        // Capture the claimed hash for the error payload BEFORE forgetting the
        // body. Under `--cfg kani` we `mem::forget(body)` to avoid symbolically
        // executing the body's Drop, but that moves the whole `body`; reading
        // `body.content_hash` afterwards would be a use-after-move that fails to
        // type-check on the formal-verification build. Clone the claimed hash
        // into a local first so the error is built from owned data on both the
        // normal and kani cfg paths.
        let claimed = body.content_hash.clone();
        #[cfg(kani)]
        core::mem::forget(body);

        return Err(ReceiptSigningError::ContentHashMismatch {
            recomputed,
            claimed,
        });
    }

    Ok(body)
}

/// Relay a subjectless receipt body without a content preimage. A relay
/// carrying a subject must use [`ReceiptAdmission::sign_relayed`] with the
/// original operation binding and an independently supplied receipt id.
///
/// This trusts the caller-supplied `body.content_hash`. It exists **only** for
/// the thin transport adapters (mobile FFI / browser WASM / C++ FFI) that
/// receive an already-assembled, serialized [`ChioReceiptBody`] over their
/// boundary and therefore do **not** hold the content preimage needed to
/// re-derive the hash. Those adapters relay a body minted by an upstream
/// trusted producer (the kernel), where the WYSIWYS recompute already ran
/// through [`sign_receipt`] / [`sign_receipt_with_handle`].
///
/// Every path that *does* hold the evaluated content -- i.e. the production
/// kernel signing path (`chio_kernel::kernel::responses::build_and_sign_receipt`
/// and the mpsc signing task) -- MUST instead call [`sign_receipt`] (or
/// [`sign_receipt_with_handle`]) so `content_hash` is recomputed over the
/// canonical content inside the trust boundary and signing is refused on
/// mismatch (fail-closed). This entrypoint is the explicit, auditable seam
/// where caller `content_hash` is trusted, rather than that trust being the
/// silent default of `sign_receipt`.
///
/// `body.signer` must equal the signer's key id; otherwise
/// signing is refused with [`ReceiptSigningError::SignerKeyMismatch`] before
/// any signing work.
///
/// # Errors
///
/// - [`ReceiptSigningError::AdmissionMismatch`] when a subject is supplied.
/// - [`ReceiptSigningError::SignerKeyMismatch`] when `body.signer` does not
///   name the signer's key id.
/// - [`ReceiptSigningError::SigningFailed`] when the signer identity cannot be
///   read or canonical signing fails.
pub fn sign_receipt_relaying_trusted_body(
    body: ChioReceiptBody,
    signer: &ReceiptSigner<'_>,
) -> Result<ChioReceipt, ReceiptSigningError> {
    if body.subject.is_some() {
        return Err(ReceiptSigningError::AdmissionMismatch);
    }
    sign_checked_body(body, signer)
}

// Only this module and its admission submodule can reach the signer. Callers
// have refused subjects or checked one against the original verified grant.
fn sign_checked_body(
    body: ChioReceiptBody,
    signer: &ReceiptSigner<'_>,
) -> Result<ChioReceipt, ReceiptSigningError> {
    let signer_key = match signer.as_signer().public_key() {
        Ok(key) => key,
        Err(error) => {
            // The proof models the refusal, not the rendering of its error.
            #[cfg(kani)]
            {
                core::mem::forget(body);
                core::mem::forget(error);
                return Err(ReceiptSigningError::SigningFailed(
                    alloc::string::String::new(),
                ));
            }
            #[cfg(not(kani))]
            return Err(ReceiptSigningError::SigningFailed(error.to_string()));
        }
    };
    // One 32-byte key id comparison, before any signing work.
    let key_mismatch = body.signer != signer_key.id();
    // The proof models authorization and signing, not heap reclamation. Keep
    // the actual comparison but omit recursive key drop on either branch.
    #[cfg(kani)]
    core::mem::forget(signer_key);
    if key_mismatch {
        #[cfg(kani)]
        core::mem::forget(body);

        return Err(ReceiptSigningError::SignerKeyMismatch);
    }

    #[cfg(kani)]
    {
        // Kani cannot practically symbolically execute the serde/RFC 8785
        // canonicalization stack. This model still exercises the successful
        // public branch: matching signer key, signing, the post-sign identity
        // check production makes in `ChioReceipt::sign`, and field
        // preservation into the returned receipt. Use the fixture ID here.
        // Production rederives it during canonicalization. Move every
        // body field so this model neither resets metadata nor retains
        // discarded fields whose destructors inflate the proof state.
        let model_wrapper = chio_core_types::crypto::SigningWrapper::from_digests([0; 64], [0; 64]);
        let outcome = signer
            .as_signer()
            .sign(chio_core_types::crypto::SigningMessage::of_wrapper(
                &model_wrapper,
            ))
            .map_err(|error| ReceiptSigningError::SigningFailed(error.to_string()))?;
        if outcome.public_key.id() != body.signer {
            core::mem::forget(outcome);
            core::mem::forget(body);
            return Err(ReceiptSigningError::SignerKeyMismatch);
        }
        let signature = outcome.signature;
        core::mem::forget(outcome.public_key);
        return Ok(ChioReceipt {
            id: body.id,
            timestamp: body.timestamp,
            capability_id: body.capability_id,
            tool_server: body.tool_server,
            tool_name: body.tool_name,
            action: body.action,
            decision: body.decision,
            receipt_kind: body.receipt_kind,
            boundary_class: body.boundary_class,
            observation_outcome: body.observation_outcome,
            tool_origin: body.tool_origin,
            redaction_mode: body.redaction_mode,
            actor_chain: body.actor_chain,
            content_hash: body.content_hash,
            policy_hash: body.policy_hash,
            evidence: body.evidence,
            metadata: body.metadata,
            trust_level: body.trust_level,
            tenant_id: body.tenant_id,
            signer: body.signer,
            subject: body.subject,
            signature,
        });
    }

    #[cfg(not(kani))]
    ChioReceipt::sign(body, signer.as_signer()).map_err(signing_error)
}

/// Sign a subjectless receipt for a specific artifact via a one-time
/// [`ReceiptSigningHandle`]. For a subject-bearing receipt use
/// [`ReceiptAdmission::sign_with_handle`].
///
/// Like [`sign_receipt`], this recomputes `content_hash` over canonical content
/// inside the trust boundary and refuses to sign on mismatch (fail-closed). It
/// adds the one-time, move-only guarantee: the handle is consumed by value, so
/// a single handle backs at most one signature and cannot be replayed. The
/// handle recomputed `content_hash` over the artifact's canonical content when
/// it was constructed; here we forward that handle's canonical bytes to
/// [`sign_receipt`], which refuses to sign unless the body's claimed
/// `content_hash` equals the recomputed hash.
///
/// The signer key check from [`sign_receipt`] still applies.
///
/// # Content source
///
/// Producers build the handle from canonical content they supply
/// (see [`ReceiptSigningHandle::from_content_preimage`] / [`ReceiptSigningHandle::from_content`]).
/// On the kernel path that preimage is the exact bytes
/// `receipt_content_for_output` hashed to produce `content_hash`, so the gate
/// is non-tautological there.
///
/// # Errors
///
/// - [`ReceiptSigningError::ContentHashMismatch`] when the body's claimed
///   `content_hash` does not match the handle's recomputed hash.
/// - [`ReceiptSigningError::AdmissionMismatch`] when a subject is supplied.
/// - [`ReceiptSigningError::SignerKeyMismatch`] when `body.signer` does not
///   name the signer's key id.
/// - [`ReceiptSigningError::SigningFailed`] when the signer identity cannot be
///   read or canonical signing fails.
pub fn sign_receipt_with_handle(
    body: ChioReceiptBody,
    signer: &ReceiptSigner<'_>,
    handle: ReceiptSigningHandle,
) -> Result<ChioReceipt, ReceiptSigningError> {
    // Consume the handle by value (enforcing one-time use per signature) and
    // forward its immutable canonical bytes to the production recompute gate.
    // `sign_receipt` recomputes `sha256_hex(canonical_content)` and refuses on
    // mismatch with `body.content_hash`, which is exactly the handle's
    // recompute-and-refuse contract.
    let (_recomputed_hash, canonical_content) = handle.into_parts();
    sign_receipt(body, signer, &canonical_content)
}

/// Sign a receipt whose subject the host took from `verified`, the fully
/// verified capability of the same evaluation.
///
/// Subject possession is enforced before evaluation (DPoP binds the request
/// key to the capability subject). This entry point checks only that the body
/// names that capability and its subject, then applies the content and signer
/// checks of [`sign_receipt_with_handle`].
///
/// # Errors
///
/// - [`ReceiptSigningError::AdmissionMismatch`] when `verified` lacks full
///   verification, or the body names another capability or subject.
/// - The errors of [`sign_receipt_with_handle`] otherwise.
pub fn sign_receipt_for_verified_capability(
    body: ChioReceiptBody,
    signer: &ReceiptSigner<'_>,
    handle: ReceiptSigningHandle,
    verified: &crate::capability_verify::VerifiedCapability,
) -> Result<ChioReceipt, ReceiptSigningError> {
    let (_recomputed_hash, canonical_content) = handle.into_parts();
    let body = check_content(body, &canonical_content)?;
    if !verified.has_full_verification()
        || body.subject != Some(verified.subject())
        || body.capability_id != verified.id()
    {
        return Err(ReceiptSigningError::AdmissionMismatch);
    }
    sign_checked_body(body, signer)
}
