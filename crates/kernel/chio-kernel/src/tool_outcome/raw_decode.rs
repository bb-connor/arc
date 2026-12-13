//! Rebuild a checked return without trusting the signing keys in stored data.

use super::*;
use crate::caller_delivery::{CallerDeliveryHistory, VerifiedCallerDelivery};

pub(super) enum DeliverySource<'a> {
    Detached,
    History(&'a CallerDeliveryHistory<'a>),
    Checked(&'a CanonicalInvocationBlobV1),
}

fn unverified() -> ToolOutcomeError {
    ToolOutcomeError::Binding("raw.caller_delivery_evidence")
}

impl DeliverySource<'_> {
    pub(super) fn check(
        self,
        value: &mut PersistedRawInvocationOutcomeV1,
    ) -> Result<Option<VerifiedCallerDelivery>, ToolOutcomeError> {
        let evidence = value.caller_delivery_evidence.take();
        if value.provider_attempt.is_caller_report() != evidence.is_some() {
            return Err(unverified());
        }
        match self {
            Self::Detached if evidence.is_none() => Ok(None),
            Self::Detached => Err(unverified()),
            Self::Checked(blob) => {
                // Only a checked, immutable blob can take this route. The
                // serialized fields must still reproduce the exact input.
                if blob.delivery.as_ref().map(VerifiedCallerDelivery::evidence)
                    != evidence.as_deref()
                {
                    return Err(unverified());
                }
                Ok(blob.delivery.clone())
            }
            Self::History(history) => {
                let signed = evidence.ok_or_else(unverified)?;
                if history.operation.provider_attempt() != Some(&value.provider_attempt) {
                    return Err(unverified());
                }
                VerifiedCallerDelivery::verify_retained(
                    signed,
                    history,
                    value.security_invocation_context.as_ref(),
                    value.security_release_required,
                )
                .map(Some)
                .map_err(|_| unverified())
            }
        }
    }
}

impl CanonicalInvocationBlobV1 {
    /// Reopen an immutable blob created from a fully checked return.
    ///
    /// # Errors
    /// Reject any change to the signed evidence, canonical bytes or reference.
    pub fn decode(&self) -> Result<RawInvocationOutcomeV1, ToolOutcomeError> {
        let raw =
            RawInvocationOutcomeV1::decode_return(self.bytes(), DeliverySource::Checked(self))?;
        if self.blob_ref()
            != &ContentAddressedBlobRefV1::new(digest_bytes("blob_digest", self.bytes())?)
        {
            return Err(ToolOutcomeError::Binding("raw_invocation_blob"));
        }
        Ok(raw)
    }
}

impl RawInvocationOutcomeV1 {
    /// Return the independently checked original only if the caller copy
    /// reproduces its complete canonical representation. A public key ID
    /// or equality of the signed report alone does not cover the full row.
    ///
    /// # Errors
    /// Reject a different operation, non-caller, missing evidence or any
    /// change to the signed pair, retained request or invocation fields.
    pub fn corroborate_caller_copy(
        self,
        requested: &AdmissionOperationId,
        row: &PersistedRawInvocationOutcomeV1,
    ) -> Result<Self, ToolOutcomeError> {
        if &self.operation_id != requested
            || &row.operation_id != requested
            || !self.provider_attempt.is_caller_report()
            || !row.provider_attempt.is_caller_report()
            || self.caller_delivery_evidence.is_none()
            || row.caller_delivery_evidence.is_none()
        {
            return Err(unverified());
        }
        let original = self.canonical_blob()?;
        let incoming = bounded(
            "raw_invocation_outcome",
            row,
            MAX_RAW_INVOCATION_OUTCOME_BYTES,
        )?;
        if original.bytes() != incoming.as_slice() {
            return Err(unverified());
        }
        Ok(self)
    }

    /// A detached transport record cannot authenticate a caller report.
    ///
    /// # Errors
    /// Reject caller reports and malformed or inconsistent records.
    pub fn from_persisted(
        value: PersistedRawInvocationOutcomeV1,
    ) -> Result<Self, ToolOutcomeError> {
        let raw = Self::from_persisted_fields(value, DeliverySource::Detached)?;
        raw.canonical_blob()?;
        Ok(raw)
    }

    /// Authenticate a caller return against the independently held admission.
    ///
    /// # Errors
    /// Refuse missing evidence or any discrepancy with the original capture.
    pub fn from_persisted_with_history(
        value: PersistedRawInvocationOutcomeV1,
        history: &CallerDeliveryHistory<'_>,
    ) -> Result<Self, ToolOutcomeError> {
        let raw = Self::from_persisted_fields(value, DeliverySource::History(history))?;
        raw.canonical_blob()?;
        raw.check_original_request(history)?;
        Ok(raw)
    }

    fn check_original_request(
        &self,
        history: &CallerDeliveryHistory<'_>,
    ) -> Result<(), ToolOutcomeError> {
        history
            .original
            .validate_request_material(&self.recovery_request()?)
            .map_err(|_| unverified())
    }

    /// Decode non-caller bytes. A caller report requires original history.
    ///
    /// # Errors
    /// Reject caller reports and any noncanonical or inconsistent input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ToolOutcomeError> {
        Self::decode_return(bytes, DeliverySource::Detached)
    }

    /// Authenticate the exact signed bytes of a retained caller result.
    /// Historical verification grants no permission to release the result.
    ///
    /// # Errors
    /// Refuse missing history, changed evidence, and noncanonical input.
    pub fn from_canonical_bytes_with_history(
        bytes: &[u8],
        history: &CallerDeliveryHistory<'_>,
    ) -> Result<Self, ToolOutcomeError> {
        let raw = Self::decode_return(bytes, DeliverySource::History(history))?;
        raw.check_original_request(history)?;
        Ok(raw)
    }

    /// Select a value for further retention checks. An unverified caller
    /// envelope can only force retention. It cannot produce a checked return.
    /// A candidate still needs all owners and sealed evidence independently
    /// verified in the maintenance transaction before clearing any bytes.
    ///
    /// # Errors
    /// Reject invalid framing, missing caller evidence or a noncanonical payload.
    pub fn decode_compaction_candidate(bytes: &[u8]) -> Result<Option<Self>, ToolOutcomeError> {
        let value = Self::decode_wire(bytes)?;
        if value.provider_attempt.is_caller_report() {
            if value.schema != RAW_INVOCATION_OUTCOME_SCHEMA {
                return Err(ToolOutcomeError::Invalid("raw.schema"));
            }
            if value.caller_delivery_evidence.is_none() {
                return Err(unverified());
            }
            if canonical(&value)? != bytes {
                return Err(ToolOutcomeError::Invalid("raw.noncanonical_bytes"));
            }
            return Ok(None);
        }
        let raw = Self::check_wire(bytes, value, DeliverySource::Detached)?;
        Ok(raw.supports_compacted_value_replay().then_some(raw))
    }

    fn decode_return(bytes: &[u8], source: DeliverySource<'_>) -> Result<Self, ToolOutcomeError> {
        Self::check_wire(bytes, Self::decode_wire(bytes)?, source)
    }

    fn decode_wire(bytes: &[u8]) -> Result<PersistedRawInvocationOutcomeV1, ToolOutcomeError> {
        if bytes.len() > MAX_RAW_INVOCATION_OUTCOME_BYTES {
            return Err(ToolOutcomeError::TooLarge {
                field: "raw_invocation_outcome",
                actual: bytes.len(),
                maximum: MAX_RAW_INVOCATION_OUTCOME_BYTES,
            });
        }
        chio_core::canonical::UntrustedJsonText::from_wire(bytes, MAX_RAW_INVOCATION_OUTCOME_BYTES)
            .and_then(|input| input.decode_signed())
            .map_err(ToolOutcomeError::from)
    }

    fn check_wire(
        bytes: &[u8],
        persisted: PersistedRawInvocationOutcomeV1,
        source: DeliverySource<'_>,
    ) -> Result<Self, ToolOutcomeError> {
        let raw = Self::from_persisted_fields(persisted, source)?;
        if raw.canonical_blob()?.bytes() != bytes {
            return Err(ToolOutcomeError::Invalid("raw.noncanonical_bytes"));
        }
        Ok(raw)
    }
}
