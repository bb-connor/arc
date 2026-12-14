//! Transport readiness belongs before final authorization and effect commitment.

use super::*;

pub(super) struct PreparedToolDelivery {
    pub waited: bool,
    pub connection: Option<Arc<dyn ToolServerConnection>>,
    /// Only readiness may supply this field. The trusted transport must verify
    /// the exact persisted receipt under its independently pinned launch key.
    launch: Option<chio_core::receipt::body::ChioReceipt>,
}

impl PreparedToolDelivery {
    /// Keep the prepared child owned through post-readiness denials and dispatch.
    /// Cancellation drops the same owner without a separate cleanup registry.
    pub fn retain(
        result: Result<Self, KernelError>,
        metadata: &mut Option<serde_json::Value>,
    ) -> (Result<bool, KernelError>, Option<Self>) {
        let mut owner = None;
        let readiness = result.and_then(|prepared| {
            prepared.bind_launch_receipt(metadata)?;
            let waited = prepared.waited;
            owner = Some(prepared);
            Ok(waited)
        });
        (readiness, owner)
    }

    fn bind_launch_receipt(
        &self,
        metadata: &mut Option<serde_json::Value>,
    ) -> Result<(), KernelError> {
        let Some(receipt) = &self.launch else {
            return Ok(());
        };
        if receipt.decision != Some(chio_core::receipt::decision::Decision::Allow)
            || receipt.action.parameters.get("state")
                != Some(&serde_json::Value::from("fully_enforced"))
        {
            return Err(KernelError::ToolServerError(
                "prepared tool launch is not fully enforced".into(),
            ));
        }
        // The transport owns signature and cage verification. These local
        // consistency checks cannot confer trust on an unverified receipt.
        let body = receipt.body();
        if body.validate_signable_semantics().is_err()
            || !matches!(receipt.action.verify_hash(), Ok(true))
            || !chio_core::receipt::body::chio_receipt_id(&body).is_ok_and(|id| id == receipt.id)
        {
            return Err(KernelError::ToolServerError(
                "prepared tool launch receipt is inconsistent".into(),
            ));
        }
        let body_ref = chio_core::receipt::receipt_body_ref(receipt)
            .map_err(|error| KernelError::Internal(error.to_string()))?;
        Self::bind_launch_reference(metadata, &receipt.id, body_ref)
    }

    fn bind_launch_reference(
        metadata: &mut Option<serde_json::Value>,
        receipt_id: &str,
        body_ref: chio_core::Hash,
    ) -> Result<(), KernelError> {
        let reference = serde_json::json!({
            "receipt_id": receipt_id,
            "receipt_sha256": body_ref.to_hex(),
        });
        let metadata = metadata.get_or_insert_with(|| serde_json::json!({}));
        let object = metadata
            .as_object_mut()
            .ok_or_else(|| KernelError::Internal("delivery metadata must be an object".into()))?;
        if object
            .get("native_launch")
            .is_some_and(|existing| existing != &reference)
        {
            return Err(KernelError::ToolServerError(
                "prepared tool launch differs from host attribution".into(),
            ));
        }
        object.insert("native_launch".into(), reference);
        Ok(())
    }
}

impl ChioKernel {
    /// Wait while the caller's pre-dispatch drop guard still owns cleanup.
    /// Preparation may yield, but cannot invoke the tool. Its success requires
    /// full authorization revalidation with a freshly sampled clock before
    /// any payment authorization, pool claim or durable dispatch commitment.
    pub(super) async fn wait_for_tool_dispatch_readiness(
        &self,
        request: &ToolCallRequest,
        server: Option<&Arc<dyn ToolServerConnection>>,
        context: Option<&ToolDispatchContext>,
    ) -> Result<PreparedToolDelivery, KernelError> {
        let runtime_waited = self
            .wait_for_runtime_admission_dispatch_readiness(request)
            .await?;
        let Some(context) = context else {
            return Ok(PreparedToolDelivery {
                waited: runtime_waited,
                connection: None,
                launch: None,
            });
        };
        let server = server.ok_or_else(|| {
            KernelError::Internal("delivery preparation has no resolved tool server".to_owned())
        })?;
        let connection = server
            .prepare_invocation_connection(context)
            .await
            .map_err(|error| {
                KernelError::ToolServerError(format!(
                    "tool server could not prepare delivery: {error}"
                ))
            })?;
        if let Some(prepared) = &connection {
            if prepared.server_id() != server.server_id()
                || prepared.tool_names() != server.tool_names()
                || prepared.measures_realized_cost() != server.measures_realized_cost()
                || prepared.tool_is_read_only(&request.tool_name)
                    != server.tool_is_read_only(&request.tool_name)
            {
                return Err(KernelError::ToolServerError(
                    "prepared connection changed the admitted tool identity".into(),
                ));
            }
        }
        // Even an immediately ready preparation is an external callback. Do
        // not infer that authorization remained unchanged because it did not
        // visibly yield to this executor.
        let launch = match &connection {
            Some(prepared) => prepared.prepared_native_launch_receipt(),
            None => server.prepared_native_launch_receipt(),
        };
        if launch
            .as_ref()
            .is_some_and(|receipt| receipt.tool_server != request.server_id)
        {
            return Err(KernelError::ToolServerError(
                "prepared tool launch belongs to a different server".into(),
            ));
        }
        Ok(PreparedToolDelivery {
            waited: true,
            connection,
            launch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_reference_preserves_exact_host_attribution() -> Result<(), KernelError> {
        let id = "12".repeat(32);
        let body_ref = chio_core::Hash::from_bytes([0xab; 32]);
        let mut metadata = Some(serde_json::json!({"other": true}));
        PreparedToolDelivery::bind_launch_reference(&mut metadata, &id, body_ref)?;
        let expected = Some(serde_json::json!({
            "other": true,
            "native_launch": {
                "receipt_id": id,
                "receipt_sha256": "ab".repeat(32),
            },
        }));
        assert_eq!(metadata, expected);
        PreparedToolDelivery::bind_launch_reference(&mut metadata, &id, body_ref)?;
        assert_eq!(metadata, expected);

        for (other_id, other_ref) in [
            ("34".repeat(32), body_ref),
            (id, chio_core::Hash::from_bytes([0xcd; 32])),
        ] {
            assert!(matches!(
                PreparedToolDelivery::bind_launch_reference(&mut metadata, &other_id, other_ref),
                Err(KernelError::ToolServerError(_))
            ));
            assert_eq!(metadata, expected);
        }
        Ok(())
    }
}
