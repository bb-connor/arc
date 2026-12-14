// OAuth authorization context report, profile metadata, and review pack queries.

use super::*;

impl SqliteReceiptStore {
    pub fn query_authorization_context_report(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<AuthorizationContextReport, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "authorization context report",
        )?;
        let (summary, receipts) = self.authorization_rows(query, |row, _, _| row)?;
        Ok(AuthorizationContextReport {
            schema: CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA.to_string(),
            profile: ChioOAuthAuthorizationProfile::default(),
            summary,
            receipts,
        })
    }

    // The context report and the review pack both come from a single SELECT.
    // Keep signed bytes coupled to their exact projection without a second read.
    fn authorization_rows<T>(
        &self,
        query: &OperatorReportQuery,
        project: impl Fn(AuthorizationContextRow, GovernedTransactionProjection, ChioReceipt) -> T,
    ) -> Result<(AuthorizationContextSummary, Vec<T>), ReceiptStoreError> {
        let capability_id = query.capability_id.as_deref();
        let tool_server = query.tool_server.as_deref();
        let tool_name = query.tool_name.as_deref();
        let since = query
            .since
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let until = query
            .until
            .map(crate::integer::checked::<_, i64>)
            .transpose()?;
        let agent_subject = query.agent_subject.as_deref();
        let row_limit = query.authorization_limit_or_default();

        let rows_sql = format!(
            r#"
            SELECT
                r.seq,
                r.raw_json,
                r.subject_key,
                r.issuer_key,
                cl.subject_key,
                cl.issuer_key,
                r.grant_index,
                cl.grants_json,
                rls.statement_id,
                rls.session_anchor_id,
                {REPORT_COLUMNS}
            FROM chio_tool_receipts r
            LEFT JOIN capability_lineage cl ON r.capability_id = cl.capability_id
            LEFT JOIN receipt_lineage_statements rls ON r.receipt_id = rls.receipt_id
            WHERE r.kernel_key_id IN (SELECT value FROM json_each(?7))
              AND (json_type(r.raw_json, '$.metadata.governed_transaction') IS NOT NULL
                OR json_type(r.raw_json, '$.metadata.governed_transaction_diagnostics') IS NOT NULL)
              AND (?1 IS NULL OR r.capability_id = ?1)
              AND (?2 IS NULL OR r.tool_server = ?2)
              AND (?3 IS NULL OR r.tool_name = ?3)
              AND (?4 IS NULL OR r.timestamp >= ?4)
              AND (?5 IS NULL OR r.timestamp <= ?5)
              AND (?6 IS NULL OR COALESCE(r.subject_key, cl.subject_key) = ?6)
            ORDER BY r.timestamp DESC, r.seq DESC
        "#
        );

        let trusted = self.trusted_kernel_keys()?;
        let connection = self.connection()?;
        let mut stmt = connection.prepare(&rows_sql)?;
        let mut rows = stmt.query(params![
            capability_id,
            tool_server,
            tool_name,
            since,
            until,
            agent_subject,
            trusted.id_json_array(),
        ])?;

        let mut counts = GovernedCounts::default();
        let mut metered_billing_receipts = 0_u64;
        let mut runtime_assurance_receipts = 0_u64;
        let mut sender_bound_receipts = 0_u64;
        let mut dpop_bound_receipts = 0_u64;
        let mut runtime_assurance_bound_receipts = 0_u64;
        let mut delegated_sender_bound_receipts = 0_u64;
        let mut call_chain_receipts = 0_u64;
        let mut asserted_call_chain_receipts = 0_u64;
        let mut observed_call_chain_receipts = 0_u64;
        let mut verified_call_chain_receipts = 0_u64;
        let mut session_anchor_receipts = 0_u64;
        let mut request_lineage_receipts = 0_u64;
        let mut receipt_lineage_statement_receipts = 0_u64;
        let mut receipts = Vec::new();
        while let Some(row) = rows.next()? {
            let (receipt, governed) = report_receipt(row, &trusted)?;
            let mut projection = governed.ok_or_else(|| {
                ReceiptStoreError::Canonical(format!(
                    "receipt {} is missing governed transaction metadata",
                    receipt.id
                ))
            })?;
            let receipt_subject_key = row.get::<_, Option<String>>(2)?;
            let receipt_issuer_key = row.get::<_, Option<String>>(3)?;
            let lineage_subject_key = row.get::<_, Option<String>>(4)?;
            let lineage_issuer_key = row.get::<_, Option<String>>(5)?;
            let persisted_grant_index = row.get::<_, Option<i64>>(6)?;
            let grants_json = row.get::<_, Option<String>>(7)?;
            apply_persisted_lineage_references(
                &mut projection,
                &PersistedLineageReferences {
                    statement_id: row.get(8)?,
                    session_anchor_id: row.get(9)?,
                },
            );
            let attribution = extract_receipt_attribution(&receipt);
            let transaction_context =
                authorization_transaction_context_from_projection(&projection);
            let sender_constraint = derive_authorization_sender_constraint(
                &receipt.id,
                AuthorizationSenderConstraintArgs {
                    tool_server: &receipt.tool_server,
                    tool_name: &receipt.tool_name,
                    receipt_subject_key: receipt_subject_key.as_deref(),
                    receipt_issuer_key: receipt_issuer_key.as_deref(),
                    lineage_subject_key: lineage_subject_key.as_deref(),
                    lineage_issuer_key: lineage_issuer_key.as_deref(),
                    grant_index: match attribution.grant_index {
                        Some(index) => Some(index),
                        None => persisted_grant_index
                            .map(crate::integer::checked::<_, u32>)
                            .transpose()?,
                    },
                    grants_json: grants_json.as_deref(),
                },
                &transaction_context,
            )?;

            let authorization_row = AuthorizationContextRow {
                receipt_id: receipt.id.clone(),
                timestamp: receipt.timestamp,
                capability_id: receipt.capability_id.clone(),
                subject_key: Some(sender_constraint.subject_key.clone()),
                tool_server: receipt.tool_server.clone(),
                tool_name: receipt.tool_name.clone(),
                decision: receipt.decision.clone(),
                authorization_details: authorization_details_from_governed_metadata(
                    &projection.strong,
                ),
                transaction_context,
                governed_transaction_diagnostics: projection.diagnostics.clone(),
                sender_constraint,
            };
            validate_chio_oauth_authorization_row(&authorization_row)?;
            counts.observe(&projection.strong);
            metered_billing_receipts += u64::from(projection.strong.metered_billing.is_some());
            runtime_assurance_receipts += u64::from(projection.strong.runtime_assurance.is_some());
            if let Some(evidence_class) = call_chain_evidence_class(&projection) {
                call_chain_receipts += 1;
                match evidence_class {
                    GovernedProvenanceEvidenceClass::Asserted => {
                        asserted_call_chain_receipts += 1;
                    }
                    GovernedProvenanceEvidenceClass::Observed => {
                        observed_call_chain_receipts += 1;
                    }
                    GovernedProvenanceEvidenceClass::Verified => {
                        verified_call_chain_receipts += 1;
                    }
                }
            }
            if let Some(lineage_references) = lineage_references_from_projection(&projection) {
                if lineage_references.session_anchor_id.is_some() {
                    session_anchor_receipts += 1;
                }
                if lineage_references.request_lineage_id.is_some() {
                    request_lineage_receipts += 1;
                }
                if lineage_references.receipt_lineage_statement_id.is_some() {
                    receipt_lineage_statement_receipts += 1;
                }
            }
            sender_bound_receipts += 1;
            if authorization_row.sender_constraint.proof_required {
                dpop_bound_receipts += 1;
            }
            if authorization_row.sender_constraint.runtime_assurance_bound {
                runtime_assurance_bound_receipts += 1;
            }
            if authorization_row
                .sender_constraint
                .delegated_call_chain_bound
            {
                delegated_sender_bound_receipts += 1;
            }
            if receipts.len() < row_limit {
                receipts.push(project(authorization_row, projection, receipt));
            }
        }

        Ok((
            AuthorizationContextSummary {
                matching_receipts: counts.governed_receipts,
                returned_receipts: crate::integer::count(receipts.len()),
                approval_receipts: counts.approval_receipts,
                approved_receipts: counts.approved_receipts,
                commerce_receipts: counts.commerce_receipts,
                metered_billing_receipts,
                runtime_assurance_receipts,
                call_chain_receipts,
                asserted_call_chain_receipts,
                observed_call_chain_receipts,
                verified_call_chain_receipts,
                max_amount_receipts: counts.max_amount_receipts,
                sender_bound_receipts,
                dpop_bound_receipts,
                runtime_assurance_bound_receipts,
                delegated_sender_bound_receipts,
                session_anchor_receipts,
                request_lineage_receipts,
                receipt_lineage_statement_receipts,
                truncated: counts.governed_receipts > crate::integer::count(receipts.len()),
            },
            receipts,
        ))
    }

    pub fn authorization_profile_metadata_report(
        &self,
    ) -> Result<ChioOAuthAuthorizationMetadataReport, ReceiptStoreError> {
        Ok(ChioOAuthAuthorizationMetadataReport {
            schema: CHIO_OAUTH_AUTHORIZATION_METADATA_SCHEMA.to_string(),
            generated_at: unix_now(&self.clock)?,
            profile: ChioOAuthAuthorizationProfile::default(),
            report_schema: CHIO_OAUTH_AUTHORIZATION_CONTEXT_REPORT_SCHEMA.to_string(),
            discovery: ChioOAuthAuthorizationDiscoveryMetadata {
                protected_resource_metadata_paths: vec![
                    "/.well-known/oauth-protected-resource".to_string(),
                    "/.well-known/oauth-protected-resource/mcp".to_string(),
                ],
                authorization_server_metadata_path_template:
                    "/.well-known/oauth-authorization-server/{issuer-path}".to_string(),
                discovery_informational_only: true,
            },
            support_boundary: ChioOAuthAuthorizationSupportBoundary {
                governed_receipts_authoritative: true,
                hosted_request_time_authorization_supported: true,
                resource_indicator_binding_supported: true,
                sender_constrained_projection: true,
                runtime_assurance_projection: true,
                delegated_call_chain_projection: true,
                generic_token_issuance_supported: false,
                oidc_identity_assertions_supported: false,
                mtls_transport_binding_in_profile: false,
                approval_tokens_runtime_authorization_supported: false,
                capabilities_runtime_authorization_supported: false,
                reviewer_evidence_runtime_authorization_supported: false,
            },
            example_mapping: ChioOAuthAuthorizationExampleMapping {
                authorization_detail_types: vec![
                    "type".to_string(),
                    "locations".to_string(),
                    "actions".to_string(),
                    "purpose".to_string(),
                    "maxAmount".to_string(),
                    "commerce".to_string(),
                    "meteredBilling".to_string(),
                ],
                transaction_context_fields: ChioOAuthAuthorizationProfile::default()
                    .transaction_context_fields,
                sender_constraint_fields: vec![
                    "subjectKey".to_string(),
                    "subjectKeySource".to_string(),
                    "issuerKey".to_string(),
                    "issuerKeySource".to_string(),
                    "matchedGrantIndex".to_string(),
                    "proofRequired".to_string(),
                    "proofSchema".to_string(),
                    "runtimeAssuranceBound".to_string(),
                    "delegatedCallChainBound".to_string(),
                ],
            },
        })
    }

    pub fn query_authorization_review_pack(
        &self,
        query: &OperatorReportQuery,
    ) -> Result<ChioOAuthAuthorizationReviewPack, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "authorization review pack",
        )?;
        let (summary, records) =
            self.authorization_rows(query, |row, projection, signed_receipt| {
                ChioOAuthAuthorizationReviewPackRecord {
                    receipt_id: row.receipt_id.clone(),
                    capability_id: row.capability_id.clone(),
                    authorization_context: row,
                    governed_transaction: projection.strong,
                    governed_transaction_diagnostics: projection.diagnostics,
                    signed_receipt,
                }
            })?;
        let metadata = self.authorization_profile_metadata_report()?;

        Ok(ChioOAuthAuthorizationReviewPack {
            schema: CHIO_OAUTH_AUTHORIZATION_REVIEW_PACK_SCHEMA.to_string(),
            generated_at: unix_now(&self.clock)?,
            filters: query.clone(),
            metadata,
            summary: ChioOAuthAuthorizationReviewPackSummary {
                matching_receipts: summary.matching_receipts,
                returned_receipts: crate::integer::count(records.len()),
                dpop_required_receipts: summary.dpop_bound_receipts,
                runtime_assurance_receipts: summary.runtime_assurance_bound_receipts,
                delegated_call_chain_receipts: summary.call_chain_receipts,
                asserted_call_chain_receipts: summary.asserted_call_chain_receipts,
                observed_call_chain_receipts: summary.observed_call_chain_receipts,
                verified_call_chain_receipts: summary.verified_call_chain_receipts,
                session_anchor_receipts: summary.session_anchor_receipts,
                request_lineage_receipts: summary.request_lineage_receipts,
                receipt_lineage_statement_receipts: summary.receipt_lineage_statement_receipts,
                truncated: summary.truncated,
            },
            records,
        })
    }
}
