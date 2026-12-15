// Dispatch handlers for the `chio receipt` and `chio evidence` command groups.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_receipt(
    command: ReceiptCommands,
    json_output: bool,
    receipt_db: Option<PathBuf>,
    control_url: Option<String>,
    control_token: Option<String>,
) -> Result<(), CliError> {
    match command {
        ReceiptCommands::Verify {
            input,
            trusted_receipt_key,
        } => crate::receipt_verify::cmd_receipt_verify(&input, &trusted_receipt_key, json_output),
        ReceiptCommands::VerifyProcessResponse {
            response,
            request,
            context,
            trusted_receipt_key,
        } => crate::process_response_verify::cmd_verify_process_response(
            &response,
            &request,
            &context,
            &trusted_receipt_key,
            json_output,
        ),
        ReceiptCommands::VerifyNativeStart {
            signed_policy,
            enforcement,
            server_id,
            trusted_policy_signer,
            expected_receipt_id,
            expected_target_sha256,
        } => crate::mcp_cli::verify_native_start_file(
            &signed_policy,
            &enforcement,
            &server_id,
            &trusted_policy_signer,
            &expected_receipt_id,
            &expected_target_sha256,
        ),
        ReceiptCommands::List {
            receipt_keys,
            capability,
            tool_server,
            tool_name,
            outcome,
            since,
            until,
            min_cost,
            max_cost,
            cost_currency,
            limit,
            cursor,
            tenant,
            admin_all,
        } => cmd_receipt_list(
            receipt_keys.select(control_url.as_deref())?,
            ReceiptListArgs {
                capability: capability.as_deref(),
                tool_server: tool_server.as_deref(),
                tool_name: tool_name.as_deref(),
                outcome: outcome.as_deref(),
                since,
                until,
                min_cost,
                max_cost,
                cost_currency: cost_currency.as_deref(),
                limit,
                cursor,
                tenant: tenant.as_deref(),
                admin_all,
            },
            QueryBackend {
                json_output,
                receipt_db_path: receipt_db.as_deref(),
                control_url: control_url.as_deref(),
                control_token: control_token.as_deref(),
            },
        ),
        ReceiptCommands::Health {
            receipt_keys,
            trusted_checkpoint_keys_file,
        } => cmd_receipt_health(
            receipt_keys.select(control_url.as_deref())?,
            &trusted_checkpoint_keys_file,
            QueryBackend {
                json_output,
                receipt_db_path: receipt_db.as_deref(),
                control_url: control_url.as_deref(),
                control_token: control_token.as_deref(),
            },
        ),
        ReceiptCommands::Audit {
            receipt_keys,
            repair,
        } => cmd_receipt_audit(
            receipt_keys.select(control_url.as_deref())?,
            repair,
            QueryBackend {
                json_output,
                receipt_db_path: receipt_db.as_deref(),
                control_url: control_url.as_deref(),
                control_token: control_token.as_deref(),
            },
        ),
        ReceiptCommands::Retention { command } => match command {
            ReceiptRetentionCommands::Repair {
                receipt_keys,
                archive,
            } => cmd_receipt_retention_repair(
                receipt_keys.select(control_url.as_deref())?,
                &archive,
                QueryBackend {
                    json_output,
                    receipt_db_path: receipt_db.as_deref(),
                    control_url: control_url.as_deref(),
                    control_token: control_token.as_deref(),
                },
            ),
        },
        ReceiptCommands::Flush {
            receipt_keys,
            timeout_ms,
        } => cmd_receipt_flush(
            receipt_keys.select(control_url.as_deref())?,
            timeout_ms,
            QueryBackend {
                json_output,
                receipt_db_path: receipt_db.as_deref(),
                control_url: control_url.as_deref(),
                control_token: control_token.as_deref(),
            },
        ),
        ReceiptCommands::Checkpoint { command } => match command {
            ReceiptCheckpointCommands::Status {
                receipt_keys,
                max_batch,
            } => cmd_receipt_checkpoint_status(
                receipt_keys.select(control_url.as_deref())?,
                max_batch,
                QueryBackend {
                    json_output,
                    receipt_db_path: receipt_db.as_deref(),
                    control_url: control_url.as_deref(),
                    control_token: control_token.as_deref(),
                },
            ),
            ReceiptCheckpointCommands::Create {
                receipt_keys,
                kernel_seed_file,
                max_batch,
            } => cmd_receipt_checkpoint_create(
                receipt_keys.select(control_url.as_deref())?,
                &kernel_seed_file,
                max_batch,
                QueryBackend {
                    json_output,
                    receipt_db_path: receipt_db.as_deref(),
                    control_url: control_url.as_deref(),
                    control_token: control_token.as_deref(),
                },
            ),
        },
        ReceiptCommands::Explain {
            receipt_keys,
            receipt_id,
            input_file,
            depth,
            fanout_limit,
            inspect_bilateral,
            tenant,
            admin_all,
            trusted_receipt_key,
        } => cmd_receipt_explain(
            receipt_keys.select_for_explanation(control_url.as_deref(), input_file.as_deref())?,
            ReceiptExplainArgs {
                receipt_id: &receipt_id,
                input_file: input_file.as_deref(),
                depth,
                fanout_limit,
                inspect_bilateral,
                tenant: tenant.as_deref(),
                admin_all,
                trusted_receipt_keys: &trusted_receipt_key,
            },
            QueryBackend {
                json_output,
                receipt_db_path: receipt_db.as_deref(),
                control_url: control_url.as_deref(),
                control_token: control_token.as_deref(),
            },
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_evidence(
    command: EvidenceCommands,
    json_output: bool,
    receipt_db: Option<PathBuf>,
    control_url: Option<String>,
    control_token: Option<String>,
) -> Result<(), CliError> {
    match command {
        EvidenceCommands::Export {
            output,
            kernel_roles,
            receipt_keys,
            checkpoint_keys,
            capability,
            agent_subject,
            since,
            until,
            tenant,
            admin_all,
            policy_file,
            federation_policy,
            require_proofs,
        } => {
            // The commitment is signed with the kernel's Receipt role file,
            // checked against the enrolled --kernel-receipt-key.
            let (signer, signer_pin) = kernel_roles.receipt_signer("evidence export")?;
            let enrolled = chio_core::crypto::DisjointRoleKeys::from_pins(
                receipt_keys
                    .receipt
                    .iter()
                    .cloned()
                    .map(|key| (chio_core::crypto::AuthorityRole::Receipt, key)),
            )
            .map_err(|_| CliError::policy_error("--trusted-receipt-key repeats a key"))?;
            let receipt_trust = chio_kernel::receipt_store::ReceiptTrustSource::fixed(
                chio_kernel::receipt_store::TrustedKernelKeys::new(
                    receipt_keys.receipt.iter().cloned(),
                    &enrolled,
                )
                .map_err(|error| CliError::policy_error(error.to_string()))?,
            );
            evidence_export::cmd_evidence_export(
                &output,
                capability.as_deref(),
                agent_subject.as_deref(),
                since,
                until,
                tenant.as_deref(),
                admin_all,
                policy_file.as_deref(),
                federation_policy.as_deref(),
                require_proofs,
                receipt_db.as_deref(),
                control_url.as_deref(),
                control_token.as_deref(),
                evidence_export::EvidenceExportAuthorities {
                    signer: std::sync::Arc::new(signer),
                    signer_pin: &signer_pin,
                    receipt_trust: &receipt_trust,
                    checkpoint_keys: &checkpoint_keys.checkpoint,
                },
            )
        }
        EvidenceCommands::Verify { input, trust } => {
            let verified = chio_bundle_verify::read_trust_file(&trust)
                .map_err(CliError::from)
                .and_then(|trust| {
                    evidence_export::cmd_evidence_verify(&input, &trust, json_output)
                });
            match verified {
                Ok(()) => Ok(()),
                Err(error) => exit_evidence_verify_error(error, json_output),
            }
        }
        EvidenceCommands::Import {
            input,
            trust,
            trusted_receipt_keys_file,
        } => {
            let receipt_trust = trusted_receipt_keys_file
                .as_deref()
                .map(|path| {
                    crate::pinned_keys::trusted_receipt_keys_from_file(
                        path,
                        "--trusted-receipt-keys-file",
                    )
                    .map(chio_kernel::receipt_store::ReceiptTrustSource::fixed)
                })
                .transpose();
            let imported = receipt_trust.and_then(|receipt_trust| {
                chio_bundle_verify::read_trust_file(&trust)
                    .map_err(CliError::from)
                    .and_then(|trust| {
                        evidence_export::cmd_evidence_import(
                            &input,
                            receipt_db.as_deref(),
                            control_url.as_deref(),
                            control_token.as_deref(),
                            json_output,
                            &trust,
                            receipt_trust.as_ref(),
                        )
                    })
            });
            match imported {
                Ok(()) => Ok(()),
                Err(error) => exit_evidence_verify_error(error, json_output),
            }
        }
        EvidenceCommands::FederationPolicy { command } => match command {
            EvidenceFederationPolicyCommands::Create {
                output,
                signing_seed_file,
                issuer,
                partner,
                capability,
                agent_subject,
                since,
                until,
                tenant,
                admin_all,
                expires_at,
                require_proofs,
                purpose,
            } => evidence_export::cmd_evidence_federation_policy_create(
                evidence_export::EvidenceFederationPolicyCreateArgs {
                    output: &output,
                    signing_seed_file: &signing_seed_file,
                    issuer: &issuer,
                    partner: &partner,
                    capability_id: capability.as_deref(),
                    agent_subject: agent_subject.as_deref(),
                    since,
                    until,
                    tenant: tenant.as_deref(),
                    admin_all,
                    expires_at,
                    require_proofs,
                    purpose: purpose.as_deref(),
                    json_output,
                },
            ),
        },
    }
}

/// Exit with the class `chio-verify` and `chio proof verify` assign to the
/// rejection's registry code; the message is never read.
fn exit_evidence_verify_error(error: CliError, json_output: bool) -> ! {
    let class = chio_bundle_verify::exit_class_for_urn(error.report().code.as_str());
    let mut stderr = std::io::stderr();
    let _ = write_cli_error(&mut stderr, &error, json_output);
    std::process::exit(class.code());
}
