// `chio replay traffic` dispatcher.
//
// Composes the NDJSON frame iterator with the validators in `replay/validate.rs`
// (schema-version gate, tenant-sig verifier, invocation validator) and emits
// per-frame output. When `--against` is supplied, routes to the re-execution
// path in `replay/execute.rs`.

use super::*;

/// Dispatch `chio replay traffic` against the supplied [`TrafficArgs`].
///
/// Per-frame pipeline: NDJSON parse, schema-version gate, tenant-sig verify,
/// invocation validate. `--tenant-pubkey` is required: a frame is never
/// reported as passing on structure alone. When `--against` is supplied, routes
/// through [`run_traffic_replay`] instead.
pub(crate) fn cmd_replay_traffic(args: &TrafficArgs) -> Result<(), CliError> {
    if let Some(against_str) = args.against.as_deref() {
        return cmd_replay_traffic_with_against(args, against_str);
    }
    let Some(tenant_pubkey_path) = args.tenant_pubkey.as_deref() else {
        return finish_replay_failure(
            EXIT_BAD_TENANT_SIG,
            "chio replay traffic requires --tenant-pubkey".to_string(),
        );
    };
    let pubkey = load_tenant_pubkey(tenant_pubkey_path)
        .map_err(|e| CliError::cli_other_error(format!("failed to load tenant pubkey: {e}")))?;

    let iter = open_ndjson(&args.from).map_err(|e| {
        CliError::cli_io_error(format!(
            "failed to open ndjson capture {}: {e}",
            args.from.display()
        ))
    })?;

    let mut total: u64 = 0;
    let mut passes: u64 = 0;
    let mut first_error: Option<(u64, String, i32)> = None;

    let mut stdout = std::io::stdout().lock();
    if !args.json {
        writeln!(
            stdout,
            "chio replay traffic: validating {} (schema={})",
            args.from.display(),
            args.schema,
        )
        .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
    }

    for record in iter {
        total = total.saturating_add(1);
        match record {
            Ok(record) => match validate_frame(&record.frame, &args.schema, &pubkey) {
                Ok(_verified) => {
                    passes = passes.saturating_add(1);
                    if !args.json {
                        writeln!(
                            stdout,
                            "  line {:>4}: ok ({})",
                            record.line, record.frame.event_id,
                        )
                        .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
                    }
                }
                Err(err) => {
                    let exit = err.exit_code();
                    let msg = err.to_string();
                    if first_error.is_none() {
                        first_error = Some((record.line, msg.clone(), exit));
                    }
                    if !args.json {
                        writeln!(stdout, "  line {:>4}: FAIL exit={exit} {msg}", record.line,)
                            .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
                    }
                }
            },
            Err(err) => {
                let line = err.line();
                let msg = err.to_string();
                // NDJSON parse / IO errors map to exit code 30.
                if first_error.is_none() {
                    first_error = Some((line, msg.clone(), EXIT_PARSE_ERROR));
                }
                if !args.json {
                    writeln!(
                        stdout,
                        "  line {:>4}: FAIL exit={EXIT_PARSE_ERROR} {msg}",
                        line,
                    )
                    .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
                }
            }
        }
    }

    if total == 0 {
        first_error = Some((
            0,
            "empty capture cannot be replayed as clean evidence".to_string(),
            EXIT_PARSE_ERROR,
        ));
    }

    if args.json {
        // Flat JSON object so CI scripts can grep "ok" / "fail".
        let payload = serde_json::json!({
            "schema": args.schema,
            "from": args.from.display().to_string(),
            "total": total,
            "passes": passes,
            "ok": first_error.is_none(),
            "first_error": first_error.as_ref().map(|(line, msg, exit)| {
                serde_json::json!({
                    "line": line,
                    "message": msg,
                    "exit_code": exit,
                })
            }),
        });
        let serialized = serde_json::to_string(&payload)
            .map_err(|e| CliError::cli_other_error(format!("serialize report: {e}")))?;
        writeln!(stdout, "{serialized}")
            .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
    } else {
        writeln!(
            stdout,
            "chio replay traffic: {passes}/{total} frames passed",
        )
        .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
    }

    if let Some((line, msg, exit)) = first_error {
        return finish_replay_failure(
            exit,
            format!("chio replay traffic: validation failed on line {line}: {msg}"),
        );
    }
    Ok(())
}

/// Canonical exit code: parse error (NDJSON unreadable or structurally
/// invalid).
const EXIT_PARSE_ERROR: i32 = 30;

/// Re-execution arm of `chio replay traffic --against`.
///
/// Parses `against_str` into a [`PolicyRef`], runs [`run_traffic_replay`],
/// and renders a human or `--json` diff report.
fn cmd_replay_traffic_with_against(args: &TrafficArgs, against_str: &str) -> Result<(), CliError> {
    let against = PolicyRef::parse(against_str)
        .map_err(|e| CliError::cli_other_error(format!("--against parse failed: {e}")))?;
    let report = match run_traffic_replay(args, &against) {
        Ok(report) => report,
        Err(ExecuteError::MissingTenantPubkey) => {
            return finish_replay_failure(
                EXIT_BAD_TENANT_SIG,
                "chio replay traffic --against requires --tenant-pubkey".to_string(),
            );
        }
        Err(ExecuteError::Capture { path, source }) => {
            return Err(CliError::cli_io_error(format!(
                "chio replay traffic --against: failed to open NDJSON capture {path}: {source}"
            )));
        }
        Err(ExecuteError::PolicyRef(error)) => {
            return Err(CliError::cli_other_error(format!(
                "chio replay traffic --against: policy-ref invalid: {error}"
            )));
        }
        Err(ExecuteError::Partition(error)) => {
            return Err(CliError::cli_other_error(format!(
                "chio replay traffic --against: partition error: {error}"
            )));
        }
        Err(ExecuteError::UnsupportedPreOutputPolicy(error)) => {
            return finish_replay_failure(
                EXIT_PARSE_ERROR,
                format!("chio replay traffic --against: {error}"),
            );
        }
        Err(ExecuteError::Other(error)) => {
            return Err(CliError::cli_other_error(format!(
                "chio replay traffic --against: execute error: {error}"
            )));
        }
    };
    let diff = build_traffic_diff_report(&report);

    let mut stdout = std::io::stdout().lock();
    if args.json {
        render_traffic_diff_json(&mut stdout, &diff)
            .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
    } else {
        render_traffic_diff_human(&mut stdout, &diff)
            .map_err(|e| CliError::cli_io_error(format!("write stdout: {e}")))?;
    }

    if !diff.ok() {
        let exit = traffic_diff_exit_code(&diff);
        return finish_replay_failure(
            exit,
            format!(
                "chio replay traffic --against: report has drift/errors ({} drift, {} error)",
                diff.drifts, diff.errors,
            ),
        );
    }
    Ok(())
}

fn traffic_diff_exit_code(diff: &TrafficReplayDiffReport) -> i32 {
    if let Some(error) = diff.error_outcomes.first() {
        let detail = error.error.as_str();
        if detail.contains("ndjson parse error")
            || detail.contains("ndjson io error")
            || detail.contains("empty capture")
        {
            return EXIT_PARSE_ERROR;
        }
        if detail.contains("redaction") {
            return EXIT_REDACTION_MISMATCH;
        }
        if detail.contains("schema") || detail.contains("invocation") {
            return EXIT_SCHEMA_MISMATCH;
        }
        return EXIT_BAD_TENANT_SIG;
    }
    if diff.drifts > 0 {
        return EXIT_VERDICT_DRIFT;
    }
    0
}

#[cfg(not(test))]
pub(crate) fn finish_replay_failure(code: i32, _message: String) -> Result<(), CliError> {
    std::process::exit(code);
}

#[cfg(test)]
pub(crate) fn finish_replay_failure(_code: i32, message: String) -> Result<(), CliError> {
    Err(CliError::replay_mismatch_error(message))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod replay_traffic_tests {
    use super::*;
    use crate::replay_cli::frame_fixture::{
        signed_frame, tenant_key, write_capture, write_tenant_pubkey,
    };

    fn assert_replay_error(err: CliError, expected_message: &str) {
        match err {
            CliError::Chio(chio) => {
                assert_eq!(
                    chio.code().as_str(),
                    "urn:chio:error:replay:deterministic-mismatch"
                );
                assert_eq!(chio.domain().as_str(), "replay");
                assert!(
                    chio.to_string().contains(expected_message),
                    "message: {chio}",
                );
            }
            other => panic!("expected registry-backed replay error, got {other:?}"),
        }
    }

    const EVENT_ID: &str = "01H7ZZZZZZZZZZZZZZZZZZZZZZ";

    #[test]
    fn full_pipeline_passes_on_signed_frame() {
        let kp = tenant_key(7);
        let dir = tempfile::tempdir().unwrap();
        let ndjson_path = write_capture(dir.path(), &[signed_frame(&kp, EVENT_ID)]);
        let pk_path = write_tenant_pubkey(dir.path(), &kp);

        let args = TrafficArgs {
            from: ndjson_path,
            schema: "chio-tee-frame.v1".to_string(),
            tenant_pubkey: Some(pk_path),
            json: true,
            against: None,
            run_id: None,
            kernel_roles: crate::KernelRoleSeedFiles::default(),
        };
        cmd_replay_traffic(&args).unwrap();
    }

    #[test]
    fn pipeline_surfaces_first_failure_when_signature_tampered() {
        let kp = tenant_key(7);
        let mut frame = signed_frame(&kp, EVENT_ID);
        frame.tee_id = "tee-prod-2".to_string();
        let dir = tempfile::tempdir().unwrap();
        let ndjson_path = write_capture(dir.path(), &[frame]);
        let pk_path = write_tenant_pubkey(dir.path(), &kp);

        let args = TrafficArgs {
            from: ndjson_path,
            schema: "chio-tee-frame.v1".to_string(),
            tenant_pubkey: Some(pk_path),
            json: true,
            against: None,
            run_id: None,
            kernel_roles: crate::KernelRoleSeedFiles::default(),
        };
        let err = cmd_replay_traffic(&args).unwrap_err();
        assert_replay_error(err, "tenant signature verification failed");
    }

    #[test]
    fn pipeline_refuses_without_tenant_pubkey() {
        let dir = tempfile::tempdir().unwrap();
        let ndjson_path = write_capture(dir.path(), &[signed_frame(&tenant_key(7), EVENT_ID)]);

        let args = TrafficArgs {
            from: ndjson_path,
            schema: "chio-tee-frame.v1".to_string(),
            tenant_pubkey: None,
            json: true,
            against: None,
            run_id: None,
            kernel_roles: crate::KernelRoleSeedFiles::default(),
        };
        let err = cmd_replay_traffic(&args).unwrap_err();
        assert_replay_error(err, "requires --tenant-pubkey");
    }

    #[test]
    fn pipeline_surfaces_parse_error_for_malformed_line() {
        let dir = tempfile::tempdir().unwrap();
        let ndjson_path = dir.path().join("capture.ndjson");
        std::fs::write(&ndjson_path, "{not valid json\n").unwrap();

        let args = TrafficArgs {
            from: ndjson_path,
            schema: "chio-tee-frame.v1".to_string(),
            tenant_pubkey: Some(write_tenant_pubkey(dir.path(), &tenant_key(7))),
            json: true,
            against: None,
            run_id: None,
            kernel_roles: crate::KernelRoleSeedFiles::default(),
        };
        let err = cmd_replay_traffic(&args).unwrap_err();
        assert_replay_error(err, "ndjson");
    }

    #[test]
    fn exit_parse_error_constant_matches_canonical_registry() {
        assert_eq!(EXIT_PARSE_ERROR, 30);
    }
}
