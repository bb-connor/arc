use super::*;

#[cfg(unix)]
#[test]
fn handler_error_classification_table_separates_service_faults() {
    let cases = vec![
        (
            BrokerError::InvalidRequest("test".to_string()),
            false,
            "invalid_request",
        ),
        (
            BrokerError::AuthorizationDenied("test".to_string()),
            false,
            "authorization_denied",
        ),
        (
            BrokerError::AuthorityUnavailable("test".to_string()),
            false,
            "authority_unavailable",
        ),
        (BrokerError::Conflict("test".to_string()), false, "conflict"),
        (
            BrokerError::Invariant("test".to_string()),
            true,
            "invariant",
        ),
        (BrokerError::Storage("test".to_string()), true, "storage"),
        (BrokerError::Upstream("test".to_string()), false, "upstream"),
        (
            BrokerError::ResponseRejected("test".to_string()),
            false,
            "response_rejected",
        ),
        (BrokerError::Custody("test".to_string()), true, "custody"),
    ];

    for (error, internal, diagnostic_code) in cases {
        let classified = classify_broker_ipc_handler_result(IpcOperation::Status, Err(error));
        if internal {
            let BrokerIpcServeFailure::Internal(error) =
                classified.test_expect_err("service fault must propagate")
            else {
                panic!("service fault was classified as a client fault");
            };
            assert_eq!(error.diagnostic_code(), diagnostic_code);
        } else {
            let response = classified.test_expect("recoverable handler error is structured");
            assert_eq!(response.operation, IpcOperation::Status);
            assert!(!response.accepted);
            assert!(response.response.is_empty());
            assert_eq!(response.error_code.as_deref(), Some(diagnostic_code));
        }
    }
}

#[cfg(unix)]
#[test]
fn pre_evidence_execute_fault_closes_only_its_client_connection() {
    let classified = classify_broker_ipc_handler_result(
        IpcOperation::Execute,
        Err(BrokerError::InvalidRequest(
            "malformed execute payload".to_string(),
        )),
    );

    assert!(matches!(
        classified,
        Err(BrokerIpcServeFailure::Client(BrokerError::InvalidRequest(message)))
            if message == "malformed execute payload"
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn pre_evidence_execute_fault_does_not_stop_the_endpoint() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let uid = rustix::process::geteuid().as_raw();
    let endpoint = UnixBrokerEndpoint::bind(
        &socket_path,
        Arc::new(EndpointTestHandler {
            invalid_envelope: false,
            response_gate: None,
            response_bytes: None,
        }),
        uid,
        uid,
    )
    .test_expect("bind endpoint");
    let server = thread::spawn(move || (endpoint.serve_one(), endpoint.serve_one()));

    let request = |operation| AuthenticatedIpcRequest {
        operation,
        tenant_scope: "tenant-pre-evidence-fault".to_string(),
        authorization: vec![1].into(),
        payload: vec![2].into(),
    };
    let mut execute = UnixStream::connect(&socket_path).test_expect("connect execute client");
    execute
        .set_read_timeout(Some(Duration::from_secs(2)))
        .test_expect("execute read timeout");
    let execute_frame = canonical_ipc_request_bytes(&request(IpcOperation::Execute))
        .test_expect("execute request frame");
    write_bounded_frame(&mut execute, &execute_frame).test_expect("write execute request");
    assert_invalid_request(
        read_bounded_frame(&mut execute),
        "IPC frame prefix failed: failed to fill whole buffer",
    );

    let mut status = UnixStream::connect(&socket_path).test_expect("connect status client");
    status
        .set_read_timeout(Some(Duration::from_secs(2)))
        .test_expect("status read timeout");
    let status_frame = canonical_ipc_request_bytes(&request(IpcOperation::Status))
        .test_expect("status request frame");
    write_bounded_frame(&mut status, &status_frame).test_expect("write status request");
    let response_frame = read_bounded_frame(&mut status).test_expect("status response frame");
    let response: IpcResponse =
        serde_json::from_slice(&response_frame).test_expect("status response envelope");

    let (execute_outcome, status_outcome) = server.join().test_expect("endpoint server thread");
    assert_eq!(
        execute_outcome.test_expect("execute client fault"),
        BrokerIpcServeOutcome::ClientFault {
            diagnostic_code: "conflict"
        }
    );
    assert_eq!(
        status_outcome.test_expect("status response"),
        BrokerIpcServeOutcome::ResponseWritten
    );
    assert!(!response.accepted);
    assert_eq!(response.error_code.as_deref(), Some("conflict"));
}

#[cfg(unix)]
#[test]
fn response_write_error_classification_table_preserves_peer_faults() {
    use std::io::ErrorKind;

    for kind in [
        ErrorKind::BrokenPipe,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::NotConnected,
        ErrorKind::UnexpectedEof,
        ErrorKind::WriteZero,
        ErrorKind::WouldBlock,
        ErrorKind::TimedOut,
    ] {
        assert_eq!(
            classify_broker_ipc_write_error(kind, false),
            BrokerIpcWriteFailureClass::Client
        );
        assert_eq!(
            classify_broker_ipc_write_error(kind, true),
            BrokerIpcWriteFailureClass::DeadlineInternal
        );
    }
    for kind in [
        ErrorKind::InvalidInput,
        ErrorKind::InvalidData,
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
    ] {
        assert_eq!(
            classify_broker_ipc_write_error(kind, false),
            BrokerIpcWriteFailureClass::OperatingSystemInternal
        );
    }
}

#[cfg(unix)]
#[test]
fn response_envelope_validation_table_enforces_success_and_error_shapes() {
    let response = |operation, accepted, response: Vec<u8>, error_code: Option<&str>| IpcResponse {
        operation,
        accepted,
        response,
        error_code: error_code.map(str::to_string),
    };
    let cases = vec![
        (response(IpcOperation::Status, true, vec![1], None), true),
        (
            response(IpcOperation::Status, true, Vec::new(), None),
            false,
        ),
        (
            response(
                IpcOperation::Status,
                true,
                vec![1; MAX_WIRE_BYTES + 1],
                None,
            ),
            false,
        ),
        (
            response(IpcOperation::Status, true, vec![1], Some("conflict")),
            false,
        ),
        (
            response(IpcOperation::Status, false, Vec::new(), Some("conflict")),
            true,
        ),
        (
            response(IpcOperation::Status, false, vec![1], Some("conflict")),
            false,
        ),
        (
            response(IpcOperation::Status, false, Vec::new(), None),
            false,
        ),
        (
            response(IpcOperation::Execute, false, Vec::new(), Some("conflict")),
            false,
        ),
    ];
    for (candidate, valid) in cases {
        assert_eq!(
            validate_broker_ipc_response_envelope(IpcOperation::Status, &candidate).is_ok(),
            valid
        );
    }

    for valid in [
        "conflict",
        "invalid_request",
        "authority_unavailable",
        "response_rejected",
        "protocol_v2",
    ] {
        assert!(is_well_formed_broker_ipc_error_code(valid));
    }
    for invalid in [
        "",
        "Conflict",
        "conflict-code",
        "conflict code",
        "_conflict",
        "conflict_",
        "conflict__code",
        ".conflict",
        "conflict.",
        "-conflict",
        "conflict-",
        "chio.broker.authorization_denied",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(!is_well_formed_broker_ipc_error_code(invalid));
    }
}

#[cfg(unix)]
#[test]
fn provisional_socket_cleanup_removes_exact_socket_after_validation_failure() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let listener = UnixListener::bind(&socket_path).test_expect("bind provisional socket");
    let cleanup =
        ProvisionalBrokerSocketCleanup::new(&socket_path).test_expect("capture exact identity");
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))
        .test_expect("inject insecure socket mode");
    validate_broker_socket_identity(&socket_path, rustix::process::geteuid().as_raw())
        .test_expect_err("injected post-bind validation failure");

    drop(cleanup);
    assert!(!socket_path.exists());
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn trickling_same_uid_client_cannot_extend_the_absolute_read_deadline() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let uid = rustix::process::geteuid().as_raw();
    let endpoint = UnixBrokerEndpoint::bind_with_deadlines(
        &socket_path,
        Arc::new(EndpointTestHandler {
            invalid_envelope: false,
            response_gate: None,
            response_bytes: None,
        }),
        uid,
        uid,
        BrokerIpcDeadlines::from_millis(100, 1_000).test_expect("bounded deadlines"),
    )
    .test_expect("bind endpoint");
    let server = thread::spawn(move || (endpoint.serve_one(), endpoint.serve_one()));

    let mut trickling = UnixStream::connect(&socket_path).test_expect("connect trickling client");
    thread::sleep(Duration::from_millis(25));
    let encoded = canonical_ipc_request_bytes(&endpoint_test_request()).test_expect("IPC request");
    let length = u32::try_from(encoded.len())
        .test_expect("request length")
        .to_be_bytes();
    let mut written = 0_usize;
    for byte in length.into_iter().chain(encoded.iter().copied()).take(20) {
        if trickling.write_all(&[byte]).is_err() {
            break;
        }
        written += 1;
        thread::sleep(Duration::from_millis(35));
    }
    assert!(
        written < 20,
        "trickle traffic extended the absolute read deadline"
    );

    let mut responsive = UnixStream::connect(&socket_path).test_expect("connect next client");
    responsive
        .set_read_timeout(Some(Duration::from_secs(2)))
        .test_expect("responsive read timeout");
    send_endpoint_test_request(&mut responsive);
    let response = read_bounded_frame(&mut responsive).test_expect("next response");
    let response: IpcResponse = serde_json::from_slice(&response).test_expect("decode response");
    let (trickling_outcome, responsive_outcome) =
        server.join().test_expect("endpoint server thread");
    assert!(matches!(
        trickling_outcome.test_expect("trickling client is contained"),
        BrokerIpcServeOutcome::ClientFault { .. }
    ));
    assert_eq!(
        responsive_outcome.test_expect("next request is served"),
        BrokerIpcServeOutcome::ResponseWritten
    );
    assert_eq!(response.error_code.as_deref(), Some("conflict"));
}

#[cfg(target_os = "linux")]
#[test]
fn nonreading_client_write_backpressure_is_bounded_and_next_request_succeeds() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let uid = rustix::process::geteuid().as_raw();
    let endpoint = UnixBrokerEndpoint::bind_with_deadlines(
        &socket_path,
        Arc::new(EndpointTestHandler {
            invalid_envelope: false,
            response_gate: None,
            response_bytes: Some(500_000),
        }),
        uid,
        uid,
        BrokerIpcDeadlines::from_millis(1_000, 500).test_expect("bounded deadlines"),
    )
    .test_expect("bind endpoint");
    let server = thread::spawn(move || (endpoint.serve_one(), endpoint.serve_one()));

    let mut nonreading = UnixStream::connect(&socket_path).test_expect("connect nonreader");
    rustix::net::sockopt::set_socket_recv_buffer_size(&nonreading, 1_024)
        .test_expect("bound nonreader receive buffer");
    send_endpoint_test_request(&mut nonreading);
    thread::sleep(Duration::from_millis(750));

    let mut responsive = UnixStream::connect(&socket_path).test_expect("connect next client");
    responsive
        .set_read_timeout(Some(Duration::from_secs(3)))
        .test_expect("responsive read timeout");
    send_endpoint_test_request(&mut responsive);
    let response = read_bounded_frame(&mut responsive).test_expect("next response");
    let response: IpcResponse = serde_json::from_slice(&response).test_expect("decode response");
    let (nonreading_outcome, responsive_outcome) =
        server.join().test_expect("endpoint server thread");
    assert!(matches!(
        nonreading_outcome.test_expect("write backpressure is contained"),
        BrokerIpcServeOutcome::ClientFault { .. }
    ));
    assert_eq!(
        responsive_outcome.test_expect("next request is served"),
        BrokerIpcServeOutcome::ResponseWritten
    );
    assert!(response.accepted);
    assert_eq!(response.response.len(), 500_000);
}

#[cfg(target_os = "linux")]
#[test]
fn endpoint_drop_never_unlinks_a_replacement_socket() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let uid = rustix::process::geteuid().as_raw();
    let endpoint = UnixBrokerEndpoint::bind(
        &socket_path,
        Arc::new(EndpointTestHandler {
            invalid_envelope: false,
            response_gate: None,
            response_bytes: None,
        }),
        uid,
        uid,
    )
    .test_expect("bind endpoint");
    std::fs::remove_file(&socket_path).test_expect("unlink original socket name");
    let replacement = UnixListener::bind(&socket_path).test_expect("bind replacement socket");
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .test_expect("secure replacement socket");

    drop(endpoint);
    assert!(socket_path.exists());
    drop(replacement);
}

#[cfg(target_os = "linux")]
#[test]
fn endpoint_lifecycle_lock_precedes_bind_and_releases_on_drop() {
    let directory = crate::private_tempdir().test_expect("IPC directory");
    let socket_path = directory.path().join("broker.sock");
    let uid = rustix::process::geteuid().as_raw();
    let handler = || -> Arc<dyn BrokerIpcHandler> {
        Arc::new(EndpointTestHandler {
            invalid_envelope: false,
            response_gate: None,
            response_bytes: None,
        })
    };
    let first = UnixBrokerEndpoint::bind(&socket_path, handler(), uid, uid)
        .test_expect("bind first endpoint");
    let error = match UnixBrokerEndpoint::bind(&socket_path, handler(), uid, uid) {
        Ok(_) => panic!("second endpoint acquired an owned socket"),
        Err(error) => error,
    };
    assert!(matches!(error, BrokerError::AuthorityUnavailable(_)));

    drop(first);
    let replacement = UnixBrokerEndpoint::bind(&socket_path, handler(), uid, uid)
        .test_expect("released lifecycle lock permits rebuild");
    drop(replacement);
}

#[cfg(target_os = "linux")]
#[test]
fn privileged_audit_socket_round_trip_retains_runner_reference_precommitment() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use crate::privileged_audit::{
        read_privileged_audit_challenge_frame, read_privileged_audit_evidence_frame,
        verify_broker_privileged_audit_challenge_reference, write_privileged_audit_commit_frame,
        write_privileged_audit_open_frame, BrokerPrivilegedAuditCommitRequest,
        BrokerPrivilegedAuditEndpoint, BrokerPrivilegedAuditEndpointConfig,
        BrokerPrivilegedAuditOpenRequest, BrokerPrivilegedAuditServeOutcome,
        BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA,
    };

    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 144, 1);
    let (reference_head, reference_body) = audit_reference_parts(&fixture, &request, true);
    let reference_precommitment =
        crate::audit::BrokerAuditReferencePrecommitment::generate(&reference_head, &reference_body)
            .test_expect("runner reference precommitment");
    assert_eq!(
        reference_precommitment.commitment_sha256(),
        crate::audit::broker_audit_reference_commitment_sha256(
            reference_precommitment.commitment_salt(),
            &reference_head,
            &reference_body,
        )
        .test_expect("derive retained reference commitment")
    );
    let mut mutated_open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-mutation".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request.clone(),
        reference_head.clone(),
        reference_body.clone(),
        &reference_precommitment,
    )
    .test_expect("construct mutation probe open request");
    mutated_open.reference_request_body.push(b'!');
    assert_authorization_denied(
        mutated_open.validate(),
        "privileged audit open request does not match the runner precommitment",
    );
    let mut salt_rebound_open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-salt-mutation".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request.clone(),
        reference_head.clone(),
        reference_body.clone(),
        &reference_precommitment,
    )
    .test_expect("construct salt mutation probe open request");
    let replacement = if salt_rebound_open.reference_commitment_salt.starts_with('0') {
        "1"
    } else {
        "0"
    };
    salt_rebound_open
        .reference_commitment_salt
        .replace_range(0..1, replacement);
    assert_authorization_denied(
        salt_rebound_open.validate(),
        "privileged audit open request does not match the runner precommitment",
    );

    let directory = crate::private_tempdir().test_expect("privileged audit socket directory");
    let socket_path = directory.path().join("privileged-audit").join("audit.sock");
    let service_uid = rustix::process::geteuid().as_raw();
    let runner_gid = rustix::process::getegid().as_raw();
    let broker_signer: Arc<dyn Signer> = Arc::new(Keypair::from_seed(&[3; 32]));
    let trusted_broker = broker_signer
        .public_key()
        .unwrap_or_else(|error| panic!("signing identity: {error}"));
    assert_eq!(trusted_broker, fixture.audit_receipt_signer);
    let endpoint = BrokerPrivilegedAuditEndpoint::bind(
        BrokerPrivilegedAuditEndpointConfig {
            socket_path: socket_path.clone(),
            trusted_service_uid: service_uid,
            authorized_runner_uid: service_uid,
            authorized_runner_gid: runner_gid,
            read_timeout_ms: 2_000,
            write_timeout_ms: 2_000,
            authorization_lifetime_seconds: 60,
            deployment_id: "test-deployment".to_string(),
            broker_instance_id: "test-broker-instance".to_string(),
            tenant_scope: "tenant-a".to_string(),
            runner_id: "test-enterprise-runner".to_string(),
        },
        broker_signer,
        Arc::new(SocketAuditHandler {
            service: Arc::clone(&fixture.service),
            admin: Arc::clone(&fixture.audit_admin),
            trusted_runner: fixture.audit_runner_key.clone(),
        }),
    )
    .test_expect("bind privileged audit endpoint");
    let server = thread::spawn(move || endpoint.try_serve_one());

    let mut stream = UnixStream::connect(&socket_path).test_expect("connect privileged audit");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .test_expect("privileged audit client read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .test_expect("privileged audit client write timeout");
    let open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-144".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request.clone(),
        reference_head.clone(),
        reference_body.clone(),
        &reference_precommitment,
    )
    .test_expect("construct privileged audit open request");
    write_privileged_audit_open_frame(&mut stream, &open)
        .test_expect("write privileged audit open request");
    let challenge = read_privileged_audit_challenge_frame(
        &mut stream,
        &trusted_broker,
        &reference_precommitment,
    )
    .test_expect("read runner-bound privileged audit challenge");
    let runner_authorization = crate::audit::SignedBrokerAuditRunnerAuthorization::sign(
        challenge.body.runner_authorization_body.clone(),
        fixture.audit_runner.as_ref(),
    )
    .test_expect("sign privileged audit runner authorization");
    let governed_intent = crate::audit::broker_audit_governed_intent_for_runner_authorization(
        &runner_authorization,
        &fixture.audit_runner_key,
    )
    .test_expect("derive privileged audit governed intent");
    let admin = governed_audit_authorization(&fixture, &governed_intent);
    let commit = BrokerPrivilegedAuditCommitRequest {
        schema: BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA.to_string(),
        session_nonce: challenge.body.session_nonce.clone(),
        session_commitment_sha256: challenge.body.session_commitment_sha256.clone(),
        runner_authorization,
        governed_admin_authorization: admin.as_bytes().to_vec(),
    };
    write_privileged_audit_commit_frame(&mut stream, &commit, &challenge, &trusted_broker)
        .test_expect("write privileged audit commit");
    let evidence = read_privileged_audit_evidence_frame(&mut stream, &trusted_broker)
        .test_expect("read privileged audit evidence");
    let outcome = server
        .join()
        .test_expect("join privileged audit server")
        .test_expect("privileged audit server result")
        .test_expect("privileged audit served one connection");
    assert_eq!(outcome, BrokerPrivilegedAuditServeOutcome::EvidenceWritten);

    let (liveness, revocation) = evidence
        .verified_authority_exchanges()
        .test_expect("verify returned authority exchanges");
    let evidence_admin = evidence
        .admin_authorization()
        .test_expect("recover governed audit evidence");
    crate::audit::verify_broker_audit_evidence(
        crate::audit::BrokerAuditEvidenceBundle {
            comparison: &evidence.comparison,
            runner_authorization: &evidence.runner_authorization,
            admin_authorization: &evidence_admin,
            authority: crate::audit::BrokerAuditAuthorityEvidence {
                liveness: &liveness,
                revocation: &revocation,
            },
        },
        crate::audit::BrokerAuditExpectedContext {
            request: &request,
            audit_id: "audit-socket-144",
            reference_source: "pre-broker-provider-observation",
            reference_precommitment: &reference_precommitment,
            revocation_authority_domain: "combined-authority",
            trust: audit_trust(&fixture),
            not_before_unix_seconds: 19,
            expires_at_unix_seconds: 21,
        },
    )
    .test_expect("independently verify privileged audit socket evidence");

    let mut rebound_head = reference_head;
    rebound_head[0] ^= 1;
    let rebound_precommitment =
        crate::audit::BrokerAuditReferencePrecommitment::generate(&rebound_head, &reference_body)
            .test_expect("rebound runner reference precommitment");
    assert_authorization_denied(
        verify_broker_privileged_audit_challenge_reference(
            &evidence.challenge,
            &trusted_broker,
            &rebound_precommitment,
        ),
        "privileged audit challenge replaced the runner reference precommitment",
    );
    assert_authorization_denied(
        crate::audit::verify_broker_audit_evidence(
            crate::audit::BrokerAuditEvidenceBundle {
                comparison: &evidence.comparison,
                runner_authorization: &evidence.runner_authorization,
                admin_authorization: &evidence_admin,
                authority: crate::audit::BrokerAuditAuthorityEvidence {
                    liveness: &liveness,
                    revocation: &revocation,
                },
            },
            crate::audit::BrokerAuditExpectedContext {
                request: &request,
                audit_id: "audit-socket-144",
                reference_source: "pre-broker-provider-observation",
                reference_precommitment: &rebound_precommitment,
                revocation_authority_domain: "combined-authority",
                trust: audit_trust(&fixture),
                not_before_unix_seconds: 19,
                expires_at_unix_seconds: 21,
            },
        ),
        "broker audit runner evidence does not match the expected context",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn privileged_audit_socket_propagates_terminal_persistence_failure() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use crate::privileged_audit::{
        read_privileged_audit_challenge_frame, write_privileged_audit_commit_frame,
        write_privileged_audit_open_frame, BrokerPrivilegedAuditCommitRequest,
        BrokerPrivilegedAuditEndpoint, BrokerPrivilegedAuditEndpointConfig,
        BrokerPrivilegedAuditOpenRequest, BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA,
    };

    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 145, 1);
    let (reference_head, reference_body) = audit_reference_parts(&fixture, &request, true);
    let reference_precommitment =
        crate::audit::BrokerAuditReferencePrecommitment::generate(&reference_head, &reference_body)
            .test_expect("runner reference precommitment");
    let directory = crate::private_tempdir().test_expect("privileged audit socket directory");
    let socket_path = directory.path().join("privileged-audit").join("audit.sock");
    let service_uid = rustix::process::geteuid().as_raw();
    let runner_gid = rustix::process::getegid().as_raw();
    let broker_signer: Arc<dyn Signer> = Arc::new(Keypair::from_seed(&[3; 32]));
    let trusted_broker = broker_signer
        .public_key()
        .unwrap_or_else(|error| panic!("signing identity: {error}"));
    let endpoint = BrokerPrivilegedAuditEndpoint::bind(
        BrokerPrivilegedAuditEndpointConfig {
            socket_path: socket_path.clone(),
            trusted_service_uid: service_uid,
            authorized_runner_uid: service_uid,
            authorized_runner_gid: runner_gid,
            read_timeout_ms: 2_000,
            write_timeout_ms: 2_000,
            authorization_lifetime_seconds: 60,
            deployment_id: "test-deployment".to_string(),
            broker_instance_id: "test-broker-instance".to_string(),
            tenant_scope: "tenant-a".to_string(),
            runner_id: "test-enterprise-runner".to_string(),
        },
        broker_signer,
        Arc::new(TerminalPersistenceFailureAuditHandler),
    )
    .test_expect("bind privileged audit endpoint");
    let server = thread::spawn(move || endpoint.try_serve_one());

    let mut stream = UnixStream::connect(&socket_path).test_expect("connect privileged audit");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .test_expect("privileged audit client read timeout");
    let open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-persistence-145".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request,
        reference_head,
        reference_body,
        &reference_precommitment,
    )
    .test_expect("construct privileged audit open request");
    write_privileged_audit_open_frame(&mut stream, &open)
        .test_expect("write privileged audit open request");
    let challenge = read_privileged_audit_challenge_frame(
        &mut stream,
        &trusted_broker,
        &reference_precommitment,
    )
    .test_expect("read runner-bound privileged audit challenge");
    let runner_authorization = crate::audit::SignedBrokerAuditRunnerAuthorization::sign(
        challenge.body.runner_authorization_body.clone(),
        fixture.audit_runner.as_ref(),
    )
    .test_expect("sign privileged audit runner authorization");
    let commit = BrokerPrivilegedAuditCommitRequest {
        schema: BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA.to_string(),
        session_nonce: challenge.body.session_nonce.clone(),
        session_commitment_sha256: challenge.body.session_commitment_sha256.clone(),
        runner_authorization,
        governed_admin_authorization: vec![1],
    };
    write_privileged_audit_commit_frame(&mut stream, &commit, &challenge, &trusted_broker)
        .test_expect("write privileged audit commit");
    let error = server
        .join()
        .test_expect("join privileged audit server")
        .test_expect_err("terminal persistence failure must reach supervision");
    assert!(matches!(error, BrokerError::Storage(_)));
}

#[cfg(target_os = "linux")]
struct AuthorityOutageAuditHandler;

#[cfg(target_os = "linux")]
impl crate::privileged_audit::BrokerPrivilegedAuditHandler for AuthorityOutageAuditHandler {
    fn now_unix_seconds(&self) -> Result<u64> {
        Ok(20)
    }

    fn compare(
        &self,
        _request: &BrokerExecuteRequest,
        _reference: crate::audit::BrokerAuditReferenceRequest,
        _runner_authorization: &crate::audit::SignedBrokerAuditRunnerAuthorization,
        _admin_authorization: &AdminAuthorization,
    ) -> Result<crate::audit::CompletedBrokerAuditComparison> {
        Err(BrokerError::AuthorityUnavailable(
            "injected authority outage during audit".to_string(),
        ))
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_authority_outage_fails_only_its_audit_session() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use crate::privileged_audit::{
        read_privileged_audit_challenge_frame, write_privileged_audit_commit_frame,
        write_privileged_audit_open_frame, BrokerPrivilegedAuditCommitRequest,
        BrokerPrivilegedAuditEndpoint, BrokerPrivilegedAuditEndpointConfig,
        BrokerPrivilegedAuditOpenRequest, BrokerPrivilegedAuditServeOutcome,
        BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA,
    };

    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 146, 1);
    let (reference_head, reference_body) = audit_reference_parts(&fixture, &request, true);
    let reference_precommitment =
        crate::audit::BrokerAuditReferencePrecommitment::generate(&reference_head, &reference_body)
            .test_expect("runner reference precommitment");
    let directory = crate::private_tempdir().test_expect("privileged audit socket directory");
    let socket_path = directory.path().join("privileged-audit").join("audit.sock");
    let service_uid = rustix::process::geteuid().as_raw();
    let runner_gid = rustix::process::getegid().as_raw();
    let broker_signer: Arc<dyn Signer> = Arc::new(Keypair::from_seed(&[3; 32]));
    let trusted_broker = broker_signer
        .public_key()
        .unwrap_or_else(|error| panic!("signing identity: {error}"));
    let endpoint = BrokerPrivilegedAuditEndpoint::bind(
        BrokerPrivilegedAuditEndpointConfig {
            socket_path: socket_path.clone(),
            trusted_service_uid: service_uid,
            authorized_runner_uid: service_uid,
            authorized_runner_gid: runner_gid,
            read_timeout_ms: 2_000,
            write_timeout_ms: 2_000,
            authorization_lifetime_seconds: 60,
            deployment_id: "test-deployment".to_string(),
            broker_instance_id: "test-broker-instance".to_string(),
            tenant_scope: "tenant-a".to_string(),
            runner_id: "test-enterprise-runner".to_string(),
        },
        broker_signer,
        Arc::new(AuthorityOutageAuditHandler),
    )
    .test_expect("bind privileged audit endpoint");
    let server = thread::spawn(move || endpoint.try_serve_one());

    let mut stream = UnixStream::connect(&socket_path).test_expect("connect privileged audit");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .test_expect("privileged audit client read timeout");
    let open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-authority-outage-146".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request,
        reference_head,
        reference_body,
        &reference_precommitment,
    )
    .test_expect("construct privileged audit open request");
    write_privileged_audit_open_frame(&mut stream, &open)
        .test_expect("write privileged audit open request");
    let challenge = read_privileged_audit_challenge_frame(
        &mut stream,
        &trusted_broker,
        &reference_precommitment,
    )
    .test_expect("read runner-bound privileged audit challenge");
    let runner_authorization = crate::audit::SignedBrokerAuditRunnerAuthorization::sign(
        challenge.body.runner_authorization_body.clone(),
        fixture.audit_runner.as_ref(),
    )
    .test_expect("sign privileged audit runner authorization");
    let commit = BrokerPrivilegedAuditCommitRequest {
        schema: BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA.to_string(),
        session_nonce: challenge.body.session_nonce.clone(),
        session_commitment_sha256: challenge.body.session_commitment_sha256.clone(),
        runner_authorization,
        governed_admin_authorization: vec![1],
    };
    write_privileged_audit_commit_frame(&mut stream, &commit, &challenge, &trusted_broker)
        .test_expect("write privileged audit commit");
    let outcome = server
        .join()
        .test_expect("join privileged audit server")
        .test_expect("an authority outage must not end the audit endpoint");
    assert_eq!(
        outcome,
        Some(BrokerPrivilegedAuditServeOutcome::SessionFailed {
            diagnostic_code: "authority_unavailable"
        })
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_credential_store_fault_during_an_audit_ends_the_audit_endpoint() {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use crate::privileged_audit::{
        read_privileged_audit_challenge_frame, write_privileged_audit_commit_frame,
        write_privileged_audit_open_frame, BrokerPrivilegedAuditCommitRequest,
        BrokerPrivilegedAuditEndpoint, BrokerPrivilegedAuditEndpointConfig,
        BrokerPrivilegedAuditOpenRequest, BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA,
    };

    let fixture = durable_secret_fixture();
    let secret_database = fixture
        .secret_database
        .clone()
        .test_expect("durable secret database");
    let (request, _trusted) = execution(&fixture, 147, 1);
    let (reference_head, reference_body) = audit_reference_parts(&fixture, &request, true);
    let reference_precommitment =
        crate::audit::BrokerAuditReferencePrecommitment::generate(&reference_head, &reference_body)
            .test_expect("runner reference precommitment");
    let directory = crate::private_tempdir().test_expect("privileged audit socket directory");
    let socket_path = directory.path().join("privileged-audit").join("audit.sock");
    let service_uid = rustix::process::geteuid().as_raw();
    let runner_gid = rustix::process::getegid().as_raw();
    let broker_signer: Arc<dyn Signer> = Arc::new(Keypair::from_seed(&[3; 32]));
    let trusted_broker = broker_signer
        .public_key()
        .unwrap_or_else(|error| panic!("signing identity: {error}"));
    let endpoint = BrokerPrivilegedAuditEndpoint::bind(
        BrokerPrivilegedAuditEndpointConfig {
            socket_path: socket_path.clone(),
            trusted_service_uid: service_uid,
            authorized_runner_uid: service_uid,
            authorized_runner_gid: runner_gid,
            read_timeout_ms: 2_000,
            write_timeout_ms: 2_000,
            authorization_lifetime_seconds: 60,
            deployment_id: "test-deployment".to_string(),
            broker_instance_id: "test-broker-instance".to_string(),
            tenant_scope: "tenant-a".to_string(),
            runner_id: "test-enterprise-runner".to_string(),
        },
        broker_signer,
        Arc::new(SocketAuditHandler {
            service: Arc::clone(&fixture.service),
            admin: Arc::clone(&fixture.audit_admin),
            trusted_runner: fixture.audit_runner_key.clone(),
        }),
    )
    .test_expect("bind privileged audit endpoint");
    rusqlite::Connection::open(&secret_database)
        .test_expect("own temporary database")
        .execute_batch("DROP TABLE chio_encrypted_blob_references;")
        .test_expect("actual durable schema fault");
    let server = thread::spawn(move || endpoint.try_serve_one());

    let mut stream = UnixStream::connect(&socket_path).test_expect("connect privileged audit");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .test_expect("privileged audit client read timeout");
    let open = BrokerPrivilegedAuditOpenRequest::new(
        "audit-socket-credential-store-147".to_string(),
        "pre-broker-provider-observation".to_string(),
        "combined-authority".to_string(),
        request,
        reference_head,
        reference_body,
        &reference_precommitment,
    )
    .test_expect("construct privileged audit open request");
    write_privileged_audit_open_frame(&mut stream, &open)
        .test_expect("write privileged audit open request");
    let challenge = read_privileged_audit_challenge_frame(
        &mut stream,
        &trusted_broker,
        &reference_precommitment,
    )
    .test_expect("read runner-bound privileged audit challenge");
    let runner_authorization = crate::audit::SignedBrokerAuditRunnerAuthorization::sign(
        challenge.body.runner_authorization_body.clone(),
        fixture.audit_runner.as_ref(),
    )
    .test_expect("sign privileged audit runner authorization");
    let governed_intent = crate::audit::broker_audit_governed_intent_for_runner_authorization(
        &runner_authorization,
        &fixture.audit_runner_key,
    )
    .test_expect("derive privileged audit governed intent");
    let admin = governed_audit_authorization(&fixture, &governed_intent);
    let commit = BrokerPrivilegedAuditCommitRequest {
        schema: BROKER_PRIVILEGED_AUDIT_COMMIT_SCHEMA.to_string(),
        session_nonce: challenge.body.session_nonce.clone(),
        session_commitment_sha256: challenge.body.session_commitment_sha256.clone(),
        runner_authorization,
        governed_admin_authorization: admin.as_bytes().to_vec(),
    };
    write_privileged_audit_commit_frame(&mut stream, &commit, &challenge, &trusted_broker)
        .test_expect("write privileged audit commit");
    let error = match server.join().test_expect("join privileged audit server") {
        Err(error) => error,
        Ok(outcome) => {
            panic!("a credential-store fault must end the audit endpoint, served {outcome:?}")
        }
    };
    assert!(matches!(error, BrokerError::CredentialStorage(_)));
    assert_eq!(error.diagnostic_code(), "storage");
    let mut source = std::error::Error::source(&error);
    let mut native = None;
    while let Some(cause) = source {
        if let Some(store) = cause.downcast_ref::<chio_store_sqlite::BlobStoreError>() {
            native = Some(store);
            break;
        }
        source = cause.source();
    }
    assert!(
        matches!(native, Some(chio_store_sqlite::BlobStoreError::Sqlite(_))),
        "native credential-store cause was discarded"
    );
}

#[test]
fn audit_comparison_is_exact_non_dispatching_non_accounting_and_secret_free() {
    let fixture = fixture(1, false, false);
    let (request, trusted) = execution(&fixture, 140, 1);
    let (matching_reference, matching_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    let reference_debug = format!("{matching_reference:?}");
    let canary = std::str::from_utf8(&fixture.canary).test_expect("credential canary UTF-8");
    assert!(!reference_debug.contains(canary));
    assert!(reference_debug.contains("<redacted>"));
    let (matching_runner, matching_admin, matching_signed_runner) = authorized_audit(
        &fixture,
        &request,
        &matching_reference,
        "audit-exact-140",
        20,
    );

    let matching = fixture
        .service
        .audit_compare_outbound_request(
            &request,
            matching_reference,
            matching_runner,
            &matching_admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect("matching audit comparison");
    let (mismatching_reference, mismatching_precommitment) =
        audit_reference_for_execution(&fixture, &request, false);
    let (mismatching_runner, mismatching_admin, mismatching_signed_runner) = authorized_audit(
        &fixture,
        &request,
        &mismatching_reference,
        "audit-mismatch-140",
        20,
    );
    let mismatching = fixture
        .service
        .audit_compare_outbound_request(
            &request,
            mismatching_reference,
            mismatching_runner,
            &mismatching_admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect("mismatching audit comparison");

    assert!(matching.body.projections_equal);
    assert_eq!(
        matching.body.broker_outbound_projection_commitment_sha256,
        matching
            .body
            .reference_outbound_projection_commitment_sha256
    );
    assert!(!mismatching.body.projections_equal);
    assert_ne!(
        mismatching
            .body
            .broker_outbound_projection_commitment_sha256,
        mismatching
            .body
            .reference_outbound_projection_commitment_sha256
    );
    assert_eq!(matching.body.network_dispatch_count, 0);
    assert_eq!(matching.body.accounting_mutation_count, 0);
    assert!(!matching.body.raw_credential_returned);

    crate::audit::verify_broker_audit_evidence(
        crate::audit::BrokerAuditEvidenceBundle {
            comparison: &matching.comparison,
            runner_authorization: &matching_signed_runner,
            admin_authorization: &matching_admin,
            authority: matching.authority_evidence(),
        },
        crate::audit::BrokerAuditExpectedContext {
            request: &request,
            audit_id: "audit-exact-140",
            reference_source: "pre-broker-provider-observation",
            reference_precommitment: &matching_precommitment,
            revocation_authority_domain: "combined-authority",
            trust: audit_trust(&fixture),
            not_before_unix_seconds: 19,
            expires_at_unix_seconds: 21,
        },
    )
    .test_expect("verify matching comparison");
    crate::audit::verify_broker_audit_evidence(
        crate::audit::BrokerAuditEvidenceBundle {
            comparison: &mismatching.comparison,
            runner_authorization: &mismatching_signed_runner,
            admin_authorization: &mismatching_admin,
            authority: mismatching.authority_evidence(),
        },
        crate::audit::BrokerAuditExpectedContext {
            request: &request,
            audit_id: "audit-mismatch-140",
            reference_source: "pre-broker-provider-observation",
            reference_precommitment: &mismatching_precommitment,
            revocation_authority_domain: "combined-authority",
            trust: audit_trust(&fixture),
            not_before_unix_seconds: 19,
            expires_at_unix_seconds: 21,
        },
    )
    .test_expect("verify mismatching comparison");
    for comparison in [&matching, &mismatching] {
        let canonical = comparison
            .canonical_bytes()
            .test_expect("canonical audit comparison");
        let canonical_text =
            std::str::from_utf8(&canonical).test_expect("canonical comparison UTF-8");
        let debug = format!("{comparison:?}");
        assert!(!canonical_text.contains(canary));
        assert!(!canonical_text.contains("Bearer "));
        assert!(!canonical_text.contains("authorization"));
        assert!(!debug.contains(canary));
        assert!(!debug.contains("Bearer "));
        assert!(!debug.contains("\"authorization\""));
    }

    assert!(fixture
        .observed_authorizations
        .lock()
        .test_expect("observed authorization lock")
        .is_empty());
    assert_eq!(fixture.resolver_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.live_authority_calls.load(Ordering::SeqCst), 4);
    assert_eq!(fixture.authority.captured_count(), 0);
    let authority_state = fixture
        .authority
        .state
        .lock()
        .test_expect("audit authority state");
    assert!(authority_state.holds.is_empty());
    assert!(authority_state.quotas.is_empty());
    assert!(authority_state.hold_quotas.is_empty());
    drop(authority_state);
    assert!(fixture
        .service
        .retained_prepared_dispatch_keys()
        .test_expect("retained prepared dispatches")
        .is_empty());
    assert!(fixture
        .receipts
        .lock()
        .test_expect("audit receipt lock")
        .is_empty());
    let registration = test_attempt_registration(
        &request,
        &trusted.admission_operation_id,
        &trusted.quotas,
        &trusted.authority_metadata_digest,
        &trusted.revocation_authority_domain,
    );
    assert!(fixture
        .attempts
        .load_attempt(&registration.ids.attempt_id)
        .test_expect("load audit attempt")
        .is_none());

    let mut unsafe_claim = matching;
    unsafe_claim.comparison.body.network_dispatch_count = 1;
    assert_authorization_denied(
crate::audit::verify_broker_audit_comparison(
        &unsafe_claim.comparison,
        &fixture.audit_receipt_signer,
    ),
"broker audit comparison body is invalid: broker request is invalid: broker audit comparison safety claims are inconsistent",
);
}

#[test]
fn audit_evidence_verifier_recomputes_every_external_trust_binding() {
    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 143, 1);
    let (reference, reference_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    let (verified_runner, admin, signed_runner) =
        authorized_audit(&fixture, &request, &reference, "audit-evidence-143", 20);
    let completed = fixture
        .service
        .audit_compare_outbound_request(
            &request,
            reference,
            verified_runner,
            &admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect("completed audit evidence");
    verify_completed_audit(
        &completed,
        &signed_runner,
        &admin,
        completed_audit_context(
            &request,
            "audit-evidence-143",
            "pre-broker-provider-observation",
            &reference_precommitment,
            audit_trust(&fixture),
        ),
    )
    .test_expect("independently verify audit evidence");

    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "another-audit",
                "pre-broker-provider-observation",
                &reference_precommitment,
                audit_trust(&fixture),
            ),
        ),
        "broker audit runner evidence does not match the expected context",
    );
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "another-reference-source",
                &reference_precommitment,
                audit_trust(&fixture),
            ),
        ),
        "broker audit runner evidence does not match the expected context",
    );

    let wrong_authority = Keypair::from_seed(&[73; 32]).public_key();
    let mut wrong_authority_trust = audit_trust(&fixture);
    wrong_authority_trust.trusted_authority = &wrong_authority;
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "pre-broker-provider-observation",
                &reference_precommitment,
                wrong_authority_trust,
            ),
        ),
        "broker audit authority evidence uses an unexpected trust root",
    );

    let wrong_runner = Keypair::from_seed(&[74; 32]).public_key();
    let mut wrong_runner_trust = audit_trust(&fixture);
    wrong_runner_trust.trusted_runner = &wrong_runner;
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "pre-broker-provider-observation",
                &reference_precommitment,
                wrong_runner_trust,
            ),
        ),
        "broker audit runner evidence does not match the expected context",
    );

    let wrong_receipt_signer = Keypair::from_seed(&[75; 32]).public_key();
    let mut wrong_receipt_trust = audit_trust(&fixture);
    wrong_receipt_trust.receipt_signer = &wrong_receipt_signer;
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "pre-broker-provider-observation",
                &reference_precommitment,
                wrong_receipt_trust,
            ),
        ),
        &format!(
            "{} is refused: {}",
            crate::audit::BROKER_AUDIT_COMPARISON_SCHEMA,
            chio_core_types::Error::UnresolvedSigner {
                role: chio_core_types::crypto::AuthorityRole::SecretBroker
            }
        ),
    );

    let wrong_subject = Keypair::from_seed(&[76; 32]).public_key();
    let wrong_policy = crate::provision::GovernedAdminPolicy {
        trusted_approvers: vec![fixture.audit_approver.public_key()],
        subject: wrong_subject,
        threshold: 1,
        maximum_token_lifetime_seconds: 300,
    };
    let mut wrong_policy_trust = audit_trust(&fixture);
    wrong_policy_trust.governed_admin_policy = &wrong_policy;
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "pre-broker-provider-observation",
                &reference_precommitment,
                wrong_policy_trust,
            ),
        ),
        "governed admin approval subject, intent, or decision is invalid",
    );

    let mut wrong_provider_trust = audit_trust(&fixture);
    wrong_provider_trust.provider_adapter_id = "another-provider-adapter";
    assert_authorization_denied(
        verify_completed_audit(
            &completed,
            &signed_runner,
            &admin,
            completed_audit_context(
                &request,
                "audit-evidence-143",
                "pre-broker-provider-observation",
                &reference_precommitment,
                wrong_provider_trust,
            ),
        ),
        "broker audit request does not match the trusted provider configuration",
    );

    assert_authorization_denied(
        crate::audit::verify_broker_audit_evidence(
            crate::audit::BrokerAuditEvidenceBundle {
                comparison: &completed.comparison,
                runner_authorization: &signed_runner,
                admin_authorization: &admin,
                authority: crate::audit::BrokerAuditAuthorityEvidence {
                    liveness: &completed.liveness_authority_exchange,
                    revocation: &completed.liveness_authority_exchange,
                },
            },
            crate::audit::BrokerAuditExpectedContext {
                request: &request,
                audit_id: "audit-evidence-143",
                reference_source: "pre-broker-provider-observation",
                reference_precommitment: &reference_precommitment,
                revocation_authority_domain: "combined-authority",
                trust: audit_trust(&fixture),
                not_before_unix_seconds: 19,
                expires_at_unix_seconds: 21,
            },
        ),
        "broker audit revocation evidence has the wrong operation",
    );
}

#[test]
fn audit_comparison_rejects_invalid_proof_and_capability_before_secret_use() {
    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 141, 1);

    let mut invalid_proof = request.clone();
    invalid_proof.request.body.push(b'!');
    let (invalid_proof_reference, _invalid_proof_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    let (invalid_proof_runner, invalid_proof_admin, _) = authorized_audit(
        &fixture,
        &invalid_proof,
        &invalid_proof_reference,
        "audit-invalid-proof-141",
        20,
    );
    let proof_error = fixture
        .service
        .audit_compare_outbound_request(
            &invalid_proof,
            invalid_proof_reference,
            invalid_proof_runner,
            &invalid_proof_admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect_err("changed request must invalidate the proof");
    assert!(matches!(proof_error, BrokerError::AuthorizationDenied(_)));

    let mut invalid_capability = request.clone();
    invalid_capability.capability.body.provider_adapter_version = 2;
    let (invalid_capability_reference, _invalid_capability_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    let (invalid_capability_runner, invalid_capability_admin, _) = authorized_audit(
        &fixture,
        &invalid_capability,
        &invalid_capability_reference,
        "audit-invalid-capability-141",
        20,
    );
    let capability_error = fixture
        .service
        .audit_compare_outbound_request(
            &invalid_capability,
            invalid_capability_reference,
            invalid_capability_runner,
            &invalid_capability_admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect_err("changed capability must invalidate its signature");
    assert!(matches!(
        capability_error,
        BrokerError::AuthorizationDenied(_)
    ));

    assert_eq!(fixture.live_authority_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.resolver_calls.load(Ordering::SeqCst), 0);
    assert!(fixture
        .observed_authorizations
        .lock()
        .test_expect("observed authorization lock")
        .is_empty());
    assert_eq!(fixture.authority.captured_count(), 0);
    assert!(fixture
        .authority
        .state
        .lock()
        .test_expect("audit authority state")
        .holds
        .is_empty());
    assert!(fixture
        .service
        .retained_prepared_dispatch_keys()
        .test_expect("retained prepared dispatches")
        .is_empty());
    assert!(fixture
        .receipts
        .lock()
        .test_expect("audit receipt lock")
        .is_empty());
}

#[test]
fn audit_comparison_requires_exact_runner_and_durable_one_shot_governance() {
    let fixture = fixture(1, false, false);
    let (request, _trusted) = execution(&fixture, 142, 1);
    let (reference, _reference_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    let (verified_runner, admin, signed_runner) =
        authorized_audit(&fixture, &request, &reference, "audit-governed-142", 20);
    let governed_intent = verified_runner.governed_intent_sha256().to_string();

    let (wrong_reference, _wrong_reference_precommitment) =
        audit_reference_for_execution(&fixture, &request, true);
    assert_authorization_denied(
        crate::audit::verify_broker_audit_runner_authorization(
            &signed_runner,
            &request,
            &wrong_reference,
            crate::audit::BrokerAuditRunnerTrust {
                deployment_id: "test-deployment",
                broker_instance_id: "test-broker-instance",
                tenant_scope: "tenant-a",
                runner_id: "test-enterprise-runner",
                trusted_runner: &fixture
                    .audit_runner
                    .public_key()
                    .unwrap_or_else(|error| panic!("signing identity: {error}")),
            },
            20,
        ),
        "broker audit runner authorization is stale, untrusted, or rebound",
    );
    let wrong_runner = Keypair::from_seed(&[64; 32]).public_key();
    assert_authorization_denied(
        crate::audit::verify_broker_audit_runner_authorization(
            &signed_runner,
            &request,
            &reference,
            crate::audit::BrokerAuditRunnerTrust {
                deployment_id: "test-deployment",
                broker_instance_id: "test-broker-instance",
                tenant_scope: "tenant-a",
                runner_id: "test-enterprise-runner",
                trusted_runner: &wrong_runner,
            },
            20,
        ),
        "broker audit runner authorization is stale, untrusted, or rebound",
    );

    fixture
        .service
        .audit_compare_outbound_request(
            &request,
            reference,
            verified_runner,
            &admin,
            fixture.audit_admin.as_ref(),
            20,
        )
        .test_expect("governed audit comparison");
    assert!(matches!(
        fixture
            .audit_admin
            .authorize_intent_digest(&admin, &governed_intent),
        Err(BrokerError::AuthorizationDenied(_))
    ));

    let reopened = GovernedAdminAuthorizer::open(
        &fixture.audit_admin_path,
        crate::provision::GovernedAdminPolicy {
            trusted_approvers: vec![fixture.audit_approver.public_key()],
            subject: fixture.audit_subject.clone(),
            threshold: 1,
            maximum_token_lifetime_seconds: 300,
        },
        fixture
            .service
            .receipt_signer
            .public_key()
            .unwrap_or_else(|error| panic!("signing identity: {error}")),
        Arc::new(trusted_time::FixedClock::new(20)),
    )
    .test_expect("reopen audit replay store");
    assert!(matches!(
        reopened.authorize_intent_digest(&admin, &governed_intent),
        Err(BrokerError::AuthorizationDenied(_))
    ));
    assert_eq!(fixture.resolver_calls.load(Ordering::SeqCst), 0);
    assert!(fixture
        .observed_authorizations
        .lock()
        .test_expect("observed authorization lock")
        .is_empty());
}
