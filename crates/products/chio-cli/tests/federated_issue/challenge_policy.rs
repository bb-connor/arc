use super::*;

#[test]
fn trust_service_federated_issue_consumes_challenge_bound_passport_response() {
    if skip_when_loopback_bind_denied(
        "trust_service_federated_issue_consumes_challenge_bound_passport_response",
    ) {
        return;
    }

    let dir = unique_path("chio-cli-federated-issue", "");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let receipt_db_path = dir.join("receipts.sqlite3");
    let revocation_db_path = dir.join("revocations.sqlite3");
    let authority_seed_path = dir.join("authority-seed.txt");
    let budget_db_path = dir.join("budgets.sqlite3");
    let passport_path = dir.join("passport.json");
    let issuer_seed_path = dir.join("issuer-seed.txt");
    let holder_seed_path = dir.join("holder-seed.txt");
    let verifier_policy_path = dir.join("verifier-policy.yaml");
    let challenge_path = dir.join("challenge.json");
    let response_path = dir.join("presentation-response.json");
    let capability_policy_path = dir.join("capability-policy.yaml");
    let delegation_policy_capability_path = dir.join("delegation-capability-policy.yaml");
    let delegation_policy_path = dir.join("delegation-policy.json");

    let subject_kp = Keypair::generate();
    write_private_file(&holder_seed_path, format!("{}\n", subject_kp.seed_hex()))
        .expect("write holder seed");
    let subject_hex = seed_subject_history(&receipt_db_path, &budget_db_path, &subject_kp);
    create_passport(
        &receipt_db_path,
        &budget_db_path,
        &subject_hex,
        &passport_path,
        &issuer_seed_path,
    );

    let passport: serde_json::Value =
        serde_json::from_slice(&fs::read(&passport_path).expect("read passport"))
            .expect("parse passport");
    let issuer_did = passport["credentials"][0]["issuer"]
        .as_str()
        .expect("issuer did");
    let composite_score = passport["credentials"][0]["credentialSubject"]["metrics"]
        ["composite_score"]["value"]
        .as_f64()
        .expect("composite score");
    fs::write(
        &verifier_policy_path,
        format!(
            "issuerAllowlist:\n  - \"{issuer_did}\"\nminCompositeScore: {}\nminReceiptCount: 2\nminLineageRecords: 1\n",
            (composite_score - 0.01).max(0.0)
        ),
    )
    .expect("write verifier policy");

    let listen = reserve_listen_addr();
    let base_url = format!("http://{listen}");
    let service_token = "federated-issue-token";
    create_challenge(&challenge_path, &base_url, Some(&verifier_policy_path));
    create_challenge_response(
        &passport_path,
        &challenge_path,
        &holder_seed_path,
        &response_path,
    );
    write_single_capability_policy(&capability_policy_path);
    write_capability_policy(
        &delegation_policy_capability_path,
        900,
        &[
            ("filesystem", "read_file", "read"),
            ("filesystem", "write_file", "invoke"),
        ],
    );
    create_federated_delegation_policy(
        &delegation_policy_path,
        &authority_seed_path,
        "local-org",
        "remote-org",
        &base_url,
        &delegation_policy_capability_path,
        None,
    );

    let _service = spawn_trust_service(
        listen,
        &base_url,
        service_token,
        &receipt_db_path,
        &revocation_db_path,
        &authority_seed_path,
        &budget_db_path,
        None,
    );

    let client = Client::builder().build().expect("build reqwest client");
    wait_for_trust_service(&client, &base_url);

    let output = Command::new(env!("CARGO_BIN_EXE_chio"))
        .current_dir(workspace_root())
        .args([
            "--json",
            "--control-url",
            &base_url,
            "--control-token",
            service_token,
            "trust",
            "federated-issue",
            "--presentation-response",
            response_path.to_str().expect("response path"),
            "--challenge",
            challenge_path.to_str().expect("challenge path"),
            "--capability-policy",
            capability_policy_path
                .to_str()
                .expect("capability policy path"),
            "--delegation-policy",
            delegation_policy_path
                .to_str()
                .expect("delegation policy path"),
        ])
        .output()
        .expect("run trust federated-issue");

    assert!(
        output.status.success(),
        "chio trust federated-issue failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let body: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse federated issue output");
    assert_eq!(body["subject"], passport["subject"]);
    assert_eq!(body["subjectPublicKey"], subject_hex);
    assert_eq!(body["verification"]["accepted"], true);
    assert_eq!(body["verification"]["verifier"], base_url);
    assert_eq!(body["capability"]["subject"], subject_hex);
    let delegation_anchor = body["delegationAnchorCapabilityId"]
        .as_str()
        .expect("delegation anchor capability id");
    assert_eq!(
        body["capability"]["scope"]["grants"][0]["tool_name"],
        "read_file"
    );

    let chain_response = client
        .get(format!(
            "{base_url}/v1/lineage/{}/chain",
            body["capability"]["id"].as_str().expect("capability id")
        ))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {service_token}"),
        )
        .send()
        .expect("request lineage chain");
    assert_eq!(chain_response.status(), reqwest::StatusCode::OK);
    let chain: serde_json::Value = chain_response.json().expect("parse lineage chain");
    let chain = chain.as_array().expect("lineage chain array");
    assert_eq!(
        chain.len(),
        2,
        "expected delegation anchor plus issued capability"
    );
    assert_eq!(chain[0]["capability_id"], delegation_anchor);
    assert_eq!(chain[0]["delegation_depth"], 0);
    assert_eq!(chain[1]["capability_id"], body["capability"]["id"]);
    assert_eq!(chain[1]["parent_capability_id"], delegation_anchor);
    assert_eq!(chain[1]["delegation_depth"], 1);
    let authority_seed = fs::read_to_string(&authority_seed_path).expect("read authority seed");
    let authority_public_key = Keypair::from_seed_hex(authority_seed.trim())
        .expect("authority keypair")
        .public_key()
        .to_hex();
    assert_eq!(chain[0]["issuer_key"], authority_public_key);
}

#[test]
fn trust_service_federated_issue_requires_embedded_or_stored_verifier_policy() {
    if skip_when_loopback_bind_denied(
        "trust_service_federated_issue_requires_embedded_or_stored_verifier_policy",
    ) {
        return;
    }

    let dir = unique_path("chio-cli-federated-issue-no-policy", "");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let receipt_db_path = dir.join("receipts.sqlite3");
    let revocation_db_path = dir.join("revocations.sqlite3");
    let authority_seed_path = dir.join("authority-seed.txt");
    let budget_db_path = dir.join("budgets.sqlite3");
    let passport_path = dir.join("passport.json");
    let issuer_seed_path = dir.join("issuer-seed.txt");
    let holder_seed_path = dir.join("holder-seed.txt");
    let challenge_path = dir.join("challenge.json");
    let response_path = dir.join("presentation-response.json");
    let capability_policy_path = dir.join("capability-policy.yaml");

    let subject_kp = Keypair::generate();
    write_private_file(&holder_seed_path, format!("{}\n", subject_kp.seed_hex()))
        .expect("write holder seed");
    let subject_hex = seed_subject_history(&receipt_db_path, &budget_db_path, &subject_kp);
    create_passport(
        &receipt_db_path,
        &budget_db_path,
        &subject_hex,
        &passport_path,
        &issuer_seed_path,
    );

    let listen = reserve_listen_addr();
    let base_url = format!("http://{listen}");
    let service_token = "federated-issue-no-policy-token";
    create_challenge(&challenge_path, &base_url, None);
    create_challenge_response(
        &passport_path,
        &challenge_path,
        &holder_seed_path,
        &response_path,
    );
    write_single_capability_policy(&capability_policy_path);

    let _service = spawn_trust_service(
        listen,
        &base_url,
        service_token,
        &receipt_db_path,
        &revocation_db_path,
        &authority_seed_path,
        &budget_db_path,
        None,
    );

    let client = Client::builder().build().expect("build reqwest client");
    wait_for_trust_service(&client, &base_url);

    let output = Command::new(env!("CARGO_BIN_EXE_chio"))
        .current_dir(workspace_root())
        .args([
            "--control-url",
            &base_url,
            "--control-token",
            service_token,
            "trust",
            "federated-issue",
            "--presentation-response",
            response_path.to_str().expect("response path"),
            "--challenge",
            challenge_path.to_str().expect("challenge path"),
            "--capability-policy",
            capability_policy_path
                .to_str()
                .expect("capability policy path"),
        ])
        .output()
        .expect("run trust federated-issue");

    assert!(
        !output.status.success(),
        "federated issue should fail without embedded or stored verifier policy"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("embedded or stored verifier policy"),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn trust_service_federated_issue_rejects_scope_outside_delegation_policy() {
    if skip_when_loopback_bind_denied(
        "trust_service_federated_issue_rejects_scope_outside_delegation_policy",
    ) {
        return;
    }

    let dir = unique_path("chio-cli-federated-issue-scope-deny", "");
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let receipt_db_path = dir.join("receipts.sqlite3");
    let revocation_db_path = dir.join("revocations.sqlite3");
    let authority_seed_path = dir.join("authority-seed.txt");
    let budget_db_path = dir.join("budgets.sqlite3");
    let passport_path = dir.join("passport.json");
    let issuer_seed_path = dir.join("issuer-seed.txt");
    let holder_seed_path = dir.join("holder-seed.txt");
    let verifier_policy_path = dir.join("verifier-policy.yaml");
    let challenge_path = dir.join("challenge.json");
    let response_path = dir.join("presentation-response.json");
    let child_capability_policy_path = dir.join("child-capability-policy.yaml");
    let delegation_capability_policy_path = dir.join("delegation-capability-policy.yaml");
    let delegation_policy_path = dir.join("delegation-policy.json");

    let subject_kp = Keypair::generate();
    write_private_file(&holder_seed_path, format!("{}\n", subject_kp.seed_hex()))
        .expect("write holder seed");
    let subject_hex = seed_subject_history(&receipt_db_path, &budget_db_path, &subject_kp);
    create_passport(
        &receipt_db_path,
        &budget_db_path,
        &subject_hex,
        &passport_path,
        &issuer_seed_path,
    );

    let passport: serde_json::Value =
        serde_json::from_slice(&fs::read(&passport_path).expect("read passport"))
            .expect("parse passport");
    let issuer_did = passport["credentials"][0]["issuer"]
        .as_str()
        .expect("issuer did");
    let composite_score = passport["credentials"][0]["credentialSubject"]["metrics"]
        ["composite_score"]["value"]
        .as_f64()
        .expect("composite score");
    fs::write(
        &verifier_policy_path,
        format!(
            "issuerAllowlist:\n  - \"{issuer_did}\"\nminCompositeScore: {}\nminReceiptCount: 2\nminLineageRecords: 1\n",
            (composite_score - 0.01).max(0.0)
        ),
    )
    .expect("write verifier policy");

    let listen = reserve_listen_addr();
    let base_url = format!("http://{listen}");
    let service_token = "federated-issue-scope-token";
    create_challenge(&challenge_path, &base_url, Some(&verifier_policy_path));
    create_challenge_response(
        &passport_path,
        &challenge_path,
        &holder_seed_path,
        &response_path,
    );
    write_capability_policy(
        &child_capability_policy_path,
        300,
        &[
            ("filesystem", "read_file", "read"),
            ("filesystem", "write_file", "invoke"),
        ],
    );
    write_single_capability_policy(&delegation_capability_policy_path);
    create_federated_delegation_policy(
        &delegation_policy_path,
        &authority_seed_path,
        "local-org",
        "remote-org",
        &base_url,
        &delegation_capability_policy_path,
        None,
    );

    let _service = spawn_trust_service(
        listen,
        &base_url,
        service_token,
        &receipt_db_path,
        &revocation_db_path,
        &authority_seed_path,
        &budget_db_path,
        None,
    );

    let client = Client::builder().build().expect("build reqwest client");
    wait_for_trust_service(&client, &base_url);

    let output = Command::new(env!("CARGO_BIN_EXE_chio"))
        .current_dir(workspace_root())
        .args([
            "--control-url",
            &base_url,
            "--control-token",
            service_token,
            "trust",
            "federated-issue",
            "--presentation-response",
            response_path.to_str().expect("response path"),
            "--challenge",
            challenge_path.to_str().expect("challenge path"),
            "--capability-policy",
            child_capability_policy_path
                .to_str()
                .expect("child capability policy path"),
            "--delegation-policy",
            delegation_policy_path
                .to_str()
                .expect("delegation policy path"),
        ])
        .output()
        .expect("run trust federated-issue");

    assert!(
        !output.status.success(),
        "federated issue should fail when requested scope exceeds delegation policy"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("delegation policy ceiling"),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
