use super::*;

fn cluster_text() -> String {
    config(&format!(
        "{}{}",
        reader(),
        peer(NODE_B, &test_node_keypair(NODE_B), REPLICA_SCOPES)
    ))
}

#[test]
fn cluster_pins_are_mandatory_canonical_public_keys() {
    let text = cluster_text();
    let local = test_node_keypair(SELF_NODE).public_key();
    let remote = test_node_keypair(NODE_B).public_key();
    let local_pin = local.to_text();
    let remote_pin = remote.to_text();
    for pin in [&local_pin, &remote_pin] {
        assert!(pin.starts_with("pk1."));
        assert_eq!(pin.len(), 3460);
    }
    let missing = text.replace(&format!("node_public_key = \"{local_pin}\"\n"), "");
    assert_eq!(refusal(&missing), TrustAccessError::ClusterIdentityRequired);
    for (key, expected) in [
        (local, TrustAccessError::InvalidNodeSigner),
        (remote, TrustAccessError::InvalidPeerKey(NODE_B.to_string())),
    ] {
        let pin = key.to_text();
        for bad in [
            "a1".repeat(32),
            hex::encode(key.as_bytes()),
            key.id().to_hex(),
            format!(" {pin}"),
            format!("{pin}="),
            pin.replacen("pk1.", "pk0.", 1),
        ] {
            assert_eq!(refusal(&text.replace(&pin, &bad)), expected);
        }
    }
}

#[test]
fn configured_local_pin_must_match_the_live_cluster_peer_role() {
    let local = test_node_keypair(SELF_NODE);
    let text = cluster_text();
    let wrong_pin = text.replace(
        &local.public_key().to_text(),
        &test_node_keypair(NODE_C).public_key().to_text(),
    );
    let wrong_role =
        chio_core::RoleSigner::new(chio_core::AuthorityRole::Receipt, Arc::new(local.clone()));
    for (config_text, signer) in [
        (&wrong_pin, test_peer_role(&local)),
        (&text, wrong_role),
        (&text, test_peer_role(&test_node_keypair(NODE_B))),
    ] {
        let config = TrustAccessConfig::from_toml_str(config_text).test_unwrap();
        assert!(matches!(
            TrustAccess::from_parts(config, Some(signer)),
            Err(TrustAccessError::InvalidNodeSigner)
        ));
    }

    let config = TrustAccessConfig::from_toml_str(&text).test_unwrap();
    let sender = TrustAccess::from_parts(config, Some(test_peer_role(&local))).test_unwrap();
    let target = status_target();
    let (header, bytes) = sender
        .seal_peer_request(NODE_B, &target, &fresh_nonce(), ISSUED_AT, None)
        .test_unwrap();
    assert_eq!(header, SELF_NODE);
    let (envelope, body) = PeerEnvelope::decode(&bytes).test_unwrap();
    assert_eq!(body, target.body);
    let receiver = test_access_with_cluster("receiver-secret", &[], Some(NODE_B), &[SELF_NODE]);
    receiver
        .peers()
        .verify(
            &header,
            &envelope,
            &target,
            ISSUED_AT,
            Scope::ClusterReplicate,
            &nonce_cache(),
        )
        .test_unwrap();
}

#[test]
fn peer_header_cannot_use_a_normalized_alias_of_an_enrolled_node() {
    let config = TrustAccessConfig::from_toml_str(&cluster_text()).test_unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(CLUSTER_NODE_ID_HEADER, HeaderValue::from_static(NODE_B));
    assert_eq!(config.peers.precheck(&headers).test_unwrap(), NODE_B);
    headers.insert(
        CLUSTER_NODE_ID_HEADER,
        HeaderValue::from_str(&format!("{NODE_B}/")).test_unwrap(),
    );
    assert_eq!(
        config.peers.precheck(&headers).test_unwrap_err(),
        PeerAuthError::Unauthenticated
    );
}

#[test]
fn peer_signature_requires_canonical_sig1_before_nonce_admission() {
    let key = test_node_keypair(NODE_B);
    let access = peer_access(NODE_B, &key, REPLICA_SCOPES);
    let target = status_target();
    let sealed = sealed_peer_request(&key, NODE_B, &target, ISSUED_AT, None);
    let signature = &sealed.envelope.signature;
    let nonces = nonce_cache();
    for bad in [
        LEGACY_PEER_SIGNATURE.to_string(),
        format!(" {signature}"),
        format!("{signature}="),
        signature.replacen("sig1.", "sig0.", 1),
        signature.trim_start_matches("sig1.").to_string(),
    ] {
        let edited = sealed.edited(|envelope| envelope.signature = bad);
        assert_eq!(
            PeerEnvelope::decode(&edited.bytes).test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
        assert_eq!(
            verify_sealed(&access, &edited, &target, ISSUED_AT, &nonces).test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
    }
    verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonces).test_unwrap();
}

#[test]
fn peer_time_is_an_unsigned_json_safe_integer_on_both_boundaries() {
    const MAX_TIME: i64 = (1_i64 << 53) - 1;
    let key = test_node_keypair(NODE_B);
    let signer = test_peer_signer(&key);
    let target = status_target();
    let seal = |issued_at| {
        seal_cluster_peer_request(
            &signer,
            &PeerAddressing {
                deployment: DEPLOYMENT,
                sender: NODE_B,
                recipient: SELF_NODE,
            },
            &target,
            &fresh_nonce(),
            issued_at,
            None,
        )
    };
    for valid in [0, MAX_TIME] {
        let bytes = seal(valid).test_unwrap();
        assert_eq!(
            PeerEnvelope::decode(&bytes).test_unwrap().0.issued_at,
            valid
        );
    }

    let access = peer_access(NODE_B, &key, REPLICA_SCOPES);
    let sealed = sealed_peer_request(&key, NODE_B, &target, ISSUED_AT, None);
    let nonces = nonce_cache();
    for invalid in [-1, MAX_TIME + 1] {
        assert!(matches!(
            seal(invalid),
            Err(TrustAccessError::SignaturePayload(_))
        ));
        let edited = sealed.edited(|envelope| envelope.issued_at = invalid);
        assert_eq!(
            PeerEnvelope::decode(&edited.bytes).test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
        assert_eq!(
            verify_sealed(&access, &edited, &target, ISSUED_AT, &nonces).test_unwrap_err(),
            PeerAuthError::Unauthenticated
        );
    }
    verify_sealed(&access, &sealed, &target, ISSUED_AT, &nonces).test_unwrap();
}
