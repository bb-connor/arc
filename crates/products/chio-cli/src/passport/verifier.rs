use super::*;

pub(crate) fn cmd_passport_policy_create(
    args: PassportPolicyCreateArgs<'_>,
) -> Result<(), CliError> {
    let PassportPolicyCreateArgs {
        output,
        policy_id,
        verifier,
        signing_seed_file,
        policy_path,
        expires_at,
        verifier_policies_file,
        pins,
        json_output,
        control_url,
        control_token,
    } = args;
    let now = unix_now()?;
    let signer = crate::load_schema_role_signer(
        signing_seed_file,
        chio_credentials::PASSPORT_VERIFIER_POLICY_SCHEMA,
    )?;
    let policy = load_passport_verifier_policy(policy_path, pins)?;
    let document = create_signed_passport_verifier_policy(
        &signer, policy_id, verifier, now, expires_at, policy,
    )?;

    ensure_parent_dir(output)?;
    fs::write(output, serde_json::to_vec_pretty(&document)?)?;

    let registration = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .upsert_verifier_policy(policy_id, &document)?;
        Some(url.to_string())
    } else if let Some(path) = verifier_policies_file {
        let trusted = pins.policy_signers()?;
        VerifierPolicyRegistry::update(path, |registry| {
            registry.upsert(document.clone(), &trusted)
        })?;
        Some(path.display().to_string())
    } else {
        None
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        println!("verifier policy created");
        println!("output:            {}", output.display());
        println!("policy_id:         {}", document.body.policy_id);
        println!("verifier:          {}", document.body.verifier);
        println!("signer:            {}", document.body.signer.to_hex());
        println!("created_at:        {}", document.body.created_at);
        println!("expires_at:        {}", document.body.expires_at);
        if let Some(registration) = registration.as_deref() {
            println!("registered_in:     {registration}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_policy_verify(
    input: &Path,
    at: Option<u64>,
    pins: &PassportPinArgs,
    json_output: bool,
) -> Result<(), CliError> {
    let document = load_signed_passport_verifier_policy(input)?;
    chio_control_plane::passport_verifier::verify_trusted_passport_verifier_policy(
        &document,
        &pins.policy_signers()?,
    )?;
    ensure_signed_passport_verifier_policy_active(&document, crate::input::time::seconds_or(at)?)
        .map_err(|error| CliError::policy_error(error.to_string()))?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        println!("verifier policy verified");
        println!("policy_id:         {}", document.body.policy_id);
        println!("verifier:          {}", document.body.verifier);
        println!("signer:            {}", document.body.signer.to_hex());
        println!("created_at:        {}", document.body.created_at);
        println!("expires_at:        {}", document.body.expires_at);
    }
    Ok(())
}

pub(crate) fn cmd_passport_policy_list(
    json_output: bool,
    verifier_policies_file: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let response = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .list_verifier_policies()?
    } else {
        let path = require_verifier_policy_registry_path(verifier_policies_file)?;
        let registry = load_verifier_policy_registry_for_admin(path)?;
        VerifierPolicyListResponse {
            configured: true,
            count: registry.policies.len(),
            policies: registry.policies.into_values().collect(),
        }
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("configured: {}", response.configured);
        println!("count:      {}", response.count);
        for document in response.policies {
            println!(
                "- {} ({}) expires_at={}",
                document.body.policy_id, document.body.verifier, document.body.expires_at
            );
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_policy_get(
    policy_id: &str,
    json_output: bool,
    verifier_policies_file: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let document = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .get_verifier_policy(policy_id)?
    } else {
        let path = require_verifier_policy_registry_path(verifier_policies_file)?;
        let registry = load_verifier_policy_registry_for_admin(path)?;
        registry.get(policy_id).cloned().ok_or_else(|| {
            CliError::policy_error(format!("verifier policy `{policy_id}` was not found"))
        })?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        println!("policy_id:         {}", document.body.policy_id);
        println!("verifier:          {}", document.body.verifier);
        println!("signer:            {}", document.body.signer.to_hex());
        println!("created_at:        {}", document.body.created_at);
        println!("expires_at:        {}", document.body.expires_at);
    }
    Ok(())
}

pub(crate) fn cmd_passport_policy_upsert(
    input: &Path,
    pins: &PassportPinArgs,
    json_output: bool,
    verifier_policies_file: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let document = load_signed_passport_verifier_policy(input)?;
    let trusted = pins.policy_signers()?;
    chio_control_plane::passport_verifier::verify_trusted_passport_verifier_policy(
        &document, &trusted,
    )?;
    let saved = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .upsert_verifier_policy(&document.body.policy_id, &document)?
    } else {
        let path = require_verifier_policy_registry_path(verifier_policies_file)?;
        VerifierPolicyRegistry::update(path, |registry| {
            registry.upsert(document.clone(), &trusted)
        })?;
        document
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&saved)?);
    } else {
        println!("verifier policy upserted");
        println!("policy_id:  {}", saved.body.policy_id);
        println!("verifier:   {}", saved.body.verifier);
        println!("expires_at: {}", saved.body.expires_at);
    }
    Ok(())
}

pub(crate) fn cmd_passport_policy_delete(
    policy_id: &str,
    json_output: bool,
    verifier_policies_file: Option<&Path>,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let (deleted, configured) = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        let response = crate::trust_control::service_runtime::client::build_client(url, token)?
            .delete_verifier_policy(policy_id)?;
        (response.deleted, true)
    } else {
        let path = require_verifier_policy_registry_path(verifier_policies_file)?;
        let deleted = VerifierPolicyRegistry::update(path, |registry| {
            Ok::<_, CliError>(registry.remove(policy_id))
        })?;
        (deleted, true)
    };

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "configured": configured,
                "policyId": policy_id,
                "deleted": deleted,
            }))?
        );
    } else {
        println!("configured: {configured}");
        println!("policy_id:  {policy_id}");
        println!("deleted:    {deleted}");
    }
    Ok(())
}

/// 32 bytes from the operating-system CSPRNG as 64 lowercase hex characters.
/// A failed draw is an error; nothing substitutes other bytes.
pub(crate) fn random_hex_32() -> Result<String, CliError> {
    use chio_core_types::rng::Rng as _;
    let mut bytes = [0u8; 32];
    chio_kernel::rng::OsEntropyRng
        .fill_bytes(&mut bytes)
        .map_err(|error| CliError::cli_other_error(error.to_string()))?;
    Ok(hex::encode(bytes))
}

pub(crate) fn cmd_passport_challenge_create(
    args: PassportChallengeCreateArgs<'_>,
) -> Result<(), CliError> {
    let PassportChallengeCreateArgs {
        output,
        verifier,
        ttl_secs,
        issuers,
        max_credentials,
        policy_path,
        policy_id,
        verifier_policies_file,
        verifier_challenge_db,
        pins,
        json_output,
        control_url,
        control_token,
    } = args;
    let now = unix_now()?;
    if policy_path.is_some() && policy_id.is_some() {
        return Err(CliError::cli_other_error(
            "challenge creation accepts either --policy or --policy-id, not both".to_string(),
        ));
    }
    let challenge_response = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .create_passport_challenge(&CreatePassportChallengeRequest {
                verifier: verifier.to_string(),
                ttl_seconds: ttl_secs,
                issuers: issuers.to_vec(),
                max_credentials,
                policy_id: policy_id.map(str::to_string),
                policy: policy_path
                    .map(|path| load_passport_verifier_policy(path, pins))
                    .transpose()?,
            })?
    } else {
        let (policy_ref, policy, policy_verifier) = if let Some(policy_id) = policy_id {
            let path = require_verifier_policy_registry_path(verifier_policies_file)?;
            let registry = load_verifier_policy_registry_for_admin(path)?;
            let document = registry.active_policy(policy_id, now, &pins.policy_signers()?)?;
            (
                Some(PassportVerifierPolicyReference {
                    policy_id: document.body.policy_id.clone(),
                }),
                None,
                document.body.verifier.clone(),
            )
        } else {
            (
                None,
                policy_path
                    .map(|path| load_passport_verifier_policy(path, pins))
                    .transpose()?,
                verifier.to_string(),
            )
        };
        if policy_ref.is_some() && policy_verifier != verifier {
            return Err(CliError::policy_error(
                "stored verifier policy verifier must match --verifier".to_string(),
            ));
        }
        let challenge = create_passport_presentation_challenge_with_reference(
            chio_credentials::PassportPresentationChallengeArgs {
                verifier: verifier.to_string(),
                challenge_id: Some(random_hex_32()?),
                nonce: random_hex_32()?,
                issued_at: now,
                expires_at: crate::input::time::deadline(now, ttl_secs)?,
                options: PassportPresentationOptions {
                    issuer_allowlist: issuers.iter().cloned().collect::<BTreeSet<_>>(),
                    max_credentials,
                },
                policy_ref,
                policy,
            },
        )?;
        if let Some(path) = verifier_challenge_db {
            PassportVerifierChallengeStore::open(path)?.register(&challenge)?;
        }
        CreatePassportChallengeResponse {
            challenge,
            transport: None,
        }
    };
    let challenge = &challenge_response.challenge;

    ensure_parent_dir(output)?;
    fs::write(output, serde_json::to_vec_pretty(&challenge)?)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": output.display().to_string(),
                "verifier": challenge.verifier,
                "challengeId": challenge.challenge_id,
                "nonce": challenge.nonce,
                "expiresAt": challenge.expires_at,
                "policyId": challenge.policy_ref.as_ref().map(|reference| reference.policy_id.clone()),
                "policyEmbedded": challenge.policy.is_some(),
                "transport": challenge_response.transport,
            }))?
        );
    } else {
        println!("wrote challenge to {}", output.display());
        println!("verifier:        {}", challenge.verifier);
        if let Some(challenge_id) = challenge.challenge_id.as_deref() {
            println!("challenge_id:    {challenge_id}");
        }
        println!("nonce:           {}", challenge.nonce);
        println!("expires_at:      {}", challenge.expires_at);
        if let Some(policy_id) = challenge
            .policy_ref
            .as_ref()
            .map(|reference| reference.policy_id.as_str())
        {
            println!("policy_id:       {policy_id}");
        }
        println!("policy_embedded: {}", challenge.policy.is_some());
        if let Some(transport) = challenge_response.transport.as_ref() {
            println!("challenge_url:   {}", transport.challenge_url);
            println!("submit_url:      {}", transport.submit_url);
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_challenge_respond(
    input: &Path,
    challenge_path: Option<&Path>,
    challenge_url: Option<&str>,
    holder_seed_file: &Path,
    output: &Path,
    at: Option<u64>,
    pins: &PassportPinArgs,
    json_output: bool,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    let challenge: PassportPresentationChallenge =
        match (challenge_path, challenge_url) {
            (Some(path), None) => crate::input::json(&crate::input::read(path)?)?,
            (None, Some(url)) => fetch_json_url(EndpointSource::Operator, url)?,
            (Some(_), Some(_)) => {
                return Err(CliError::policy_error(
                    "challenge response accepts either --challenge or --challenge-url, not both"
                        .to_string(),
                ));
            }
            (None, None) => return Err(CliError::policy_error(
                "challenge response requires either --challenge <path> or --challenge-url <url>"
                    .to_string(),
            )),
        };
    // The holder signs with its own Subject seed file; the role comes from
    // the schema registry.
    let holder = crate::load_schema_role_signer(
        holder_seed_file,
        chio_credentials::PASSPORT_PRESENTATION_RESPONSE_SCHEMA,
    )?;
    let response = respond_to_passport_presentation_challenge(
        &holder,
        &passport,
        &challenge,
        &pins.issuers()?,
        crate::input::time::seconds_or(at)?,
    )?;

    ensure_parent_dir(output)?;
    fs::write(output, serde_json::to_vec_pretty(&response)?)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": output.display().to_string(),
                "subject": response.passport.subject,
                "verifier": response.challenge.verifier,
                "nonce": response.challenge.nonce,
                "credentialCount": response.passport.credentials.len(),
            }))?
        );
    } else {
        println!("wrote challenge response to {}", output.display());
        println!("subject:          {}", response.passport.subject);
        println!("verifier:         {}", response.challenge.verifier);
        println!("nonce:            {}", response.challenge.nonce);
        println!("credential_count: {}", response.passport.credentials.len());
    }
    Ok(())
}

pub(crate) fn cmd_passport_challenge_submit(
    input: &Path,
    submit_url: &str,
    json_output: bool,
) -> Result<(), CliError> {
    let presentation: PassportPresentationResponse =
        crate::input::json(&crate::input::read(input)?)?;
    let verification: chio_credentials::PassportPresentationVerification = post_json_url(
        EndpointSource::Operator,
        submit_url,
        &VerifyPassportChallengeRequest {
            presentation,
            expected_challenge: None,
        },
    )?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        println!("presentation submitted");
        println!("accepted:         {}", verification.accepted);
        println!("subject:          {}", verification.subject);
        println!("verifier:         {}", verification.verifier);
        if let Some(challenge_id) = verification.challenge_id.as_deref() {
            println!("challenge_id:     {challenge_id}");
        }
        if let Some(replay_state) = verification.replay_state.as_deref() {
            println!("replay_state:     {replay_state}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_challenge_verify(
    input: &Path,
    challenge_path: Option<&Path>,
    verifier_policies_file: Option<&Path>,
    verifier_challenge_db: Option<&Path>,
    passport_statuses_file: Option<&Path>,
    at: Option<u64>,
    pins: &PassportPinArgs,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let response: PassportPresentationResponse = crate::input::json(&crate::input::read(input)?)?;
    let expected_challenge = challenge_path
        .map(|path| -> Result<PassportPresentationChallenge, CliError> {
            Ok(crate::input::json(&crate::input::read(path)?)?)
        })
        .transpose()?;
    let now = crate::input::time::seconds_or(at)?;
    let verification = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .verify_passport_challenge(&VerifyPassportChallengeRequest {
                presentation: response,
                expected_challenge,
            })?
    } else {
        let challenge = expected_challenge.as_ref().unwrap_or(&response.challenge);
        let (resolved_policy, policy_source) =
            resolve_challenge_policy_local(challenge, verifier_policies_file, pins, now)?;
        let resolved_policy = resolved_policy.ok_or_else(|| {
            CliError::policy_error("passport verification requires a verifier policy")
        })?;
        require_passport_lifecycle_source(
            resolved_policy.require_active_lifecycle,
            passport_statuses_file,
            None,
        )?;
        let issuers = pins.issuers()?;
        let mut verification = verify_passport_presentation_response(
            &response,
            challenge,
            &resolved_policy,
            &issuers,
            now,
        )
        .map_err(|error| CliError::policy_error(error.to_string()))?;
        verification.policy_source = policy_source;
        let lifecycle = resolve_passport_lifecycle(
            &response.passport,
            now,
            passport_statuses_file,
            None,
            None,
            resolved_policy.require_active_lifecycle,
            &issuers,
        )?;
        apply_passport_lifecycle_to_presentation(&mut verification, lifecycle);
        if let Some(path) = verifier_challenge_db {
            PassportVerifierChallengeStore::open(path)?.consume(
                challenge,
                &response,
                ChallengeConsumer::Verification,
                now,
            )?;
            verification.replay_state = Some("consumed".to_string());
        }
        verification
    };
    let (enterprise_provenance_count, enterprise_provider_ids) =
        summarize_enterprise_provenance(&verification.enterprise_identity_provenance);

    if json_output {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        println!("presentation verified");
        println!("subject:              {}", verification.subject);
        println!("passport_id:          {}", verification.passport_id);
        println!("verifier:             {}", verification.verifier);
        if let Some(challenge_id) = verification.challenge_id.as_deref() {
            println!("challenge_id:         {challenge_id}");
        }
        println!("nonce:                {}", verification.nonce);
        println!("accepted:             {}", verification.accepted);
        println!("policy_evaluated:     {}", verification.policy_evaluated);
        if let Some(policy_source) = verification.policy_source.as_deref() {
            println!("policy_source:        {policy_source}");
        }
        if let Some(policy_id) = verification.policy_id.as_deref() {
            println!("policy_id:            {policy_id}");
        }
        println!("credential_count:     {}", verification.credential_count);
        println!("valid_until:          {}", verification.valid_until);
        println!(
            "challenge_expires_at: {}",
            verification.challenge_expires_at
        );
        println!("enterprise_provenance: {}", enterprise_provenance_count);
        if !enterprise_provider_ids.is_empty() {
            println!(
                "enterprise_providers: {}",
                enterprise_provider_ids.join(", ")
            );
        }
        if let Some(lifecycle) = verification.passport_lifecycle.as_ref() {
            println!("lifecycle_state:      {}", lifecycle.state.label());
            if let Some(source) = lifecycle.source.as_deref() {
                println!("lifecycle_source:     {source}");
            }
        }
        if let Some(replay_state) = verification.replay_state.as_deref() {
            println!("replay_state:         {replay_state}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_oid4vp_request_create(
    args: PassportOid4vpRequestCreateArgs<'_>,
) -> Result<(), CliError> {
    let PassportOid4vpRequestCreateArgs {
        output,
        disclosure_claims,
        issuer_allowlist,
        ttl_secs,
        identity_subject,
        identity_continuity_id,
        identity_provider,
        identity_session_hint,
        identity_ttl_secs,
        json_output,
        control_url,
        control_token,
    } = args;
    let identity_assertion = match (identity_subject, identity_continuity_id) {
        (Some(subject), Some(continuity_id)) => Some(CreateIdentityAssertionRequest {
            subject: subject.to_string(),
            continuity_id: continuity_id.to_string(),
            provider: identity_provider.map(str::to_string),
            session_hint: identity_session_hint.map(str::to_string),
            ttl_seconds: identity_ttl_secs,
        }),
        (None, None) => None,
        _ => {
            return Err(CliError::transport_shape_error(
            "OID4VP identity assertion requires both --identity-subject and --identity-continuity-id"
                    .to_string(),
            ))
        }
    };
    let url = control_url.ok_or_else(|| {
        CliError::transport_shape_error(
            "OID4VP request creation requires --control-url because it depends on the running trust-control verifier service"
                .to_string(),
        )
    })?;
    let token = crate::require_control_token(control_token)?;
    let response = crate::trust_control::service_runtime::client::build_client(url, token)?
        .create_oid4vp_request(&CreateOid4vpRequest {
            disclosure_claims: disclosure_claims.to_vec(),
            issuer_allowlist: issuer_allowlist.to_vec(),
            ttl_seconds: ttl_secs,
            identity_assertion,
        })?;

    if let Some(path) = output {
        ensure_parent_dir(path)?;
        fs::write(path, serde_json::to_vec_pretty(&response)?)?;
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("OID4VP verifier request created");
        println!("request_id:       {}", response.transport.request_id);
        println!("request_uri:      {}", response.transport.request_uri);
        println!("same_device_url:  {}", response.transport.same_device_url);
        println!("cross_device_url: {}", response.transport.cross_device_url);
        println!(
            "descriptor_url:   {}",
            response.wallet_exchange.descriptor.descriptor_url
        );
        println!(
            "exchange_state:   {}",
            response.wallet_exchange.transaction.status.label()
        );
        if let Some(assertion) = response.wallet_exchange.identity_assertion.as_ref() {
            println!("identity_subject: {}", assertion.subject);
            println!("continuity_id:   {}", assertion.continuity_id);
        }
        println!("response_uri:     {}", response.transport.response_uri);
        println!("expires_at:       {}", response.transport.expires_at);
        if let Some(path) = output {
            println!("output:           {}", path.display());
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_oid4vp_respond(
    args: PassportOid4vpRespondArgs<'_>,
) -> Result<(), CliError> {
    let PassportOid4vpRespondArgs {
        input,
        request_url,
        same_device_url,
        cross_device_url,
        holder_seed_file,
        holder_binding,
        holder_subject_key,
        trusted_portable_issuer_keys_file,
        output,
        submit,
        submit_url,
        at,
        json_output,
    } = args;
    let resolved_request_url = match (request_url, same_device_url, cross_device_url) {
        (Some(url), None, None) => url.to_string(),
        (None, Some(url), None) | (None, None, Some(url)) => oid4vp_request_url_from_launch_url(url)?,
        (None, None, None) => {
            return Err(CliError::transport_shape_error(
            "OID4VP response requires one of --request-url, --same-device-url, or --cross-device-url"
                    .to_string(),
            ))
        }
        _ => {
            return Err(CliError::transport_shape_error(
            "OID4VP response accepts exactly one of --request-url, --same-device-url, or --cross-device-url"
                    .to_string(),
            ))
        }
    };
    if output.is_none() && !submit {
        return Err(CliError::transport_shape_error(
            "OID4VP response requires --output <path> unless --submit is set".to_string(),
        ));
    }

    let request_jwt = fetch_text_url(EndpointSource::Operator, &resolved_request_url)?;
    let metadata_url = oid4vp_verifier_metadata_url(&resolved_request_url)?;
    let metadata: Oid4vpVerifierMetadata = fetch_json_url(EndpointSource::Operator, &metadata_url)?;
    metadata
        .validate()
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    if !resolved_request_url.starts_with(&metadata.request_uri_prefix) {
        return Err(CliError::transport_shape_error(
            "OID4VP request URL is outside the verifier metadata request_uri_prefix".to_string(),
        ));
    }
    let jwks: PortableJwkSet = fetch_json_url(
        verifier_chosen_source(&resolved_request_url, &metadata.jwks_uri),
        &metadata.jwks_uri,
    )?;
    let verifier_public_keys =
        chio_core::crypto::KeySet::from_untrusted_keys(verifier_public_keys_from_jwks(&jwks)?)?;
    let request: Oid4vpRequestObject = verify_signed_oid4vp_request_object(
        &request_jwt,
        &verifier_public_keys,
        crate::input::time::seconds_or(at)?,
    )
    .map_err(|error| CliError::policy_error(error.to_string()))?;
    if request.request_uri != resolved_request_url {
        return Err(CliError::transport_shape_error(
            "OID4VP request JWT did not match the fetched request URL".to_string(),
        ));
    }
    if request.client_id != metadata.client_id {
        return Err(CliError::transport_shape_error(
            "OID4VP verifier metadata client_id did not match the signed request".to_string(),
        ));
    }

    // The portable holder key signs JWS under ExemptJws from its own
    // role-bound seed file. The credential must verify under the pinned
    // portable issuer keys, and the binding must tie that holder key to the
    // pinned native subject.
    let holder = chio_control_plane::load_role_seed(
        holder_seed_file,
        chio_control_plane::SeedBinding::Role(chio_core::crypto::AuthorityRole::ExemptJws),
    )?
    .role_signer(chio_core::crypto::AuthorityRole::ExemptJws)?;
    let binding: chio_credentials::SignedHolderKeyBinding =
        crate::input::json(&crate::input::read(holder_binding)?)?;
    let issuer_text = fs::read_to_string(trusted_portable_issuer_keys_file)?;
    let issuer_keys = chio_core::crypto::KeySet::from_untrusted_keys(
        chio_core::crypto::parse_pinned_key_file(&issuer_text)?,
    )?;
    let holder_pins = chio_core::crypto::DisjointRoleKeys::from_pins([
        (
            chio_core::crypto::AuthorityRole::Subject,
            holder_subject_key.clone(),
        ),
        (
            chio_core::crypto::AuthorityRole::ExemptJws,
            chio_core::crypto::Signer::public_key(&holder)?,
        ),
    ])?;
    let portable_credential = load_text_file(input)?;
    let response_jwt = respond_to_oid4vp_request(
        &holder,
        &portable_credential,
        &request,
        &binding,
        &issuer_keys,
        &holder_pins,
        crate::input::time::seconds_or(at)?,
    )
    .map_err(|error| CliError::policy_error(error.to_string()))?;

    if let Some(path) = output {
        ensure_parent_dir(path)?;
        fs::write(path, response_jwt.as_bytes())?;
    }

    let submit_target = if submit {
        Some((
            verifier_chosen_source(&resolved_request_url, &request.response_uri),
            request.response_uri.as_str(),
        ))
    } else {
        submit_url.map(|url| (EndpointSource::Operator, url))
    };
    let verification = submit_target
        .map(|(source, url)| {
            post_form_url::<Oid4vpPresentationVerification>(
                source,
                url,
                &[("response", &response_jwt)],
            )
        })
        .transpose()?;

    if json_output {
        let payload = if let Some(verification) = verification.as_ref() {
            serde_json::json!({
                "requestId": request.jti,
                "requestUri": request.request_uri,
                "responseUri": request.response_uri,
                "metadataUrl": metadata_url,
                "output": output.map(|path| path.display().to_string()),
                "submitted": true,
                "verification": verification,
            })
        } else {
            serde_json::json!({
                "requestId": request.jti,
                "requestUri": request.request_uri,
                "responseUri": request.response_uri,
                "metadataUrl": metadata_url,
                "output": output.map(|path| path.display().to_string()),
                "submitted": false,
            })
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("OID4VP response created");
        println!("request_id:       {}", request.jti);
        println!("request_uri:      {}", request.request_uri);
        println!("response_uri:     {}", request.response_uri);
        println!("metadata_url:     {}", metadata_url);
        if let Some(path) = output {
            println!("output:           {}", path.display());
        }
        if let Some(verification) = verification.as_ref() {
            println!("submitted:        true");
            println!("verified_at:      {}", verification.verified_at);
            println!("passport_id:      {}", verification.passport_id);
            println!("subject_did:      {}", verification.subject_did);
            println!("issuer:           {}", verification.issuer);
        } else {
            println!("submitted:        false");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_oid4vp_submit(
    input: &Path,
    submit_url: &str,
    json_output: bool,
) -> Result<(), CliError> {
    let response_jwt = load_text_file(input)?;
    let verification: Oid4vpPresentationVerification = post_form_url(
        EndpointSource::Operator,
        submit_url,
        &[("response", response_jwt.as_str())],
    )?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        println!("OID4VP response submitted");
        println!("request_id:   {}", verification.request_id);
        println!("passport_id:  {}", verification.passport_id);
        println!("subject_did:  {}", verification.subject_did);
        println!("issuer:       {}", verification.issuer);
        println!("verified_at:  {}", verification.verified_at);
        if let Some(transaction) = verification.exchange_transaction.as_ref() {
            println!("exchange_id:  {}", transaction.exchange_id);
            println!("exchange:     {}", transaction.status.label());
        }
        if let Some(assertion) = verification.identity_assertion.as_ref() {
            println!("identity:     {}", assertion.subject);
            println!("continuity:   {}", assertion.continuity_id);
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_oid4vp_metadata(
    verifier_url: &str,
    json_output: bool,
) -> Result<(), CliError> {
    let url = oid4vp_verifier_metadata_url(&format!(
        "{}/v1/public/passport/oid4vp/requests/example",
        verifier_url.trim_end_matches('/')
    ))?;
    let metadata: Oid4vpVerifierMetadata = fetch_json_url(EndpointSource::Operator, &url)?;
    metadata
        .validate()
        .map_err(|error| CliError::policy_error(error.to_string()))?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&metadata)?);
    } else {
        println!("OID4VP verifier metadata");
        println!("verifier_id:      {}", metadata.verifier_id);
        println!("client_id:        {}", metadata.client_id);
        println!("request_prefix:   {}", metadata.request_uri_prefix);
        println!("response_uri:     {}", metadata.response_uri);
        println!("jwks_uri:         {}", metadata.jwks_uri);
        println!("trusted_key_count: {}", metadata.trusted_key_count);
    }
    Ok(())
}

pub(crate) fn cmd_passport_status_publish(
    input: &Path,
    passport_statuses_file: Option<&Path>,
    resolve_urls: &[String],
    cache_ttl_secs: Option<u64>,
    pins: &PassportPinArgs,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let passport: AgentPassport = crate::input::json(&crate::input::read(input)?)?;
    let distribution = passport_status_distribution(resolve_urls, cache_ttl_secs);
    let record = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .publish_passport_status(&PublishPassportStatusRequest {
                passport,
                distribution,
            })?
    } else {
        let path = require_passport_status_registry_path(passport_statuses_file)?;
        let published_at = unix_now()?;
        let issuers = pins.issuers()?;
        PassportStatusRegistry::update(path, |registry| {
            registry.publish(&passport, published_at, distribution, &issuers)
        })?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("passport lifecycle published");
        println!("passport_id:   {}", record.passport_id);
        println!("subject:       {}", record.subject);
        println!("state:         {}", record.status.label());
        println!("issuer_count:  {}", record.issuer_count);
        println!("published_at:  {}", record.published_at);
        println!("updated_at:    {}", record.updated_at);
        if !record.distribution.resolve_urls.is_empty() {
            println!(
                "resolve_urls:  {}",
                record.distribution.resolve_urls.join(", ")
            );
        }
        if let Some(cache_ttl_secs) = record.distribution.cache_ttl_secs {
            println!("cache_ttl:     {cache_ttl_secs}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_status_list(
    passport_statuses_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let response = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .list_passport_statuses()?
    } else {
        let path = require_passport_status_registry_path(passport_statuses_file)?;
        let registry = load_passport_status_registry_for_admin(path)?;
        PassportStatusListResponse {
            configured: true,
            count: registry.passports.len(),
            passports: registry.passports.into_values().collect(),
        }
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("configured: {}", response.configured);
        println!("count:      {}", response.count);
        for record in response.passports {
            println!(
                "- {} {} {}",
                record.passport_id,
                record.subject,
                record.status.label()
            );
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_status_get(
    passport_id: &str,
    passport_statuses_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let record = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .get_passport_status(passport_id)?
    } else {
        let path = require_passport_status_registry_path(passport_statuses_file)?;
        let registry = load_passport_status_registry_for_admin(path)?;
        registry.get(passport_id).cloned().ok_or_else(|| {
            CliError::policy_error(format!(
                "passport `{passport_id}` was not found in the lifecycle registry"
            ))
        })?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("passport_id:   {}", record.passport_id);
        println!("subject:       {}", record.subject);
        println!("state:         {}", record.status.label());
        println!("issuer_count:  {}", record.issuer_count);
        println!("published_at:  {}", record.published_at);
        println!("updated_at:    {}", record.updated_at);
        if let Some(superseded_by) = record.superseded_by.as_deref() {
            println!("superseded_by: {superseded_by}");
        }
        if let Some(revoked_at) = record.revoked_at {
            println!("revoked_at:    {revoked_at}");
        }
        if let Some(reason) = record.revoked_reason.as_deref() {
            println!("revoked_reason:{reason}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_status_resolve(
    passport_id: &str,
    passport_statuses_file: Option<&Path>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let resolution = if let Some(url) = control_url {
        if control_token.is_some() {
            crate::trust_control::service_runtime::client::build_client(
                url,
                control_token.unwrap_or_default(),
            )?
            .resolve_passport_status(passport_id)?
        } else {
            crate::trust_control::service_runtime::client::build_public_client(url)?
                .public_resolve_passport_status(passport_id)?
        }
    } else {
        let path = require_passport_status_registry_path(passport_statuses_file)?;
        let registry = load_passport_status_registry_for_admin(path)?;
        let mut resolution = registry.resolve(passport_id)?;
        resolution.source = Some(format!("registry:{}", path.display()));
        chio_control_plane::passport_revocation::check_registered_passport_revocation(
            path,
            &registry,
            &resolution,
        )?;
        resolution
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&resolution)?);
    } else {
        println!("passport_id:   {}", resolution.passport_id);
        println!("state:         {}", resolution.state.label());
        if !resolution.subject.is_empty() {
            println!("subject:       {}", resolution.subject);
        }
        if let Some(updated_at) = resolution.updated_at {
            println!("updated_at:    {updated_at}");
        }
        if let Some(source) = resolution.source.as_deref() {
            println!("source:        {source}");
        }
        if let Some(superseded_by) = resolution.superseded_by.as_deref() {
            println!("superseded_by: {superseded_by}");
        }
        if let Some(revoked_at) = resolution.revoked_at {
            println!("revoked_at:    {revoked_at}");
        }
        if let Some(reason) = resolution.revoked_reason.as_deref() {
            println!("revoked_reason:{reason}");
        }
    }
    Ok(())
}

pub(crate) fn cmd_passport_status_revoke(
    passport_id: &str,
    passport_statuses_file: Option<&Path>,
    reason: Option<&str>,
    revoked_at: Option<u64>,
    json_output: bool,
    control_url: Option<&str>,
    control_token: Option<&str>,
) -> Result<(), CliError> {
    let record = if let Some(url) = control_url {
        let token = crate::require_control_token(control_token)?;
        crate::trust_control::service_runtime::client::build_client(url, token)?
            .revoke_passport_status(
                passport_id,
                &PassportStatusRevocationRequest {
                    reason: reason.map(str::to_string),
                    revoked_at,
                },
            )?
    } else {
        let path = require_passport_status_registry_path(passport_statuses_file)?;
        chio_control_plane::passport_revocation::revoke_passport_status(
            path,
            passport_id,
            reason,
            revoked_at,
            unix_now()?,
        )?
    };

    if json_output {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("passport revoked");
        println!("passport_id:   {}", record.passport_id);
        println!("state:         {}", record.status.label());
        if let Some(revoked_at) = record.revoked_at {
            println!("revoked_at:    {revoked_at}");
        }
        if let Some(reason) = record.revoked_reason.as_deref() {
            println!("revoked_reason:{reason}");
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod verifier_chosen_url_tests {
    use super::*;
    use chio_credentials::{
        CHIO_PASSPORT_SD_JWT_VC_FORMAT, CHIO_PASSPORT_SD_JWT_VC_TYPE,
        OID4VP_CLIENT_ID_SCHEME_REDIRECT_URI, OID4VP_OPENID4VP_SCHEME,
        OID4VP_RESPONSE_MODE_DIRECT_POST_JWT, OID4VP_RESPONSE_TYPE_VP_TOKEN,
    };
    use chio_egress_contract::HttpEgressError;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn read_request_head(stream: &mut TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
            head.push(byte[0]);
        }
    }

    fn reply(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_verifier_chosen_jwks_uri_on_another_loopback_authority_is_not_dialed() {
        let jwks = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        jwks.set_nonblocking(true).unwrap();
        let jwks_uri = format!("http://{}/jwks", jwks.local_addr().unwrap());

        let verifier = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = format!("http://{}", verifier.local_addr().unwrap());
        let request_prefix = format!("{origin}/v1/public/passport/oid4vp/requests/");
        let request_url = format!("{request_prefix}request-1");
        let metadata = Oid4vpVerifierMetadata {
            verifier_id: "http://127.0.0.1".to_string(),
            client_id: "http://127.0.0.1".to_string(),
            client_id_scheme: OID4VP_CLIENT_ID_SCHEME_REDIRECT_URI.to_string(),
            request_uri_prefix: request_prefix,
            response_uri: format!("{origin}/v1/public/passport/oid4vp/direct-post"),
            same_device_launch_prefix: format!("{OID4VP_OPENID4VP_SCHEME}?request_uri="),
            jwks_uri,
            request_object_signing_alg_values_supported: vec!["EdDSA".to_string()],
            response_mode: OID4VP_RESPONSE_MODE_DIRECT_POST_JWT.to_string(),
            response_type: OID4VP_RESPONSE_TYPE_VP_TOKEN.to_string(),
            credential_format: CHIO_PASSPORT_SD_JWT_VC_FORMAT.to_string(),
            credential_vct: CHIO_PASSPORT_SD_JWT_VC_TYPE.to_string(),
            authority_generation: None,
            authority_rotated_at: None,
            trusted_key_count: 1,
        };
        metadata.validate().unwrap();
        let metadata_body = serde_json::to_string(&metadata).unwrap();
        let server = std::thread::spawn(move || {
            for body in ["header.payload.signature".to_string(), metadata_body] {
                let (mut stream, _) = verifier.accept().unwrap();
                read_request_head(&mut stream);
                let _ = stream.write_all(&reply(&body));
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let result = cmd_passport_oid4vp_respond(PassportOid4vpRespondArgs {
            input: &dir.path().join("credential.jwt"),
            request_url: Some(&request_url),
            same_device_url: None,
            cross_device_url: None,
            holder_seed_file: &dir.path().join("holder.seed"),
            holder_binding: &dir.path().join("binding.json"),
            holder_subject_key: &chio_core::Keypair::from_seed(&[46; 32]).public_key(),
            trusted_portable_issuer_keys_file: &dir.path().join("issuers.json"),
            output: Some(&dir.path().join("response.jwt")),
            submit: false,
            submit_url: None,
            at: Some(1),
            json_output: true,
        });
        server.join().unwrap();
        assert_eq!(
            jwks.accept().map(|_| ()).unwrap_err().kind(),
            ErrorKind::WouldBlock,
            "the holder dialed a verifier-chosen jwks_uri on another loopback authority"
        );
        let error = result.unwrap_err();
        let mut source = std::error::Error::source(&error);
        let mut refusal = None;
        while let Some(cause) = source {
            if let Some(egress) = cause.downcast_ref::<HttpEgressError>() {
                refusal = Some(egress.clone());
                break;
            }
            source = cause.source();
        }
        assert_eq!(
            refusal,
            Some(HttpEgressError::SchemeDenied {
                scheme: "http".to_string()
            })
        );
    }
}
