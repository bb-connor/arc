use chio_mcp_adapter_integration::ProtectedResourceMetadata;

#[test]
fn protected_resource_metadata_records_rfc9728_fields() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = ProtectedResourceMetadata::new(
        "https://mcp.chio.example/mcp",
        "https://auth.chio.example",
        vec!["tools.call".to_string(), "receipts.read".to_string()],
    )?;

    let value = serde_json::to_value(&metadata)?;
    assert_eq!(
        metadata.well_known_path(),
        "/.well-known/oauth-protected-resource"
    );
    assert_eq!(value["resource"], "https://mcp.chio.example/mcp");
    assert_eq!(
        value["authorization_servers"][0],
        "https://auth.chio.example"
    );
    assert_eq!(value["bearer_methods_supported"][0], "header");
    Ok(())
}

#[test]
fn protected_resource_metadata_rejects_empty_scope_set() {
    assert!(ProtectedResourceMetadata::new(
        "https://mcp.chio.example/mcp",
        "https://auth.chio.example",
        vec![],
    )
    .is_err());
}

#[test]
fn unsigned_resource_omits_signing_algorithms() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = ProtectedResourceMetadata::new(
        "https://mcp.chio.example/mcp",
        "https://auth.chio.example",
        vec!["tools.call".to_string(), "receipts.read".to_string()],
    )?;
    let bytes = serde_json::to_vec(&metadata)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert!(value.get("resource_signing_alg_values_supported").is_none());
    assert_eq!(
        value,
        serde_json::json!({
            "resource": "https://mcp.chio.example/mcp",
            "authorization_servers": ["https://auth.chio.example"],
            "scopes_supported": ["tools.call", "receipts.read"],
            "bearer_methods_supported": ["header"]
        })
    );
    assert_eq!(
        serde_json::from_slice::<ProtectedResourceMetadata>(&bytes)?,
        metadata
    );
    Ok(())
}

#[test]
fn protected_resource_metadata_rejects_invalid_urls() {
    use chio_mcp_adapter_integration::PrmError;

    let scopes = vec!["tools.call".to_string()];
    assert!(matches!(
        ProtectedResourceMetadata::new("relative", "https://auth.chio.example", scopes.clone()),
        Err(PrmError::InvalidResource(_))
    ));
    assert!(matches!(
        ProtectedResourceMetadata::new("https://mcp.chio.example/mcp", "relative", scopes),
        Err(PrmError::InvalidAuthorizationServer(_))
    ));
}
