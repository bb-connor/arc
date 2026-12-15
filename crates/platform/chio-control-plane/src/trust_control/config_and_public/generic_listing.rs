use super::*;

pub(crate) fn public_generic_registry_publisher(
    config: &TrustServiceConfig,
) -> Result<GenericRegistryPublisher, CliError> {
    let advertise_url = config.advertise_url.as_deref().ok_or_else(|| {
        CliError::cli_other_error(
            "generic registry listings require --advertise-url on the trust-control service"
                .to_string(),
        )
    })?;
    let registry_url = normalize_namespace(advertise_url);
    if registry_url.is_empty() {
        return Err(CliError::cli_other_error(
            "generic registry listings require a non-empty advertise_url".to_string(),
        ));
    }
    let publisher = GenericRegistryPublisher {
        role: GenericRegistryPublisherRole::Origin,
        operator_id: registry_url.clone(),
        operator_name: None,
        registry_url,
        upstream_registry_urls: Vec::new(),
    };
    publisher.validate().map_err(CliError::cli_other_error)?;
    Ok(publisher)
}
