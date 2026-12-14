use std::collections::HashSet;

use chio_core::capability::scope::MonetaryAmount;

use crate::{
    EnvironmentVariableName, ManifestError, NetworkDestination, PricingModel, RequiredPermissions,
    ToolDefinition, ToolManifest, ToolPricing, TOOL_MANIFEST_SCHEMA,
};

/// Validate that a manifest is structurally well-formed.
///
/// This checks structure only. Use [`crate::sign_manifest`] or
/// [`crate::verify_manifest`] to bind the signer ID to a key.
pub fn validate_manifest(manifest: &ToolManifest) -> Result<(), ManifestError> {
    if manifest.schema != TOOL_MANIFEST_SCHEMA {
        return Err(ManifestError::UnsupportedSchema(manifest.schema.clone()));
    }
    validate_manifest_identity(manifest)?;
    validate_tools(&manifest.tools)?;
    validate_server_tools(manifest)?;
    validate_required_permissions(manifest.required_permissions.as_ref())?;
    Ok(())
}

fn validate_manifest_identity(manifest: &ToolManifest) -> Result<(), ManifestError> {
    validate_manifest_text_field("server_id", &manifest.server_id, 256)?;
    validate_manifest_text_field("name", &manifest.name, 256)?;
    validate_manifest_text_field("version", &manifest.version, 64)?;
    if manifest
        .description
        .as_ref()
        .is_some_and(|text| text.is_empty() || text.chars().count() > 4096)
    {
        return Err(ManifestError::InvalidManifestField("description"));
    }
    Ok(())
}

// JSON Schema length limits count Unicode scalar values.
fn validate_manifest_text_field(
    field: &'static str,
    value: &str,
    max_chars: usize,
) -> Result<(), ManifestError> {
    if value.chars().count() > max_chars {
        return Err(ManifestError::InvalidManifestField(field));
    }
    validate_text_value(field, value)
}

fn validate_text_value(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if value.trim().is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        Err(ManifestError::InvalidManifestField(field))
    } else {
        Ok(())
    }
}

fn validate_tools(tools: &[ToolDefinition]) -> Result<(), ManifestError> {
    if tools.is_empty() {
        return Err(ManifestError::EmptyManifest);
    }
    if tools.len() > 512 {
        return Err(ManifestError::InvalidManifestField("tools"));
    }

    let mut seen = HashSet::new();
    for tool in tools {
        validate_tool(tool)?;
        if !seen.insert(&tool.name) {
            return Err(ManifestError::DuplicateToolName(tool.name.clone()));
        }
    }

    Ok(())
}

fn validate_tool(tool: &ToolDefinition) -> Result<(), ManifestError> {
    if tool.name.chars().count() > 256
        || tool.name.trim().is_empty()
        || tool.name.trim() != tool.name
        || tool.name.chars().any(char::is_control)
        || crate::ServerTool::from_anthropic_wire_name(&tool.name).is_some()
    {
        return Err(ManifestError::InvalidToolName(tool.name.clone()));
    }
    if tool.description.chars().count() > 4096 {
        return Err(ManifestError::InvalidManifestField("tools.description"));
    }
    if !tool.input_schema.is_object() {
        return Err(ManifestError::InvalidInputSchema(tool.name.clone()));
    }
    if tool
        .output_schema
        .as_ref()
        .is_some_and(|schema| !schema.is_object())
    {
        return Err(ManifestError::InvalidOutputSchema(tool.name.clone()));
    }
    validate_tool_pricing(tool.pricing.as_ref())?;
    if let Some(flow) = tool.flow.as_ref() {
        flow.validate()
            .map_err(|_| ManifestError::InvalidManifestField("tools.flow"))?;
        if flow.egress && flow.input_clearance.is_none() {
            return Err(ManifestError::InvalidManifestField(
                "tools.flow.input_clearance",
            ));
        }
    }
    Ok(())
}

fn validate_tool_pricing(pricing: Option<&ToolPricing>) -> Result<(), ManifestError> {
    let Some(pricing) = pricing else {
        return Ok(());
    };

    match pricing.pricing_model {
        PricingModel::Flat => {
            require_pricing_amount(pricing.base_price.as_ref(), "tools.pricing.base_price")?;
        }
        PricingModel::PerInvocation | PricingModel::PerUnit => {
            require_pricing_amount(pricing.unit_price.as_ref(), "tools.pricing.unit_price")?;
            require_billing_unit(pricing.billing_unit.as_deref())?;
        }
        PricingModel::Hybrid => {
            require_pricing_amount(pricing.base_price.as_ref(), "tools.pricing.base_price")?;
            require_pricing_amount(pricing.unit_price.as_ref(), "tools.pricing.unit_price")?;
            require_billing_unit(pricing.billing_unit.as_deref())?;
        }
    }

    validate_optional_pricing_amount(pricing.base_price.as_ref())?;
    validate_optional_pricing_amount(pricing.unit_price.as_ref())?;
    if let Some(billing_unit) = pricing.billing_unit.as_deref() {
        validate_text_value("tools.pricing.billing_unit", billing_unit)?;
    }
    Ok(())
}

fn require_pricing_amount(
    amount: Option<&MonetaryAmount>,
    field: &'static str,
) -> Result<(), ManifestError> {
    if amount.is_some() {
        Ok(())
    } else {
        Err(ManifestError::InvalidManifestField(field))
    }
}

fn require_billing_unit(billing_unit: Option<&str>) -> Result<(), ManifestError> {
    if billing_unit.is_some() {
        Ok(())
    } else {
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.billing_unit",
        ))
    }
}

fn validate_optional_pricing_amount(amount: Option<&MonetaryAmount>) -> Result<(), ManifestError> {
    let Some(amount) = amount else {
        return Ok(());
    };
    if is_iso_4217_currency_code(&amount.currency) {
        Ok(())
    } else {
        Err(ManifestError::InvalidManifestField(
            "tools.pricing.currency",
        ))
    }
}

fn is_iso_4217_currency_code(currency: &str) -> bool {
    currency.len() == 3 && currency.bytes().all(|byte| byte.is_ascii_uppercase())
}

fn validate_server_tools(manifest: &ToolManifest) -> Result<(), ManifestError> {
    let mut seen_server_tools = HashSet::new();
    for server_tool in &manifest.server_tools {
        if !seen_server_tools.insert(*server_tool) {
            return Err(ManifestError::DuplicateServerTool(
                server_tool.as_str().to_string(),
            ));
        }
    }

    Ok(())
}

fn validate_required_permissions(
    permissions: Option<&RequiredPermissions>,
) -> Result<(), ManifestError> {
    let Some(permissions) = permissions else {
        return Ok(());
    };

    for (field, count) in [
        (
            "required_permissions.read_paths",
            permissions.read_paths.as_ref().map(Vec::len),
        ),
        (
            "required_permissions.write_paths",
            permissions.write_paths.as_ref().map(Vec::len),
        ),
        (
            "required_permissions.network_destinations",
            permissions.network_destinations.as_ref().map(Vec::len),
        ),
        (
            "required_permissions.environment_variables",
            permissions.environment_variables.as_ref().map(Vec::len),
        ),
    ] {
        if count.is_some_and(|len| len > 256) {
            return Err(ManifestError::InvalidManifestField(field));
        }
    }
    validate_path_permission_values(
        "required_permissions.read_paths",
        permissions.read_paths.as_deref(),
    )?;
    validate_path_permission_values(
        "required_permissions.write_paths",
        permissions.write_paths.as_deref(),
    )?;
    validate_network_destinations(permissions.network_destinations.as_deref())?;
    validate_environment_variables(permissions.environment_variables.as_deref())?;
    Ok(())
}

fn validate_path_permission_values(
    field: &'static str,
    values: Option<&[String]>,
) -> Result<(), ManifestError> {
    let Some(values) = values else {
        return Ok(());
    };
    if values.is_empty() {
        return Err(ManifestError::InvalidRequiredPermission {
            field,
            value: "[]".to_string(),
        });
    }

    let mut seen = HashSet::new();
    for value in values {
        if value.chars().count() > 4096 {
            return Err(ManifestError::InvalidManifestField(field));
        }
        let path = std::path::Path::new(value);
        let components_are_canonical = value.strip_prefix('/').is_some_and(|suffix| {
            !suffix.is_empty()
                && !suffix.ends_with('/')
                && suffix
                    .split('/')
                    .all(|component| !component.is_empty() && component != "." && component != "..")
        });
        let normalized = path.is_absolute()
            && path != std::path::Path::new("/")
            && components_are_canonical
            && path.components().all(|component| {
                matches!(
                    component,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            });
        if !normalized
            || value.trim().is_empty()
            || value.trim() != value
            || value.chars().any(char::is_control)
            || value.as_bytes().contains(&0)
        {
            return Err(ManifestError::InvalidRequiredPermission {
                field,
                value: value.clone(),
            });
        }
        if !seen.insert(value) {
            return Err(ManifestError::DuplicateRequiredPermission {
                field,
                value: value.clone(),
            });
        }
    }

    Ok(())
}

fn validate_network_destinations(
    destinations: Option<&[NetworkDestination]>,
) -> Result<(), ManifestError> {
    let Some(destinations) = destinations else {
        return Ok(());
    };
    if destinations.is_empty() {
        return Err(ManifestError::InvalidRequiredPermission {
            field: "required_permissions.network_destinations",
            value: "[]".to_string(),
        });
    }
    let mut seen = HashSet::new();
    for destination in destinations {
        if destination.port() == 0 {
            return Err(ManifestError::InvalidRequiredPermission {
                field: "required_permissions.network_destinations.port",
                value: destination.port().to_string(),
            });
        }
        let key = (destination.host().as_str(), destination.port());
        if !seen.insert(key) {
            return Err(ManifestError::DuplicateRequiredPermission {
                field: "required_permissions.network_destinations",
                value: format!("{}:{}", destination.host().as_str(), destination.port()),
            });
        }
    }
    Ok(())
}

fn validate_environment_variables(
    variables: Option<&[EnvironmentVariableName]>,
) -> Result<(), ManifestError> {
    let Some(variables) = variables else {
        return Ok(());
    };
    if variables.is_empty() {
        return Err(ManifestError::InvalidRequiredPermission {
            field: "required_permissions.environment_variables",
            value: "[]".to_string(),
        });
    }
    let mut seen = HashSet::new();
    for variable in variables {
        if !seen.insert(variable.as_str()) {
            return Err(ManifestError::DuplicateRequiredPermission {
                field: "required_permissions.environment_variables",
                value: variable.as_str().to_string(),
            });
        }
    }
    Ok(())
}
