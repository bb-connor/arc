//! Manifest decoding is map-only at each signed record boundary. Keep the
//! original map stream so Serde sees duplicate fields before normalization.

use chio_core::canonical::JsonObject;
use chio_core::capability::scope::MonetaryAmount;
use serde::{Deserialize, Deserializer};

use super::{
    deserialize_non_empty_vec, deserialize_present_option, EnvironmentVariableName, KeyId,
    LatencyHint, NativeSyscallProfile, NetworkDestination, NormalizedHost, PricingModel,
    RequiredPermissions, ServerTool, Signature, SignedManifest, ToolAnnotations, ToolDefinition,
    ToolFlowDeclaration, ToolManifest, ToolPricing,
};

impl<'de> Deserialize<'de> for SignedManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Envelope {
            manifest: ToolManifest,
            signature: Signature,
        }

        let JsonObject(envelope) = JsonObject::<Envelope>::deserialize(deserializer)?;
        Ok(Self {
            manifest: envelope.manifest,
            signature: envelope.signature,
        })
    }
}

impl<'de> Deserialize<'de> for ToolManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Body {
            schema: String,
            server_id: chio_core::ServerId,
            name: String,
            #[serde(default, deserialize_with = "deserialize_present_option")]
            description: Option<String>,
            version: String,
            tools: Vec<JsonObject<Tool>>,
            #[serde(default, deserialize_with = "deserialize_non_empty_vec")]
            server_tools: Vec<ServerTool>,
            #[serde(default, deserialize_with = "deserialize_present_option")]
            required_permissions: Option<RequiredPermissions>,
            signer: KeyId,
        }

        let JsonObject(body) = JsonObject::<Body>::deserialize(deserializer)?;
        Ok(Self {
            schema: body.schema,
            server_id: body.server_id,
            name: body.name,
            description: body.description,
            version: body.version,
            tools: body.tools.into_iter().map(|tool| tool.0.into()).collect(),
            server_tools: body.server_tools,
            required_permissions: body.required_permissions,
            signer: body.signer,
        })
    }
}

// The public tool and pricing types are shared with other crates. Decode
// their nested records here without changing those types or their encoding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    description: String,
    // JSON Schema payloads remain open. Admission checks their object roots.
    input_schema: serde_json::Value,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    output_schema: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    pricing: Option<JsonObject<Pricing>>,
    annotations: JsonObject<ToolAnnotations>,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    latency_hint: Option<LatencyHint>,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    flow: Option<JsonObject<ToolFlowDeclaration>>,
}

impl From<Tool> for ToolDefinition {
    fn from(tool: Tool) -> Self {
        Self {
            name: tool.name,
            description: tool.description,
            input_schema: tool.input_schema,
            output_schema: tool.output_schema,
            pricing: tool.pricing.map(|pricing| pricing.0.into()),
            annotations: tool.annotations.0,
            latency_hint: tool.latency_hint,
            flow: tool.flow.map(|flow| flow.0),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pricing {
    pricing_model: PricingModel,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    base_price: Option<JsonObject<MonetaryAmount>>,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    unit_price: Option<JsonObject<MonetaryAmount>>,
    #[serde(default, deserialize_with = "deserialize_present_option")]
    billing_unit: Option<String>,
}

impl From<Pricing> for ToolPricing {
    fn from(pricing: Pricing) -> Self {
        Self {
            pricing_model: pricing.pricing_model,
            base_price: pricing.base_price.map(|price| price.0),
            unit_price: pricing.unit_price.map(|price| price.0),
            billing_unit: pricing.billing_unit,
        }
    }
}

impl<'de> Deserialize<'de> for RequiredPermissions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Permissions {
            #[serde(default, deserialize_with = "deserialize_present_option")]
            read_paths: Option<Vec<String>>,
            #[serde(default, deserialize_with = "deserialize_present_option")]
            write_paths: Option<Vec<String>>,
            #[serde(default, deserialize_with = "deserialize_present_option")]
            network_destinations: Option<Vec<NetworkDestination>>,
            #[serde(default, deserialize_with = "deserialize_present_option")]
            environment_variables: Option<Vec<EnvironmentVariableName>>,
            native_syscall_profile: NativeSyscallProfile,
        }

        let JsonObject(permissions) = JsonObject::<Permissions>::deserialize(deserializer)?;
        Ok(Self {
            read_paths: permissions.read_paths,
            write_paths: permissions.write_paths,
            network_destinations: permissions.network_destinations,
            environment_variables: permissions.environment_variables,
            native_syscall_profile: permissions.native_syscall_profile,
        })
    }
}

impl<'de> Deserialize<'de> for NetworkDestination {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Destination {
            host: NormalizedHost,
            port: std::num::NonZeroU16,
        }

        let JsonObject(destination) = JsonObject::<Destination>::deserialize(deserializer)?;
        Ok(Self {
            host: destination.host,
            port: destination.port,
        })
    }
}
