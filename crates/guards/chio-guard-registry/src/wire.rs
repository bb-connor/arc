//! OCI image manifest wire types for guard artifacts.
//!
//! These are plain serde shapes of the OCI image manifest and descriptor.
//! They do not judge an artifact: the closed checks in `cache` and
//! `download` decide whether a manifest is a valid guard artifact.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Media type of an OCI image manifest.
pub const OCI_IMAGE_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// An OCI content descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    /// Media type of the referenced content.
    pub media_type: String,
    /// Digest of the referenced content.
    pub digest: String,
    /// Size of the referenced content in bytes.
    pub size: i64,
    /// Optional download URLs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    /// Optional annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    /// Optional artifact type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
}

impl OciDescriptor {
    fn for_blob(
        data: &[u8],
        media_type: &str,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self {
            media_type: media_type.to_owned(),
            digest: sha256_digest(data),
            size: i64::try_from(data.len()).unwrap_or(i64::MAX),
            urls: None,
            annotations,
            artifact_type: None,
        }
    }
}

/// An OCI image manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageManifest {
    /// Manifest schema version. Always 2.
    pub schema_version: u8,
    /// Manifest media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Config descriptor.
    pub config: OciDescriptor,
    /// Layer descriptors in order.
    pub layers: Vec<OciDescriptor>,
    /// Optional subject descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<OciDescriptor>,
    /// Optional artifact type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    /// Optional manifest annotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

impl OciImageManifest {
    /// Build a manifest whose descriptors name the given config and layers.
    pub fn build(
        layers: &[ImageLayer],
        config: &Config,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self {
            schema_version: 2,
            media_type: None,
            config: OciDescriptor::for_blob(
                &config.data,
                &config.media_type,
                config.annotations.clone(),
            ),
            layers: layers
                .iter()
                .map(|layer| {
                    OciDescriptor::for_blob(
                        &layer.data,
                        &layer.media_type,
                        layer.annotations.clone(),
                    )
                })
                .collect(),
            subject: None,
            artifact_type: None,
            annotations,
        }
    }
}

/// A config blob and its media type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Config bytes.
    pub data: Vec<u8>,
    /// Config media type.
    pub media_type: String,
    /// Descriptor annotations.
    pub annotations: Option<BTreeMap<String, String>>,
}

impl Config {
    /// Wrap config bytes.
    pub fn new(
        data: Vec<u8>,
        media_type: String,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self {
            data,
            media_type,
            annotations,
        }
    }
}

/// A layer blob and its media type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageLayer {
    /// Layer bytes.
    pub data: Vec<u8>,
    /// Layer media type.
    pub media_type: String,
    /// Descriptor annotations.
    pub annotations: Option<BTreeMap<String, String>>,
}

impl ImageLayer {
    /// Wrap layer bytes.
    pub fn new(
        data: Vec<u8>,
        media_type: String,
        annotations: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self {
            data,
            media_type,
            annotations,
        }
    }
}

/// A pulled image: config, layers and the manifest digest.
#[derive(Debug, Clone)]
pub(crate) struct ImageData {
    pub layers: Vec<ImageLayer>,
    pub config: Config,
    pub digest: Option<String>,
}

/// `sha256:<lower hex>` of `data`.
pub(crate) fn sha256_digest(data: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(data))
}
