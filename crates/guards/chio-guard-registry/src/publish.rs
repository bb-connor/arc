//! Publish support for Chio guard OCI artifacts.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chio_core_types::crypto::KeyId;
use chio_egress_contract::ContractResponse;
use chio_wasm_guards::SignedWasmModule;
use oci_spec::distribution::Reference;
use reqwest::header::{CONTENT_TYPE, LOCATION, USER_AGENT};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::oci::{
    has_explicit_registry, has_explicit_tag, normalized_reqwest_url_authority, GuardRegistryClient,
    GuardRegistryError, RegistryAuthState, RegistryCredentials, RegistryScope, Result,
    GUARD_ARTIFACT_MEDIA_TYPE, GUARD_CONFIG_MEDIA_TYPE, GUARD_MANIFEST_LAYER_MEDIA_TYPE,
    GUARD_MANIFEST_LAYER_ROLE, GUARD_MODULE_LAYER_MEDIA_TYPE, GUARD_MODULE_LAYER_ROLE,
    GUARD_WIT_LAYER_MEDIA_TYPE, GUARD_WIT_LAYER_ROLE, OCI_SCHEME,
};
use crate::wire::{sha256_digest, Config, ImageLayer, OciImageManifest, OCI_IMAGE_MEDIA_TYPE};

/// Response bodies of publish requests are not used; this bounds them.
const PUBLISH_MAX_RESPONSE_BYTES: u64 = 64 * 1024;
/// Header in which a registry reports the digest of stored content.
const DOCKER_CONTENT_DIGEST: &str = "docker-content-digest";

/// Current Chio guard WIT world pinned by the v2 artifact schema.
pub const GUARD_WIT_WORLD: &str = "chio:guard/guard@0.2.0";
/// Annotation key for the semantic role of each guard layer.
pub const GUARD_LAYER_ROLE_ANNOTATION: &str = "org.chio.layer.role";
/// Manifest annotation key for the WIT world.
pub const GUARD_WIT_WORLD_ANNOTATION: &str = "org.chio.guard.wit_world";
/// Schema version of the closed guard config blob.
pub const GUARD_CONFIG_SCHEMA_VERSION: &str = "chio.guard.config.v2";
/// OCI image manifest media type required by the Chio guard artifact schema.
pub const GUARD_OCI_MANIFEST_MEDIA_TYPE: &str = OCI_IMAGE_MEDIA_TYPE;

/// Tag-addressed OCI reference used when publishing a guard artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GuardPublishRef {
    reference: Reference,
}

impl GuardPublishRef {
    /// Return the underlying OCI reference.
    pub fn as_oci_reference(&self) -> &Reference {
        &self.reference
    }

    /// Return the explicit registry name.
    pub fn registry(&self) -> &str {
        self.reference.registry()
    }

    /// Return the repository path.
    pub fn repository(&self) -> &str {
        self.reference.repository()
    }

    /// Return the publish tag.
    pub fn tag(&self) -> &str {
        self.reference.tag().unwrap_or("")
    }
}

impl fmt::Display for GuardPublishRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{OCI_SCHEME}{}", self.reference)
    }
}

impl FromStr for GuardPublishRef {
    type Err = GuardRegistryError;

    fn from_str(input: &str) -> Result<Self> {
        let Some(without_scheme) = input.strip_prefix(OCI_SCHEME) else {
            return Err(GuardRegistryError::MissingOciScheme);
        };

        if !has_explicit_registry(without_scheme) {
            return Err(GuardRegistryError::MissingRegistry);
        }

        let has_explicit_tag = has_explicit_tag(without_scheme);
        let reference = without_scheme.parse::<Reference>()?;
        if reference.digest().is_some() {
            return Err(GuardRegistryError::PublishReferencePinnedByDigest);
        }
        if !has_explicit_tag {
            return Err(GuardRegistryError::PublishReferenceMissingTag);
        }

        Ok(Self { reference })
    }
}

/// JSON config blob stored in the OCI artifact config descriptor
/// (`chio.guard.config.v2`).
///
/// The config is closed: unknown members, including the retired
/// `signer_public_key`, are refused. It carries the publisher's `signer` and
/// the exact signed module statement (`module_signature`), so a pulled
/// artifact brings its own signature. Neither member is trusted: admission
/// resolves `signer` against host `trusted_guard_module_keys` and verifies
/// `module_signature` over the cached module bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardArtifactConfig {
    /// Schema version discriminator. Always [`GUARD_CONFIG_SCHEMA_VERSION`].
    pub schema_version: String,
    /// WIT world compiled by the guard component.
    pub wit_world: String,
    /// Key id of the publisher that signed `module_signature`.
    pub signer: KeyId,
    /// The signed module statement and its ML-DSA-87 signature.
    pub module_signature: SignedWasmModule,
    /// Runtime fuel limit.
    pub fuel_limit: u64,
    /// Runtime memory limit in bytes.
    pub memory_limit_bytes: u64,
    /// Operator-provided epoch seed.
    pub epoch_id_seed: String,
}

impl GuardArtifactConfig {
    /// Build a config blob for the current guard WIT world. The config
    /// signer is taken from the signed statement, so the two cannot differ.
    pub fn new(
        module_signature: SignedWasmModule,
        fuel_limit: u64,
        memory_limit_bytes: u64,
        epoch_id_seed: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: GUARD_CONFIG_SCHEMA_VERSION.to_owned(),
            wit_world: GUARD_WIT_WORLD.to_owned(),
            signer: module_signature.signer,
            module_signature,
            fuel_limit,
            memory_limit_bytes,
            epoch_id_seed: epoch_id_seed.into(),
        }
    }

    /// Decode config bytes strictly and check their internal consistency.
    ///
    /// Refuses unknown, duplicate and missing members, a schema version
    /// other than [`GUARD_CONFIG_SCHEMA_VERSION`], a WIT world other than
    /// [`GUARD_WIT_WORLD`] and a `signer` that differs from the statement
    /// signer. This does not verify the signature.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let config: Self = crate::input::external(bytes)?;
        config.validate()?;
        Ok(config)
    }

    /// Check the internal consistency rules of [`Self::decode`].
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != GUARD_CONFIG_SCHEMA_VERSION {
            return Err(GuardRegistryError::GuardConfigInvalid(format!(
                "schema_version must be {GUARD_CONFIG_SCHEMA_VERSION}"
            )));
        }
        if self.wit_world != GUARD_WIT_WORLD {
            return Err(GuardRegistryError::GuardConfigInvalid(format!(
                "wit_world must be {GUARD_WIT_WORLD}"
            )));
        }
        if self.signer != self.module_signature.signer {
            return Err(GuardRegistryError::GuardConfigSignerMismatch {
                config: self.signer.to_hex(),
                statement: self.module_signature.signer.to_hex(),
            });
        }
        Ok(())
    }

    /// Check that the signed statement names the exact module bytes.
    pub(crate) fn ensure_names_module(&self, module: &[u8]) -> Result<()> {
        let actual = format!("{:x}", Sha256::digest(module));
        if self.module_signature.module_hash != actual {
            return Err(GuardRegistryError::GuardModuleAdmissionDigestMismatch {
                expected: self.module_signature.module_hash.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Inputs used to construct the three-layer publish artifact.
#[derive(Debug, Clone)]
pub struct GuardPublishArtifactInput {
    /// Raw WIT bytes for `chio:guard/guard@0.2.0`.
    pub wit: Vec<u8>,
    /// Raw wasm component bytes.
    pub module: Vec<u8>,
    /// Raw guard manifest bytes.
    pub manifest: Vec<u8>,
    /// Config blob fields.
    pub config: GuardArtifactConfig,
}

/// Built artifact data ready for an OCI registry push.
#[derive(Clone)]
pub struct GuardPublishArtifact {
    /// Config blob with the Chio guard config media type.
    pub config: Config,
    /// Layers in normative Chio order: WIT, wasm module, guard manifest.
    pub layers: Vec<ImageLayer>,
    /// OCI image manifest with Chio artifact type and descriptors.
    pub manifest: OciImageManifest,
}

impl GuardPublishArtifact {
    /// Build the publish artifact without performing any network I/O.
    ///
    /// Refuses a config that fails [`GuardArtifactConfig::validate`] or whose
    /// signed statement does not name the exact module bytes. This does not
    /// verify the signature; the publisher signs and every loader verifies.
    pub fn build(input: GuardPublishArtifactInput) -> Result<Self> {
        input.config.validate()?;
        input.config.ensure_names_module(&input.module)?;
        let config_bytes = serde_json::to_vec(&input.config)?;
        let config = Config::new(config_bytes, GUARD_CONFIG_MEDIA_TYPE.to_owned(), None);

        let layers = vec![
            layer(input.wit, GUARD_WIT_LAYER_MEDIA_TYPE, GUARD_WIT_LAYER_ROLE),
            layer(
                input.module,
                GUARD_MODULE_LAYER_MEDIA_TYPE,
                GUARD_MODULE_LAYER_ROLE,
            ),
            layer(
                input.manifest,
                GUARD_MANIFEST_LAYER_MEDIA_TYPE,
                GUARD_MANIFEST_LAYER_ROLE,
            ),
        ];

        let annotations = BTreeMap::from([(
            GUARD_WIT_WORLD_ANNOTATION.to_owned(),
            input.config.wit_world.clone(),
        )]);

        let mut manifest = OciImageManifest::build(&layers, &config, Some(annotations));
        manifest.media_type = Some(GUARD_OCI_MANIFEST_MEDIA_TYPE.to_owned());
        manifest.artifact_type = Some(GUARD_ARTIFACT_MEDIA_TYPE.to_owned());

        Ok(Self {
            config,
            layers,
            manifest,
        })
    }
}

/// Registry push result for a guard publish operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardPublishResponse {
    /// Pullable URL for the config blob.
    pub config_url: String,
    /// URL of the tagged image manifest.
    pub manifest_url: String,
    /// Digest of the config blob included in the manifest descriptor.
    pub config_digest: String,
    /// Digest of the manifest bytes sent, the pin for a later pull.
    pub manifest_digest: String,
}

impl GuardPublishArtifact {
    /// Check that the manifest descriptors name the exact config and layer
    /// bytes, in order.
    fn ensure_descriptors_match(&self) -> Result<()> {
        let mismatch = GuardRegistryError::PublishArtifactMismatch;
        if self.manifest.config.digest != sha256_digest(&self.config.data)
            || self.manifest.config.media_type != self.config.media_type
        {
            return Err(mismatch(
                "manifest config descriptor does not name the config blob".to_owned(),
            ));
        }
        if self.manifest.layers.len() != self.layers.len() {
            return Err(mismatch(format!(
                "manifest names {} layers, artifact has {}",
                self.manifest.layers.len(),
                self.layers.len()
            )));
        }
        for (index, (descriptor, layer)) in
            self.manifest.layers.iter().zip(&self.layers).enumerate()
        {
            if descriptor.digest != sha256_digest(&layer.data)
                || descriptor.media_type != layer.media_type
            {
                return Err(mismatch(format!(
                    "manifest layer descriptor {index} does not name its layer blob"
                )));
            }
        }
        Ok(())
    }
}

impl GuardRegistryClient {
    /// Push a prebuilt guard artifact to a concrete OCI registry.
    ///
    /// Each blob is uploaded monolithically (POST, then PUT with its
    /// digest), then the manifest is put under the tag. A Bearer challenge
    /// is answered with a `pull,push` token. Any status other than the one
    /// the distribution spec names for a step fails the publish.
    pub async fn publish_guard_artifact(
        &self,
        reference: &GuardPublishRef,
        artifact: GuardPublishArtifact,
        credentials: &RegistryCredentials,
    ) -> Result<GuardPublishResponse> {
        artifact.ensure_descriptors_match()?;
        let manifest_media_type = artifact
            .manifest
            .media_type
            .clone()
            .unwrap_or_else(|| OCI_IMAGE_MEDIA_TYPE.to_owned());
        let manifest_json = serde_json::to_vec(&artifact.manifest)?;
        let manifest_digest = sha256_digest(&manifest_json);
        let base = format!(
            "{}://{}/v2/{}",
            self.scheme_for(reference.registry()),
            reference.registry(),
            reference.repository()
        );
        let mut auth = RegistryAuthState::new(
            reference.registry(),
            reference.repository(),
            RegistryScope::PullPush,
            credentials,
        );

        let config_digest = artifact.manifest.config.digest.clone();
        self.push_blob(
            &mut auth,
            &base,
            reference.registry(),
            &artifact.config.data,
            &config_digest,
        )
        .await?;
        for (descriptor, layer) in artifact.manifest.layers.iter().zip(&artifact.layers) {
            self.push_blob(
                &mut auth,
                &base,
                reference.registry(),
                &layer.data,
                &descriptor.digest,
            )
            .await?;
        }

        let manifest_url = format!("{base}/manifests/{}", reference.tag());
        let response = self
            .send_authorized(
                &mut auth,
                &manifest_url,
                PUBLISH_MAX_RESPONSE_BYTES,
                |client| {
                    client
                        .put(manifest_url.as_str())
                        .header(USER_AGENT, "chio-guard-registry")
                        .header(CONTENT_TYPE, manifest_media_type.as_str())
                        .body(manifest_json.clone())
                },
            )
            .await?;
        expect_status(&manifest_url, &response, StatusCode::CREATED)?;
        if let Some(reported) = response.headers().get(DOCKER_CONTENT_DIGEST) {
            let reported = reported.to_str().unwrap_or_default();
            if reported != manifest_digest {
                return Err(GuardRegistryError::PublishRejected {
                    url: manifest_url,
                    message: format!("registry stored manifest {reported}, sent {manifest_digest}"),
                });
            }
        }

        Ok(GuardPublishResponse {
            config_url: format!("{base}/blobs/{config_digest}"),
            manifest_url,
            config_digest,
            manifest_digest,
        })
    }

    async fn push_blob(
        &self,
        auth: &mut RegistryAuthState<'_>,
        base: &str,
        registry: &str,
        data: &[u8],
        digest: &str,
    ) -> Result<()> {
        let start_url = format!("{base}/blobs/uploads/");
        let response = self
            .send_authorized(auth, &start_url, PUBLISH_MAX_RESPONSE_BYTES, |client| {
                client
                    .post(start_url.as_str())
                    .header(USER_AGENT, "chio-guard-registry")
                    .body(Vec::<u8>::new())
            })
            .await?;
        expect_status(&start_url, &response, StatusCode::ACCEPTED)?;
        let upload_url = upload_location(&start_url, registry, &response)?;
        let response = self
            .send_authorized(auth, &upload_url, PUBLISH_MAX_RESPONSE_BYTES, |client| {
                client
                    .put(upload_url.as_str())
                    .header(USER_AGENT, "chio-guard-registry")
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .query(&[("digest", digest)])
                    .body(data.to_vec())
            })
            .await?;
        expect_status(&upload_url, &response, StatusCode::CREATED)
    }
}

fn layer(data: Vec<u8>, media_type: &str, role: &str) -> ImageLayer {
    ImageLayer::new(
        data,
        media_type.to_owned(),
        Some(BTreeMap::from([(
            GUARD_LAYER_ROLE_ANNOTATION.to_owned(),
            role.to_owned(),
        )])),
    )
}

fn expect_status(url: &str, response: &ContractResponse, expected: StatusCode) -> Result<()> {
    if response.status() == expected {
        return Ok(());
    }
    Err(GuardRegistryError::PublishRejected {
        url: url.to_owned(),
        message: format!("expected HTTP {expected}, got HTTP {}", response.status()),
    })
}

/// The upload session URL from `Location`. It must stay on the registry's
/// own scheme and authority, so credentials never go to another origin.
fn upload_location(start_url: &str, registry: &str, response: &ContractResponse) -> Result<String> {
    let rejected = |message: &str| GuardRegistryError::PublishRejected {
        url: start_url.to_owned(),
        message: message.to_owned(),
    };
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| rejected("upload response omitted Location"))?;
    let start = reqwest::Url::parse(start_url).map_err(|_| rejected("invalid upload URL"))?;
    let upload = start
        .join(location)
        .map_err(|_| rejected("invalid upload Location"))?;
    if upload.scheme() != start.scheme() || normalized_reqwest_url_authority(&upload)? != registry {
        return Err(rejected("upload Location leaves the registry origin"));
    }
    Ok(upload.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_ref_requires_explicit_tag() {
        let result = "oci://ghcr.io/chio/tool-gate".parse::<GuardPublishRef>();

        assert!(matches!(
            result,
            Err(GuardRegistryError::PublishReferenceMissingTag)
        ));
    }
}
