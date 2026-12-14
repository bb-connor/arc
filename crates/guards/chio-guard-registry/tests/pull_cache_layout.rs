#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::ffi::OsStr;
use std::fs;

use chio_guard_registry::{
    validate_cached_artifact_layout, GuardCache, GuardCacheArtifact, GuardOciRef,
    GuardRegistryError, Sha256Digest, CACHE_CONFIG_JSON_FILE, CACHE_FILE_NAMES,
    CACHE_GUARD_MANIFEST_JSON_FILE, CACHE_MANIFEST_JSON_FILE, CACHE_MODULE_WASM_FILE,
    CACHE_WIT_BIN_FILE, GUARD_ARTIFACT_MEDIA_TYPE, GUARD_CONFIG_MEDIA_TYPE,
    GUARD_MANIFEST_LAYER_MEDIA_TYPE, GUARD_MODULE_LAYER_MEDIA_TYPE, GUARD_OCI_MANIFEST_MEDIA_TYPE,
    GUARD_WIT_LAYER_MEDIA_TYPE,
};
use oci_distribution::client::{Config, ImageLayer};
use oci_distribution::manifest::OciImageManifest;
use sha2::{Digest, Sha256};

const DIGEST: &str = "sha256:bafebd36189ad3688b7b3915ea55d461e0bfcfbdde11e54b0a123999fb6be50f";
const WRONG_DIGEST: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";

#[test]
fn derives_content_addressed_cache_paths() {
    let temp = tempdir();
    let digest = digest();
    let cache = GuardCache::from_cache_home(temp.path());
    let layout = cache.layout(&digest);

    assert_eq!(cache.root(), temp.path().join("chio").join("guards"));
    assert_eq!(
        layout.directory(),
        temp.path().join("chio").join("guards").join(DIGEST)
    );
    assert_eq!(
        layout.manifest_json_path(),
        layout.directory().join(CACHE_MANIFEST_JSON_FILE)
    );
    assert_eq!(
        layout.config_json_path(),
        layout.directory().join(CACHE_CONFIG_JSON_FILE)
    );
    assert_eq!(
        layout.wit_bin_path(),
        layout.directory().join(CACHE_WIT_BIN_FILE)
    );
    assert_eq!(
        layout.module_wasm_path(),
        layout.directory().join(CACHE_MODULE_WASM_FILE)
    );
    assert_eq!(
        layout.guard_manifest_json_path(),
        layout.directory().join(CACHE_GUARD_MANIFEST_JSON_FILE)
    );
}

#[test]
fn exposes_normative_cache_file_names() {
    let temp = tempdir();
    let layout = GuardCache::from_cache_home(temp.path()).layout(&digest());
    let paths = layout.file_paths();

    assert_eq!(
        CACHE_FILE_NAMES,
        [
            "manifest.json",
            "config.json",
            "wit.bin",
            "module.wasm",
            "guard-manifest.json",
        ]
    );
    assert_eq!(
        paths[0].file_name(),
        Some(OsStr::new(CACHE_MANIFEST_JSON_FILE))
    );
    assert_eq!(
        paths[1].file_name(),
        Some(OsStr::new(CACHE_CONFIG_JSON_FILE))
    );
    assert_eq!(paths[2].file_name(), Some(OsStr::new(CACHE_WIT_BIN_FILE)));
    assert_eq!(
        paths[3].file_name(),
        Some(OsStr::new(CACHE_MODULE_WASM_FILE))
    );
    assert_eq!(
        paths[4].file_name(),
        Some(OsStr::new(CACHE_GUARD_MANIFEST_JSON_FILE))
    );
    assert_eq!(paths.len(), CACHE_FILE_NAMES.len());
}

#[test]
fn rejects_unpinned_or_non_sha256_pull_references() {
    assert!(matches!(
        "oci://ghcr.io/chio/tool-gate:latest".parse::<GuardOciRef>(),
        Err(GuardRegistryError::TaggedDigestReference)
    ));
    assert!(matches!(
        "oci://ghcr.io/chio/tool-gate".parse::<GuardOciRef>(),
        Err(GuardRegistryError::MissingDigest)
    ));
    assert!(matches!(
        "oci://ghcr.io/chio/tool-gate@sha512:2222222222222222222222222222222222222222222222222222222222222222"
            .parse::<GuardOciRef>(),
        Err(GuardRegistryError::InvalidSha256Digest)
    ));
    assert!(matches!(
        "oci://ghcr.io/chio/tool-gate@sha256:AAAA222222222222222222222222222222222222222222222222222222222222"
            .parse::<GuardOciRef>(),
        Err(GuardRegistryError::InvalidSha256Digest)
    ));
}

#[test]
fn writes_fixture_bytes_to_cache_files() {
    let temp = tempdir();
    let fixture = CacheFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    let cached = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(cached) => cached,
        Err(error) => panic!("cache write should succeed: {error}"),
    };

    assert_eq!(cached.digest, fixture.digest);
    assert_eq!(
        read(&cached.layout.manifest_json_path()),
        fixture.manifest_json
    );
    assert_eq!(read(&cached.layout.config_json_path()), fixture.config_json);
    assert_eq!(read(&cached.layout.wit_bin_path()), fixture.wit);
    assert_eq!(read(&cached.layout.module_wasm_path()), fixture.module);
    assert_eq!(
        read(&cached.layout.guard_manifest_json_path()),
        fixture.guard_manifest_json
    );
}

#[test]
fn rejects_manifest_json_that_does_not_match_pinned_digest() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let fixture = CacheFixture::new();
    let digest = match WRONG_DIGEST.parse::<Sha256Digest>() {
        Ok(digest) => digest,
        Err(error) => panic!("fixture digest should parse: {error}"),
    };

    let err = match cache.write_artifact(&digest, fixture.artifact()) {
        Ok(_) => panic!("expected digest mismatch"),
        Err(error) => error,
    };
    assert!(matches!(
        err,
        GuardRegistryError::ManifestDigestMismatch { .. }
    ));
}

#[test]
fn rejects_descriptor_mismatch_before_cache_write() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let mut fixture = CacheFixture::new();
    fixture.wit.push(b'!');

    let err = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(_) => panic!("expected descriptor digest mismatch"),
        Err(error) => error,
    };
    assert!(matches!(
        err,
        GuardRegistryError::DescriptorDigestMismatch {
            artifact: "wit.bin",
            ..
        }
    ));
    assert!(
        !cache.layout(&fixture.digest).manifest_json_path().exists(),
        "descriptor mismatch must not admit partial cache writes"
    );
}

#[test]
fn cache_admission_matches_layers_by_media_type_not_position() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let mut fixture = CacheFixture::new();
    fixture.reorder_manifest_layers([1, 2, 0]);

    let cached = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(cached) => cached,
        Err(error) => panic!("reordered manifest layers should admit by media type: {error}"),
    };

    assert_eq!(read(&cached.layout.wit_bin_path()), fixture.wit);
    assert_eq!(read(&cached.layout.module_wasm_path()), fixture.module);
    assert_eq!(
        read(&cached.layout.guard_manifest_json_path()),
        fixture.guard_manifest_json
    );
}

#[test]
fn rejects_manifest_with_wrong_top_level_artifact_type() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let mut fixture = CacheFixture::new();
    fixture.set_manifest_artifact_type(Some("application/example.invalid".to_owned()));

    let err = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(_) => panic!("expected wrong top-level artifact type to fail"),
        Err(error) => error,
    };

    assert!(matches!(
        err,
        GuardRegistryError::DescriptorMediaTypeMismatch {
            artifact: "manifest.json",
            expected: GUARD_ARTIFACT_MEDIA_TYPE,
            ..
        }
    ));
}

#[test]
fn rejects_manifest_with_missing_top_level_artifact_type() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let mut fixture = CacheFixture::new();
    fixture.set_manifest_artifact_type(None);

    let err = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(_) => panic!("expected missing top-level artifact type to fail"),
        Err(error) => error,
    };

    assert!(matches!(
        err,
        GuardRegistryError::DescriptorMediaTypeMismatch {
            artifact: "manifest.json",
            expected: GUARD_ARTIFACT_MEDIA_TYPE,
            ..
        }
    ));
}

#[test]
fn rejects_manifest_with_wrong_top_level_manifest_media_type() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    let mut fixture = CacheFixture::new();
    fixture.set_manifest_media_type(Some("application/example.invalid".to_owned()));

    let err = match cache.write_artifact(&fixture.digest, fixture.artifact()) {
        Ok(_) => panic!("expected wrong top-level media type to fail"),
        Err(error) => error,
    };

    assert!(matches!(
        err,
        GuardRegistryError::DescriptorMediaTypeMismatch {
            artifact: "manifest.json",
            expected: GUARD_OCI_MANIFEST_MEDIA_TYPE,
            ..
        }
    ));
}

#[test]
fn leftover_sigstore_bundle_fails_cache_layout() {
    let temp = tempdir();
    let fixture = CacheFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    let cached = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap();
    let leftover = cached.layout.directory().join("sigstore-bundle.json");
    fs::write(&leftover, br#"{"bundle":"old"}"#).unwrap();

    let err = validate_cached_artifact_layout(&fixture.digest, &cached.layout).unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::CacheStrayFile { ref path } if *path == leftover),
        "a leftover bundle must fail the closed layout, got {err:?}"
    );

    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::CacheStrayFile { .. }),
        "a rewrite must not adopt a directory holding a leftover bundle, got {err:?}"
    );
}

#[test]
fn config_descriptor_round_trips_through_cache() {
    let temp = tempdir();
    let fixture = CacheFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    let cached = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap();

    let cached_config = read(&cached.layout.config_json_path());
    assert_eq!(cached_config, fixture.config_json);
    let decoded = chio_guard_registry::GuardArtifactConfig::decode(&cached_config).unwrap();
    assert_eq!(decoded.schema_version, "chio.guard.config.v2");
    assert_eq!(decoded.signer, decoded.module_signature.signer);
    assert_eq!(
        decoded.module_signature.module_hash,
        common::sha256_hex(&fixture.module)
    );
    validate_cached_artifact_layout(&fixture.digest, &cached.layout).unwrap();
}

#[test]
fn registry_descriptor_without_module_signature_is_refused() {
    let temp = tempdir();
    let mut fixture = CacheFixture::new();
    let mut config = fixture.config_value();
    config.as_object_mut().unwrap().remove("module_signature");
    fixture.set_config(config);
    let cache = GuardCache::from_cache_home(temp.path());

    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::Input(_)),
        "a config without module_signature must be refused, got {err:?}"
    );
}

#[test]
fn config_without_key_id_signer_is_refused() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());
    for signer in [
        serde_json::Value::Null,
        serde_json::json!("ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        serde_json::json!("ABCDEF"),
    ] {
        let mut fixture = CacheFixture::new();
        let mut config = fixture.config_value();
        config["signer"] = signer.clone();
        fixture.set_config(config);
        let err = cache
            .write_artifact(&fixture.digest, fixture.artifact())
            .unwrap_err();
        assert!(
            matches!(err, GuardRegistryError::Input(_)),
            "config signer {signer} must be refused, got {err:?}"
        );
    }

    let mut fixture = CacheFixture::new();
    let mut config = fixture.config_value();
    let signer = config.as_object_mut().unwrap().remove("signer").unwrap();
    config["signer_public_key"] = signer;
    fixture.set_config(config);
    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::Input(_)),
        "the retired signer_public_key member must be refused, got {err:?}"
    );
}

#[test]
fn config_requires_signed_module_and_matching_signer() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());

    // A config signer other than the statement signer.
    let mut fixture = CacheFixture::new();
    let mut config = fixture.config_value();
    config["signer"] = serde_json::json!(common::Publisher::from_seed(42).id.to_hex());
    fixture.set_config(config);
    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::GuardConfigSignerMismatch { .. }),
        "config and statement signers must agree, got {err:?}"
    );

    // A statement over other module bytes.
    let mut fixture = CacheFixture::new();
    fixture.set_module(b"\0asm\x01\0\0\0changed");
    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(
            err,
            GuardRegistryError::GuardModuleAdmissionDigestMismatch { .. }
        ),
        "the statement must name the cached module bytes, got {err:?}"
    );

    // A v1 schema version.
    let mut fixture = CacheFixture::new();
    let mut config = fixture.config_value();
    config["schema_version"] = serde_json::json!("chio.guard.config.v1");
    fixture.set_config(config);
    let err = cache
        .write_artifact(&fixture.digest, fixture.artifact())
        .unwrap_err();
    assert!(
        matches!(err, GuardRegistryError::GuardConfigInvalid(_)),
        "a v1 config must be refused, got {err:?}"
    );
}

fn digest() -> Sha256Digest {
    match DIGEST.parse::<Sha256Digest>() {
        Ok(digest) => digest,
        Err(error) => panic!("fixture digest should parse: {error}"),
    }
}

fn tempdir() -> tempfile::TempDir {
    match tempfile::tempdir() {
        Ok(temp) => temp,
        Err(error) => panic!("tempdir should be created: {error}"),
    }
}

fn read(path: &std::path::Path) -> Vec<u8> {
    match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => panic!("failed to read {}: {error}", path.display()),
    }
}

struct CacheFixture {
    manifest_json: Vec<u8>,
    config_json: Vec<u8>,
    wit: Vec<u8>,
    module: Vec<u8>,
    guard_manifest_json: Vec<u8>,
    digest: Sha256Digest,
}

impl CacheFixture {
    fn new() -> Self {
        let signed = common::SignedFixture::new();
        Self::from_parts(
            signed.config_json,
            signed.wit,
            signed.module,
            signed.guard_manifest,
        )
    }

    fn from_parts(
        config_json: Vec<u8>,
        wit: Vec<u8>,
        module: Vec<u8>,
        guard_manifest_json: Vec<u8>,
    ) -> Self {
        let config = Config::new(
            config_json.clone(),
            GUARD_CONFIG_MEDIA_TYPE.to_owned(),
            None,
        );
        let layers = vec![
            ImageLayer::new(wit.clone(), GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(), None),
            ImageLayer::new(
                module.clone(),
                GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(),
                None,
            ),
            ImageLayer::new(
                guard_manifest_json.clone(),
                GUARD_MANIFEST_LAYER_MEDIA_TYPE.to_owned(),
                None,
            ),
        ];
        let mut manifest = OciImageManifest::build(&layers, &config, None);
        manifest.media_type = Some(GUARD_OCI_MANIFEST_MEDIA_TYPE.to_owned());
        manifest.artifact_type = Some(GUARD_ARTIFACT_MEDIA_TYPE.to_owned());
        let manifest_json = match serde_json::to_vec(&manifest) {
            Ok(bytes) => bytes,
            Err(error) => panic!("fixture OCI manifest should serialize: {error}"),
        };
        let digest_text = format!("sha256:{:x}", Sha256::digest(&manifest_json));
        let digest = match digest_text.parse::<Sha256Digest>() {
            Ok(digest) => digest,
            Err(error) => panic!("fixture digest should parse: {error}"),
        };
        Self {
            manifest_json,
            config_json,
            wit,
            module,
            guard_manifest_json,
            digest,
        }
    }

    fn artifact(&self) -> GuardCacheArtifact<'_> {
        GuardCacheArtifact {
            manifest_json: &self.manifest_json,
            config_json: &self.config_json,
            wit: &self.wit,
            module: &self.module,
            guard_manifest_json: &self.guard_manifest_json,
        }
    }

    fn config_value(&self) -> serde_json::Value {
        serde_json::from_slice(&self.config_json).unwrap()
    }

    /// Replace the config and rebuild the OCI manifest so its descriptor
    /// still matches; only the config content is wrong.
    fn set_config(&mut self, value: serde_json::Value) {
        *self = Self::from_parts(
            serde_json::to_vec(&value).unwrap(),
            self.wit.clone(),
            self.module.clone(),
            self.guard_manifest_json.clone(),
        );
    }

    /// Replace the module bytes and rebuild the OCI manifest, keeping the
    /// signed statement.
    fn set_module(&mut self, module: &[u8]) {
        *self = Self::from_parts(
            self.config_json.clone(),
            self.wit.clone(),
            module.to_vec(),
            self.guard_manifest_json.clone(),
        );
    }

    fn reorder_manifest_layers(&mut self, order: [usize; 3]) {
        let mut manifest = match serde_json::from_slice::<OciImageManifest>(&self.manifest_json) {
            Ok(manifest) => manifest,
            Err(error) => panic!("fixture OCI manifest should parse: {error}"),
        };
        manifest.layers = order
            .into_iter()
            .map(|index| manifest.layers[index].clone())
            .collect();
        self.manifest_json = match serde_json::to_vec(&manifest) {
            Ok(bytes) => bytes,
            Err(error) => panic!("reordered fixture OCI manifest should serialize: {error}"),
        };
        let digest_text = format!("sha256:{:x}", Sha256::digest(&self.manifest_json));
        self.digest = match digest_text.parse::<Sha256Digest>() {
            Ok(digest) => digest,
            Err(error) => panic!("reordered fixture digest should parse: {error}"),
        };
    }

    fn set_manifest_artifact_type(&mut self, artifact_type: Option<String>) {
        let mut manifest = self.parse_manifest();
        manifest.artifact_type = artifact_type;
        self.replace_manifest(manifest);
    }

    fn set_manifest_media_type(&mut self, media_type: Option<String>) {
        let mut manifest = self.parse_manifest();
        manifest.media_type = media_type;
        self.replace_manifest(manifest);
    }

    fn parse_manifest(&self) -> OciImageManifest {
        match serde_json::from_slice::<OciImageManifest>(&self.manifest_json) {
            Ok(manifest) => manifest,
            Err(error) => panic!("fixture OCI manifest should parse: {error}"),
        }
    }

    fn replace_manifest(&mut self, manifest: OciImageManifest) {
        self.manifest_json = match serde_json::to_vec(&manifest) {
            Ok(bytes) => bytes,
            Err(error) => panic!("fixture OCI manifest should serialize: {error}"),
        };
        let digest_text = format!("sha256:{:x}", Sha256::digest(&self.manifest_json));
        self.digest = match digest_text.parse::<Sha256Digest>() {
            Ok(digest) => digest,
            Err(error) => panic!("fixture digest should parse: {error}"),
        };
    }
}
