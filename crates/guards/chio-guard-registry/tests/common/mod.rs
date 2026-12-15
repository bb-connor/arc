//! Signed guard artifact fixtures shared by the registry integration tests.
//!
//! Every fixture is signed by a real GuardModule `RoleSigner` and verified
//! by the real guard module verifier. There is no stubbed verifier.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::sync::Arc;

use chio_core_types::crypto::{AuthorityRole, KeyId, Keypair, RoleSigner, Signer};
use chio_guard_registry::wire::{Config, ImageLayer, OciImageManifest};
use chio_guard_registry::{
    GuardArtifactConfig, GuardCache, GuardCacheArtifact, GuardCacheLayout, GuardModuleExpectation,
    Sha256Digest, GUARD_ARTIFACT_MEDIA_TYPE, GUARD_CONFIG_MEDIA_TYPE,
    GUARD_MANIFEST_LAYER_MEDIA_TYPE, GUARD_MODULE_LAYER_MEDIA_TYPE, GUARD_OCI_MANIFEST_MEDIA_TYPE,
    GUARD_WIT_LAYER_MEDIA_TYPE, GUARD_WIT_WORLD,
};
use chio_wasm_guards::{sign_module, SignedWasmModule, TrustedGuardModuleKeys};
use sha2::{Digest, Sha256};

/// Module name every fixture signs.
pub const NAME: &str = "fixture-guard";
/// Module version every fixture signs.
pub const VERSION: &str = "1.0.0";
/// Module bytes every fixture signs. Admission does not instantiate them.
pub const MODULE_BYTES: &[u8] = b"\0asm\x01\0\0\0";
/// Seed of the default publisher.
pub const PUBLISHER_SEED: u8 = 41;

/// A GuardModule publisher.
pub struct Publisher {
    pub signer: RoleSigner,
    pub id: KeyId,
    pub keypair: Keypair,
}

impl Publisher {
    pub fn from_seed(seed: u8) -> Self {
        Self::with_role(seed, AuthorityRole::GuardModule)
    }

    pub fn with_role(seed: u8, role: AuthorityRole) -> Self {
        let keypair = Keypair::from_seed(&[seed; 32]);
        let id = keypair.public_key().id();
        let signer = RoleSigner::new(role, Arc::new(keypair.clone()));
        Self {
            signer,
            id,
            keypair,
        }
    }

    /// Host trust holding only this publisher.
    pub fn trust(&self) -> TrustedGuardModuleKeys {
        TrustedGuardModuleKeys::new([self.keypair.public_key()]).unwrap()
    }

    pub fn sign(&self, module: &[u8], name: &str, version: &str) -> SignedWasmModule {
        sign_module(&self.signer, module, name, version).unwrap()
    }
}

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// A `guard-manifest.yaml` layer pinning `signer` for `module`.
pub fn guard_manifest_yaml(module: &[u8], signer: &KeyId) -> Vec<u8> {
    format!(
        "name: {NAME}\nversion: \"{VERSION}\"\nabi_version: \"1\"\nwit_world: {GUARD_WIT_WORLD}\nwasm_path: module.wasm\nwasm_sha256: \"{}\"\nsigner: \"{}\"\n",
        sha256_hex(module),
        signer.to_hex()
    )
    .into_bytes()
}

/// One signed three-layer guard artifact plus its OCI manifest.
pub struct SignedFixture {
    pub publisher: Publisher,
    pub trusted: TrustedGuardModuleKeys,
    pub manifest_json: Vec<u8>,
    pub config_json: Vec<u8>,
    pub wit: Vec<u8>,
    pub module: Vec<u8>,
    pub guard_manifest: Vec<u8>,
    pub digest: Sha256Digest,
}

impl SignedFixture {
    /// A correctly signed fixture from the default publisher.
    pub fn new() -> Self {
        let publisher = Publisher::from_seed(PUBLISHER_SEED);
        let signed = publisher.sign(MODULE_BYTES, NAME, VERSION);
        let config = GuardArtifactConfig::new(signed, 1_000_000, 65_536, "fixture");
        let config_json = serde_json::to_vec(&config).unwrap();
        let guard_manifest = guard_manifest_yaml(MODULE_BYTES, &publisher.id);
        let trusted = publisher.trust();
        let mut fixture = Self {
            publisher,
            trusted,
            manifest_json: Vec::new(),
            config_json,
            wit: b"package chio:guard@0.2.0;".to_vec(),
            module: MODULE_BYTES.to_vec(),
            guard_manifest,
            digest: placeholder_digest(),
        };
        fixture.rebuild_manifest();
        fixture
    }

    /// Host expectations matching the fixture.
    pub fn expectation(&self) -> GuardModuleExpectation<'_> {
        GuardModuleExpectation {
            name: NAME,
            version: VERSION,
            signer: &self.publisher.id,
            trusted: &self.trusted,
        }
    }

    /// Replace the config JSON with `value` and rebuild the OCI manifest so
    /// every descriptor still matches.
    pub fn set_config_json(&mut self, value: serde_json::Value) {
        self.config_json = serde_json::to_vec(&value).unwrap();
        self.rebuild_manifest();
    }

    /// The config JSON as a mutable value.
    pub fn config_value(&self) -> serde_json::Value {
        serde_json::from_slice(&self.config_json).unwrap()
    }

    /// Replace the module bytes and rebuild the OCI manifest, leaving the
    /// signed statement untouched.
    pub fn set_module(&mut self, module: &[u8]) {
        self.module = module.to_vec();
        self.rebuild_manifest();
    }

    /// Rebuild the OCI manifest and digest from the current blobs.
    pub fn rebuild_manifest(&mut self) {
        let config = Config::new(
            self.config_json.clone(),
            GUARD_CONFIG_MEDIA_TYPE.to_owned(),
            None,
        );
        let layers = vec![
            ImageLayer::new(
                self.wit.clone(),
                GUARD_WIT_LAYER_MEDIA_TYPE.to_owned(),
                None,
            ),
            ImageLayer::new(
                self.module.clone(),
                GUARD_MODULE_LAYER_MEDIA_TYPE.to_owned(),
                None,
            ),
            ImageLayer::new(
                self.guard_manifest.clone(),
                GUARD_MANIFEST_LAYER_MEDIA_TYPE.to_owned(),
                None,
            ),
        ];
        let mut manifest = OciImageManifest::build(&layers, &config, None);
        manifest.media_type = Some(GUARD_OCI_MANIFEST_MEDIA_TYPE.to_owned());
        manifest.artifact_type = Some(GUARD_ARTIFACT_MEDIA_TYPE.to_owned());
        self.manifest_json = serde_json::to_vec(&manifest).unwrap();
        self.digest = format!("sha256:{:x}", Sha256::digest(&self.manifest_json))
            .parse()
            .unwrap();
    }

    pub fn artifact(&self) -> GuardCacheArtifact<'_> {
        GuardCacheArtifact {
            manifest_json: &self.manifest_json,
            config_json: &self.config_json,
            wit: &self.wit,
            module: &self.module,
            guard_manifest_json: &self.guard_manifest,
        }
    }

    /// Write the fixture through the cache admission path.
    pub fn write_cache(&self, cache: &GuardCache) -> GuardCacheLayout {
        cache
            .write_artifact(&self.digest, self.artifact())
            .unwrap()
            .layout
    }

    /// Write the fixture files directly, bypassing cache admission, to model
    /// a cache entry changed on disk after it was admitted.
    pub fn write_cache_raw(&self, cache: &GuardCache) -> GuardCacheLayout {
        let layout = cache.layout(&self.digest);
        fs::create_dir_all(layout.directory()).unwrap();
        fs::write(layout.manifest_json_path(), &self.manifest_json).unwrap();
        fs::write(layout.config_json_path(), &self.config_json).unwrap();
        fs::write(layout.wit_bin_path(), &self.wit).unwrap();
        fs::write(layout.module_wasm_path(), &self.module).unwrap();
        fs::write(layout.guard_manifest_json_path(), &self.guard_manifest).unwrap();
        layout
    }
}

fn placeholder_digest() -> Sha256Digest {
    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        .parse()
        .unwrap()
}

pub fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// Key id of a `Signer`, for tests that only hold the trait object.
pub fn signer_id(signer: &dyn Signer) -> KeyId {
    signer.public_key().unwrap().id()
}
