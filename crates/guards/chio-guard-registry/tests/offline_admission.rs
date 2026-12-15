//! Offline and online cache load admission through the real guard module
//! verifier. Every case uses a module signed by a GuardModule `RoleSigner`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use chio_core_types::crypto::AuthorityRole;
use chio_guard_registry::{
    load_guard_with_policy, GuardCache, GuardCacheLayout, GuardLoadEvent, GuardLoadEventResult,
    GuardLoadSource, GuardModuleExpectation, GuardNetworkState, GuardOfflineLoad,
    GuardOfflineLoadError, GuardOfflineLoadRequest, GuardOfflineLoadResult, GuardRegistryError,
    Sha256Digest, CHIO_GUARD_VERIFY_EVENT,
};
use chio_wasm_guards::{TrustedGuardModuleKeys, WasmGuardError};
use common::{tempdir, Publisher, SignedFixture, MODULE_BYTES, NAME, VERSION};

fn load(
    cache: &GuardCache,
    digest: &Sha256Digest,
    network: GuardNetworkState,
    expected: GuardModuleExpectation<'_>,
) -> GuardOfflineLoadResult<GuardOfflineLoad> {
    load_guard_with_policy(GuardOfflineLoadRequest {
        cache,
        digest,
        network,
        expected,
    })
}

#[test]
fn admission_with_matching_digest_loads() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache(&cache);

    let load = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    )
    .unwrap();

    assert_eq!(load.digest, fixture.digest);
    assert_eq!(load.admission.module().bytes(), MODULE_BYTES);
    assert_eq!(
        load.admission.module_sha256(),
        common::sha256_hex(MODULE_BYTES)
    );
    assert_eq!(load.admission.signer(), &fixture.publisher.id);
    assert_eq!(load.admission.module().name(), NAME);
    assert_eq!(load.admission.module().version(), VERSION);
    assert_eq!(load.event.event, CHIO_GUARD_VERIFY_EVENT);
    assert_eq!(load.event.result, GuardLoadEventResult::Allow);
    assert_eq!(load.event.source, GuardLoadSource::OfflineCache);
    assert_eq!(
        load.event.module_sha256.as_deref(),
        Some(common::sha256_hex(MODULE_BYTES).as_str())
    );
    assert_eq!(
        load.event.signer.as_deref(),
        Some(fixture.publisher.id.to_hex().as_str())
    );
    assert_eq!(load.event.reason, None);
}

#[test]
fn cache_hit_is_verified_again_on_every_load() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache(&cache);

    for _ in 0..2 {
        load(
            &cache,
            &fixture.digest,
            GuardNetworkState::Offline,
            fixture.expectation(),
        )
        .unwrap();
    }

    // The same cache entry, now under host trust that no longer holds the
    // publisher: a cache hit alone never admits.
    let other_trust = Publisher::from_seed(42).trust();
    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        GuardModuleExpectation {
            trusted: &other_trust,
            ..fixture.expectation()
        },
    );
    let (source, event) = cached_signature_denial(result);
    assert_refused_with(&source, "guard_module_signer_untrusted");
    assert_deny_event(
        &event,
        &fixture.digest,
        GuardLoadSource::OfflineCache,
        "signature-verification-failed",
    );
}

#[test]
fn offline_load_denies_tampered_cache_files_before_verification() {
    for case in [
        TamperCase::Manifest,
        TamperCase::Config,
        TamperCase::Wit,
        TamperCase::Module,
        TamperCase::GuardManifest,
    ] {
        let temp = tempdir();
        let fixture = SignedFixture::new();
        let cache = GuardCache::from_cache_home(temp.path());
        let layout = fixture.write_cache(&cache);
        write_tampered_file(&tamper_path(&layout, case));

        match load(
            &cache,
            &fixture.digest,
            GuardNetworkState::Offline,
            fixture.expectation(),
        ) {
            Err(GuardOfflineLoadError::CacheIntegrityDenied {
                digest: denied_digest,
                source,
                event,
            }) => {
                assert_eq!(denied_digest, fixture.digest.as_str());
                assert_cache_integrity_error(&source, case);
                assert_deny_event(
                    &event,
                    &fixture.digest,
                    GuardLoadSource::OfflineCache,
                    "cache-integrity-failed",
                );
            }
            other => panic!("expected cache integrity denial for {case:?}, got {other:?}"),
        }
    }
}

#[test]
fn offline_rejects_stale_admission_for_changed_bytes() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    let layout = fixture.write_cache(&cache);
    let first = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    )
    .unwrap();

    fs::write(layout.module_wasm_path(), b"\0asm\x01\0\0\0changed").unwrap();

    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    );
    assert!(
        matches!(
            result,
            Err(GuardOfflineLoadError::CacheIntegrityDenied { .. })
        ),
        "changed cached bytes must not reuse the earlier admission, got {result:?}"
    );
    // The earlier admission still holds the bytes it verified.
    assert_eq!(first.admission.module().bytes(), MODULE_BYTES);
}

#[test]
fn admission_for_another_module_digest_is_refused() {
    let temp = tempdir();
    let mut fixture = SignedFixture::new();
    // The module layer and its descriptor change; the signed statement still
    // names the original bytes.
    fixture.set_module(b"\0asm\x01\0\0\0other");
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache_raw(&cache);

    match load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    ) {
        Err(GuardOfflineLoadError::CacheIntegrityDenied { source, event, .. }) => {
            assert!(
                matches!(
                    *source,
                    GuardRegistryError::GuardModuleAdmissionDigestMismatch { .. }
                ),
                "expected a digest mismatch, got {source:?}"
            );
            assert_deny_event(
                &event,
                &fixture.digest,
                GuardLoadSource::OfflineCache,
                "guard_module_admission_digest_mismatch",
            );
        }
        other => panic!("expected an admission digest mismatch, got {other:?}"),
    }
}

#[test]
fn cached_signature_swap_is_refused_on_reload() {
    let temp = tempdir();
    let mut fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());

    // Swap in a signature made by another key over the same statement while
    // the statement still names the pinned signer.
    let forged = Publisher::from_seed(42).sign(MODULE_BYTES, NAME, VERSION);
    let mut config = fixture.config_value();
    config["module_signature"]["signature"] = serde_json::to_value(&forged.signature).unwrap();
    fixture.set_config_json(config);
    fixture.write_cache_raw(&cache);

    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    );
    let (source, event) = cached_signature_denial(result);
    assert_refused_with(&source, "module signature rejected");
    assert_deny_event(
        &event,
        &fixture.digest,
        GuardLoadSource::OfflineCache,
        "signature-verification-failed",
    );
}

#[test]
fn untrusted_guard_module_signer_is_refused() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache(&cache);
    let other_trust = Publisher::from_seed(42).trust();

    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        GuardModuleExpectation {
            trusted: &other_trust,
            ..fixture.expectation()
        },
    );
    let (source, _) = cached_signature_denial(result);
    assert_refused_with(&source, "guard_module_signer_untrusted");
}

#[test]
fn empty_guard_module_trust_is_refused() {
    let result =
        TrustedGuardModuleKeys::new(std::iter::empty::<chio_core_types::crypto::PublicKey>());
    assert!(
        matches!(
            result,
            Err(WasmGuardError::GuardModuleTrustedSignersUnconfigured)
        ),
        "an empty trust set must not construct, got {result:?}"
    );
}

#[test]
fn guard_module_wrong_role_is_refused() {
    let temp = tempdir();
    let mut fixture = SignedFixture::new();
    let wrong_role = Publisher::with_role(common::PUBLISHER_SEED, AuthorityRole::Receipt);
    // `sign_module` refuses a non-GuardModule signer before signing.
    assert!(
        chio_wasm_guards::sign_module(&wrong_role.signer, MODULE_BYTES, NAME, VERSION).is_err()
    );

    // A Receipt-role signature over the module statement bytes does not
    // verify under the GuardModule wrapper.
    let receipt_sig = chio_core_types::crypto::sign_wrapped(
        &wrong_role.keypair,
        "chio.receipt.v1",
        &serde_json::json!({
            "module_hash": common::sha256_hex(MODULE_BYTES),
            "module_name": NAME,
            "signer": fixture.publisher.id,
            "version": VERSION,
        }),
    )
    .unwrap()
    .0
    .signature;
    let mut config = fixture.config_value();
    config["module_signature"]["signature"] = serde_json::to_value(&receipt_sig).unwrap();
    fixture.set_config_json(config);
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache_raw(&cache);

    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    );
    let (source, _) = cached_signature_denial(result);
    assert_refused_with(&source, "module signature rejected");
}

#[test]
fn changed_module_name_or_version_is_refused() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache(&cache);

    for (name, version) in [("other-guard", VERSION), (NAME, "2.0.0")] {
        let result = load(
            &cache,
            &fixture.digest,
            GuardNetworkState::Offline,
            GuardModuleExpectation {
                name,
                version,
                ..fixture.expectation()
            },
        );
        let (source, _) = cached_signature_denial(result);
        assert!(
            matches!(*source, GuardRegistryError::GuardManifestMismatch(_)),
            "expected {name} {version} to be refused, got {source:?}"
        );
    }
}

#[test]
fn descriptor_signer_mismatch_is_refused() {
    let temp = tempdir();
    let cache = GuardCache::from_cache_home(temp.path());

    // The guard manifest layer pins a different signer from the config.
    let mut fixture = SignedFixture::new();
    let other = Publisher::from_seed(42);
    fixture.guard_manifest = common::guard_manifest_yaml(MODULE_BYTES, &other.id);
    fixture.rebuild_manifest();
    fixture.write_cache(&cache);
    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    );
    let (source, _) = cached_signature_denial(result);
    assert!(
        matches!(*source, GuardRegistryError::GuardManifestMismatch(_)),
        "manifest signer must equal the pin, got {source:?}"
    );

    // A wholly re-signed artifact from another publisher, loaded under the
    // host's original pin, even when the host also trusts that publisher.
    let mut fixture = SignedFixture::new();
    let pinned = fixture.publisher.id;
    let resigned = other.sign(MODULE_BYTES, NAME, VERSION);
    let config = chio_guard_registry::GuardArtifactConfig::new(resigned, 1_000_000, 65_536, "x");
    fixture.config_json = serde_json::to_vec(&config).unwrap();
    fixture.guard_manifest = common::guard_manifest_yaml(MODULE_BYTES, &pinned);
    fixture.rebuild_manifest();
    fixture.write_cache(&cache);
    let both = TrustedGuardModuleKeys::new([
        fixture.publisher.keypair.public_key(),
        other.keypair.public_key(),
    ])
    .unwrap();
    let result = load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        GuardModuleExpectation {
            name: NAME,
            version: VERSION,
            signer: &pinned,
            trusted: &both,
        },
    );
    let (source, _) = cached_signature_denial(result);
    assert_refused_with(&source, "does not match the pinned signer");
}

#[test]
fn stray_cache_file_denies_load() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    let layout = fixture.write_cache(&cache);
    fs::write(
        layout.directory().join("leftover-bundle.json"),
        br#"{"bundle":"old"}"#,
    )
    .unwrap();

    match load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    ) {
        Err(GuardOfflineLoadError::CacheIntegrityDenied { source, .. }) => {
            assert!(
                matches!(*source, GuardRegistryError::CacheStrayFile { .. }),
                "expected a stray file refusal, got {source:?}"
            );
        }
        other => panic!("a leftover bundle must deny the load, got {other:?}"),
    }
}

#[test]
fn offline_uncached_denies_without_verification() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());

    match load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Offline,
        fixture.expectation(),
    ) {
        Err(GuardOfflineLoadError::OfflineCacheMiss {
            digest,
            missing,
            event,
        }) => {
            assert_eq!(digest, fixture.digest.as_str());
            assert_eq!(missing.len(), chio_guard_registry::CACHE_FILE_NAMES.len());
            assert_deny_event(
                &event,
                &fixture.digest,
                GuardLoadSource::OfflineCache,
                "offline-cache-miss",
            );
        }
        other => panic!("expected an offline cache miss, got {other:?}"),
    }

    match load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Online,
        fixture.expectation(),
    ) {
        Err(GuardOfflineLoadError::OnlineCacheIncomplete { event, .. }) => assert_deny_event(
            &event,
            &fixture.digest,
            GuardLoadSource::Network,
            "online-cache-incomplete",
        ),
        other => panic!("expected an incomplete online cache, got {other:?}"),
    }
}

#[test]
fn network_signature_failure_denies_load() {
    let temp = tempdir();
    let fixture = SignedFixture::new();
    let cache = GuardCache::from_cache_home(temp.path());
    fixture.write_cache(&cache);
    let other_trust = Publisher::from_seed(42).trust();

    match load(
        &cache,
        &fixture.digest,
        GuardNetworkState::Online,
        GuardModuleExpectation {
            trusted: &other_trust,
            ..fixture.expectation()
        },
    ) {
        Err(GuardOfflineLoadError::NetworkSignatureDenied { source, event }) => {
            assert_refused_with(&source, "guard_module_signer_untrusted");
            assert_deny_event(
                &event,
                &fixture.digest,
                GuardLoadSource::Network,
                "signature-verification-failed",
            );
        }
        other => panic!("expected a network signature denial, got {other:?}"),
    }
}

#[test]
fn structured_event_labels_are_stable() {
    assert_eq!(GuardLoadEventResult::Allow.as_str(), "allow");
    assert_eq!(GuardLoadEventResult::Deny.as_str(), "deny");
    assert_eq!(GuardLoadSource::Network.as_str(), "network");
    assert_eq!(GuardLoadSource::OfflineCache.as_str(), "offline-cache");
}

fn cached_signature_denial(
    result: GuardOfflineLoadResult<GuardOfflineLoad>,
) -> (Box<GuardRegistryError>, Box<GuardLoadEvent>) {
    match result {
        Err(GuardOfflineLoadError::CachedSignatureDenied { source, event }) => (source, event),
        other => panic!("expected a cached signature denial, got {other:?}"),
    }
}

/// Assert that `error` is a verifier refusal whose message chain names
/// `needle`.
fn assert_refused_with(error: &GuardRegistryError, needle: &str) {
    let GuardRegistryError::GuardModuleRefused(inner) = error else {
        panic!("expected a verifier refusal, got {error:?}");
    };
    let text = inner.to_string();
    assert!(
        text.contains(needle),
        "expected the refusal to name {needle:?}, got {text:?}"
    );
}

fn assert_deny_event(
    event: &GuardLoadEvent,
    digest: &Sha256Digest,
    source: GuardLoadSource,
    reason: &str,
) {
    assert_eq!(event.event, CHIO_GUARD_VERIFY_EVENT);
    assert_eq!(event.result, GuardLoadEventResult::Deny);
    assert_eq!(event.source, source);
    assert_eq!(event.digest, digest.as_str());
    assert_eq!(event.module_sha256, None);
    assert_eq!(event.signer, None);
    assert_eq!(event.reason.as_deref(), Some(reason));
}

#[derive(Debug, Clone, Copy)]
enum TamperCase {
    Manifest,
    Config,
    Wit,
    Module,
    GuardManifest,
}

fn tamper_path(layout: &GuardCacheLayout, case: TamperCase) -> PathBuf {
    match case {
        TamperCase::Manifest => layout.manifest_json_path(),
        TamperCase::Config => layout.config_json_path(),
        TamperCase::Wit => layout.wit_bin_path(),
        TamperCase::Module => layout.module_wasm_path(),
        TamperCase::GuardManifest => layout.guard_manifest_json_path(),
    }
}

fn write_tampered_file(path: &Path) {
    fs::write(path, b"tampered-cache-bytes").unwrap();
}

fn assert_cache_integrity_error(error: &GuardRegistryError, case: TamperCase) {
    let expected = match case {
        TamperCase::Manifest => {
            assert!(
                matches!(error, GuardRegistryError::ManifestDigestMismatch { .. }),
                "unexpected cache integrity error: {error:?}"
            );
            return;
        }
        TamperCase::Config => "config.json",
        TamperCase::Wit => "wit.bin",
        TamperCase::Module => "module.wasm",
        TamperCase::GuardManifest => "guard-manifest.json",
    };
    assert!(
        matches!(
            error,
            GuardRegistryError::DescriptorDigestMismatch { artifact, .. } if *artifact == expected
        ),
        "unexpected cache integrity error for {case:?}: {error:?}"
    );
}
