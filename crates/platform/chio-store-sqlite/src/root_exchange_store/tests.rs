use chio_core::capability::scope::ChioScope;
use chio_core::capability::token::{CapabilityToken, CapabilityTokenBody};
use std::sync::Arc;

use chio_core::crypto::{AuthorityRole, Keypair, RoleSigner};
use chio_core::root_authority::Sha256Digest;
use chio_core::tenant_index::KeyedIndexValue;
use serde_json::{json, Value};

use chio_core::root_authority::RootPolicy;

use super::projection::RootRow;
use super::reads::retain_policy;
use super::support;
use super::{canonical_blob, RetainedArtifact, RootExchangeStoreError, RootTags};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

use chio_core::capability::anchor::DELEGATION_CONTEXT_DIGEST_DOMAIN;

fn digest(byte: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([byte; 32])
}

/// A root row whose columns, blobs and projection agree, over the context
/// `edit` produces from a `chio_local_as` context. The context blob is built
/// from JSON, not decoded, so the row check alone judges it.
fn local_as_row(edit: impl FnOnce(&mut Value)) -> TestResult<RootRow> {
    let exchange = Keypair::from_seed(&[2; 32]);
    let scope = ChioScope::default();
    let capability = CapabilityToken::sign(
        CapabilityTokenBody {
            id: "cap-1".into(),
            issuer: exchange.public_key().id(),
            subject: Keypair::from_seed(&[3; 32]).public_key().id(),
            scope: scope.clone(),
            issued_at: 995,
            expires_at: 1_300,
            delegation_chain: Vec::new(),
            aggregate_invocation_budget: None,
        },
        &RoleSigner::new(AuthorityRole::Capability, Arc::new(exchange.clone())),
    )?;
    let mut context = json!({
        "schema": "chio.delegation-context.v1",
        "anchor": {
            "kind": "chio_local_as",
            "issuer": "urn:chio:local-as",
            "artifact_retained": false,
            "replay_key_digest": digest(0x11),
            "token_iat": 995,
            "token_exp": 1_300,
            "subject": { "commit": digest(0x21), "salt_ref": "anchor.sub" },
            "tenant": { "commit": digest(0x22), "salt_ref": "anchor.tenant" },
            "claims": {}
        },
        "exchange": {
            "exchange_key": exchange.public_key(),
            "exchanged_at": 995,
            "request_digest": digest(0x12),
            "holder": "edge_session"
        },
        "root_policy_rule_id": "local-as",
        "effective_root_scope_hash": Sha256Digest::of_scope(&scope)?
    });
    edit(&mut context);
    let context_bytes = canonical_blob(&context)?;
    let key_id = digest(0xa1);
    let mut row = RootRow {
        capability_id: "cap-1".into(),
        root_policy_rule_id: "local-as".into(),
        tags: RootTags {
            subject: KeyedIndexValue {
                key_id,
                value: digest(0xb1),
            },
            tenant: KeyedIndexValue {
                key_id,
                value: digest(0xc1),
            },
        },
        replay_key_digest: digest(0x11),
        replay_bound_at: 1_000,
        client_id: "mcp-client-claude".into(),
        artifact_digest: digest(0x13),
        request_digest: digest(0x12),
        expires_at: 1_300,
        anchor_kind: "chio_local_as".into(),
        holder: "edge_session".into(),
        root_policy_digest: digest(0x14),
        provider_identity_digest: None,
        context_digest: Sha256Digest::of_domain(DELEGATION_CONTEXT_DIGEST_DOMAIN, &context_bytes),
        delegation_context: context_bytes,
        root_capability: canonical_blob(&capability)?,
        minted_at: 1_000,
        authorization_projection_digest: digest(0),
    };
    row.authorization_projection_digest = row.projection_digest()?;
    Ok(row)
}

#[test]
fn row_check_passes_a_non_jws_context_without_artifact_digest() -> TestResult {
    let stored = local_as_row(|_| {})?.verify()?;
    assert_eq!(stored.context.anchor.artifact_digest, None);
    Ok(())
}

#[test]
fn row_check_refuses_a_non_jws_context_carrying_artifact_digest() -> TestResult {
    let row = local_as_row(|context| {
        context["anchor"]["artifact_digest"] = json!(digest(0x13));
    })?;
    assert_eq!(
        row.verify().err(),
        Some(RootExchangeStoreError::AnchoredRootTampered {
            capability_id: "cap-1".into()
        })
    );
    Ok(())
}

/// A connection holding the store schema, for retention checks.
fn retention_connection() -> TestResult<rusqlite::Connection> {
    let connection = rusqlite::Connection::open_in_memory()?;
    connection.execute_batch(include_str!("../root_exchange_store.sql"))?;
    Ok(connection)
}

fn stored_policy_bytes(
    connection: &rusqlite::Connection,
    policy: &RootPolicy,
) -> TestResult<Vec<u8>> {
    Ok(connection.query_row(
        "SELECT policy FROM root_exchange_policies WHERE root_policy_digest = ?1",
        [super::digest_column(&policy.digest()?)],
        |row| row.get(0),
    )?)
}

/// `policy` with the same signing body, signed again by `signer`.
fn resigned(policy: &RootPolicy, signer: &Keypair) -> TestResult<RootPolicy> {
    let signature = signer.sign_wrapped(
        chio_core::root_authority::CHIO_ROOT_POLICY_SCHEMA,
        &chio_core::canonical::CanonicalBytes::from_serializable(&policy.signing_body())?,
    )?;
    let mut fields = policy.clone().into_fields();
    fields.signature = signature;
    Ok(RootPolicy::new(fields)?)
}

#[test]
fn retaining_a_resigned_policy_is_idempotent_and_keeps_the_first_bytes() -> TestResult {
    let mut connection = retention_connection()?;
    let first = support::loaded_policy("retain-resigned")?.policy().clone();
    let again = resigned(&first, &support::policy_keypair())?;
    // Hedged signing: the same body, different signature bytes.
    assert_eq!(first.digest()?, again.digest()?);
    assert_ne!(canonical_blob(&first)?, canonical_blob(&again)?);
    let tx = connection.transaction()?;
    retain_policy(&tx, &first)?;
    retain_policy(&tx, &again)?;
    tx.commit()?;
    assert_eq!(
        stored_policy_bytes(&connection, &first)?,
        canonical_blob(&first)?
    );
    Ok(())
}

#[test]
fn retaining_a_policy_resigned_by_an_unpinned_key_refuses() -> TestResult {
    let mut connection = retention_connection()?;
    let first = support::loaded_policy("retain-unpinned")?.policy().clone();
    let forged = resigned(&first, &Keypair::from_seed(&[0x44; 32]))?;
    let tx = connection.transaction()?;
    retain_policy(&tx, &first)?;
    assert_eq!(
        retain_policy(&tx, &forged).err(),
        Some(RootExchangeStoreError::RetainedDigestMismatch {
            kind: RetainedArtifact::RootPolicy
        })
    );
    tx.commit()?;
    assert_eq!(
        stored_policy_bytes(&connection, &first)?,
        canonical_blob(&first)?
    );
    Ok(())
}

#[test]
fn retaining_a_policy_over_a_different_stored_body_refuses() -> TestResult {
    let mut connection = retention_connection()?;
    let policy = support::loaded_policy("retain-different")?.policy().clone();
    let other = support::loaded_policy("retain-other")?.policy().clone();
    assert_ne!(policy.digest()?, other.digest()?);
    // Plant another body's bytes under this policy's digest.
    connection.execute(
        "INSERT INTO root_exchange_policies (root_policy_digest, policy) VALUES (?1, ?2)",
        rusqlite::params![
            super::digest_column(&policy.digest()?),
            canonical_blob(&other)?
        ],
    )?;
    let tx = connection.transaction()?;
    assert_eq!(
        retain_policy(&tx, &policy).err(),
        Some(RootExchangeStoreError::RetainedDigestMismatch {
            kind: RetainedArtifact::RootPolicy
        })
    );
    Ok(())
}
