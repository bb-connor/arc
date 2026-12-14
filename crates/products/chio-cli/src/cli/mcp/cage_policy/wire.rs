//! The operator signs key references and the manifest body. Detached signatures
//! and the public keys needed for offline launch travel outside that body.
use super::{
    CageBrokerBinding, CageLimitPolicy, CageMigrationPolicy, CageOperatorCeilings,
    CageReceiptRuntimePolicy, CageRuntimePolicy, CliError, McpCageLaunchPolicy,
    MAX_CAGE_POLICY_BYTES, MCP_CAGE_LAUNCH_POLICY_SCHEMA,
};
use chio_core::canonical::{CanonicalBytes, UntrustedJsonText};
use chio_core::crypto::{
    registered_wrapper_schema_role, sign_wrapped_bytes, verify_wrapped, verify_wrapped_bytes,
    AuthorityRole, KeyId, KeySet, PublicKey, RoleSigner, Signature, Signer,
};
use chio_manifest::{SignedManifest, ToolManifest};
use chio_security_types::ports::{Digest32, RecordId};
use chio_security_types::{EnterpriseMigrationHead, EnterpriseMigrationKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;

const BODY_DIGEST_DOMAIN: &[u8] = b"chio.mcp.cage-launch-policy.body-digest.v1\0";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedMcpCageLaunchPolicy {
    body: PolicyBody,
    signer: KeyId,
    signature: Signature,
    manifest_signature: Signature,
    keys: KeySet,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    schema: String,
    manifest: ToolManifest,
    manifest_signer: KeyId,
    operator_ceilings: CageOperatorCeilings,
    runtime: CageRuntimePolicy,
    limits: CageLimitPolicy,
    receipt: ReceiptPolicy,
    enterprise_migration: MigrationPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    broker: Option<CageBrokerBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptPolicy {
    database_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_anchor_root: Option<PathBuf>,
    signer_seed_path: PathBuf,
    receipt_signer: KeyId,
    capability_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MigrationPolicy {
    state_database_path: PathBuf,
    deployment_id: RecordId,
    trusted_transition_signers: Vec<KeyId>,
    head: MigrationHead,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MigrationHead {
    key: EnterpriseMigrationKey,
    transition_digest: String,
}

fn trust_error() -> CliError {
    CliError::cli_other_error("cage launch policy is not signed by the configured trust root")
}

fn keys_error() -> CliError {
    CliError::cli_other_error(
        "cage launch policy requires exactly the distinct keys named in its body",
    )
}

fn manifest_error() -> CliError {
    CliError::cli_other_error("cage launch policy manifest verification failed")
}

fn transition_digest(text: &str) -> Result<Digest32, CliError> {
    let mut digest = [0_u8; 32];
    if text.bytes().any(|byte| byte.is_ascii_uppercase())
        || hex::decode_to_slice(text, &mut digest).is_err()
    {
        return Err(CliError::cli_other_error(
            "cage migration transition digest must be lowercase SHA-256 hex",
        ));
    }
    Ok(Digest32::new(digest))
}

fn check_transitions(ids: &[KeyId]) -> Result<(), CliError> {
    if !(1..=16).contains(&ids.len()) || !ids.iter().is_sorted_by(|a, b| a < b) {
        return Err(CliError::cli_other_error(
            "cage migration trust roots must be nonempty, bounded, sorted, and unique",
        ));
    }
    Ok(())
}

impl PolicyBody {
    // The digest and the signing path share one projection. Reconstruct the
    // receipt key once from the internal pk1 text, never from a filename.
    fn project(policy: &McpCageLaunchPolicy) -> Result<(Self, PublicKey), CliError> {
        let receipt = &policy.receipt;
        let receipt_key =
            PublicKey::from_text(&receipt.trusted_signer_public_key).map_err(|_| keys_error())?;
        let migration = &policy.enterprise_migration;
        let body = Self {
            schema: policy.schema.clone(),
            manifest: policy.signed_manifest.manifest.clone(),
            manifest_signer: policy.registered_public_key.id(),
            operator_ceilings: policy.operator_ceilings.clone(),
            runtime: policy.runtime.clone(),
            limits: policy.limits,
            receipt: ReceiptPolicy {
                database_path: receipt.database_path.clone(),
                rollback_anchor_root: receipt.rollback_anchor_root.clone(),
                signer_seed_path: receipt.signer_seed_path.clone(),
                receipt_signer: receipt_key.id(),
                capability_id: receipt.capability_id.clone(),
                tenant_id: receipt.tenant_id.clone(),
            },
            enterprise_migration: MigrationPolicy {
                state_database_path: migration.state_database_path.clone(),
                deployment_id: migration.deployment_id.clone(),
                trusted_transition_signers: migration
                    .trusted_transition_signers
                    .iter()
                    .map(PublicKey::id)
                    .collect(),
                head: MigrationHead {
                    key: migration.head.key.clone(),
                    transition_digest: hex::encode(migration.head.transition_digest.as_bytes()),
                },
            },
            broker: policy.broker.clone(),
        };
        body.check_references()?;
        Ok((body, receipt_key))
    }

    fn check_references(&self) -> Result<(), CliError> {
        if self.schema != MCP_CAGE_LAUNCH_POLICY_SCHEMA {
            return Err(CliError::cli_other_error(
                "unsupported MCP cage launch policy schema",
            ));
        }
        if self.manifest.schema != chio_manifest::TOOL_MANIFEST_SCHEMA
            || self.manifest.signer != self.manifest_signer
        {
            return Err(manifest_error());
        }
        check_transitions(&self.enterprise_migration.trusted_transition_signers)
    }
}

/// A side table only resolves the authenticated names. The operator is an
/// independent trust root and cannot also occupy any of those slots.
fn check_table(
    keys: &KeySet,
    operator: KeyId,
    manifest: KeyId,
    receipt: KeyId,
    transitions: &[KeyId],
) -> Result<(), CliError> {
    let mut required = BTreeSet::new();
    for id in [manifest, receipt]
        .into_iter()
        .chain(transitions.iter().copied())
    {
        if id == operator || !required.insert(id) || keys.get(&id).is_none() {
            return Err(keys_error());
        }
    }
    if keys.len() != required.len() {
        return Err(keys_error());
    }
    Ok(())
}

pub(super) fn body_digest(policy: &McpCageLaunchPolicy) -> Result<String, CliError> {
    let (body, _) = PolicyBody::project(policy)?;
    let mut hash = Sha256::new();
    hash.update(BODY_DIGEST_DOMAIN);
    hash.update(chio_core::canonical_json_bytes(&body)?);
    Ok(hex::encode(hash.finalize()))
}

/// Bind the launch contract to the same receipt fields and signer ID that
/// the operator signed. The internal public key text belongs to the table.
pub(super) fn receipt_component_digest(policy: &McpCageLaunchPolicy) -> Result<Digest32, CliError> {
    let (body, _) = PolicyBody::project(policy)?;
    super::canonical_component_digest(&body.receipt)
}

fn require_operator(signer: &RoleSigner, expected: &PublicKey) -> Result<(), CliError> {
    if signer.role() != AuthorityRole::OperatorConfig
        || registered_wrapper_schema_role(MCP_CAGE_LAUNCH_POLICY_SCHEMA)
            != Some(AuthorityRole::OperatorConfig)
    {
        return Err(trust_error());
    }
    let current = signer.public_key().map_err(|_| trust_error())?;
    if current.id() != expected.id() || current.as_bytes() != expected.as_bytes() {
        return Err(trust_error());
    }
    Ok(())
}

pub(super) fn seal(
    policy: &McpCageLaunchPolicy,
    signer: &RoleSigner,
    expected: &PublicKey,
) -> Result<Vec<u8>, CliError> {
    super::bounds::validate(policy)?;
    sign_policy(policy, signer, expected)
}

// Negative launcher tests need a genuinely signed policy with invalid bounds.
#[cfg(test)]
pub(super) fn seal_fixture_unchecked(
    policy: &McpCageLaunchPolicy,
    signer: &RoleSigner,
    expected: &PublicKey,
) -> Result<Vec<u8>, CliError> {
    sign_policy(policy, signer, expected)
}

fn sign_policy(
    policy: &McpCageLaunchPolicy,
    signer: &RoleSigner,
    expected: &PublicKey,
) -> Result<Vec<u8>, CliError> {
    let (body, receipt) = PolicyBody::project(policy)?;
    let keys = KeySet::from_untrusted_keys(
        [policy.registered_public_key.clone(), receipt]
            .into_iter()
            .chain(
                policy
                    .enterprise_migration
                    .trusted_transition_signers
                    .iter()
                    .cloned(),
            ),
    )
    .map_err(|_| keys_error())?;
    check_table(
        &keys,
        expected.id(),
        body.manifest_signer,
        body.receipt.receipt_signer,
        &body.enterprise_migration.trusted_transition_signers,
    )?;
    chio_manifest::verify_manifest(&policy.signed_manifest, &policy.registered_public_key)
        .map_err(|_| manifest_error())?;

    let canonical = CanonicalBytes::from_serializable(&body)?;
    if canonical.len() > MAX_CAGE_POLICY_BYTES {
        return Err(CliError::cli_other_error(
            "cage launch policy exceeds the byte limit",
        ));
    }
    require_operator(signer, expected)?;
    let outcome = sign_wrapped_bytes(signer, MCP_CAGE_LAUNCH_POLICY_SCHEMA, &canonical)
        .map_err(|_| trust_error())?;
    if outcome.public_key.id() != expected.id()
        || outcome.public_key.as_bytes() != expected.as_bytes()
    {
        return Err(trust_error());
    }
    verify_wrapped_bytes(
        expected,
        MCP_CAGE_LAUNCH_POLICY_SCHEMA,
        &canonical,
        &outcome.signature,
    )
    .map_err(|_| trust_error())?;
    let envelope = SignedMcpCageLaunchPolicy {
        body,
        signer: expected.id(),
        signature: outcome.signature,
        manifest_signature: policy.signed_manifest.signature.clone(),
        keys,
    };
    let bytes = chio_core::canonical_json_bytes(&envelope)?;
    if bytes.len() > MAX_CAGE_POLICY_BYTES {
        return Err(CliError::cli_other_error(
            "cage launch policy exceeds the byte limit",
        ));
    }
    require_operator(signer, expected)?;
    Ok(bytes)
}

pub(super) fn open(bytes: &[u8], expected: &PublicKey) -> Result<McpCageLaunchPolicy, CliError> {
    let envelope: SignedMcpCageLaunchPolicy =
        UntrustedJsonText::from_wire(bytes, MAX_CAGE_POLICY_BYTES)
            .and_then(|input| input.decode_signed())
            .map_err(|_| CliError::cli_other_error("invalid cage launch policy envelope"))?;
    if chio_core::canonical_json_bytes(&envelope)? != bytes {
        return Err(CliError::cli_other_error(
            "cage launch policy must be canonical JSON",
        ));
    }
    // The table is untrusted. Only the operator pin supplied by the caller
    // can authenticate the body that tells us which table entries to use.
    if envelope.signer != expected.id()
        || registered_wrapper_schema_role(MCP_CAGE_LAUNCH_POLICY_SCHEMA)
            != Some(AuthorityRole::OperatorConfig)
        || verify_wrapped(
            expected,
            MCP_CAGE_LAUNCH_POLICY_SCHEMA,
            &envelope.body,
            &envelope.signature,
        )
        .is_err()
    {
        return Err(trust_error());
    }

    let body = envelope.body;
    body.check_references()?;
    let receipt = body.receipt;
    let migration = body.enterprise_migration;
    check_table(
        &envelope.keys,
        expected.id(),
        body.manifest_signer,
        receipt.receipt_signer,
        &migration.trusted_transition_signers,
    )?;
    let resolve = |id: &KeyId| envelope.keys.get(id).cloned().ok_or_else(keys_error);
    let registered_public_key = resolve(&body.manifest_signer)?;
    let signed_manifest = SignedManifest {
        manifest: body.manifest,
        signature: envelope.manifest_signature,
    };
    chio_manifest::verify_manifest(&signed_manifest, &registered_public_key)
        .map_err(|_| manifest_error())?;
    let policy = McpCageLaunchPolicy {
        schema: body.schema,
        signed_manifest,
        registered_public_key,
        operator_ceilings: body.operator_ceilings,
        runtime: body.runtime,
        limits: body.limits,
        receipt: CageReceiptRuntimePolicy {
            database_path: receipt.database_path,
            rollback_anchor_root: receipt.rollback_anchor_root,
            signer_seed_path: receipt.signer_seed_path,
            trusted_signer_public_key: resolve(&receipt.receipt_signer)?.to_text(),
            capability_id: receipt.capability_id,
            tenant_id: receipt.tenant_id,
        },
        enterprise_migration: CageMigrationPolicy {
            state_database_path: migration.state_database_path,
            deployment_id: migration.deployment_id,
            trusted_transition_signers: migration
                .trusted_transition_signers
                .iter()
                .map(resolve)
                .collect::<Result<_, _>>()?,
            head: EnterpriseMigrationHead {
                key: migration.head.key,
                transition_digest: transition_digest(&migration.head.transition_digest)?,
            },
        },
        broker: body.broker,
    };
    super::bounds::validate(&policy)?;
    Ok(policy)
}

#[cfg(test)]
#[path = "wire/tests.rs"]
mod tests;
