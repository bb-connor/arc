use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;
use std::sync::Arc;

use chio_core_types::{AuthorityRole, Keypair, PublicKey, RoleSigner, SealPublicKey};
use serde::{Deserialize, Serialize};

use crate::{
    AnchorId, AuthorityId, CheckpointGossip, KeyLogPin, KeyLogPolicy, KeyLogPolicyConfig,
    KeyLogSyncResponse, KeyringError, LogId, RecoveryAuthorizerId, RecoveryPolicyId, Result,
    SignedKeyLogCheckpoint, WitnessId, WitnessRosterId,
};

pub const KEY_LOG_POLICY_DOCUMENT_SCHEMA: &str = "chio.key-log.policy.v1";
pub const KEY_LOG_WITNESS_REQUEST_SCHEMA: &str = "chio.key-log.witness-request.v1";
pub const KEY_LOG_WITNESS_RESPONSE_SCHEMA: &str = "chio.key-log.witness-response.v1";
pub const KEY_LOG_AUDIT_COMMAND_SCHEMA: &str = "chio.key-log.audit-command.v1";
pub const KEY_LOG_AUDIT_RESPONSE_SCHEMA: &str = "chio.key-log.audit-response.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogPolicyDocument {
    pub schema: String,
    /// The authority role the log's keys sign for, in its snake_case name.
    pub role: AuthorityRole,
    /// The pinned SLH-DSA cold root, in `rpk1.` text.
    pub cold_root_public_key: String,
    pub log_id: String,
    pub authority_id: String,
    /// `pk1.` text, as is every ML-DSA-87 public key below.
    pub bootstrap_public_key: String,
    pub operator_public_key: String,
    pub witness_roster_id: String,
    pub witness_public_keys: BTreeMap<String, String>,
    pub recovery_policy_id: String,
    #[serde(default)]
    pub recovery_public_keys: BTreeMap<String, String>,
    pub recovery_threshold: usize,
    pub artifact_time_public_keys: BTreeMap<String, String>,
    pub auditor_public_keys: BTreeMap<String, String>,
    pub max_checkpoint_future_skew_millis: u64,
}

impl KeyLogPolicyDocument {
    pub fn into_policy(self) -> Result<KeyLogPolicy> {
        if self.schema != KEY_LOG_POLICY_DOCUMENT_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(self.schema));
        }
        if self.artifact_time_public_keys.is_empty() {
            return Err(KeyringError::InvalidArtifactTimeEvidence);
        }
        let witnesses = parse_public_keys(self.witness_public_keys, WitnessId::new)?;
        let recovery = parse_public_keys(self.recovery_public_keys, RecoveryAuthorizerId::new)?;
        let artifact_time = parse_public_keys(self.artifact_time_public_keys, AnchorId::new)?;
        let auditors = self
            .auditor_public_keys
            .into_iter()
            .map(|(identifier, key)| Ok((identifier, PublicKey::from_text(&key)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        KeyLogPolicy::new(KeyLogPolicyConfig {
            role: self.role,
            cold_root: SealPublicKey::from_text(&self.cold_root_public_key)?,
            log_id: LogId::new(self.log_id)?,
            authority_id: AuthorityId::new(self.authority_id)?,
            bootstrap_key: PublicKey::from_text(&self.bootstrap_public_key)?,
            operator_key: PublicKey::from_text(&self.operator_public_key)?,
            witness_roster_id: WitnessRosterId::new(self.witness_roster_id)?,
            witness_keys: witnesses,
            recovery_policy_id: RecoveryPolicyId::new(self.recovery_policy_id)?,
            recovery_keys: recovery,
            recovery_threshold: self.recovery_threshold,
            max_checkpoint_future_skew: self.max_checkpoint_future_skew_millis,
        })?
        .with_artifact_time_roots(artifact_time)?
        .with_auditor_roots(auditors)
    }
}

fn parse_public_keys<I, F>(
    values: BTreeMap<String, String>,
    identifier: F,
) -> Result<BTreeMap<I, PublicKey>>
where
    I: Ord,
    F: Fn(String) -> Result<I>,
{
    values
        .into_iter()
        .map(|(name, key)| Ok((identifier(name)?, PublicKey::from_text(&key)?)))
        .collect()
}

pub fn load_key_log_policy(path: impl AsRef<Path>) -> Result<KeyLogPolicy> {
    let bytes = read_bounded_regular_file(path.as_ref(), crate::MAX_CANONICAL_RECORD_BYTES)?;
    let document: KeyLogPolicyDocument = chio_core_types::canonical::UntrustedJsonText::from_wire(
        &bytes,
        crate::MAX_CANONICAL_RECORD_BYTES,
    )?
    .decode_signed()?;
    document.into_policy()
}

const WITNESS_SEED_BYTES: usize = 32;

/// Load a witness's ML-DSA-87 signing seed, bound to
/// [`AuthorityRole::KeyLogWitness`]. The seed file must be an owner-only
/// regular file, and the read buffer is wiped on every path.
pub fn load_witness_seed_signer(path: impl AsRef<Path>) -> Result<RoleSigner> {
    Ok(RoleSigner::new(
        AuthorityRole::KeyLogWitness,
        load_seed_keypair(path.as_ref())?,
    ))
}

/// Load an audit monitor's ML-DSA-87 signing seed, bound to
/// [`AuthorityRole::KeyLogAuditor`]. The seed file must be an owner-only
/// regular file, and the read buffer is wiped on every path.
pub fn load_auditor_seed_signer(path: impl AsRef<Path>) -> Result<RoleSigner> {
    Ok(RoleSigner::new(
        AuthorityRole::KeyLogAuditor,
        load_seed_keypair(path.as_ref())?,
    ))
}

/// A service's seed, as a keypair no caller holds unbound. An ordinary seed
/// file must be an owner-only regular file, checked on its descriptor
/// before any content is read. The buffer the seed is read into is wiped
/// when dropped, on success and on every error path, and the seed is
/// borrowed from it without a copy; the keypair keeps its own zeroizing
/// copy.
fn load_seed_keypair(path: &Path) -> Result<Arc<Keypair>> {
    let ordinary = crate::read_custody_file(
        path,
        WITNESS_SEED_BYTES,
        crate::CustodyFileAccess::OwnerOnly,
    );
    #[cfg(target_os = "linux")]
    let bytes = match ordinary {
        Ok(bytes) => bytes,
        Err(original) => match read_systemd_seed(path) {
            Ok(bytes) => bytes,
            Err(_) => return Err(original),
        },
    };
    #[cfg(not(target_os = "linux"))]
    let bytes = ordinary?;
    let seed = <&[u8; WITNESS_SEED_BYTES]>::try_from(bytes.as_slice())
        .map_err(|_| KeyringError::StateInvariant("service seed must contain exactly 32 bytes"))?;
    Ok(Arc::new(Keypair::from_seed(seed)))
}

#[cfg(target_os = "linux")]
fn read_systemd_seed(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use rustix::fs::{open, Mode, OFlags};

    if !path.is_absolute() {
        return Err(KeyringError::StateInvariant(
            "credential path must be absolute",
        ));
    }
    let mut file = std::fs::File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    if !chio_secure_ipc::credentials::is_systemd_credential(
        &file,
        rustix::process::geteuid().as_raw(),
    )? {
        return Err(KeyringError::StateInvariant(
            "invalid systemd credential custody",
        ));
    }
    if file.metadata()?.len() != 32 {
        return Err(KeyringError::StateInvariant(
            "service seed must contain exactly 32 bytes",
        ));
    }
    crate::read_bounded_zeroizing(&mut file, WITNESS_SEED_BYTES)
}

pub(crate) fn read_bounded_regular_file(
    path: &Path,
    maximum_bytes: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    crate::read_custody_file(path, maximum_bytes, crate::CustodyFileAccess::SharedRead)
}

pub fn read_bounded_json_line<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: BufRead,
    T: serde::de::DeserializeOwned,
{
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        let take = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if line.len().saturating_add(take) > crate::MAX_CANONICAL_RECORD_BYTES {
            return Err(KeyringError::Canonical(
                "key-log service request exceeds 1048576 bytes".to_string(),
            ));
        }
        line.extend_from_slice(available.get(..take).ok_or(KeyringError::NumericRange)?);
        reader.consume(take);
        if line.last() == Some(&b'\n') {
            break;
        }
    }
    while line
        .last()
        .is_some_and(|byte| matches!(*byte, b'\n' | b'\r'))
    {
        line.pop();
    }
    if line.is_empty() {
        return Err(KeyringError::Canonical(
            "key-log service request is empty".to_string(),
        ));
    }
    Ok(Some(
        chio_core_types::canonical::UntrustedJsonText::from_wire(
            &line,
            crate::MAX_CANONICAL_RECORD_BYTES,
        )?
        .decode_signed()?,
    ))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogWitnessRequest {
    pub schema: String,
    pub candidate: SignedKeyLogCheckpoint,
    pub synchronization: KeyLogSyncResponse,
}

impl KeyLogWitnessRequest {
    pub fn validate(&self) -> Result<()> {
        if self.schema != KEY_LOG_WITNESS_REQUEST_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(self.schema.clone()));
        }
        self.synchronization.validate_bounds()
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogWitnessResponse {
    pub schema: String,
    pub gossip: CheckpointGossip,
    pub pin: KeyLogPin,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyLogAuditCommandKind {
    Synchronize { response: KeyLogSyncResponse },
    ImportGossip { gossip: Box<CheckpointGossip> },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogAuditCommand {
    pub schema: String,
    #[serde(flatten)]
    pub kind: KeyLogAuditCommandKind,
}

impl KeyLogAuditCommand {
    pub fn validate(&self) -> Result<()> {
        if self.schema != KEY_LOG_AUDIT_COMMAND_SCHEMA {
            return Err(KeyringError::UnsupportedSchema(self.schema.clone()));
        }
        if let KeyLogAuditCommandKind::Synchronize { response } = &self.kind {
            response.validate_bounds()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLogAuditResponse {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<KeyLogPin>,
    pub conflict_count: usize,
    pub gossip_observation_count: usize,
}
