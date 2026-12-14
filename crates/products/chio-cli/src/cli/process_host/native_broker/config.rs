//! Explicit broker route and shared host authority configuration.
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chio_control_plane::security::adapters::{FlowResolverConfig, StructuredClassificationAdapter};
use chio_control_plane::SeedBinding;
use chio_core_types::crypto::{AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_data_guards::{RegexClassificationRule, RegexStructuredClassifier};
use chio_keyring::seed_file::SEED_FILE_MAX_BYTES;
use chio_secret_broker::kernel_admission::{BrokerQuotaVerifier, BrokerQuotaVerifierConfig};
use chio_security_types::ports::{ClassifierId, ClassifierVersion, RecordId};
use chio_security_types::InformationLabel;
use serde::{Deserialize, Serialize};

use super::super::state::{error, Config as HostConfig};
use super::classification;
use crate::CliError;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring: Option<super::super::keyring::Config>,
    pub security: chio_process::ProcessSecurityProfile,
    pub routes: Vec<RouteConfig>,
    pub authority_seed_file: PathBuf,
    pub authority_public_key: PublicKey,
    pub classifier: ClassifierConfig,
    pub operator_input_floor: InformationLabel,
    pub fence_ttl_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteConfig {
    pub quota: BrokerQuotaVerifierConfig,
    pub broker_identity: PublicKey,
    pub revocation_authority_domain: String,
    pub ipc_timeout_ms: u64,
    pub authority_socket_name: String,
    pub preparation: Option<super::preparation::PreparationConfig>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClassifierConfig {
    pub id: String,
    pub version: String,
    pub rules: Vec<ClassifierRule>,
    pub category_labels: BTreeMap<String, InformationLabel>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClassifierRule {
    pub category: String,
    pub expression: String,
    pub confidence_basis_points: u16,
}

impl Config {
    pub(crate) fn route(&self, server: &str, tool: &str) -> Result<&RouteConfig, CliError> {
        self.routes
            .iter()
            .find(|route| route.quota.server_id == server && route.quota.tool_name == tool)
            .ok_or_else(|| error("broker route is not installed"))
    }

    pub fn validate_grant_quota(
        &self,
        scope: &chio_core_types::capability::scope::ChioScope,
    ) -> Result<(), CliError> {
        use chio_core_types::capability::scope::Operation;
        for route in &self.routes {
            if let Some(preparation) = &route.preparation {
                preparation.validate()?;
            }
            let mut matched = false;
            for grant in &scope.grants {
                if (grant.server_id == route.quota.server_id || grant.server_id == "*")
                    && (grant.tool_name == route.quota.tool_name || grant.tool_name == "*")
                    && grant.operations.contains(&Operation::Invoke)
                {
                    matched = true;
                    if grant.max_invocations.is_none_or(|limit| limit == 0) {
                        return Err(error(
                            "native broker grants require a positive invocation quota",
                        ));
                    }
                }
            }
            if !matched {
                return Err(error("native broker route has no invocation grant"));
            }
        }
        Ok(())
    }

    pub fn validate(&self, host: &HostConfig) -> Result<(), CliError> {
        if let Some(keyring) = &self.keyring {
            keyring.validate()?;
            if !host.children.is_empty() || !host.spawn_templates.is_empty() {
                return Err(error(
                    "governed broker hosts currently require one root process",
                ));
            }
        }
        self.security.validate().map_err(error)?;
        if !self.authority_seed_file.is_absolute() {
            return Err(error("broker authority seed path must be absolute"));
        }
        if !cfg!(target_os = "linux")
            || self.routes.is_empty()
            || self.routes.len() > chio_secret_broker::kernel_admission::MAX_BROKER_ROUTES
            || host.servers.len() != self.routes.len()
            || !host.mailboxes.is_empty()
            || !host.spawn_templates.is_empty()
        {
            return Err(error(
                "native broker hosts require Linux and explicit bounded broker routes",
            ));
        }
        if self.fence_ttl_ms == 0 || self.fence_ttl_ms > 30_000 {
            return Err(error("flow fence deadline must be within 1..=30000 ms"));
        }
        validate_role_pins(
            &self.authority_public_key,
            self.routes
                .iter()
                .map(|route| (&route.quota.issuer, &route.broker_identity)),
        )?;
        let mut servers = std::collections::BTreeSet::new();
        let mut audiences = std::collections::BTreeSet::new();
        let mut sockets = std::collections::BTreeSet::new();
        let mut credential_users = BTreeMap::new();
        for route in &self.routes {
            if let Some(preparation) = &route.preparation {
                let credential = &preparation.credential;
                let resource = matches!(
                    preparation.payload,
                    super::payload::PayloadConfig::CallerBoundResource { .. }
                );
                let identity = (
                    &credential.provider,
                    &credential.credential_id,
                    credential.version,
                );
                if credential_users
                    .insert(identity, resource)
                    .is_some_and(|previous| previous || resource)
                {
                    return Err(error(
                        "caller-bound resource routes require exclusive credentials",
                    ));
                }
            }
            if !servers.insert(&route.quota.server_id)
                || !audiences.insert(&route.quota.audience)
                || !sockets.insert(&route.authority_socket_name)
                || !host
                    .servers
                    .iter()
                    .any(|server| server.id == route.quota.server_id)
                || route.ipc_timeout_ms == 0
                || route.ipc_timeout_ms > 30_000
                || route.authority_socket_name.is_empty()
                || route.authority_socket_name.len() > 48
                || matches!(route.authority_socket_name.as_str(), "." | "..")
                || !route
                    .authority_socket_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(error(
                    "broker routes require unique servers, audiences and bounded socket names",
                ));
            }
            BrokerQuotaVerifier::new(
                route.quota.clone(),
                Arc::new(chio_secret_broker::daemon::SystemClock),
            )
            .map_err(error)?;
        }
        self.classification()?;
        Ok(())
    }

    pub(super) fn classification(
        &self,
    ) -> Result<(StructuredClassificationAdapter, FlowResolverConfig), CliError> {
        if self.classifier.rules.is_empty() {
            return Err(error(
                "native broker hosts require an explicit classifier rule set",
            ));
        }
        if self
            .classifier
            .rules
            .iter()
            .any(|rule| !self.classifier.category_labels.contains_key(&rule.category))
        {
            return Err(error(
                "native broker classifier rules require explicit category labels",
            ));
        }
        let rules = self
            .classifier
            .rules
            .iter()
            .map(|rule| {
                RegexClassificationRule::new(
                    &rule.category,
                    &rule.expression,
                    rule.confidence_basis_points,
                )
                .map_err(error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let classifier =
            RegexStructuredClassifier::new(&self.classifier.id, &self.classifier.version, rules)
                .map_err(error)?;
        let labels = self
            .classifier
            .category_labels
            .iter()
            .map(|(name, label)| Ok((RecordId::new(name).map_err(error)?, label.clone())))
            .collect::<Result<BTreeMap<_, _>, CliError>>()?;
        let mapping = chio_flow::CategoryLabelMap::new(
            ClassifierId::new(&self.classifier.id).map_err(error)?,
            ClassifierVersion::new(&self.classifier.version).map_err(error)?,
            labels,
        )
        .map_err(error)?;
        let config = FlowResolverConfig::new(
            self.operator_input_floor.clone(),
            mapping,
            BTreeMap::new(),
            self.fence_ttl_ms,
        )
        .map_err(error)?;
        Ok((
            StructuredClassificationAdapter::new(Arc::new(classification::BrokerBodyClassifier(
                classifier,
            ))),
            config,
        ))
    }

    pub(super) fn authority_signer(&self) -> Result<Arc<RoleSigner>, CliError> {
        read_signer(
            &self.authority_seed_file,
            &self.authority_public_key,
            AuthorityRole::Dispatch,
        )
    }
}

// Multiple routes may share a pin within one role, never between roles.
fn validate_role_pins<'a>(
    dispatch: &'a PublicKey,
    routes: impl IntoIterator<Item = (&'a PublicKey, &'a PublicKey)>,
) -> Result<(), CliError> {
    let mut pins = BTreeMap::new();
    let mut check = |role: AuthorityRole, key: &'a PublicKey| {
        if let Some((prior_role, prior_key)) = pins.insert(key.id(), (role, key)) {
            if prior_role != role || prior_key.as_bytes() != key.as_bytes() {
                return Err(error("broker authority keys must be distinct across roles"));
            }
        }
        Ok(())
    };
    check(AuthorityRole::Dispatch, dispatch)?;
    for (issuer, broker) in routes {
        check(AuthorityRole::Capability, issuer)?;
        check(AuthorityRole::SecretBroker, broker)?;
    }
    Ok(())
}

pub(super) fn read_signer(
    path: &Path,
    expected: &PublicKey,
    role: AuthorityRole,
) -> Result<Arc<RoleSigner>, CliError> {
    if !matches!(role, AuthorityRole::Dispatch | AuthorityRole::Capability) {
        return Err(error("broker signer requires Dispatch or Capability"));
    }
    let file = crate::input::open_regular(path)?;
    let before = file.metadata()?;
    let uid = chio_cage::BrokerPeerIdentity::current_process()
        .map_err(error)?
        .uid;
    let validate_metadata = |metadata: &std::fs::Metadata| {
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.mode() & 0o177 != 0
            || metadata.uid() != uid
        {
            return Err(error(
                "broker authority seed must be a private regular file owned by the host",
            ));
        }
        if metadata.len() > SEED_FILE_MAX_BYTES as u64 || metadata.len() > before.len() {
            return Err(error("broker authority seed is oversized"));
        }
        Ok(())
    };
    validate_metadata(&before)?;
    #[cfg(test)]
    reader_tests::after_open_metadata(path)?;

    // Keep the original nonblocking descriptor open across the path-based
    // custody read. Only the control-plane loader reads or parses seed bytes.
    let require_current = || {
        for current in [std::fs::symlink_metadata(path)?, file.metadata()?] {
            if current.dev() != before.dev() || current.ino() != before.ino() {
                return Err(error("broker authority seed changed while loading"));
            }
            validate_metadata(&current)?;
            if current.len() != before.len()
                || current.ctime() != before.ctime()
                || current.ctime_nsec() != before.ctime_nsec()
            {
                return Err(error("broker authority seed changed while loading"));
            }
        }
        Ok(())
    };
    require_current()?;
    let seed = chio_control_plane::load_role_seed(path, SeedBinding::Role(role))?;
    require_current()?;
    let signer = seed.role_signer(role)?;
    let actual = signer.public_key()?;
    if signer.role() != role
        || actual.id() != expected.id()
        || actual.as_bytes() != expected.as_bytes()
    {
        return Err(error(
            "broker authority seed differs from the operator's signing-key pin",
        ));
    }
    Ok(Arc::new(signer))
}

#[cfg(test)]
#[path = "config_reader_tests.rs"]
mod reader_tests;
