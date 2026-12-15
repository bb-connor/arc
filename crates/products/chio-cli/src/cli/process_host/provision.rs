use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use chio_control_plane::prepare_private_directory;
use chio_core_types::capability::attenuation::CHIO_DELEGATION_LINK_SCHEMA;
use chio_core_types::capability::attenuation::{
    compute_attenuation_witness, delegate, scope_hash, AttenuationProof,
};
use chio_core_types::capability::scope::{ChioScope, Operation};
use chio_core_types::capability::token::{
    CapabilityToken, CapabilityTokenAttenuationBody, CapabilityTokenBody,
};
use chio_core_types::crypto::{canonical_json_bytes, sha256_hex, KeySet, RoleSigner, Signer};
use chio_core_types::ScopeAttenuation;
use chio_manifest::ToolManifest;
use chio_process::worker::WorkerService;
use chio_process::{ProcessRuntime, ProcessState};
use serde_json::json;

use super::state::{
    error, kernel, write_secret, Config, Host, KernelAssembly, Lease, Record, Route,
};
use crate::CliError;

fn select_scope(
    parent: &ChioScope,
    tools: &[Route],
    manifests: &[ToolManifest],
) -> Result<ChioScope, CliError> {
    let mut grants = Vec::new();
    for route in tools {
        if !manifests.iter().any(|server| {
            server.server_id == route.server_id
                && server.tools.iter().any(|tool| tool.name == route.tool_name)
        }) {
            return Err(error(
                "child route does not exist in the host tool definitions",
            ));
        }
        let selected: Vec<_> = parent
            .grants
            .iter()
            .filter(|grant| {
                (grant.server_id == route.server_id || grant.server_id == "*")
                    && (grant.tool_name == route.tool_name || grant.tool_name == "*")
                    && grant.operations.contains(&Operation::Invoke)
            })
            .collect();
        if selected.is_empty() {
            return Err(error("child tool route exceeds its parent's scope"));
        }
        for grant in selected {
            let mut grant = grant.clone();
            grant.server_id = route.server_id.clone();
            grant.tool_name = route.tool_name.clone();
            grants.push(grant);
        }
    }
    Ok(ChioScope {
        grants,
        ..Default::default()
    })
}

/// One process identity: its operator-provisioned Subject role seed file,
/// load-existing only. The role comes from the delegation links it signs.
pub(super) fn process_identity(path: &Path, process: &str) -> Result<RoleSigner, CliError> {
    crate::load_schema_role_signer(path, CHIO_DELEGATION_LINK_SCHEMA).map_err(|error| match error {
        CliError::MissingSeed { .. } => CliError::cli_other_error(format!(
            "PROCESS_SUBJECT_SEED_MISSING: process {process}: {error}"
        )),
        other => other,
    })
}

/// Install the host's process identities in `registry` for this run: the
/// root and every configured child, then each spawn template's pool of
/// operator-provisioned Subject seed files. The journal records key ids
/// only, and a consumed pool identity is never offered again.
pub(super) fn install_process_signers(
    config: &Config,
    registry: &chio_process::ProcessRegistry,
) -> Result<(), CliError> {
    let mut identities = vec![(
        "root".to_owned(),
        Arc::new(process_identity(&config.root_subject_seed_file, "root")?),
    )];
    for child in &config.children {
        identities.push((
            child.id.clone(),
            Arc::new(process_identity(&child.subject_seed_file, &child.id)?),
        ));
    }
    registry.provision_signers(&identities).map_err(error)?;
    for template in &config.spawn_templates {
        let pool = template
            .subject_seed_files
            .iter()
            .enumerate()
            .map(|(index, path)| {
                process_identity(path, &format!("{} pool {index}", template.id)).map(Arc::new)
            })
            .collect::<Result<Vec<_>, _>>()?;
        registry.add_spawn_pool(&template.id, pool).map_err(error)?;
    }
    Ok(())
}

/// What a child is granted: its tool routes and its budget share.
pub(super) struct ChildGrant<'a> {
    pub tools: &'a [Route],
    /// `None` takes the parent's whole budget; only an equal-scope plain
    /// delegation may omit it below depth 1.
    pub budget_share_bps: Option<u16>,
}

/// Refusal of a child that would need an attenuated hop below depth 1.
/// KNOWN GAP: a multi-hop attenuated chain needs per-hop child-scope
/// witnesses in core, so only plain equal-scope hops go deeper.
pub(super) const PROCESS_ATTENUATED_CHILD_TOO_DEEP: &str = "PROCESS_ATTENUATED_CHILD_TOO_DEEP";

/// How a child capability is delegated from its parent.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ChildDelegation {
    /// The parent's scope and budget, unchanged: no attenuation proof.
    Plain,
    /// A narrower scope or a budget share, proved against the parent.
    Attenuated,
}

/// A child below the depth limit that needs attenuation, with the reason.
#[derive(Debug)]
pub(super) struct ChildTooDeep {
    pub depth: usize,
    pub reason: &'static str,
}

impl std::fmt::Display for ChildTooDeep {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{PROCESS_ATTENUATED_CHILD_TOO_DEEP}: a child at delegation depth {} must be a plain delegation, but {}",
            self.depth, self.reason
        )
    }
}

/// The one classification provision and spawn share. A child is plain when
/// its scope equals its parent's, it sets no budget share and the parent
/// carries nothing a plain hop cannot keep. Depth 1 may attenuate; deeper
/// children must be plain.
pub(super) fn classify_child_scope(
    parent: &CapabilityToken,
    scope: &ChioScope,
    budget_share_bps: Option<u16>,
) -> Result<Result<ChildDelegation, ChildTooDeep>, CliError> {
    let equal = scope_hash(scope).map_err(error)? == scope_hash(&parent.scope).map_err(error)?;
    let keeps_parent = parent.caveats.is_empty()
        && parent
            .scope_attenuations
            .as_ref()
            .is_none_or(|items| items.is_empty());
    let plain = equal && budget_share_bps.is_none() && keeps_parent;
    let depth = parent.delegation_chain.len() + 1;
    if depth == 1 {
        return Ok(Ok(if plain {
            ChildDelegation::Plain
        } else {
            ChildDelegation::Attenuated
        }));
    }
    let reason = if parent.requires_chain_binding() {
        Some("its parent holds an attenuated capability")
    } else if parent.aggregate_invocation_budget.is_some() {
        Some("an aggregate invocation family has no multi-hop witnesses")
    } else if !equal {
        Some("its scope narrows its parent's")
    } else if budget_share_bps.is_some() {
        Some("it sets a budget share")
    } else if !keeps_parent {
        Some("its parent carries caveats a plain delegation cannot keep")
    } else {
        None
    };
    Ok(match reason {
        Some(reason) => Err(ChildTooDeep { depth, reason }),
        None => Ok(ChildDelegation::Plain),
    })
}

/// Why a child capability was not issued.
pub(super) enum ChildRefusal {
    TooDeep(ChildTooDeep),
    Failed(CliError),
}

impl From<ChildRefusal> for CliError {
    fn from(refusal: ChildRefusal) -> Self {
        match refusal {
            ChildRefusal::TooDeep(too_deep) => error(too_deep.to_string()),
            ChildRefusal::Failed(error) => error,
        }
    }
}

pub(super) fn child_capability(
    parent: &CapabilityToken,
    parent_key: &RoleSigner,
    child: ChildGrant<'_>,
    subject: &chio_core_types::crypto::PublicKey,
    issuer: &RoleSigner,
    manifests: &[ToolManifest],
) -> Result<CapabilityToken, ChildRefusal> {
    let failed = ChildRefusal::Failed;
    let scope = select_scope(&parent.scope, child.tools, manifests).map_err(failed)?;
    let delegation = classify_child_scope(parent, &scope, child.budget_share_bps)
        .map_err(failed)?
        .map_err(ChildRefusal::TooDeep)?;
    let issue = || -> Result<CapabilityToken, CliError> {
        let issuer_key = issuer.public_key()?;
        // A plain root anchors at its own scope; a delegated parent keeps the
        // anchor its first hop recorded.
        let trusted_scope_hash = match parent.delegation_chain.first() {
            Some(first) => first.scope_hash.clone(),
            None => scope_hash(&parent.scope).map_err(error)?,
        };
        let receipt = delegate(
            chio_core_types::capability::attenuation::DelegationParent {
                token: parent,
                issuer_key: &issuer_key,
                trusted_scope_hash: &trusted_scope_hash,
            },
            &scope,
            parent_key,
            subject,
            ScopeAttenuation {
                budget_share_bps: child.budget_share_bps,
                ..Default::default()
            },
            parent.issued_at,
            *uuid::Uuid::new_v4().as_bytes(),
        )
        .map_err(error)?;
        // The child's delegator table: the parent's delegators plus the
        // parent subject that signed this hop.
        let keys = KeySet::from_untrusted_keys(
            parent
                .keys
                .iter()
                .flat_map(|keys| keys.iter().map(|(_, key)| key.clone()))
                .chain([parent_key.public_key()?]),
        )
        .map_err(error)?;
        let body = CapabilityTokenBody {
            id: uuid::Uuid::new_v4().to_string(),
            issuer: parent.issuer.clone(),
            subject: subject.id(),
            issued_at: parent.issued_at,
            expires_at: parent.expires_at,
            delegation_chain: receipt.complete_chain(),
            aggregate_invocation_budget: parent.aggregate_invocation_budget.clone(),
            scope: scope.clone(),
        };
        match delegation {
            ChildDelegation::Plain => CapabilityToken::sign_with_keys(body, keys, issuer),
            ChildDelegation::Attenuated => CapabilityToken::sign_attenuated_with_keys(
                CapabilityTokenAttenuationBody {
                    body,
                    caveats: parent.caveats.clone(),
                    scope_attenuations: parent.scope_attenuations.clone().unwrap_or_default(),
                    attenuation_proof: AttenuationProof {
                        parent_scope_hash: scope_hash(&parent.scope).map_err(error)?,
                        child_scope_hash: scope_hash(&scope).map_err(error)?,
                        normalized_subset_proof: compute_attenuation_witness(&parent.scope, &scope)
                            .map_err(error)?,
                    },
                    budget_share_bps: child.budget_share_bps,
                },
                keys,
                issuer,
            ),
        }
        .map_err(error)
    };
    issue().map_err(failed)
}

pub(super) fn init(
    config: &Path,
    state: &Path,
    aggregate_invocations: Option<u32>,
    swarm_plan: Option<&Path>,
    operator_config_seed_file: Option<&Path>,
    receipt_trust: &chio_kernel::receipt_store::ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let config = Config::load(config)?;
    if config.native_broker.is_some() && aggregate_invocations.is_none() {
        return Err(error(
            "native broker hosts require an explicit aggregate invocation budget",
        ));
    }
    let policy = chio_control_plane::policy::load_policy(&config.policy)?;
    if let Some(broker) = &config.native_broker {
        let default = policy
            .default_capabilities
            .first()
            .ok_or_else(|| error("host policy must define one default capability TTL group"))?;
        broker.validate_grant_quota(&default.scope)?;
    }
    if config.limits.max_depth > policy.kernel.delegation_depth_limit {
        return Err(error(
            "process tree depth exceeds the policy delegation limit",
        ));
    }
    if policy.kernel.require_swarm_admission != swarm_plan.is_some() {
        return Err(error("swarm plans require kernel.require_swarm_admission: true, and required swarm admission needs a plan at initialization"));
    }
    let plan = swarm_plan.map(super::swarm::load_plan).transpose()?;
    let identity = policy.identity.clone();
    let defaults = policy.default_capabilities.clone();
    let (lease, enrollment) = Lease::for_kernel(state, true, receipt_trust)?;
    let KernelAssembly {
        mut kernel,
        key: issuer,
        authority,
        receipts: _receipts,
    } = kernel(
        &lease,
        policy,
        true,
        config
            .native_broker
            .as_ref()
            .and_then(|broker| broker.keyring.as_ref()),
        &enrollment,
        kernel_roles,
    )?;
    let (servers, manifests, _) = super::serving::connect(
        &config,
        &mut kernel,
        lease.directory.path(),
        plan.is_some(),
        &authority,
        true,
    )?;
    // Every process identity is an existing operator-provisioned Subject
    // role seed file named in the host config; nothing here mints a key.
    let root_key = process_identity(&config.root_subject_seed_file, "root")?;
    let root_public_key = root_key.public_key()?;
    let root = match aggregate_invocations {
        Some(limit) => kernel.issue_aggregate_family_root(
            &root_public_key,
            defaults[0].scope.clone(),
            defaults[0].ttl,
            limit,
        ),
        None => {
            kernel.issue_capability(&root_public_key, defaults[0].scope.clone(), defaults[0].ttl)
        }
    }
    .map_err(error)?;
    for template in &config.spawn_templates {
        select_scope(&root.scope, &template.tools, &manifests)?;
    }
    // Validate and sign the initial topology before creating process rows.
    let mut identities = BTreeMap::from([("root".to_owned(), (root.clone(), root_key))]);
    for child in &config.children {
        let (parent, parent_key) = identities
            .get(&child.parent)
            .ok_or_else(|| error("missing parent"))?;
        let subject = process_identity(&child.subject_seed_file, &child.id)?;
        let capability = child_capability(
            parent,
            parent_key,
            ChildGrant {
                tools: &child.tools,
                budget_share_bps: child.budget_share_bps,
            },
            &subject.public_key()?,
            &issuer,
            &manifests,
        )?;
        identities.insert(child.id.clone(), (capability, subject));
    }
    let runtime = ProcessRuntime::open(lease.directory.path().join("process.db"), Arc::new(kernel))
        .map_err(error)?;
    runtime
        .create_root("root", &root, config.limits)
        .map_err(error)?;
    for child in &config.children {
        let (capability, _) = identities
            .get(&child.id)
            .ok_or_else(|| error("missing child capability"))?;
        runtime
            .spawn(&child.parent, &child.id, capability)
            .map_err(error)?;
    }
    if !config.spawn_templates.is_empty() || config.native_broker.is_some() {
        install_process_signers(&config, &runtime.registry())?;
    }
    let record = Record {
        config,
        source_policy_hash: identity.source_hash,
        runtime_policy_hash: identity.runtime_hash,
        manifests,
        abi: chio_process::PROCESS_ABI.to_owned(),
        written_by: Some(super::state::code_identity()),
    };
    let purpose = "chio process init";
    let (receipt_signer, _) = kernel_roles.receipt_signer(purpose)?;
    if let Some(plan) = plan {
        let profile_seed = operator_config_seed_file.ok_or_else(|| {
            error("--swarm-plan requires --operator-config-seed-file to sign the swarm profile")
        })?;
        let signers = super::swarm::SwarmSigners {
            receipt: &receipt_signer,
            swarm: &kernel_roles.swarm_signer(purpose)?,
            profile: &crate::load_schema_role_signer(profile_seed, super::swarm::SCHEMA)?,
        };
        super::swarm::provision(
            &lease.directory,
            &record,
            &runtime,
            &signers,
            &authority,
            plan,
        )?;
    } else {
        super::swarm::bootstrap_host(&lease.directory, &record, &runtime, &receipt_signer)?;
    }
    let encoded = canonical_json_bytes(&record).map_err(error)?;
    if encoded.len() as u64 > super::state::MAX_CONFIG_BYTES {
        return Err(error("configuration and tool definitions exceed one MiB"));
    }
    enrollment.require_files(&lease.directory, false)?;
    lease.require_lock()?;
    {
        let _publication = enrollment.hold_publication()?;
        write_secret(
            &lease.directory,
            std::ffi::OsStr::new("host.json"),
            &encoded,
        )?;
    }
    lease.require_lock()?;
    drop(servers);
    println!(
        "{}",
        json!({"initialized": true, "processes": identities.len(), "kernel_key": enrollment.key_id().to_hex()})
    );
    Ok(())
}

pub(super) fn credential(
    state: &Path,
    process: &str,
    socket: &Path,
    out: &Path,
    receipt_trust: &chio_kernel::receipt_store::ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let host = Host::open(state, false, receipt_trust, kernel_roles)?;
    let process = host.runtime.process(process).map_err(error)?;
    if process.state != ProcessState::Running {
        return Err(error("cannot issue credentials for a cancelled process"));
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = prepare_private_directory(parent)?;
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(directory.path())?.permissions().mode() & 0o077 != 0 {
        return Err(error(
            "connection descriptor directory must be private (0700)",
        ));
    }
    let name = out
        .file_name()
        .ok_or_else(|| error("missing descriptor filename"))?;
    if directory.path().join(name).symlink_metadata().is_ok() {
        return Err(error("connection descriptor already exists"));
    }
    let socket_parent = socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let socket_path = std::fs::canonicalize(socket_parent)?.join(
        socket
            .file_name()
            .ok_or_else(|| error("missing socket filename"))?,
    );
    let descriptor = connection(&host, &process.id, &socket_path)?;
    let encoded = canonical_json_bytes(&descriptor).map_err(error)?;
    {
        let _publication = host.hold_receipt_publication()?;
        write_secret(&directory, name, &encoded)?;
    }
    directory.validate_path_identity()?;
    println!(
        "{}",
        json!({"issued": true, "process_id": process.id, "expires_at": process.capability.expires_at})
    );
    Ok(())
}

pub(super) fn connection(
    host: &Host,
    process_id: &str,
    socket_path: &Path,
) -> Result<serde_json::Value, CliError> {
    let process = host.runtime.process(process_id).map_err(error)?;
    if process.state != ProcessState::Running {
        return Err(error("cannot issue credentials for a cancelled process"));
    }
    let mut tools = Vec::new();
    let mut aliases = BTreeSet::new();
    for server in &host.record.manifests {
        for tool in &server.tools {
            if !process.capability.scope.grants.iter().any(|grant| {
                (grant.server_id == server.server_id || grant.server_id == "*")
                    && (grant.tool_name == tool.name || grant.tool_name == "*")
                    && grant.operations.contains(&Operation::Invoke)
            }) {
                continue;
            }
            let candidate = format!("{}__{}", server.server_id, tool.name);
            let alias = if candidate.len() <= 64
                && candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                candidate
            } else {
                format!("tool_{}", &sha256_hex(candidate.as_bytes())[..24])
            };
            if !aliases.insert(alias.clone()) {
                return Err(error("model tool alias collision"));
            }
            tools.push(
                json!({"name": alias, "server_id": server.server_id, "tool_name": tool.name,
                "description": tool.description, "input_schema": tool.input_schema}),
            );
        }
    }
    let credential = WorkerService::new(host.runtime.clone())
        .issue_credential(&process.id, process.capability.expires_at)
        .map_err(error)?;
    let caller_capability_sha256 =
        sha256_hex(&canonical_json_bytes(&process.capability).map_err(error)?);
    Ok(
        json!({"schema": "chio.process.connection.v1", "protocol": chio_process::worker::PROTOCOL,
        "abi": chio_process::PROCESS_ABI,
        "process_id": process.id, "socket_path": socket_path, "credential": credential.expose_secret(),
        "runtime_id": host.runtime.runtime_id(), "capability_id": process.capability.id,
        "caller_capability_sha256": caller_capability_sha256,
        "expires_at": process.capability.expires_at, "kernel_key": host.receipt_key_id()?.to_hex(), "tools": tools}),
    )
}

#[cfg(test)]
#[path = "provision_scope_tests.rs"]
mod scope_tests;
