//! Bounded process fan-out using the existing live runtime admission authority.
//! Source activation happens once at initialization, never during recovery.

#[path = "swarm/graph.rs"]
mod graph;
#[path = "swarm/plan.rs"]
mod plan;
#[path = "swarm/requests.rs"]
mod requests;

use plan::{Graph, Plan};

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use chio_control_plane::{DurableAdmissionRuntime, PreparedPrivateDirectory};
use chio_core_types::crypto::{
    canonical_json_bytes, sha256_hex, AuthorityRole, DisjointRoleKeys, KeyId, PublicKey,
    RoleSigner, Signature, Signer,
};
use chio_kernel::admission_operation::runtime_participant::RuntimeParticipantAuthorityBindingV1;
use chio_kernel::admission_operation::{AdmissionIdentifier, RuntimeSourcePort};
use chio_kernel::ChioKernel;
use chio_process::{ProcessRoute, ProcessRuntime};
use chio_runtime_core::{
    ChioRuntimeAdmissionHook, RuntimeAdmissionProfile, SqliteRuntimeOrchestrationStore,
    CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::state::{error, identifier, read_json, write_secret, Record};
use crate::CliError;

const PROFILE: &str = "swarm-profile.json";
const SOURCE: &str = "swarm-runtime.db";
pub(super) const SCHEMA: &str = "chio.process.swarm-profile.v1";

/// The signers a swarm host is provisioned with: the kernel's Receipt and
/// Swarm role signers and the operator's OperatorConfig signer for the
/// profile.
pub(super) struct SwarmSigners<'a> {
    pub receipt: &'a RoleSigner,
    pub swarm: &'a RoleSigner,
    pub profile: &'a RoleSigner,
}

/// The one swarm witness key, enrolled under the Swarm role.
fn swarm_witness_keys(key: &PublicKey) -> Result<DisjointRoleKeys, CliError> {
    DisjointRoleKeys::from_pins([(AuthorityRole::Swarm, key.clone())]).map_err(error)
}

pub(super) fn bootstrap_host(
    directory: &PreparedPrivateDirectory,
    record: &Record,
    runtime: &ProcessRuntime,
    issuer: &RoleSigner,
) -> Result<(), CliError> {
    let receipt = requests::bootstrap(
        runtime,
        record,
        issuer,
        runtime
            .authority_clock()
            .unix_millis()
            .map_err(error)?
            .get(),
        "provision_process_host",
    )?;
    write_secret(
        directory,
        std::ffi::OsStr::new("process-bootstrap.json"),
        &canonical_json_bytes(&receipt).map_err(error)?,
    )
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    bridge: String,
    protocol_target: String,
    selected_route: String,
    manifest_sha256: String,
}

impl Route {
    fn process_route(&self) -> Result<ProcessRoute, CliError> {
        ProcessRoute::new(&self.bridge, &self.protocol_target, &self.selected_route).map_err(error)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileBody {
    schema: String,
    runtime_id: String,
    record_sha256: String,
    admission: RuntimeAdmissionProfile,
    binding: RuntimeParticipantAuthorityBindingV1,
    routes: BTreeMap<String, Route>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedProfile {
    body: ProfileBody,
    /// Key id of the OperatorConfig key that signed the profile.
    signer: KeyId,
    signature: Signature,
}

fn hash<T: Serialize>(value: &T) -> Result<String, CliError> {
    canonical_json_bytes(value)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(error)
}

pub(super) fn load_plan(path: &Path) -> Result<Plan, CliError> {
    plan::load(path)
}

fn routes(record: &Record) -> Result<BTreeMap<String, Route>, CliError> {
    let mut routes = BTreeMap::new();
    for manifest in &record.manifests {
        let manifest_sha256 = hash(manifest)?;
        let (bridge, identity) = if let Some(server) = record
            .config
            .servers
            .iter()
            .find(|s| s.id == manifest.server_id)
        {
            let launch = crate::input::read_regular(
                server
                    .launch_policy
                    .as_ref()
                    .ok_or_else(|| error("missing launch policy"))?,
                crate::input::MAX_DOCUMENT_BYTES,
            )?;
            let trusted = crate::mcp_cli::parse_cage_policy_trust_root(
                server
                    .launch_policy_signer
                    .as_deref()
                    .ok_or_else(|| error("missing launch policy signer"))?,
            )?;
            let policy_digest =
                crate::mcp_cli::verified_cage_policy_digest(&launch, &server.id, &trusted)?;
            ("mcp", hash(&(server, &manifest_sha256, policy_digest))?)
        } else {
            ("chio", hash(&(&manifest_sha256, &record.config.mailboxes))?)
        };
        routes.insert(
            manifest.server_id.clone(),
            Route {
                bridge: bridge.into(),
                protocol_target: format!("{bridge}://sha256/{identity}"),
                selected_route: format!("{bridge}:{}", manifest.server_id),
                manifest_sha256,
            },
        );
    }
    Ok(routes)
}

pub(super) fn provision(
    directory: &PreparedPrivateDirectory,
    record: &Record,
    runtime: &ProcessRuntime,
    signers: &SwarmSigners<'_>,
    authority: &DurableAdmissionRuntime,
    plan: Plan,
) -> Result<(), CliError> {
    if !record.config.spawn_templates.is_empty()
        || record.config.children.iter().any(|c| c.parent != "root")
    {
        return Err(error(
            "this swarm profile requires a fixed direct-child topology",
        ));
    }
    let now = runtime
        .authority_clock()
        .unix_millis()
        .map_err(error)?
        .get();
    let root = runtime.process("root").map_err(error)?;
    let budget = root
        .capability
        .aggregate_invocation_budget
        .as_ref()
        .ok_or_else(|| error("swarm host needs a shared aggregate invocation budget"))?;
    let expires = root
        .capability
        .expires_at
        .checked_mul(1000)
        .ok_or_else(|| error("expiry overflow"))?;
    if expires <= now {
        return Err(error("root capability expired during initialization"));
    }
    let routes = routes(record)?;
    let receipt_key = signers.receipt.public_key().map_err(error)?;
    let swarm_key = signers.swarm.public_key().map_err(error)?;
    let witness_keys = swarm_witness_keys(&swarm_key)?;
    let bootstrap = requests::bootstrap(runtime, record, signers.receipt, now, "provision_swarm")?;
    let mut bundles = Vec::new();
    for graph in &plan.graphs {
        let bundle = graph::build(
            graph,
            runtime,
            record,
            &routes,
            signers.swarm,
            &bootstrap.id,
            now,
            expires,
            budget.max_invocations,
        )?;
        chio_swarm_authority::verify_swarm_authority_for_admission(&bundle, &witness_keys)
            .map_err(error)?;
        bundles.push(bundle);
    }
    let admission = RuntimeAdmissionProfile {
        schema: CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA.into(),
        profile_id: format!("process-{}", plan.profile_id),
        local_kernel_id: format!("kernel:{}", receipt_key.id().to_hex()),
        verifier_id: format!("did:chio:{}", receipt_key.id().to_hex()),
        issued_at_unix_ms: now,
        expires_at_unix_ms: expires,
    };
    let source = SqliteRuntimeOrchestrationStore::open_with_clock(
        directory.path().join(SOURCE),
        runtime.authority_clock(),
    )
    .map_err(error)?;
    let authority_store = authority
        .local_authority_store()
        .ok_or_else(|| error("swarm graphs require a local qualified authority"))?;
    let graphs = authority_store.work_graph_store();
    let mut calls = Vec::new();
    for (graph, bundle) in plan.graphs.iter().zip(&bundles) {
        calls.extend(requests::prepare(
            graph, bundle, runtime, record, &admission, &source,
        )?);
        graphs
            .provision_root(
                bundle.clone(),
                &witness_keys,
                &graphs.mutation_fence(),
                runtime
                    .authority_clock()
                    .unix_millis()
                    .map_err(error)?
                    .get(),
            )
            .map_err(error)?;
    }
    let calls = serde_json::json!({
        "schema": "chio.process.swarm-calls.v1", "runtime_id": runtime.runtime_id(), "calls": calls,
    });
    let (store, fence) = authority
        .local_runtime_participant()
        .ok_or_else(|| error("swarm source requires a local qualified authority"))?;
    let source_id =
        AdmissionIdentifier::try_new("source_id", format!("process-{}", plan.profile_id))
            .map_err(error)?;
    let runtime_id = AdmissionIdentifier::try_new("runtime_id", runtime.runtime_id().to_owned())
        .map_err(error)?;
    let installed = store
        .install_runtime_source(
            &source_id,
            &runtime_id,
            &source,
            &fence,
            runtime
                .authority_clock()
                .unix_millis()
                .map_err(error)?
                .get(),
        )
        .map_err(error)?;
    let binding =
        RuntimeParticipantAuthorityBindingV1::new(runtime_id, installed.qualification_id().clone());
    let body = ProfileBody {
        schema: SCHEMA.into(),
        runtime_id: runtime.runtime_id().into(),
        record_sha256: hash(record)?,
        admission,
        binding,
        routes,
    };
    let outcome = chio_core_types::crypto::sign_wrapped_bytes(
        signers.profile,
        SCHEMA,
        &chio_core::canonical::CanonicalBytes::from_serializable(&body).map_err(error)?,
    )
    .map_err(error)?;
    let profile_signer = outcome.public_key.id();
    let signature = outcome.signature;
    let (bundle_name, bundle_bytes) =
        if let [bundle] = bundles.as_slice() {
            (
                "swarm-bundle.json",
                canonical_json_bytes(bundle).map_err(error)?,
            )
        } else {
            ("swarm-bundles.json", canonical_json_bytes(&serde_json::json!({
            "schema": "chio.process.swarm-authorities.v1", "runtime_id": runtime.runtime_id(),
            "graphs": bundles,
        })).map_err(error)?)
        };
    for (name, bytes) in [
        (
            "swarm-bootstrap.json",
            canonical_json_bytes(&bootstrap).map_err(error)?,
        ),
        (bundle_name, bundle_bytes),
        (
            "swarm-calls.json",
            canonical_json_bytes(&calls).map_err(error)?,
        ),
        (
            PROFILE,
            canonical_json_bytes(&SignedProfile {
                body,
                signer: profile_signer,
                signature,
            })
            .map_err(error)?,
        ),
    ] {
        write_secret(directory, std::ffi::OsStr::new(name), &bytes)?;
    }
    Ok(())
}

/// The signed profile, verified under the operator's pinned OperatorConfig
/// keys. The profile names its signer; no key it carries is trusted.
fn load(
    directory: &Path,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<SignedProfile, CliError> {
    let pins = kernel_roles.operator_config_keys()?;
    let signed: SignedProfile = read_json(&directory.join(PROFILE))?;
    let key = chio_core_types::crypto::RoleKeyResolver::resolve(
        &pins,
        AuthorityRole::OperatorConfig,
        &signed.signer,
    )
    .ok_or_else(|| error("swarm profile signer is not a pinned OperatorConfig key"))?;
    if signed.body.schema != SCHEMA
        || chio_core::crypto::verify_wrapped(&key, SCHEMA, &signed.body, &signed.signature).is_err()
    {
        return Err(error("invalid process swarm profile signature or schema"));
    }
    Ok(signed)
}

pub(super) fn install(
    directory: &Path,
    authority: &DurableAdmissionRuntime,
    kernel: &mut ChioKernel,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let swarm_key = kernel_roles.swarm_key("swarm admission")?.clone();
    let signed = load(directory, kernel_roles)?;
    let record = super::state::read_current_record(&directory.join("host.json"))?;
    if signed.body.record_sha256 != hash(&record)? {
        return Err(error("swarm profile does not match the initialized host"));
    }
    let source = SqliteRuntimeOrchestrationStore::open_with_clock(
        directory.join(SOURCE),
        kernel.authority_clock(),
    )
    .map_err(error)?;
    let (store, fence) = authority
        .local_runtime_participant()
        .ok_or_else(|| error("swarm source requires a local qualified authority"))?;
    let active = store
        .load_runtime_source(
            signed.body.binding.runtime_authority_id(),
            &fence,
            kernel.authority_clock().unix_millis().map_err(error)?.get(),
        )
        .map_err(error)?
        .ok_or_else(|| error("missing qualified swarm source"))?;
    if active.qualification_id() != signed.body.binding.qualification_id() {
        return Err(error("swarm source qualification differs from the profile"));
    }
    source.verify_exact(active.qualification()).map_err(error)?;
    let authority_store = authority
        .local_authority_store()
        .ok_or_else(|| error("swarm graphs require a local qualified authority"))?;
    kernel.set_federation_local_kernel_id(&signed.body.admission.local_kernel_id);
    kernel.set_runtime_admission_hook(Arc::new(
        ChioRuntimeAdmissionHook::new(signed.body.admission, source, signed.body.binding)
            .with_swarm_witness_keys(vec![swarm_key])
            .with_swarm_graph_source(Arc::new(chio_runtime::IssuedSwarmGraphs::new(
                &authority_store,
            ))),
    ));
    kernel.require_swarm_admission();
    Ok(())
}

pub(super) fn host_routes(
    directory: &Path,
    record: &Record,
    kernel: &ChioKernel,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<BTreeMap<String, ProcessRoute>, CliError> {
    // Ordinary hosts retain their pre-existing operation bindings. A governed
    // host requires its signed profile through the pinned policy above.
    if !directory.join(PROFILE).try_exists()? {
        return Ok(BTreeMap::new());
    }
    let signed = load(directory, kernel_roles)?;
    let registry =
        chio_process::ProcessRegistry::open(directory.join("process.db"), kernel).map_err(error)?;
    if registry.runtime_id() != signed.body.runtime_id {
        return Err(error("swarm process namespace changed"));
    }
    if signed.body.record_sha256 != hash(record)?
        || hash(&signed.body.routes)? != hash(&routes(record)?)?
    {
        return Err(error(
            "connected tool routes differ from the signed swarm profile",
        ));
    }
    signed
        .body
        .routes
        .into_iter()
        .map(|(id, route)| Ok((id, route.process_route()?)))
        .collect()
}

#[cfg(test)]
mod plan_tests {
    use super::*;
    use serde_json::json;

    fn graph(id: &str, processes: &[&str]) -> Value {
        json!({
            "graph_id": id,
            "calls": processes.iter().map(|process| json!({
                "process": process, "operation_key": "publish",
                "server_id": "chio-ipc", "tool_name": "send_jobs",
                "arguments": {"message_key": process, "payload": {"from": process}},
            })).collect::<Vec<_>>(),
        })
    }

    fn read_plan(value: Value) -> Result<Plan, CliError> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("plan.json");
        std::fs::write(&path, serde_json::to_vec(&value).map_err(error)?)?;
        load_plan(&path)
    }

    #[test]
    fn independent_graphs_can_share_one_process_family() {
        let result = read_plan(json!({
            "schema": "chio.process.shared-family-swarm-plan.v1", "profile_id": "shared-family",
            "graphs": [graph("first", &["alice", "bob"]), graph("second", &["carol", "dave"])],
        }));
        match result {
            Ok(plan) => {
                assert_eq!(plan.profile_id, "shared-family");
                assert_eq!(plan.graphs.len(), 2);
                assert_eq!(plan.graphs[0].graph_id, "first");
                assert_eq!(plan.graphs[1].calls[0].process, "carol");
            }
            Err(error) => panic!("valid independent graphs were rejected: {error}"),
        }
    }

    #[test]
    fn retired_swarm_plan_schema_is_refused() {
        let mut document = json!({
            "schema": "chio.process.shared-family-swarm-plan.v1", "profile_id": "shared-family",
            "graphs": [graph("first", &["alice", "bob"]), graph("second", &["carol", "dave"])],
        });
        assert!(read_plan(document.clone()).is_ok());
        document["schema"] = json!("chio.process.swarm-plan.v2");
        match read_plan(document) {
            Ok(_) => panic!("retired swarm-plan.v2 schema was accepted"),
            Err(error) => assert_eq!(
                error.to_string(),
                "urn:chio:error:attest:signed-json-invalid-shape"
            ),
        }
    }

    #[test]
    fn shared_family_plan_rejects_ambiguous_or_unbounded_graphs() {
        for graphs in [
            vec![],
            vec![graph("first", &["alice", "bob"])],
            vec![
                graph("same", &["alice", "bob"]),
                graph("same", &["carol", "dave"]),
            ],
            vec![
                graph("first", &["alice", "bob"]),
                graph("second", &["alice", "dave"]),
            ],
            vec![
                graph("first", &["alice", "bob"]),
                graph("second", &["root", "dave"]),
            ],
            vec![
                graph("first", &["alice", "bob"]),
                graph("second", &["carol"]),
            ],
        ] {
            assert!(read_plan(json!({
                "schema": "chio.process.shared-family-swarm-plan.v1", "profile_id": "shared-family", "graphs": graphs,
            })).is_err());
        }
        let mut single = graph("single", &["alice", "bob"]);
        single["schema"] = json!("chio.process.swarm-plan.v1");
        assert!(read_plan(single.clone()).is_ok());
        single["graphs"] = json!([]);
        assert!(read_plan(single).is_err());
        let graphs = (0..9)
            .map(|index| {
                graph(
                    &format!("graph-{index}"),
                    &[&format!("worker-{index}-a"), &format!("worker-{index}-b")],
                )
            })
            .collect::<Vec<_>>();
        assert!(read_plan(json!({
            "schema": "chio.process.shared-family-swarm-plan.v1", "profile_id": "too-many-graphs", "graphs": graphs,
        })).is_err());
        let children = (0..31)
            .map(|index| format!("worker-{index}"))
            .collect::<Vec<_>>();
        let children = children.iter().map(String::as_str).collect::<Vec<_>>();
        assert!(read_plan(json!({
            "schema": "chio.process.shared-family-swarm-plan.v1", "profile_id": "too-many-children",
            "graphs": [graph("first", &children), graph("second", &["alice", "bob"])],
        }))
        .is_err());
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn signed_artifact_capture_process_swarm_profile() -> Result<(), Box<dyn std::error::Error>> {
        let issuer = chio_control_plane::test_keys::role_signer(7, AuthorityRole::OperatorConfig);
        let key = issuer.public_key()?;
        let body = ProfileBody {
            schema: SCHEMA.into(),
            runtime_id: "runtime-1".into(),
            record_sha256: sha256_hex(b"record"),
            admission: RuntimeAdmissionProfile {
                schema: CHIO_RUNTIME_ADMISSION_PROFILE_SCHEMA.into(),
                profile_id: "process-capture".into(),
                local_kernel_id: format!("kernel:{}", key.id().to_hex()),
                verifier_id: format!("did:chio:{}", key.id().to_hex()),
                issued_at_unix_ms: 1_743_379_200_000,
                expires_at_unix_ms: 1_743_379_260_000,
            },
            binding: RuntimeParticipantAuthorityBindingV1::new(
                AdmissionIdentifier::try_new("runtime_id", "runtime-1".to_owned())?,
                AdmissionIdentifier::try_new("expectation_id", "expectation-1".to_owned())?,
            ),
            routes: BTreeMap::from([(
                "alice".to_owned(),
                Route {
                    bridge: "chio-ipc".into(),
                    protocol_target: "send_jobs".into(),
                    selected_route: "chio-ipc/send_jobs".into(),
                    manifest_sha256: sha256_hex(b"manifest"),
                },
            )]),
        };
        let outcome = chio_core_types::crypto::sign_wrapped_bytes(
            &issuer,
            SCHEMA,
            &chio_core::canonical::CanonicalBytes::from_serializable(&body)?,
        )?;
        assert_eq!(outcome.public_key, key);
        chio_core::crypto::verify_wrapped(&key, SCHEMA, &body, &outcome.signature)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "swarm_reader_tests.rs"]
mod reader_tests;
