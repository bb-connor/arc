use chio_kernel::budget_store::{BudgetQuotaKey, BudgetQuotaProfile, BudgetStore};

use super::super::super::state::{read_json, Host};
use super::super::exporting::{observe, publish, sign_observation, ObservationSource};
use super::*;

pub(crate) fn export(
    state: &Path,
    plan: &Path,
    output: &Path,
    receipt_trust: &chio_kernel::receipt_store::ReceiptTrustSource,
    kernel_roles: &crate::KernelRoleSeedFiles,
) -> Result<(), CliError> {
    let host = Host::open(state, false, receipt_trust, kernel_roles)?;
    let signer = host.receipt_signer()?;
    host.checkpoint_receipts()?;
    let directory = host.lease.directory.path();
    let runner = super::super::super::runner::completed_snapshot(&host, plan)?;
    let authorities = if directory.join("swarm-bundles.json").try_exists()? {
        require(
            !directory.join("swarm-bundle.json").try_exists()?,
            "ambiguous authority inventory",
        )?;
        let source: Value = read_json(&directory.join("swarm-bundles.json"))?;
        require(
            source["schema"] == "chio.process.swarm-authorities.v1"
                && source["runtime_id"] == host.runtime.runtime_id(),
            "authority inventory differs from runtime",
        )?;
        serde_json::from_value(source["graphs"].clone()).map_err(error)?
    } else {
        vec![read_json(&directory.join("swarm-bundle.json"))?]
    };
    let now = host
        .kernel
        .authority_clock_reading()
        .map_err(error)?
        .unix_millis()
        .get();
    let source = ObservationSource::load(&host, &signer, now, false)?;
    let planned: Value = read_json(&directory.join("swarm-calls.json"))?;
    require(
        planned["runtime_id"] == host.runtime.runtime_id(),
        "planned calls belong to another runtime",
    )?;
    let mut calls = BTreeMap::new();
    for call in planned["calls"]
        .as_array()
        .ok_or_else(|| error("missing planned calls"))?
    {
        let process = call["process"]
            .as_str()
            .ok_or_else(|| error("missing planned process"))?;
        let retained = host.runtime.process(process).map_err(error)?;
        let request = json!({
            "operation_key": call["operation_key"], "server_id": call["server_id"],
            "tool_name": call["tool_name"], "arguments": call["arguments"], "known_outcome_only": false,
        });
        let context = json!({"runtime_id": host.runtime.runtime_id(), "process_id": process, "capability_id": retained.capability.id});
        let observed = observe(
            &source,
            request,
            context,
            retained.checkpoint.value["response"].clone(),
        )?;
        require(
            calls.insert(process.to_owned(), observed).is_none(),
            "duplicate planned process",
        )?;
    }
    let bootstrap = source.into_bootstrap();
    let capability = host
        .kernel
        .capability_issuer_view()
        .acquire_for_verification()
        .map_err(error)?;
    capability.require_current().map_err(error)?;
    let root = host.runtime.process("root").map_err(error)?;
    require(
        bootstrap.action.parameters["capabilities"]["root"]
            == serde_json::to_value(&root.capability).map_err(error)?,
        "root capability differs from provisioning",
    )?;
    let issuer = capability
        .current_capability_issuer(&root.capability.issuer)
        .ok_or_else(|| error("missing live Capability issuer for the family budget"))?;
    require(
        issuer.id() == root.capability.issuer && issuer.id() != signer.pin().id(),
        "family budget issuer is not a distinct Capability authority",
    )?;
    let family =
        verify_aggregate_invocation_budget(&root.capability, std::slice::from_ref(&issuer), None)
            .map_err(error)?
            .ok_or_else(|| error("missing family budget"))?;
    capability.require_current().map_err(error)?;
    let usage = host
        .authority
        .local_budget_store()
        .ok_or_else(|| error("missing local budget authority"))?
        .get_invocation_quota_usage(&BudgetQuotaKey {
            profile: BudgetQuotaProfile::AggregateFamilyInvocation,
            owner_id: family.owner_id,
            grant_index: None,
        })
        .map_err(error)?
        .ok_or_else(|| error("missing retained family usage"))?;
    let native = native::export(&host.record.config, &calls)?;
    let keys = host.evidence_keys()?;
    let snapshot = host.kernel.authority_snapshot();
    let run = Outcomes {
        schema: OUTCOMES_SCHEMA.into(),
        runtime_id: host.runtime.runtime_id().into(),
        observed_at_unix_ms: now,
        bootstrap,
        host_record: host.record,
        authorities,
        runner,
        calls,
        confinement: native.confinement,
        aggregate: Usage {
            owner_id: usage.quota.key.owner_id,
            max_invocations: usage.quota.max_invocations,
            reserved_invocations: usage.reserved_invocations,
            captured_invocations: usage.captured_invocations,
        },
    };
    let parameters = serde_json::to_value(&run).map_err(error)?;
    capability.require_current().map_err(error)?;
    let signed = sign_observation(
        &signer,
        &run.bootstrap,
        now,
        "attest_worker_outcomes",
        parameters,
    )?;
    verify_outcomes(
        &signed,
        &run,
        &keys,
        super::super::super::nonce_evidence::NonceTrust::Live(&snapshot),
        host.runtime.runtime_id(),
        &native.pins,
    )?;
    let bytes = canonical_json_bytes(&signed).map_err(error)?;
    require(bytes.len() as u64 <= LIMIT, "worker outcomes exceed 32 MiB")?;
    capability.require_current().map_err(error)?;
    publish(&signer, output, &bytes)?;
    drop(capability);
    println!(
        "{}",
        json!({"artifact": output, "receipt_id": signed.id, "runtime_id": run.runtime_id, "workers": run.calls.len(), "m5_acceptance_complete": false})
    );
    Ok(())
}
