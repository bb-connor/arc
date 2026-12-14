//! Strict wire shapes for records nested in capabilities and attenuations.

use chio_core_types::capability::{
    attenuation::Attenuation,
    caveat::{
        CapabilitySecurityBinding, Caveat, GrantSubsetRelation, CAPABILITY_SECURITY_BINDING_SCHEMA,
    },
    scope::{
        ChioScope, Constraint, MonetaryAmount, Operation, PromptGrant, ResourceGrant, ToolGrant,
    },
};
use chio_core_types::{canonical_json_string, Keypair};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn round_trip<T: Serialize + DeserializeOwned>(record: &T) -> TestResult<Value> {
    let wire = serde_json::to_vec(record)?;
    let decoded: T = serde_json::from_slice(&wire)?;
    let expected = serde_json::to_value(record)?;
    assert_eq!(serde_json::to_value(decoded)?, expected);
    Ok(expected)
}

// Supply every member in declaration order. No missing value or malformed
// nested field can account for rejection of the positional representation.
fn closed_record<T: Serialize + DeserializeOwned>(record: &T, order: &[&str]) -> TestResult<Value> {
    let mut object = round_trip(record)?;
    assert_eq!(
        object.as_object().ok_or("expected object")?.len(),
        order.len()
    );
    let mut values = Vec::new();
    for &name in order {
        values.push(object.get(name).ok_or("missing serialized field")?.clone());
    }
    let positional = Value::Array(values);
    assert!(
        serde_json::from_slice::<T>(&serde_json::to_vec(&positional)?).is_err(),
        "accepted positional {}",
        std::any::type_name::<T>()
    );

    // Feed duplicate fields to the reader before a JSON map can collapse them.
    let raw = serde_json::to_string(&object)?;
    let field = order[0];
    let member = format!(r#""{field}":{}"#, object[field]);
    assert_eq!(raw.matches(&member).count(), 1);
    let repeated = raw.replacen(&member, &format!("{member},{member}"), 1);
    assert!(serde_json::from_str::<T>(&repeated).is_err());

    object["unexpected"] = json!(true);
    assert!(serde_json::from_value::<T>(object).is_err());
    Ok(positional)
}

fn grant() -> ToolGrant {
    let free = MonetaryAmount {
        units: 0,
        currency: "USD".into(),
    };
    ToolGrant {
        server_id: "files".into(),
        tool_name: "read".into(),
        operations: vec![Operation::Invoke],
        constraints: vec![Constraint::MaxLength(12)],
        max_invocations: Some(0),
        max_cost_per_invocation: Some(free.clone()),
        max_total_cost: Some(free),
        dpop_required: Some(false),
    }
}

#[test]
fn capability_scope_and_grants_require_closed_objects() -> TestResult {
    let tool = grant();
    let resource = ResourceGrant {
        uri_pattern: "file:///reports/*".into(),
        operations: vec![Operation::Read],
    };
    let prompt = PromptGrant {
        prompt_name: "summarize".into(),
        operations: vec![Operation::Get],
    };
    let tool_array = closed_record(
        &tool,
        &[
            "server_id",
            "tool_name",
            "operations",
            "constraints",
            "max_invocations",
            "max_cost_per_invocation",
            "max_total_cost",
            "dpop_required",
        ],
    )?;
    let resource_array = closed_record(&resource, &["uri_pattern", "operations"])?;
    let prompt_array = closed_record(&prompt, &["prompt_name", "operations"])?;
    let scope = ChioScope {
        grants: vec![tool],
        resource_grants: vec![resource],
        prompt_grants: vec![prompt],
    };
    closed_record(&scope, &["grants", "resource_grants", "prompt_grants"])?;
    for (name, positional) in [
        ("grants", tool_array),
        ("resource_grants", resource_array),
        ("prompt_grants", prompt_array),
    ] {
        let mut altered = serde_json::to_value(&scope)?;
        altered[name][0] = positional;
        assert!(
            serde_json::from_value::<ChioScope>(altered).is_err(),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn tool_grant_preserves_zero_false_and_omission_but_rejects_null() -> TestResult {
    let mut tool = grant();
    let populated = round_trip(&tool)?;
    assert_eq!(populated["max_invocations"], 0);
    assert_eq!(populated["dpop_required"], false);
    let money = tool
        .max_cost_per_invocation
        .as_ref()
        .ok_or("missing cost")?;
    let amount_array = closed_record(money, &["units", "currency"])?;
    for name in ["max_cost_per_invocation", "max_total_cost"] {
        assert_eq!(populated[name], json!({"units": 0, "currency": "USD"}));
        let mut positional = populated.clone();
        positional[name] = amount_array.clone();
        assert!(
            serde_json::from_value::<ToolGrant>(positional).is_err(),
            "{name}"
        );
    }

    tool.max_invocations = None;
    tool.max_cost_per_invocation = None;
    tool.max_total_cost = None;
    tool.dpop_required = None;
    let omitted = round_trip(&tool)?;
    for name in [
        "max_invocations",
        "max_cost_per_invocation",
        "max_total_cost",
        "dpop_required",
    ] {
        assert!(omitted.get(name).is_none());
        let mut explicit = omitted.clone();
        explicit[name] = Value::Null;
        assert!(
            serde_json::from_value::<ToolGrant>(explicit).is_err(),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn binding_caveat_and_grant_subset_relation_require_closed_objects() -> TestResult {
    let binding = CapabilitySecurityBinding {
        schema: CAPABILITY_SECURITY_BINDING_SCHEMA.into(),
        tenant_id: "tenant".into(),
        lineage_id: "lineage".into(),
        session_id: "session".into(),
        principal_id: "principal".into(),
        isolation_epoch_id: "epoch".into(),
        context_generation: 1,
        workload_id: "workload".into(),
        server_id: "files".into(),
        workload_signer_public_key: Keypair::from_seed(&[21; 32]).public_key().to_text(),
    };
    let positional = closed_record(
        &binding,
        &[
            "schema",
            "tenantId",
            "lineageId",
            "sessionId",
            "principalId",
            "isolationEpochId",
            "contextGeneration",
            "workloadId",
            "serverId",
            "workloadSignerPublicKey",
        ],
    )?;
    let mut caveat = Caveat::bind_security_context(&binding)?;
    closed_record(&caveat, &["kind", "predicate"])?;
    assert_eq!(caveat.security_binding()?.as_ref(), Some(&binding));
    caveat.predicate = canonical_json_string(&positional)?;
    assert!(caveat.security_binding().is_err());

    let relation = GrantSubsetRelation {
        grant_kind: "tool".into(),
        child_index: 0,
        parent_index: 1,
        subset: true,
    };
    closed_record(
        &relation,
        &["grantKind", "childIndex", "parentIndex", "subset"],
    )?;
    Ok(())
}

#[test]
fn model_tier_allows_null_but_direct_approval_root_requires_omission() -> TestResult {
    let model = Constraint::ModelConstraint {
        allowed_model_ids: vec!["model-a".into()],
        min_safety_tier: None,
    };
    let approval = Constraint::RequireCumulativeApprovalAbove {
        threshold: MonetaryAmount {
            units: 7,
            currency: "USD".into(),
        },
        approval_budget_id: "budget".into(),
        approval_budget_epoch: 1,
        cumulative_approval_root_binding: None,
    };

    let mut tool = grant();
    tool.constraints = vec![model, approval.clone()];
    let mut wire = round_trip(&tool)?;
    assert_eq!(
        wire["constraints"][0]["value"].get("min_safety_tier"),
        Some(&Value::Null)
    );
    let root = "cumulative_approval_root_binding";
    assert!(wire["constraints"][1]["value"].get(root).is_none());
    wire["constraints"][1]["value"][root] = Value::Null;
    assert!(serde_json::from_value::<ToolGrant>(wire).is_err());

    let add = Attenuation::AddConstraint {
        server_id: tool.server_id,
        tool_name: tool.tool_name,
        constraint: approval,
    };
    let mut wire = round_trip(&add)?;
    assert!(wire["constraint"]["value"].get(root).is_none());
    wire["constraint"]["value"][root] = Value::Null;
    assert!(serde_json::from_value::<Attenuation>(wire).is_err());
    Ok(())
}

#[test]
fn operations_use_only_the_six_string_spellings() -> TestResult {
    for (operation, name) in [
        (Operation::Invoke, "invoke"),
        (Operation::ReadResult, "read_result"),
        (Operation::Read, "read"),
        (Operation::Subscribe, "subscribe"),
        (Operation::Get, "get"),
        (Operation::Delegate, "delegate"),
    ] {
        assert_eq!(round_trip(&operation)?, json!(name));
        let tagged = json!({ (name): null });
        assert!(
            serde_json::from_value::<Operation>(tagged.clone()).is_err(),
            "{name}"
        );
        let mut wire = serde_json::to_value(grant())?;
        wire["operations"][0] = tagged;
        assert!(
            serde_json::from_slice::<ToolGrant>(&serde_json::to_vec(&wire)?).is_err(),
            "{name}"
        );
    }
    assert!(serde_json::from_str::<Operation>(r#""unknown""#).is_err());
    Ok(())
}
