//! Every validated root-authority type has exactly one decoder, and it
//! validates. `T::deserialize` resolves to the trait impl, so a value that
//! breaks a rule only `validate` enforces is refused through that path.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use chio_core_types::root_authority::{
    DelegationAnchor, DelegationContext, EnterpriseProviderIdentity, Jwk, JwsAlgLabel, RootPolicy,
    RootPolicyDisclosure, RootPolicyRule,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[path = "support/pq_example_keys.rs"]
mod pq_example_keys;

fn example(kind: &str, name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/schemas/chio-wire/v1/root_authority/examples")
        .join(kind)
        .join(name);
    let mut value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    pq_example_keys::with_pq_keys(&mut value);
    value
}

/// Decodes through the concrete path `Type::deserialize(value)`.
macro_rules! refused {
    ($ty:ty, $value:expr) => {
        match <$ty>::deserialize($value) {
            Ok(_) => panic!("decoded a value that breaks a validated rule"),
            Err(error) => error.to_string(),
        }
    };
}

#[test]
fn jwk_decode_refuses_an_rsa_key_carrying_a_curve() {
    let key = json!({ "kid": "k-1", "kty": "RSA", "n": "AQAB", "e": "AQAB", "crv": "P-256" });
    assert_eq!(refused!(Jwk, key), "`crv` is not allowed for RSA");
}

#[test]
fn jws_alg_label_admits_bounded_uppercase_labels_only() {
    for label in [
        "ML-DSA-87",
        "RS256",
        "PS512",
        "ES384",
        "A",
        "ABCDEFGHIJKLMNOP",
    ] {
        let decoded = JwsAlgLabel::deserialize(json!(label)).unwrap();
        assert_eq!(decoded.as_str(), label);
        assert_eq!(serde_json::to_value(&decoded).unwrap(), json!(label));
    }
    for label in [
        "",
        "EdDSA",
        "rs256",
        "RS 256",
        "RS_256",
        "ABCDEFGHIJKLMNOPQ",
        "RS256\0",
    ] {
        assert!(
            JwsAlgLabel::deserialize(json!(label)).is_err(),
            "label {label:?} must be refused"
        );
    }
}

#[test]
fn jwk_decode_refuses_an_unbounded_alg_label() {
    let key = json!({ "kid": "k-1", "kty": "RSA", "n": "AQAB", "e": "AQAB", "alg": "EdDSA" });
    assert!(refused!(Jwk, key).contains("alg"));
}

#[test]
fn jwk_decode_admits_an_akp_key_with_alg_and_pub_only() {
    let public = "A".repeat(3456);
    let key = json!({ "kid": "k-1", "kty": "AKP", "alg": "ML-DSA-87", "pub": public });
    let decoded = Jwk::deserialize(key.clone()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), key);

    let mut no_alg = key.clone();
    no_alg.as_object_mut().unwrap().remove("alg");
    assert!(refused!(Jwk, no_alg).contains("alg"));
    let mut no_pub = key.clone();
    no_pub.as_object_mut().unwrap().remove("pub");
    assert!(refused!(Jwk, no_pub).contains("pub"));
    for (member, value) in [("n", "AQAB"), ("crv", "P-384"), ("x", "AQAB")] {
        let mut extra = key.clone();
        extra[member] = json!(value);
        assert!(
            refused!(Jwk, extra).contains(member),
            "{member} must be refused"
        );
    }
    let mut oversized = key.clone();
    oversized["pub"] = json!("A".repeat(3457));
    assert!(Jwk::deserialize(oversized).is_err());
    let rsa_with_pub =
        json!({ "kid": "k-2", "kty": "RSA", "n": "AQAB", "e": "AQAB", "pub": "AQAB" });
    assert!(refused!(Jwk, rsa_with_pub).contains("pub"));
}

#[test]
fn jwk_decode_refuses_okp_and_the_ed25519_curve() {
    // Members decode in name order, so each key carries one refused member.
    // The refusal is serde's unknown-variant error on JwkKeyType and
    // JwkCurve; no RootAuthorityShapeError variant exists for it, so the
    // full message is the exact signal.
    let okp = json!({ "kid": "k-1", "kty": "OKP", "x": "AQAB" });
    assert_eq!(
        refused!(Jwk, okp),
        "unknown variant `OKP`, expected one of `RSA`, `EC`, `AKP`"
    );
    let ec_ed25519 =
        json!({ "kid": "k-2", "kty": "EC", "crv": "Ed25519", "x": "AQAB", "y": "AQAB" });
    assert_eq!(
        refused!(Jwk, ec_ed25519),
        "unknown variant `Ed25519`, expected one of `P-256`, `P-384`, `P-521`"
    );
}

#[test]
fn delegation_anchor_decode_applies_its_kind_rules() {
    let anchor =
        example("invalid", "delegation-context.static-bearer-issuer.json")["anchor"].clone();
    assert_eq!(
        refused!(DelegationAnchor, anchor),
        "`issuer` has a value not admitted for operator_static_bearer"
    );
}

/// The static-bearer example anchor, re-kinded as `kind` with the members
/// that kind requires.
fn non_jws_anchor(kind: &str) -> Value {
    let mut anchor =
        example("valid", "delegation-context.operator-static-bearer.json")["anchor"].clone();
    anchor["kind"] = json!(kind);
    if kind != "operator_static_bearer" {
        anchor["issuer"] = json!("https://as.acme.example");
    }
    if kind == "oauth_introspection" {
        anchor["provider_record_id"] = json!("acme-introspection");
        anchor["provider_identity_digest"] =
            json!("sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae");
    }
    anchor
}

#[test]
fn delegation_anchor_decode_refuses_artifact_digest_on_non_jws_kinds() {
    for kind in [
        "oauth_introspection",
        "chio_local_as",
        "chio_operator_key",
        "operator_static_bearer",
    ] {
        let anchor = non_jws_anchor(kind);
        DelegationAnchor::deserialize(anchor.clone()).unwrap();
        let mut carrying = anchor;
        carrying["artifact_digest"] =
            json!("sha256:cd36b537365257d2d7a2789136e5c4db82ff6c849b3299fd4aa9352367a42093");
        assert_eq!(
            refused!(DelegationAnchor, carrying),
            format!("`artifact_digest` is not allowed for {kind}"),
            "{kind}"
        );
    }
}

#[test]
fn delegation_context_decode_pins_its_schema() {
    let mut context = example("valid", "delegation-context.spec-5-6-3.json");
    context["schema"] = json!("chio.delegation-context.v2");
    assert_eq!(
        refused!(DelegationContext, context),
        "`schema` must be `chio.delegation-context.v1`"
    );
}

#[test]
fn provider_identity_decode_requires_exactly_one_key_source() {
    let identity = example(
        "invalid",
        "enterprise-provider-identity.both-key-sources.json",
    );
    assert_eq!(
        refused!(EnterpriseProviderIdentity, identity),
        "exactly one of `jwks_url, jwks` is required"
    );
}

#[test]
fn root_policy_rule_decode_applies_its_kind_rules() {
    let rule = example(
        "invalid",
        "root-policy.static-bearer-without-principal.json",
    )["rules"][3]
        .clone();
    assert_eq!(
        refused!(RootPolicyRule, rule),
        "`principal` is required for operator_static_bearer"
    );
}

#[test]
fn root_policy_rule_decode_checks_projection_targets() {
    let valid = example("valid", "root-policy.spec-5-6-4.json")["rules"][0].clone();
    for target in ["crm", "/search", "crm/", "crm/search/extra", "/"] {
        let mut rule = valid.clone();
        rule["idp_scope_projection"]["crm.read"] = json!([target]);
        assert_eq!(
            refused!(RootPolicyRule, rule),
            "`idp_scope_projection` is not server/tool with a non-empty server and a non-empty tool without `/`",
            "{target}"
        );
    }
    RootPolicyRule::deserialize(valid).unwrap();
}

#[test]
fn root_policy_disclosure_decode_checks_tool_names() {
    let disclosure = json!({
        "default": "committed",
        "tools": { "crmsearch": { "parameters": { "inline_fields": [] }, "result": { "inline_fields": [] } } }
    });
    assert_eq!(
        refused!(RootPolicyDisclosure, disclosure),
        "`disclosure.tools` is not server/tool of at most 256 characters without NUL"
    );
}

#[test]
fn root_policy_decode_bounds_exchange_keys() {
    let policy = example("invalid", "root-policy.too-many-exchange-keys.json");
    assert_eq!(
        refused!(RootPolicy, policy),
        "`exchange_keys` has 17 items, outside 1..=16"
    );
}

#[test]
fn root_policy_rule_refuses_empty_ceiling_grant_members() {
    let policy = example("valid", "root-policy.spec-5-6-4.json");
    for (scope, field, expected) in [
        (
            json!({"grants": [{"server_id": "", "tool_name": "read", "operations": ["invoke"]}]}),
            "ceiling_scope.grants.server_id",
            "a non-empty string",
        ),
        (
            json!({"grants": [{"server_id": "server", "tool_name": "", "operations": ["invoke"]}]}),
            "ceiling_scope.grants.tool_name",
            "a non-empty string",
        ),
        (
            json!({"grants": [{"server_id": "server", "tool_name": "read", "operations": []}]}),
            "ceiling_scope.grants.operations",
            "a non-empty operation list",
        ),
        (
            json!({"resource_grants": [{"uri_pattern": "", "operations": ["read"]}]}),
            "ceiling_scope.resource_grants.uri_pattern",
            "a non-empty string",
        ),
        (
            json!({"resource_grants": [{"uri_pattern": "file:///*", "operations": []}]}),
            "ceiling_scope.resource_grants.operations",
            "a non-empty operation list",
        ),
        (
            json!({"prompt_grants": [{"prompt_name": "", "operations": ["read"]}]}),
            "ceiling_scope.prompt_grants.prompt_name",
            "a non-empty string",
        ),
        (
            json!({"prompt_grants": [{"prompt_name": "prompt", "operations": []}]}),
            "ceiling_scope.prompt_grants.operations",
            "a non-empty operation list",
        ),
    ] {
        let mut rule = policy["rules"][0].clone();
        rule["ceiling_scope"] = scope;
        let fields = serde_json::from_value(rule.clone()).unwrap();
        assert_eq!(
            RootPolicyRule::new(fields).unwrap_err(),
            chio_core_types::root_authority::RootAuthorityShapeError::Pattern { field, expected }
        );
        assert_eq!(
            refused!(RootPolicyRule, rule.clone()),
            format!("`{field}` is not {expected}")
        );
        let mut invalid_policy = policy.clone();
        invalid_policy["rules"][0] = rule;
        assert_eq!(
            refused!(RootPolicy, invalid_policy),
            format!("`{field}` is not {expected}")
        );
    }
}

#[test]
fn root_policy_rule_accepts_empty_scope_and_nonempty_grant_members() {
    let policy = example("valid", "root-policy.spec-5-6-4.json");
    for scope in [
        json!({}),
        json!({
            "grants": [{"server_id": "*", "tool_name": "*", "operations": ["invoke"]}],
            "resource_grants": [{"uri_pattern": "file:///*", "operations": ["read"]}],
            "prompt_grants": [{"prompt_name": "*", "operations": ["read"]}]
        }),
    ] {
        let mut rule = policy["rules"][0].clone();
        rule["ceiling_scope"] = scope.clone();
        let decoded = RootPolicyRule::deserialize(rule).unwrap();
        assert_eq!(serde_json::to_value(&decoded.ceiling_scope).unwrap(), scope);
    }
}
