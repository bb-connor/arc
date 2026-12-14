//! Round-trip property invariants for `chio-tee-frame.v1`.
//!
//! Three named invariants (see `spec/PROTOCOL.md` for the normative spec):
//!
//! 1. [`canonicalize_parse_round_trips`] -- `parse(canonicalize(frame)) == frame`.
//! 2. [`canonicalize_is_idempotent`]    -- `canonicalize(parse(canonicalize(frame))) == canonicalize(frame)`.
//! 3. [`each_frame_field_change_is_refused`] -- a frame signed by a pinned
//!    `CaptureFrame` key verifies, and changing any one field after signing
//!    makes `verify_tenant_sig` refuse it.
//!
//! 256 cases per invariant by default. The `PROPTEST_CASES` env var
//! overrides for tiered CI lanes (PR vs nightly), matching the convention
//! used by `chio-core-types/tests/property_capability_algebra.rs`.

#![forbid(clippy::unwrap_used)]
#![forbid(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use chio_core::crypto::{AuthorityRole, DisjointRoleKeys, Keypair, RoleSigner};
use chio_tee_frame::{
    canonicalize, parse, sign_frame_body, validate, verify_tenant_sig, FrameInputs, Otel,
    Provenance, UnsignedFrame, UnverifiedFrame, Upstream, UpstreamSystem, Verdict,
};
use proptest::prelude::*;

/// Build a `ProptestConfig` honouring `PROPTEST_CASES` so CI tiering can
/// raise the case count without code edits.
fn proptest_config_for_lane(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(default_cases);
    ProptestConfig::with_cases(cases)
}

// ---- Strategies --------------------------------------------------------

/// Crockford base32 alphabet (uppercase): 0-9 plus the 22 letters used by
/// ULIDs (A-H, J, K, M, N, P-T, V-Z).
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn ulid_strategy() -> impl Strategy<Value = String> {
    proptest::collection::vec(0usize..CROCKFORD.len(), 26).prop_map(|idxs| {
        let bytes: Vec<u8> = idxs.into_iter().map(|i| CROCKFORD[i]).collect();
        String::from_utf8(bytes).unwrap_or_else(|_| "0".repeat(26))
    })
}

fn timestamp_strategy() -> impl Strategy<Value = String> {
    (
        2000u32..=2100,
        1u32..=12,
        1u32..=28, // avoid month-end rollover
        0u32..=23,
        0u32..=59,
        0u32..=59,
        0u32..=999,
    )
        .prop_map(|(yr, mo, dy, hr, mn, sc, ms)| {
            format!("{yr:04}-{mo:02}-{dy:02}T{hr:02}:{mn:02}:{sc:02}.{ms:03}Z")
        })
}

fn tee_id_strategy() -> impl Strategy<Value = String> {
    // 3..=10 chars of [a-z0-9-], head/tail constrained to alnum.
    (3usize..=10).prop_flat_map(|len| {
        proptest::collection::vec(any::<u8>(), len).prop_map(move |raw| {
            let mut s = String::with_capacity(len);
            for (idx, byte) in raw.iter().enumerate() {
                let pool: &[u8] = if idx == 0 || idx == len - 1 {
                    b"abcdefghijklmnopqrstuvwxyz0123456789"
                } else {
                    b"abcdefghijklmnopqrstuvwxyz0123456789-"
                };
                s.push(pool[(*byte as usize) % pool.len()] as char);
            }
            s
        })
    })
}

fn upstream_system_strategy() -> impl Strategy<Value = UpstreamSystem> {
    prop_oneof![
        Just(UpstreamSystem::Openai),
        Just(UpstreamSystem::Anthropic),
        Just(UpstreamSystem::AwsBedrock),
        Just(UpstreamSystem::Mcp),
        Just(UpstreamSystem::A2a),
        Just(UpstreamSystem::Acp),
    ]
}

fn operation_strategy() -> impl Strategy<Value = String> {
    // 1..=16 chars matching ^[a-z][a-z0-9_.]*$.
    (1usize..=16).prop_flat_map(|len| {
        proptest::collection::vec(any::<u8>(), len).prop_map(move |raw| {
            let mut s = String::with_capacity(len);
            for (idx, byte) in raw.iter().enumerate() {
                let pool: &[u8] = if idx == 0 {
                    b"abcdefghijklmnopqrstuvwxyz"
                } else {
                    b"abcdefghijklmnopqrstuvwxyz0123456789_."
                };
                s.push(pool[(*byte as usize) % pool.len()] as char);
            }
            s
        })
    })
}

fn api_version_strategy() -> impl Strategy<Value = String> {
    (1usize..=16).prop_map(|len| {
        let mut s = String::with_capacity(len);
        for i in 0..len {
            let c = match i % 3 {
                0 => 'v',
                1 => '1',
                _ => '.',
            };
            s.push(c);
        }
        s
    })
}

fn upstream_strategy() -> impl Strategy<Value = Upstream> {
    (
        upstream_system_strategy(),
        operation_strategy(),
        api_version_strategy(),
    )
        .prop_map(|(system, operation, api_version)| Upstream {
            system,
            operation,
            api_version,
        })
}

fn lower_hex_string(len: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(0u8..16, len).prop_map(|nibs| {
        nibs.into_iter()
            .map(|n| char::from_digit(u32::from(n), 16).unwrap_or('0'))
            .collect()
    })
}

fn invocation_strategy() -> impl Strategy<Value = serde_json::Value> {
    // Keep the invocation object simple and JSON-stable.
    let string_strategy = proptest::collection::vec(any::<char>(), 0..=8)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .prop_map(serde_json::Value::String);
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::Bool),
        (-1_000_000i64..1_000_000).prop_map(|n| serde_json::Value::Number(n.into())),
        string_strategy,
    ]
    .prop_map(|value| serde_json::json!({ "value": value }))
}

fn provenance_strategy() -> impl Strategy<Value = Provenance> {
    (lower_hex_string(32), lower_hex_string(16), any::<bool>()).prop_map(
        |(trace_id, span_id, has_supply_chain)| Provenance {
            otel: Otel { trace_id, span_id },
            supply_chain: if has_supply_chain {
                Some(serde_json::json!({"k":"v"}))
            } else {
                None
            },
        },
    )
}

fn redaction_pass_id_strategy() -> impl Strategy<Value = String> {
    (1usize..=32).prop_map(|len| {
        let mut s = String::with_capacity(len);
        for i in 0..len {
            let c = match i % 4 {
                0 => 'a',
                1 => '0',
                2 => '_',
                _ => '.',
            };
            s.push(c);
        }
        s
    })
}

fn deny_reason_strategy() -> impl Strategy<Value = String> {
    // Build either a single segment or two segments joined by `:`.
    prop_oneof![
        Just("guard:pii".to_string()),
        Just("rewrite:tool.shell".to_string()),
        Just("policy:denied_capability".to_string()),
        Just("kernel:budget_exceeded".to_string()),
    ]
}

fn verdict_payload_strategy() -> impl Strategy<Value = (Verdict, Option<String>)> {
    prop_oneof![
        Just((Verdict::Allow, None::<String>)),
        deny_reason_strategy().prop_map(|r| (Verdict::Deny, Some(r))),
        deny_reason_strategy().prop_map(|r| (Verdict::Rewrite, Some(r))),
    ]
}

fn frame_strategy() -> impl Strategy<Value = FrameInputs> {
    (
        ulid_strategy(),
        timestamp_strategy(),
        tee_id_strategy(),
        upstream_strategy(),
        invocation_strategy(),
        provenance_strategy(),
        lower_hex_string(64),
        lower_hex_string(64),
        redaction_pass_id_strategy(),
        verdict_payload_strategy(),
        any::<bool>(),
    )
        .prop_map(
            |(
                event_id,
                ts,
                tee_id,
                upstream,
                invocation,
                provenance,
                request_blob_sha256,
                response_blob_sha256,
                redaction_pass_id,
                (verdict, deny_reason),
                would_have_blocked,
            )| FrameInputs {
                event_id,
                ts,
                tee_id,
                upstream,
                invocation,
                provenance,
                request_blob_sha256,
                response_blob_sha256,
                redaction_pass_id,
                verdict,
                deny_reason,
                would_have_blocked,
            },
        )
}

// ---- Signing helpers ---------------------------------------------------

fn unsigned(inputs: FrameInputs) -> Result<UnsignedFrame, TestCaseError> {
    UnsignedFrame::build(inputs).map_err(|e| TestCaseError::fail(format!("build: {e}")))
}

fn signed(inputs: FrameInputs) -> Result<UnverifiedFrame, TestCaseError> {
    static CAPTURE: OnceLock<RoleSigner> = OnceLock::new();
    let signer = CAPTURE.get_or_init(|| {
        RoleSigner::new(
            AuthorityRole::CaptureFrame,
            Arc::new(Keypair::from_seed(&[11; 32])),
        )
    });
    sign_frame_body(unsigned(inputs)?, signer)
        .map_err(|e| TestCaseError::fail(format!("sign: {e}")))
}

/// Preserve structural validity except for the pinned schema version.
fn single_field_changes(frame: &UnverifiedFrame) -> Vec<(&'static str, UnverifiedFrame)> {
    fn other_hex(value: &str) -> String {
        let mut chars: Vec<char> = value.chars().collect();
        if let Some(first) = chars.first_mut() {
            *first = if *first == '0' { '1' } else { '0' };
        }
        chars.into_iter().collect()
    }
    let mut changes = Vec::new();
    let mut change = |name: &'static str, edit: &dyn Fn(&mut UnverifiedFrame)| {
        let mut changed = frame.clone();
        edit(&mut changed);
        changes.push((name, changed));
    };
    change("schema_version", &|f| f.schema_version = "2".to_string());
    change("event_id", &|f| {
        let last = if f.event_id.ends_with('0') { "1" } else { "0" };
        f.event_id.replace_range(25.., last);
    });
    change("ts", &|f| {
        let last = if f.ts.ends_with("0Z") { "1Z" } else { "0Z" };
        f.ts.replace_range(22.., last);
    });
    change("tee_id", &|f| f.tee_id = format!("{}0", f.tee_id));
    change("upstream.system", &|f| {
        f.upstream.system = if f.upstream.system == UpstreamSystem::Mcp {
            UpstreamSystem::Acp
        } else {
            UpstreamSystem::Mcp
        };
    });
    change("upstream.operation", &|f| {
        f.upstream.operation = format!("{}a", f.upstream.operation);
    });
    change("upstream.api_version", &|f| {
        f.upstream.api_version = format!("{}x", f.upstream.api_version);
    });
    change("invocation", &|f| {
        f.invocation = serde_json::json!({ "changed": f.invocation.clone() });
    });
    change("provenance.otel.trace_id", &|f| {
        f.provenance.otel.trace_id = other_hex(&f.provenance.otel.trace_id);
    });
    change("provenance.otel.span_id", &|f| {
        f.provenance.otel.span_id = other_hex(&f.provenance.otel.span_id);
    });
    change("provenance.supply_chain", &|f| {
        f.provenance.supply_chain = match f.provenance.supply_chain {
            Some(_) => None,
            None => Some(serde_json::json!({"k":"v"})),
        };
    });
    change("request_blob_sha256", &|f| {
        f.request_blob_sha256 = other_hex(&f.request_blob_sha256);
    });
    change("response_blob_sha256", &|f| {
        f.response_blob_sha256 = other_hex(&f.response_blob_sha256);
    });
    change("redaction_pass_id", &|f| {
        f.redaction_pass_id = format!("{}a", f.redaction_pass_id);
    });
    // A transition to or from allow must also change the optional reason.
    change("verdict and reason", &|f| {
        if f.verdict == Verdict::Allow {
            f.verdict = Verdict::Deny;
            f.deny_reason = Some("guard:pii".to_string());
        } else {
            f.verdict = Verdict::Allow;
            f.deny_reason = None;
        }
    });
    if frame.verdict != Verdict::Allow {
        change("verdict", &|f| {
            f.verdict = if f.verdict == Verdict::Deny {
                Verdict::Rewrite
            } else {
                Verdict::Deny
            };
        });
        change("deny_reason", &|f| {
            f.deny_reason = Some("guard:changed".to_string());
        });
    }
    change("would_have_blocked", &|f| {
        f.would_have_blocked = !f.would_have_blocked
    });
    changes
}

// ---- Properties --------------------------------------------------------

proptest! {
    #![proptest_config(proptest_config_for_lane(256))]

    /// `parse(canonicalize(frame))` recovers the original frame.
    #[test]
    fn canonicalize_parse_round_trips(inputs in frame_strategy()) {
        let frame = signed(inputs)?;
        let bytes = canonicalize(&frame).map_err(|e| TestCaseError::fail(format!("canonicalize: {e}")))?;
        let parsed = parse(&bytes).map_err(|e| TestCaseError::fail(format!("parse: {e}")))?;
        prop_assert_eq!(parsed, frame);
    }

    /// Canonicalization is idempotent: re-encoding a parsed frame yields
    /// the same bytes.
    #[test]
    fn canonicalize_is_idempotent(inputs in frame_strategy()) {
        let frame = signed(inputs)?;
        let a = canonicalize(&frame).map_err(|e| TestCaseError::fail(format!("canonicalize a: {e}")))?;
        let parsed = parse(&a).map_err(|e| TestCaseError::fail(format!("parse: {e}")))?;
        let b = canonicalize(&parsed).map_err(|e| TestCaseError::fail(format!("canonicalize b: {e}")))?;
        prop_assert_eq!(a, b);
    }

    /// A frame signed by a pinned `CaptureFrame` key verifies, and every
    /// single-field change after signing is refused.
    #[test]
    fn each_frame_field_change_is_refused(inputs in frame_strategy()) {
        // Both tenants are enrolled. The verifier selects the intended tenant independently.
        let tenant = Keypair::from_seed(&[11; 32]).public_key();
        let other = Keypair::from_seed(&[12; 32]).public_key();
        let expected = tenant.id();
        let foreign = other.id();
        let keys = DisjointRoleKeys::from_pins([
            (AuthorityRole::CaptureFrame, tenant.clone()),
            (AuthorityRole::CaptureFrame, other),
        ]).map_err(|e| TestCaseError::fail(format!("pins: {e}")))?;
        let wrong_role = DisjointRoleKeys::from_pins([(AuthorityRole::Receipt, tenant)])
            .map_err(|e| TestCaseError::fail(format!("role: {e}")))?;
        let receipt = RoleSigner::new(AuthorityRole::Receipt, Arc::new(Keypair::from_seed(&[13; 32])));
        prop_assert!(sign_frame_body(unsigned(inputs.clone())?, &receipt).is_err());

        let frame = signed(inputs.clone())?;
        let verified = verify_tenant_sig(frame.clone(), expected, &keys)
            .map_err(|e| TestCaseError::fail(format!("verify: {e}")))?;
        prop_assert_eq!(verified.tenant(), expected);
        prop_assert_eq!(verified.frame(), &frame);
        prop_assert!(verify_tenant_sig(frame.clone(), foreign, &keys).is_err());
        prop_assert!(verify_tenant_sig(frame.clone(), expected, &wrong_role).is_err());
        for (field, changed) in single_field_changes(&frame) {
            if field != "schema_version" {
                prop_assert!(validate(&changed).is_ok(), "invalid mutation of `{}`", field);
            }
            prop_assert!(
                verify_tenant_sig(changed, expected, &keys).is_err(),
                "a change to `{}` was accepted", field
            );
        }

        // Substitute a valid signature for a different body from the same tenant.
        let mut alternate = inputs;
        alternate.would_have_blocked = !alternate.would_have_blocked;
        let alternate = signed(alternate)?;
        prop_assert!(verify_tenant_sig(alternate.clone(), expected, &keys).is_ok());
        let mut substituted = frame;
        substituted.tenant_sig = alternate.tenant_sig;
        prop_assert!(verify_tenant_sig(substituted, expected, &keys).is_err());
    }
}
