//! Independent Subject enrollment for the sequenced Finding publication cases.
use std::sync::Arc;

use chio_core_types::capability::scope::MonetaryAmount;
use chio_core_types::{AuthorityRole, DisjointRoleKeys, KeyId, RoleSigner};
use chio_finding::verify_finding;
use chio_finding_market_store_postgres::{
    HostedDomainAuthority, HostedDomainIdentity, HostedDomainPin, HostedDomainScope,
};

use super::*;

pub(super) struct Fixtures {
    pub(super) authority: Arc<dyn HostedDomainAuthority>,
    pub(super) aggregate: Vec<u8>,
    pub(super) expired: Vec<u8>,
    pub(super) unmirrored: Vec<u8>,
    pub(super) archive: Vec<u8>,
}

struct FindingPins(Vec<HostedDomainPin>);

impl HostedDomainAuthority for FindingPins {
    fn pin(&self, scope: &HostedDomainScope) -> Option<HostedDomainPin> {
        self.0.iter().find(|pin| pin.scope == *scope).cloned()
    }
}

pub(super) fn prepare(
    tenant: &HostedTenantId,
    seller: &Keypair,
) -> Result<Fixtures, Box<dyn Error>> {
    let public = seller.public_key();
    let issuer = public.id();
    let keys = Arc::new(DisjointRoleKeys::from_pins([(
        AuthorityRole::Subject,
        public,
    )])?);
    let signer = RoleSigner::new(AuthorityRole::Subject, Arc::new(seller.clone()));
    let pin = |aggregate: &str, event: &str, usage, payload_sha256| HostedDomainPin {
        scope: HostedDomainScope {
            tenant: tenant.clone(),
            event_kind: HostedMarketDomainEventKind::FindingPublished,
            aggregate_id: aggregate.to_owned(),
            event_id: event.to_owned(),
            usage,
        },
        signer: issuer,
        keys: keys.clone(),
        identity: HostedDomainIdentity::Signer,
        payload_sha256,
    };
    // Grant this specific negative case so validation reaches the identity check.
    let mut pins = vec![pin(
        "wrong-finding-id",
        "wrong-finding-identity",
        HostedDomainUse::Fresh,
        None,
    )];
    let mut publish =
        |body, accepted: &[&str], rejected: &[&str]| -> Result<Vec<u8>, Box<dyn Error>> {
            let mut finding = draft(issuer, body)?;
            let aggregate = compute_finding_id(&finding)?;
            finding.finding_id.clone_from(&aggregate);
            for event in accepted.iter().chain(rejected) {
                pins.push(pin(&aggregate, event, HostedDomainUse::Fresh, None));
            }
            let signed = sign_finding(finding, &signer)?;
            verify_finding(&signed, &issuer, keys.as_ref())?;
            let payload = canonical_json_bytes(&signed)?;
            // Capture the original signed bytes before the store receives any
            // events. A failed publication never acquires a retained grant.
            let digest = sha256_hex(&payload);
            for event in accepted {
                pins.push(pin(
                    &aggregate,
                    event,
                    HostedDomainUse::Retained,
                    Some(digest.clone()),
                ));
            }
            Ok(payload)
        };
    let aggregate = publish(
        serde_json::json!({"challengeId": "challenge-a", "state": "submitted"}),
        &["challenge-a-submitted", "challenge-a-evaluating"],
        &["challenge-a-stale"],
    )?;
    let expired = publish(
        serde_json::json!({"findingId": "expired-fresh-publication"}),
        &[],
        &["expired-fresh-publication"],
    )?;
    let unmirrored = publish(
        serde_json::json!({"challengeId": "challenge-unmirrored", "state": "submitted"}),
        &[],
        &["challenge-unmirrored-submitted"],
    )?;
    let archive = publish(
        serde_json::json!({"findingId": "archive-finding-a"}),
        &[
            "archive-finding-a-published",
            "archive-finding-a-republished",
        ],
        &["archive-finding-a-after-gc"],
    )?;
    Ok(Fixtures {
        authority: Arc::new(FindingPins(pins)),
        aggregate,
        expired,
        unmirrored,
        archive,
    })
}

fn draft(issuer: KeyId, body: serde_json::Value) -> Result<Finding, Box<dyn Error>> {
    let marker = sha256_hex(&canonical_json_bytes(&body)?);
    Ok(Finding {
        schema: FINDING_SCHEMA_V1.to_owned(),
        finding_id: String::new(),
        descriptor: FindingDescriptor {
            topic: format!("integration:{marker}"),
            context_sha256: marker.clone(),
            outcome_class: FindingOutcomeClass::PositiveResult,
        },
        guarantee_class: FindingGuaranteeClass::Asserted,
        payload_sha256: marker,
        payload_media_type: "application/json".to_owned(),
        evidence_receipt_ids: Vec::new(),
        evidence_checkpoint_ref: "integration-checkpoint".to_owned(),
        evidence_cost: MonetaryAmount {
            units: 1,
            currency: "USD".to_owned(),
        },
        runtime_assurance_tier: None,
        evidence_class: FindingEvidenceClass::Asserted,
        replay_recipe_sha256: None,
        intent_commitment_receipt_id: None,
        bond_ref: "integration-bond".to_owned(),
        status_feed_ref: "integration-status".to_owned(),
        license_ref: None,
        price_hint_ref: None,
        issuer,
        issued_at: 1_700_000_000,
        expires_at: 1_900_000_000,
        signature: String::new(),
    })
}

#[test]
fn retained_grants_bind_the_original_finding_and_all_scope_coordinates(
) -> Result<(), Box<dyn Error>> {
    use chio_core_types::RoleKeyResolver;

    let seller = Keypair::from_seed(&[90_u8; 32]);
    let tenant = HostedTenantId::new("fixture-a")?;
    let fixtures = prepare(&tenant, &seller)?;
    let original: Finding = serde_json::from_slice(&fixtures.aggregate)?;
    let scope = HostedDomainScope {
        tenant,
        event_kind: HostedMarketDomainEventKind::FindingPublished,
        aggregate_id: original.finding_id.clone(),
        event_id: "challenge-a-evaluating".to_owned(),
        usage: HostedDomainUse::Retained,
    };
    let pin = fixtures
        .authority
        .pin(&scope)
        .ok_or("missing accepted grant")?;
    assert_eq!(pin.signer, seller.public_key().id());
    assert_eq!(pin.payload_sha256, Some(sha256_hex(&fixtures.aggregate)));
    assert!(pin
        .keys
        .resolve(AuthorityRole::Receipt, &pin.signer)
        .is_none());
    verify_finding(&original, &pin.signer, pin.keys.as_ref())?;

    let stale = HostedDomainScope {
        event_id: "challenge-a-stale".to_owned(),
        ..scope.clone()
    };
    assert!(fixtures
        .authority
        .pin(&HostedDomainScope {
            usage: HostedDomainUse::Fresh,
            ..stale.clone()
        })
        .is_some());
    for denied in [
        stale,
        HostedDomainScope {
            tenant: HostedTenantId::new("fixture-b")?,
            ..scope.clone()
        },
        HostedDomainScope {
            event_kind: HostedMarketDomainEventKind::PenaltyAssessed,
            ..scope.clone()
        },
        HostedDomainScope {
            aggregate_id: "other".to_owned(),
            ..scope
        },
    ] {
        assert!(fixtures.authority.pin(&denied).is_none());
    }
    Ok(())
}
