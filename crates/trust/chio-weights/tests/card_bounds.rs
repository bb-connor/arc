//! Boundary checks for the signed model-card body.
use chio_weights::{ModelCard, StringSet, WeightsError};
use chrono::{Datelike, Duration};

const GOLDEN: &str = include_str!("golden/model_card_minimal_v1.json");
type TestResult = Result<(), Box<dyn std::error::Error>>;

fn golden_card() -> Result<ModelCard, WeightsError> {
    ModelCard::from_canonical_json(GOLDEN.as_bytes())
}

fn reject_body(wire: &str) {
    // Check the typed decoder independently of canonical byte equality.
    assert!(serde_json::from_str::<ModelCard>(wire).is_err());
    assert!(ModelCard::from_canonical_json(wire.as_bytes()).is_err());
}

fn reject_export(card: &ModelCard) {
    assert!(card.validate().is_err());
    assert!(serde_json::to_vec(card).is_err());
    assert!(card.to_canonical_json().is_err());
    assert!(card.body_digest().is_err());
}

fn reject_fields(card: &ModelCard) {
    assert!(ModelCard::new(
        &card.weights_hash,
        card.allowed_capability_set.clone(),
        card.banned_tools.clone(),
        &card.training_data_class,
        &card.issuer,
        card.issued_at,
        card.expires_at,
    )
    .is_err());
    reject_export(card);
}

#[test]
fn model_card_body_digest_binds_the_exact_domain_and_canonical_body() -> TestResult {
    let mut card = golden_card()?;
    assert_eq!(card.to_canonical_json()?, GOLDEN.as_bytes());
    let mut preimage = b"chio.weights.model-card.body-digest.v1".to_vec();
    preimage.push(0);
    preimage.extend_from_slice(GOLDEN.as_bytes());
    let expected = chio_core_types::crypto::sha256_hex(&preimage);
    assert_eq!(
        expected,
        "cafe41b7a5248c1c09489f5b298d37137abbfec4e675d63f627c31aabbe1bbb3"
    );
    assert_eq!(card.body_digest()?, expected);
    assert_ne!(
        expected,
        chio_core_types::crypto::sha256_hex(GOLDEN.as_bytes())
    );

    // The issuer is arbitrary signed text, including when it is not a URI.
    card.issuer = "Publisher label".into();
    assert_ne!(card.body_digest()?, expected);
    assert_eq!(
        ModelCard::from_canonical_json(&card.to_canonical_json()?)?,
        card
    );
    Ok(())
}

#[test]
fn model_card_truncates_only_at_construction_and_checks_original_order() -> TestResult {
    let card = golden_card()?;
    let make = |issued, expires| {
        ModelCard::new(
            &card.weights_hash,
            card.allowed_capability_set.clone(),
            card.banned_tools.clone(),
            &card.training_data_class,
            &card.issuer,
            issued,
            expires,
        )
    };
    let later = card.issued_at + Duration::nanoseconds(999_999_999);
    let built = make(later, card.expires_at + Duration::milliseconds(1))?;
    assert_eq!(built, card);
    assert_eq!(built.to_canonical_json()?, GOLDEN.as_bytes());
    assert!(matches!(
        make(later, card.issued_at),
        Err(WeightsError::SchemaRejected(_))
    ));
    assert!(make(card.issued_at, card.issued_at).is_ok());
    Ok(())
}

#[test]
fn model_card_with_fractional_seconds_is_refused() -> TestResult {
    for stamp in ["2026-04-30T12:00:00Z", "2026-05-30T12:00:00Z"] {
        for fraction in [".0Z", ".001Z", ".000000001Z", ".9999999999Z"] {
            reject_body(&GOLDEN.replace(stamp, &stamp.replace('Z', fraction)));
        }
    }
    let mut issued = golden_card()?;
    issued.issued_at += Duration::nanoseconds(1);
    reject_export(&issued);
    let mut expires = golden_card()?;
    expires.expires_at += Duration::milliseconds(500);
    reject_export(&expires);
    Ok(())
}

#[test]
fn model_card_requires_exact_four_digit_utc_timestamps() -> TestResult {
    for stamp in ["2026-04-30T12:00:00Z", "2026-05-30T12:00:00Z"] {
        for replacement in [
            stamp.replace('Z', "+00:00"),
            stamp.replace('Z', "-00:00"),
            stamp.replace("12:00:00Z", "13:00:00+01:00"),
            stamp.replace('Z', ""),
            stamp.replace('Z', "z"),
            stamp.replace('T', "t"),
            stamp.replace('T', " "),
            stamp.replace("2026", "+02026"),
            stamp.replace("12:00:00", "24:00:00"),
            "2026-02-30T12:00:00Z".into(),
        ] {
            reject_body(&GOLDEN.replace(stamp, &replacement));
        }
    }
    let mut extended = golden_card()?;
    extended.expires_at = extended
        .expires_at
        .with_year(10_000)
        .ok_or("extended year")?;
    reject_fields(&extended);
    let mut negative = golden_card()?;
    negative.issued_at = negative.issued_at.with_year(-1).ok_or("negative year")?;
    reject_fields(&negative);
    reject_body(&GOLDEN.replace("2026-05-30", "2026-04-29"));
    Ok(())
}

#[test]
fn model_card_is_live_from_issue_until_but_excluding_expiry() -> TestResult {
    let card = golden_card()?;
    let tick = Duration::nanoseconds(1);
    assert!(matches!(
        card.require_live(card.issued_at - tick),
        Err(WeightsError::NotYetValid)
    ));
    card.require_live(card.issued_at)?;
    card.require_live(card.expires_at - tick)?;
    for instant in [card.expires_at, card.expires_at + tick] {
        assert!(
            matches!(card.require_live(instant), Err(WeightsError::Expired {expires_at, now})
            if expires_at == card.expires_at && now == instant)
        );
    }
    Ok(())
}

#[test]
fn model_card_requires_a_canonical_object_with_exact_members() -> TestResult {
    let card = golden_card()?;
    assert_eq!(
        serde_json::from_slice::<ModelCard>(&serde_json::to_vec(&card)?)?,
        card
    );
    let positional = serde_json::to_string(&(
        &card.card_version,
        &card.weights_hash,
        &card.allowed_capability_set,
        &card.banned_tools,
        &card.training_data_class,
        &card.issuer,
        card.issued_at,
        card.expires_at,
    ))?;
    reject_body(&positional);
    reject_body(&GOLDEN.replace(r#""issuer":"#, r#""issuer":"duplicate","issuer":"#));
    reject_body(&GOLDEN.replace(r#""issuer":"#, r#""issu\u0065r":"duplicate","issuer":"#));
    reject_body(&GOLDEN.replace(r#""issuer":"#, r#""signer_key":"extra","issuer":"#));
    reject_body(&GOLDEN.replace(r#""card_version":"1","#, ""));
    reject_body(&GOLDEN.replace(r#""card_version":"1""#, r#""card_version":"2""#));
    reject_body(&GOLDEN.replace(&card.weights_hash, &"A".repeat(64)));
    reject_body(&GOLDEN.replace(&card.weights_hash, &"0".repeat(63)));
    reject_body(&GOLDEN.replace(r#""https://example.com/issuer""#, "null"));
    // These three are equivalent JSON, but none is the canonical signed input.
    for wire in [
        format!("{GOLDEN}\n"),
        GOLDEN.replace("issuer", r"issu\u0065r"),
        GOLDEN.replace(
            r#""banned_tools":["tool:exec"],"card_version":"1""#,
            r#""card_version":"1","banned_tools":["tool:exec"]"#,
        ),
    ] {
        assert_eq!(serde_json::from_str::<ModelCard>(&wire)?, card);
        assert!(ModelCard::from_canonical_json(wire.as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn model_card_requires_sorted_distinct_nonempty_entries_on_the_wire() {
    for entries in [r#"["tool:read","tool:write"]"#, r#"["tool:exec"]"#] {
        for bad in [
            r#"["b","a"]"#,
            r#"["a","a"]"#,
            r#"[""]"#,
            r#"[" "]"#,
            r#"["a "]"#,
            "[42]",
            "null",
        ] {
            reject_body(&GOLDEN.replace(entries, bad));
        }
    }
}

#[test]
fn model_card_accepts_both_set_limits_and_full_unicode_lengths() -> TestResult {
    let card = golden_card()?;
    let entries = StringSet::new((0..256).map(|i| format!("{i:03}{}", "界".repeat(253))));
    let maximum = ModelCard::new(
        &card.weights_hash,
        entries.clone(),
        entries,
        "界".repeat(256),
        "🦀".repeat(2048),
        card.issued_at,
        card.expires_at,
    )?;
    assert_eq!(
        ModelCard::from_canonical_json(&maximum.to_canonical_json()?)?,
        maximum
    );
    let minimum = ModelCard::new(
        &card.weights_hash,
        StringSet::default(),
        StringSet::default(),
        "a",
        "b",
        card.issued_at,
        card.expires_at,
    )?;
    assert_eq!(
        ModelCard::from_canonical_json(&minimum.to_canonical_json()?)?,
        minimum
    );
    Ok(())
}

#[test]
fn model_card_rejects_overlong_and_excess_set_entries() -> TestResult {
    for entries in [
        vec!["界".repeat(257)],
        (0..257).map(|i| format!("{i:03}")).collect(),
    ] {
        let wire = serde_json::to_string(&entries)?;
        let mut allowed = golden_card()?;
        allowed.allowed_capability_set = StringSet::new(entries.clone());
        reject_fields(&allowed);
        reject_body(&GOLDEN.replace(r#"["tool:read","tool:write"]"#, &wire));
        let mut banned = golden_card()?;
        banned.banned_tools = StringSet::new(entries);
        reject_fields(&banned);
        reject_body(&GOLDEN.replace(r#"["tool:exec"]"#, &wire));
    }
    Ok(())
}

#[test]
fn model_card_text_bounds_apply_to_input_and_manually_edited_cards() -> TestResult {
    for (training, limit) in [(true, 256), (false, 2048)] {
        for invalid in [
            String::new(),
            " ".into(),
            " text".into(),
            "text ".into(),
            "é".repeat(limit + 1),
        ] {
            let mut card = golden_card()?;
            let text = if training {
                &mut card.training_data_class
            } else {
                &mut card.issuer
            };
            reject_body(&GOLDEN.replace(text.as_str(), &invalid));
            *text = invalid;
            reject_fields(&card);
        }
    }
    Ok(())
}
