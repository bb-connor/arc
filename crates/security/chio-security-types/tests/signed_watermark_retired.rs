//! The signed watermark surface and tripwire kind are deleted (role table D1,
//! chio.signed-watermark-envelope.v1). Input naming either fails to parse.

use chio_security_types::ports::TripwireKind;
use chio_security_types::DecoySurface;
use serde_json::json;

/// The retired name is refused as an unknown variant, not for another reason.
fn assert_unknown_variant<T>(parsed: serde_json::Result<T>) {
    let refusal = parsed.err().map(|error| error.to_string());
    assert!(
        refusal
            .as_deref()
            .is_some_and(|message| message.starts_with("unknown variant `signed_watermark`")),
        "{refusal:?}"
    );
}

#[test]
fn signed_watermark_surface_and_kind_are_rejected_at_parse() {
    assert_unknown_variant(serde_json::from_value::<DecoySurface>(json!(
        "signed_watermark"
    )));
    assert_unknown_variant(serde_json::from_value::<TripwireKind>(json!(
        "signed_watermark"
    )));
    assert!(serde_json::from_value::<DecoySurface>(json!("internal_hostname")).is_ok());
    assert!(serde_json::from_value::<TripwireKind>(json!("internal_hostname")).is_ok());
}
