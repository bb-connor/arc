//! Signing service errors retain typed data without exposing it in diagnostics.
use chio_core_types::Error;
use core::error::Error as _;

fn assert_private(error: &Error, expected: &str) {
    assert!(error.source().is_none());
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert_eq!(rendered, expected);
        for detail in [
            "REASON_SENTINEL",
            "https://endpoint.invalid/signer",
            "BODY_SENTINEL",
            "307",
            "401",
            "503",
        ] {
            assert!(!rendered.contains(detail));
        }
    }
}

#[test]
fn transport_keeps_reason_private() {
    const DETAIL: &str = "REASON_SENTINEL https://endpoint.invalid/signer BODY_SENTINEL";
    let error = Error::Transport(DETAIL);
    assert_private(&error, "signing service transport failed");
    assert!(matches!(error, Error::Transport(reason) if reason == DETAIL));
}

#[test]
fn service_refusal_keeps_status_private() {
    for expected in [307, 401, 503] {
        let error = Error::ServiceRefused { status: expected };
        assert_private(&error, "signing service refused the request");
        assert!(matches!(error, Error::ServiceRefused { status } if status == expected));
    }
}

#[test]
fn local_errors_keep_derived_debug_and_sources() {
    let local = Error::SigningFailed("local".into());
    assert_eq!(local.to_string(), "signing failed: local");
    assert_eq!(format!("{local:?}"), r#"SigningFailed("local")"#);
    assert_eq!(format!("{local:#?}"), "SigningFailed(\n    \"local\",\n)");
    assert!(local.source().is_none());

    let proof = Error::InvalidProofIndex {
        index: 5,
        leaves: 3,
    };
    assert_eq!(
        format!("{proof:?}"),
        "InvalidProofIndex { index: 5, leaves: 3 }"
    );
    assert_eq!(
        format!("{proof:#?}"),
        "InvalidProofIndex {\n    index: 5,\n    leaves: 3,\n}"
    );
    assert_eq!(
        format!("{:#?}", Error::SignatureRejected),
        "SignatureRejected"
    );

    let cause: serde_json::Error = serde::de::Error::custom("local json");
    let json = Error::from(cause);
    assert!(json
        .source()
        .is_some_and(|source| source.is::<serde_json::Error>()));
}
