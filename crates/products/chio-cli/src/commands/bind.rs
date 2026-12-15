//! `chio bind <provider> --card <path> --publisher-keys <path>` subcommand.
//!
//! Verifies a signed model card envelope against the operator's pinned
//! publisher keys and prints the resolved `(weights_hash,
//! allowed_capability_set)` so an operator can sanity check before
//! promoting `policy.weights_card_required` to `required` or
//! `required_with_pin`. An unverified card is never printed.
//!
//! # CLI shape
//!
//! ```text
//! chio bind <provider> --card <path> --publisher-keys <path>
//!     [--weights-binding-mode not_required|required|required_with_pin|unavailable]
//! ```
//!
//! - `--card` (required): path to the canonical-JSON
//!   `chio.weights.model-card.v1` envelope signed by the publisher.
//! - `--publisher-keys` (required): path to the operator pin file, one
//!   `pk1.` public key per line. Hex keys are refused.
//! - `--weights-binding-mode` defaults to `not_required`.
//!
//! # Output
//!
//! Human-readable summary to stdout when the card verifies:
//!
//! ```text
//! provider: <provider>
//! card: <path>
//! card_version: 1
//! issuer: <issuer URI>
//! publisher: <publisher key id>
//! weights_hash: <64-char lowercase hex>
//! allowed_capability_set:
//!   - <scope>
//! banned_tools:
//!   - <tool>
//! training_data_class: <class>
//! issued_at: <RFC 3339 UTC>
//! expires_at: <RFC 3339 UTC>
//! weights_binding_mode: <mode>
//! ```
//!
//! All failure paths surface a stable `urn:chio:error:weights:*` URN via
//! [`chio_control_plane::CliError`].

use std::path::Path;

use chio_weights::{verify_signed_model_card, TrustedModelCardKeys};

use crate::CliError;

/// Entry point for `chio bind <provider> --card <path> --publisher-keys <path>`.
///
/// Returns `Ok(())` only when the card envelope verifies under a pinned
/// publisher key and is live now.
pub(crate) fn cmd_bind(
    provider: &str,
    card_path: &Path,
    publisher_keys_path: &Path,
    weights_binding_mode: &str,
    json_output: bool,
) -> Result<(), CliError> {
    let weights_binding_mode = parse_weights_binding_mode(weights_binding_mode)?;

    let pins = std::fs::read_to_string(publisher_keys_path).map_err(|e| {
        CliError::cli_other_error(format!(
            "failed to read publisher keys from {:?}: {e}",
            publisher_keys_path
        ))
    })?;
    let trusted = TrustedModelCardKeys::from_pk1_text(&pins).map_err(|e| {
        CliError::cli_other_error(format!("publisher keys rejected [{}]: {e}", e.urn()))
    })?;
    let envelope = std::fs::read(card_path).map_err(|e| {
        CliError::cli_other_error(format!(
            "failed to read model card from {:?}: {e}",
            card_path
        ))
    })?;
    let verified = verify_signed_model_card(&envelope, &trusted).map_err(|e| {
        CliError::cli_other_error(format!("model card verification failed [{}]: {e}", e.urn()))
    })?;
    let card = verified.card();
    let publisher = verified.signer().to_string();

    if json_output {
        let payload = serde_json::json!({
            "provider": provider,
            "card_path": card_path.display().to_string(),
            "card_version": card.card_version,
            "issuer": card.issuer,
            "publisher": publisher,
            "weights_hash": card.weights_hash,
            "allowed_capability_set": card
                .allowed_capability_set
                .iter()
                .collect::<Vec<_>>(),
            "banned_tools": card.banned_tools.iter().collect::<Vec<_>>(),
            "training_data_class": card.training_data_class,
            "issued_at": card.issued_at.to_rfc3339(),
            "expires_at": card.expires_at.to_rfc3339(),
            "weights_binding_mode": weights_binding_mode,
        });
        let s = serde_json::to_string_pretty(&payload).map_err(CliError::Json)?;
        println!("{s}");
        return Ok(());
    }

    println!("provider: {provider}");
    println!("card: {}", card_path.display());
    println!("card_version: {}", card.card_version);
    println!("issuer: {}", card.issuer);
    println!("publisher: {publisher}");
    println!("weights_hash: {}", card.weights_hash);
    println!("allowed_capability_set:");
    for scope in card.allowed_capability_set.iter() {
        println!("  - {scope}");
    }
    println!("banned_tools:");
    for tool in card.banned_tools.iter() {
        println!("  - {tool}");
    }
    println!("training_data_class: {}", card.training_data_class);
    println!("issued_at: {}", card.issued_at.to_rfc3339());
    println!("expires_at: {}", card.expires_at.to_rfc3339());
    println!("weights_binding_mode: {weights_binding_mode}");

    Ok(())
}

fn parse_weights_binding_mode(mode: &str) -> Result<&'static str, CliError> {
    match mode {
        "not_required" => Ok("not_required"),
        "required" => Ok("required"),
        "required_with_pin" => Ok("required_with_pin"),
        "unavailable" => Ok("unavailable"),
        other => Err(CliError::cli_other_error(format!(
            "unsupported --weights-binding-mode {other:?}"
        ))),
    }
}
