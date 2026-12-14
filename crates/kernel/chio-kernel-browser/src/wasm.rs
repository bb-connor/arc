//! Browser entry points. Compiled only for `wasm32-*` targets so the
//! host `cargo test -p chio-kernel-browser` can still run without a
//! wasm toolchain.

use crate::{
    kernel::config_error,
    pure::{sign_json, SigningPath},
    BindingError, EvaluateRequestJson, KernelConfigJson, PortableKernelCore,
    VerifyCapabilityRequestJson, MAX_JSON_INPUT_BYTES,
};
use alloc::{format, string::String};
use chio_core_types::{canonical::UntrustedJsonText, capability::token::CapabilityToken};
use serde::{de::DeserializeOwned, Serialize};
use wasm_bindgen::prelude::*;

fn to_plain_js<T: Serialize + ?Sized>(value: &T) -> Result<JsValue, String> {
    let text = serde_json::to_string(value).map_err(|error| format!("{error}"))?;
    js_sys::JSON::parse(&text).map_err(|_| String::from("JSON.parse rejected serialized result"))
}

fn to_js_error(error: &BindingError) -> JsValue {
    to_plain_js(error).unwrap_or_else(|_| JsValue::from_str(&error.message))
}

fn parse_json<T: DeserializeOwned>(label: &str, raw: &str) -> Result<T, JsValue> {
    UntrustedJsonText::from_wire(raw.as_bytes(), MAX_JSON_INPUT_BYTES)
        .and_then(|text| text.decode_signed())
        .map_err(|error| {
            let err = BindingError::new("invalid_json_input", format!("{label}: {error}"));
            to_js_error(&err)
        })
}

fn encode_result<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    to_plain_js(value).map_err(|error| {
        let err = BindingError::new(
            "encode_result_failed",
            format!("could not serialize wasm result: {error}"),
        );
        to_js_error(&err)
    })
}

/// `{ receipt, receipt_json }`: `receipt_json` is the signer's canonical JSON
/// text and the only form to store or pass to [`PortableKernel::verify_receipt`]; `receipt` is
/// a plain-object view of the same text.
fn encode_signed_receipt(
    receipt: &chio_core_types::receipt::body::ChioReceipt,
) -> Result<JsValue, JsValue> {
    let encode_error = |message: String| {
        to_js_error(&BindingError::new(
            "encode_result_failed",
            format!("could not serialize signed receipt: {message}"),
        ))
    };
    let receipt_json = chio_core_types::canonical::canonical_json_string(receipt)
        .map_err(|e| encode_error(format!("{e}")))?;
    let view = js_sys::JSON::parse(&receipt_json)
        .map_err(|_| encode_error(String::from("JSON.parse rejected canonical text")))?;
    let out = js_sys::Object::new();
    for (key, value) in [
        ("receipt", view),
        ("receipt_json", JsValue::from_str(&receipt_json)),
    ] {
        js_sys::Reflect::set(&out, &JsValue::from_str(key), &value)
            .map_err(|_| encode_error(String::from("could not build result object")))?;
    }
    Ok(out.into())
}

/// Instance-bound JavaScript API. Release the replay store with `free()`.
#[wasm_bindgen]
pub struct PortableKernel {
    core: PortableKernelCore,
}

#[wasm_bindgen]
impl PortableKernel {
    #[wasm_bindgen(constructor)]
    pub fn new(config_json: &str) -> Result<PortableKernel, JsValue> {
        let config = KernelConfigJson::decode(config_json)
            .map_err(|error| to_js_error(&config_error(error)))?;
        let core = PortableKernelCore::new(config).map_err(|error| to_js_error(&error))?;
        Ok(Self { core })
    }

    pub fn evaluate(&self, request_json: &str) -> Result<JsValue, JsValue> {
        let request: EvaluateRequestJson =
            crate::evaluate_input::decode_evaluate_request(request_json, MAX_JSON_INPUT_BYTES)
                .map_err(|error| {
                    to_js_error(&BindingError::new(
                        "invalid_json_input",
                        format!("evaluate request: {error}"),
                    ))
                })?;
        encode_result(
            &self
                .core
                .evaluate(request)
                .map_err(|error| to_js_error(&error))?,
        )
    }

    pub fn verify_capability(&self, token_json: &str) -> Result<JsValue, JsValue> {
        let token: CapabilityToken = parse_json("verify_capability token", token_json)?;
        encode_result(
            &self
                .core
                .verify_capability(&token)
                .map_err(|error| to_js_error(&error))?,
        )
    }

    pub fn verify_capability_with_context(&self, request_json: &str) -> Result<JsValue, JsValue> {
        let request: VerifyCapabilityRequestJson =
            parse_json("verify_capability request", request_json)?;
        encode_result(
            &self
                .core
                .verify_capability_with_context(request)
                .map_err(|error| to_js_error(&error))?,
        )
    }

    pub fn verify_receipt(&self, receipt_json: &str) -> Result<JsValue, JsValue> {
        encode_result(
            &self
                .core
                .verify_receipt(receipt_json.as_bytes())
                .map_err(|error| to_js_error(&error))?,
        )
    }
}

/// Recompute the content hash and wipe the supplied Uint8Array on return.
#[wasm_bindgen]
pub fn sign_receipt(body_json: &str, signing_seed: &mut [u8]) -> Result<JsValue, JsValue> {
    let receipt = sign_json(body_json, signing_seed, SigningPath::Public)
        .map_err(|error| to_js_error(&error))?;
    encode_signed_receipt(&receipt)
}

/// Relay an upstream-validated body and wipe the supplied Uint8Array on return.
#[wasm_bindgen]
pub fn sign_receipt_relaying_trusted_body(
    body_json: &str,
    signing_seed: &mut [u8],
) -> Result<JsValue, JsValue> {
    let receipt = sign_json(body_json, signing_seed, SigningPath::Relay)
        .map_err(|error| to_js_error(&error))?;
    encode_signed_receipt(&receipt)
}
