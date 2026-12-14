#[path = "client/auth.rs"]
mod auth;
#[path = "client/budget.rs"]
mod budget;
#[path = "client/cluster.rs"]
mod cluster;
#[path = "client/factory.rs"]
mod factory;
#[path = "client/operations.rs"]
mod operations;
#[path = "client/stop.rs"]
mod stop;
#[path = "client/tls.rs"]
mod tls;
#[path = "client/transport.rs"]
mod transport;
#[path = "client/validation.rs"]
mod validation;

pub use factory::{build_client, build_public_client};
pub use tls::{configure_control_tls, control_agent};

pub(crate) use factory::build_cluster_peer_client;
#[cfg(test)]
pub(crate) use validation::encode_path_segment;
pub(crate) use validation::{
    certification_marketplace_search_path, certification_marketplace_transparency_path,
    path_with_encoded_param, should_retry_status,
};

pub(crate) enum Answer {
    Success(ureq::http::Response<ureq::Body>),
    Status(u16, ureq::http::Response<ureq::Body>),
    Transport(ureq::Error),
}

pub(crate) fn answer(
    result: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Answer {
    match result {
        Ok(response) if response.status().as_u16() >= 400 => {
            Answer::Status(response.status().as_u16(), response)
        }
        Ok(response) => Answer::Success(response),
        Err(error) => Answer::Transport(error),
    }
}

// ureq does not expose the wrapped TLS error through Error::source.
// The External profile's extra-root advice does not apply to control.
pub fn control_transport_error(error: &ureq::Error) -> String {
    let hint = match error {
        ureq::Error::Rustls(inner) => chio_tls::unknown_root_hint(inner),
        ureq::Error::Io(inner) => chio_tls::unknown_root_hint(inner),
        _ => None,
    };
    if hint.is_some() {
        format!("{error}. Check --control-tls-root or CHIO_CONTROL_TLS_ROOT for this deployment")
    } else {
        error.to_string()
    }
}
