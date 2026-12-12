use super::super::*;
use super::should_retry_status;
use crate::trust_control::service_runtime::client::{answer, control_transport_error, Answer};
use crate::ControlPlaneError;

impl TrustControlClient {
    pub(super) fn peer_internal_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        term: Option<u64>,
    ) -> Result<T, CliError> {
        self.request_internal_peer_json(path, term)
    }

    pub(super) fn peer_internal_json_with_query<Q: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        query: &Q,
        term: Option<u64>,
    ) -> Result<T, CliError> {
        let encoded_query = serde_urlencoded::to_string(query).map_err(|error| {
            CliError::cli_other_error(format!("failed to encode trust control query: {error}"))
        })?;
        let url = if encoded_query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{encoded_query}")
        };
        self.request_internal_peer_json(&url, term)
    }

    pub(super) fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T, CliError> {
        self.request_json(
            |client, url, token| {
                client
                    .get(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .call()
            },
            path,
        )
    }

    pub(super) fn public_get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<T, CliError> {
        self.request_json_without_service_auth(|client, url| client.get(url).call(), path)
    }

    pub(super) fn public_get_text(&self, path: &str) -> Result<String, CliError> {
        self.request_text_without_service_auth(|client, url| client.get(url).call(), path)
    }

    pub(super) fn get_json_with_query<Q: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        query: &Q,
    ) -> Result<T, CliError> {
        let encoded_query = serde_urlencoded::to_string(query).map_err(|error| {
            CliError::cli_other_error(format!("failed to encode trust control query: {error}"))
        })?;
        let url = if encoded_query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{encoded_query}")
        };
        self.request_json(
            |client, base_url, token| {
                client
                    .get(&format!("{base_url}{url}"))
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .call()
            },
            "",
        )
    }

    // Keep compact JSON and the exact media type. ureq 3 send_json uses
    // pretty JSON and adds a charset parameter.
    pub(crate) fn post_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        self.request_json(
            |client, url, token| {
                client
                    .post(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
        )
    }

    pub(crate) fn post_json_capped<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
        response_limit: u64,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        self.request_json_capped(
            |client, url, token| {
                client
                    .post(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
            response_limit,
        )
    }

    /// Forward an authority mutation to the leader with the caller's bearer
    /// and the authority term this follower observed.
    pub(crate) fn post_json_forwarding_authority_term<
        B: Serialize,
        T: for<'de> Deserialize<'de>,
    >(
        &self,
        path: &str,
        body: &B,
        term: u64,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        let term = term.to_string();
        self.request_json(
            |client, url, token| {
                client
                    .post(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .header(
                        super::super::super::report_validation::FORWARDED_AUTHORITY_TERM_HEADER,
                        &term,
                    )
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
        )
    }

    pub(super) fn public_post_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        self.request_json_without_service_auth(
            |client, url| {
                client
                    .post(url)
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
        )
    }

    pub(super) fn public_post_form<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &[(&str, &str)],
    ) -> Result<T, CliError> {
        self.request_json_without_service_auth(
            |client, url| {
                client
                    .post(url)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .send(
                        url::form_urlencoded::Serializer::new(String::new())
                            .extend_pairs(body)
                            .finish()
                            .into_bytes(),
                    )
            },
            path,
        )
    }

    pub(super) fn bearer_post_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        bearer_token: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        self.request_json_with_bearer(
            |client, url| {
                client
                    .post(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {bearer_token}"))
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
        )
    }

    pub(super) fn put_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let json = serde_json::to_value(body).map_err(|error| {
            CliError::cli_other_error(format!(
                "failed to serialize trust control request: {error}"
            ))
        })?;
        self.request_json(
            |client, url, token| {
                client
                    .put(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .send(json.to_string().into_bytes())
            },
            path,
        )
    }

    pub(crate) fn delete_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<T, CliError> {
        self.request_json(
            |client, url, token| {
                client
                    .delete(url)
                    .header(AUTHORIZATION.as_str(), format!("Bearer {token}"))
                    .call()
            },
            path,
        )
    }

    fn request_internal_peer_json<T>(
        &self,
        request_path: &str,
        term: Option<u64>,
    ) -> Result<T, CliError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let endpoint_order = self.endpoint_order();
        let mut last_error = None;
        for index in endpoint_order {
            let url = format!(
                "{}{}",
                self.endpoints
                    .get(index)
                    .ok_or_else(|| CliError::cli_other_error(
                        "endpoint order contains an unknown endpoint".to_owned()
                    ))?,
                request_path
            );
            let (request, envelope) =
                self.build_internal_peer_request(&self.http, &url, request_path, b"", term)?;
            match answer(request.send(&envelope[..])) {
                Answer::Success(response) => {
                    self.mark_preferred(index);
                    return read_capped_json(
                        response.into_body().into_reader(),
                        MAX_PEER_RESPONSE_BYTES,
                    );
                }
                Answer::Status(_, response) => {
                    last_error = Some(response.into_body().read_to_string().unwrap_or_default());
                }
                Answer::Transport(error) => {
                    last_error = Some(format!(
                        "trust control service transport failed: {}",
                        control_transport_error(&error)
                    ));
                }
            }
        }
        Err(CliError::cli_other_error(last_error.unwrap_or_else(|| {
            "trust control service request failed".to_string()
        })))
    }

    pub(crate) fn request_json<T, F>(&self, request: F, path: &str) -> Result<T, CliError>
    where
        T: for<'de> Deserialize<'de>,
        F: Fn(&Agent, &str, &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        self.request_json_capped(request, path, MAX_PEER_RESPONSE_BYTES)
    }

    fn request_json_capped<T, F>(
        &self,
        request: F,
        path: &str,
        response_limit: u64,
    ) -> Result<T, CliError>
    where
        T: for<'de> Deserialize<'de>,
        F: Fn(&Agent, &str, &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        let endpoint_order = self.endpoint_order();
        let mut answered = None;
        let mut unreachable = None;
        for index in endpoint_order {
            let url = format!(
                "{}{}",
                self.endpoints
                    .get(index)
                    .ok_or_else(|| CliError::cli_other_error(
                        "endpoint order contains an unknown endpoint".to_owned()
                    ))?,
                path
            );
            match answer(request(&self.http, &url, &self.token)) {
                Answer::Success(response) => {
                    self.mark_preferred(index);
                    return read_capped_json(response.into_body().into_reader(), response_limit);
                }
                Answer::Status(status, response) => {
                    let refusal = ControlPlaneError::from_status(
                        status,
                        response.into_body().read_to_string().unwrap_or_default(),
                    );
                    if !should_retry_status(status) {
                        return Err(refusal.into());
                    }
                    answered = Some(refusal);
                }
                Answer::Transport(error) => {
                    unreachable = Some(ControlPlaneError::Unreachable(control_transport_error(
                        &error,
                    )));
                }
            }
        }
        // An endpoint that answered outranks one that never did: the service
        // was reached and refused.
        Err(answered
            .or(unreachable)
            .map(CliError::from)
            .unwrap_or_else(|| {
                CliError::cli_other_error(
                    "trust control service request failed with no endpoints".to_string(),
                )
            }))
    }

    fn request_json_without_service_auth<T, F>(&self, request: F, path: &str) -> Result<T, CliError>
    where
        T: for<'de> Deserialize<'de>,
        F: Fn(&Agent, &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        let endpoint_order = self.endpoint_order();
        let mut last_error = None;
        for index in endpoint_order {
            let url = format!(
                "{}{}",
                self.endpoints
                    .get(index)
                    .ok_or_else(|| CliError::cli_other_error(
                        "endpoint order contains an unknown endpoint".to_owned()
                    ))?,
                path
            );
            match answer(request(&self.http, &url)) {
                Answer::Success(response) => {
                    self.mark_preferred(index);
                    return read_capped_json(
                        response.into_body().into_reader(),
                        MAX_PEER_RESPONSE_BYTES,
                    );
                }
                Answer::Status(status, response) if should_retry_status(status) => {
                    last_error = Some(CliError::cli_other_error(format!(
                        "trust control service request failed with {status}: {}",
                        response.into_body().read_to_string().unwrap_or_default()
                    )));
                }
                Answer::Status(status, response) => {
                    return Err(CliError::cli_other_error(format!(
                        "trust control service request failed with {status}: {}",
                        response.into_body().read_to_string().unwrap_or_default()
                    )));
                }
                Answer::Transport(error) => {
                    last_error = Some(CliError::cli_other_error(format!(
                        "trust control service transport failed: {}",
                        control_transport_error(&error)
                    )));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            CliError::cli_other_error(
                "trust control service request failed with no endpoints".to_string(),
            )
        }))
    }

    pub(crate) fn request_text_without_service_auth<F>(
        &self,
        request: F,
        path: &str,
    ) -> Result<String, CliError>
    where
        F: Fn(&Agent, &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        let endpoint_order = self.endpoint_order();
        let mut last_error = None;
        for index in endpoint_order {
            let url = format!(
                "{}{}",
                self.endpoints
                    .get(index)
                    .ok_or_else(|| CliError::cli_other_error(
                        "endpoint order contains an unknown endpoint".to_owned()
                    ))?,
                path
            );
            match answer(request(&self.http, &url)) {
                Answer::Success(response) => {
                    self.mark_preferred(index);
                    return response.into_body().read_to_string().map_err(|error| {
                        CliError::cli_other_error(format!(
                            "failed to decode trust control text response body: {error}"
                        ))
                    });
                }
                Answer::Status(status, response) if should_retry_status(status) => {
                    last_error = Some(CliError::cli_other_error(format!(
                        "trust control service request failed with {status}: {}",
                        response.into_body().read_to_string().unwrap_or_default()
                    )));
                }
                Answer::Status(status, response) => {
                    return Err(CliError::cli_other_error(format!(
                        "trust control service request failed with {status}: {}",
                        response.into_body().read_to_string().unwrap_or_default()
                    )));
                }
                Answer::Transport(error) => {
                    last_error = Some(CliError::cli_other_error(format!(
                        "trust control service transport failed: {}",
                        control_transport_error(&error)
                    )));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            CliError::cli_other_error(
                "trust control service request failed with no endpoints".to_string(),
            )
        }))
    }

    fn request_json_with_bearer<T, F>(&self, request: F, path: &str) -> Result<T, CliError>
    where
        T: for<'de> Deserialize<'de>,
        F: Fn(&Agent, &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        self.request_json_without_service_auth(request, path)
    }

    pub(crate) fn endpoint_order(&self) -> Vec<usize> {
        let preferred = match self.preferred_index.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        };
        let total = self.endpoints.len();
        (0..total)
            .map(|offset| (preferred + offset) % total)
            .collect()
    }

    pub(crate) fn mark_preferred(&self, index: usize) {
        match self.preferred_index.lock() {
            Ok(mut guard) => *guard = index,
            Err(poisoned) => *poisoned.into_inner() = index,
        }
    }
}

/// Read at most `cap` bytes from a peer response body and decode as JSON.
/// Reading `cap + 1` and rejecting on overflow bounds the buffer even for a
/// peer that streams forever.
fn read_capped_json<T>(reader: impl std::io::Read, cap: u64) -> Result<T, CliError>
where
    T: for<'de> Deserialize<'de>,
{
    let cap = usize::try_from(cap).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "JSON input bound exceeds platform range",
        )
    })?;
    crate::json_input::read(reader, cap)
}

#[cfg(test)]
mod transport_cap_tests {
    use super::{read_capped_json, MAX_PEER_RESPONSE_BYTES};

    #[test]
    fn read_capped_json_rejects_oversized_body() {
        // A small cap keeps the test cheap; a body one byte over is a typed
        // error, never buffered whole.
        let cap = 16u64;
        let oversized = vec![b' '; (cap + 1) as usize];
        let result: Result<serde_json::Value, _> =
            read_capped_json(std::io::Cursor::new(oversized), cap);
        let Err(error) = result else {
            panic!("oversized body must fail closed");
        };
        assert_eq!(
            error.report().code,
            "urn:chio:error:attest:signed-json-too-large"
        );
    }

    #[test]
    fn read_capped_json_decodes_within_cap() {
        let body = br#"{"ok":true}"#.to_vec();
        let Ok(value) = read_capped_json::<serde_json::Value>(
            std::io::Cursor::new(body),
            MAX_PEER_RESPONSE_BYTES,
        ) else {
            panic!("within-cap body must decode");
        };
        assert_eq!(value["ok"], serde_json::Value::Bool(true));
    }
}
