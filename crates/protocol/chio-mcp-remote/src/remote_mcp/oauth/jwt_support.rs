use super::*;

impl JwtVerificationKeySource {
    pub(super) fn verify(
        &self,
        alg: JwsAlgorithm,
        header: &JwtHeader,
        signed_input: &[u8],
        signature: &[u8],
        protected_resource_metadata: Option<&ProtectedResourceMetadata>,
    ) -> Result<bool, Response> {
        match self {
            Self::Static(public_key) => {
                if alg != JwsAlgorithm::MlDsa87 {
                    return Err(unauthorized_bearer_response(
                        "JWT bearer token uses unsupported alg for configured static key",
                        protected_resource_metadata,
                    ));
                }
                Ok(JwsVerifyingKey::ml_dsa_87(public_key.clone()).verify(
                    alg,
                    signed_input,
                    signature,
                ))
            }
            Self::Jwks(keys) => {
                let public_key =
                    keys.resolve(header.kid.as_deref(), alg, protected_resource_metadata)?;
                Ok(public_key.verify(alg, signed_input, signature))
            }
        }
    }
}

impl JwtJwksKeySet {
    fn resolve<'a>(
        &'a self,
        kid: Option<&str>,
        alg: JwsAlgorithm,
        protected_resource_metadata: Option<&ProtectedResourceMetadata>,
    ) -> Result<&'a JwtResolvedJwkPublicKey, Response> {
        if let Some(kid) = kid {
            let key = self.keys_by_kid.get(kid).ok_or_else(|| {
                unauthorized_bearer_response(
                    "JWT bearer kid is not trusted",
                    protected_resource_metadata,
                )
            })?;
            if key.supports_alg(alg) {
                return Ok(key);
            }
            return Err(unauthorized_bearer_response(
                "trusted JWT key does not support the requested alg",
                protected_resource_metadata,
            ));
        }
        let mut compatible = self
            .keys_by_kid
            .values()
            .chain(self.anonymous_keys.iter())
            .filter(|key| key.supports_alg(alg));
        let Some(first) = compatible.next() else {
            return Err(unauthorized_bearer_response(
                "identity provider exposes no trusted key for the requested alg",
                protected_resource_metadata,
            ));
        };
        if compatible.next().is_none() {
            return Ok(first);
        }
        Err(unauthorized_bearer_response(
            "JWT bearer token missing kid for multi-key identity provider",
            protected_resource_metadata,
        ))
    }
}

impl JwtResolvedJwkPublicKey {
    fn supports_alg(&self, alg: JwsAlgorithm) -> bool {
        if self.alg_hint.is_some_and(|hint| hint != alg) {
            return false;
        }
        self.key.admits(alg)
    }

    pub(super) fn verify(&self, alg: JwsAlgorithm, signed_input: &[u8], signature: &[u8]) -> bool {
        self.supports_alg(alg) && self.key.verify(alg, signed_input, signature)
    }
}

impl JwtClaims {
    pub(super) fn scopes(&self) -> Vec<String> {
        let mut scopes = self
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .filter(|scope| !scope.is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        scopes.extend(self.scp.iter().cloned());
        scopes.sort();
        scopes.dedup();
        scopes
    }

    pub(super) fn includes_audience(&self, expected: &str) -> bool {
        match &self.aud {
            Some(JwtAudience::Single(audience)) => audience == expected,
            Some(JwtAudience::Multiple(audiences)) => audiences.iter().any(|aud| aud == expected),
            None => false,
        }
    }

    pub(super) fn includes_audience_or_resource(&self, expected: &str) -> bool {
        self.includes_audience(expected) || self.resource.as_deref() == Some(expected)
    }

    pub(super) fn primary_audience(&self) -> Option<String> {
        match &self.aud {
            Some(JwtAudience::Single(audience)) => Some(audience.clone()),
            Some(JwtAudience::Multiple(audiences)) => audiences.first().cloned(),
            None => None,
        }
    }
}

pub(super) fn decode_jwt_parts(
    token: &str,
    protected_resource_metadata: Option<&ProtectedResourceMetadata>,
) -> Result<(JwtHeader, JwtClaims, String, Vec<u8>), Response> {
    if token.len() > MAX_AUTH_JSON_BYTES {
        return Err(unauthorized_bearer_response(
            "JWT bearer token exceeds input limit",
            protected_resource_metadata,
        ));
    }
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(unauthorized_bearer_response(
            "invalid JWT bearer token",
            protected_resource_metadata,
        ));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(unauthorized_bearer_response(
            "invalid JWT bearer token",
            protected_resource_metadata,
        ));
    };
    let Some(signature_b64) = parts.next() else {
        return Err(unauthorized_bearer_response(
            "invalid JWT bearer token",
            protected_resource_metadata,
        ));
    };
    if parts.next().is_some() {
        return Err(unauthorized_bearer_response(
            "invalid JWT bearer token",
            protected_resource_metadata,
        ));
    }

    let header: JwtHeader = decode_json(
        &URL_SAFE_NO_PAD.decode(header_b64).map_err(|error| {
            input::with_source(
                unauthorized_bearer_response("invalid JWT header", protected_resource_metadata),
                error,
            )
        })?,
        MAX_AUTH_JSON_BYTES,
    )
    .map_err(|error| {
        input::with_source(
            unauthorized_bearer_response(error.code(), protected_resource_metadata),
            error,
        )
    })?;
    let claims: JwtClaims = decode_json(
        &URL_SAFE_NO_PAD.decode(payload_b64).map_err(|error| {
            input::with_source(
                unauthorized_bearer_response("invalid JWT payload", protected_resource_metadata),
                error,
            )
        })?,
        MAX_AUTH_JSON_BYTES,
    )
    .map_err(|error| {
        input::with_source(
            unauthorized_bearer_response(error.code(), protected_resource_metadata),
            error,
        )
    })?;
    let signature_bytes = URL_SAFE_NO_PAD.decode(signature_b64).map_err(|error| {
        input::with_source(
            unauthorized_bearer_response("invalid JWT signature", protected_resource_metadata),
            error,
        )
    })?;
    Ok((
        header,
        claims,
        format!("{header_b64}.{payload_b64}"),
        signature_bytes,
    ))
}
