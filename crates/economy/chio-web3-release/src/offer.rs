//! Shared offer envelope checks. Only an independently pinned Subject key can
//! authenticate the canonical bytes used to compute the on-chain commitment.

use std::fmt;
use std::marker::PhantomData;

use chio_core_types::crypto::{
    ensure_schema_role, sign_wrapped_for_identity, verify_wrapper, AuthorityRole, KeyId, PublicKey,
    RoleKeyResolver, RoleSigner, Signature, Signer, SigningWrapper,
};
use chio_core_types::CanonicalBytes;
use serde::de::{value::MapAccessDeserializer, Deserialize, Deserializer, MapAccess, Visitor};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ReleaseError;

pub(crate) fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a release offer object with named fields")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

pub(crate) fn check_schema(actual: &str, expected: &str) -> Result<(), ReleaseError> {
    if actual != expected {
        return Err(ReleaseError::WrongSchema);
    }
    ensure_schema_role(expected, AuthorityRole::Subject).map_err(|_| ReleaseError::WrongRole)
}

pub(crate) fn operator_key(operator: &RoleSigner, schema: &str) -> Result<PublicKey, ReleaseError> {
    if operator.role() != AuthorityRole::Subject {
        return Err(ReleaseError::WrongRole);
    }
    ensure_schema_role(schema, AuthorityRole::Subject).map_err(|_| ReleaseError::WrongRole)?;
    Ok(operator.public_key()?)
}

pub(crate) fn sign_body<T: Serialize>(
    operator: &RoleSigner,
    key: &PublicKey,
    schema: &str,
    body: &T,
) -> Result<Signature, ReleaseError> {
    let (outcome, _) = sign_wrapped_for_identity(operator, key, schema, body)?;
    Ok(outcome.signature)
}

pub(crate) fn verify_body<T: Serialize>(
    resolver: &dyn RoleKeyResolver,
    expected_operator: &KeyId,
    signer: &KeyId,
    operator_id: &KeyId,
    schema: &str,
    body: &T,
    signature: &Signature,
) -> Result<[u8; 32], ReleaseError> {
    if signer != expected_operator || signer != operator_id {
        return Err(ReleaseError::OperatorKeyMismatch);
    }
    let key = resolver
        .resolve(AuthorityRole::Subject, expected_operator)
        .ok_or(ReleaseError::UnknownOperatorKey)?;
    if key.id() != *expected_operator {
        return Err(ReleaseError::OperatorKeyMismatch);
    }

    let canonical = CanonicalBytes::from_serializable(body)?;
    let wrapper = SigningWrapper::new(schema, &canonical)?;
    verify_wrapper(&key, &wrapper, signature).map_err(|_| ReleaseError::SignatureRejected)?;
    Ok(Sha256::digest(wrapper.as_bytes()).into())
}
