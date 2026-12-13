use super::{DelegationError as Error, Result};
use chio_core::{
    canonical_json_bytes,
    crypto::{sha256_hex, KeyId},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// RFC 8785 interoperable integer ceiling for this wire profile.
pub const MAX_UNITS: u64 = 9_007_199_254_740_991;
pub const MAX_ENVELOPE_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    pub server: String,
    pub tool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Clause {
    Equals { pointer: String, value: Value },
    IntegerRange { pointer: String, min: i64, max: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub clauses: Vec<Clause>,
}

impl Acceptance {
    pub fn validate(&self) -> Result<()> {
        if self.clauses.is_empty() || self.clauses.len() > 16 {
            return invalid("acceptance clause count");
        }
        for clause in &self.clauses {
            let pointer = match clause {
                Clause::Equals { pointer, .. } => pointer,
                Clause::IntegerRange { pointer, min, max } => {
                    if min > max || min.unsigned_abs() > MAX_UNITS || max.unsigned_abs() > MAX_UNITS
                    {
                        return invalid("integer predicate range");
                    }
                    pointer
                }
            };
            if pointer.len() > 1024 || (!pointer.is_empty() && !pointer.starts_with('/')) {
                return invalid("JSON pointer");
            }
            let mut chars = pointer.chars();
            while let Some(c) = chars.next() {
                if c == '~' && !matches!(chars.next(), Some('0' | '1')) {
                    return invalid("JSON pointer escape");
                }
            }
        }
        canonical(self)?;
        Ok(())
    }

    /// Evaluates only these predicates; it cannot certify arbitrary usefulness.
    pub fn check(&self, value: &Value) -> Result<()> {
        self.validate()?;
        for clause in &self.clauses {
            let passes = match clause {
                Clause::Equals {
                    pointer,
                    value: expected,
                } => value.pointer(pointer) == Some(expected),
                Clause::IntegerRange { pointer, min, max } => value
                    .pointer(pointer)
                    .and_then(Value::as_i64)
                    .is_some_and(|n| n >= *min && n <= *max),
            };
            if !passes {
                return Err(Error::Rejected);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkContract {
    pub effects: BTreeSet<Effect>,
    /// Owner-approved observer identifiers. Key-valued entries use canonical
    /// KeyId text. Other identifiers never supply verification keys.
    pub readers: BTreeSet<String>,
    pub max_units: u64,
    pub currency: String,
    pub expires_at: u64,
    pub depth: u16,
    pub acceptance: Acceptance,
}

impl WorkContract {
    pub fn validate(&self) -> Result<()> {
        if self.effects.is_empty()
            || self.effects.len() > 64
            || self.readers.is_empty()
            || self.readers.len() > 256
            || self.max_units > MAX_UNITS
            || self.expires_at == 0
            || self.expires_at > MAX_UNITS
            || self.depth > 32
        {
            return invalid("envelope bounds");
        }
        identifier(&self.currency)?;
        for effect in &self.effects {
            identifier(&effect.server)?;
            identifier(&effect.tool)?;
        }
        for reader in &self.readers {
            identifier(reader)?;
            // Reserve hex key IDs and their prefixed spellings. Other observer
            // identifiers retain their ordinary case-sensitive string identity.
            let candidate = reader
                .strip_prefix("0x")
                .or_else(|| reader.strip_prefix("0X"))
                .unwrap_or(reader);
            if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                KeyId::from_hex(reader).map_err(|_| Error::Invalid("reader key id".into()))?;
            }
        }
        self.acceptance.validate()?;
        canonical(self)?;
        Ok(())
    }

    /// Check contract attenuation only. No allocation or execution is authorized.
    pub fn permits_child(&self, child: &Self) -> Result<()> {
        self.validate()?;
        child.validate()?;
        if !child.effects.is_subset(&self.effects)
            || !child.readers.is_subset(&self.readers)
            || child.currency != self.currency
            || child.max_units > self.max_units
            || child.expires_at > self.expires_at
            || child.depth >= self.depth
        {
            return Err(Error::Bounds);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkSlot {
    pub id: String,
    pub holder: KeyId,
    pub contract: WorkContract,
}
impl WorkSlot {
    pub fn validate(&self) -> Result<()> {
        identifier(&self.id)?;
        self.contract.validate()?;
        if !self.contract.readers.contains(&self.holder.to_hex()) {
            return Err(Error::Authority);
        }
        Ok(())
    }
}

/// Domain-separated digest of an exact native capability or request payload.
pub fn binding_digest(value: &impl Serialize) -> Result<String> {
    Ok(sha256_hex(&canonical(&("chio.work-binding.v1", value))?))
}
pub(crate) fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = canonical_json_bytes(value).map_err(|e| Error::Invalid(e.to_string()))?;
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return invalid("envelope byte limit");
    }
    Ok(bytes)
}
pub(crate) fn identifier(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 256
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
    {
        return invalid("identifier");
    }
    Ok(())
}
pub(crate) fn hash(s: &str) -> Result<()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return invalid("SHA-256 digest");
    }
    Ok(())
}
pub(crate) fn live(expires_at: u64, now: u64) -> Result<()> {
    if now == 0 || now > MAX_UNITS {
        return invalid("trusted clock");
    }
    if now >= expires_at {
        return Err(Error::Expired);
    }
    Ok(())
}
pub(crate) fn invalid<T>(message: &str) -> Result<T> {
    Err(Error::Invalid(message.into()))
}
