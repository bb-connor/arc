//! The one output of every `chio key` command: the facts it established and
//! one line per signature it made, in the order made (card w8k 3.5, "What
//! every command prints").
use chio_core_types::crypto::{AuthorityRole, KeyId};
use sha2::{Digest as _, Sha512};

/// How a command that did not fail ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAdminExit {
    /// Exit 0.
    Done,
    /// Exit 3: the event is durable but its head is not witnessed yet.
    NotYetWitnessed,
}

impl KeyAdminExit {
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Done => 0,
            Self::NotYetWitnessed => 3,
        }
    }
}

/// One signature: the schema it was made under, SHA-512 of the canonical
/// body the key signed, the signing `KeyId` and its role. `role` is `None`
/// for an own-custody statement any role may sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureLine {
    pub schema: String,
    pub body_sha512: String,
    pub key_id: KeyId,
    pub role: Option<AuthorityRole>,
}

impl SignatureLine {
    pub(super) fn new(
        schema: &str,
        canonical_body: &[u8],
        key_id: KeyId,
        role: Option<AuthorityRole>,
    ) -> Self {
        Self {
            schema: schema.to_string(),
            body_sha512: hex::encode(Sha512::digest(canonical_body)),
            key_id,
            role,
        }
    }

    fn role_name(&self) -> &'static str {
        self.role.map_or("any-role", AuthorityRole::as_str)
    }
}

/// Facts in the order established, the signatures made, and the exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAdminReport {
    facts: Vec<(&'static str, String)>,
    signatures: Vec<SignatureLine>,
    exit: KeyAdminExit,
}

impl Default for KeyAdminReport {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyAdminReport {
    #[must_use]
    pub fn new() -> Self {
        Self {
            facts: Vec::new(),
            signatures: Vec::new(),
            exit: KeyAdminExit::Done,
        }
    }

    pub(super) fn fact(&mut self, name: &'static str, value: impl Into<String>) {
        self.facts.push((name, value.into()));
    }

    pub(super) fn signed(&mut self, line: SignatureLine) {
        self.signatures.push(line);
    }

    pub(super) fn exit_with(&mut self, exit: KeyAdminExit) {
        self.exit = exit;
    }

    #[must_use]
    pub fn facts(&self) -> &[(&'static str, String)] {
        &self.facts
    }

    #[must_use]
    pub fn signatures(&self) -> &[SignatureLine] {
        &self.signatures
    }

    #[must_use]
    pub const fn exit(&self) -> KeyAdminExit {
        self.exit
    }

    /// The text form: one `name value` line per fact, then one `signed ...`
    /// line per signature, or `signed nothing`.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut text = String::new();
        for (name, value) in &self.facts {
            text.push_str(name);
            text.push(' ');
            text.push_str(value);
            text.push('\n');
        }
        if self.signatures.is_empty() {
            text.push_str("signed nothing\n");
        }
        for line in &self.signatures {
            text.push_str("signed schema=");
            text.push_str(&line.schema);
            text.push_str(" body_sha512=");
            text.push_str(&line.body_sha512);
            text.push_str(" key_id=");
            text.push_str(&line.key_id.to_hex());
            text.push_str(" role=");
            text.push_str(line.role_name());
            text.push('\n');
        }
        text
    }

    /// The `--json` form: the facts as members and a `signatures` array of
    /// `{schema, body_sha512, key_id, role}`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        for (name, value) in &self.facts {
            object.insert(
                (*name).to_string(),
                serde_json::Value::String(value.clone()),
            );
        }
        let signatures = self
            .signatures
            .iter()
            .map(|line| {
                serde_json::json!({
                    "schema": line.schema,
                    "body_sha512": line.body_sha512,
                    "key_id": line.key_id.to_hex(),
                    "role": line.role_name(),
                })
            })
            .collect();
        object.insert(
            "signatures".to_string(),
            serde_json::Value::Array(signatures),
        );
        serde_json::Value::Object(object)
    }
}
