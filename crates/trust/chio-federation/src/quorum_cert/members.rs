use super::{wire, Digest32, QuorumAuthorizationError};
use chio_core_types::crypto::{KeyId, Signature};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct MemberId(String);

impl MemberId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for MemberId {
    type Error = QuorumAuthorizationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !(1..=64).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(QuorumAuthorizationError::InvalidField {
                field: "memberId",
                detail: "expected 1 to 64 printable ASCII bytes without spaces",
            });
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for MemberId {
    type Error = QuorumAuthorizationError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

wire_record! { QuorumMemberV1 { member_id: MemberId, key: KeyId } }
wire_record! { QuorumMemberSignatureV1 { member_id: MemberId, signature: Signature } }
wire_record! { QuorumRosterAcceptanceBodyV1 { roster_digest: Digest32, member_id: MemberId } }

macro_rules! ordered {
    ($name:ident, $item:ident, $from:literal $(, $check:ident)?) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = $from)]
        pub struct $name(Vec<$item>);

        impl $name {
            pub fn as_slice(&self) -> &[$item] { &self.0 }
            pub fn len(&self) -> usize { self.0.len() }
            pub fn is_empty(&self) -> bool { self.0.is_empty() }
            pub fn iter(&self) -> std::slice::Iter<'_, $item> { self.0.iter() }
        }

        impl<'a> IntoIterator for &'a $name {
            type Item = &'a $item;
            type IntoIter = std::slice::Iter<'a, $item>;
            fn into_iter(self) -> Self::IntoIter { self.iter() }
        }

        impl TryFrom<Vec<$item>> for $name {
            type Error = QuorumAuthorizationError;
            fn try_from(items: Vec<$item>) -> Result<Self, Self::Error> {
                if !(2..=255).contains(&items.len())
                    || !items.is_sorted_by(|a,b| a.member_id < b.member_id) {
                    return Err(QuorumAuthorizationError::ContractMismatch("member count or order"));
                }
                $(Self::$check(&items)?;)?
                Ok(Self(items))
            }
        }
    };
}

ordered!(
    QuorumMembers,
    QuorumMemberV1,
    "Vec<QuorumMemberV1>",
    check_keys
);
ordered!(
    QuorumSignatures,
    QuorumMemberSignatureV1,
    "Vec<QuorumMemberSignatureV1>"
);

impl QuorumMembers {
    fn check_keys(items: &[QuorumMemberV1]) -> Result<(), QuorumAuthorizationError> {
        let mut seen = BTreeSet::new();
        if !items.iter().all(|m| seen.insert(m.key)) {
            return Err(QuorumAuthorizationError::ContractMismatch(
                "member key reused",
            ));
        }
        Ok(())
    }

    pub fn get(&self, seat: &MemberId) -> Option<&QuorumMemberV1> {
        let index = self.0.binary_search_by(|m| m.member_id.cmp(seat)).ok()?;
        self.0.get(index)
    }
}

impl QuorumSignatures {
    pub fn signer_set_digest(&self) -> Result<Digest32, QuorumAuthorizationError> {
        let ids: Vec<_> = self.iter().map(|sig| &sig.member_id).collect();
        wire::prefixed(b"chio.quorum.signer-set.v1\0", &ids)
    }
}

#[test]
fn member_id_refuses_padding_and_non_printable() {
    for bad in ["", " a", "a ", "a b", "a\t", "á", "\u{7f}", &"a".repeat(65)] {
        assert!(MemberId::try_from(bad).is_err());
    }
    assert!(MemberId::try_from("!".repeat(64)).is_ok());
}

#[test]
fn members_deserialize_only_strictly_ascending_and_unique() {
    let member = |id: &str, key: &str| serde_json::json!({"memberId": id,"key":key.repeat(64)});
    let m = member("a", "1");
    let n = member("b", "2");
    let decode = |seats| serde_json::from_value::<QuorumMembers>(seats);
    assert!(decode(serde_json::json!([m, n])).is_ok());
    assert!(decode(serde_json::json!([n, m])).is_err());
    assert!(decode(serde_json::json!([m, member("a", "2")])).is_err());
    assert!(decode(serde_json::json!([m, member("b", "1")])).is_err());
    assert!(decode(serde_json::json!([["a", "1".repeat(64)], n])).is_err());
}
