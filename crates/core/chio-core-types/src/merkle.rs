//! RFC 6962-compatible Merkle tree (Certificate Transparency style).
//!
//! This tree is required for receipt log integrity proofs:
//! - `LeafHash(leaf_bytes) = SHA256(0x00 || leaf_bytes)`
//! - `NodeHash(left, right) = SHA256(0x01 || left || right)`
//!
//! This implementation does **not** "duplicate last" when a level has an odd
//! number of nodes; it carries the last node upward unchanged (left-balanced /
//! append-only semantics).

use alloc::vec::Vec;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::error::{Error, Result};
use crate::hashing::Hash;
use crate::merkle_steps::inclusion_step;

/// Compute leaf hash per RFC 6962: `SHA256(0x00 || leaf_bytes)`.
#[must_use]
pub fn leaf_hash(leaf_bytes: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf_bytes);
    let result = hasher.finalize();

    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    Hash::from_bytes(bytes)
}

/// Compute node hash per RFC 6962: `SHA256(0x01 || left || right)`.
#[must_use]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    #[cfg(kani)]
    {
        // The traversal proof treats hashing as an order-sensitive algebra
        // under ASSUME-SHA256.
        let mut output = [0u8; 32];
        output[0] = left.as_bytes()[0]
            .wrapping_mul(3)
            .wrapping_add(right.as_bytes()[0].wrapping_mul(5))
            .wrapping_add(1);
        output[1] = left.as_bytes()[1]
            .wrapping_mul(7)
            .wrapping_add(right.as_bytes()[1].wrapping_mul(11))
            .wrapping_add(1);
        Hash::from_bytes(output)
    }

    #[cfg(not(kani))]
    {
        let mut hasher = Sha256::new();
        hasher.update([0x01]);
        hasher.update(left.as_bytes());
        hasher.update(right.as_bytes());
        let result = hasher.finalize();

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&result);
        Hash::from_bytes(bytes)
    }
}

/// RFC 6962-compatible Merkle tree.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Build a Merkle tree from leaf data.
    ///
    /// Returns `Err(Error::EmptyTree)` if the slice is empty.
    pub fn from_leaves<T: AsRef<[u8]>>(leaves: &[T]) -> Result<Self> {
        if leaves.is_empty() {
            return Err(Error::EmptyTree);
        }

        let mut levels: Vec<Vec<Hash>> = Vec::new();
        let mut current: Vec<Hash> = leaves.iter().map(|leaf| leaf_hash(leaf.as_ref())).collect();
        levels.push(current.clone());

        while current.len() > 1 {
            let mut next: Vec<Hash> = Vec::with_capacity(current.len().div_ceil(2));
            for chunk in current.chunks(2) {
                match chunk {
                    [left, right] => next.push(node_hash(left, right)),
                    [last] => next.push(*last),
                    _ => {}
                }
            }
            levels.push(next.clone());
            current = next;
        }

        Ok(Self { levels })
    }

    /// Build a Merkle tree from pre-hashed leaves.
    pub fn from_hashes(leaf_hashes: Vec<Hash>) -> Result<Self> {
        if leaf_hashes.is_empty() {
            return Err(Error::EmptyTree);
        }

        let mut levels: Vec<Vec<Hash>> = Vec::new();
        let mut current = leaf_hashes;
        levels.push(current.clone());

        while current.len() > 1 {
            let mut next: Vec<Hash> = Vec::with_capacity(current.len().div_ceil(2));
            for chunk in current.chunks(2) {
                match chunk {
                    [left, right] => next.push(node_hash(left, right)),
                    [last] => next.push(*last),
                    _ => {}
                }
            }
            levels.push(next.clone());
            current = next;
        }

        Ok(Self { levels })
    }

    /// Get the number of leaves.
    #[must_use]
    pub fn leaf_count(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Get the root hash.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.levels
            .last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or_else(Hash::zero)
    }

    /// Generate an RFC 6962 consistency proof (RFC 9162 section 2.1.4.1)
    /// showing that the tree over the first `old_size` leaves is a prefix of
    /// this tree.
    ///
    /// The proof for `old_size == leaf_count()` is empty. Returns
    /// `Err(Error::InvalidProofIndex)` when `old_size` is zero or exceeds the
    /// current leaf count.
    pub fn consistency_proof(&self, old_size: usize) -> Result<Vec<Hash>> {
        self.consistency_proof_between(old_size, self.leaf_count())
    }

    /// Generate a self-describing consistency proof to the complete tree.
    pub fn consistency_proof_record(&self, old_size: usize) -> Result<MerkleConsistencyProof> {
        let audit_path = self.consistency_proof(old_size)?;
        let leaves = self.leaf_count();
        let size_error = || Error::InvalidProofIndex {
            index: old_size,
            leaves,
        };
        Ok(MerkleConsistencyProof {
            old_size: u64::try_from(old_size).map_err(|_| size_error())?,
            new_size: u64::try_from(leaves).map_err(|_| size_error())?,
            audit_path,
        })
    }

    /// Generate an RFC 6962 consistency proof between two prefixes of this
    /// tree without rebuilding the shorter tree.
    pub fn consistency_proof_between(&self, old_size: usize, new_size: usize) -> Result<Vec<Hash>> {
        let leaves = self.leaf_count();
        if old_size == 0 || old_size > new_size || new_size > leaves {
            return Err(Error::InvalidProofIndex {
                index: old_size,
                leaves,
            });
        }
        let mut proof = Vec::new();
        self.consistency_subproof(old_size, 0, new_size, true, &mut proof)?;
        Ok(proof)
    }

    fn consistency_subproof(
        &self,
        m: usize,
        lo: usize,
        hi: usize,
        complete: bool,
        out: &mut Vec<Hash>,
    ) -> Result<()> {
        let n = hi - lo;
        if m == n {
            if !complete {
                out.push(self.range_hash(lo, hi)?);
            }
            return Ok(());
        }
        let k = largest_power_of_two_less_than(n);
        if m <= k {
            self.consistency_subproof(m, lo, lo + k, complete, out)?;
            out.push(self.range_hash(lo + k, hi)?);
        } else {
            self.consistency_subproof(m - k, lo + k, hi, false, out)?;
            out.push(self.range_hash(lo, lo + k)?);
        }
        Ok(())
    }

    /// Return the root of the first `tree_size` leaves without rebuilding that
    /// prefix.
    pub fn prefix_root(&self, tree_size: usize) -> Result<Hash> {
        let leaves = self.leaf_count();
        if tree_size == 0 || tree_size > leaves {
            return Err(Error::InvalidProofIndex {
                index: tree_size,
                leaves,
            });
        }
        self.range_hash(0, tree_size)
    }

    /// Hash the RFC 6962 subtree covering leaves `[lo, hi)`.
    ///
    /// Perfect aligned subtrees come directly from the cached levels.
    /// Irregular ranges decompose into logarithmically many perfect subtrees.
    fn range_hash(&self, lo: usize, hi: usize) -> Result<Hash> {
        let leaves = self.leaf_count();
        if lo >= hi || hi > leaves {
            return Err(Error::MerkleProofFailed);
        }
        let size = hi - lo;
        if size.is_power_of_two() && lo.is_multiple_of(size) {
            let level =
                usize::try_from(size.trailing_zeros()).map_err(|_| Error::MerkleProofFailed)?;
            return self
                .levels
                .get(level)
                .and_then(|nodes| nodes.get(lo / size))
                .copied()
                .ok_or(Error::MerkleProofFailed);
        }

        let split = largest_power_of_two_less_than(size);
        let left = self.range_hash(lo, lo + split)?;
        let right = self.range_hash(lo + split, hi)?;
        Ok(node_hash(&left, &right))
    }

    /// Generate an inclusion proof for a leaf at the given index.
    pub fn inclusion_proof(&self, leaf_index: usize) -> Result<MerkleProof> {
        self.inclusion_proof_at_size(leaf_index, self.leaf_count())
    }

    /// Generate an inclusion proof within a prefix of this tree without
    /// rebuilding that prefix.
    pub fn inclusion_proof_at_size(
        &self,
        leaf_index: usize,
        tree_size: usize,
    ) -> Result<MerkleProof> {
        let leaves = self.leaf_count();
        if tree_size == 0 || tree_size > leaves || leaf_index >= tree_size {
            return Err(Error::InvalidProofIndex {
                index: leaf_index,
                leaves,
            });
        }

        let mut audit_path: Vec<Hash> = Vec::new();
        self.inclusion_subproof(leaf_index, 0, tree_size, &mut audit_path)?;

        Ok(MerkleProof {
            tree_size,
            leaf_index,
            audit_path,
        })
    }

    fn inclusion_subproof(
        &self,
        leaf_index: usize,
        lo: usize,
        hi: usize,
        out: &mut Vec<Hash>,
    ) -> Result<()> {
        let size = hi - lo;
        if size == 1 {
            return Ok(());
        }
        let split = largest_power_of_two_less_than(size);
        let mid = lo + split;
        if leaf_index < mid {
            self.inclusion_subproof(leaf_index, lo, mid, out)?;
            out.push(self.range_hash(mid, hi)?);
        } else {
            self.inclusion_subproof(leaf_index, mid, hi, out)?;
            out.push(self.range_hash(lo, mid)?);
        }
        Ok(())
    }
}

/// Largest power of two strictly less than `n`, per the RFC 6962 split rule.
fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut p = 1usize;
    while (p << 1) < n {
        p <<= 1;
    }
    p
}

/// Verify an RFC 6962 consistency proof (RFC 9162 section 2.1.4.2) between an
/// old tree of `old_size` leaves with root `old_root` and a new tree of
/// `new_size` leaves with root `new_root`.
///
/// Returns `false` on any mismatch, malformed proof, or invalid size pair.
#[must_use]
pub fn verify_consistency_proof(
    old_size: usize,
    new_size: usize,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    // When old_size is an exact power of two, the old root itself is the
    // first node on the path and is not repeated inside the proof.
    let mut path: Vec<&Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter());
    let mut nodes = path.into_iter();
    let Some(first) = nodes.next() else {
        return false;
    };

    let mut fnode = old_size - 1;
    let mut snode = new_size - 1;
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }

    let mut old_reconstructed = *first;
    let mut new_reconstructed = *first;
    for node in nodes {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            old_reconstructed = node_hash(node, &old_reconstructed);
            new_reconstructed = node_hash(node, &new_reconstructed);
            while fnode != 0 && fnode & 1 == 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            new_reconstructed = node_hash(&new_reconstructed, node);
        }
        fnode >>= 1;
        snode >>= 1;
    }

    old_reconstructed == *old_root && new_reconstructed == *new_root && snode == 0
}

/// Maximum consistency audit-path length: one node for each of the 64 levels of
/// a tree with at most `u64::MAX` leaves, plus the base subtree root. The bound
/// is part of the wire contract and does not depend on the platform pointer
/// width.
pub const MAX_CONSISTENCY_PROOF_PATH_LEN: usize = 65;

/// Self-describing RFC 6962 consistency proof between two tree sizes.
///
/// Sizes are fixed-width 64-bit integers on every platform. A verifier whose
/// `usize` cannot represent a size rejects the proof at verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MerkleConsistencyProof {
    pub old_size: u64,
    pub new_size: u64,
    pub audit_path: Vec<Hash>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleConsistencyProofWire {
    old_size: u64,
    new_size: u64,
    #[serde(deserialize_with = "deserialize_consistency_path")]
    audit_path: Vec<Hash>,
}

impl<'de> Deserialize<'de> for MerkleConsistencyProof {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = MerkleConsistencyProofWire::deserialize(deserializer)?;
        Ok(Self {
            old_size: wire.old_size,
            new_size: wire.new_size,
            audit_path: wire.audit_path,
        })
    }
}

fn deserialize_consistency_path<'de, D>(
    deserializer: D,
) -> core::result::Result<Vec<Hash>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ConsistencyPathVisitor;

    impl<'de> Visitor<'de> for ConsistencyPathVisitor {
        type Value = Vec<Hash>;

        fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            formatter.write_str("a bounded RFC 6962 consistency path")
        }

        fn visit_seq<A>(self, mut sequence: A) -> core::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let maximum = MAX_CONSISTENCY_PROOF_PATH_LEN;
            if sequence.size_hint().is_some_and(|size| size > maximum) {
                return Err(serde::de::Error::custom(
                    "consistency path exceeds the 64-bit tree depth",
                ));
            }
            let mut path = Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(maximum));
            while let Some(hash) = sequence.next_element()? {
                if path.len() == maximum {
                    return Err(serde::de::Error::custom(
                        "consistency path exceeds the 64-bit tree depth",
                    ));
                }
                path.push(hash);
            }
            Ok(path)
        }
    }

    deserializer.deserialize_seq(ConsistencyPathVisitor)
}

impl MerkleConsistencyProof {
    /// Verify the bounded audit path against both advertised roots.
    pub fn verify(&self, old_root: &Hash, new_root: &Hash) -> Result<()> {
        let (Ok(old_size), Ok(new_size)) = (
            usize::try_from(self.old_size),
            usize::try_from(self.new_size),
        ) else {
            return Err(Error::MerkleProofFailed);
        };
        if self.audit_path.len() > MAX_CONSISTENCY_PROOF_PATH_LEN
            || !verify_consistency_proof(old_size, new_size, old_root, new_root, &self.audit_path)
        {
            return Err(Error::MerkleProofFailed);
        }
        Ok(())
    }
}

/// Merkle inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Total number of leaves in the tree.
    pub tree_size: usize,
    /// Index of the leaf being proved.
    pub leaf_index: usize,
    /// Audit path (sibling hashes from leaf to root).
    pub audit_path: Vec<Hash>,
}

impl MerkleProof {
    /// Compute the root from leaf bytes and the proof.
    pub fn compute_root(&self, leaf_bytes: &[u8]) -> Result<Hash> {
        self.compute_root_from_hash(leaf_hash(leaf_bytes))
    }

    /// Compute the root from a pre-hashed leaf and the proof.
    pub fn compute_root_from_hash(&self, lh: Hash) -> Result<Hash> {
        if self.tree_size == 0 || self.leaf_index >= self.tree_size {
            return Err(Error::MerkleProofFailed);
        }

        let mut h = lh;
        let mut idx = u64::try_from(self.leaf_index).map_err(|_| Error::MerkleProofFailed)?;
        let mut size = u64::try_from(self.tree_size).map_err(|_| Error::MerkleProofFailed)?;
        let mut path_idx: usize = 0;

        while size > 1 {
            let step = inclusion_step(idx, size);
            if step.consume_sibling {
                let sibling = self
                    .audit_path
                    .get(path_idx)
                    .ok_or(Error::MerkleProofFailed)?;
                path_idx = path_idx.checked_add(1).ok_or(Error::MerkleProofFailed)?;
                h = if step.sibling_on_left {
                    node_hash(sibling, &h)
                } else {
                    node_hash(&h, sibling)
                };
            }

            idx = step.next_index;
            size = step.next_size;
        }

        if path_idx != self.audit_path.len() {
            return Err(Error::MerkleProofFailed);
        }

        Ok(h)
    }

    /// Verify the proof against an expected root.
    #[must_use]
    pub fn verify(&self, leaf_bytes: &[u8], expected_root: &Hash) -> bool {
        match self.compute_root(leaf_bytes) {
            Ok(root) => &root == expected_root,
            Err(_) => false,
        }
    }

    /// Verify the proof from a pre-hashed leaf.
    #[must_use]
    pub fn verify_hash(&self, lh: Hash, expected_root: &Hash) -> bool {
        match self.compute_root_from_hash(lh) {
            Ok(root) => &root == expected_root,
            Err(_) => false,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "Test and proof fixtures deliberately fail on violated setup invariants."
)]
mod tests {
    use super::*;

    fn tree_hash_recursive(level0: &[Hash]) -> Hash {
        match level0.len() {
            0 => Hash::zero(),
            1 => level0[0],
            n => {
                let k = largest_power_of_two_less_than(n);
                let left = tree_hash_recursive(&level0[..k]);
                let right = tree_hash_recursive(&level0[k..]);
                node_hash(&left, &right)
            }
        }
    }

    #[test]
    fn root_matches_recursive_reference() {
        for n in 1..32usize {
            let leaves: Vec<Vec<u8>> = (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect();
            let tree = MerkleTree::from_leaves(&leaves).unwrap();

            let leaf_hashes: Vec<Hash> = leaves.iter().map(|l| leaf_hash(l)).collect();
            let expected = tree_hash_recursive(&leaf_hashes);
            assert_eq!(tree.root(), expected, "n={n}");
        }
    }

    #[test]
    fn inclusion_proofs_roundtrip() {
        let leaves: Vec<Vec<u8>> = (0..25usize)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        let root = tree.root();

        for (idx, leaf) in leaves.iter().enumerate() {
            let proof = tree.inclusion_proof(idx).unwrap();
            assert!(proof.verify(leaf, &root), "idx={idx}");
        }
    }

    #[test]
    fn inclusion_proof_rejects_wrong_leaf() {
        let leaves: Vec<Vec<u8>> = (0..10usize)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        let root = tree.root();

        let proof = tree.inclusion_proof(3).unwrap();
        assert!(!proof.verify(b"wrong", &root));
    }

    #[test]
    fn single_leaf_tree() {
        let tree = MerkleTree::from_leaves(&[b"single"]).unwrap();
        assert_eq!(tree.leaf_count(), 1);
        assert_eq!(tree.root(), leaf_hash(b"single"));

        let proof = tree.inclusion_proof(0).unwrap();
        assert!(proof.verify(b"single", &tree.root()));
        assert!(proof.audit_path.is_empty());
    }

    #[test]
    fn two_leaf_tree() {
        let leaves: Vec<&[u8]> = vec![b"left", b"right"];
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        assert_eq!(tree.leaf_count(), 2);

        // Recompute the complete RFC 6962 preimage independently of both tree helpers.
        #[cfg(not(kani))]
        {
            let expected: [u8; 32] = sha2::Sha256::new()
                .chain_update([0x01])
                .chain_update(sha2::Sha256::digest(b"\x00left"))
                .chain_update(sha2::Sha256::digest(b"\x00right"))
                .finalize()
                .into();
            assert_eq!(tree.root().as_bytes(), &expected);
        }
        #[cfg(kani)]
        assert_eq!(
            tree.root(),
            node_hash(&leaf_hash(b"left"), &leaf_hash(b"right"))
        );
    }

    #[test]
    #[cfg(not(kani))]
    fn standard_build_node_hash_uses_rfc6962_sha256() {
        let left = Hash::from_bytes([0; 32]);
        let right = Hash::from_bytes([1; 32]);
        let expected = Hash::from_bytes([
            0x2a, 0xd8, 0x2c, 0x3a, 0x51, 0xe8, 0xed, 0x64, 0x18, 0xcb, 0x5b, 0xf2, 0x67, 0xc5,
            0xf9, 0xe5, 0x21, 0xb9, 0x9f, 0x7a, 0xb4, 0xfc, 0xe6, 0x57, 0xf4, 0x60, 0xa8, 0xf1,
            0xa3, 0xe8, 0x7b, 0x2e,
        ]);

        assert_eq!(node_hash(&left, &right), expected);
    }

    #[test]
    fn empty_tree_fails() {
        let empty: Vec<&[u8]> = vec![];
        let result = MerkleTree::from_leaves(&empty);
        assert!(result.is_err());
    }

    #[test]
    fn proof_serialization_roundtrip() {
        let leaves: Vec<Vec<u8>> = (0..5usize)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        let proof = tree.inclusion_proof(2).unwrap();

        let json = serde_json::to_string(&proof).unwrap();
        let restored: MerkleProof = serde_json::from_str(&json).unwrap();

        assert_eq!(proof.tree_size, restored.tree_size);
        assert_eq!(proof.leaf_index, restored.leaf_index);
        assert_eq!(proof.audit_path.len(), restored.audit_path.len());
        assert!(restored.verify(&leaves[2], &tree.root()));
    }

    #[test]
    fn from_hashes_matches_from_leaves() {
        let leaves: Vec<Vec<u8>> = (0..7usize)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let tree_from_leaves = MerkleTree::from_leaves(&leaves).unwrap();

        let hashes: Vec<Hash> = leaves.iter().map(|l| leaf_hash(l)).collect();
        let tree_from_hashes = MerkleTree::from_hashes(hashes).unwrap();

        assert_eq!(tree_from_leaves.root(), tree_from_hashes.root());
        assert_eq!(tree_from_leaves.leaf_count(), tree_from_hashes.leaf_count());
    }

    #[test]
    fn proof_out_of_bounds() {
        let tree = MerkleTree::from_leaves(&[b"single"]).unwrap();
        let result = tree.inclusion_proof(1);
        assert!(result.is_err());
    }

    #[test]
    fn verify_hash_works() {
        let leaves: Vec<Vec<u8>> = (0..4usize)
            .map(|i| format!("leaf-{i}").into_bytes())
            .collect();
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        let root = tree.root();

        let proof = tree.inclusion_proof(2).unwrap();
        let lh = leaf_hash(&leaves[2]);
        assert!(proof.verify_hash(lh, &root));
        assert!(!proof.verify_hash(Hash::zero(), &root));
    }

    fn rfc_example_leaves(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| format!("d{index}").into_bytes())
            .collect()
    }

    fn hashes_from_hex(values: &[&str]) -> Vec<Hash> {
        values
            .iter()
            .map(|value| Hash::from_hex(value).unwrap())
            .collect()
    }

    #[test]
    fn consistency_fixed_roots_match_rfc_6962_tree_hashing() {
        let expected = [
            "c67f9ffe68e0761021341dd516428f42fbdea633731cbdada03bea6b84c652f7",
            "46c78708413a23175f51faf1c22604bccb44482d553b45943b189130ea8221c8",
            "c64c5b9326951a2db82d5462565696286659d1c7a4a26a92703568f63462f7ba",
            "8df3870b33fae650e81938994f98eb4551b143b86c95d3dae4e6444e00715016",
            "2b650a5633502111de1a865b3581e012a91dc1f8b780ddf646a44873dec93163",
            "b65368cd1f024732c21e9db86bcde27d7de95dc2c40d728dd979ffcf943556e3",
            "73a590fb266b81557040b146b9d479e2a1b5849b125167642f5b64866f1d5c7d",
            "3b0c343929799440e33ea5b8376857850457f497736ca6ada6c320ee235b67a4",
            "68be87542fb826407adcdf28d49f0376082c7f3070e51523b21a8e75ddf90fcf",
            "9bfd185351345de98fdfed73047051035dbdc257fedac0fad5531585f20f6e41",
            "bb4b9330960c6cb3f6969214116c4a5b7b079915a3fabd8fc4eba5e46a18bbb8",
            "f7927246750d5116cfc53cfb5f8f3b94b22c4e370ccf4663800a4feaf6e9d3bb",
            "110d9590d50288d53f00eb0d9aabe113f707cc9b67596c347dfe85f750893ab2",
            "93713d9e0a3a1c1fc2f9720045ce7a6a0206dfb9a0c814a03e347f1f9703a02f",
            "21847fe1e39c8488b1c0704c4160d1ecc7c752e857a00777f7744d6540845da0",
            "9f24435f890045ade488df835da5496be8cb932b5b69ea2927abbca7a9687253",
        ];
        let leaves = rfc_example_leaves(expected.len());

        for (index, expected_root) in expected.iter().enumerate() {
            let tree = MerkleTree::from_leaves(&leaves[..=index]).unwrap();
            assert_eq!(
                tree.root().to_hex(),
                *expected_root,
                "tree size {}",
                index + 1
            );
        }
    }

    #[test]
    fn consistency_fixed_paths_match_rfc_6962_example_shape() {
        let leaves = rfc_example_leaves(7);
        let tree = MerkleTree::from_leaves(&leaves).unwrap();
        let vectors = [
            (
                3,
                &[
                    "f366df4718ef75064317794ff5300e0963e96dd93fe24203118055fa5a00be13",
                    "5e0c4e1130dfa84d27437ba073eb817e1896643d42ea100a0940f8752d496783",
                    "46c78708413a23175f51faf1c22604bccb44482d553b45943b189130ea8221c8",
                    "3cf05ff16d26c024828e93b3a14c5656e5abcbc5e6f0bce2cf8a169720599674",
                ][..],
            ),
            (
                4,
                &["3cf05ff16d26c024828e93b3a14c5656e5abcbc5e6f0bce2cf8a169720599674"][..],
            ),
            (
                6,
                &[
                    "a4f2a847cce0dce0519b1d6b83e4ca15166193dbb0c8f864e736665edbde1994",
                    "d750ca922fabc5422eec469d4370779b61d5488186cb871eeea299d8113d20bc",
                    "8df3870b33fae650e81938994f98eb4551b143b86c95d3dae4e6444e00715016",
                ][..],
            ),
        ];

        for (old_size, expected_path) in vectors {
            let proof = tree.consistency_proof(old_size).unwrap();
            assert_eq!(proof, hashes_from_hex(expected_path));
        }
    }

    #[test]
    fn consistency_all_pairs_verify_through_sixteen_leaves() {
        let leaves = rfc_example_leaves(16);

        for new_size in 1..=leaves.len() {
            let new_tree = MerkleTree::from_leaves(&leaves[..new_size]).unwrap();
            for old_size in 1..=new_size {
                let old_tree = MerkleTree::from_leaves(&leaves[..old_size]).unwrap();
                let proof = new_tree.consistency_proof_record(old_size).unwrap();
                proof.verify(&old_tree.root(), &new_tree.root()).unwrap();
            }
        }
    }

    #[test]
    fn consistency_rejects_malformed_proofs_and_roots() {
        let leaves = rfc_example_leaves(7);
        let old_tree = MerkleTree::from_leaves(&leaves[..3]).unwrap();
        let new_tree = MerkleTree::from_leaves(&leaves).unwrap();
        let proof = new_tree.consistency_proof_record(3).unwrap();
        proof.verify(&old_tree.root(), &new_tree.root()).unwrap();

        assert!(proof.verify(&Hash::zero(), &new_tree.root()).is_err());
        assert!(proof.verify(&old_tree.root(), &Hash::zero()).is_err());

        let mut reordered = proof.clone();
        reordered.audit_path.swap(0, 1);
        assert!(reordered
            .verify(&old_tree.root(), &new_tree.root())
            .is_err());

        let mut truncated = proof.clone();
        truncated.audit_path.pop();
        assert!(truncated
            .verify(&old_tree.root(), &new_tree.root())
            .is_err());

        let mut extended = proof.clone();
        extended.audit_path.push(Hash::zero());
        assert!(extended.verify(&old_tree.root(), &new_tree.root()).is_err());

        let zero = MerkleConsistencyProof {
            old_size: 0,
            new_size: 7,
            audit_path: Vec::new(),
        };
        assert!(zero.verify(&old_tree.root(), &new_tree.root()).is_err());

        let regressed = MerkleConsistencyProof {
            old_size: 8,
            new_size: 7,
            audit_path: Vec::new(),
        };
        assert!(regressed
            .verify(&old_tree.root(), &new_tree.root())
            .is_err());

        let overflow_boundary = MerkleConsistencyProof {
            old_size: u64::MAX - 1,
            new_size: u64::MAX,
            audit_path: Vec::new(),
        };
        assert!(overflow_boundary
            .verify(&old_tree.root(), &new_tree.root())
            .is_err());

        let overlong = MerkleConsistencyProof {
            old_size: 3,
            new_size: 7,
            audit_path: vec![Hash::zero(); MAX_CONSISTENCY_PROOF_PATH_LEN + 1],
        };
        assert!(overlong.verify(&old_tree.root(), &new_tree.root()).is_err());
    }

    #[test]
    fn consistency_proof_wire_shape_is_platform_independent() {
        let beyond_u32: u64 = u64::from(u32::MAX) + 1;
        let json = serde_json::json!({
            "old_size": beyond_u32,
            "new_size": beyond_u32 + 1,
            "audit_path": vec![Hash::zero(); MAX_CONSISTENCY_PROOF_PATH_LEN],
        });
        let proof: MerkleConsistencyProof = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(proof.old_size, beyond_u32);
        assert_eq!(proof.new_size, beyond_u32 + 1);
        assert_eq!(serde_json::to_value(&proof).unwrap(), json);

        assert_eq!(MAX_CONSISTENCY_PROOF_PATH_LEN, 65);
        let overlong = serde_json::json!({
            "old_size": 1,
            "new_size": 2,
            "audit_path": vec![Hash::zero(); MAX_CONSISTENCY_PROOF_PATH_LEN + 1],
        });
        assert!(serde_json::from_value::<MerkleConsistencyProof>(overlong).is_err());
    }

    #[test]
    fn consistency_deserialization_rejects_overlong_paths_before_growth() {
        let hashes = vec![Hash::zero(); MAX_CONSISTENCY_PROOF_PATH_LEN + 1];
        let json = serde_json::json!({
            "old_size": 1,
            "new_size": 2,
            "audit_path": hashes,
        });
        assert!(serde_json::from_value::<MerkleConsistencyProof>(json).is_err());
    }

    #[test]
    fn consistency_generation_rejects_zero_and_oversized_old_tree() {
        let leaves = rfc_example_leaves(4);
        let tree = MerkleTree::from_leaves(&leaves).unwrap();

        assert!(tree.consistency_proof(0).is_err());
        assert!(tree.consistency_proof(5).is_err());
    }

    /// Reference consistency-proof generator implementing the RFC 9162
    /// SUBPROOF recursion directly over leaf-hash slices, independent of the
    /// level-based tree structure.
    fn reference_subproof(leaf_hashes: &[Hash], m: usize, complete: bool, out: &mut Vec<Hash>) {
        let n = leaf_hashes.len();
        if m == n {
            if !complete {
                out.push(tree_hash_recursive(leaf_hashes));
            }
            return;
        }
        let k = largest_power_of_two_less_than(n);
        if m <= k {
            reference_subproof(&leaf_hashes[..k], m, complete, out);
            out.push(tree_hash_recursive(&leaf_hashes[k..]));
        } else {
            reference_subproof(&leaf_hashes[k..], m - k, false, out);
            out.push(tree_hash_recursive(&leaf_hashes[..k]));
        }
    }

    fn test_leaf_hashes(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(format!("leaf-{i}").as_bytes()))
            .collect()
    }

    #[test]
    fn consistency_proofs_match_reference_and_verify_for_all_size_pairs() {
        for n in 1..=48usize {
            let leaf_hashes = test_leaf_hashes(n);
            let tree = MerkleTree::from_hashes(leaf_hashes.clone()).unwrap();
            let new_root = tree.root();
            for m in 1..=n {
                let proof = tree.consistency_proof(m).unwrap();

                let mut expected = Vec::new();
                reference_subproof(&leaf_hashes, m, true, &mut expected);
                assert_eq!(proof, expected, "generator mismatch at m={m} n={n}");

                let old_root = tree_hash_recursive(&leaf_hashes[..m]);
                assert!(
                    verify_consistency_proof(m, n, &old_root, &new_root, &proof),
                    "valid proof rejected at m={m} n={n}"
                );
            }
        }
    }

    #[test]
    fn one_tree_derives_every_prefix_root_and_proof() {
        let leaf_hashes = test_leaf_hashes(64);
        let tree = MerkleTree::from_hashes(leaf_hashes.clone()).unwrap();

        for new_size in 1..=leaf_hashes.len() {
            let new_root = tree_hash_recursive(&leaf_hashes[..new_size]);
            assert_eq!(tree.prefix_root(new_size).unwrap(), new_root);

            let last_leaf = new_size - 1;
            let inclusion = tree.inclusion_proof_at_size(last_leaf, new_size).unwrap();
            assert!(inclusion.verify_hash(leaf_hashes[last_leaf], &new_root));

            for old_size in 1..=new_size {
                let old_root = tree_hash_recursive(&leaf_hashes[..old_size]);
                let proof = tree.consistency_proof_between(old_size, new_size).unwrap();
                assert!(
                    verify_consistency_proof(old_size, new_size, &old_root, &new_root, &proof),
                    "valid prefix proof rejected at old={old_size} new={new_size}"
                );
            }
        }
    }

    #[test]
    fn consistency_proof_rejects_tampered_roots_and_proofs() {
        for (m, n) in [(1usize, 2usize), (3, 7), (4, 12), (6, 13), (7, 8), (16, 33)] {
            let leaf_hashes = test_leaf_hashes(n);
            let tree = MerkleTree::from_hashes(leaf_hashes.clone()).unwrap();
            let new_root = tree.root();
            let old_root = tree_hash_recursive(&leaf_hashes[..m]);
            let proof = tree.consistency_proof(m).unwrap();

            assert!(
                !verify_consistency_proof(m, n, &Hash::zero(), &new_root, &proof),
                "tampered old root accepted at m={m} n={n}"
            );
            assert!(
                !verify_consistency_proof(m, n, &old_root, &Hash::zero(), &proof),
                "tampered new root accepted at m={m} n={n}"
            );
            for index in 0..proof.len() {
                let mut mutated = proof.clone();
                mutated[index] = node_hash(&mutated[index], &mutated[index]);
                assert!(
                    !verify_consistency_proof(m, n, &old_root, &new_root, &mutated),
                    "mutated proof node {index} accepted at m={m} n={n}"
                );
            }
            if !proof.is_empty() {
                assert!(
                    !verify_consistency_proof(
                        m,
                        n,
                        &old_root,
                        &new_root,
                        &proof[..proof.len() - 1]
                    ),
                    "truncated proof accepted at m={m} n={n}"
                );
            }
            let mut extended = proof.clone();
            extended.push(Hash::zero());
            assert!(
                !verify_consistency_proof(m, n, &old_root, &new_root, &extended),
                "extended proof accepted at m={m} n={n}"
            );
        }
    }

    #[test]
    fn consistency_proof_size_edge_cases() {
        let leaf_hashes = test_leaf_hashes(9);
        let tree = MerkleTree::from_hashes(leaf_hashes.clone()).unwrap();
        let root = tree.root();

        assert!(tree.consistency_proof(0).is_err());
        assert!(tree.consistency_proof(10).is_err());

        let equal = tree.consistency_proof(9).unwrap();
        assert!(equal.is_empty());
        assert!(verify_consistency_proof(9, 9, &root, &root, &equal));
        assert!(!verify_consistency_proof(
            9,
            9,
            &root,
            &Hash::zero(),
            &equal
        ));
        assert!(!verify_consistency_proof(0, 9, &root, &root, &[]));
        assert!(!verify_consistency_proof(10, 9, &root, &root, &[]));

        let old_root = tree_hash_recursive(&leaf_hashes[..4]);
        assert!(!verify_consistency_proof(4, 9, &old_root, &root, &[]));
    }
}
