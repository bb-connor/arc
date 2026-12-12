"""Draft key-log hash controls. No record decoding, signatures or trusted roots."""

import hashlib
import unittest

BODY = b'{"n":1}'
KINDS = (b"key-event", b"quorum-roster-link", b"quorum-epoch-checkpoint",
         b"quorum-completed-slot")
ROOT = bytes.fromhex("435bfd4e3ac1d4e0cfb1063e296773b3aa97b31f507b2e549b016374e2096660")


def leaf(kind, body):
    return hashlib.sha256(b"\x00chio.key-log.leaf." + kind + b".v1\x00" + body).digest()


def node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


class LeafDomains(unittest.TestCase):
    def test_four_positions(self):
        leaves = [leaf(kind, BODY) for kind in KINDS]
        halves = [node(*leaves[:2]), node(*leaves[2:])]
        self.assertEqual(node(*halves), ROOT)
        for index, committed in enumerate(KINDS):
            # Keep the two proof siblings and position fixed for every substitution.
            sibling = leaves[index ^ 1]
            other_half = halves[1 - index // 2]
            for claimed in KINDS:
                with self.subTest(index=index, claimed=claimed):
                    h = leaf(claimed, BODY)
                    pair = node(sibling, h) if index % 2 else node(h, sibling)
                    root = node(other_half, pair) if index >= 2 else node(pair, other_half)
                    self.assertEqual(root == ROOT, claimed == committed)

    def test_domain_terminator_and_exact_bytes(self):
        expected = leaf(KINDS[0], BODY)
        self.assertEqual(expected.hex(),
                         "b9f19a319d37042ac9922b36cd06d762ec56aa04df6c65c0c53331749b5d053c")
        self.assertNotEqual(hashlib.sha256(b"\x00chio.key-log.leaf.key-event.v1" + BODY).digest(),
                            expected)
        self.assertNotEqual(leaf(KINDS[0], BODY + b"\n"), expected)

    def test_interior_digest_is_not_a_leaf_body(self):
        left, right, sibling = [leaf(kind, BODY) for kind in KINDS[:3]]
        interior = node(left, right)
        root = bytes.fromhex("0f0a074c34a53fb3fcb2ae7a526c1ee5ca4c8a5486e96d7dca154222ad4f3c3f")
        # The same path works for a prehashed subtree, but no typed leaf.
        self.assertEqual(node(interior, sibling), root)
        for kind in KINDS:
            self.assertNotEqual(node(leaf(kind, interior), sibling), root)


if __name__ == "__main__":
    unittest.main()
