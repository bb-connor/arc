"""Replay draft digest and rejection examples. No signatures or production keys."""

import base64
import hashlib
import json
import unittest


def digest(body):
    # This fixture uses only ASCII strings, arrays and small integers.
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    wrapper = (b"chio.signing-wrapper.v2\0"
               + hashlib.sha512(body["schema"].encode()).digest()
               + hashlib.sha512(canonical).digest())
    return "0x" + hashlib.sha256(wrapper).hexdigest()


A = "0x9d0edbafb2fd45fe4977d3a494294fd0ef63a1d8f87cfa09eb8d459f76cf9f1b"
B = "0x98638c90ea857767e6cf8807bb40d2f34a42461b27f33706f6b046862e18bcaf"
BASE = dict(schema="chio.seal.key-delegation.v1", action="delegate", issued_at=1,
            seal_key="rpk1." + base64.urlsafe_b64encode(bytes(64)).decode().rstrip("="))
GRANT = dict(BASE, key_class="checkpoint_seal", log_id=A, effective_position=1,
             scopes=["chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1"])
RELEASE = dict(BASE, key_class="release_seal", scopes=["chio.release-manifest.v1"])
REVOKE = dict(GRANT, action="revoke", issued_at=3, effective_position=3,
              delegation_body_digest=digest(GRANT))
HEAD = dict(log_id=A, checkpoint_hash="0x" + "ab" * 32, tree_size=2)


def release_shape(body):
    return (body.get("key_class") == "release_seal"
            and "log_id" not in body and "effective_position" not in body)


def valid_coordinate(head, trusted_head, grant, revoke, anchor):
    """Model only the log, digest and interval predicates on authenticated inputs."""
    size = head.get("tree_size")
    if type(size) is not int or not 1 <= size < 2**53:
        return False
    return (head == trusted_head
            and head.get("log_id") == grant.get("log_id") == revoke.get("log_id") == A
            and revoke.get("delegation_body_digest") == digest(grant)
            and grant["effective_position"] <= size < revoke["effective_position"]
            and size <= anchor)


class DraftControls(unittest.TestCase):
    def test_original_wrapper_digests(self):
        self.assertEqual(digest(GRANT),
                         "0x006a201c2a34cc146ea687c2bf46676d0c7e1dc8b23963577a7cefa24440e041")
        self.assertEqual(digest(RELEASE),
                         "0xe0dc78b79de3c4fdb32cc2c17e8fa11ebe789cb602be92b39a45ac4a7015c117")
        self.assertNotEqual(digest(GRANT), digest(dict(GRANT, log_id=B)))

    def test_log_and_history(self):
        self.assertTrue(valid_coordinate(HEAD, HEAD, GRANT, REVOKE, 2))
        other = dict(GRANT, log_id=B)
        for field in ("log_id", "effective_position"):
            for action in ("delegate", "revoke"):
                body = dict(RELEASE, action=action)
                if action == "revoke":
                    body["delegation_body_digest"] = digest(RELEASE)
                self.assertTrue(release_shape(body))
                self.assertFalse(release_shape(dict(body, **{field: GRANT[field]})))
                self.assertNotEqual(digest(body), digest(dict(body, **{field: GRANT[field]})))
        for grant, revoke in [
            (other, dict(REVOKE, delegation_body_digest=digest(other))),
            (GRANT, dict(REVOKE, log_id=B)),
            (GRANT, dict(REVOKE, delegation_body_digest=digest(other))),
            (GRANT, {k: v for k, v in REVOKE.items() if k != "log_id"}),
            ({k: v for k, v in GRANT.items() if k != "log_id"}, REVOKE),
        ]:
            self.assertFalse(valid_coordinate(HEAD, HEAD, grant, revoke, 2))
        for replacement in [dict(HEAD, log_id=B), dict(HEAD, tree_size=1),
                            dict(HEAD, checkpoint_hash="0x" + "cd" * 32),
                            dict(HEAD, tree_size=3)]:
            self.assertFalse(valid_coordinate(HEAD, replacement, GRANT, REVOKE, 3))

    def test_position_boundaries(self):
        for size, expected in [(0, False), (1, True), (2, True), (3, False),
                               (True, False), (2**53, False)]:
            head = dict(HEAD, tree_size=size)
            self.assertEqual(valid_coordinate(head, head, GRANT, REVOKE, 3), expected)
        self.assertFalse(valid_coordinate(HEAD, HEAD, GRANT, REVOKE, 1))
        later = dict(GRANT, effective_position=3)
        self.assertFalse(valid_coordinate(HEAD, HEAD, later, dict(
            REVOKE, effective_position=4, delegation_body_digest=digest(later)), 3))

    def test_dual_fault(self):
        # Model the first two checks only. Neither validates a key.
        def first_failure(raw, label, size):
            if len(raw) != size:
                return "length"
            if not raw.startswith(label):
                return "label"
            return None

        for label, size in [(b"pk1.", 3460), (b"sig1.", 6175),
                            (b"rpk1.", 91), (b"rsig1.", 39729)]:
            value = label.ljust(size, b"A")
            self.assertIsNone(first_failure(value, label, size))
            self.assertEqual(first_failure(b"!" + value[1:], label, size), "label")
            self.assertEqual(first_failure(b"!" + value[2:], label, size), "length")
            self.assertEqual(first_failure(value + b" ", label, size), "length")


if __name__ == "__main__":
    unittest.main()
