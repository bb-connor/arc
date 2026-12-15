"""ML-DSA-87 signing and pinned verification through chio-bindings-ffi."""

from __future__ import annotations

import unittest

from chio.errors import ChioInvariantError
from chio.invariants import (
    SEED_LEN,
    TrustedKeys,
    generate_seed,
    is_valid_key_id,
    is_valid_public_key,
    is_valid_signature,
    key_id,
    public_key_from_seed,
    sign_wrapped_json,
    signing_wrapper,
    verify_wrapped_json,
    zeroize_seed,
)

SCHEMA = "chio.receipt.v1"
ROLE = "receipt"


class MlDsaSigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = generate_seed()
        self.public_key = public_key_from_seed(self.seed)
        self.key_id = key_id(self.public_key)
        self.trust = TrustedKeys.pinned(ROLE, [self.public_key])

    def tearDown(self) -> None:
        zeroize_seed(self.seed)

    def test_seed_and_key_text(self) -> None:
        self.assertEqual(len(self.seed), SEED_LEN)
        self.assertNotEqual(generate_seed(), self.seed)
        self.assertEqual(public_key_from_seed(bytes(self.seed)), self.public_key)
        self.assertTrue(is_valid_public_key(self.public_key))
        self.assertEqual(len(self.public_key), 3460)
        self.assertTrue(is_valid_key_id(self.key_id))
        self.assertFalse(is_valid_public_key(self.public_key.replace("pk1.", "PK1.", 1)))
        self.assertFalse(is_valid_key_id(self.key_id.upper()))
        with self.assertRaises(ChioInvariantError) as raised:
            public_key_from_seed(bytes(SEED_LEN - 1))
        self.assertEqual(raised.exception.code, "invalid_seed")

    def test_wrapper_is_152_bytes_over_canonical_json(self) -> None:
        wrapper = signing_wrapper(SCHEMA, '{"z":1,"a":2}')
        self.assertEqual(len(wrapper), 152)
        self.assertEqual(wrapper, signing_wrapper(SCHEMA, '{"a":2,"z":1}'))
        with self.assertRaises(ChioInvariantError) as raised:
            signing_wrapper("chio.unregistered-fixture.v1", "{}")
        self.assertEqual(raised.exception.code, "unregistered_schema_id")

    def test_hedged_signature_verifies_under_the_pinned_key(self) -> None:
        first = sign_wrapped_json(SCHEMA, '{"z":1,"a":2}', ROLE, self.seed)
        second = sign_wrapped_json(SCHEMA, '{"z":1,"a":2}', ROLE, self.seed)
        self.assertEqual(first["key_id"], self.key_id)
        self.assertEqual(first["canonical_json"], '{"a":2,"z":1}')
        self.assertTrue(is_valid_signature(first["signature"]))
        self.assertEqual(len(first["signature"]), 6175)
        self.assertNotEqual(first["signature"], second["signature"])
        for signed in (first, second):
            verify_wrapped_json(
                SCHEMA, '{"a":2,"z":1}', ROLE, self.key_id, self.trust, signed["signature"]
            )

    def test_tampered_body_schema_or_unpinned_signer_is_refused(self) -> None:
        signed = sign_wrapped_json(SCHEMA, "{}", ROLE, self.seed)
        other = generate_seed()
        try:
            other_trust = TrustedKeys.pinned(ROLE, [public_key_from_seed(other)])
        finally:
            zeroize_seed(other)
        cases = [
            ('{"a":1}', SCHEMA, self.trust),
            ("{}", "chio.http-receipt.v1", self.trust),
            ("{}", SCHEMA, other_trust),
        ]
        for body, schema, trust in cases:
            with self.assertRaises(ChioInvariantError):
                verify_wrapped_json(schema, body, ROLE, self.key_id, trust, signed["signature"])

    def test_a_role_the_schema_does_not_register_is_refused_before_signing(self) -> None:
        for role in ("capability", "checkpoint", "exempt_dsse"):
            with self.assertRaises(ChioInvariantError) as raised:
                sign_wrapped_json(SCHEMA, "{}", role, self.seed)
            self.assertEqual(raised.exception.code, "role_refused_schema")

    def test_zeroize_wipes_the_seed(self) -> None:
        seed = generate_seed()
        zeroize_seed(seed)
        self.assertEqual(seed, bytearray(SEED_LEN))


if __name__ == "__main__":
    unittest.main()
