#!/usr/bin/env python3
"""Check the printed representation independently of the signature verifier."""

import base64
import json
import re
import sys
import unittest
from hashlib import sha256, sha512
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render_pq_appendix as pq  # noqa: E402


class AppendixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = pq.VECTOR.read_bytes()
        cls.cases = json.loads(cls.data)["cases"]

    def blocks(self, appendix):
        # Recover the octets from the checked-in document without the renderer's
        # folding code. None of these values contains a literal backslash.
        text = (pq.ROOT / f"generated/appendix-{appendix}.md").read_text("ascii")
        self.assertLessEqual(max(map(len, text.splitlines())), 72)
        blocks = []
        for block in re.findall(r"^~~~(?: json)?\n(.*?)\n~~~$", text, re.M | re.S):
            if "RFC 8792" in block:
                header, empty, block = block.split("\n", 2)
                self.assertEqual(empty, "")
                self.assertIn("line wrapping per RFC 8792", header)
                block = block.replace("\\\n", "")
            self.assertNotIn("\\", block)
            blocks.append(block)
        return blocks

    def raw(self, text, prefix, size):
        self.assertTrue(text.startswith(prefix))
        payload = text[len(prefix):]
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4), b"-_", validate=True)
        self.assertEqual(len(raw), size)
        self.assertEqual(base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), payload)
        return raw

    def test_worked_example(self):
        body, domain, schema_hash, body_hash, message, seed, key, kid, sig = self.blocks("a")
        case = self.cases[0]
        self.assertEqual(body, '{"a":1}')
        self.assertEqual(bytes.fromhex(domain), b"chio.signing-wrapper.v2\x00")
        self.assertEqual(schema_hash, sha512(b"chio.capability.v1").hexdigest())
        self.assertEqual(body_hash, sha512(body.encode()).hexdigest())
        self.assertEqual(message, domain + schema_hash + body_hash)
        self.assertEqual(message, case["wrapper_hex"])
        self.assertEqual(seed, sha256(b"chio.public.wrapper-probe.v2/capability").hexdigest())
        self.assertEqual((key, kid, sig), (case["public_key"], case["key_id"], case["signature"]))

    def test_both_probes(self):
        blocks = self.blocks("b")
        self.assertEqual(len(blocks), len(self.cases))
        self.assertEqual([c["role"] for c in self.cases], ["capability", "receipt"])
        for case, block in zip(self.cases, blocks):
            role, schema, seed, kid, message_hash, sig_hash = block.splitlines()
            self.assertEqual(role, case["role"])
            self.assertEqual(schema, "chio." + role + ".v1")
            self.assertEqual(schema, case["schema_id"])
            self.assertEqual(case["canonical_body"], '{"a":1}')
            self.assertEqual(seed, sha256(b"chio.public.wrapper-probe.v2/" + role.encode()).hexdigest())
            key = self.raw(case["public_key"], "pk1.", 2592)
            self.assertEqual(kid, sha256(b"chio.key-id.v1\0pk1\0" + key).hexdigest())
            self.assertEqual(kid, case["key_id"])
            for v, h, field in [(1, sha256, "former_wrapper_hex"), (2, sha512, "wrapper_hex")]:
                message = (f"chio.signing-wrapper.v{v}\0".encode()
                           + h(schema.encode()).digest() + h(b'{"a":1}').digest())
                self.assertEqual(message.hex(), case[field])
            self.assertEqual(message_hash, sha256(bytes.fromhex(case["wrapper_hex"])).hexdigest())
            self.assertEqual(sig_hash, sha256(self.raw(case["signature"], "sig1.", 4627)).hexdigest())
            self.raw(case["former_signature"], "sig1.", 4627)

    def test_checked_in_fragments(self):
        for name, fragment in pq.render(self.data).items():
            self.assertEqual((pq.ROOT / "generated" / name).read_bytes(), fragment.text.encode("ascii"))

    def test_edited_answer_rejected(self):
        edited = self.data.replace(b"sig1.", b"sig2.", 1)
        with self.assertRaisesRegex(ValueError, "reviewed bytes"):
            pq.render(edited)


if __name__ == "__main__":
    unittest.main()
