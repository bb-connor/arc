#!/usr/bin/env python3
"""Self-test for scripts/check-schema-encodings.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check-schema-encodings.py"
SITES = "scripts/schema-encoding-sites.json"
ENCODINGS = "spec/schemas/crypto-encodings.v1.schema.json"
ENCODINGS_ID = "https://chio.world/schemas/crypto-encodings.v1.schema.json"
TOKEN = "spec/schemas/chio-wire/v1/capability/token.schema.json"
# A file whose key id definition is a known key id location.
KEYS = "spec/schemas/chio-finding/v1/admission.schema.json"
GENERATOR = "spec/schemas/signed-artifact-schemas.json"
EXAMPLE = "spec/schemas/signed-artifact-examples/chio.example.v1/captured-1.json"
ARTIFACT = "chio.fincred.settlement-reliability.v1"
OVERRIDE = "/evidence/sourceCompletenessAttestations"

HEX64 = "^[0-9a-f]{64}$"
REAL_DEFS = json.loads((ROOT / ENCODINGS).read_text(encoding="utf-8"))["$defs"]
FIXTURE_DEFS = ("publicKey", "signature", "keyId", "didChio")
PATTERN = {name: REAL_DEFS[name]["pattern"] for name in FIXTURE_DEFS}
CLASSICAL_SIGNATURE = "^[0-9a-f]{128}$"


def string(pattern: str) -> dict:
    return {"type": "string", "pattern": pattern}


def encoded(name: str) -> dict:
    """A site carrying exactly the real definition's keywords."""
    return dict(REAL_DEFS[name])


def encodings() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": ENCODINGS_ID,
        "$defs": {name: encoded(name) for name in FIXTURE_DEFS},
    }


def token_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "issuer": encoded("keyId"),
            "issuerKey": encoded("publicKey"),
            "holder": encoded("didChio"),
            "signature": encoded("signature"),
            "contentDigest": string(HEX64),
            "keyid": string(HEX64),
        },
    }


def keys_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "array",
        "items": {"$ref": "#/$defs/ed25519PublicKey"},
        "$defs": {"ed25519PublicKey": string(HEX64), "digest": string(HEX64)},
    }


def generator_input() -> dict:
    fragment = {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "signerKey": string(HEX64),
                "signature": encoded("signature"),
                "checkpointDigest": string(HEX64),
            },
        },
    }
    return {
        "schema": "chio.signed-artifact-schemas.v1",
        "artifacts": [{"schema": ARTIFACT, "overrides": {OVERRIDE: fragment}}],
    }


def site(file: str, pointer: str, definition: str) -> dict:
    return {"file": file, "pointer": pointer, "def": definition}


def generator_site(pointer: str, definition: str) -> dict:
    return {"file": GENERATOR, "artifact": ARTIFACT, "override": OVERRIDE, "pointer": pointer, "def": definition}


def site_key(entry: dict) -> tuple[str, str, str, str]:
    return (entry["file"], entry.get("artifact", ""), entry.get("override", ""), entry["pointer"])


def site_map() -> dict:
    sites = [
        site(TOKEN, "/properties/issuer", "keyId"),
        site(TOKEN, "/properties/issuerKey", "publicKey"),
        site(TOKEN, "/properties/holder", "didChio"),
        site(TOKEN, "/properties/signature", "signature"),
        site(KEYS, "/$defs/ed25519PublicKey", "keyId"),
        generator_site("/items/properties/signerKey", "keyId"),
        generator_site("/items/properties/signature", "signature"),
    ]
    return {
        "version": 1,
        "encodings": ENCODINGS,
        "exempt": [{"file": TOKEN, "pointer": "/properties/keyid", "reason": "fixture identifier"}],
        "sites": sorted(sites, key=site_key),
    }


class SchemaEncodingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-schema-encodings-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        shutil.copyfile(SCRIPT, self.root / "scripts" / SCRIPT.name)
        self.write(ENCODINGS, encodings())
        self.write(TOKEN, token_schema())
        self.write(KEYS, keys_schema())
        self.write(GENERATOR, generator_input())
        self.write(SITES, site_map())
        # Not scanned: an examples body and the registry may hold anything.
        self.write(EXAMPLE, {"pattern": "^hybrid:unmapped$"})
        self.write("spec/schemas/registry.json", {"pattern": "^p256:unmapped$"})

    def write(self, rel: str, contents: object) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        # An unusual indent, so a byte-preservation test notices any reformatting.
        path.write_text(json.dumps(contents, indent=3) + "\n", encoding="utf-8")

    def read(self, rel: str) -> dict:
        return json.loads((self.root / rel).read_text(encoding="utf-8"))

    def snapshot(self) -> dict[str, bytes]:
        return {
            path.relative_to(self.root).as_posix(): path.read_bytes()
            for path in sorted(self.root.rglob("*"))
            if path.is_file()
        }

    def run_script(self, *args: str, root: Path | None = None) -> subprocess.CompletedProcess[str]:
        script = SCRIPT if root is ROOT else self.root / "scripts" / SCRIPT.name
        return subprocess.run(
            [sys.executable, "-I", str(script), *args, "--root", str(root or self.root)],
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_green(self, *args: str) -> subprocess.CompletedProcess[str]:
        result = self.run_script(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def assert_red(self, message: str, *args: str) -> subprocess.CompletedProcess[str]:
        result = self.run_script(*args)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        return result

    def edit_token(self, **properties: dict) -> None:
        schema = token_schema()
        schema["properties"].update(properties)
        self.write(TOKEN, schema)

    def test_clean_fixture_passes(self) -> None:
        result = self.assert_green()
        lines = result.stdout.splitlines()
        self.assertIn("keyId: 3", lines)
        self.assertEqual(lines[-1], "schema encodings: 7 sites in 3 files match 4 definitions")

    def test_real_tree_passes_and_reports_263_sites_in_150_files(self) -> None:
        result = self.run_script("--check", root=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.splitlines()[-1],
            "schema encodings: 263 sites in 150 files match 5 definitions",
        )

    def test_init_sites_rebuilds_the_committed_map_from_the_real_tree(self) -> None:
        shutil.rmtree(self.root / "spec")
        shutil.copytree(
            ROOT / "spec/schemas",
            self.root / "spec/schemas",
            ignore=shutil.ignore_patterns("signed-artifact-examples"),
        )
        (self.root / SITES).unlink()
        self.assert_green("--init-sites")
        self.assertEqual((self.root / SITES).read_bytes(), (ROOT / SITES).read_bytes())

    def test_mapped_site_with_different_pattern_fails(self) -> None:
        self.edit_token(issuerKey={**encoded("publicKey"), "pattern": "^pk1[.][A-Za-z0-9_-]{3456}$"})
        self.assert_red(f"{TOKEN}#/properties/issuerKey: pattern differs from definition publicKey")

    def test_mapped_site_with_different_length_fails(self) -> None:
        self.edit_token(issuerKey={**encoded("publicKey"), "maxLength": 16384})
        self.assert_red(f"{TOKEN}#/properties/issuerKey: maxLength differs from definition publicKey")

    def test_mapped_site_missing_a_length_fails(self) -> None:
        self.edit_token(issuerKey=string(PATTERN["publicKey"]))
        result = self.assert_red(f"{TOKEN}#/properties/issuerKey: minLength differs from definition publicKey")
        self.assertIn("maxLength differs from definition publicKey", result.stderr)

    def test_mapped_site_with_a_length_its_definition_lacks_fails(self) -> None:
        self.edit_token(issuer={**encoded("keyId"), "maxLength": 199})
        self.assert_red(f"{TOKEN}#/properties/issuer: maxLength differs from definition keyId")

    def test_unmapped_pk1_and_sig1_patterns_fail(self) -> None:
        self.edit_token(
            witnessKey=encoded("publicKey"),
            countersignature=string("^sig1[.][A-Za-z0-9_-]*$"),
            sealKey=string("^rpk1\\.[A-Za-z0-9_-]*$"),
        )
        result = self.assert_red(f"{TOKEN}#/properties/witnessKey: unmapped key or signature pattern")
        self.assertIn(f"{TOKEN}#/properties/countersignature: unmapped key or signature pattern", result.stderr)
        self.assertIn(f"{TOKEN}#/properties/sealKey: unmapped key or signature pattern", result.stderr)

    def test_unmapped_hybrid_pattern_fails(self) -> None:
        self.edit_token(witness=string("^hybrid:[0-9a-f]+$"))
        self.assert_red(f"{TOKEN}#/properties/witness: unmapped key or signature pattern")

    def test_unmapped_128_hex_pattern_fails(self) -> None:
        self.edit_token(countersignature=string(CLASSICAL_SIGNATURE))
        self.assert_red(f"{TOKEN}#/properties/countersignature: unmapped key or signature pattern")

    def test_unmapped_did_chio_pattern_fails(self) -> None:
        self.edit_token(beneficiary=string(PATTERN["didChio"]))
        self.assert_red(f"{TOKEN}#/properties/beneficiary: unmapped key or signature pattern")

    def test_unmapped_key_location_fails(self) -> None:
        data = site_map()
        data["sites"] = [entry for entry in data["sites"] if entry["file"] != KEYS]
        self.write(SITES, data)
        self.assert_red(f"{KEYS}#/$defs/ed25519PublicKey: unmapped site at a known key id location")

    def test_unmapped_64_hex_site_with_key_like_name_fails(self) -> None:
        self.edit_token(delegatorKeyId=string(HEX64))
        result = self.assert_red(
            f"{TOKEN}#/properties/delegatorKeyId: unmapped 64-hex site with key-like member name"
        )
        self.assertIn("a reviewer must ask whether each new 64-hex member is a key id", result.stderr)

    def test_unmapped_64_hex_array_item_uses_the_member_name(self) -> None:
        self.edit_token(witnessKeys={"type": "array", "items": string(HEX64)})
        self.assert_red("unmapped 64-hex site with key-like member name 'witnessKeys'")

    def test_exempt_64_hex_site_with_key_like_name_passes(self) -> None:
        self.edit_token(operator=string(HEX64))
        data = site_map()
        data["exempt"].append({"file": TOKEN, "pointer": "/properties/operator", "reason": "fixture"})
        self.write(SITES, data)
        self.assert_green()

    def test_exempt_entry_without_reason_fails(self) -> None:
        data = site_map()
        data["exempt"][0]["reason"] = " "
        self.write(SITES, data)
        self.assert_red(f"{TOKEN}#/properties/keyid: exempt entry has no reason")

    def test_exempt_entry_for_a_missing_site_fails(self) -> None:
        schema = token_schema()
        del schema["properties"]["keyid"]
        self.write(TOKEN, schema)
        self.assert_red(f"{TOKEN}#/properties/keyid: exempt site does not exist")

    def test_64_hex_key_typed_by_local_ref_is_not_caught(self) -> None:
        # Pins the stated limit: a key member typed through a local digest
        # definition has no inline pattern, so the gate cannot see it.
        schema = token_schema()
        schema["properties"]["signerKey"] = {"$ref": "#/$defs/sha256"}
        schema["$defs"] = {"sha256": string(HEX64)}
        self.write(TOKEN, schema)
        self.assert_green()

    def test_digest_site_is_not_flagged(self) -> None:
        self.edit_token(payloadSha256=string(HEX64), receiptDigests={"type": "array", "items": string(HEX64)})
        self.assert_green()

    def test_definition_with_extra_keyword_fails(self) -> None:
        data = encodings()
        data["$defs"]["didChio"]["format"] = "uri"
        self.write(ENCODINGS, data)
        self.assert_red('definition didChio must be exactly {"type": "string", "pattern": <string>}')

    def test_definition_with_one_length_or_inverted_lengths_fails(self) -> None:
        data = encodings()
        data["$defs"]["didChio"]["maxLength"] = 73
        data["$defs"]["keyId"].update(minLength=65, maxLength=64)
        self.write(ENCODINGS, data)
        result = self.assert_red("definition didChio must be exactly")
        self.assertIn("definition keyId must be exactly", result.stderr)

    def test_encodings_with_another_id_fails(self) -> None:
        data = encodings()
        data["$id"] = "https://chio.world/schemas/other.schema.json"
        self.write(ENCODINGS, data)
        self.assert_red(f"encodings: $id must be {ENCODINGS_ID}")

    def test_unused_definition_fails(self) -> None:
        data = encodings()
        data["$defs"]["sealPublicKey"] = string("^rpk1\\.[A-Za-z0-9_-]*[AQgw]$")
        self.write(ENCODINGS, data)
        self.assert_red("definition sealPublicKey is used by no site")

    def test_unknown_definition_fails(self) -> None:
        data = site_map()
        data["sites"][0]["def"] = "noSuchDefinition"
        self.write(SITES, data)
        self.assert_red("mapped to unknown definition noSuchDefinition")

    def test_missing_site_fails(self) -> None:
        data = site_map()
        data["sites"].append(site(TOKEN, "/properties/vanished", "publicKey"))
        data["sites"].sort(key=site_key)
        self.write(SITES, data)
        self.assert_red(f"{TOKEN}#/properties/vanished: mapped site does not exist")

    def test_mapped_site_that_is_not_a_string_fails(self) -> None:
        self.edit_token(issuer={"pattern": PATTERN["keyId"]})
        self.assert_red(f'{TOKEN}#/properties/issuer: mapped site is not "type": "string"')

    def test_unsorted_or_duplicate_map_fails(self) -> None:
        data = site_map()
        data["sites"].reverse()
        self.write(SITES, data)
        self.assert_red("site map: the sites list is not sorted by file then pointer")
        data = site_map()
        data["sites"].insert(0, dict(data["sites"][0]))
        self.write(SITES, data)
        self.assert_red("site map: the sites list has a duplicate entry")

    def test_write_is_a_no_op_on_a_clean_tree(self) -> None:
        before = self.snapshot()
        result = self.assert_green("--write")
        self.assertEqual((result.stdout, result.stderr), ("", ""))
        self.assertEqual(self.snapshot(), before)

    def test_write_with_no_edits_still_reports_unmapped_sites(self) -> None:
        self.edit_token(countersignature=string(CLASSICAL_SIGNATURE))
        before = self.snapshot()
        self.assert_red(f"{TOKEN}#/properties/countersignature: unmapped key or signature pattern", "--write")
        self.assertEqual(self.snapshot(), before)

    def test_check_writes_nothing(self) -> None:
        self.edit_token(issuerKey={**encoded("publicKey"), "pattern": "^p256:[0-9a-f]{130}$"})
        before = self.snapshot()
        self.assert_red("pattern differs from definition publicKey", "--check")
        self.assertEqual(self.snapshot(), before)

    def test_write_restamps_every_site_after_a_definition_edit_and_keeps_other_bytes(self) -> None:
        new_key_id = "^[0-9a-f]{64}:v2$"
        new_signature = "^sig2\\.[A-Za-z0-9_-]*$"
        data = encodings()
        data["$defs"]["keyId"]["pattern"] = new_key_id
        data["$defs"]["signature"]["pattern"] = new_signature
        self.write(ENCODINGS, data)
        before = self.snapshot()
        result = self.assert_green("--write")
        self.assertIn("restamped ", result.stdout)
        self.assertIn("schema encodings:", result.stdout)
        after = self.snapshot()

        def restamped(rel: str, *changes: tuple[str, str]) -> bytes:
            text = before[rel].decode("utf-8")
            for old, new in changes:
                self.assertIn(json.dumps(old), text)
                text = text.replace(json.dumps(old), json.dumps(new), 1)
            return text.encode("utf-8")

        # Each file's mapped key id comes first; its digests keep HEX64.
        self.assertEqual(after[KEYS], restamped(KEYS, (HEX64, new_key_id)))
        self.assertEqual(self.read(KEYS)["$defs"]["digest"]["pattern"], HEX64)
        self.assertEqual(
            after[TOKEN], restamped(TOKEN, (HEX64, new_key_id), (PATTERN["signature"], new_signature))
        )
        self.assertEqual(self.read(TOKEN)["properties"]["contentDigest"]["pattern"], HEX64)
        changed = sorted(rel for rel in after if after[rel] != before[rel])
        self.assertEqual(changed, sorted([KEYS, TOKEN, GENERATOR]))

    def test_write_inserts_missing_lengths_before_pattern_in_the_site_layout(self) -> None:
        self.edit_token(issuerKey=string(PATTERN["publicKey"]))
        (self.root / KEYS).write_text(
            '{"$defs": {"ed25519PublicKey": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}\n', encoding="utf-8"
        )
        data = encodings()
        data["$defs"]["keyId"].update(minLength=64, maxLength=64)
        self.write(ENCODINGS, data)
        self.assert_green("--write")
        token = (self.root / TOKEN).read_text(encoding="utf-8")
        self.assertIn(
            '"issuerKey": {\n'
            '         "type": "string",\n'
            '         "minLength": 3460,\n'
            '         "maxLength": 3460,\n'
            f'         "pattern": {json.dumps(PATTERN["publicKey"])}\n'
            "      }",
            token,
        )
        self.assertEqual(
            (self.root / KEYS).read_text(encoding="utf-8"),
            '{"$defs": {"ed25519PublicKey": {"type": "string", "minLength": 64, "maxLength": 64, '
            '"pattern": "^[0-9a-f]{64}$"}}}\n',
        )
        self.assertEqual(self.read(TOKEN)["properties"]["issuer"], {**encoded("keyId"), "minLength": 64, "maxLength": 64})

    def test_write_replaces_and_removes_lengths_in_place(self) -> None:
        text = (
            '{"properties": {\n'
            '  "issuerKey": { "type": "string", "pattern": "^p256:[0-9a-f]{130}$", "maxLength": 16384 },\n'
            '  "issuer": { "type": "string", "maxLength": 199, "pattern": "^[0-9a-f]{64}$" },\n'
            '  "signature": { "type": "string", "minLength": 1, "maxLength": 2048, '
            f'"pattern": {json.dumps(PATTERN["signature"])} }},\n'
            '  "holder": { "type": "string", "pattern": "^did:chio:[0-9a-f]{64}$", "maxLength": 73 }\n'
            "}}\n"
        )
        (self.root / TOKEN).write_text(text, encoding="utf-8")
        data = site_map()
        data["exempt"] = []
        self.write(SITES, data)
        self.assert_green("--write")
        self.assertEqual(
            (self.root / TOKEN).read_text(encoding="utf-8"),
            '{"properties": {\n'
            f'  "issuerKey": {{ "type": "string", "minLength": 3460, "pattern": {json.dumps(PATTERN["publicKey"])}, '
            '"maxLength": 3460 },\n'
            '  "issuer": { "type": "string", "pattern": "^[0-9a-f]{64}$" },\n'
            '  "signature": { "type": "string", "minLength": 6175, "maxLength": 6175, '
            f'"pattern": {json.dumps(PATTERN["signature"])} }},\n'
            '  "holder": { "type": "string", "pattern": "^did:chio:[0-9a-f]{64}$" }\n'
            "}}\n",
        )
        self.assert_green("--write")

    def test_write_restamps_override_fragment_addressed_by_artifact_id(self) -> None:
        data = generator_input()
        # A new artifact row ahead of the mapped one moves its array index.
        data["artifacts"].insert(0, {"schema": "chio.aaa.v1", "overrides": {"/x": {"type": "string"}}})
        self.write(GENERATOR, data)
        self.assert_green()
        defs = encodings()
        defs["$defs"]["keyId"]["pattern"] = "^[0-9a-f]{64}:v2$"
        self.write(ENCODINGS, defs)
        self.assert_red(
            f"{GENERATOR} artifact {ARTIFACT} override {OVERRIDE} #/items/properties/signerKey: "
            "pattern differs from definition keyId"
        )
        self.assert_green("--write")
        properties = self.read(GENERATOR)["artifacts"][1]["overrides"][OVERRIDE]["items"]["properties"]
        self.assertEqual(properties["signerKey"]["pattern"], "^[0-9a-f]{64}:v2$")
        self.assertEqual(properties["checkpointDigest"]["pattern"], HEX64)

    def test_write_restamps_both_copies_of_a_duplicate_member(self) -> None:
        text = (self.root / KEYS).read_text(encoding="utf-8")
        duplicate = text.replace(
            '"digest": {',
            '"ed25519PublicKey": {\n         "type": "string",\n         "pattern": "^[0-9a-f]{64}$"\n      },\n'
            '      "digest": {',
        )
        self.assertNotEqual(duplicate, text)
        (self.root / KEYS).write_text(duplicate, encoding="utf-8")
        self.assert_green()
        defs = encodings()
        defs["$defs"]["keyId"].update(pattern="^[0-9a-f]{64}:v2$", minLength=67, maxLength=67)
        self.write(ENCODINGS, defs)
        self.assert_green("--write")
        written = (self.root / KEYS).read_text(encoding="utf-8")
        self.assertEqual(written.count('"^[0-9a-f]{64}:v2$"'), 2)
        self.assertEqual(written.count('"minLength": 67,'), 2)
        self.assertEqual(written.count(f'"{HEX64}"'), 1)

    def test_duplicate_member_with_different_values_fails(self) -> None:
        text = (self.root / KEYS).read_text(encoding="utf-8")
        (self.root / KEYS).write_text(
            text.replace('"digest": {', '"ed25519PublicKey": {"type": "string"},\n      "digest": {'), encoding="utf-8"
        )
        self.assert_red("duplicate member 'ed25519PublicKey' with a different value")

    def test_init_sites_refuses_to_overwrite(self) -> None:
        before = (self.root / SITES).read_bytes()
        self.assert_red(f"{SITES} exists", "--init-sites")
        self.assertEqual((self.root / SITES).read_bytes(), before)

    def test_init_sites_stops_on_unknown_key_pattern(self) -> None:
        (self.root / SITES).unlink()
        self.edit_token(witness=string("^pk1\\.[A-Za-z0-9_-]+$"))
        self.assert_red(f"{TOKEN}#/properties/witness: unknown key or signature pattern", "--init-sites")
        self.assertFalse((self.root / SITES).exists())

    def test_examples_folder_is_not_scanned(self) -> None:
        self.write(EXAMPLE, {"properties": {"signature": string("^hybrid:anything$")}})
        self.assert_green()
        self.write("spec/schemas/chio-wire/v1/capability/example.schema.json", self.read(EXAMPLE))
        self.assert_red("unmapped key or signature pattern")


if __name__ == "__main__":
    unittest.main()
