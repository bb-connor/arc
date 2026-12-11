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
ENCODINGS = "spec/schemas/chio-crypto/v1/encodings.schema.json"
ENCODINGS_ID = "https://chio.world/schemas/chio-crypto/v1/encodings.schema.json"
TOKEN = "spec/schemas/chio-wire/v1/capability/token.schema.json"
ROSTER = "spec/schemas/chio-frost/v1/roster.schema.json"
GENERATOR = "spec/schemas/signed-artifact-schemas.json"
EXAMPLE = "spec/schemas/signed-artifact-examples/chio.example.v1/captured-1.json"
ARTIFACT = "chio.fincred.settlement-reliability.v1"
OVERRIDE = "/evidence/sourceCompletenessAttestations"

HEX64 = "^[0-9a-f]{64}$"
REAL_DEFS = json.loads((ROOT / ENCODINGS).read_text(encoding="utf-8"))["$defs"]
FIXTURE_DEFS = ("publicKey", "signature", "ed25519PublicKey", "ed25519Signature", "didChio")
PATTERN = {name: REAL_DEFS[name]["pattern"] for name in FIXTURE_DEFS}


def string(pattern: str) -> dict:
    return {"type": "string", "pattern": pattern}


def encodings() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": ENCODINGS_ID,
        "$defs": {name: string(PATTERN[name]) for name in FIXTURE_DEFS},
    }


def token_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "issuer": string(PATTERN["publicKey"]),
            "subject": string(PATTERN["didChio"]),
            "signature": string(PATTERN["signature"]),
            "contentDigest": string(HEX64),
            "keyid": string(HEX64),
        },
    }


def roster_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "array",
        "items": {"$ref": "#/$defs/key"},
        "$defs": {"key": string(HEX64), "digest": string(HEX64)},
    }


def generator_input() -> dict:
    fragment = {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "signerKey": string(HEX64),
                "signature": string(PATTERN["ed25519Signature"]),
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
        site(TOKEN, "/properties/issuer", "publicKey"),
        site(TOKEN, "/properties/subject", "didChio"),
        site(TOKEN, "/properties/signature", "signature"),
        site(ROSTER, "/$defs/key", "ed25519PublicKey"),
        generator_site("/items/properties/signerKey", "ed25519PublicKey"),
        generator_site("/items/properties/signature", "ed25519Signature"),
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
        self.write(ROSTER, roster_schema())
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
        self.assertIn("ed25519PublicKey: 2", lines)
        self.assertEqual(lines[-1], "schema encodings: 6 sites in 3 files match 5 definitions")

    def test_real_tree_passes_and_reports_261_sites_in_148_files(self) -> None:
        result = self.run_script("--check", root=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.splitlines()[-1],
            "schema encodings: 261 sites in 148 files match 19 definitions",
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
        self.edit_token(issuer=string(PATTERN["publicKey"].replace("{3904}", "{3905}")))
        self.assert_red(f"{TOKEN}#/properties/issuer: pattern differs from definition publicKey")

    def test_unmapped_hybrid_pattern_fails(self) -> None:
        self.edit_token(witness=string("^hybrid:[0-9a-f]+$"))
        self.assert_red(f"{TOKEN}#/properties/witness: unmapped key or signature pattern")

    def test_unmapped_128_hex_pattern_fails(self) -> None:
        self.edit_token(countersignature=string(PATTERN["ed25519Signature"]))
        self.assert_red(f"{TOKEN}#/properties/countersignature: unmapped key or signature pattern")

    def test_unmapped_did_chio_pattern_fails(self) -> None:
        self.edit_token(holder=string(PATTERN["didChio"]))
        self.assert_red(f"{TOKEN}#/properties/holder: unmapped key or signature pattern")

    def test_unmapped_key_location_fails(self) -> None:
        data = site_map()
        data["sites"] = [entry for entry in data["sites"] if entry["file"] != ROSTER]
        self.write(SITES, data)
        self.assert_red(f"{ROSTER}#/$defs/key: unmapped site at a known key location")

    def test_unmapped_64_hex_site_with_key_like_name_fails(self) -> None:
        self.edit_token(delegatorKeyId=string(HEX64))
        result = self.assert_red(
            f"{TOKEN}#/properties/delegatorKeyId: unmapped 64-hex site with key-like member name"
        )
        self.assertIn("a reviewer must ask whether each new 64-hex member is a key", result.stderr)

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
        data["$defs"]["didChio"]["maxLength"] = 73
        self.write(ENCODINGS, data)
        self.assert_red('definition didChio must be exactly {"type": "string", "pattern": <string>}')

    def test_encodings_with_another_id_fails(self) -> None:
        data = encodings()
        data["$id"] = "https://chio.world/schemas/other.schema.json"
        self.write(ENCODINGS, data)
        self.assert_red(f"encodings: $id must be {ENCODINGS_ID}")

    def test_unused_definition_fails(self) -> None:
        data = encodings()
        data["$defs"]["ed25519PublicKeyAnyCase"] = string("^[0-9a-fA-F]{64}$")
        self.write(ENCODINGS, data)
        self.assert_red("definition ed25519PublicKeyAnyCase is used by no site")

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
        self.edit_token(issuer={"pattern": PATTERN["publicKey"]})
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
        self.assert_green("--write")
        self.assertEqual(self.snapshot(), before)

    def test_check_writes_nothing(self) -> None:
        self.edit_token(issuer=string("^p256:[0-9a-f]{130}$"))
        before = self.snapshot()
        self.assert_red("pattern differs from definition publicKey", "--check")
        self.assertEqual(self.snapshot(), before)

    def test_write_restamps_every_site_after_a_definition_edit_and_keeps_other_bytes(self) -> None:
        new_key = "^pk1\\.[0-9a-f]{64}$"
        new_signature = "^(sig1\\.[0-9a-f]{128}|hybrid:.+\\+mldsa65)$"
        data = encodings()
        data["$defs"]["ed25519PublicKey"]["pattern"] = new_key
        data["$defs"]["signature"]["pattern"] = new_signature
        self.write(ENCODINGS, data)
        before = self.snapshot()
        self.assert_green("--write")
        after = self.snapshot()

        def restamped(rel: str, old: str, new: str) -> bytes:
            text = before[rel].decode("utf-8")
            self.assertIn(json.dumps(old), text)
            return text.replace(json.dumps(old), json.dumps(new), 1).encode("utf-8")

        # The roster's mapped key comes first; its digest definition keeps HEX64.
        self.assertEqual(after[ROSTER], restamped(ROSTER, HEX64, new_key))
        self.assertEqual(self.read(ROSTER)["$defs"]["digest"]["pattern"], HEX64)
        self.assertEqual(after[TOKEN], restamped(TOKEN, PATTERN["signature"], new_signature))
        self.assertEqual(self.read(TOKEN)["properties"]["contentDigest"]["pattern"], HEX64)
        changed = sorted(rel for rel in after if after[rel] != before[rel])
        self.assertEqual(changed, sorted([ROSTER, TOKEN, GENERATOR]))

    def test_write_restamps_override_fragment_addressed_by_artifact_id(self) -> None:
        data = generator_input()
        # A new artifact row ahead of the mapped one moves its array index.
        data["artifacts"].insert(0, {"schema": "chio.aaa.v1", "overrides": {"/x": {"type": "string"}}})
        self.write(GENERATOR, data)
        self.assert_green()
        defs = encodings()
        defs["$defs"]["ed25519PublicKey"]["pattern"] = "^pk1\\.[0-9a-f]{64}$"
        self.write(ENCODINGS, defs)
        self.assert_red(
            f"{GENERATOR} artifact {ARTIFACT} override {OVERRIDE} #/items/properties/signerKey: "
            "pattern differs from definition ed25519PublicKey"
        )
        self.assert_green("--write")
        properties = self.read(GENERATOR)["artifacts"][1]["overrides"][OVERRIDE]["items"]["properties"]
        self.assertEqual(properties["signerKey"]["pattern"], "^pk1\\.[0-9a-f]{64}$")
        self.assertEqual(properties["checkpointDigest"]["pattern"], HEX64)

    def test_write_restamps_both_copies_of_a_duplicate_member(self) -> None:
        text = (self.root / ROSTER).read_text(encoding="utf-8")
        duplicate = text.replace(
            '"digest": {',
            '"key": {\n         "type": "string",\n         "pattern": "^[0-9a-f]{64}$"\n      },\n      "digest": {',
        )
        self.assertNotEqual(duplicate, text)
        (self.root / ROSTER).write_text(duplicate, encoding="utf-8")
        self.assert_green()
        defs = encodings()
        defs["$defs"]["ed25519PublicKey"]["pattern"] = "^pk1\\.[0-9a-f]{64}$"
        self.write(ENCODINGS, defs)
        self.assert_green("--write")
        written = (self.root / ROSTER).read_text(encoding="utf-8")
        self.assertEqual(written.count('"^pk1\\\\.[0-9a-f]{64}$"'), 2)
        self.assertEqual(written.count(f'"{HEX64}"'), 1)

    def test_duplicate_member_with_different_values_fails(self) -> None:
        text = (self.root / ROSTER).read_text(encoding="utf-8")
        (self.root / ROSTER).write_text(
            text.replace('"digest": {', '"key": {"type": "string"},\n      "digest": {'), encoding="utf-8"
        )
        self.assert_red("duplicate member 'key' with a different value")

    def test_init_sites_refuses_to_overwrite(self) -> None:
        before = (self.root / SITES).read_bytes()
        self.assert_red(f"{SITES} exists", "--init-sites")
        self.assertEqual((self.root / SITES).read_bytes(), before)

    def test_init_sites_stops_on_unknown_key_pattern(self) -> None:
        (self.root / SITES).unlink()
        self.edit_token(witness=string("^hybrid:[0-9a-f]+$"))
        self.assert_red(f"{TOKEN}#/properties/witness: unknown key or signature pattern", "--init-sites")
        self.assertFalse((self.root / SITES).exists())

    def test_examples_folder_is_not_scanned(self) -> None:
        self.write(EXAMPLE, {"properties": {"signature": string("^hybrid:anything$")}})
        self.assert_green()
        self.write("spec/schemas/chio-wire/v1/capability/example.schema.json", self.read(EXAMPLE))
        self.assert_red("unmapped key or signature pattern")


if __name__ == "__main__":
    unittest.main()
