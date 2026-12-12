#!/usr/bin/env python3
"""Self-test for scripts/check-pq-bans.py. Feeds saved cargo-deny JSON; needs no cargo."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/check-pq-bans.py"
SUPPORT = (
    SCRIPT,
    "scripts/pq_gate_common.py",
    "spec/security/chio-classical-boundary-register.v1.json",
)
CONFIG = "ci-gates/pq-bans.toml"

BASE = """[graph]
all-features = true

[bans]
multiple-versions = "allow"
wildcards = "allow"

[[bans.deny]]
name = "ed25519-dalek"
version = "<3"

[[bans.deny]]
name = "ed25519-dalek"
version = ">=3.0.0-rc.0"
wrappers = [
    "iroh",       # iroh-endpoint-ed25519
    "iroh-base",  # iroh-endpoint-ed25519
]

[[bans.deny]]
name = "p256"
version = ">=0.13"
wrappers = [
    "chio-custody-hw",  # webauthn-es256 dev-only
]

[[bans.deny]]
name = "openssl"
wrappers = [
    "webauthn-rs-core",  # webauthn-es256
]
"""
REST = ("p384", "frost-ed25519", "frost-core", "frost-rerandomized", "ring",
        "bls12_381_plus", "x25519-dalek", "bls12_381", "hpke", "ml-kem")


def config_text(base: str = BASE, rest: tuple[str, ...] = REST) -> str:
    return base + "".join(f'\n[[bans.deny]]\nname = "{name}"\n' for name in rest)


def summary(errors: int = 0) -> str:
    return json.dumps({"fields": {"bans": {"errors": errors, "helps": 0, "notes": 0, "warnings": 0}},
                       "type": "summary"})


def unused(line: int, name: str) -> str:
    return json.dumps({"fields": {"code": "unused-wrapper", "graphs": [],
                                  "labels": [{"column": 6, "line": line, "message": "unmatched wrapper", "span": name}],
                                  "message": "wrapper for banned crate was not encountered", "severity": "warning"},
                       "type": "diagnostic"})


def banned(crate: str, parent: str) -> list[str]:
    unmatched = {"fields": {"code": "unmatched-wrapper", "graphs": [], "labels": [],
                            "message": f"direct parent '{parent} = 1.0.0' of banned crate '{crate} = 1.0.0' "
                                       "was not marked as a wrapper",
                            "severity": "warning"}, "type": "diagnostic"}
    error = {"fields": {"code": "banned", "graphs": [], "labels": [],
                        "message": f"crate '{crate} = 1.0.0' is explicitly banned", "severity": "error"},
             "type": "diagnostic"}
    return [json.dumps(unmatched), json.dumps(error)]


class PqBansGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-pq-bans-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for rel in SUPPORT:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        self.config(config_text())

    def config(self, text: str) -> None:
        path = self.root / CONFIG
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.text = text

    def line_of(self, needle: str) -> int:
        for number, line in enumerate(self.text.splitlines(), start=1):
            if needle in line:
                return number
        raise AssertionError(needle)

    def run_gate(self, mode: str, all_lines: list[str] | None = None,
                 runtime_lines: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        dev = self.line_of('"chio-custody-hw"')
        all_lines = [summary()] if all_lines is None else all_lines
        runtime_lines = [unused(dev, "chio-custody-hw"), summary()] if runtime_lines is None else runtime_lines
        (self.root / "all.json").write_text("\n".join(all_lines) + "\n", encoding="utf-8")
        (self.root / "runtime.json").write_text("\n".join(runtime_lines) + "\n", encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, "--mode", mode,
             "--all-json", "all.json", "--runtime-json", "runtime.json"],
            cwd=self.root, capture_output=True, text=True, check=False,
        )

    def test_clean_graph_passes_every_mode_without_cutover(self) -> None:
        for mode in ("report", "ratchet", "enforce"):
            result = self.run_gate(mode)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("check-pq-bans: mode=enforce new=0 stale=0 cutover=0", result.stdout)

    def test_unused_wrapper_is_stale_and_unmatched_wrapper_is_new(self) -> None:
        # cargo-deny 0.19.4: unused-wrapper names a listed wrapper that reaches
        # no banned crate; unmatched-wrapper names a direct parent that is not
        # listed, and comes with the banned error.
        line = self.line_of('"iroh-base"')
        dev = self.line_of('"chio-custody-hw"')
        result = self.run_gate(
            "report",
            [unused(line, "iroh-base"), *banned("ring", "rustls"), summary(1)],
            [unused(line, "iroh-base"), unused(dev, "chio-custody-hw"), summary()],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"stale: unused-wrapper: ed25519-dalek >=3.0.0-rc.0 wrapper iroh-base "
                      f"(iroh-endpoint-ed25519, line {line})", result.stdout)
        self.assertIn("new: all-edges: unmatched-wrapper: direct parent 'rustls = 1.0.0'", result.stdout)
        self.assertIn("new: all-edges: banned: crate 'ring = 1.0.0' is explicitly banned", result.stdout)
        self.assertIn("new=2 stale=1", result.stdout)

    def test_report_mode_exits_zero_with_stale_and_banned_findings(self) -> None:
        line = self.line_of('"iroh"')
        result = self.run_gate("report", [unused(line, "iroh"), *banned("hpke", "seal"), summary(1)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("new=2 stale=1", result.stdout)

    def test_ratchet_fails_on_a_stale_wrapper(self) -> None:
        line = self.line_of('"webauthn-rs-core"')
        result = self.run_gate("ratchet", [unused(line, "webauthn-rs-core"), summary()])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("new=0 stale=1", result.stdout)

    def test_banned_error_is_reported_and_fails_only_in_ratchet_and_enforce(self) -> None:
        lines = [*banned("x25519-dalek", "chio-seal"), summary(1)]
        self.assertEqual(self.run_gate("report", lines).returncode, 0)
        self.assertEqual(self.run_gate("ratchet", lines).returncode, 1)
        result = self.run_gate("enforce", lines)
        self.assertEqual(result.returncode, 1)
        self.assertIn("banned: crate 'x25519-dalek = 1.0.0' is explicitly banned", result.stdout)

    def test_dev_only_tags_must_equal_wrappers_unused_without_dev(self) -> None:
        dev = self.line_of('"chio-custody-hw"')
        iroh = self.line_of('"iroh"')
        # A wrapper unused only without dev-dependencies but not tagged dev-only.
        result = self.run_gate("ratchet", runtime_lines=[unused(dev, "chio-custody-hw"), unused(iroh, "iroh"), summary()])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("stale: dev-only edge not tagged dev-only: ed25519-dalek >=3.0.0-rc.0 wrapper iroh", result.stdout)
        # A wrapper tagged dev-only that the runtime graph still uses.
        result = self.run_gate("ratchet", runtime_lines=[summary()])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("stale: tagged dev-only but not a dev-only edge: p256 >=0.13 wrapper chio-custody-hw", result.stdout)
        # A dev-only wrapper unused in both passes is stale twice.
        result = self.run_gate("ratchet", [unused(dev, "chio-custody-hw"), summary()])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("new=0 stale=2", result.stdout)

    def test_wrapper_without_tag_comment_is_exit_2(self) -> None:
        self.config(config_text(BASE.replace('"iroh-base",  # iroh-endpoint-ed25519', '"iroh-base",')))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("comment", result.stderr)
        self.config(config_text(BASE.replace('wrappers = [\n    "webauthn-rs-core",  # webauthn-es256\n]',
                                             'wrappers = ["webauthn-rs-core"]')))
        self.assertEqual(self.run_gate("report").returncode, 2)

    def test_unknown_tag_is_exit_2(self) -> None:
        self.config(config_text(BASE.replace("# webauthn-es256 dev-only", "# passkeys dev-only")))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("unknown tag", result.stderr)

    def test_ban_list_must_equal_the_fixed_names(self) -> None:
        self.config(config_text(rest=tuple(name for name in REST if name != "hpke")))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("missing ['hpke']", result.stderr)
        self.config(config_text(rest=(*REST, "serde")))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("extra ['serde']", result.stderr)

    def test_ed25519_dalek_and_p256_need_a_version_and_star_is_rejected(self) -> None:
        self.config(config_text(BASE.replace('name = "p256"\nversion = ">=0.13"\n', 'name = "p256"\n')))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("p256 needs a version", result.stderr)
        self.config(config_text(BASE.replace('name = "ed25519-dalek"\nversion = "<3"\n', 'name = "ed25519-dalek"\n')))
        self.assertEqual(self.run_gate("report").returncode, 2)
        self.config(config_text(BASE.replace('name = "openssl"\n', 'name = "openssl"\nversion = "*"\n')))
        result = self.run_gate("report")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("never use '*'", result.stderr)

    def test_enforce_fails_while_a_cutover_wrapper_remains(self) -> None:
        self.config(config_text(BASE.replace('"iroh-base",  # iroh-endpoint-ed25519', '"iroh-base",  # cutover')))
        self.assertEqual(self.run_gate("ratchet").returncode, 0)
        result = self.run_gate("enforce")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("new=0 stale=0 cutover=1", result.stdout)

    def test_output_without_a_summary_is_exit_2(self) -> None:
        result = self.run_gate("report", ["error: failed to fetch the advisory database"])
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("no bans summary", result.stderr)


if __name__ == "__main__":
    unittest.main()
