#!/usr/bin/env python3
"""Self-test for scripts/check-release-inputs.sh."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check-release-inputs.sh"


def releases(m08: bool = True) -> str:
    return "m08_internal_readiness_draft: draft\n" if m08 else ""


class ReleaseInputsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-release-inputs-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.git("init", "-q", "--initial-branch=main")
        (self.repo / "scripts").mkdir()
        shutil.copy2(SCRIPT, self.repo / "scripts" / SCRIPT.name)
        self.track("releases.toml", releases())

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def track(self, rel: str, text: str) -> None:
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.git("add", "--", rel)

    def run_check(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "scripts/check-release-inputs.sh"],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_red(self, message: str) -> None:
        result = self.run_check()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stderr.strip().splitlines()[0], message)

    def test_green(self) -> None:
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "release input inventory clean")

    def test_green_untracked_artifacts_are_ignored(self) -> None:
        path = self.repo / "sdks/typescript/chio-ts/dist/index.js"
        path.parent.mkdir(parents=True)
        path.write_text("x", encoding="utf-8")
        self.assertEqual(self.run_check().returncode, 0)

    def test_red_tracked_generated_or_cache_artifacts(self) -> None:
        for rel in (
            "pkg/__pycache__/mod.cpython-312.pyc",
            "pkg/mod.pyc",
            "pkg/mod.pyo",
            "pkg/mod.pyd",
            "sdks/python/chio-py/build/lib/x.py",
            "sdks/python/chio-py/src/chio.egg-info",
            "sdks/python/chio-py/src/chio.egg-info/PKG-INFO",
            "sdks/typescript/chio-ts/dist/index.js",
            "sdks/typescript/chio-ts/node_modules/x/index.js",
            "crates/products/chio-cli/dashboard/dist/app.js",
            "crates/products/chio-cli/dashboard/node_modules/x.js",
            "tests/conformance/results/generated/r.json",
            "tests/conformance/reports/generated/r.md",
        ):
            with self.subTest(rel):
                self.track(rel, "x")
                result = self.run_check()
                self.assertEqual(result.returncode, 1)
                self.assertEqual(
                    result.stderr.strip().splitlines(),
                    ["tracked generated or cache artifacts must not be part of release inputs:", f"  {rel}"],
                )
                self.git("rm", "-q", "--cached", "--", rel)
                (self.repo / rel).unlink()

    def test_red_missing_m08_key(self) -> None:
        self.track("releases.toml", releases(m08=False))
        self.assert_red("release-audit evidence must use the m08_internal_readiness_draft key")


if __name__ == "__main__":
    unittest.main()
