#!/usr/bin/env python3
"""Self-test for scripts/check-test-only-features.py over synthetic metadata."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check-test-only-features.py"
SPEC = importlib.util.spec_from_file_location("check_test_only_features", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def dependency(
    name: str,
    kind: str | None = None,
    features: tuple[str, ...] = (),
    optional: bool = False,
    default: bool = True,
    rename: str | None = None,
) -> dict:
    return {
        "name": name,
        "kind": kind,
        "features": list(features),
        "optional": optional,
        "uses_default_features": default,
        "rename": rename,
    }


class Workspace:
    """Builds cargo metadata with packages, feature tables and edges."""

    def __init__(self) -> None:
        self.packages: dict[str, dict] = {}

    def package(self, name: str, features: dict[str, list[str]] | None = None) -> "Workspace":
        self.packages[name] = {
            "id": f"{name} 0.1.0",
            "name": name,
            "features": features or {},
            "dependencies": [],
        }
        return self

    def depend(self, owner: str, declaration: dict) -> "Workspace":
        self.packages[owner]["dependencies"].append(declaration)
        return self

    def metadata(self) -> dict:
        nodes = []
        for package in self.packages.values():
            deps: dict[str, dict] = {}
            for declaration in package["dependencies"]:
                extern = (declaration["rename"] or declaration["name"]).replace("-", "_")
                entry = deps.setdefault(
                    extern,
                    {
                        "name": extern,
                        "pkg": self.packages[declaration["name"]]["id"],
                        "dep_kinds": [],
                    },
                )
                entry["dep_kinds"].append({"kind": declaration["kind"], "target": None})
            nodes.append({"id": package["id"], "deps": list(deps.values())})
        return {
            "packages": list(self.packages.values()),
            "workspace_members": [package["id"] for package in self.packages.values()],
            "resolve": {"nodes": nodes},
        }


def kernel_workspace() -> Workspace:
    return (
        Workspace()
        .package("chio-kernel", {"default": [], "test-support": [], "audit": []})
        .package("chio-core-types", {"default": [], "kat": [], "std": []})
        .package("chio-harness", {"default": []})
    )


class TestOnlyFeatureTests(unittest.TestCase):
    def assert_clean(self, workspace: Workspace) -> None:
        self.assertEqual(GATE.check(workspace.metadata()), [])

    def assert_refused(self, workspace: Workspace, *needles: str) -> list[str]:
        errors = GATE.check(workspace.metadata())
        self.assertTrue(errors, "expected the gate to refuse")
        joined = "\n".join(errors)
        for needle in needles:
            self.assertIn(needle, joined)
        return errors

    def test_dev_dependency_may_enable_test_support(self) -> None:
        workspace = kernel_workspace().depend(
            "chio-harness", dependency("chio-kernel", kind="dev", features=("test-support",))
        )
        self.assert_clean(workspace)

    def test_normal_dependency_enabling_test_support_is_refused(self) -> None:
        workspace = kernel_workspace().depend(
            "chio-harness", dependency("chio-kernel", features=("test-support",))
        )
        self.assert_refused(
            workspace, "chio-kernel/test-support", "chio-harness -> chio-kernel[test-support]"
        )

    def test_build_dependency_enabling_test_support_is_refused(self) -> None:
        workspace = kernel_workspace().depend(
            "chio-harness", dependency("chio-kernel", kind="build", features=("test-support",))
        )
        self.assert_refused(workspace, "chio-kernel/test-support")

    def test_same_dependency_as_dev_and_normal_only_counts_the_normal_edge(self) -> None:
        workspace = (
            kernel_workspace()
            .depend("chio-harness", dependency("chio-kernel", features=("audit",)))
            .depend("chio-harness", dependency("chio-kernel", kind="dev", features=("test-support",)))
        )
        self.assert_clean(workspace)

    def test_test_support_on_any_crate_is_refused(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-federation", {"test-support": []})
            .depend("chio-harness", dependency("chio-federation", features=("test-support",)))
        )
        self.assert_refused(workspace, "chio-federation/test-support")

    def test_core_types_kat_on_a_normal_edge_is_refused(self) -> None:
        workspace = kernel_workspace().depend(
            "chio-harness", dependency("chio-core-types", features=("kat",))
        )
        self.assert_refused(workspace, "chio-core-types/kat")

    def test_core_types_wrapper_capture_on_a_normal_edge_is_refused(self) -> None:
        workspace = (
            Workspace()
            .package("chio-core-types", {"default": [], "wrapper-capture": []})
            .package("chio-harness", {"default": []})
            .depend("chio-harness", dependency("chio-core-types", features=("wrapper-capture",)))
        )
        self.assert_refused(workspace, "chio-core-types/wrapper-capture")

    def test_core_types_kat_on_a_dev_edge_is_allowed(self) -> None:
        workspace = kernel_workspace().depend(
            "chio-harness", dependency("chio-core-types", kind="dev", features=("kat",))
        )
        self.assert_clean(workspace)

    def test_kat_on_another_crate_is_not_test_only(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-other", {"kat": []})
            .depend("chio-harness", dependency("chio-other", features=("kat",)))
        )
        self.assert_clean(workspace)

    def test_default_feature_forwarding_into_test_support_is_refused(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-middle", {"default": ["chio-kernel/test-support"]})
            .depend("chio-middle", dependency("chio-kernel"))
            .depend("chio-harness", dependency("chio-middle"))
        )
        self.assert_refused(
            workspace,
            "chio-harness -> chio-middle[default] -> chio-kernel[test-support]",
            "feature chio-middle/default forwards into test-only feature chio-kernel/test-support",
        )

    def test_default_features_off_skips_the_default_forward(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-middle", {"default": ["chio-kernel/test-support"], "lean": []})
            .depend("chio-middle", dependency("chio-kernel"))
            .depend("chio-harness", dependency("chio-middle", default=False, features=("lean",)))
        )
        errors = GATE.check(workspace.metadata())
        # The edge itself is clean; only the forwarding default feature is reported.
        self.assertTrue(errors)
        self.assertFalse(any(error.startswith("non-dev") for error in errors))

    def test_transitive_local_feature_chain_is_followed(self) -> None:
        workspace = (
            kernel_workspace()
            .package(
                "chio-middle",
                {"fixtures": ["chio-kernel?/test-support"], "extra": ["fixtures"], "test-support": []},
            )
            .depend("chio-middle", dependency("chio-kernel", optional=True))
            .depend("chio-harness", dependency("chio-middle", features=("extra",)))
        )
        self.assert_refused(
            workspace,
            "chio-harness -> chio-middle[extra] -> chio-middle[fixtures] -> chio-kernel[test-support]",
        )

    def test_optional_dependency_declaration_features_are_followed(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-middle", {"replay": ["dep:kernel"]})
            .depend(
                "chio-middle",
                dependency("chio-kernel", optional=True, features=("test-support",), rename="kernel"),
            )
            .depend("chio-harness", dependency("chio-middle", features=("replay",)))
        )
        self.assert_refused(workspace, "chio-middle[replay] -> chio-kernel[test-support]")

    def test_test_support_forwarding_to_test_support_is_allowed(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-middle", {"test-support": ["chio-kernel/test-support"]})
            .depend("chio-middle", dependency("chio-kernel"))
            .depend("chio-harness", dependency("chio-middle"))
            .depend("chio-harness", dependency("chio-middle", kind="dev", features=("test-support",)))
        )
        self.assert_clean(workspace)

    def test_forwarding_through_a_dev_only_dependency_is_ignored(self) -> None:
        workspace = (
            kernel_workspace()
            .package("chio-middle", {"bench": ["chio-kernel/test-support"]})
            .depend("chio-middle", dependency("chio-kernel", kind="dev"))
            .depend("chio-harness", dependency("chio-middle", features=("bench",)))
        )
        self.assert_clean(workspace)

    def test_forbidden_list_is_data(self) -> None:
        self.assertIn(("*", "test-support"), GATE.FORBIDDEN_FEATURES)
        self.assertIn(("chio-core-types", "kat"), GATE.FORBIDDEN_FEATURES)
        self.assertIn(("chio-core-types", "wrapper-capture"), GATE.FORBIDDEN_FEATURES)
        self.assertTrue(GATE.forbidden("anything", "test-support"))
        self.assertFalse(GATE.forbidden("chio-kernel", "admission-test-support"))

    def test_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="chio-test-only-features-") as temp:
            clean = Path(temp) / "clean.json"
            dirty = Path(temp) / "dirty.json"
            clean.write_text(json.dumps(kernel_workspace().metadata()), encoding="utf-8")
            dirty.write_text(
                json.dumps(
                    kernel_workspace()
                    .depend("chio-harness", dependency("chio-kernel", features=("test-support",)))
                    .metadata()
                ),
                encoding="utf-8",
            )
            ok = subprocess.run(
                [sys.executable, str(SCRIPT), "--metadata", str(clean)],
                capture_output=True,
                text=True,
                check=False,
            )
            bad = subprocess.run(
                [sys.executable, str(SCRIPT), "--metadata", str(dirty)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("chio-kernel/test-support", bad.stderr)


if __name__ == "__main__":
    unittest.main()
