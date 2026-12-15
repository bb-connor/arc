#!/usr/bin/env python3
"""Keep test-only crate features out of every non-dev dependency edge.

Reads `cargo metadata --format-version 1 --locked --all-features` output.
A feature in FORBIDDEN_FEATURES exists only so tests can reach fixtures,
fixed keys or relaxed admission. The gate fails when a normal or build
dependency edge enables such a feature, either by naming it or through
feature forwarding (`dep/feature`, `dep?/feature`, a local feature that
enables another, an optional dependency switched on by a feature). It
also fails when a non-forbidden feature of any package forwards into a
forbidden one, because a consumer that enables the innocent feature
would then pull the test-only one in.

Development dependency edges are never followed. A forbidden feature
may forward to other forbidden features: `test-support` enabling a
dependency's `test-support` is the intended shape.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path

# (package glob, feature glob). A feature is test-only when its package
# name and feature name both match one entry.
FORBIDDEN_FEATURES: tuple[tuple[str, str], ...] = (
    ("*", "test-support"),
    ("chio-core-types", "kat"),
    ("chio-core-types", "wrapper-capture"),
)

NON_DEV_KINDS = (None, "build")


def forbidden(package: str, feature: str) -> bool:
    return any(
        fnmatch.fnmatchcase(package, package_glob)
        and fnmatch.fnmatchcase(feature, feature_glob)
        for package_glob, feature_glob in FORBIDDEN_FEATURES
    )


class Graph:
    """Packages, their feature tables and their non-dev dependency edges."""

    def __init__(self, metadata: dict) -> None:
        self.packages = {entry["id"]: entry for entry in metadata["packages"]}
        resolve = metadata.get("resolve") or {}
        # dep key (rename or name) -> (package id, declarations) per package.
        self.deps: dict[str, dict[str, tuple[str, list[dict]]]] = {}
        for node in resolve.get("nodes", []):
            package = self.packages.get(node["id"])
            if package is None:
                continue
            by_key: dict[str, tuple[str, list[dict]]] = {}
            for dep in node.get("deps", []):
                kinds = {kind.get("kind") for kind in dep.get("dep_kinds", [])}
                if not kinds.intersection(NON_DEV_KINDS):
                    continue
                target = self.packages.get(dep["pkg"])
                if target is None:
                    continue
                declarations = [
                    declaration
                    for declaration in package.get("dependencies", [])
                    if declaration.get("kind") in NON_DEV_KINDS
                    and declaration["name"] == target["name"]
                    and _extern_name(declaration) == dep["name"]
                ]
                if not declarations:
                    continue
                key = declarations[0].get("rename") or declarations[0]["name"]
                by_key[key] = (dep["pkg"], declarations)
            self.deps[node["id"]] = by_key

    def name(self, package_id: str) -> str:
        return self.packages[package_id]["name"]

    def closure(self, package_id: str, features: list[str]) -> list[tuple[str, str, list[str]]]:
        """Every (package id, feature, path) that enabling `features` on
        `package_id` turns on, following only non-dev edges."""
        reached: dict[tuple[str, str], list[str]] = {}
        stack = [(package_id, feature, [f"{self.name(package_id)}[{feature}]"]) for feature in features]
        while stack:
            current, feature, path = stack.pop()
            if (current, feature) in reached:
                continue
            reached[(current, feature)] = path
            table = self.packages[current].get("features", {})
            deps = self.deps.get(current, {})
            if feature not in table:
                # An optional dependency's implicit feature.
                if feature in deps:
                    stack.extend(self._enable_dep(deps[feature], path))
                continue
            for item in table[feature]:
                if item.startswith("dep:"):
                    entry = deps.get(item[4:])
                    if entry is not None:
                        stack.extend(self._enable_dep(entry, path))
                elif "/" in item:
                    dep_key, dep_feature = item.split("/", 1)
                    weak = dep_key.endswith("?")
                    dep_key = dep_key.rstrip("?")
                    entry = deps.get(dep_key)
                    if entry is None:
                        continue
                    if not weak:
                        stack.extend(self._enable_dep(entry, path))
                    target_name = self.name(entry[0])
                    stack.append(
                        (entry[0], dep_feature, path + [f"{target_name}[{dep_feature}]"])
                    )
                else:
                    stack.append(
                        (current, item, path + [f"{self.name(current)}[{item}]"])
                    )
        return [(package, feature, path) for (package, feature), path in reached.items()]

    def edge_closure(
        self, entry: tuple[str, list[dict]], owner: str
    ) -> list[tuple[str, str, list[str]]]:
        """Every feature a non-dev dependency declaration turns on."""
        reached: list[tuple[str, str, list[str]]] = []
        for target, feature, _ in self._enable_dep(entry, [owner]):
            for item in self.closure(target, [feature]):
                reached.append((item[0], item[1], [owner] + item[2]))
        return reached

    def _enable_dep(
        self, entry: tuple[str, list[dict]], path: list[str]
    ) -> list[tuple[str, str, list[str]]]:
        target, declarations = entry
        target_name = self.name(target)
        enabled: list[tuple[str, str, list[str]]] = []
        for declaration in declarations:
            features = list(declaration.get("features", []))
            if declaration.get("uses_default_features", True):
                features.append("default")
            enabled.extend(
                (target, feature, path + [f"{target_name}[{feature}]"]) for feature in features
            )
        return enabled


def _extern_name(declaration: dict) -> str:
    return (declaration.get("rename") or declaration["name"]).replace("-", "_")


def check(metadata: dict) -> list[str]:
    graph = Graph(metadata)
    errors: set[str] = set()
    workspace = set(metadata.get("workspace_members", graph.packages))
    for package_id in sorted(workspace):
        if package_id not in graph.packages:
            continue
        package = graph.packages[package_id]
        name = package["name"]
        # Non-dev edges declared by workspace packages.
        for _, entry in sorted(graph.deps.get(package_id, {}).items()):
            for target, feature, path in graph.edge_closure(entry, name):
                if forbidden(graph.name(target), feature):
                    errors.add(
                        f"non-dev dependency edge enables test-only feature "
                        f"{graph.name(target)}/{feature}: {' -> '.join(path)}"
                    )
        # Innocent features that forward into a test-only one.
        for feature in sorted(package.get("features", {})):
            if forbidden(name, feature):
                continue
            for target, reached, path in graph.closure(package_id, [feature]):
                if forbidden(graph.name(target), reached):
                    errors.add(
                        f"feature {name}/{feature} forwards into test-only feature "
                        f"{graph.name(target)}/{reached}: {' -> '.join(path)}"
                    )
    return sorted(errors)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, required=True)
    args = parser.parse_args()
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    errors = check(metadata)
    for error in errors:
        print(f"check-test-only-features: {error}", file=sys.stderr)
    if errors:
        return 1
    print("check-test-only-features: no non-dev edge enables a test-only feature")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
