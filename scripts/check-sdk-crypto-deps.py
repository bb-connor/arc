#!/usr/bin/env python3
"""List classical-crypto libraries that SDK manifests depend on directly.

Manifests: tracked package.json, pyproject.toml, go.mod, Cargo.toml,
build.gradle.kts, *.csproj, Package.swift, conanfile.py, vcpkg.json and
CMakeLists.txt files under sdks/.

Classes: `denied` (classical-only libraries) and `review` (general libraries
that carry both classical and suite algorithms). Packages in neither list are
ignored.

Allowlist: scripts/sdk-crypto-deps-allowlist.tsv,
`path ecosystem package class tag`. The tag is a register tag, `suite` (a
review library used for ML-DSA-87 or SLH-DSA) or `cutover`. `enforce` fails
on any denied row and on any cutover row.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "pq_gate_common", Path(__file__).resolve().with_name("pq_gate_common.py")
)
if _SPEC is None or _SPEC.loader is None:
    raise SystemExit("check-sdk-crypto-deps: cannot load pq_gate_common.py")
common = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = common
_SPEC.loader.exec_module(common)

GATE = "check-sdk-crypto-deps"
ALLOWLIST = "scripts/sdk-crypto-deps-allowlist.tsv"
HEADER = ["path", "ecosystem", "package", "class", "tag"]
SUITE_TAG = "suite"

MANIFEST_NAMES = {
    "package.json": "npm",
    "pyproject.toml": "pypi",
    "go.mod": "go",
    "Cargo.toml": "cargo",
    "build.gradle.kts": "maven",
    "Package.swift": "swift",
    "conanfile.py": "conan",
    "vcpkg.json": "vcpkg",
    "CMakeLists.txt": "cmake",
}
CSPROJ_SUFFIX = ".csproj"
C_ECOSYSTEMS = ("conan", "vcpkg", "cmake")

# ecosystem -> exact package names. C and C++ names compare case-insensitively.
DENIED: dict[str, frozenset[str]] = {
    "npm": frozenset(
        {
            "tweetnacl",
            "@noble/ed25519",
            "@noble/secp256k1",
            "@noble/curves",
            "@stablelib/ed25519",
            "elliptic",
            "ed25519",
            "secp256k1",
            "libsodium-wrappers",
            "node-forge",
            "jsrsasign",
        }
    ),
    "pypi": frozenset({"pure25519", "pynacl", "ed25519", "ecdsa", "rsa", "pycryptodome", "pycryptodomex"}),
    "go": frozenset({"filippo.io/edwards25519", "github.com/decred/dcrd/dcrec/secp256k1/v4"}),
    "maven": frozenset({"net.i2p.crypto:eddsa"}),
    "nuget": frozenset({"NSec.Cryptography", "Chaos.NaCl.Standard"}),
    "swift": frozenset({"swift-sodium"}),
    "cargo": frozenset(),
    **{ecosystem: frozenset({"libsodium", "mbedtls", "wolfssl"}) for ecosystem in C_ECOSYSTEMS},
}
REVIEW: dict[str, frozenset[str]] = {
    "npm": frozenset({"jose", "jsonwebtoken"}),
    "pypi": frozenset({"cryptography", "pyjwt", "python-jose", "authlib", "jwcrypto"}),
    "go": frozenset({"golang.org/x/crypto"}),
    "maven": frozenset(),
    "nuget": frozenset({"BouncyCastle.Cryptography"}),
    "swift": frozenset({"swift-crypto"}),
    "cargo": frozenset({"jsonwebtoken", "openssl"}),
    **{ecosystem: frozenset({"openssl", "botan"}) for ecosystem in C_ECOSYSTEMS},
}
# Prefix rules for review libraries that come in families.
REVIEW_PREFIXES: dict[str, tuple[str, ...]] = {
    "go": ("github.com/golang-jwt/jwt", "github.com/go-jose/go-jose"),
    "maven": ("org.bouncycastle:", "com.google.crypto.tink:"),
}
CLASSES = ("denied", "review")


def classify(ecosystem: str, package: str) -> str | None:
    name = package.lower() if ecosystem in C_ECOSYSTEMS else package
    if name in DENIED.get(ecosystem, frozenset()):
        return "denied"
    if name in REVIEW.get(ecosystem, frozenset()):
        return "review"
    for prefix in REVIEW_PREFIXES.get(ecosystem, ()):
        if ecosystem == "go":
            if name == prefix or name.startswith(prefix + "/v"):
                return "review"
        elif name.startswith(prefix):
            return "review"
    return None


def ecosystem_of(path: str) -> str | None:
    name = Path(path).name
    if name.endswith(CSPROJ_SUFFIX):
        return "nuget"
    return MANIFEST_NAMES.get(name)


def _npm_name(key: str) -> str:
    """Package name of an override key: `name@range` or `@scope/name@range`."""
    scoped = key.startswith("@")
    name = key[1:].split("@", 1)[0] if scoped else key.split("@", 1)[0]
    return "@" + name if scoped else name


def _package_json(path: str, text: str) -> list[str]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise common.GateError(f"{path}: invalid JSON: {error}") from error
    if not isinstance(document, dict):
        raise common.GateError(f"{path}: package.json is not an object")
    names: list[str] = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        value = document.get(section, {})
        if not isinstance(value, dict):
            raise common.GateError(f"{path}: {section} is not an object")
        names.extend(value)

    def override_keys(value: object) -> None:
        # npm overrides nest: {"parent": {"child": "1.0.0"}} overrides child too.
        if isinstance(value, dict):
            for key, inner in value.items():
                if key != ".":
                    names.append(_npm_name(key))
                override_keys(inner)

    for section in ("overrides", "resolutions"):
        value = document.get(section, {})
        if not isinstance(value, dict):
            raise common.GateError(f"{path}: {section} is not an object")
        override_keys(value)
    return names


_PEP508_NAME = re.compile(r"[A-Za-z0-9._-]+")


def _requirement_names(path: str, where: str, value: object) -> list[str]:
    if not isinstance(value, list):
        raise common.GateError(f"{path}: {where} is not a list")
    names: list[str] = []
    for item in value:
        if isinstance(item, dict):
            continue  # {include-group = "..."} in dependency-groups
        if not isinstance(item, str):
            raise common.GateError(f"{path}: {where} has a non-string entry")
        match = _PEP508_NAME.match(item.strip())
        if match is None:
            raise common.GateError(f"{path}: {where} entry {item!r} has no package name")
        names.append(match.group(0).lower())
    return names


def _pyproject(path: str, text: str) -> list[str]:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise common.GateError(f"{path}: invalid TOML: {error}") from error
    names: list[str] = []
    project = document.get("project", {})
    if not isinstance(project, dict):
        raise common.GateError(f"{path}: [project] is not a table")
    names.extend(_requirement_names(path, "project.dependencies", project.get("dependencies", [])))
    optional = project.get("optional-dependencies", {})
    if not isinstance(optional, dict):
        raise common.GateError(f"{path}: project.optional-dependencies is not a table")
    for group, value in optional.items():
        names.extend(_requirement_names(path, f"project.optional-dependencies.{group}", value))
    groups = document.get("dependency-groups", {})
    if not isinstance(groups, dict):
        raise common.GateError(f"{path}: dependency-groups is not a table")
    for group, value in groups.items():
        names.extend(_requirement_names(path, f"dependency-groups.{group}", value))
    return names


def _go_mod(path: str, text: str) -> list[str]:
    names: list[str] = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if in_block:
            if line.startswith(")"):
                in_block = False
                continue
            entry = line
        elif line.startswith("require ("):
            in_block = True
            continue
        elif line.startswith("require "):
            entry = line[len("require ") :].strip()
        else:
            continue
        if not entry or entry.startswith("//") or "// indirect" in entry:
            continue
        names.append(entry.split()[0])
    return names


def _cargo_toml(path: str, text: str) -> list[str]:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise common.GateError(f"{path}: invalid TOML: {error}") from error
    tables: list[dict] = []
    for table in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(document.get(table), dict):
            tables.append(document[table])
    workspace = document.get("workspace", {})
    if isinstance(workspace, dict) and isinstance(workspace.get("dependencies"), dict):
        tables.append(workspace["dependencies"])
    for body in document.get("target", {}).values():
        if isinstance(body, dict):
            for table in ("dependencies", "dev-dependencies", "build-dependencies"):
                if isinstance(body.get(table), dict):
                    tables.append(body[table])
    names: list[str] = []
    for table in tables:
        for key, spec in table.items():
            renamed = spec.get("package") if isinstance(spec, dict) else None
            names.append(renamed if isinstance(renamed, str) else key)
    return names


_GRADLE = re.compile(r"""["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):[^"'\s]+["']""")
_CSPROJ = re.compile(r"""<PackageReference\b[^>]*?\bInclude\s*=\s*["']([^"']+)["']""")
_SWIFT = re.compile(r"""\.package\(\s*url:\s*"([^"]+)\"""")
_CONAN = re.compile(r"""["']([A-Za-z0-9_.+-]+)/[A-Za-z0-9_.+\[\]<>=~^ ,-]+(?:@[^"']*)?["']""")
_CMAKE = re.compile(r"""\bfind_package\s*\(\s*([A-Za-z0-9_.+-]+)""", re.IGNORECASE)


def _gradle(path: str, text: str) -> list[str]:
    return [f"{group}:{artifact}" for group, artifact in _GRADLE.findall(text)]


def _csproj(path: str, text: str) -> list[str]:
    return _CSPROJ.findall(text)


def _package_swift(path: str, text: str) -> list[str]:
    names = []
    for url in _SWIFT.findall(text):
        segment = url.rstrip("/").rsplit("/", 1)[-1]
        names.append(segment[: -len(".git")] if segment.endswith(".git") else segment)
    return names


def _conanfile(path: str, text: str) -> list[str]:
    return _CONAN.findall(text)


def _vcpkg(path: str, text: str) -> list[str]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise common.GateError(f"{path}: invalid JSON: {error}") from error
    dependencies = document.get("dependencies", []) if isinstance(document, dict) else None
    if not isinstance(dependencies, list):
        raise common.GateError(f"{path}: vcpkg dependencies is not a list")
    names: list[str] = []
    for entry in dependencies:
        if isinstance(entry, str):
            names.append(entry)
        elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
            names.append(entry["name"])
        else:
            raise common.GateError(f"{path}: malformed vcpkg dependency")
    return names


def _cmake(path: str, text: str) -> list[str]:
    return _CMAKE.findall(text)


EXTRACTORS = {
    "npm": _package_json,
    "pypi": _pyproject,
    "go": _go_mod,
    "cargo": _cargo_toml,
    "maven": _gradle,
    "nuget": _csproj,
    "swift": _package_swift,
    "conan": _conanfile,
    "vcpkg": _vcpkg,
    "cmake": _cmake,
}


def observe(root: Path) -> dict[tuple[str, str, str], str]:
    """(path, ecosystem, package) -> class."""
    observed: dict[tuple[str, str, str], str] = {}
    for path in common.tracked_files(root, "sdks"):
        if common.has_segment(path, "third_party"):
            continue
        ecosystem = ecosystem_of(path)
        if ecosystem is None:
            continue
        text = common.read_text(root, path)
        if text is None:
            raise common.GateError(f"{path}: not readable as UTF-8")
        for package in EXTRACTORS[ecosystem](path, text):
            found = classify(ecosystem, package)
            if found is not None:
                observed[(path, ecosystem, package)] = found
    return observed


def load_allowlist(root: Path, register: dict[str, frozenset[str]]) -> dict[tuple[str, str, str], tuple[str, str]]:
    path = root / ALLOWLIST
    allowed: dict[tuple[str, str, str], tuple[str, str]] = {}
    for file_path, ecosystem, package, found, tag in common.read_tsv(path, 5, key=3):
        if ecosystem not in EXTRACTORS:
            raise common.GateError(f"{path.name}: unknown ecosystem {ecosystem!r} for {file_path}")
        if found not in CLASSES or classify(ecosystem, package) != found:
            raise common.GateError(f"{path.name}: {ecosystem} {package} is not class {found!r}")
        common.check_tag(path, tag, register, extra=(SUITE_TAG,))
        allowed[(file_path, ecosystem, package)] = (found, tag)
    return allowed


def main() -> int:
    args = common.parser(__doc__ or GATE).parse_args()
    root = args.root.resolve()

    def body() -> int:
        register = common.load_register(root)
        allowed = load_allowlist(root, register)
        observed = observe(root)
        new, stale = common.compare_keys(observed, allowed)
        cutover = sum(
            1 for found, tag in allowed.values() if found == "denied" or tag == common.CUTOVER_TAG
        )
        stream = None
        if args.print_allowlist:
            rows = [
                (*key, found, allowed[key][1] if key in allowed else common.CUTOVER_TAG)
                for key, found in observed.items()
            ]
            sys.stdout.write(common.render_tsv(HEADER, rows))
            stream = sys.stderr
        return common.finish(GATE, args.mode, new, stale, cutover, stream=stream)

    return common.run(GATE, body)


if __name__ == "__main__":
    raise SystemExit(main())
