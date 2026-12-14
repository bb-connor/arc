#!/usr/bin/env python3
"""Keep every key, signature, key id and did:chio encoding in spec/schemas canonical.

`spec/schemas/crypto-encodings.v1.schema.json` is the canonical table of
the string encodings of public keys (`pk1.`), signatures (`sig1.`), key ids
and `did:chio` identifiers. A definition is `{"type": "string", "pattern":
<string>}`, optionally with equal `minLength` and `maxLength` integers that pin
the text length (RE2 refuses a repeat count above 1000, so long encodings are
pinned by length, not by a `{n}` quantifier). Schema files stay
self-contained: each site keeps its own inline keywords, and no site points
at the table by `$ref`. This gate proves that every site carries exactly the
`pattern`, `minLength` and `maxLength` of the definition it is mapped to, so a
change of encoding is one edit to the table followed by `--write`.

`scripts/schema-encoding-sites.json` is the site map. A site is a JSON object
with a string member `pattern`, at any depth of a scanned file, addressed by
the file path and the RFC 6901 pointer to the object. A site in the
signed-artifact generator input (`spec/schemas/signed-artifact-schemas.json`)
sits in an override fragment and is addressed by the artifact `schema` id, the
override key and the pointer inside the fragment, so adding an artifact row
does not move it. The scanned set is every `*.json` file under `spec/schemas`
except `signed-artifact-examples/`, `registry.json` and the table itself.

`--check` (the default) writes nothing and fails, one line per violation, when:

1. the table does not parse, has another `$id`, or has a definition that is
   not `{"type": "string", "pattern": <string>}` with optional equal
   `minLength` and `maxLength` integers;
2. a mapped site is missing, is not `"type": "string"`, names an unknown
   definition, or has a `pattern`, `minLength` or `maxLength` that differs
   from its definition (a keyword the definition lacks must be absent);
3. an unmapped site has a pattern that carries a key or signature label
   (`pk1.`, `sig1.`, `rpk1.`, `rsig1.`), a retired classical form (`p256:`,
   `hybrid:`, `{128}`) or `did:chio:`;
4. an unmapped site sits at one of the known key id locations
   (`KEY_LOCATIONS` below; `^[0-9a-f]{64}$` is also the SHA-256 digest
   pattern, so key id sites are listed by location);
4a. an unmapped site with pattern `^[0-9a-f]{64}$` or `^[0-9a-fA-F]{64}$` has
   a key-like member name (`KEY_NAME` below) and the map's `exempt` list does
   not name it with a reason;
5. a definition is used by no site;
6. the map is unsorted or lists a site twice.

On success it prints the site count per definition and a summary line.

What the gate cannot catch. A new 64-hex key id member is missed when its
member name does not match `KEY_NAME`, or when it has no inline pattern and
takes its type from a local digest definition by `$ref`. A reviewer of any
change that adds a schema must ask whether each new 64-hex member is a key id,
and map it here if it is.

`--write` gives every mapped site its definition's `pattern`, `minLength` and
`maxLength`. The edit is textual: an existing keyword's value token is
replaced in place, a missing length keyword is inserted just before `pattern`
with the same separator, and a length keyword the definition lacks is removed
with its separator. Indentation, member order and every other byte stay as
they are. On a tree that passes `--check` it is silent and changes nothing. The cutover edits the
table, runs `--write`, then regenerates the signed-artifact schemas and the
codegen output.

`--init-sites` builds the map from the tree and refuses to run when the map
exists. A pattern that contains one of the rule 3 markers maps to the
definition with the identical pattern, and the run stops on a pattern no
definition has. `KEY_LOCATIONS` entries map by location, and the run stops on
an entry that is missing or has another pattern. `KEY_EXEMPT` entries are
written to `exempt`, and the run stops on any other key-named 64-hex site, so
the author decides between mapping and exempting it in this file, in review.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from json.decoder import scanstring
from pathlib import Path
import re
import sys


SCHEMAS_DIR = "spec/schemas"
ENCODINGS = "spec/schemas/crypto-encodings.v1.schema.json"
ENCODINGS_ID = "https://chio.world/schemas/crypto-encodings.v1.schema.json"
SITES = "scripts/schema-encoding-sites.json"
GENERATOR_INPUT = "spec/schemas/signed-artifact-schemas.json"
EXCLUDED_FILES = frozenset({"spec/schemas/registry.json", ENCODINGS})
EXCLUDED_DIRS = ("spec/schemas/signed-artifact-examples/",)
MAP_VERSION = 1

# Key and signature labels (a literal dot written `\\.` or `[.]`), the retired
# classical forms, and the DID method.
MARKER = re.compile(r"(?:pk|sig)1(?:\\\.|\[\.\])|p256:|hybrid:|\{128\}|did:chio:")
STAMPED = ("minLength", "maxLength", "pattern")
LENGTHS = ("minLength", "maxLength")
HEX64 = "^[0-9a-f]{64}$"
HEX64_ANY_CASE = "^[0-9a-fA-F]{64}$"
KEY_NAME = re.compile(
    r"(key|keys|signer|issuer|subject|authority|seller|buyer|witness|delegator|delegatee|operator)$"
    r"|key_?id$|signer_?id$",
    re.IGNORECASE,
)
INDEX = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")

# Key id sites, by location. Each maps to `keyId` with pattern HEX64. A
# location is (file, pointer) or, in the generator input,
# (file, artifact id, override key, pointer inside the fragment).
_FINDING_KEY_DEFS = (
    "admission",
    "audit-epoch",
    "audit-report",
    "audit-round-authorization",
    "authority-status",
    "bond-backing",
    "challenge-enforcement",
    "challenge-outcome",
    "challenge-verifier-profile",
    "challenge",
    "failed-delivery",
    "finalized-bond-snapshot",
    "key-revocation",
    "market-penalty",
    "pool-allocation",
    "purchase-record",
    "seller-authorization",
    "status-epoch",
    "verifier-report",
)
_FINCRED_ATTESTATION = (
    "/properties/evidence/properties/sourceCompletenessAttestations/items"
)
_FINCRED_FILE = "spec/schemas/chio-wire/v1/trust/fincred-settlement-reliability-body.schema.json"
_FINCRED_ARTIFACT = "chio.fincred.settlement-reliability.v1"
_FINCRED_OVERRIDE = "/evidence/sourceCompletenessAttestations"
_TOKEN = "spec/schemas/chio-wire/v1/capability/token.schema.json"
_SETTLEMENT_BUNDLE = "spec/schemas/chio-web3/v1/settlement-proof-bundle.schema.json"
KEY_LOCATIONS: tuple[tuple[str, ...], ...] = (
    *((f"spec/schemas/chio-finding/v1/{stem}.schema.json", "/$defs/ed25519PublicKey") for stem in _FINDING_KEY_DEFS),
    ("spec/schemas/chio-finding/v1/bond-observation-request.schema.json", "/$defs/keyId"),
    ("spec/schemas/chio-finding/v1/finding.schema.json", "/properties/issuer"),
    ("spec/schemas/chio-finding/v1/market-terms.schema.json", "/properties/body/properties/seller"),
    ("spec/schemas/chio-finding/v1/market-terms.schema.json", "/properties/signerKey"),
    ("spec/schemas/chio-runtime/v1/peer-weights.schema.json", "/properties/signerKey"),
    ("spec/schemas/chio-runtime/v1/pheromone-policy.schema.json", "/properties/signerKey"),
    ("spec/schemas/chio-trust/v1/financial-agent-passport-source-manifest.schema.json", "/properties/signerKey"),
    ("spec/schemas/chio-trust/v1/financial-passport-presentation-challenge.schema.json", "/properties/signerKey"),
    (_SETTLEMENT_BUNDLE, "/$defs/bundleSignature/properties/signer_key"),
    (_SETTLEMENT_BUNDLE, "/$defs/identityBinding/properties/certificate/properties/chio_public_key"),
    (_TOKEN, "/$defs/delegationLink/properties/delegatee"),
    (_TOKEN, "/$defs/delegationLink/properties/delegator"),
    (_TOKEN, "/properties/issuer"),
    (_TOKEN, "/properties/subject"),
    ("spec/schemas/chio-wire/v1/federation/bilateral-signature-slice-envelope.schema.json", "/properties/signatures/items/properties/keyid"),
    (_FINCRED_FILE, f"{_FINCRED_ATTESTATION}/properties/body/properties/sourceSignerKey"),
    (_FINCRED_FILE, f"{_FINCRED_ATTESTATION}/properties/body/properties/checkpointAuthorityKey"),
    (_FINCRED_FILE, f"{_FINCRED_ATTESTATION}/properties/signerKey"),
    ("spec/schemas/fiscal-defs.v1.schema.json", "/$defs/publicKey"),
    (GENERATOR_INPUT, _FINCRED_ARTIFACT, _FINCRED_OVERRIDE, "/items/properties/body/properties/sourceSignerKey"),
    (GENERATOR_INPUT, _FINCRED_ARTIFACT, _FINCRED_OVERRIDE, "/items/properties/body/properties/checkpointAuthorityKey"),
    (GENERATOR_INPUT, _FINCRED_ARTIFACT, _FINCRED_OVERRIDE, "/items/properties/signerKey"),
)
KEY_LOCATION_DEF = "keyId"

# Key-named 64-hex sites that are deliberately left unmapped, with the reason
# `--init-sites` records in the map's `exempt` list.
_UNCONFIRMED = "64-hex identifier, not confirmed to be a key id"
KEY_EXEMPT: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("spec/schemas/chio-trust/v1/passport-revocation-root.schema.json", "/properties/signedRoot/properties/signature/properties/signer_id"),
        _UNCONFIRMED,
    ),
)

LIMIT_NOTE = (
    "the gate cannot see a 64-hex key id whose member name does not match the key-name expression, "
    "or one typed by a $ref to a digest definition; a reviewer must ask whether each new 64-hex member is a key id"
)


class EncodingError(Exception):
    pass


# --- JSON with source spans -------------------------------------------------

_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")
_WS = re.compile(r"[ \t\n\r]*")


def escape_segment(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def unescape_segment(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def split_pointer(pointer: str) -> list[str]:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise EncodingError(f"invalid JSON pointer {pointer!r}")
    return [unescape_segment(s) for s in pointer[1:].split("/")]


@dataclass(frozen=True)
class MemberSpan:
    """Source offsets of one object member: its name token and its value."""

    name_start: int
    value_start: int
    value_end: int


class SpanParser:
    """Parse JSON and record the source span of every object member by pointer.

    A pointer maps to a list because a duplicate member (equal value, checked
    here) repeats it.
    """

    def __init__(self, text: str, label: str) -> None:
        self.text = text
        self.label = label
        self.members: dict[str, list[MemberSpan]] = {}

    def fail(self, index: int, message: str) -> EncodingError:
        line = self.text.count("\n", 0, index) + 1
        return EncodingError(f"{self.label}: line {line}: {message}")

    def skip(self, index: int) -> int:
        match = _WS.match(self.text, index)
        return match.end() if match else index

    def parse(self) -> object:
        index = self.skip(0)
        value, index = self.value(index, "")
        index = self.skip(index)
        if index != len(self.text):
            raise self.fail(index, "trailing data after JSON value")
        return value

    def value(self, index: int, pointer: str) -> tuple[object, int]:
        if index >= len(self.text):
            raise self.fail(index, "unexpected end of input")
        char = self.text[index]
        if char == "{":
            return self.obj(index + 1, pointer)
        if char == "[":
            return self.arr(index + 1, pointer)
        if char == '"':
            try:
                decoded, end = scanstring(self.text, index + 1, True)
            except ValueError as error:
                raise self.fail(index, f"invalid string: {error}") from error
            return decoded, end
        for literal, result in (("true", True), ("false", False), ("null", None)):
            if self.text.startswith(literal, index):
                return result, index + len(literal)
        match = _NUMBER.match(self.text, index)
        if match:
            return json.loads(match.group(0)), match.end()
        raise self.fail(index, f"unexpected character {char!r}")

    def obj(self, index: int, pointer: str) -> tuple[object, int]:
        result: dict[str, object] = {}
        index = self.skip(index)
        if self.text.startswith("}", index):
            return result, index + 1
        while True:
            if not self.text.startswith('"', index):
                raise self.fail(index, "expected a member name")
            name_start = index
            try:
                name, index = scanstring(self.text, index + 1, True)
            except ValueError as error:
                raise self.fail(index, f"invalid member name: {error}") from error
            duplicate = name in result
            index = self.skip(index)
            if not self.text.startswith(":", index):
                raise self.fail(index, "expected ':'")
            index = self.skip(index + 1)
            start = index
            child = f"{pointer}/{escape_segment(name)}"
            member, index = self.value(index, child)
            if duplicate and result[name] != member:
                raise self.fail(start, f"duplicate member {name!r} with a different value")
            result[name] = member
            self.members.setdefault(child, []).append(MemberSpan(name_start, start, index))
            index = self.skip(index)
            if self.text.startswith(",", index):
                index = self.skip(index + 1)
                continue
            if self.text.startswith("}", index):
                return result, index + 1
            raise self.fail(index, "expected ',' or '}'")

    def arr(self, index: int, pointer: str) -> tuple[object, int]:
        result: list[object] = []
        index = self.skip(index)
        if self.text.startswith("]", index):
            return result, index + 1
        while True:
            item, index = self.value(index, f"{pointer}/{len(result)}")
            result.append(item)
            index = self.skip(index)
            if self.text.startswith(",", index):
                index = self.skip(index + 1)
                continue
            if self.text.startswith("]", index):
                return result, index + 1
            raise self.fail(index, "expected ',' or ']'")


@dataclass
class Document:
    rel: str
    text: str
    value: object
    members: dict[str, list[MemberSpan]]


def load_document(root: Path, rel: str) -> Document:
    try:
        text = (root / rel).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise EncodingError(f"{rel}: {error}") from error
    parser = SpanParser(text, rel)
    value = parser.parse()
    return Document(rel, text, value, parser.members)


def resolve(value: object, pointer: str) -> object | None:
    for segment in split_pointer(pointer):
        if isinstance(value, dict) and segment in value:
            value = value[segment]
        elif isinstance(value, list) and INDEX.match(segment) and int(segment) < len(value):
            value = value[int(segment)]
        else:
            return None
    return value


# --- Sites ------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class Location:
    file: str
    artifact: str
    override: str
    pointer: str

    @classmethod
    def from_tuple(cls, parts: tuple[str, ...]) -> Location:
        if len(parts) == 2:
            return cls(parts[0], "", "", parts[1])
        return cls(parts[0], parts[1], parts[2], parts[3])

    def label(self) -> str:
        if self.artifact or self.override:
            return f"{self.file} artifact {self.artifact} override {self.override} #{self.pointer}"
        return f"{self.file}#{self.pointer}"

    def entry(self) -> dict[str, str]:
        entry = {"file": self.file}
        if self.artifact or self.override:
            entry["artifact"] = self.artifact
            entry["override"] = self.override
        entry["pointer"] = self.pointer
        return entry


@dataclass
class Site:
    location: Location
    document_pointer: str
    node: dict
    pattern: str

    def member_name(self) -> str:
        segments = split_pointer(self.document_pointer)
        if len(segments) > 1 and (segments[-1] == "items" or INDEX.match(segments[-1])):
            segments.pop()
        return segments[-1] if segments else ""


def scanned_files(root: Path) -> list[str]:
    base = root / SCHEMAS_DIR
    if not base.is_dir():
        raise EncodingError(f"{SCHEMAS_DIR} is not a directory")
    files = []
    for path in base.rglob("*.json"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in EXCLUDED_FILES or rel.startswith(EXCLUDED_DIRS):
            continue
        files.append(rel)
    return sorted(files)


def walk_sites(value: object, pointer: str, out: list[tuple[str, dict, str]]) -> None:
    if isinstance(value, dict):
        pattern = value.get("pattern")
        if isinstance(pattern, str):
            out.append((pointer, value, pattern))
        for name, child in value.items():
            walk_sites(child, f"{pointer}/{escape_segment(name)}", out)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            walk_sites(child, f"{pointer}/{index}", out)


def generator_overrides(document: Document) -> dict[tuple[str, str], str]:
    """Map (artifact id, override key) to the document pointer of the fragment."""
    result: dict[tuple[str, str], str] = {}
    value = document.value
    artifacts = value.get("artifacts") if isinstance(value, dict) else None
    if not isinstance(artifacts, list):
        return result
    for index, artifact in enumerate(artifacts):
        if not isinstance(artifact, dict):
            continue
        overrides = artifact.get("overrides")
        sid = artifact.get("schema")
        if not isinstance(overrides, dict) or not isinstance(sid, str):
            continue
        for key in overrides:
            if (sid, key) in result:
                raise EncodingError(f"{document.rel}: artifact {sid} is listed twice")
            result[(sid, key)] = f"/artifacts/{index}/overrides/{escape_segment(key)}"
    return result


def location_for(document: Document, pointer: str, overrides: dict[tuple[str, str], str]) -> Location:
    if document.rel == GENERATOR_INPUT:
        for (sid, key), prefix in overrides.items():
            if pointer == prefix or pointer.startswith(prefix + "/"):
                return Location(document.rel, sid, key, pointer[len(prefix):])
    return Location(document.rel, "", "", pointer)


@dataclass
class Tree:
    documents: dict[str, Document]
    overrides: dict[tuple[str, str], str]
    sites: dict[Location, Site]


def load_tree(root: Path) -> Tree:
    documents: dict[str, Document] = {}
    sites: dict[Location, Site] = {}
    overrides: dict[tuple[str, str], str] = {}
    for rel in scanned_files(root):
        document = load_document(root, rel)
        documents[rel] = document
        if rel == GENERATOR_INPUT:
            overrides = generator_overrides(document)
        found: list[tuple[str, dict, str]] = []
        walk_sites(document.value, "", found)
        for pointer, node, pattern in found:
            location = location_for(document, pointer, overrides if rel == GENERATOR_INPUT else {})
            sites[location] = Site(location, pointer, node, pattern)
    return Tree(documents, overrides, sites)


# --- Encodings table and site map -------------------------------------------


def is_length(value: object) -> bool:
    return type(value) is int and value >= 0


def load_encodings(root: Path) -> tuple[dict[str, dict[str, object]], list[str]]:
    """Return each definition's stamped keywords (`STAMPED`), by name."""
    errors: list[str] = []
    try:
        document = load_document(root, ENCODINGS)
    except EncodingError as error:
        return {}, [f"encodings: {error}"]
    value = document.value
    if not isinstance(value, dict):
        return {}, [f"encodings: {ENCODINGS} is not a JSON object"]
    if value.get("$id") != ENCODINGS_ID:
        errors.append(f"encodings: $id must be {ENCODINGS_ID}")
    defs = value.get("$defs")
    if not isinstance(defs, dict) or not defs:
        errors.append("encodings: $defs must be a non-empty object")
        return {}, errors
    definitions: dict[str, dict[str, object]] = {}
    for name, definition in defs.items():
        if (
            not isinstance(definition, dict)
            or set(definition) not in ({"type", "pattern"}, {"type", "pattern", *LENGTHS})
            or definition["type"] != "string"
            or not isinstance(definition["pattern"], str)
            or not all(is_length(definition.get(key, 0)) for key in LENGTHS)
            or definition.get("minLength", 0) > definition.get("maxLength", 0)
        ):
            errors.append(
                f'encodings: definition {name} must be exactly {{"type": "string", "pattern": <string>}}, '
                "optionally with minLength <= maxLength integers"
            )
            continue
        definitions[name] = {key: definition[key] for key in STAMPED if key in definition}
    seen: dict[str, str] = {}
    for name, definition in definitions.items():
        pattern = definition["pattern"]
        if pattern in seen:
            errors.append(f"encodings: definitions {seen[pattern]} and {name} have the same pattern")
        seen.setdefault(pattern, name)
    return definitions, errors


@dataclass
class SiteMap:
    sites: list[tuple[Location, str]]
    exempt: list[tuple[Location, str]]


def parse_location(entry: object, extra: str, where: str, errors: list[str]) -> tuple[Location, str] | None:
    if not isinstance(entry, dict):
        errors.append(f"site map: {where} is not an object")
        return None
    generator = entry.get("file") == GENERATOR_INPUT
    keys = {"file", "artifact", "override", "pointer", extra} if generator else {"file", "pointer", extra}
    if set(entry) != keys:
        errors.append(f"site map: {where} must have exactly the members {sorted(keys)}")
        return None
    if not all(isinstance(entry[key], str) for key in keys):
        errors.append(f"site map: {where} members must be strings")
        return None
    pointer = entry["pointer"]
    if pointer and not pointer.startswith("/"):
        errors.append(f"site map: {where} has an invalid pointer {pointer!r}")
        return None
    location = Location(entry["file"], entry.get("artifact", ""), entry.get("override", ""), pointer)
    return location, entry[extra]


def load_site_map(root: Path) -> tuple[SiteMap, list[str]]:
    errors: list[str] = []
    empty = SiteMap([], [])
    try:
        document = load_document(root, SITES)
    except EncodingError as error:
        return empty, [f"site map: {error}"]
    value = document.value
    if not isinstance(value, dict) or set(value) != {"version", "encodings", "exempt", "sites"}:
        return empty, ["site map: must be an object with exactly version, encodings, exempt and sites"]
    if value["version"] != MAP_VERSION:
        errors.append(f"site map: version must be {MAP_VERSION}")
    if value["encodings"] != ENCODINGS:
        errors.append(f"site map: encodings must be {ENCODINGS}")
    result = SiteMap([], [])
    for key, extra, out in (("sites", "def", result.sites), ("exempt", "reason", result.exempt)):
        entries = value[key]
        if not isinstance(entries, list):
            errors.append(f"site map: {key} must be an array")
            continue
        for index, entry in enumerate(entries):
            parsed = parse_location(entry, extra, f"{key}[{index}]", errors)
            if parsed is not None:
                out.append(parsed)
        locations = [location for location, _ in out]
        if locations != sorted(locations):
            errors.append(f"site map: the {key} list is not sorted by file then pointer")
        seen: set[Location] = set()
        for location in locations:
            if location in seen:
                errors.append(f"site map: the {key} list has a duplicate entry {location.label()}")
            seen.add(location)
    return result, errors


def render_site_map(sites: list[tuple[Location, str]], exempt: list[tuple[Location, str]]) -> str:
    def lines(entries: list[tuple[Location, str]], extra: str) -> str:
        if not entries:
            return "[]"
        rendered = []
        for location, value in sorted(entries):
            entry = location.entry()
            entry[extra] = value
            rendered.append("    " + json.dumps(entry, ensure_ascii=False))
        return "[\n" + ",\n".join(rendered) + "\n  ]"

    return (
        "{\n"
        f'  "version": {MAP_VERSION},\n'
        f'  "encodings": {json.dumps(ENCODINGS)},\n'
        f'  "exempt": {lines(exempt, "reason")},\n'
        f'  "sites": {lines(sites, "def")}\n'
        "}\n"
    )


# --- Modes ------------------------------------------------------------------


def has_marker(pattern: str) -> bool:
    return MARKER.search(pattern) is not None


def key_locations() -> set[Location]:
    return {Location.from_tuple(parts) for parts in KEY_LOCATIONS}


def site_differences(site: Site, definition: dict[str, object]) -> list[str]:
    """Name each stamped keyword whose value at the site is not the definition's."""
    differences = []
    for key in STAMPED:
        expected = definition.get(key)
        actual = site.node.get(key)
        if actual != expected or type(actual) is not type(expected):
            differences.append(key)
    return differences


def check(root: Path, *, show_counts: bool = True) -> int:
    definitions, errors = load_encodings(root)
    site_map, map_errors = load_site_map(root)
    errors.extend(map_errors)
    try:
        tree = load_tree(root)
    except EncodingError as error:
        print(f"schema encodings: {error}", file=sys.stderr)
        return 1

    mapped: set[Location] = set()
    used: dict[str, int] = {name: 0 for name in definitions}
    files: set[str] = set()
    for location, name in site_map.sites:
        mapped.add(location)
        label = location.label()
        site = tree.sites.get(location)
        if site is None:
            errors.append(f"{label}: mapped site does not exist")
            continue
        if site.node.get("type") != "string":
            errors.append(f'{label}: mapped site is not "type": "string"')
        if name not in definitions:
            errors.append(f"{label}: mapped to unknown definition {name}")
            continue
        used[name] += 1
        files.add(location.file)
        for key in site_differences(site, definitions[name]):
            errors.append(f"{label}: {key} differs from definition {name}; run --write after editing {ENCODINGS}")

    locations = key_locations()
    exempt: set[Location] = set()
    for location, reason in site_map.exempt:
        exempt.add(location)
        label = location.label()
        site = tree.sites.get(location)
        if not reason.strip():
            errors.append(f"{label}: exempt entry has no reason")
        if location in mapped:
            errors.append(f"{label}: is both mapped and exempt")
        if site is None:
            errors.append(f"{label}: exempt site does not exist")
        elif site.pattern not in (HEX64, HEX64_ANY_CASE) or not KEY_NAME.search(site.member_name()):
            errors.append(f"{label}: exempt site is not a key-named 64-hex site")

    for location, site in sorted(tree.sites.items()):
        if location in mapped:
            continue
        label = location.label()
        if has_marker(site.pattern):
            errors.append(
                f"{label}: unmapped key or signature pattern {site.pattern!r}; map it in {SITES}"
            )
        if location in locations:
            errors.append(f"{label}: unmapped site at a known key id location; map it in {SITES}")
        elif (
            site.pattern in (HEX64, HEX64_ANY_CASE)
            and KEY_NAME.search(site.member_name())
            and location not in exempt
        ):
            errors.append(
                f"{label}: unmapped 64-hex site with key-like member name {site.member_name()!r}; "
                f"map it, or exempt it with a reason in {SITES} ({LIMIT_NOTE})"
            )

    for name, count in used.items():
        if count == 0:
            errors.append(f"definition {name} is used by no site")

    if errors:
        for error in errors:
            print(f"schema encodings: {error}", file=sys.stderr)
        return 1
    if not show_counts:
        return 0
    for name, count in used.items():
        print(f"{name}: {count}")
    print(
        f"schema encodings: {len(site_map.sites)} sites in {len(files)} files match {len(definitions)} definitions"
    )
    return 0


def preceding_whitespace(text: str, index: int) -> str:
    start = index
    while start > 0 and text[start - 1] in " \t\n\r":
        start -= 1
    return text[start:index]


def removal(text: str, span: MemberSpan) -> tuple[int, int, str]:
    """Delete one member and one separator, keeping the layout of the rest."""
    after = _WS.match(text, span.value_end)
    end = after.end() if after else span.value_end
    if text.startswith(",", end):
        following = _WS.match(text, end + 1)
        return span.name_start, following.end() if following else end + 1, ""
    # The last member: delete the comma before it instead.
    comma = text.rindex(",", 0, span.name_start)
    return comma, span.value_end, ""


def stamp_edits(document: Document, site: Site, definition: dict[str, object]) -> list[tuple[int, int, str]]:
    """Textual edits that give every copy of the site the definition's keywords."""
    text = document.text
    base = site.document_pointer
    pattern_spans = document.members[f"{base}/pattern"]
    edits: list[tuple[int, int, str]] = []
    for copy, pattern_span in enumerate(pattern_spans):
        separator = preceding_whitespace(text, pattern_span.name_start)
        inserted = ""
        for key in STAMPED:
            spans = document.members.get(f"{base}/{key}", [])
            span = spans[copy] if copy < len(spans) else None
            if key not in definition:
                if span is not None:
                    edits.append(removal(text, span))
                continue
            token = json.dumps(definition[key], ensure_ascii=False)
            if span is not None:
                if text[span.value_start:span.value_end] != token:
                    edits.append((span.value_start, span.value_end, token))
            else:
                inserted += f'"{key}": {token},{separator}'
        if inserted:
            edits.append((pattern_span.name_start, pattern_span.name_start, inserted))
    return edits


def write(root: Path) -> int:
    definitions, errors = load_encodings(root)
    site_map, map_errors = load_site_map(root)
    errors.extend(map_errors)
    if errors:
        for error in errors:
            print(f"schema encodings: {error}", file=sys.stderr)
        return 1
    try:
        tree = load_tree(root)
    except EncodingError as error:
        print(f"schema encodings: {error}", file=sys.stderr)
        return 1
    edits: dict[str, list[tuple[int, int, str]]] = {}
    for location, name in site_map.sites:
        site = tree.sites.get(location)
        definition = definitions.get(name)
        if site is None or definition is None or not site_differences(site, definition):
            continue
        # A duplicate member repeats the site with an equal value; restamp every copy.
        changes = stamp_edits(tree.documents[location.file], site, definition)
        edits.setdefault(location.file, []).extend(changes)
    for rel, changes in sorted(edits.items()):
        text = tree.documents[rel].text
        for start, end, token in sorted(changes, reverse=True):
            text = text[:start] + token + text[end:]
        (root / rel).write_bytes(text.encode("utf-8"))
        print(f"restamped {len(changes)} keyword(s) in {rel}")
    return check(root, show_counts=bool(edits))


def init_sites(root: Path) -> int:
    if (root / SITES).exists():
        print(f"schema encodings: {SITES} exists; delete it to rebuild the map", file=sys.stderr)
        return 1
    definitions, errors = load_encodings(root)
    try:
        tree = load_tree(root)
    except EncodingError as error:
        errors.append(str(error))
        tree = Tree({}, {}, {})
    by_pattern = {definition["pattern"]: name for name, definition in definitions.items()}
    sites: dict[Location, str] = {}
    for location, site in sorted(tree.sites.items()):
        if has_marker(site.pattern):
            name = by_pattern.get(site.pattern)
            if name is None:
                errors.append(f"{location.label()}: unknown key or signature pattern {site.pattern!r}")
            else:
                sites[location] = name
    for location in sorted(key_locations()):
        site = tree.sites.get(location)
        if site is None:
            errors.append(f"{location.label()}: key id location does not exist")
        elif site.pattern != HEX64:
            errors.append(f"{location.label()}: key id location has pattern {site.pattern!r}, expected {HEX64!r}")
        elif KEY_LOCATION_DEF not in definitions:
            errors.append(f"{location.label()}: definition {KEY_LOCATION_DEF} is not in {ENCODINGS}")
        else:
            sites[location] = KEY_LOCATION_DEF
    exempt = {Location.from_tuple(parts): reason for parts, reason in KEY_EXEMPT}
    for location in exempt:
        site = tree.sites.get(location)
        if site is None or site.pattern not in (HEX64, HEX64_ANY_CASE) or not KEY_NAME.search(site.member_name()):
            errors.append(f"{location.label()}: KEY_EXEMPT entry is not a key-named 64-hex site")
    for location, site in sorted(tree.sites.items()):
        if (
            location not in sites
            and location not in exempt
            and site.pattern in (HEX64, HEX64_ANY_CASE)
            and KEY_NAME.search(site.member_name())
        ):
            errors.append(
                f"{location.label()}: 64-hex site with key-like member name {site.member_name()!r}; "
                "add it to KEY_LOCATIONS or KEY_EXEMPT in this script"
            )
    if errors:
        for error in errors:
            print(f"schema encodings: {error}", file=sys.stderr)
        return 1
    (root / SITES).write_text(
        render_site_map(list(sites.items()), list(exempt.items())), encoding="utf-8", newline="\n"
    )
    print(f"wrote {SITES} with {len(sites)} sites and {len(exempt)} exempt entries")
    return check(root)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the tree (default); writes nothing")
    mode.add_argument("--write", action="store_true", help="restamp every mapped site from its definition")
    mode.add_argument("--init-sites", action="store_true", help=f"build {SITES}; refuses when it exists")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (default: the parent of the scripts folder)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.write:
            return write(root)
        if args.init_sites:
            return init_sites(root)
        return check(root)
    except EncodingError as error:
        print(f"schema encodings: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
