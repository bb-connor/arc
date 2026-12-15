#!/usr/bin/env python3
"""Replay the ARC #2054 synthetic hash and schema controls. No signature verification."""

import base64
import hashlib
import json
from pathlib import Path
import re


CARDS = Path(__file__).resolve().parents[1] / "cards"
SCHEMA = "chio.seal.key-delegation.v1"
SCOPES = {
    "checkpoint_seal": ["chio.checkpoint_statement.v1", "chio.key-log.checkpoint.v1"],
    "release_seal": ["chio.release-manifest.v1"],
}
U53 = 2**53 - 1


def check(condition, label):
    if not condition:
        raise ValueError("FAIL: " + label)


def unique(pattern, text):
    matches = re.findall(pattern, text)
    check(len(matches) == 1, "expected one match for " + pattern)
    return matches[0]


def canonical(obj):
    # All vector names and values are ASCII, with small integer numbers only.
    # This is not a general RFC 8785 serializer.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return "0x" + hashlib.sha256(data).hexdigest()


def wrapper_hash(body):
    wrapper = (b"chio.signing-wrapper.v2\0"
               + hashlib.sha512(body["schema"].encode()).digest()
               + hashlib.sha512(canonical(body)).digest())
    check(len(wrapper) == 152, "wrapper length")
    return digest(wrapper)


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def receipt_log_ids(key_card):
    leaf = bytes(2592)
    genesis = {
        "schema": "chio.key-log.event.v1", "sequence": 0, "event_id": "g",
        "authority_id": "a", "operation": {"type": "genesis", "role": "receipt"},
        "effective_at": 1, "issued_at": 1, "public_key": "pk1." + encode(leaf),
        "key_id": hashlib.sha256(b"chio.key-id.v1\0pk1\0" + leaf).hexdigest(),
    }
    check(genesis["key_id"] == unique(r"Leaf key id \| `([0-9a-f]{64})`", key_card),
          "leaf key id")
    receipt = digest(b"chio.key-log.log-id.v1\0" + canonical(genesis))
    genesis["operation"]["role"] = "dispatch"
    dispatch = digest(b"chio.key-log.log-id.v1\0" + canonical(genesis))
    check(receipt == unique(r"Derived log id \| `(0x[0-9a-f]{64})`", key_card),
          "Receipt Genesis")
    check(dispatch == unique(r"Derived log id with only role changed to `dispatch` \| `(0x[0-9a-f]{64})`",
                             key_card) and receipt != dispatch, "Dispatch Genesis")
    return receipt, dispatch


def object_from_pairs(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate schema property")
    return obj


def block(card, heading, fragment=False):
    section = card.split("### " + heading + " ", 1)[1].split("\n### ", 1)[0]
    pattern = r'```json\n("overrides":[\s\S]*?)\n```' if fragment else r"```json\n([\s\S]*?)\n```"
    raw = unique(pattern, section)
    return json.loads("{" + raw + "}" if fragment else raw, object_pairs_hook=object_from_pairs)


def validates(schema, value, defs):
    """Only the schema subset in f1-seal §5.1 and the receipt_key_log override."""
    supported = {
        "$id", "$schema", "$ref", "title", "description", "type", "properties",
        "additionalProperties", "required", "const", "enum", "minimum", "maximum",
        "minLength", "maxLength", "pattern", "oneOf", "if", "then", "else", "not",
    }
    check(not (set(schema) - supported), "unexpected schema keyword " + repr(set(schema) - supported))
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref == "../../../crypto-encodings.v1.schema.json#/$defs/sealPublicKey":
            # Model only the external wire encoding, not public-key validity.
            return type(value) is str and re.fullmatch(r"rpk1\.[A-Za-z0-9_-]{85}[AQgw]", value) is not None
        check(ref.startswith("#/$defs/"), "unmodeled ref " + ref)
        if not validates(defs[ref[8:]], value, defs):
            return False
    if "oneOf" in schema and sum(validates(s, value, defs) for s in schema["oneOf"]) != 1:
        return False
    if "if" in schema:
        branch = "then" if validates(schema["if"], value, defs) else "else"
        if not validates(schema[branch], value, defs):
            return False
    if "not" in schema and validates(schema["not"], value, defs):
        return False
    if "const" in schema and value != schema["const"]:
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    types = {"object": dict, "integer": int, "string": str}
    if "type" in schema and type(value) is not types[schema["type"]]:
        return False
    if type(value) is dict:
        props = schema.get("properties", {})
        if set(schema.get("required", [])) - value.keys():
            return False
        if schema.get("additionalProperties") is False and value.keys() - props.keys():
            return False
        return all(validates(props[k], value[k], defs) for k in props.keys() & value.keys())
    if type(value) is str:
        return (schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value))
                and ("pattern" not in schema or re.search(schema["pattern"], value) is not None))
    if type(value) is int:
        return schema.get("minimum", value) <= value <= schema.get("maximum", value)
    return True


def without(obj, field):
    return {k: v for k, v in obj.items() if k != field}


def main():
    seal = (CARDS / "f1-seal.md").read_text(encoding="utf-8")
    kernel = (CARDS / "f1-kernel-artifacts.md").read_text(encoding="utf-8")
    logs = (CARDS / "f1-key-log.md").read_text(encoding="utf-8")
    receipt, foreign = receipt_log_ids(logs)
    vectors = unique(r"\*\*Independent digest controls\.\*\* ([^\n]+)", seal)
    check(receipt == unique(r'log_id="(0x[0-9a-f]{64})"', vectors), "checkpoint grant log")
    expected = dict(zip(SCOPES, unique(
        r"for checkpoint is `(0x[0-9a-f]{64})` and for release is `(0x[0-9a-f]{64})`", vectors)))
    defs = json.loads("{" + unique(r"```json\n([\s\S]*?)\n```", seal.split("### 5.1 ")[0]) + "}",
                      object_pairs_hook=object_from_pairs)
    delegation = block(seal, "5.1")
    binding = block(kernel, "5.6", fragment=True)["overrides"]["/receipt_key_log"]
    passed = [0, 0]

    def case(schema, body, valid, name):
        check(validates(schema, body, defs) == valid, name)
        passed[int(valid)] += 1

    for kind, scopes in SCOPES.items():
        grant = dict(schema=SCHEMA, action="delegate", issued_at=1, scopes=scopes,
                     seal_key="rpk1." + encode(bytes(64)), key_class=kind)
        if kind == "checkpoint_seal":
            grant.update(effective_position=1, log_id=receipt)
        check(wrapper_hash(grant) == expected[kind], kind + " grant hash")
        print(kind, "grant", expected[kind])
        for altered in (dict(grant, issued_at=2), dict(grant, seal_key="rpk1." + encode(bytes([1])*64)),
                        dict(body=grant, schema=SCHEMA, seal="synthetic")):
            check(wrapper_hash(altered) != expected[kind], kind + " changed preimage")
        revoke = dict(grant, action="revoke", issued_at=2, delegation_body_digest=expected[kind])
        if kind == "checkpoint_seal":
            revoke["effective_position"] = 3
            for altered in (dict(grant, log_id=foreign), dict(grant, effective_position=2),
                            without(grant, "log_id")):
                check(wrapper_hash(altered) != expected[kind], "checkpoint log/position binding")
            # Syntactically valid foreign logs MUST fail the separate trust check at runtime.
            case(delegation, dict(revoke, log_id=foreign), True, "foreign revoke shape")
        case(delegation, dict(grant, delegation_body_digest=expected[kind]), False, "digest on grant")
        case(delegation, without(revoke, "delegation_body_digest"), False, "unnamed revocation")
        case(delegation, dict(revoke, delegation_body_digest="0x" + "A"*64), False, "digest case")
        for body in (grant, revoke):
            label = kind + " " + body["action"]
            case(delegation, body, True, label)
            for field in body:
                case(delegation, without(body, field), False, label + " missing " + field)
            for change in (dict(action="other"), dict(scopes=[]), dict(scopes=scopes*2),
                           dict(role="checkpoint"), dict(key_class="cold_root"),
                           dict(issued_at=U53+1), dict(seal_key="rpk1." + "A"*85 + "B")):
                case(delegation, dict(body, **change), False, label + " " + str(change))
            if kind == "checkpoint_seal":
                for change in (dict(log_id="x"*66), dict(scopes=scopes[::-1]),
                               dict(effective_position=0), dict(effective_position=U53+1)):
                    case(delegation, dict(body, **change), False, label + " " + str(change))
            else:
                for change in (dict(log_id=receipt), dict(effective_position=1)):
                    case(delegation, dict(body, **change), False, label + " " + str(change))

    head = dict(log_id=receipt, checkpoint_hash="0x"+"1"*64, tree_size=3)
    case(binding, head, True, "receipt head")
    for invalid in (None, *[without(head, k) for k in head], dict(head, tree_size=0),
                    dict(head, tree_size=U53+1), dict(head, tree_size=True),
                    dict(head, log_id="x"*66), dict(head, checkpoint_hash="1"*64),
                    dict(head, extra=0)):
        case(binding, invalid, False, "invalid receipt binding " + repr(invalid))
    print("PASS synthetic key and log ids, grant hashes and changed-preimage controls")
    print(f"PASS card schema subset: {passed[1]} accepted, {passed[0]} refused (seal key encoding modeled)")
    print("No signature, trust, revocation-state, inclusion-proof or implementation verification.")


if __name__ == "__main__":
    main()
