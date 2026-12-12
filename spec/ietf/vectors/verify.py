#!/usr/bin/env python3
"""Detached ML-DSA-87 test vectors. All key material is public and fixed."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


OPENSSL = os.environ.get("OPENSSL", "openssl")
VECTOR = Path(__file__).with_name("signing-wrapper-v2.json")
# Fixed public key identifiers, independent of the input file.
PINS = {
    "capability": "6534c7e1037bd4c35b5906f161741ab04f87bdc2dd6860ead0c219721e25071d",
    "receipt": "9646e692f021ca87277011f6dc063da0cef3f66c5c9025add4f28ea027448975",
}
# ML-DSA-87 SPKI header and seed-only PrivateKeyInfo header.
SPKI = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
SEED_HEADER = bytes.fromhex("3034020100300b060960864801650304031304228020")
BODY = b'{"a":1}'
SCOPE = "detached signing wrapper only"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def label(prefix, raw):
    return prefix + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode(prefix, value, length):
    require(value.startswith(prefix), "label")
    text = value[len(prefix) :]
    raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    require(len(raw) == length and label(prefix, raw) == value, "noncanonical text")
    return raw


def key_id(raw):
    return hashlib.sha256(b"chio.key-id.v1\0pk1\0" + raw).hexdigest()


def wrapper(schema, body, version=2):
    h = hashlib.sha512 if version == 2 else hashlib.sha256
    return (
        f"chio.signing-wrapper.v{version}\0".encode("ascii")
        + h(schema.encode("utf-8")).digest()
        + h(body).digest()
    )


def openssl(*args):
    return subprocess.check_output([OPENSSL, *args])


def make(role, work):
    # This entry point has no external key or message parameters.
    seed = hashlib.sha256(("chio.public.wrapper-probe.v2/" + role).encode()).digest()
    key = work / "public-test-seed.der"
    key.write_bytes(SEED_HEADER + seed)
    public = openssl("pkey", "-in", key, "-inform", "DER", "-pubout", "-outform", "DER")
    require(public.startswith(SPKI), "unexpected ML-DSA-87 SPKI")
    raw = public[len(SPKI) :]
    require(key_id(raw) == PINS[role], "seed expansion")
    schema = f"chio.{role}.v1"

    def sign(message):
        path = work / "message"
        path.write_bytes(message)
        signature = openssl(
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            key,
            "-keyform",
            "DER",
            "-pkeyopt",
            "deterministic:1",
            "-in",
            path,
        )
        return label("sig1.", signature)

    current = wrapper(schema, BODY)
    former = wrapper(schema, BODY, 1)
    return {
        "schema_id": schema,
        "role": role,
        "canonical_body": BODY.decode(),
        "key_id": key_id(raw),
        "public_key": label("pk1.", raw),
        "wrapper_hex": current.hex(),
        "signature": sign(current),
        "former_wrapper_hex": former.hex(),
        "former_signature": sign(former),
    }


def check_signature(work, raw, sig, message, expected):
    pub, signature, msg = (work / s for s in ("public.der", "signature", "msg"))
    pub.write_bytes(SPKI + raw)
    signature.write_bytes(sig)
    msg.write_bytes(message)
    result = subprocess.run(
        [
            OPENSSL,
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            pub,
            "-sigfile",
            signature,
            "-in",
            msg,
        ],
        capture_output=True,
    )
    # A tool failure cannot satisfy a negative test.
    require(
        result.returncode == 0
        if expected
        else result.returncode == 1
        and b"Signature Verification Failure" in result.stdout,
        f"unexpected verification outcome {result.returncode}: {result.stderr!r}",
    )


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate member")
    return result


def verify(data, work):
    require(set(data) == {"scope", "cases"} and data["scope"] == SCOPE, "scope")
    cases = data["cases"]
    require(len(cases) == len(PINS), "case count")
    for case in cases:
        require(
            set(case)
            == {
                "role",
                "schema_id",
                "canonical_body",
                "key_id",
                "public_key",
                "wrapper_hex",
                "signature",
                "former_wrapper_hex",
                "former_signature",
            },
            "case fields",
        )
        role = case["role"]
        require(role in PINS, "unknown role")
        schema = f"chio.{role}.v1"
        require(case["schema_id"] == schema, "role/schema mismatch")
        # The probe has just one ASCII name and one integer. No general JCS
        # implementation is needed to check its exact canonical representation.
        require(case["canonical_body"].encode("utf-8") == BODY, "body")
        raw = decode("pk1.", case["public_key"], 2592)
        require(key_id(raw) == PINS[role] == case["key_id"], "role pin")
        sig = decode("sig1.", case["signature"], 4627)
        old_sig = decode("sig1.", case["former_signature"], 4627)
        current, old = wrapper(schema, BODY), wrapper(schema, BODY, 1)
        require(len(current) == 152 and current.hex() == case["wrapper_hex"], "wrapper")
        require(len(old) == 88 and old.hex() == case["former_wrapper_hex"], "former")
        other = next(r for r in PINS if r != role)
        check_signature(work, raw, sig, current, True)
        check_signature(work, raw, old_sig, old, True)
        check_signature(work, raw, old_sig, current, False)
        check_signature(work, raw, sig, wrapper(schema, b'{"a":2}'), False)
        check_signature(work, raw, sig, wrapper(f"chio.{other}.v1", BODY), False)
        check_signature(work, raw, sig, BODY, False)
        check_signature(work, raw, sig[:-1] + bytes([sig[-1] ^ 1]), current, False)

    require([c["role"] for c in cases] == list(PINS), "role inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--emit", action="store_true", help="write public KAT JSON to stdout"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        if args.emit:
            data = {"scope": SCOPE, "cases": [make(role, work) for role in PINS]}
            verify(data, work)
            print(json.dumps(data, indent=2))
            return
        data = json.loads(VECTOR.read_bytes(), object_pairs_hook=unique)
        verify(data, work)
        for field, invalid in [
            ("role", "receipt"),
            ("key_id", PINS["receipt"]),
            ("public_key", data["cases"][1]["public_key"]),
            ("signature", data["cases"][0]["signature"] + "="),
            ("canonical_body", '{ "a": 1 }'),
        ]:
            changed = [dict(data["cases"][0], **{field: invalid}), data["cases"][1]]
            try:
                verify(dict(data, cases=changed), work)
            except ValueError:
                continue
            raise ValueError(f"accepted altered {field}")
        print("PASS: 2 detached v2 probes, 2 former-input controls, 15 refusals")


if __name__ == "__main__":
    main()
