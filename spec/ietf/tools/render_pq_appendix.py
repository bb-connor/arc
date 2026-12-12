#!/usr/bin/env python3
"""Render the detached probes. Cryptographic checks belong to vectors/verify.py."""

import argparse
from base64 import urlsafe_b64decode
from hashlib import sha256, sha512
from pathlib import Path

from render_vectors import Fragment, check, loads_strict, write

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "vectors/signing-wrapper-v2.json"
# Review the bytes and rerun vectors/verify.py before accepting new answers.
VECTOR_SHA256 = "fa3fcc294cf78961986aabd562cd449fc19727655ce369fa0de294d80ffb4fcc"
DOMAIN = b"chio.signing-wrapper.v2\0"
SEED_PREFIX = "chio.public.wrapper-probe.v2/"


def seed(case):
    return sha256((SEED_PREFIX + case["role"]).encode()).hexdigest()


def worked_example(case):
    a = Fragment()
    a.para(
        "This example isolates the signing wrapper. A verifier can use the "
        "public key and signature below without generating a key pair. The "
        "seven body octets form a canonical JSON value but do not constitute "
        "a valid capability or receipt. Neither probe grants authority."
    )
    a.para(
        "All key material is public and reserved for testing. Unfold marked "
        "blocks according to {{RFC8792}} before decoding. The final line "
        "ending of each block is outside the value."
    )
    a.heading("Constructing the Message", "probe-message")
    a.para(f"The capability probe uses schema identifier `{case['schema_id']}` "
           "and the following body without a trailing newline.")
    a.block(case["canonical_body"], "json")
    a.para(
        "The message comprises three fields. The first is the ASCII domain "
        "label followed by one zero octet. The next two are the SHA-512 "
        "digests of the UTF-8 schema identifier and body, respectively. "
        "The schema identifier has no surrounding quotes. The following "
        "blocks show each field in hexadecimal, in message order."
    )
    a.block(DOMAIN.hex())
    a.block(sha512(case["schema_id"].encode()).hexdigest())
    a.block(sha512(case["canonical_body"].encode()).hexdigest())
    a.para("Concatenating the decoded fields yields this 152-octet message, "
           "shown in hexadecimal.")
    a.block(case["wrapper_hex"])
    a.heading("Verifying the Signature", "probe-verification")
    a.para("The test key comes from the following 32-octet seed in hexadecimal. "
           "The derivation appears in {{test-vectors}}.")
    a.block(seed(case))
    a.para("The encoded public key follows. The unpadded base64url text "
           "after `pk1.` decodes to 2592 octets.")
    a.block(case["public_key"])
    a.para("The expected key identifier is the following hexadecimal value.")
    a.block(case["key_id"])
    a.para("The encoded signature follows. The unpadded base64url text "
           "after `sig1.` decodes to 4627 octets.")
    a.block(case["signature"])
    a.para("Pure ML-DSA-87 verification with this public key, the 152-octet "
           "message, this signature and an empty context should succeed.")
    return a


def vectors(cases):
    b = Fragment()
    b.para(
        "Both probes use the exact body in {{examples}}. To reproduce each "
        f"key pair, append the lowercase role to `{SEED_PREFIX}` and "
        "use the SHA-256 digest of the resulting UTF-8 string as the seed "
        "for ML-DSA-87 KeyGen_internal. For these known answers only, use "
        "deterministic pure ML-DSA-87 signing with an empty context and "
        "32 zero octets for `rnd`. Randomized signatures can differ."
    )
    b.para("Each block gives the role, schema identifier, seed, key identifier, "
           "SHA-256 of the binary wrapper and SHA-256 of the raw signature, "
           "in that order. The last four lines are hexadecimal. The two "
           "SHA-256 checksums aid comparison and are outside the signed input.")
    for case in cases:
        signature = urlsafe_b64decode(case["signature"][5:] + "==")
        b.block("\n".join([
            case["role"], case["schema_id"], seed(case), case["key_id"],
            sha256(bytes.fromhex(case["wrapper_hex"])).hexdigest(),
            sha256(signature).hexdigest(),
        ]))
    b.heading("Expected Results", "probe-results")
    b.para("For each role, verification of the corresponding detached signature "
           "should succeed. Starting from the original inputs each time, "
           "verification should fail if the verifier substitutes the other "
           "schema identifier, changes the body to `{\"a\":2}`, uses the raw "
           "body as the message or toggles the low bit of the last signature "
           "octet. Rebuild the wrapper after each schema or body change.")
    b.para("For a downgrade control, construct an 88-octet message using "
           "`chio.signing-wrapper.v1` followed by a zero octet and the "
           "SHA-256 digests of the schema identifier and body in that order. "
           "A signature made over this message with the same test key should "
           "verify against that message in isolation and fail against the "
           "152-octet message. A protocol verifier never retries the old input.")
    b.para("For the capability probe, independently substitute the receipt "
           "role, key identifier or public key while retaining the expected "
           "capability binding. Each substitution should fail. Appending an "
           "equals sign to the encoded signature or supplying a space after "
           "the opening brace of the canonical body should also fail the "
           "vector format checks.")
    return b


def render(data):
    if sha256(data).hexdigest() != VECTOR_SHA256:
        raise ValueError("detached probe corpus differs from reviewed bytes")
    cases = loads_strict(data.decode("ascii"))["cases"]
    fragments = {"appendix-a.md": worked_example(cases[0]), "appendix-b.md": vectors(cases)}
    for fragment in fragments.values():
        fragment.verify()
    return fragments


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args()
    fragments = render(VECTOR.read_bytes())
    out = ROOT / "generated"
    if args.check:
        return check(fragments, out)
    write(fragments, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
