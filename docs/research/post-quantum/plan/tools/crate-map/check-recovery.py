#!/usr/bin/env python3
"""Check ARC #2054 CR-2/CR-7 and B3/B2 by reading named Git blobs and the local plan."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter, namedtuple
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "4a714068aa0859de676565a196dd99f38ed5a63c"
RECOVERY_PIN = "9897f9d648e72783ecd9c9e227a20cc382255b0a"
CHANNEL_PIN = "c18fb537ed48f93eef2e47338f461451c8b3cda1"
ECONOMIC_IDS = {"chio.economy.anchor-view.v1", "chio.economy.state-batch.v1",
                "chio.economy.effect-dispatch-commit.v1"}
CORE = "crates/core/chio-core-types/"
AUTH = "chio.authority-recovery.v1"
LIFECYCLE = "chio.authority-lifecycle.v1"
EXEMPT = {"ExemptJws", "ExemptDsse"}
COUNTS = {"SemanticRootRecovery": 7, "FlowRecovery": 12,
          "KeyLogRecovery": 1, "AuthorityRecovery": 1}


Registry = namedtuple("Registry", "names rows unsigned pending")
CHANNEL_ROLES = {"ChannelFunding", "ChannelReservation", "ChannelReleasePublisher"}
RESERVATION = "chio.channel.reservation.v1"
PAYER = "chio.channel.reservation-payer.v1"
RESERVER = "chio.channel.reservation-authority.v1"
RELEASE = "chio.channel.release-authorization.v1"
FUNDING = "chio.channel.funding-evidence.v1"
CHANNEL = {
    FUNDING: "ChannelFunding",
    "chio.channel.funding-acknowledgement.v1": "ChannelFunding",
    RESERVATION: "unsigned-body",
    RESERVER: "ChannelReservation",
    PAYER: "Subject",
    RELEASE: "ChannelReleasePublisher",
    "chio.channel.open-intent.v1": "Subject",
    "chio.channel.open.v1": "Subject",
    "chio.channel.state.v1": "Subject",
    "chio.channel.close.v1": "Subject",
    "chio.channel.dispute.v1": "Subject",
    "chio.channel.terminal-outcome-commitment.v1": "Receipt",
}
D2 = "chio.workflow.vendor-attestation.v1"
CR1 = "chio.holder-key-binding.v1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=HERE, text=True)


def between(text, start, end):
    _, found, tail = text.partition(start)
    body, closed, rest = tail.partition(end)
    require(found and closed and start not in rest, f"missing or ambiguous {start}")
    return body


def unique(pairs, name):
    table = dict(pairs)
    require(table and len(table) == len(pairs), f"empty or duplicate {name}")
    return table


def wire(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def array(text, name):
    declaration = between(text, "const " + name + ":", "];")
    require("= &[" in declaration, f"unexpected {name} syntax")
    return declaration.split("= &[", 1)[1]


def check_disjoint(groups):
    require(sum(map(len, groups)) == len(set().union(*groups)), "overlapping registry homes")


MANIFEST = "spec/schemas/MANIFEST.sha256"
REGISTRY = "spec/schemas/registry.json"


def check_manifest(payload, manifest):
    # Match manifest_text in scripts/gen-signed-artifact-schemas.py. The
    # self-hash excludes exactly its own line. Hash raw blobs, never a checkout.
    lines = manifest.decode("utf-8").splitlines(keepends=True)
    rows = []
    for line in lines:
        match = re.fullmatch(r"([a-f0-9]{64})  (spec/schemas/[^\r\n]+)\n", line)
        require(match, "invalid manifest entry")
        digest, path = match.groups()
        rows.append((path, digest))
    hashes = unique(rows, "manifest path")
    require(list(hashes) == sorted(hashes), "unsorted manifest")
    registry_digest = hashlib.sha256(payload).hexdigest()
    require(hashes.get(REGISTRY) == registry_digest,
            f"registry manifest mismatch: expected {registry_digest}, got {hashes.get(REGISTRY)}")
    preimage = "".join(line for line, (path, _) in zip(lines, rows) if path != MANIFEST)
    require(hashes.get(MANIFEST) == hashlib.sha256(preimage.encode()).hexdigest(),
            "manifest self-hash mismatch")


def blob(ref, path):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "show", f"{ref}:{path}"], cwd=HERE)


def read_registry(ref):
    def source(path):
        raw = git("show", f"{ref}:{CORE}{path}")
        return re.sub(r"(?m)^\s*//.*$", "", raw)

    roles = source("src/crypto/role.rs")
    require('#[serde(rename_all = "snake_case")]\npub enum AuthorityRole {' in roles,
            "unexpected AuthorityRole serialization")
    variants = between(roles, "pub enum AuthorityRole {", "}")
    names = [x.strip() for x in variants.split(",") if x.strip()]
    require(len(names) == len(set(names)) and all(x.isidentifier() for x in names),
            "duplicate variant or unknown enum syntax")
    all_roles = between(roles, "pub const ALL: [AuthorityRole; ", "];")
    count, entries = all_roles.split("] = [")
    require(int(count) == len(names) and
            [x.strip() for x in entries.split(",") if x.strip()] == ["Self::" + x for x in names],
            "AuthorityRole::ALL differs from enum")
    wires = unique(re.findall(r'Self::(\w+)\s*=>\s*"([^"]+)"', roles), "wire name key")
    require(wires == {name: wire(name) for name in names}
            and len(set(wires.values())) == len(names), "wire names differ from enum")

    table = source("src/signed_artifact/roles.rs")
    body = array(table, "SCHEMA_ROLES")
    row = re.compile(r'\(\s*"([^"]+)"\s*,\s*(\w+)\s*,?\s*\)\s*,?')
    require(not row.sub("", body).strip(), "unparsed schema role row")
    rows = unique(row.findall(body), "schema role row")
    require(set(rows.values()) == set(names) - EXEMPT, "unknown, empty or exempt signing role")

    def ids(text, name, pattern):
        items = re.findall(pattern, array(text, name))
        require(len(items) == len(set(items)), f"duplicate id in {name}")
        return set(items)

    any_role = ids(table, "ANY_ROLE_SCHEMAS", r'"([^"]+)"')
    require(any_role == {"chio.key-log.key-authorization.v1", "chio.keyring.artifact-signature.v1"},
            "custody exception changed")
    artifacts = source("src/signed_artifact.rs")
    constants = dict(re.findall(r'const (\w+): &str =\s*"([^"]+)"', artifacts))
    unsigned_list = [constants.get(x.strip(), x.strip().strip('"'))
                     for x in array(artifacts, "UNSIGNED_BODY_SCHEMAS").split(",") if x.strip()]
    unsigned = set(unsigned_list)
    require(len(unsigned_list) == len(unsigned), "duplicate unsigned body")
    pending = ids(source("tests/support/ids_deleted_pending_removal.rs"),
                  "IDS_DELETED_PENDING_REMOVAL", r'\(\s*"(chio\.[^"]+)"\s*,')
    missing = ids(source("tests/support/ids_without_role.rs"), "IDS_WITHOUT_ROLE", r'\(\s*"([^"]+)"')
    groups = [rows.keys(), any_role, unsigned, pending, missing]
    check_disjoint(groups)
    if ref == PIN:
        require([len(names), *map(len, groups)] == [33, 286, 2, 39, 121, 0], "pin drift")
    require(not missing, "unassigned ids")
    payload = blob(ref, REGISTRY)
    catalog = json.loads(payload)["artifacts"]
    kinds = unique([(item["schema"], item.get("kind")) for item in catalog], "JSON schema")
    changed = unsigned ^ {k for k, v in kinds.items() if v == "unsigned-body"}
    require(not changed, f"unsigned ids differ between source and JSON: {sorted(changed)}")
    check_manifest(payload, blob(ref, MANIFEST))
    frozen_later = ids(source("tests/support/pending_body_freeze.rs"),
                       "PENDING_BODY_FREEZE_IDS", r'\(\s*"([^"]+)"\s*,')
    require(set().union(*groups) - kinds.keys() == frozen_later, "metadata exceptions differ")
    return Registry(set(names), rows, unsigned, pending)


def expected(base):
    # Derive membership independently of the Markdown row order and proposed candidate.
    split = {}
    for schema, role in base.items():
        if role != "Recovery":
            continue
        if schema == "chio.key-log.event.v1":
            split[schema] = "KeyLogRecovery"
        elif (schema.startswith("chio.recovery.signed-semantic-")
              or schema == "chio.recovery.signed-scoped-endorsement.v1"):
            split[schema] = "SemanticRootRecovery"
        else:
            split[schema] = "FlowRecovery"
    require(AUTH not in base and len(split) == 20, "wrong recovery baseline")
    split[AUTH] = "AuthorityRecovery"
    require(Counter(split.values()) == COUNTS, "wrong split")
    return split


def check_plan(plan, split):
    require("The approved enum has **40 roles**" in plan and
            f"channel checkpoint at `{CHANNEL_PIN[:10]}` has **39 roles**" in plan and
            f"recovery checkpoint at `{RECOVERY_PIN[:10]}` has **36 roles**" in plan and
            f"snapshot at `{PIN[:10]}` has **33**" in plan,
            "wrong planned total or pin")
    economic = between(plan, "| Economic schema | Role |\n|---|---|\n", "\n\n")
    expected_rows = {f"| `{schema}` | `EconomicAnchor` |" for schema in ECONOMIC_IDS}
    require(len(economic.splitlines()) == 3 and set(economic.splitlines()) == expected_rows,
            "economic role table differs")
    layer = between(plan, "### B3 channel layer", "| Channel schema | Role or kind |")
    for role in CHANNEL_ROLES:
        require(f"`{wire(role)}`" in layer, f"missing channel wire name for {role}")
    channel = between(plan, "| Channel schema | Role or kind |\n|---|---|\n", "\n\n")
    entries = []
    for line in channel.splitlines():
        values = re.fullmatch(r"\| `([^`]+)` \| `([\w-]+)` \|", line)
        require(values, f"invalid channel plan row {line}")
        entries.append(values.groups())
    require(unique(entries, "channel plan row") == CHANNEL, "channel plan differs")
    body = between(plan, "| Schema | Role | Wire name |\n|---|---|---|\n", "\n\n")
    parsed = []
    for line in body.splitlines():
        columns = re.fullmatch(r"\| `([^`]+)` \| `(\w+)` \| `(\w+)` \|", line)
        require(columns, f"invalid plan row {line}")
        schema, name, value = columns.groups()
        parsed.append((schema, (name, value)))
    require(unique(parsed, "plan row") == {k: (v, wire(v)) for k, v in split.items()},
            "plan recovery mapping or wire name differs")


def check_target(names, rows, target, split):
    require(names == target and len(names) == 36, "candidate role set differs")
    actual = {k: v for k, v in rows.items() if v in COUNTS or k in split}
    require(actual == split, f"recovery differences {sorted(actual.items() ^ split.items())}")
    require(rows.get(LIFECYCLE) == "Capability", "lifecycle must stay on Capability")


def channel_projection(checkpoint, additions=frozenset()):
    require(additions <= {CR1, D2}, "unapproved optional schema")
    rows = dict(checkpoint.rows)
    require(rows.pop(RESERVATION) == "Subject", "unexpected reservation baseline")
    rows.update({k: v for k, v in CHANNEL.items() if k != RESERVATION})
    rows.update(dict.fromkeys(additions, "Subject"))
    result = Registry(checkpoint.names | CHANNEL_ROLES, rows,
                      checkpoint.unsigned | {RESERVATION}, checkpoint.pending)
    require(len(result.names) == 39 and len(result.rows) == 288 + len(additions) and
            len(result.unsigned) == 40, "unexpected B3 projection")
    return result


def economic_projection(channel):
    require(ECONOMIC_IDS <= channel.pending, "economic ids must be pending at B3")
    rows = {**channel.rows, **dict.fromkeys(ECONOMIC_IDS, "EconomicAnchor")}
    result = Registry(channel.names | {"EconomicAnchor"}, rows,
                      channel.unsigned, channel.pending - ECONOMIC_IDS)
    require((len(result.names), len(rows), len(result.unsigned), len(result.pending))
            == (40, 291, 40, 118), "unexpected isolated B2 projection")
    return result


def compare(actual, target):
    for key in Registry._fields:
        got, wanted = getattr(actual, key), getattr(target, key)
        if got != wanted:
            if key == "rows":
                got, wanted = got.items(), wanted.items()
            raise ValueError(f"{key} differ: {sorted(got ^ wanted)}")


def controls(plan, checkpoint, split):
    rejected = 0

    def reject(function, *args):
        nonlocal rejected
        try:
            function(*args)
        except ValueError:
            rejected += 1
            return
        raise ValueError("bad control passed " + function.__name__)

    payload, manifest = blob(RECOVERY_PIN, REGISTRY), blob(RECOVERY_PIN, MANIFEST)
    check_manifest(payload, manifest)
    reject(check_manifest, payload + b" ", manifest)
    altered = re.sub(rb"(?m)^[a-f0-9]{64}  spec/schemas/MANIFEST[.]sha256$",
                     b"0" * 64 + b"  spec/schemas/MANIFEST.sha256", manifest)
    reject(check_manifest, payload, altered)
    reject(check_manifest, payload, manifest + manifest.splitlines(keepends=True)[-1])
    example = next(line for line in plan.splitlines() if line.startswith("| `" + AUTH + "`"))
    for before, after in [(PIN[:10], "0000000000"), (RECOVERY_PIN[:10], "badref"),
                          ("40 roles", "41 roles"), (CHANNEL_PIN[:10], "badref"),
                          ("36 roles", "35 roles"), ("39 roles", "38 roles"),
                          ("channel_funding", "channel_funds"),
                          (example, example + "\n" + example), (example, ""),
                          ("authority_recovery", "recovery"), ("FlowRecovery", "KeyLogRecovery"),
                          (PAYER, RESERVER), ("ChannelReleasePublisher` |", "ChannelFunding` |")]:
        reject(check_plan, plan.replace(before, after, 1), split)
    names, rows = checkpoint.names, checkpoint.rows
    reject(check_target, names | {"Recovery"}, rows, names, split)
    for schema, role in [(AUTH, "Capability"), (LIFECYCLE, "AuthorityRecovery"),
                         ("chio.key-log.event.v1", "FlowRecovery"),
                         ("chio.receipt.v1", "SemanticRootRecovery")]:
        reject(check_target, names, {**rows, schema: role}, names, split)
    reject(check_disjoint, [rows.keys(), {AUTH}])
    reject(unique, [(AUTH, "AuthorityRecovery"), (AUTH, "AuthorityRecovery")], "schema role row")

    b3 = channel_projection(checkpoint)
    b2 = economic_projection(b3)
    reject(compare, b3, b2)
    for schema in ECONOMIC_IDS:
        reject(compare, b2._replace(rows={**b2.rows, schema: "Subject"}), b2)
        reject(compare, b2._replace(pending=b2.pending | {schema}), b2)
        reject(check_plan, plan.replace(schema, "unexpected"), split)
    reject(compare, checkpoint, b3)
    for name in CHANNEL_ROLES:
        reject(compare, b3._replace(names=b3.names - {name}), b3)
    for left, right in [(RESERVER, PAYER), (RELEASE, FUNDING), (AUTH, LIFECYCLE)]:
        swapped = dict(b3.rows)
        swapped[left], swapped[right] = swapped[right], swapped[left]
        reject(compare, b3._replace(rows=swapped), b3)
    reject(compare, b3._replace(unsigned=checkpoint.unsigned), b3)
    reject(compare, b3._replace(rows={**b3.rows, RESERVATION: "Subject"}), b3)
    for additions in ({D2}, {CR1}, {D2, CR1}):
        expanded = channel_projection(checkpoint, additions)
        compare(b3._replace(rows={**b3.rows, **dict.fromkeys(additions, "Subject")}), expanded)
        reject(compare, expanded, b3)
        reject(compare, b3, expanded)
        wrong = {**expanded.rows, **dict.fromkeys(additions, "Receipt")}
        reject(compare, expanded._replace(rows=wrong), expanded)
    print(f"PASS {rejected} negative controls and three optional addition sets")


def candidate(ref, expected_registry, label):
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    actual = read_registry(commit)
    compare(actual, expected_registry)
    print(f"PASS {label} {commit} {len(actual.names)} roles, {len(actual.rows)} single-role ids, "
          f"{len(actual.unsigned)} unsigned bodies")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", help="36-role recovery commit or local ref")
    parser.add_argument("--channel-candidate", help="39-role B3 commit or local ref")
    parser.add_argument("--economic-candidate", help="isolated 40-role B2 commit or local ref")
    parser.add_argument("--with-d2", action="store_true", help="require vendor attestation on B3")
    parser.add_argument("--with-cr1", action="store_true", help="require holder binding on B3")
    parser.add_argument("--self-test", action="store_true", help="also reject known bad mutations")
    args = parser.parse_args()
    additions = {k for k, enabled in [(D2, args.with_d2), (CR1, args.with_cr1)] if enabled}
    if additions and not args.channel_candidate:
        parser.error("optional registrations require --channel-candidate")

    base = read_registry(PIN)
    split = expected(base.rows)
    target = (base.names - {"Recovery"}) | set(COUNTS)
    plan = (HERE.parents[1] / "cards/role-table-ruled.md").read_text(encoding="utf-8")
    check_plan(plan, split)
    checkpoint = read_registry(RECOVERY_PIN)
    check_target(checkpoint.names, checkpoint.rows, target, split)
    compare(checkpoint, base._replace(names=target, rows={**base.rows, **split}))
    b3 = channel_projection(checkpoint, additions)
    channel = read_registry(CHANNEL_PIN)
    compare(channel, channel_projection(checkpoint))
    b2 = economic_projection(channel)
    print(f"PASS {PIN} 33 roles, {RECOVERY_PIN} 36 roles, {CHANNEL_PIN} 39 roles, plan 40 roles")
    if args.self_test:
        controls(plan, checkpoint, split)
    if args.candidate:
        candidate(args.candidate, checkpoint, "recovery candidate")
    if args.channel_candidate:
        candidate(args.channel_candidate, b3, "channel candidate")
    else:
        print("No additional channel candidate checked")
    if args.economic_candidate:
        candidate(args.economic_candidate, b2, "economic candidate")
    else:
        print("No economic candidate checked")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"FAIL {error}")
