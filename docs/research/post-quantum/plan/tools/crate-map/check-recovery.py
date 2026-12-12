#!/usr/bin/env python3
"""Check ARC #2054 CR-2/CR-7 by reading named Git blobs and the local plan."""
import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "4a714068aa0859de676565a196dd99f38ed5a63c"
CORE = "crates/core/chio-core-types/"
AUTH = "chio.authority-recovery.v1"
LIFECYCLE = "chio.authority-lifecycle.v1"
EXEMPT = {"ExemptJws", "ExemptDsse"}
COUNTS = {"SemanticRootRecovery": 7, "FlowRecovery": 12,
          "KeyLogRecovery": 1, "AuthorityRecovery": 1}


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
    unsigned = ids(source("src/signed_artifact.rs"), "UNSIGNED_BODY_SCHEMAS", r'"([^"]+)"')
    pending = ids(source("tests/support/ids_deleted_pending_removal.rs"),
                  "IDS_DELETED_PENDING_REMOVAL", r'\(\s*"(chio\.[^"]+)"\s*,')
    missing = ids(source("tests/support/ids_without_role.rs"), "IDS_WITHOUT_ROLE", r'\(\s*"([^"]+)"')
    groups = [rows.keys(), any_role, unsigned, pending, missing]
    check_disjoint(groups)
    if ref == PIN:
        require([len(names), *map(len, groups)] == [33, 286, 2, 39, 121, 0], "pin drift")
    return set(names), rows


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
    require("The approved enum has **36 roles**" in plan and
            f"snapshot at `{PIN[:10]}` has **33**" in plan,
            "wrong planned total or pin")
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


def controls(plan, names, rows, split):
    def reject(function, *args):
        try:
            function(*args)
        except ValueError:
            return
        raise ValueError("bad control passed " + function.__name__)

    example = next(line for line in plan.splitlines() if line.startswith("| `" + AUTH + "`"))
    for before, after in [(PIN[:10], "0000000000"), ("36 roles", "35 roles"),
                          (example, example + "\n" + example), (example, ""),
                          ("authority_recovery", "recovery"), ("FlowRecovery", "KeyLogRecovery")]:
        reject(check_plan, plan.replace(before, after, 1), split)
    reject(check_target, names | {"Recovery"}, rows, names, split)
    for schema, role in [(AUTH, "Capability"), (LIFECYCLE, "AuthorityRecovery"),
                         ("chio.key-log.event.v1", "FlowRecovery"),
                         ("chio.receipt.v1", "SemanticRootRecovery")]:
        reject(check_target, names, {**rows, schema: role}, names, split)
    reject(check_disjoint, [rows.keys(), {AUTH}])
    reject(unique, [(AUTH, "AuthorityRecovery"), (AUTH, "AuthorityRecovery")], "schema role row")
    print("PASS 13 negative controls")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", help="additional implementation commit or local ref")
    parser.add_argument("--self-test", action="store_true", help="also reject known bad mutations")
    args = parser.parse_args()
    names, base = read_registry(PIN)
    split = expected(base)
    target = (names - {"Recovery"}) | set(COUNTS)
    plan = (HERE.parents[1] / "cards/role-table-ruled.md").read_text(encoding="utf-8")
    check_plan(plan, split)
    projection = {**base, **split}
    check_target(target, projection, target, split)
    print(f"PASS baseline {PIN} 33 roles, plan 36, recovery 7/12/1 + 1 AuthorityRecovery")
    if args.self_test:
        controls(plan, target, projection, split)
    if args.candidate:
        ref = git("rev-parse", "--verify", "--end-of-options", args.candidate + "^{commit}").strip()
        roles, rows = read_registry(ref)
        check_target(roles, rows, target, split)
        print(f"PASS candidate {ref} 36 roles, {len(rows)} single-role ids")
    else:
        print("No candidate checked")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"FAIL {error}")
