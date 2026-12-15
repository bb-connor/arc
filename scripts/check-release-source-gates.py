#!/usr/bin/env python3
"""Require completed, exact-source main checks before signing or publishing a release."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

import tomllib

# The release requirement: the release gate (core crate tests, cargo-deny
# bans, licenses and sources, the admin-credential, trust-boundary and
# test-only-feature gates) and the locked cargo-vet audit. ci.yml,
# release-qualification.yml and cve-monitor.yml still run, but no longer block
# a tag: they carry long formal and cross-language suites and daily advisory
# data not tied to this source.
REQUIRED = {
    "release-gate.yml": ("push", {"Release gate"}),
    "cargo-vet.yml": (None, {"cargo-vet (locked supply-chain audit)"}),
}


def github(path: str) -> dict:
    result = subprocess.run(
        ["gh", "api", path], check=True, capture_output=True, text=True, timeout=60
    )
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise TypeError("GitHub returned a non-object response")
    return value


def require_gates(repository: str, head: str, read=github) -> list[dict]:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("invalid repository")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("invalid source commit")
    evidence = []
    for filename, (event, names) in REQUIRED.items():
        prefix = f"repos/{repository}/actions"
        workflow = read(f"{prefix}/workflows/{filename}")
        workflow_id = workflow["id"]
        expected_path = f".github/workflows/{filename}"
        if workflow.get("path") != expected_path:
            raise ValueError(f"unexpected workflow path for {filename}")
        query = urlencode({"head_sha": head, "branch": "main", "per_page": 100})
        response = read(f"{prefix}/workflows/{workflow_id}/runs?{query}")
        runs = response["workflow_runs"]
        # Refuse a truncated history rather than silently choosing an older run.
        if response["total_count"] != len(runs):
            raise ValueError(f"incomplete run history for {filename}")
        eligible = [
            r
            for r in runs
            if (
                r.get("head_sha") == head
                and r.get("head_branch") == "main"
                and r.get("head_repository", {}).get("full_name") == repository
                and r.get("workflow_id") == workflow_id
                and r.get("path") == expected_path
                and r.get("event")
                in ({event} if event else {"push", "workflow_dispatch", "schedule"})
            )
        ]
        if not eligible:
            raise ValueError(f"no exact-source main run for {filename}")
        run = max(eligible, key=lambda r: (r["run_number"], r["id"]))
        if run.get("status") != "completed" or run.get("conclusion") != "success":
            raise ValueError(f"latest exact-source {filename} run did not succeed")
        attempt = run["run_attempt"]
        if not isinstance(attempt, int) or attempt < 1:
            raise ValueError("invalid run attempt")
        jobs_response = read(
            f"{prefix}/runs/{run['id']}/attempts/{attempt}/jobs?per_page=100"
        )
        jobs = jobs_response["jobs"]
        if jobs_response["total_count"] != len(jobs):
            raise ValueError(f"incomplete job history for {filename}")
        for name in names:
            matching = [job for job in jobs if job.get("name") == name]
            if len(matching) != 1 or any(
                job.get("run_id") != run["id"]
                or job.get("run_attempt") != attempt
                or job.get("head_sha") != head
                or job.get("status") != "completed"
                or job.get("conclusion") != "success"
                for job in matching
            ):
                raise ValueError(f"required job did not succeed: {name}")
        evidence.append(
            {
                "workflow": filename,
                "run": run["id"],
                "attempt": attempt,
                "head": head,
                "jobs": sorted(names),
            }
        )
    return evidence


def release_version(root: Path, tag: str, sdk: str | None, package: str | None) -> str:
    if sdk is None:
        manifest = tomllib.loads(
            (root / "crates/products/chio-cli/Cargo.toml").read_text()
        )
        version = manifest["package"]["version"]
        if isinstance(version, dict) and version == {"workspace": True}:
            version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"][
                "package"
            ]["version"]
        expected = {f"v{version}"}
    else:
        if sdk not in {"npm", "pypi"} or not package:
            raise ValueError("SDK source qualification requires its package")
        path = (root / package).resolve(strict=True)
        allowed = [root / "sdks" / ("typescript" if sdk == "npm" else "python")]
        if sdk == "pypi":
            allowed.append(root / "sdks/lambda")
        if not any(path.is_relative_to(base.resolve()) for base in allowed):
            raise ValueError("SDK package lies outside its source tree")
        if sdk == "npm":
            version = json.loads((path / "package.json").read_text())["version"]
            prefix = "ts"
        else:
            version = tomllib.loads((path / "pyproject.toml").read_text())["project"][
                "version"
            ]
            prefix = "py"
        expected = {f"{prefix}/v{version}", f"{prefix}/{path.name}-v{version}"}
    if not isinstance(version, str) or tag not in expected:
        raise ValueError("release tag does not match the selected package version")
    return version


def main(sdk: str | None = None, package: str | None = None) -> None:
    root = Path(__file__).resolve().parents[1]
    head = os.environ["GITHUB_SHA"]
    tag = os.environ["GITHUB_REF_NAME"]
    if os.environ.get("GITHUB_REF_TYPE") != "tag":
        raise ValueError("publication requires a tag event")
    version = release_version(root, tag, sdk, package)
    actual = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if actual != head:
        raise ValueError("checkout does not match the release source")
    tag_head = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
        cwd=root,
        text=True,
        stderr=subprocess.PIPE,
    ).strip()
    if tag_head != head:
        raise ValueError("release tag does not match the workflow source")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=root, check=True)
    evidence = require_gates(os.environ["GITHUB_REPOSITORY"], head)
    print(
        json.dumps({"source": head, "version": version, "checks": evidence}, indent=2)
    )


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--sdk", choices=("npm", "pypi"))
        parser.add_argument("--package")
        arguments = parser.parse_args()
        main(arguments.sdk, arguments.package)
    except (
        KeyError,
        ValueError,
        TypeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        # Do not echo gh stderr or environment values into release logs.
        print(f"release source gate refused: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
