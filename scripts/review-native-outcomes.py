"""Review-only native campaign. Print only public digests and test counts."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "crates/products/chio-cli/tests/fixtures/process-worker-outcomes"
SWARM = ROOT / "examples/reference-swarm"
BASE = "python:3.11-slim@sha256:d1053354624536b044162aaab1e418bd000ea35184fb1ae098ab3166b1072e72"
DOCKERFILE = "examples/reference-swarm/QualificationWorker.Dockerfile"
PINS = {
    "QualificationWorker.Dockerfile": "f627a633fcc0c1d0d7b8706de143b4b4bf2653161cbc2570f9305b97eb48f10b",
    "process-observe-worker.py": "412f616133382c6ffdec14fe6f735b898dcc61fb0aa9bbb19b0d197146bfb002",
    "process-worker.py": "81af24fca289618fe22da9b463acc64c654703194f791d7d0c0932c94cfdeb28",
    "qualify-process-budget.py": "ceec0310538496c79e06d3f7d8b858dfd1052be14ee4d317f438e7bf060ac089",
    "qualify-process-clean-exit.py": "922c1c3c381e8a1247ca73b21ebf63eca7b7178f7a3be1e3adb0bf96ba482053",
}
TESTS = (
    "retained_crash_outcomes_bind_actual_launches_without_inventing_exits",
    "clean_exit_outcome_verifies_its_actual_launch_exit",
)
PREFIX = "process_host::call_evidence::outcomes::native::tests::"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_inputs():
    for name, expected in PINS.items():
        require(digest(SWARM / name) == expected, name)
    provenance = json.loads((FIX / "provenance.json").read_text())
    for case, campaign in (("budget", "budget"), ("clean", "clean-exit")):
        row = provenance["current-native-" + case]
        file = f"qualify-process-{campaign}.py"
        require(row["campaign"] == "examples/reference-swarm/" + file, "campaign")
        require(row["campaign_sha256"] == PINS[file], "campaign digest")
        require(row["worker_base"] == BASE, "base")
        require(row["worker_dockerfile_sha256"] == PINS["QualificationWorker.Dockerfile"], "recipe")
        require(any(DOCKERFILE in cmd["argv"] and "BASE=" + BASE in cmd["argv"]
                    for cmd in row["capture_commands"]), "build provenance")


def check_launches(receipt, case, probe):
    launches = receipt["action"]["parameters"]["confinement"]
    require(len(launches) == {"budget": 4, "clean": 2}[case], "launch count")
    for launch in launches.values():
        require((launch["terminal"] is None) == (case == "budget"), "terminal evidence")
        record = launch["enforcement"]["metadata"]["cage_receipt"]["enforcement_record"]
        require(record["state"] == "fully_enforced", "enforcement")
        prepared = record["fully_enforced"]["prepared"]
        require(prepared["target_binding_digest"] == probe, "probe digest")
        for field in ("landlock_filesystem_status", "landlock_network_status", "seccomp_status"):
            require(prepared[field] == "fully_enforced", field)


def check_test(output, name):
    require(output.splitlines().count(f"test {name} ... ok") == 1, "missing exact test")
    summaries = [line for line in output.splitlines() if line.startswith("test result:")]
    require(len(summaries) == 1 and summaries[0].startswith(
        "test result: ok. 1 passed; 0 failed; 0 ignored;"), "test count")


def run(*args):
    # Never forward raw campaign data, failure dumps or subprocess commands.
    result = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=True)
    return result.stdout.decode(errors="replace").strip()


def review(tmp, anchors):
    check_inputs()
    require(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "host")
    require(run("findmnt", "-n", "-o", "FSTYPE", "-T", anchors) == "tmpfs", "tmpfs")
    require(run("docker", "info", "--format", "{{.OSType}}") == "linux", "Docker")
    source = run("git", "rev-parse", "HEAD")
    require(source == os.environ["REVIEW_SOURCE"] and not run("git", "status", "--porcelain"), "source")
    target = Path(os.environ["CARGO_TARGET_DIR"])
    runner = target.parent
    check_test((runner / "native-discovery.log").read_text(),
               "privileged_discovery_enforces_identity_filesystem_deadline_and_cleanup")
    binaries = tmp / "bin"
    binaries.mkdir()
    musl = "x86_64-unknown-linux-musl"
    gnu = "x86_64-unknown-linux-gnu"
    print("Building pinned native tools", flush=True)
    run("cargo", "build", "--locked", "-p", "chio-cli", "--bin", "chio",
        "--features", "real-linux-enforcement")
    run("env", "RUSTFLAGS=-D warnings -C debuginfo=0", "cargo", "build", "--locked",
        "--target", musl, "-p", "chio-cage-init", "--bin", "chio-cage-init",
        "--features", "real-linux-enforcement")
    run("env", "RUSTFLAGS=-C target-feature=+crt-static -C relocation-model=pie",
        "cargo", "build", "--locked", "--release", "--target", gnu,
        "-p", "chio-reference-tools", "--example", "enforcement-probe")
    tools = {}
    for path in (target / "debug/chio", target / musl / "debug/chio-cage-init",
                 target / gnu / "release/examples/enforcement-probe"):
        (binaries / path.name).symlink_to(path)
        tools[path.name] = digest(path)
    require(tools["chio-cage-init"] == digest(runner / "chio-cage-init"), "qualified helper")
    print("Building qualification image", flush=True)
    iid = tmp / "image.id"
    run("docker", "build", "--pull", "--no-cache", "--platform", "linux/amd64",
        "--build-arg", "BASE=" + BASE, "--iidfile", iid, "--label",
        "org.opencontainers.image.revision=" + source, "-f", DOCKERFILE, ".")
    image = iid.read_text().strip()
    require(re.fullmatch("sha256:[0-9a-f]{64}", image), "image ID")
    work = tmp / "captures"
    work.mkdir()
    print("Running and verifying both native campaigns", flush=True)
    run("bash", "scripts/recapture-process-worker-outcomes.sh", "--bin-dir", binaries,
        "--worker-image", image, "--work-dir", work, "--anchor-root", anchors)
    hashes = {}
    for case in ("budget", "clean"):
        report = json.loads((work / case / "campaign/qualification.json").read_text())
        require(report["worker_image"] == image and report["m5_acceptance_complete"] is False, "campaign")
        for suffix, staged in ((".json", "outcomes.json"), ("-pins.json", "pins.json"),
                               ("-kernel.pub", "campaign/state/authority.db.kernel.pub")):
            path = FIX / ("current-native-" + case + suffix)
            hashes[path.name] = digest(path)
            require(hashes[path.name] == digest(work / case / staged), "retained bytes")
        check_launches(json.loads((work / case / "outcomes.json").read_text()), case,
                       tools["enforcement-probe"])
    for test in TESTS:
        name = PREFIX + test
        output = run("cargo", "test", "--locked", "-p", "chio-cli", "--bin", "chio",
                     "--features", "real-linux-enforcement", name, "--", "--exact", "--format", "pretty")
        check_test(output, name)
        print(name, "1 passed", flush=True)
    print(json.dumps(dict(source=source, tools=tools, worker_base=BASE, inputs=PINS,
                          worker_image_id=image, fixture_sha256=hashes), sort_keys=True))


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryDirectory(dir="/dev/shm") as anchors:
        try:
            review(Path(scratch), Path(anchors))
        except Exception as error:
            raise SystemExit(f"Native review failed ({type(error).__name__})") from None
