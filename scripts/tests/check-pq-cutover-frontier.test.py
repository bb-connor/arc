#!/usr/bin/env python3
"""Self-test for scripts/check-pq-cutover-frontier.py.

Each test builds a two-crate workspace in a temporary git repository and
puts a fake `cargo` first on PATH, so no Rust toolchain is needed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check-pq-cutover-frontier.py"
HEADER = 'schema = "chio.pq_cutover_frontier.v1"\n'

# Answers `cargo metadata` from a JSON file and `cargo check` from two text
# files. Every other subcommand exits with FAKE_CARGO_EXIT (default 0), or
# 101 when its command line contains FAKE_CARGO_FAIL_ON.
FAKE_CARGO = """\
import os
import sys

args = sys.argv[1:]
line = " ".join(["cargo", *args])
with open(os.environ["FAKE_CARGO_LOG"], "a", encoding="utf-8") as log:
    log.write(line + "\\n")
if args[:1] == ["metadata"]:
    with open(os.environ["FAKE_CARGO_METADATA"], encoding="utf-8") as handle:
        sys.stdout.write(handle.read())
    sys.exit(0)
if args[:1] == ["check"] and "json" in args:
    with open(os.environ["FAKE_CARGO_CHECK_STDOUT"], encoding="utf-8") as handle:
        sys.stdout.write(handle.read())
    with open(os.environ["FAKE_CARGO_CHECK_STDERR"], encoding="utf-8") as handle:
        sys.stderr.write(handle.read())
    sys.exit(101 if os.environ.get("FAKE_CARGO_CHECK_FAILED") else 0)
fail_on = os.environ.get("FAKE_CARGO_FAIL_ON")
if fail_on and fail_on in line:
    sys.exit(101)
sys.exit(int(os.environ.get("FAKE_CARGO_EXIT", "0")))
"""

FAKE_KANI_RUNNER = """\
echo "$*" >> "$FAKE_KANI_LOG"
case " $* " in
  *" --crate ${FAKE_KANI_FAIL_CRATE:-none} "*) exit 1 ;;
esac
exit 0
"""

KANI_MANIFEST = """\
schema = "chio.kani.multi-crate.v1"

[[harness]]
crate = "alpha"
harness = "alpha_one"
default_unwind = 1
timeout_secs = 60
lane = "pr"

[[harness]]
crate = "beta"
harness = "beta_one"
default_unwind = 1
timeout_secs = 60
lane = "pr"

[[harness]]
crate = "beta"
harness = "beta_nightly"
default_unwind = 1
timeout_secs = 60
lane = "nightly"

[[harness]]
crate = "gamma"
harness = "gamma_one"
default_unwind = 1
timeout_secs = 60
lane = "pr"
"""

MEMBERS = ("alpha", "beta")


def package_id(name: str) -> str:
    return f"path+file:///workspace/crates/{name}#{name}@0.1.0"


def row(name: str, wave: str = "w1a", commands: list[str] | None = None) -> str:
    text = f'[[crate]]\nname = "{name}"\nwave = "{wave}"\n'
    if commands is not None:
        text += "commands = [" + ", ".join(json.dumps(c) for c in commands) + "]\n"
    return text + "\n"


class FrontierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="chio-pq-frontier-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "repo"
        self.tools = base / "tools"
        self.bin = base / "bin"
        for directory in (self.root / "scripts", self.tools, self.bin):
            directory.mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.root / "scripts" / SCRIPT.name)

        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/alpha", "crates/beta"]\n')
        for name in MEMBERS:
            self.write(
                f"crates/{name}/Cargo.toml",
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            self.write(f"crates/{name}/src/lib.rs", "pub fn f() {}\n")
        self.write("scripts/pq-cutover-ignore-baseline.tsv", "# empty\n")
        self.write("scripts/run-kani-manifest.sh", FAKE_KANI_RUNNER)
        self.write(".kani/harnesses.toml", KANI_MANIFEST)
        self.frontier("")

        metadata = {
            "packages": [{"id": package_id(name), "name": name} for name in MEMBERS],
            "workspace_members": [package_id(name) for name in MEMBERS],
        }
        (self.tools / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
        (self.tools / "check.out").write_text("", encoding="utf-8")
        (self.tools / "check.err").write_text("", encoding="utf-8")
        cargo = self.bin / "cargo"
        cargo.write_text(f"#!{sys.executable}\n{FAKE_CARGO}", encoding="utf-8")
        cargo.chmod(0o755)

        self.env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": os.environ.get("HOME", str(base)),
            "FAKE_CARGO_LOG": str(self.tools / "cargo.log"),
            "FAKE_CARGO_METADATA": str(self.tools / "metadata.json"),
            "FAKE_CARGO_CHECK_STDOUT": str(self.tools / "check.out"),
            "FAKE_CARGO_CHECK_STDERR": str(self.tools / "check.err"),
            "FAKE_KANI_LOG": str(self.tools / "kani.log"),
        }
        self.git("init", "-q")

    # -- helpers -----------------------------------------------------------

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def frontier(self, rows: str) -> None:
        self.write("ci-gates/pq-cutover-frontier.toml", HEADER + "\n" + rows)

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def run_script(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        command, *rest = args
        return subprocess.run(
            [
                sys.executable, "-I", str(self.root / "scripts" / SCRIPT.name),
                command, "--root", str(self.root), *rest,
            ],
            cwd=self.root,
            env={**self.env, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    def cargo_calls(self) -> list[str]:
        log = self.tools / "cargo.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def kani_calls(self) -> list[str]:
        log = self.tools / "kani.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def last_line(self, result: subprocess.CompletedProcess[str]) -> str:
        return result.stdout.strip().splitlines()[-1]

    def check_messages(self, messages: list[dict[str, object]], stderr: str = "") -> None:
        text = "".join(json.dumps(message) + "\n" for message in messages)
        (self.tools / "check.out").write_text(text, encoding="utf-8")
        (self.tools / "check.err").write_text(stderr, encoding="utf-8")

    def rust(self, rel: str, text: str) -> None:
        self.write(rel, text)
        self.git("add", "--", rel)

    # -- frontier file -----------------------------------------------------

    def test_empty_frontier_validates_and_run_exits_zero(self) -> None:
        result = self.run_script("validate")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_script("run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "frontier: empty")
        self.assertEqual(self.cargo_calls(), [
            "cargo metadata --no-deps --format-version 1",
            "cargo metadata --no-deps --format-version 1",
        ])

    def test_unknown_key_duplicate_and_unsorted_rows_are_exit_2(self) -> None:
        cases = {
            "unknown row key": row("alpha").replace('wave = "w1a"\n', 'wave = "w1a"\nowner = "x"\n'),
            "unknown top-level key": 'extra = 1\n' + row("alpha"),
            "duplicate": row("alpha") + row("alpha"),
            "unsorted": row("beta") + row("alpha"),
            "empty wave": row("alpha", wave=""),
            "missing wave": '[[crate]]\nname = "alpha"\n',
        }
        for label, rows in cases.items():
            with self.subTest(case=label):
                self.frontier(rows)
                result = self.run_script("validate")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("frontier: ", result.stderr)
        self.write("ci-gates/pq-cutover-frontier.toml", 'schema = "chio.pq_cutover_frontier.v0"\n')
        self.assertEqual(self.run_script("validate").returncode, 2)

    def test_row_for_a_non_member_is_exit_2(self) -> None:
        self.frontier(row("alpha") + row("zeta"))
        result = self.run_script("validate")
        self.assertEqual(result.returncode, 2)
        self.assertIn("'zeta' is not a workspace member", result.stderr)
        result = self.run_script("run")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("cargo test -p alpha", self.cargo_calls())

    def test_command_must_start_with_an_allowed_cargo_verb_and_name_the_crate(self) -> None:
        bad = [
            "cargo run -p alpha",
            "cargo fmt -p alpha",
            "sh -c 'cargo test -p alpha'",
            " cargo test -p alpha",
            "cargo test",
            "cargo test -p beta",
            "cargo test -p alpha -p beta",
            "cargo test -p alpha --workspace",
            "cargo test -p alpha --package beta",
            "cargo test -palpha",
            "cargo test -p alpha 'unterminated",
        ]
        for command in bad:
            with self.subTest(command=command):
                self.frontier(row("alpha", commands=[command]))
                result = self.run_script("validate")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.frontier(row("alpha", commands=[]))
        self.assertEqual(self.run_script("validate").returncode, 2)
        good = [
            "cargo test -p alpha",
            "cargo check -p alpha --no-default-features --target wasm32-unknown-unknown",
            "cargo build -p alpha --release",
            "cargo clippy -p alpha --all-targets -- -D warnings",
            "cargo test -p alpha -- -p not-a-package-flag",
        ]
        self.frontier(row("alpha", commands=good))
        result = self.run_script("validate")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_default_command_is_cargo_test_p_name(self) -> None:
        self.frontier(row("alpha"))
        result = self.run_script("run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("cargo test -p alpha", self.cargo_calls())
        self.assertIn("PASS alpha: cargo test -p alpha", result.stdout)
        self.assertEqual(self.last_line(result), "frontier: crates=1 commands=1 failed=0")

    def test_run_fails_when_one_command_fails_and_still_runs_the_rest(self) -> None:
        self.frontier(
            row("alpha", commands=["cargo test -p alpha", "cargo check -p alpha --lib"])
            + row("beta")
        )
        result = self.run_script("run", FAKE_CARGO_FAIL_ON="cargo test -p alpha")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL alpha: cargo test -p alpha", result.stdout)
        self.assertIn("PASS alpha: cargo check -p alpha --lib", result.stdout)
        self.assertIn("PASS beta: cargo test -p beta", result.stdout)
        self.assertEqual(
            [call for call in self.cargo_calls() if not call.startswith("cargo metadata")],
            ["cargo test -p alpha", "cargo check -p alpha --lib", "cargo test -p beta"],
        )
        self.assertEqual(self.last_line(result), "frontier: crates=2 commands=3 failed=1")

    # -- beyond ------------------------------------------------------------

    def three_member_workspace(self) -> None:
        names = ("alpha", "beta", "gamma")
        metadata = {
            "packages": [{"id": package_id(name), "name": name} for name in names],
            "workspace_members": [package_id(name) for name in names],
        }
        (self.tools / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")

    def test_beyond_classifies_compiles_broken_and_blocked_and_exits_zero(self) -> None:
        self.three_member_workspace()
        self.check_messages(
            [
                {"reason": "compiler-artifact", "package_id": package_id("alpha")},
                {
                    "reason": "compiler-message",
                    "package_id": package_id("beta"),
                    "message": {"level": "error", "rendered": "error[E0425]"},
                },
                {
                    "reason": "compiler-message",
                    "package_id": package_id("alpha"),
                    "message": {"level": "warning", "rendered": "warning: unused"},
                },
                {"reason": "build-finished", "success": False},
            ],
            stderr="error: could not compile `beta` (lib) due to 1 previous error\n",
        )
        result = self.run_script("beyond", FAKE_CARGO_CHECK_FAILED="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            [
                "compiles alpha",
                "broken beta",
                "blocked gamma",
                "beyond: compiles=1 broken=1 blocked=1",
            ],
        )
        self.assertIn(
            "cargo check --workspace --all-targets --keep-going --message-format json",
            self.cargo_calls(),
        )

    def test_beyond_flags_a_broken_frontier_crate(self) -> None:
        self.frontier(row("beta"))
        self.check_messages(
            [{"reason": "compiler-artifact", "package_id": package_id("alpha")}],
            stderr="error: failed to run custom build command for `beta v0.1.0 (/x)`\n",
        )
        result = self.run_script("beyond", FAKE_CARGO_CHECK_FAILED="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            ["compiles alpha", "FRONTIER-BROKEN beta", "beyond: compiles=1 broken=0 blocked=0"],
        )

    def test_beyond_exits_2_when_cargo_cannot_start(self) -> None:
        result = self.run_script("beyond", PATH=str(self.tools))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    # -- markers -----------------------------------------------------------

    def test_markers_counts_both_markers_per_crate(self) -> None:
        self.rust(
            "crates/alpha/tests/vectors.rs",
            '#[test]\n#[ignore = "pq-cutover-wave-8: tests/fixtures/a.json"]\nfn a() {}\n'
            '#[test]\n#[ignore = "pq-cutover-freeze: spec/schemas/b.json"]\nfn b() {}\n'
            '#[test]\n#[ignore = "pq-cutover-wave-8: tests/fixtures/c.json"]\nfn c() {}\n',
        )
        self.rust(
            "crates/beta/src/nested/deep.rs",
            '#[test]\n#[ignore = "pq-cutover-freeze: receipt body"]\nfn d() {}\n',
        )
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            [
                "alpha wave-8=2 freeze=1",
                "beta wave-8=0 freeze=1",
                "markers: wave-8=2 freeze=2 crates=2",
            ],
        )

    def test_untracked_files_are_not_scanned(self) -> None:
        self.write("crates/alpha/tests/untracked.rs", "#[test]\n#[ignore]\nfn a() {}\n")
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_marker_without_reason_is_exit_1(self) -> None:
        for attribute in (
            '#[ignore = "pq-cutover-wave-8"]',
            '#[ignore = "pq-cutover-wave-8: "]',
            '#[ignore = "pq-cutover-freeze:no-space"]',
        ):
            with self.subTest(attribute=attribute):
                self.rust("crates/alpha/tests/t.rs", f"#[test]\n{attribute}\nfn a() {{}}\n")
                result = self.run_script("markers")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("MALFORMED crates/alpha/tests/t.rs:2", result.stderr)

    def test_unknown_pq_cutover_marker_name_is_exit_1(self) -> None:
        self.rust(
            "crates/alpha/tests/t.rs",
            '#[test]\n#[ignore = "pq-cutover-wave-7: tests/fixtures/a.json"]\nfn a() {}\n',
        )
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("MALFORMED", result.stderr)

    def test_unmarked_ignore_above_baseline_is_exit_1(self) -> None:
        self.rust("crates/alpha/tests/t.rs", "#[test]\n#[ignore]\nfn a() {}\n#[test]\n#[ignore = \"slow\"]\nfn b() {}\n")
        self.write("scripts/pq-cutover-ignore-baseline.tsv", "crates/alpha/tests/t.rs\t1\n")
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ABOVE-BASELINE crates/alpha/tests/t.rs: unmarked=2 baseline=1", result.stderr)

        self.rust("crates/beta/tests/new.rs", "#[test]\n#[ignore]\nfn c() {}\n")
        self.write("scripts/pq-cutover-ignore-baseline.tsv", "crates/alpha/tests/t.rs\t2\n")
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ABOVE-BASELINE crates/beta/tests/new.rs: unmarked=1 baseline=0", result.stderr)

    def test_unmarked_ignore_at_baseline_passes(self) -> None:
        self.rust("crates/alpha/tests/t.rs", "#[test]\n#[ignore]\nfn a() {}\n#[test]\n#[ignore = \"slow\"]\nfn b() {}\n")
        printed = self.run_script("markers", "--print-baseline")
        self.assertEqual(printed.returncode, 0, printed.stderr)
        self.assertIn("crates/alpha/tests/t.rs\t2", printed.stdout.splitlines())
        self.write("scripts/pq-cutover-ignore-baseline.tsv", printed.stdout)
        result = self.run_script("markers")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.last_line(result), "markers: wave-8=0 freeze=0 crates=0")
        # Fewer unmarked ignores than the baseline is allowed.
        self.rust("crates/alpha/tests/t.rs", "#[test]\n#[ignore]\nfn a() {}\n")
        self.assertEqual(self.run_script("markers").returncode, 0)

    def test_require_zero_fails_while_a_marker_remains(self) -> None:
        self.assertEqual(self.run_script("markers", "--require-zero").returncode, 0)
        self.rust(
            "crates/alpha/tests/t.rs",
            '#[test]\n#[ignore = "pq-cutover-freeze: spec/schemas/x.json"]\nfn a() {}\n',
        )
        self.assertEqual(self.run_script("markers").returncode, 0)
        result = self.run_script("markers", "--require-zero")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.last_line(result), "markers: wave-8=0 freeze=1 crates=1")

    # -- kani --------------------------------------------------------------

    def test_kani_list_splits_frontier_and_pending(self) -> None:
        self.frontier(row("beta"))
        result = self.run_script("kani", "--list")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            [
                "pending alpha::alpha_one",
                "frontier beta::beta_one",
                "pending gamma::gamma_one",
                "kani: frontier=1 pending=2",
            ],
        )
        self.assertEqual(self.kani_calls(), [])
        self.assertEqual(self.cargo_calls(), [])

    def test_kani_run_invokes_the_manifest_runner_once_per_frontier_crate(self) -> None:
        self.frontier(row("alpha") + row("beta"))
        result = self.run_script("kani", "--run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.kani_calls(), ["--lane pr --crate alpha", "--lane pr --crate beta"]
        )
        self.assertIn("pending gamma::gamma_one", result.stdout)
        self.assertEqual(self.last_line(result), "kani: crates=2 failed=0")

        (self.tools / "kani.log").unlink()
        result = self.run_script("kani", "--run", FAKE_KANI_FAIL_CRATE="alpha")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            self.kani_calls(), ["--lane pr --crate alpha", "--lane pr --crate beta"]
        )
        self.assertIn("FAIL kani alpha", result.stdout)
        self.assertIn("PASS kani beta", result.stdout)

    def test_kani_run_with_nothing_on_the_frontier_exits_zero(self) -> None:
        result = self.run_script("kani", "--run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.last_line(result), "kani: nothing on the frontier")
        self.assertEqual(self.kani_calls(), [])

    # -- complete ----------------------------------------------------------

    def test_complete_names_missing_members(self) -> None:
        self.frontier(row("alpha"))
        result = self.run_script("complete")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip().splitlines(),
            ["missing beta", "complete: members=2 frontier=1 missing=1"],
        )
        self.frontier(row("alpha") + row("beta"))
        result = self.run_script("complete")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
