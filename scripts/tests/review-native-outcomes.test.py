"""Offline controls only. These never start Docker or execute fixture inputs."""
import json
from pathlib import Path
import runpy
import unittest

review = runpy.run_path(str(Path(__file__).resolve().parents[1] / "review-native-outcomes.py"))


class ReviewControls(unittest.TestCase):
    def test_source_and_provenance(self):
        review["check_inputs"]()
        code = (review["ROOT"] / "crates/products/chio-cli/src/cli/process_host/call_evidence"
                / "outcomes_native.rs").read_text()
        for test in review["TESTS"]:
            self.assertEqual(code.count(f"fn {test}("), 1)

    def test_require_exact_result(self):
        name = review["PREFIX"] + review["TESTS"][0]
        good = f"test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"
        review["check_test"](good, name)
        for bad in (good.replace(name, "different"), good + "\n" + good,
                    good.replace("1 passed", "0 passed"), good.replace("0 ignored", "1 ignored")):
            with self.assertRaises(RuntimeError):
                review["check_test"](bad, name)

    def test_retained_structure_only(self):
        for case in ("clean", "budget"):
            probe = json.loads((review["FIX"] / "provenance.json").read_text())[
                "current-native-" + case]["probe_sha256"]
            receipt = json.loads((review["FIX"] / f"current-native-{case}.json").read_text())
            review["check_launches"](receipt, case, probe)
            with self.assertRaises(RuntimeError):
                review["check_launches"](receipt, case, "0" * 64)
            launches = receipt["action"]["parameters"]["confinement"]
            first = next(iter(launches.values()))
            first["enforcement"]["metadata"]["cage_receipt"]["enforcement_record"]["state"] = "unknown"
            with self.assertRaises(RuntimeError):
                review["check_launches"](receipt, case, probe)
            launches.clear()
            with self.assertRaises(RuntimeError):
                review["check_launches"](receipt, case, probe)


if __name__ == "__main__":
    unittest.main()
