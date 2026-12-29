import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from securepipeline import evaluate, ValidationError

ROOT = Path(__file__).resolve().parents[1]
def fixture(name):
    return json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))

class GateTests(unittest.TestCase):
    def setUp(self):
        self.policy = fixture("policy.json")
        self.evidence = fixture("pass.json")

    def test_pass(self):
        self.assertEqual(evaluate(self.policy, self.evidence)["status"], "pass")

    def test_fail_closed(self):
        result = evaluate(self.policy, fixture("fail.json"))
        self.assertEqual(result["status"], "fail")
        failed = {c["check"] for c in result["checks"] if c["status"] == "fail"}
        self.assertEqual(failed, {"gate:secret-scan", "gate:dependency-scan", "gate:code-review", "findings:high"})

    def test_missing_finding_is_invalid(self):
        del self.evidence["findings"]["critical"]
        with self.assertRaises(ValidationError):
            evaluate(self.policy, self.evidence)

    def test_bool_count_is_invalid(self):
        self.evidence["findings"]["critical"] = False
        with self.assertRaises(ValidationError):
            evaluate(self.policy, self.evidence)

    def test_invalid_gate_status(self):
        self.evidence["gates"]["unit-tests"]["status"] = "unknown"
        with self.assertRaises(ValidationError):
            evaluate(self.policy, self.evidence)

    def test_blank_reference(self):
        self.evidence["gates"]["unit-tests"]["reference"] = " "
        with self.assertRaises(ValidationError):
            evaluate(self.policy, self.evidence)

    def test_required_gates_not_empty(self):
        self.policy["required_gates"] = []
        with self.assertRaises(ValidationError):
            evaluate(self.policy, self.evidence)

    def test_cli_exit_statuses_and_json(self):
        base = [sys.executable, str(ROOT / "securepipeline.py"), "--policy", str(ROOT / "examples/policy.json")]
        passed = subprocess.run(base + ["--evidence", str(ROOT / "examples/pass.json"), "--format", "json"], capture_output=True, text=True)
        self.assertEqual(passed.returncode, 0)
        self.assertEqual(json.loads(passed.stdout)["status"], "pass")
        failed = subprocess.run(base + ["--evidence", str(ROOT / "examples/fail.json")], capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("FAIL", failed.stdout)
        invalid = subprocess.run(base + ["--evidence", "nonexistent.json"], capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("Invalid input", invalid.stderr)

if __name__ == "__main__":
    unittest.main()
