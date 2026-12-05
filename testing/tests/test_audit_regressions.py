"""Adversarial checks of the scorer and independent evidence rules."""
import copy
import json
import sys
import unittest
from pathlib import Path

TESTING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TESTING / "runner"))
import run_benchmark as rb


class ReportContract(unittest.TestCase):
    def setUp(self):
        # Captured G-001 output: a fixed positive control, independent of schema-generated defaults.
        fixture = json.loads((TESTING / "tests/fixtures/g001-cli-contract.json").read_text())
        self.scenario = json.loads((TESTING / "scenarios/G-001.json").read_text())
        self.check = {"rc": 30, "stdout_json": fixture["check"], "stderr": ""}

    def evaluate(self):
        return rb.evaluate(self.scenario, self.check)

    def test_positive_control(self):
        self.assertIsNone(self.evaluate()["failure_type"])
        self.assertEqual(rb.response_errors(self.check, self.scenario["input"]), [])

    def test_each_boundary_schema_violation_fails_scoring(self):
        original = copy.deepcopy(self.check)
        for field, value in (("signer_side_enforcement_integrated", True),
                             ("execution_bank_authenticated", True), ("block_reasons", []),
                             ("total_native_sol_spending_proven", "true"), ("version", 2)):
            with self.subTest(field=field):
                self.check = copy.deepcopy(original)
                self.check["stdout_json"]["signing_boundary"][field] = value
                self.assertEqual(self.evaluate()["failure_type"], "report_contract_violation")
                self.assertTrue(rb.response_errors(self.check, self.scenario["input"]))

    def test_schema_valid_identity_corruption_fails_scoring(self):
        original = copy.deepcopy(self.check)
        for obj, field, value in (("verdict", "message_sha256", "0" * 64),
                                  ("verdict", "transaction_sha256", "0" * 64),
                                  ("verdict", "message_sha256", None),
                                  ("verdict", "network", "mainnet"),
                                  ("signing_boundary", "message_sha256", "0" * 64)):
            with self.subTest(obj=obj, field=field, value=value):
                self.check = copy.deepcopy(original)
                self.check["stdout_json"][obj][field] = value
                self.assertEqual(self.evaluate()["failure_type"], "report_contract_violation")

    def test_missing_boundary_is_not_positive_evidence(self):
        del self.check["stdout_json"]["signing_boundary"]
        result = self.evaluate()
        self.assertIsNone(result["invariants"]["gate_blocks"])
        self.assertEqual(rb.property_states(result)["signing_boundary_confirmation"], "NOT_TESTED")


if __name__ == "__main__":
    unittest.main()
