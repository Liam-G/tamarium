"""SARIF 2.1.0 export tests for proof reports and mutation audit receipts."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

import proofctl
from tamarium.sarif import SARIF_SCHEMA, sarif_from_audit, sarif_from_report, to_sarif


def proof_report_fixture() -> dict:
    return {
        "schema": 1,
        "complete": True,
        "passed": True,
        "expected_cases": 1,
        "tools": {"tamarin": "1.12.0"},
        "cases": [
            {
                "model": "oauth-pkce",
                "model_path": "protocols/examples/pkce_oauth.spthy",
                "variant": "reference",
                "passed": True,
                "expected": {
                    "executable": "verified",
                    "pkce_code_interception": "verified",
                },
                "actual": {
                    "executable": "verified",
                    "pkce_code_interception": "verified",
                },
                "quantifiers": {
                    "executable": "exists-trace",
                    "pkce_code_interception": "all-traces",
                },
                "seconds": 1.2,
                "errors": [],
                "defines": [],
                "artifacts": "oauth-pkce/reference",
            }
        ],
    }


def audit_receipt_fixture() -> dict:
    return {
        "schema": 1,
        "complete": True,
        "passed": True,
        "tools": {"tamarin": "1.12.0"},
        "metadata_inputs": {"suite.json": "a" * 64},
        "policy": {
            "schema": 1,
            "models": {
                "oauth-pkce": {
                    "witnesses": ["executable"],
                    "experiments": [
                        {
                            "id": "remove-pkce-verifier-check",
                            "remove_action": {
                                "rule": "AS_Redeem_Token",
                                "predicate": "Eq",
                                "contains_function": "h",
                            },
                            "must_break": ["pkce_code_interception"],
                        }
                    ],
                }
            },
        },
        "results": [
            {
                "model": "oauth-pkce",
                "complete": True,
                "baseline": {
                    "model": "oauth-pkce",
                    "model_path": "protocols/examples/pkce_oauth.spthy",
                    "variant": "reference",
                    "passed": True,
                    "actual": {
                        "executable": "verified",
                        "pkce_code_interception": "verified",
                    },
                    "expected": {
                        "executable": "verified",
                        "pkce_code_interception": "verified",
                    },
                    "errors": [],
                    "artifacts": "oauth-pkce/reference",
                },
                "experiments": [
                    {
                        "id": "remove-pkce-verifier-check",
                        "outcome": "detected",
                        "targets": ["pkce_code_interception"],
                        "transformation": {
                            "operator": "remove_action",
                            "rule": "AS_Redeem_Token",
                            "removed": "Eq(h(verifier), challenge)",
                            "before_sha256": "a" * 64,
                            "after_sha256": "b" * 64,
                            "source_form": "closed",
                        },
                        "observed": {
                            "passed": True,
                            "actual": {
                                "executable": "verified",
                                "pkce_code_interception": "falsified",
                            },
                            "errors": [],
                        },
                    }
                ],
            }
        ],
    }


class SarifTests(unittest.TestCase):
    def test_passing_proof_report_produces_valid_empty_sarif(self) -> None:
        doc = sarif_from_report(proof_report_fixture())
        self.assertEqual(doc["$schema"], SARIF_SCHEMA)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(len(doc["runs"]), 1)
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["name"], "Tamarium")
        self.assertEqual(doc["runs"][0]["results"], [])

    def test_proof_failures_map_contract_timeout_warning_incomplete_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = proof_report_fixture()
            report["passed"] = False
            report["complete"] = False
            report["expected_cases"] = 2
            report["cases"][0].update(
                passed=False,
                actual={
                    "executable": "verified",
                    "pkce_code_interception": "falsified",
                },
                errors=[
                    "proof timed out",
                    "Tamarin reported a warning",
                    "pkce_code_interception: expected verified, got falsified",
                ],
            )
            source_dir = root / "oauth-pkce" / "reference"
            source_dir.mkdir(parents=True)
            (source_dir / "source.spthy").write_text(
                'theory Demo begin\n\nlemma executable: exists-trace "T"\n\n'
                'lemma pkce_code_interception: "T"\nend\n'
            )
            doc = to_sarif(report, root / "report.json")
            results = doc["runs"][0]["results"]
            rule_ids = {item["ruleId"] for item in results}
            self.assertEqual(rule_ids, {"TAMARIUM001", "TAMARIUM002", "TAMARIUM003", "TAMARIUM004"})
            mismatch = next(item for item in results if item["ruleId"] == "TAMARIUM001")
            loc = mismatch["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "protocols/examples/pkce_oauth.spthy")
            self.assertEqual(loc["region"]["startLine"], 5)
            warning = next(item for item in results if item["ruleId"] == "TAMARIUM004")
            self.assertEqual(warning["level"], "warning")

    def test_passing_audit_receipt_produces_empty_sarif(self) -> None:
        doc = sarif_from_audit(audit_receipt_fixture())
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"], [])

    def test_audit_survived_and_blocked_mutants_map_to_rule_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit = audit_receipt_fixture()
            audit["passed"] = False
            audit["results"][0]["experiments"][0]["outcome"] = "survived"
            audit["results"][0]["experiments"][0]["observed"]["actual"][
                "pkce_code_interception"
            ] = "verified"
            audit["results"][0]["experiments"].append(
                {
                    "id": "second-mutant",
                    "outcome": "execution-blocked",
                    "targets": ["pkce_code_interception"],
                    "transformation": {
                        "operator": "remove_action",
                        "rule": "AS_Redeem_Token",
                        "removed": "Eq(x,y)",
                    },
                    "observed": {"passed": True, "actual": {}, "errors": []},
                }
            )
            ref_dir = root / "oauth-pkce" / "reference"
            ref_dir.mkdir(parents=True)
            (ref_dir / "source.spthy").write_text(
                "theory Demo begin\n\nrule AS_Redeem_Token:\n  [] --> []\nend\n"
            )
            doc = to_sarif(audit, root / "assurance.json")
            results = doc["runs"][0]["results"]
            by_rule = {item["ruleId"]: item for item in results}
            self.assertIn("TAMARIUM101", by_rule)
            self.assertIn("TAMARIUM103", by_rule)
            survived_loc = by_rule["TAMARIUM101"]["locations"][0]["physicalLocation"]
            self.assertEqual(
                survived_loc["artifactLocation"]["uri"], "protocols/examples/pkce_oauth.spthy"
            )
            self.assertEqual(survived_loc["region"]["startLine"], 3)

    def test_lines_point_into_the_branch_that_was_proved(self) -> None:
        model = "protocols/examples/pkce_oauth.spthy"
        source = (proofctl.CODE_ROOT / model).read_text()
        weakened, checked = (
            source[:position].count("\n") + 1
            for position in (
                source.index("rule AS_Redeem_Token:"),
                source.rindex("rule AS_Redeem_Token:"),
            )
        )
        self.assertLess(weakened, checked)
        audit = audit_receipt_fixture()
        audit["passed"] = False
        audit["results"][0]["experiments"][0]["outcome"] = "survived"
        for defines, expected in (([], checked), (["OMIT_PKCE_CHECK"], weakened)):
            with self.subTest(defines=defines), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp) / "oauth-pkce/reference"
                folder.mkdir(parents=True)
                (folder / "source.spthy").write_text(source)
                audit["results"][0]["baseline"]["defines"] = defines
                result = to_sarif(audit, Path(tmp) / "assurance.json")["runs"][0]["results"][0]
                region = result["locations"][0]["physicalLocation"]["region"]
                self.assertEqual(region["startLine"], expected)

    def test_sarif_cli_works_for_both_proof_and_audit_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proof_path = root / "report.json"
            proof_path.write_text(json.dumps(proof_report_fixture()))
            proof_out = root / "proofs.sarif"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(proofctl.CODE_ROOT / "proofctl.py"),
                    "sarif",
                    str(proof_path),
                    "--output",
                    str(proof_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proof_out.read_text())["version"], "2.1.0")

            failed_audit = deepcopy(audit_receipt_fixture())
            failed_audit["passed"] = False
            failed_audit["results"][0]["experiments"][0]["outcome"] = "survived"
            audit_path = root / "audit.json"
            audit_path.write_text(json.dumps(failed_audit))
            audit_out = root / "audit.sarif"
            proc2 = subprocess.run(
                [
                    sys.executable,
                    str(proofctl.CODE_ROOT / "proofctl.py"),
                    "sarif",
                    str(audit_path),
                    "--output",
                    str(audit_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 1, proc2.stderr)
            sarif_doc = json.loads(audit_out.read_text())
            self.assertEqual(sarif_doc["runs"][0]["results"][0]["ruleId"], "TAMARIUM101")


if __name__ == "__main__":
    unittest.main()
