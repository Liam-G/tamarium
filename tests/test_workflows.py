"""Regression consumers must preserve failed, missing, and changed obligations."""

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path

import proofctl
from assurance import remove_action, reset_proofs
from workflows import (
    compare_reports,
    contained,
    initialize,
    junit_xml,
    main,
    read_audit_report,
    read_report,
    verify_evidence,
)


def report_fixture():
    return {
        "schema": 1,
        "complete": True,
        "passed": True,
        "expected_cases": 1,
        "tools": {"tamarin": "1.12.0"},
        "cases": [
            {
                "model": "example",
                "variant": "reference",
                "passed": True,
                "expected": {"executable": "verified", "auth": "verified"},
                "actual": {"executable": "verified", "auth": "verified"},
                "quantifiers": {"executable": "exists-trace", "auth": "all-traces"},
                "seconds": 1,
                "errors": [],
                "defines": [],
            }
        ],
    }


class ReportTests(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(data))
            return read_report(path)

    def test_reject_duplicate_cases_and_inconsistent_pass_flags(self):
        for mutation in ("duplicate", "pass", "complete", "outcomes", "count", "empty"):
            data = report_fixture()
            if mutation == "duplicate":
                data["cases"].append(deepcopy(data["cases"][0]))
                data["expected_cases"] = 2
            elif mutation == "pass":
                data["passed"] = False
            elif mutation == "complete":
                data["complete"] = False
            elif mutation == "outcomes":
                data["cases"][0]["actual"]["auth"] = "falsified"
            elif mutation == "count":
                data["expected_cases"] = True
            else:
                data["expected_cases"] = 0
                data["cases"] = []
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.load(data)

    def test_junit_expected_counterexample_is_success(self):
        data = report_fixture()
        data["cases"][0]["expected"]["auth"] = "falsified"
        data["cases"][0]["actual"]["auth"] = "falsified"
        root = ET.fromstring(junit_xml(self.load(data)))
        self.assertEqual(root.get("failures"), "0")
        self.assertEqual(len(root.findall("testcase")), 1)

    def test_junit_incomplete_report_includes_unexecuted_failures(self):
        data = report_fixture()
        data.update(expected_cases=3, complete=False, passed=False)
        root = ET.fromstring(junit_xml(self.load(data)))
        self.assertEqual(root.get("tests"), "3")
        self.assertEqual(root.get("failures"), "2")
        self.assertEqual(len(root.findall("testcase/failure")), 2)

    def test_junit_escapes_report_values(self):
        data = report_fixture()
        data["cases"][0].update(
            model='<project & "sample">', passed=False, errors=["<failure>&detail"]
        )
        data["passed"] = False
        root = ET.fromstring(junit_xml(self.load(data)))
        self.assertEqual(root.find("testcase").get("classname"), '<project & "sample">')
        self.assertIn("<failure>&detail", root.find("testcase/failure").text)

    def test_compare_does_not_hide_regression_when_expectations_change(self):
        before = report_fixture()
        after = deepcopy(before)
        after["cases"][0]["actual"]["auth"] = "falsified"
        after["cases"][0]["expected"]["auth"] = "falsified"
        result = compare_reports(self.load(before), self.load(after))
        self.assertFalse(result["passed"])
        self.assertEqual({item["change"] for item in result["changes"]}, {"actual", "expected"})

    def test_compare_detects_removed_case_and_added_case(self):
        before = report_fixture()
        after = deepcopy(before)
        after["cases"][0]["variant"] = "replacement"
        result = compare_reports(before, after)
        self.assertFalse(result["passed"])
        self.assertEqual({item["change"] for item in result["changes"]}, {"added", "removed"})

    def test_compare_timing_is_ignored_and_input_changes_are_informational(self):
        before = report_fixture()
        after = deepcopy(before)
        after["cases"][0].update(seconds=123, source_sha256="changed")
        result = compare_reports(before, after)
        self.assertTrue(result["passed"])
        self.assertEqual(result["changes"], [])
        self.assertEqual(len(result["input_changes"]), 1)

    def test_compare_requires_passing_baseline(self):
        before = report_fixture()
        before.update(complete=False, passed=False)
        with self.assertRaises(ValueError):
            compare_reports(before, report_fixture())

    def test_compare_detects_weakened_formula_even_if_outcome_stays_verified(self):
        before = report_fixture()
        after = deepcopy(before)
        before["cases"][0]["lemma_sha256"] = proofctl.lemma_fingerprints(
            "lemma auth: \"All x #i. Accepted(x)@i ==> x = 'approved'\""
        )
        after["cases"][0]["lemma_sha256"] = proofctl.lemma_fingerprints(
            'lemma auth: "All x #i. Accepted(x)@i ==> x = x"'
        )
        result = compare_reports(before, after)
        self.assertFalse(result["passed"])
        self.assertEqual(result["changes"][0]["change"], "lemma_sha256")

    def test_formula_fingerprints_ignore_external_comments_and_proof_scripts(self):
        source = 'lemma auth: "All x #i. Accepted(x)@i ==> x = x"'
        self.assertEqual(
            proofctl.lemma_fingerprints(source),
            proofctl.lemma_fingerprints('// lemma fake: "F"\n' + source + "\nby sorry"),
        )

    def test_compare_and_junit_exit_nonzero_for_failed_current_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = report_fixture()
            after = deepcopy(before)
            after["passed"] = False
            after["cases"][0].update(passed=False, errors=["proof timed out"], actual={})
            (root / "before.json").write_text(json.dumps(before))
            (root / "after.json").write_text(json.dumps(after))
            for args in (
                ["compare", str(root / "before.json"), str(root / "after.json")],
                ["junit", str(root / "after.json"), "--output", str(root / "junit.xml")],
            ):
                result = subprocess.run(
                    [sys.executable, str(proofctl.CODE_ROOT / "proofctl.py"), *args],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(ET.parse(root / "junit.xml").getroot().get("failures"), "1")


class ProjectTests(unittest.TestCase):
    def test_initialize_each_example_and_validate_external_project(self):
        expected_ids = {
            "message": "synthetic-message",
            "replay": "synthetic-replay",
            "secrecy": "synthetic-secrecy",
            "pkce": "oauth-pkce",
        }
        with tempfile.TemporaryDirectory() as directory:
            for example, model_id in expected_ids.items():
                project = initialize(Path(directory) / example, example)
                result = subprocess.run(
                    [
                        sys.executable,
                        str(proofctl.CODE_ROOT / "proofctl.py"),
                        "validate",
                        "--project",
                        str(project),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(model_id, result.stdout)
                self.assertFalse((project / "proofctl.py").exists())
                self.assertFalse((project / "results").exists())

    def test_initialize_preserves_existing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "existing"
            project.mkdir()
            (project / "keep.txt").write_text("keep")
            with self.assertRaises(ValueError):
                initialize(project)
            self.assertEqual(list(project.iterdir()), [project / "keep.txt"])
            self.assertEqual((project / "keep.txt").read_text(), "keep")

    def test_initialize_rejects_unknown_example_without_partial_output(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "new"
            with self.assertRaises(ValueError):
                initialize(project, "unknown")
            self.assertFalse(project.exists())


class EvidenceTests(unittest.TestCase):
    def evidence(self, root):
        data = report_fixture()
        case = data["cases"][0]
        folder = root / "example/reference"
        (folder / "inputs/project/protocols").mkdir(parents=True)
        source = b"synthetic source"
        (folder / "source.spthy").write_bytes(source)
        (folder / "inputs/project/protocols/example.spthy").write_bytes(source)
        (folder / "inputs/suite.json").write_text("{}")
        (folder / "inputs/case.json").write_text(
            json.dumps(
                {
                    "model": {"id": "example"},
                    "case": {"id": "reference", "expect": case["expected"], "defines": []},
                }
            )
        )
        (folder / "proof.spthy").write_text("synthetic proof")
        (folder / "traces.dot").write_text("digraph {}")
        (folder / "traces.json").write_text(
            json.dumps({"graphs": [{"jgLabel": "trace_example_executable-Send"}]})
        )
        (folder / "run.log").write_text(
            "summary of summaries:\n"
            "  executable (exists-trace): verified (1 steps)\n"
            "  auth (all-traces): verified (1 steps)\n"
        )

        def digest(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()

        case.update(
            artifacts="example/reference",
            returncode=0,
            source_sha256=hashlib.sha256(source).hexdigest(),
            source_inputs={"protocols/example.spthy": hashlib.sha256(source).hexdigest()},
            metadata_inputs={"suite.json": digest(folder / "inputs/suite.json")},
            artifact_sha256={
                name: digest(folder / name)
                for name in ("proof.spthy", "traces.dot", "traces.json", "run.log")
            },
        )
        return data, folder

    def test_verify_evidence_catches_tampered_artifact_input_and_source_copy(self):
        for name in (
            "proof.spthy",
            "inputs/suite.json",
            "inputs/project/protocols/example.spthy",
            "source.spthy",
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                data, folder = self.evidence(root)
                self.assertEqual(verify_evidence(root / "report.json", data), [])
                (folder / name).write_text("changed")
                self.assertTrue(verify_evidence(root / "report.json", data))

    def test_verify_evidence_catches_missing_exported_witness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data, folder = self.evidence(root)
            (folder / "traces.json").write_text('{"graphs": []}')
            data["cases"][0]["artifact_sha256"]["traces.json"] = hashlib.sha256(
                (folder / "traces.json").read_bytes()
            ).hexdigest()
            self.assertIn(
                "Missing execution/counterexample trace",
                verify_evidence(root / "report.json", data)[0],
            )

    def test_verify_evidence_fails_for_a_run_whose_contract_failed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data, folder = self.evidence(root)
            case = data["cases"][0]
            case["expected"] = {**case["expected"], "auth": "falsified"}
            case["passed"] = data["passed"] = False
            declaration = json.loads((folder / "inputs/case.json").read_text())
            declaration["case"]["expect"] = case["expected"]
            (folder / "inputs/case.json").write_text(json.dumps(declaration))
            (root / "report.json").write_text(json.dumps(data))
            errors = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                code = main(["verify-evidence", str(root / "report.json")])
            self.assertEqual(code, 1)
            self.assertIn("example/reference: proof contract did not pass", errors.getvalue())

    def test_evidence_path_rejects_absolute_parent_and_symlink_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            (root / "escape").symlink_to(root.parent, target_is_directory=True)
            for path in ("../outside", "/outside", "escape/outside"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    contained(root, path)

    def test_verify_evidence_catches_passing_report_with_failed_process(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data, _ = self.evidence(root)
            data["cases"][0]["returncode"] = 1
            self.assertIn(
                "contradicts saved process result", verify_evidence(root / "report.json", data)[0]
            )


AUDITED_SOURCE = """theory Example begin
rule Receive:
  [ In(<x, y>) ] --[ Eq(x, y), Accepted(x) ]-> []
rule Unrelated:
  [ In(z) ] --[ Eq(z, z), Seen(z) ]-> []
lemma executable: exists-trace
  "Ex x #i. Accepted(x)@i"
lemma origin [reuse]:
  "All x #i. Accepted(x)@i ==> Ex #j. K(x)@j"
lemma auth:
  "All x #i. Accepted(x)@i ==> x = 'a'"
end
"""


STUB_PROVER = """
import json, pathlib, sys
if "--version" in sys.argv:
    raise SystemExit(print("tamarin-prover 1.12.0"))
theory = pathlib.Path(sys.argv[1]).read_text()
output = dict(item.split("=", 1) for item in sys.argv if item.startswith("--output"))
intact = "Eq(x, y)" in theory
labels = ["trace_executable-Send"] + ([] if intact else ["trace_auth-Send"])
pathlib.Path(output["--output"]).write_text(theory)
pathlib.Path(output["--output-dot"]).write_text("digraph {}")
pathlib.Path(output["--output-json"]).write_text(
    json.dumps({"graphs": [{"jgLabel": label} for label in labels]})
)
print("summary of summaries:")
print("  executable (exists-trace): verified (1 steps)")
print("  origin (all-traces): verified (1 steps)")
print(f"  auth (all-traces): {'verified' if intact else 'falsified'} (1 steps)")
"""


class AuditEvidenceTests(unittest.TestCase):
    def audit_evidence(
        self, root: Path, *, auth_after: str = "falsified", outcome: str = "detected"
    ):
        def digest(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()

        (root / "inputs").mkdir(parents=True)
        (root / "inputs/suite.json").write_text("{}")

        # Baseline evidence
        ref_dir = root / "example/reference"
        (ref_dir / "inputs/project/protocols").mkdir(parents=True)
        ref_source = AUDITED_SOURCE.encode()
        (ref_dir / "source.spthy").write_bytes(ref_source)
        (ref_dir / "inputs/project/protocols/example.spthy").write_bytes(ref_source)
        (ref_dir / "inputs/suite.json").write_text("{}")
        expected_map = {"executable": "verified", "origin": "verified", "auth": "verified"}
        (ref_dir / "inputs/case.json").write_text(
            json.dumps(
                {
                    "model": {"id": "example"},
                    "case": {"id": "reference", "expect": expected_map, "defines": []},
                }
            )
        )
        proved = AUDITED_SOURCE.replace("lemma auth", "by simplify\nlemma auth")
        (ref_dir / "proof.spthy").write_text(proved)
        (ref_dir / "traces.dot").write_text("digraph {}")
        (ref_dir / "traces.json").write_text(
            json.dumps({"graphs": [{"jgLabel": "trace_example_executable-Send"}]})
        )
        (ref_dir / "run.log").write_text(
            "summary of summaries:\n"
            "  executable (exists-trace): verified (1 steps)\n"
            "  origin (all-traces): verified (1 steps)\n"
            "  auth (all-traces): verified (1 steps)\n"
        )
        quantifiers = {
            "executable": "exists-trace",
            "origin": "all-traces",
            "auth": "all-traces",
        }
        baseline = {
            "model": "example",
            "variant": "reference",
            "passed": True,
            "expected": expected_map,
            "actual": expected_map,
            "quantifiers": quantifiers,
            "returncode": 0,
            "errors": [],
            "defines": [],
            "artifacts": "example/reference",
            "source_sha256": hashlib.sha256(ref_source).hexdigest(),
            "lemma_sha256": proofctl.lemma_fingerprints(ref_source.decode()),
            "source_inputs": {"protocols/example.spthy": hashlib.sha256(ref_source).hexdigest()},
            "metadata_inputs": {"suite.json": digest(ref_dir / "inputs/suite.json")},
            "artifact_sha256": {
                name: digest(ref_dir / name)
                for name in ("proof.spthy", "traces.dot", "traces.json", "run.log")
            },
        }

        # Baseline reset & mutated experiment evidence
        reset_path = root / "example/baseline-reset.spthy"
        reset_path.write_text(reset_proofs(proved))

        exp_dir = root / "example/remove-check"
        (exp_dir / "inputs/project").mkdir(parents=True)
        policy = {
            "schema": 1,
            "models": {
                "example": {
                    "witnesses": ["executable"],
                    "experiments": [
                        {
                            "id": "remove-check",
                            "remove_action": {"rule": "Receive", "predicate": "Eq"},
                            "must_break": ["auth"],
                        }
                    ],
                }
            },
        }
        (root / "inputs/assurance.json").write_text(json.dumps(policy))
        mutated, transformation = remove_action(
            reset_path.read_text(), {"rule": "Receive", "predicate": "Eq"}
        )
        transformation["source_form"] = "closed"
        mutated_bytes = mutated.encode()
        (exp_dir / "input.spthy").write_bytes(mutated_bytes)
        (exp_dir / "source.spthy").write_bytes(mutated_bytes)
        (exp_dir / "inputs/project/input.spthy").write_bytes(mutated_bytes)
        (exp_dir / "inputs/suite.json").write_text("{}")
        (exp_dir / "inputs/case.json").write_text(
            json.dumps(
                {
                    "model": {"id": "example"},
                    "case": {"id": "remove-check", "expect": expected_map, "defines": []},
                }
            )
        )
        (exp_dir / "proof.spthy").write_text("mutated proof")
        (exp_dir / "traces.dot").write_text("digraph {}")
        graphs = [{"jgLabel": "trace_example_executable-Send"}]
        if auth_after == "falsified":
            graphs.append({"jgLabel": "trace_example_auth-Receive"})
        (exp_dir / "traces.json").write_text(json.dumps({"graphs": graphs}))
        (exp_dir / "run.log").write_text(
            "summary of summaries:\n"
            "  executable (exists-trace): verified (1 steps)\n"
            "  origin (all-traces): verified (1 steps)\n"
            f"  auth (all-traces): {auth_after} (1 steps)\n"
        )
        (exp_dir / "transformation.json").write_text(json.dumps(transformation, indent=2) + "\n")
        observed = {
            "model": "example",
            "variant": "remove-check",
            "passed": True,
            "expected": None,
            "comparison": "observation",
            "actual": {**expected_map, "auth": auth_after},
            "quantifiers": quantifiers,
            "returncode": 0,
            "errors": [],
            "defines": [],
            "artifacts": "example/remove-check",
            "source_sha256": digest(exp_dir / "input.spthy"),
            "lemma_sha256": proofctl.lemma_fingerprints(mutated_bytes.decode()),
            "source_inputs": {"input.spthy": digest(exp_dir / "input.spthy")},
            "metadata_inputs": {"suite.json": digest(exp_dir / "inputs/suite.json")},
            "artifact_sha256": {
                name: digest(exp_dir / name)
                for name in ("proof.spthy", "traces.dot", "traces.json", "run.log")
            },
        }
        receipt = {
            "schema": 1,
            "complete": True,
            "passed": outcome == "detected",
            "tools": {"tamarin": "1.12.0"},
            "metadata_inputs": {
                name: digest(root / "inputs" / name) for name in ("suite.json", "assurance.json")
            },
            "policy": policy,
            "results": [
                {
                    "model": "example",
                    "complete": True,
                    "baseline": baseline,
                    "auxiliary_lemmas": ["origin"],
                    "experiments": [
                        {
                            "id": "remove-check",
                            "outcome": outcome,
                            "targets": ["auth"],
                            "observed": observed,
                            "transformation": transformation,
                        }
                    ],
                }
            ],
        }
        (root / "assurance.json").write_text(json.dumps(receipt, indent=2) + "\n")
        return receipt

    def test_verify_evidence_validates_passing_mutation_audit_and_catches_tampering(self):
        for tampered in (
            None,
            "inputs/suite.json",
            "example/baseline-reset.spthy",
            "example/remove-check/input.spthy",
            "example/remove-check/transformation.json",
            "example/remove-check/proof.spthy",
        ):
            with self.subTest(tampered=tampered), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                receipt = self.audit_evidence(root)
                loaded = read_audit_report(root / "assurance.json")
                self.assertEqual(verify_evidence(root / "assurance.json", loaded), [])
                if tampered is not None:
                    (root / tampered).write_text('{"tampered": true}')
                    self.assertTrue(verify_evidence(root / "assurance.json", receipt))

    def test_verify_evidence_catches_falsified_outcome_and_survived_mutant(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Claimed detected, but log actually shows auth stayed verified (survived)
            receipt = self.audit_evidence(root, auth_after="verified", outcome="detected")
            errors = verify_evidence(root / "assurance.json", receipt)
            self.assertTrue(any("contradicts recomputed outcome" in err for err in errors), errors)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Honestly recorded survived mutant still fails mutation kill gate
            receipt = self.audit_evidence(root, auth_after="verified", outcome="survived")
            errors = verify_evidence(root / "assurance.json", receipt)
            self.assertTrue(any("Mutation not killed" in err for err in errors), errors)

    def rewrite(self, root: Path, name: str, content: str) -> str:
        (root / name).write_text(content)
        return hashlib.sha256(content.encode()).hexdigest()

    def test_verify_evidence_catches_contradictions_with_consistent_hashes(self):
        """Every change keeps the hashes in the receipt correct."""
        mutant = "example/remove-check"

        def policy_in_receipt_only(root, receipt):
            receipt["policy"]["models"]["example"]["witnesses"] = ["executable", "origin"]

        def policy_model_without_result(root, receipt):
            receipt["policy"]["models"]["other"] = receipt["policy"]["models"]["example"]
            digest = self.rewrite(root, "inputs/assurance.json", json.dumps(receipt["policy"]))
            receipt["metadata_inputs"]["assurance.json"] = digest

        def unselected_model_with_evidence(root, receipt):
            policy_model_without_result(root, receipt)
            receipt["unselected_models"] = ["other"]
            (root / "other").mkdir()

        def policy_not_retained(root, receipt):
            del receipt["metadata_inputs"]["assurance.json"]
            (root / "inputs/assurance.json").unlink()

        def another_rule_in_the_record(root, receipt):
            record = receipt["results"][0]["experiments"][0]["transformation"]
            record.update(rule="Unrelated", removed="Eq(z, z)")
            self.rewrite(root, f"{mutant}/transformation.json", json.dumps(record))

        def another_source_form(root, receipt):
            record = receipt["results"][0]["experiments"][0]["transformation"]
            record["source_form"] = "original-unconditional"
            digest = hashlib.sha256((root / "example/reference/source.spthy").read_bytes())
            record["before_sha256"] = digest.hexdigest()
            self.rewrite(root, f"{mutant}/transformation.json", json.dumps(record))

        def mutant_with_a_second_change(root, receipt):
            experiment = receipt["results"][0]["experiments"][0]
            text = (root / mutant / "input.spthy").read_text()
            text = text.replace("In( <x, y> )", "In( x ), In( y )").replace("<x, y>", "<y, x>")
            for name in ("input.spthy", "source.spthy", "inputs/project/input.spthy"):
                digest = self.rewrite(root, f"{mutant}/{name}", text)
            experiment["observed"]["source_sha256"] = digest
            experiment["observed"]["source_inputs"] = {"input.spthy": digest}
            experiment["transformation"]["after_sha256"] = digest
            self.rewrite(
                root,
                f"{mutant}/transformation.json",
                json.dumps(experiment["transformation"]),
            )

        def baseline_reset_from_another_theory(root, receipt):
            text = (root / "example/baseline-reset.spthy").read_text() + "\n// other\n"
            record = receipt["results"][0]["experiments"][0]["transformation"]
            record["before_sha256"] = self.rewrite(root, "example/baseline-reset.spthy", text)
            self.rewrite(root, f"{mutant}/transformation.json", json.dumps(record))

        def auxiliary_lemma_left_out(root, receipt):
            receipt["results"][0]["auxiliary_lemmas"] = []

        def proved_source_is_not_the_reported_one(root, receipt):
            baseline = receipt["results"][0]["baseline"]
            text = (root / "example/reference/source.spthy").read_text() + "\n// other\n"
            digest = self.rewrite(root, "example/reference/source.spthy", text)
            baseline["source_sha256"] = digest

        def baseline_of_another_model(root, receipt):
            baseline = receipt["results"][0]["baseline"]
            declaration = root / "example/reference/inputs/case.json"
            data = json.loads(declaration.read_text())
            baseline["model"] = data["model"]["id"] = "other"
            declaration.write_text(json.dumps(data))

        def verified_baseline_is_elsewhere(root, receipt):
            shutil.copytree(root / "example/reference", root / "example/copy")
            receipt["results"][0]["baseline"]["artifacts"] = "example/copy"

        def malformed_record(root, receipt):
            receipt["results"][0]["baseline"]["artifact_sha256"] = []

        for change in (
            policy_in_receipt_only,
            policy_model_without_result,
            unselected_model_with_evidence,
            policy_not_retained,
            another_rule_in_the_record,
            another_source_form,
            mutant_with_a_second_change,
            baseline_reset_from_another_theory,
            auxiliary_lemma_left_out,
            proved_source_is_not_the_reported_one,
            baseline_of_another_model,
            verified_baseline_is_elsewhere,
            malformed_record,
        ):
            with self.subTest(change=change.__name__), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                receipt = self.audit_evidence(root)
                report = root / "assurance.json"
                self.assertEqual(verify_evidence(report, receipt), [])
                change(root, receipt)
                report.write_text(json.dumps(receipt))
                self.assertTrue(verify_evidence(report, read_audit_report(report)))

    def test_verify_evidence_reports_models_left_out_of_a_partial_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = self.audit_evidence(root)
            policy = receipt["policy"]
            policy["models"]["other"] = policy["models"]["example"]
            receipt["metadata_inputs"]["assurance.json"] = self.rewrite(
                root, "inputs/assurance.json", json.dumps(policy)
            )
            receipt["unselected_models"] = ["other"]
            self.rewrite(root, "assurance.json", json.dumps(receipt))
            output = io.StringIO()
            with redirect_stdout(output):
                code = main(["verify-evidence", str(root / "assurance.json")])
            self.assertEqual(code, 0)
            self.assertIn("not selected: other", output.getvalue())

    def test_partial_audit_from_the_command_line_verifies_and_names_what_it_left_out(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            (project / "protocols").mkdir(parents=True)
            (project / "protocols/example.spthy").write_text(AUDITED_SOURCE)
            claims = {"executable": "verified", "origin": "verified", "auth": "verified"}
            experiment = {
                "id": "remove-check",
                "remove_action": {"rule": "Receive", "predicate": "Eq"},
                "must_break": ["auth"],
            }
            models = [
                {
                    "id": name,
                    "path": "protocols/example.spthy",
                    "cases": [{"id": "reference", "defines": [], "expect": claims}],
                }
                for name in ("example", "second")
            ]
            policy = {"witnesses": ["executable"], "experiments": [experiment]}
            (project / "suite.json").write_text(json.dumps({"schema": 1, "models": models}))
            (project / "assurance.json").write_text(
                json.dumps({"schema": 1, "models": {"example": policy, "second": policy}})
            )
            (project / "toolchain.json").write_bytes(
                (proofctl.CODE_ROOT / "toolchain.json").read_bytes()
            )
            # The project's own tools come before those of a bootstrapped checkout.
            for tool, body in (
                ("maude/maude", "print('3.5.1')"),
                ("bin/tamarin-prover", STUB_PROVER),
            ):
                executable = project / ".tools" / tool
                executable.parent.mkdir(parents=True)
                executable.write_text(f"#!{sys.executable}\n{body}\n")
                executable.chmod(0o755)

            def tamarium(*arguments: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(proofctl.CODE_ROOT / "proofctl.py"), *arguments],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            output = root / "audit"
            common = ("--project", str(project), "--output", str(output))
            audit = tamarium("audit", "--model", "example", *common)
            self.assertEqual(audit.returncode, 0, audit.stdout + audit.stderr)
            verified = tamarium("verify-evidence", str(output / "assurance.json"))
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertIn("(1 models, 1 experiments; not selected: second)", verified.stdout)

    def test_verify_evidence_cli_supports_mutation_audit_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.audit_evidence(root)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(proofctl.CODE_ROOT / "proofctl.py"),
                    "verify-evidence",
                    str(root / "assurance.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS audit evidence integrity", proc.stdout)


if __name__ == "__main__":
    unittest.main()
