"""Project onboarding and offline consumers of proof-contract and mutation-audit reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# A malformed receipt can hold any JSON type where another one is expected.
EVIDENCE_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError)
COMMANDS: set[str] = {"init", "compare", "junit", "sarif", "verify-evidence"}

EXAMPLES: dict[str, str] = {
    "message": "synthetic-message",
    "replay": "synthetic-replay",
    "secrecy": "synthetic-secrecy",
    "pkce": "oauth-pkce",
}


def initialize(destination: Path, example: str = "message") -> Path:
    """Create a project atomically, without overwriting an existing path."""
    from tamarium import proofctl

    model_id = EXAMPLES.get(example)
    if model_id is None:
        raise ValueError(f"Unknown example: {example}")
    source = proofctl.template_root()
    suite: dict[str, Any] = json.loads((source / "suite.json").read_text())
    model = next((item for item in suite["models"] if item["id"] == model_id), None)
    if model is None:
        raise ValueError(f"Unknown example: {example}")
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError(f"Destination already exists: {destination}")
    policy: dict[str, Any] = json.loads((source / "assurance.json").read_text())
    with tempfile.TemporaryDirectory(prefix="tamarium-init-", dir=destination.parent) as temporary:
        root = Path(temporary) / "project"
        root.mkdir()
        target = root / model["path"]
        target.parent.mkdir(parents=True)
        shutil.copyfile(source / model["path"], target)
        shutil.copyfile(source / "toolchain.json", root / "toolchain.json")
        (root / "suite.json").write_text(
            json.dumps({"schema": 1, "models": [model]}, indent=2) + "\n"
        )
        (root / "assurance.json").write_text(
            json.dumps(
                {"schema": 1, "models": {model["id"]: policy["models"][model["id"]]}}, indent=2
            )
            + "\n"
        )
        (root / ".gitignore").write_text("results/\n.tools/\n__pycache__/\n*.pyc\n")
        root.rename(destination)
    return destination


def _validate_case_record(case: Any, *, allow_observation: bool = False) -> None:
    if not isinstance(case, dict):
        raise ValueError("Invalid case record")
    key = (case.get("model"), case.get("variant"))
    if any(not isinstance(item, str) or not item for item in key):
        raise ValueError("Invalid or duplicate case identity")
    if type(case.get("passed")) is not bool:
        raise ValueError("Case passed must be boolean")
    actual = case.get("actual")
    allowed_actual = {"verified", "falsified", "analysis incomplete"}
    if not isinstance(actual, dict) or any(
        not isinstance(k, str) or v not in allowed_actual for k, v in actual.items()
    ):
        raise ValueError("Invalid actual lemma map")
    expected = case.get("expected")
    if allow_observation and expected is None:
        if case["passed"] and (case.get("errors") or "analysis incomplete" in actual.values()):
            raise ValueError("Passing observation case contradicts its outcomes")
        return
    allowed_expected = {"verified", "falsified"}
    if not isinstance(expected, dict) or any(
        not isinstance(k, str) or v not in allowed_expected for k, v in expected.items()
    ):
        raise ValueError("Invalid expected lemma map")
    if not expected:
        raise ValueError("Case has no expected obligations")
    if case["passed"] and (
        actual != expected or case.get("errors") or "analysis incomplete" in actual.values()
    ):
        raise ValueError("Passing case contradicts its outcomes")


def read_report(path: Path) -> dict[str, Any]:
    """Reject ambiguous and internally inconsistent proof reports before using them."""
    report: Any = json.loads(path.read_text())
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or not isinstance(report.get("cases"), list)
    ):
        raise ValueError("Expected a schema-1 proof report with cases")
    count = report.get("expected_cases")
    if type(count) is not int or count < 1 or count < len(report["cases"]):
        raise ValueError("Invalid expected case count")
    seen: set[tuple[str, str]] = set()
    for case in report["cases"]:
        _validate_case_record(case)
        key = (case["model"], case["variant"])
        if key in seen:
            raise ValueError("Invalid or duplicate case identity")
        seen.add(key)
    complete = len(report["cases"]) == count
    passed = complete and all(case["passed"] for case in report["cases"])
    if report.get("complete") is not complete or report.get("passed") is not passed:
        raise ValueError("Report completion/pass flags contradict case records")
    return report


def read_audit_report(path: Path) -> dict[str, Any]:
    """Reject malformed or internally inconsistent mutation audit receipts."""
    report: Any = json.loads(path.read_text())
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or not isinstance(report.get("results"), list)
        or not isinstance(report.get("policy"), dict)
    ):
        raise ValueError("Expected a schema-1 mutation audit receipt with results and policy")
    policy = report["policy"]
    if policy.get("schema") != 1 or not isinstance(policy.get("models"), dict):
        raise ValueError("Invalid embedded assurance policy in audit receipt")
    results = report["results"]
    if not results:
        raise ValueError("Mutation audit receipt has no model results")
    seen_models: set[str] = set()
    for entry in results:
        if not isinstance(entry, dict):
            raise ValueError("Invalid model result in audit receipt")
        model_id = entry.get("model")
        if not isinstance(model_id, str) or not model_id or model_id in seen_models:
            raise ValueError("Invalid or duplicate model ID in audit receipt")
        seen_models.add(model_id)
        if type(entry.get("complete")) is not bool:
            raise ValueError(f"Audit model {model_id}: complete must be boolean")
        baseline = entry.get("baseline")
        if not isinstance(baseline, dict) or type(baseline.get("passed")) is not bool:
            raise ValueError(f"Audit model {model_id}: invalid baseline record")
        if not isinstance(entry.get("experiments"), list):
            raise ValueError(f"Audit model {model_id}: experiments must be a list")
        seen_exps: set[str] = set()
        for exp in entry["experiments"]:
            if not isinstance(exp, dict):
                raise ValueError(f"Audit model {model_id}: invalid experiment record")
            exp_id = exp.get("id")
            if not isinstance(exp_id, str) or not exp_id or exp_id in seen_exps:
                raise ValueError(f"Audit model {model_id}: invalid or duplicate experiment ID")
            seen_exps.add(exp_id)
            if not isinstance(exp.get("outcome"), str) or not exp["outcome"]:
                raise ValueError(f"Audit model {model_id}/{exp_id}: missing outcome")
    complete = all(entry["complete"] for entry in results)
    passed = complete and all(
        entry["baseline"]["passed"]
        and bool(entry["experiments"])
        and all(exp["outcome"] == "detected" for exp in entry["experiments"])
        for entry in results
    )
    if report.get("complete") is not complete or report.get("passed") is not passed:
        raise ValueError("Audit receipt completion/pass flags contradict result records")
    return report


def read_any_report(path: Path) -> tuple[str, dict[str, Any]]:
    """Auto-detect and validate either a proof report or a mutation audit receipt."""
    raw: Any = json.loads(path.read_text())
    if not isinstance(raw, dict):
        raise ValueError("Report must be a JSON object")
    if "cases" in raw:
        return "proof", read_report(path)
    if "results" in raw and "policy" in raw:
        return "audit", read_audit_report(path)
    raise ValueError(
        "Expected a Tamarium proof report (report.json) or audit receipt (assurance.json)"
    )


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """A changed contract cannot conceal a changed proof result."""
    if not before["complete"] or not before["passed"]:
        raise ValueError("Comparison baseline must be complete and passing")
    left = {(row["model"], row["variant"]): row for row in before["cases"]}
    right = {(row["model"], row["variant"]): row for row in after["cases"]}
    changes: list[dict[str, Any]] = []
    inputs: list[dict[str, Any]] = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        if old is None or new is None:
            changes.append(
                {
                    "model": key[0],
                    "variant": key[1],
                    "change": "added" if old is None else "removed",
                }
            )
            continue
        for field in ("actual", "expected", "quantifiers", "lemma_sha256", "passed"):
            if old.get(field) != new.get(field):
                changes.append(
                    {
                        "model": key[0],
                        "variant": key[1],
                        "change": field,
                        "before": old.get(field),
                        "after": new.get(field),
                    }
                )
        for field in ("source_sha256", "source_inputs", "metadata_inputs", "defines"):
            if old.get(field) != new.get(field):
                inputs.append({"model": key[0], "variant": key[1], "change": field})
    return {
        "schema": 1,
        "passed": not changes and after["complete"] and after["passed"],
        "changes": changes,
        "input_changes": inputs,
        "tools_changed": before.get("tools") != after.get("tools"),
        "current_complete": after["complete"],
        "current_passed": after["passed"],
    }


def junit_xml(report: dict[str, Any]) -> str:
    """Expected counterexamples pass; incomplete runs produce failing tests."""
    root = ET.Element("testsuite", name="Tamarium", tests=str(report["expected_cases"]))
    failures = 0
    for case in report["cases"]:
        test = ET.SubElement(root, "testcase", classname=case["model"], name=case["variant"])
        if not case["passed"]:
            failures += 1
            failure = ET.SubElement(test, "failure", message="Proof contract failed")
            failure.text = json.dumps(
                {
                    "expected": case["expected"],
                    "actual": case["actual"],
                    "errors": case.get("errors", []),
                },
                indent=2,
            )
        ET.SubElement(test, "system-out").text = json.dumps(case["actual"], sort_keys=True)
    for index in range(report["expected_cases"] - len(report["cases"])):
        failures += 1
        test = ET.SubElement(root, "testcase", classname="Tamarium", name=f"unexecuted-{index + 1}")
        ET.SubElement(test, "failure", message="Run incomplete: expected case did not finish")
    root.set("failures", str(failures))
    root.set("errors", "0")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def contained(root: Path, relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"Unsafe evidence path: {relative}")
    target = (root / path).resolve()
    if not target.is_relative_to(root.resolve()):
        raise ValueError(f"Evidence path escapes its root: {relative}")
    return target


def _verify_hash_map(folder: Path, prefix: str, hashes: dict[str, Any]) -> None:
    for name, digest in hashes.items():
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid SHA-256 for {name}")
        # Validate name itself as well: an absolute name would
        # otherwise discard the prefix in Path's join operation.
        contained(folder, name)
        target = contained(folder, str(Path(prefix) / name))
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise ValueError(f"SHA-256 mismatch: {name}")


def _verify_case_evidence(
    report_dir: Path,
    case: dict[str, Any],
    *,
    observation: bool = False,
) -> None:
    from tamarium import proofctl

    folder = contained(report_dir, case["artifacts"])
    artifacts = case["artifact_sha256"]
    if not {"proof.spthy", "traces.json", "traces.dot", "run.log"} <= artifacts.keys():
        raise ValueError("Missing required proof artifact hashes")
    if not case["source_inputs"] or not case["metadata_inputs"]:
        raise ValueError("Missing input hashes")
    for prefix, hashes in (
        ("", artifacts),
        ("inputs", case["metadata_inputs"]),
        ("inputs/project", case["source_inputs"]),
    ):
        _verify_hash_map(folder, prefix, hashes)
    source_bytes = (folder / "source.spthy").read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != case["source_sha256"]:
        raise ValueError("SHA-256 mismatch: source.spthy")
    if case["source_sha256"] not in case["source_inputs"].values():
        raise ValueError("source.spthy is not among the recorded prover inputs")
    if (
        "lemma_sha256" in case
        and proofctl.lemma_fingerprints(source_bytes.decode()) != case["lemma_sha256"]
    ):
        raise ValueError("Saved lemma formulas differ from report")
    declaration = json.loads((folder / "inputs/case.json").read_text())
    expected_from_decl = declaration["case"]["expect"]
    if observation:
        if (
            declaration["model"]["id"],
            declaration["case"]["id"],
            declaration["case"]["defines"],
        ) != (
            case["model"],
            case["variant"],
            case["defines"],
        ):
            raise ValueError("Saved case declaration differs from report")
        log = (folder / "run.log").read_text()
        observed_summary = proofctl.parse_summary(log)
        expected_map = {name: observed_summary.get(name, "verified") for name in expected_from_decl}
    else:
        if (
            declaration["model"]["id"],
            declaration["case"]["id"],
            expected_from_decl,
            declaration["case"]["defines"],
        ) != (case["model"], case["variant"], case["expected"], case["defines"]):
            raise ValueError("Saved case declaration differs from report")
        log = (folder / "run.log").read_text()
        expected_map = case["expected"]
    log_passed, actual, log_errors = proofctl.assess(log, case["returncode"], expected_map)
    if case["passed"] and not log_passed:
        raise ValueError(f"Passing report contradicts saved process result: {log_errors}")
    if actual != case["actual"] or proofctl.parse_quantifiers(log) != case["quantifiers"]:
        raise ValueError("Saved prover summary differs from report")
    graphs = json.loads((folder / "traces.json").read_text())["graphs"]
    if not isinstance(graphs, list):
        raise ValueError("Invalid trace graph collection")
    for lemma, status in actual.items():
        needs_trace = (status == "verified" and case["quantifiers"][lemma] == "exists-trace") or (
            status == "falsified" and case["quantifiers"][lemma] == "all-traces"
        )
        if needs_trace and not any(
            proofctl.graph_matches_lemma(graph["jgLabel"], lemma) for graph in graphs
        ):
            raise ValueError(f"Missing execution/counterexample trace: {lemma}")


def _verify_mutation(
    report_dir: Path,
    model_entry: dict[str, Any],
    experiment: dict[str, Any],
    spec: dict[str, Any],
    witnesses: list[str],
    canonical: str | None,
) -> None:
    """Derive the mutant from the policy again and compare it with the retained one."""
    from tamarium.assurance import auxiliary_lemmas, classify, derive_mutant

    if canonical is None:
        raise ValueError("Not checked: its baseline evidence is not valid")
    observed = experiment["observed"]
    folder = contained(report_dir, observed["artifacts"])
    original = contained(report_dir, f"{model_entry['model']}/reference/source.spthy")
    _, mutated, transformation = derive_mutant(spec, canonical, original.read_bytes().decode())
    if experiment.get("transformation") != transformation:
        raise ValueError("Recorded transformation is not the one the policy describes")
    if json.loads((folder / "transformation.json").read_text()) != transformation:
        raise ValueError("Saved transformation.json differs from audit receipt")
    if (folder / "input.spthy").read_bytes() != mutated.encode():
        raise ValueError("input.spthy is not the baseline with only the selected action removed")
    if observed.get("source_sha256") != transformation["after_sha256"]:
        raise ValueError("SHA-256 mismatch: the proved theory is not the mutant")
    _verify_case_evidence(report_dir, observed, observation=True)
    recomputed = classify(
        model_entry["baseline"],
        observed,
        experiment["targets"],
        witnesses,
        auxiliary_lemmas(canonical),
    )
    if recomputed != experiment["outcome"]:
        raise ValueError(
            f"Recorded outcome '{experiment['outcome']}' contradicts "
            f"recomputed outcome '{recomputed}'"
        )
    if recomputed != "detected":
        raise ValueError(f"Mutation not killed (outcome={recomputed})")


def _verify_audit_scope(report_dir: Path, report: dict[str, Any]) -> list[str]:
    """Check the policy in the receipt, and that every policy model is accounted for."""
    errors: list[str] = []
    metadata_inputs = report.get("metadata_inputs")
    if not isinstance(metadata_inputs, dict) or "assurance.json" not in metadata_inputs:
        errors.append("The policy the audit ran with (inputs/assurance.json) is not recorded")
    else:
        try:
            _verify_hash_map(report_dir, "inputs", metadata_inputs)
            if json.loads((report_dir / "inputs/assurance.json").read_text()) != report["policy"]:
                errors.append("Embedded policy differs from the saved inputs/assurance.json")
        except EVIDENCE_ERRORS as error:
            errors.append(f"metadata_inputs: {error}")
    unselected = report.get("unselected_models", [])
    if not isinstance(unselected, list):
        return [*errors, "unselected_models must be a list"]
    without_result = set(report["policy"]["models"]) - {row["model"] for row in report["results"]}
    for model_id in sorted(without_result - set(unselected)):
        errors.append(f"{model_id}: policy model has no result and is not listed as unselected")
    for model_id in sorted(set(unselected) - without_result):
        errors.append(f"{model_id}: listed as unselected but has a result or no policy")
    for model_id in sorted(set(unselected) & without_result):
        if (report_dir / model_id).exists():
            errors.append(f"{model_id}: listed as unselected but its evidence is present")
    return errors


def verify_audit_evidence(report_path: Path, report: dict[str, Any]) -> list[str]:
    """Validate hashes, derivation of every mutant and mutation kill outcomes for a receipt."""
    from tamarium.assurance import auxiliary_lemmas, reset_proofs

    report_dir = report_path.resolve().parent
    errors: list[str] = []
    if not report["complete"]:
        errors.append("Audit run is incomplete")
    errors.extend(_verify_audit_scope(report_dir, report))

    policy_models: dict[str, Any] = report["policy"]["models"]
    for model_entry in report["results"]:
        model_id = model_entry["model"]
        model_policy = policy_models.get(model_id)
        if not isinstance(model_policy, dict):
            errors.append(f"{model_id}: missing embedded assurance policy")
            continue
        baseline = model_entry["baseline"]
        canonical: str | None = None
        if not baseline.get("passed"):
            errors.append(f"{model_id}/reference: baseline did not pass")
        else:
            try:
                if (baseline["model"], baseline["variant"], baseline["artifacts"]) != (
                    model_id,
                    "reference",
                    f"{model_id}/reference",
                ):
                    raise ValueError("Baseline record belongs to another model or case")
                _verify_case_evidence(report_dir, baseline, observation=False)
                proof = contained(report_dir, f"{model_id}/reference/proof.spthy")
                reset = reset_proofs(proof.read_bytes().decode())
                saved = contained(report_dir, f"{model_id}/baseline-reset.spthy")
                if saved.read_bytes() != reset.encode():
                    raise ValueError("baseline-reset.spthy does not follow from proof.spthy")
                if model_entry.get("auxiliary_lemmas") != auxiliary_lemmas(reset):
                    raise ValueError("Recorded auxiliary lemmas differ from the baseline theory")
                canonical = reset
            except EVIDENCE_ERRORS as error:
                errors.append(f"{model_id}/reference: {error}")

        policy_experiments = {exp["id"]: exp for exp in model_policy.get("experiments", [])}
        witnesses: list[str] = list(model_policy.get("witnesses", []))
        seen_exps: set[str] = set()

        for experiment in model_entry["experiments"]:
            exp_id = experiment["id"]
            seen_exps.add(exp_id)
            label = f"{model_id}/{exp_id}"
            spec = policy_experiments.get(exp_id)
            if spec is None:
                errors.append(f"{label}: experiment missing from embedded policy")
                continue
            if experiment.get("targets") != spec.get("must_break"):
                errors.append(f"{label}: recorded targets differ from policy")
            if "observed" not in experiment:
                errors.append(
                    f"{label}: mutation experiment did not execute "
                    f"(outcome={experiment.get('outcome')})"
                )
                continue
            try:
                _verify_mutation(report_dir, model_entry, experiment, spec, witnesses, canonical)
            except EVIDENCE_ERRORS as error:
                errors.append(f"{label}: {error}")

        missing_exps = sorted(set(policy_experiments) - seen_exps)
        if missing_exps:
            errors.append(f"{model_id}: missing policy experiments {missing_exps}")

    return errors


def verify_evidence(report_path: Path, report: dict[str, Any]) -> list[str]:
    """Check retained bytes and replay the runner's result/trace validation.

    Supports both proof reports (`report.json`) and mutation audit receipts
    (`assurance.json` / `audit.json`). A checksum verifies consistency with
    this receipt, not authenticity: this function cannot detect someone
    deliberately rewriting both files and hashes. A run whose contract failed is
    reported as an error, whether or not its evidence is consistent.
    """
    if "results" in report and "policy" in report:
        return verify_audit_evidence(report_path, report)
    report_dir = report_path.resolve().parent
    errors: list[str] = []
    if not report["complete"]:
        errors.append("Run is incomplete")
    for case in report["cases"]:
        label = f"{case['model']}/{case['variant']}"
        try:
            _verify_case_evidence(report_dir, case, observation=False)
        except EVIDENCE_ERRORS as error:
            errors.append(f"{label}: {error}")
        if not case["passed"]:
            errors.append(f"{label}: proof contract did not pass")
    return errors


def main(argv: list[str] | None = None) -> int:
    from tamarium.sarif import sarif_json

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Create a standalone project from a bundled example")
    init.add_argument("directory", type=Path)
    init.add_argument("--example", default="message", choices=tuple(EXAMPLES))
    compare = commands.add_parser(
        "compare", help="Detect changed outcomes, contracts, or case coverage"
    )
    compare.add_argument("baseline", type=Path)
    compare.add_argument("current", type=Path)
    compare.add_argument("--output", type=Path)
    junit = commands.add_parser("junit", help="Export proof contracts as CI test results")
    junit.add_argument("report", type=Path)
    junit.add_argument("--output", type=Path, required=True)
    sarif = commands.add_parser(
        "sarif", help="Export proof report or mutation audit receipt as SARIF 2.1.0"
    )
    sarif.add_argument("report", type=Path)
    sarif.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser(
        "verify-evidence",
        help="Check retained evidence for a proof report or mutation audit receipt",
    )
    verify.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            target = initialize(args.directory, args.example)
            print(f"Created project: {target}\nRun: tamarium prove --project '{target}'")
            return 0
        if args.command == "compare":
            result = compare_reports(read_report(args.baseline), read_report(args.current))
            rendered = json.dumps(result, indent=2) + "\n"
            if args.output:
                args.output.write_text(rendered)
            print(rendered, end="")
            return 0 if result["passed"] else 1
        if args.command == "junit":
            report = read_report(args.report)
            args.output.write_text(junit_xml(report))
            print(f"JUnit report: {args.output}")
            return 0 if report["passed"] else 1
        if args.command == "sarif":
            _, report = read_any_report(args.report)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(sarif_json(report, args.report))
            print(f"SARIF report: {args.output}")
            return 0 if report["passed"] else 1
        kind, report = read_any_report(args.report)
        errors = verify_evidence(args.report, report)
        for error in errors:
            print(error, file=sys.stderr)
        if kind == "audit":
            model_count = len(report["results"])
            exp_count = sum(len(entry["experiments"]) for entry in report["results"])
            status = "PASS" if not errors else "FAIL"
            unselected = ", ".join(map(str, report.get("unselected_models") or []))
            print(
                f"{status} audit evidence integrity ({model_count} models, {exp_count} experiments"
                + (f"; not selected: {unselected})" if unselected else ")")
            )
        else:
            status = "PASS" if not errors else "FAIL"
            print(f"{status} evidence integrity ({len(report['cases'])} cases)")
        return 1 if errors else 0
    except (*EVIDENCE_ERRORS, StopIteration) as error:
        print(f"tamarium: {error}", file=sys.stderr)
        return 2
