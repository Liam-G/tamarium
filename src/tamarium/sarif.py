"""SARIF 2.1.0 export for Tamarium proof reports and mutation audit receipts."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from tamarium import __version__
from tamarium.tamarin_text import active_code

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Liam-G/tamarium"

RULES: dict[str, dict[str, Any]] = {
    "TAMARIUM001": {
        "id": "TAMARIUM001",
        "name": "ProofContractFailed",
        "shortDescription": {"text": "Tamarin proof contract failed"},
        "fullDescription": {
            "text": (
                "A lemma outcome contradicted its declared expectation, the lemma set "
                "did not match the contract, or required proof/trace artifacts failed."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "tamarin"]},
    },
    "TAMARIUM002": {
        "id": "TAMARIUM002",
        "name": "ProofTimeout",
        "shortDescription": {"text": "Tamarin proof timed out"},
        "fullDescription": {
            "text": (
                "The prover exceeded the configured per-case timeout and was terminated; "
                "an incomplete proof search fails the contract."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "timeout"]},
    },
    "TAMARIUM003": {
        "id": "TAMARIUM003",
        "name": "ProofAnalysisIncomplete",
        "shortDescription": {"text": "Tamarin proof search or run is incomplete"},
        "fullDescription": {
            "text": (
                "Tamarin reported 'analysis incomplete' for a lemma or the suite did not "
                "execute every declared contract case."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "completeness"]},
    },
    "TAMARIUM004": {
        "id": "TAMARIUM004",
        "name": "ProverWarning",
        "shortDescription": {"text": "Tamarin reported a warning or wellformedness issue"},
        "fullDescription": {
            "text": (
                "Tamarin emitted a warning or failed wellformedness checks. Tamarium "
                "treats prover warnings as contract failures."
            )
        },
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "formal-verification", "warning"]},
    },
    "TAMARIUM101": {
        "id": "TAMARIUM101",
        "name": "MutantSurvived",
        "shortDescription": {"text": "Security claim did not detect removed mechanism"},
        "fullDescription": {
            "text": (
                "Removing a designated security mechanism from the protocol model did not "
                "falsify any of the targeted security lemmas."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "mutation-testing"]},
    },
    "TAMARIUM102": {
        "id": "TAMARIUM102",
        "name": "MutantPartiallyDetected",
        "shortDescription": {"text": "Mutation falsified only a subset of target claims"},
        "fullDescription": {
            "text": (
                "Removing a designated security mechanism broke some targeted lemmas but "
                "left one or more declared targets verified."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "mutation-testing"]},
    },
    "TAMARIUM103": {
        "id": "TAMARIUM103",
        "name": "MutantExecutionBlocked",
        "shortDescription": {"text": "Mutation blocked an execution witness"},
        "fullDescription": {
            "text": (
                "Removing the selected action caused a declared exists-trace execution "
                "witness to become unreachable, making security falsification vacuous."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "mutation-testing"]},
    },
    "TAMARIUM104": {
        "id": "TAMARIUM104",
        "name": "MutationAuditInconclusive",
        "shortDescription": {"text": "Mutation audit experiment was inconclusive"},
        "fullDescription": {
            "text": (
                "A mutation baseline or experiment failed, timed out, or violated "
                "auxiliary lemma or policy invariants."
            )
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "mutation-testing"]},
    },
    "TAMARIUM105": {
        "id": "TAMARIUM105",
        "name": "MutationAuditIncomplete",
        "shortDescription": {"text": "Mutation audit did not finish all experiments"},
        "fullDescription": {
            "text": ("One or more configured models or mutation experiments did not complete.")
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "formal-verification", "completeness"]},
    },
}


def _normalize_uri(raw: str) -> str:
    cleaned = raw.replace("\\", "/").lstrip("/")
    return cleaned or "suite.json"


def _case_source_uri(case: dict[str, Any]) -> str:
    model_path = case.get("model_path")
    if isinstance(model_path, str) and model_path:
        return _normalize_uri(model_path)
    source_inputs = case.get("source_inputs")
    if isinstance(source_inputs, dict):
        for key in source_inputs:
            if isinstance(key, str) and key.endswith(".spthy"):
                return _normalize_uri(key)
    artifacts = case.get("artifacts")
    if isinstance(artifacts, str) and artifacts:
        return _normalize_uri(f"{artifacts}/source.spthy")
    model = case.get("model", "unknown")
    return _normalize_uri(f"protocols/{model}.spthy")


def _load_case_source(case: dict[str, Any], report_path: Path | None) -> str | None:
    """Return the retained theory with everything the prover did not read blanked out."""
    if report_path is None:
        return None
    artifacts = case.get("artifacts")
    if not isinstance(artifacts, str) or not artifacts:
        return None
    candidate = (report_path.resolve().parent / artifacts / "source.spthy").resolve()
    if candidate.is_relative_to(report_path.resolve().parent) and candidate.is_file():
        source = candidate.read_text(errors="replace")
        try:
            return active_code(source, case.get("defines") or [])
        except ValueError:
            return source
    return None


def _find_line(source: str | None, pattern: str) -> int:
    if not source:
        return 1
    match = re.search(pattern, source, re.MULTILINE)
    if match is None:
        return 1
    return source.count("\n", 0, match.start()) + 1


def _find_lemma_line(source: str | None, lemma: str) -> int:
    return _find_line(source, rf"^lemma\s+{re.escape(lemma)}\b")


def _find_rule_line(source: str | None, rule: str) -> int:
    return _find_line(source, rf"^rule\s+(?:\(modulo\s+\w+\)\s+)?{re.escape(rule)}\s*:")


def _make_result(
    *,
    rule_id: str,
    message: str,
    uri: str,
    line: int = 1,
    level: str | None = None,
    fingerprint_key: str,
    properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rule_def = RULES[rule_id]
    effective_level = level or str(rule_def["defaultConfiguration"]["level"])
    fingerprint = hashlib.sha256(fingerprint_key.encode()).hexdigest()[:32]
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": effective_level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _normalize_uri(uri)},
                    "region": {"startLine": max(1, line)},
                }
            }
        ],
        "partialFingerprints": {"tamariumFindingId": fingerprint},
    }
    if properties:
        result["properties"] = properties
    return result


def _wrap_sarif(results: list[dict[str, Any]], used_rules: list[str]) -> dict[str, Any]:
    seen: list[str] = []
    for rule_id in used_rules:
        if rule_id not in seen:
            seen.append(rule_id)
    if not seen:
        seen = list(RULES.keys())
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Tamarium",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [RULES[rule_id] for rule_id in seen],
                    }
                },
                "results": results,
            }
        ],
    }


def sarif_from_report(report: dict[str, Any], report_path: Path | None = None) -> dict[str, Any]:
    """Convert a Tamarium proof report (`report.json`) to SARIF 2.1.0."""
    results: list[dict[str, Any]] = []
    used_rules: list[str] = []

    if not report.get("complete", False):
        expected_cases = int(report.get("expected_cases", 0))
        executed_cases = len(report.get("cases", []))
        used_rules.append("TAMARIUM003")
        results.append(
            _make_result(
                rule_id="TAMARIUM003",
                message=(
                    f"Proof run incomplete: executed {executed_cases} of "
                    f"{expected_cases} expected cases."
                ),
                uri="suite.json",
                line=1,
                fingerprint_key=f"proof-incomplete:{executed_cases}:{expected_cases}",
                properties={
                    "executedCases": executed_cases,
                    "expectedCases": expected_cases,
                },
            )
        )

    for case in report.get("cases", []):
        if case.get("passed", False):
            continue
        model = str(case.get("model", "unknown"))
        variant = str(case.get("variant", "unknown"))
        uri = _case_source_uri(case)
        source = _load_case_source(case, report_path)
        errors: list[str] = list(case.get("errors", []))
        actual: dict[str, str] = dict(case.get("actual", {}))
        expected: dict[str, str] = dict(case.get("expected") or {})
        emitted_for_case = 0

        if any("timed out" in err.lower() for err in errors):
            used_rules.append("TAMARIUM002")
            results.append(
                _make_result(
                    rule_id="TAMARIUM002",
                    message=f"{model}/{variant}: Tamarin proof timed out.",
                    uri=uri,
                    line=1,
                    fingerprint_key=f"timeout:{model}:{variant}",
                    properties={"model": model, "variant": variant, "errors": errors},
                )
            )
            emitted_for_case += 1

        warning_errors = [
            err for err in errors if "warning" in err.lower() or "wellformedness" in err.lower()
        ]
        if warning_errors:
            used_rules.append("TAMARIUM004")
            results.append(
                _make_result(
                    rule_id="TAMARIUM004",
                    message=f"{model}/{variant}: {'; '.join(warning_errors)}",
                    uri=uri,
                    line=1,
                    level="warning",
                    fingerprint_key=f"warning:{model}:{variant}",
                    properties={"model": model, "variant": variant, "errors": warning_errors},
                )
            )
            emitted_for_case += 1

        for lemma, status in sorted(actual.items()):
            if status == "analysis incomplete":
                used_rules.append("TAMARIUM003")
                results.append(
                    _make_result(
                        rule_id="TAMARIUM003",
                        message=(
                            f"{model}/{variant}: lemma '{lemma}' returned analysis incomplete."
                        ),
                        uri=uri,
                        line=_find_lemma_line(source, lemma),
                        fingerprint_key=f"incomplete:{model}:{variant}:{lemma}",
                        properties={
                            "model": model,
                            "variant": variant,
                            "lemma": lemma,
                            "expected": expected.get(lemma),
                            "actual": status,
                        },
                    )
                )
                emitted_for_case += 1
            elif lemma in expected and status != expected[lemma]:
                used_rules.append("TAMARIUM001")
                results.append(
                    _make_result(
                        rule_id="TAMARIUM001",
                        message=(
                            f"{model}/{variant}: lemma '{lemma}' expected "
                            f"'{expected[lemma]}' but got '{status}'."
                        ),
                        uri=uri,
                        line=_find_lemma_line(source, lemma),
                        fingerprint_key=f"mismatch:{model}:{variant}:{lemma}:{status}",
                        properties={
                            "model": model,
                            "variant": variant,
                            "lemma": lemma,
                            "expected": expected[lemma],
                            "actual": status,
                        },
                    )
                )
                emitted_for_case += 1

        covered_prefixes = tuple(f"{lemma}:" for lemma in actual)
        remaining = [
            err
            for err in errors
            if "timed out" not in err.lower()
            and "warning" not in err.lower()
            and "wellformedness" not in err.lower()
            and not err.startswith(covered_prefixes)
        ]
        if remaining or emitted_for_case == 0:
            detail = "; ".join(remaining or errors) or "Proof contract failed."
            used_rules.append("TAMARIUM001")
            results.append(
                _make_result(
                    rule_id="TAMARIUM001",
                    message=f"{model}/{variant}: {detail}",
                    uri=uri,
                    line=1,
                    fingerprint_key=f"contract:{model}:{variant}:{detail}",
                    properties={
                        "model": model,
                        "variant": variant,
                        "expected": expected,
                        "actual": actual,
                        "errors": errors,
                    },
                )
            )

    return _wrap_sarif(results, used_rules)


def sarif_from_audit(audit: dict[str, Any], report_path: Path | None = None) -> dict[str, Any]:
    """Convert a Tamarium mutation audit receipt (`assurance.json`/`audit.json`) to SARIF 2.1.0."""
    results: list[dict[str, Any]] = []
    used_rules: list[str] = []

    if not audit.get("complete", False):
        used_rules.append("TAMARIUM105")
        results.append(
            _make_result(
                rule_id="TAMARIUM105",
                message="Mutation audit did not complete all configured experiments.",
                uri="assurance.json",
                line=1,
                fingerprint_key="audit-incomplete",
                properties={"complete": False},
            )
        )

    outcome_map = {
        "survived": "TAMARIUM101",
        "partially-detected": "TAMARIUM102",
        "execution-blocked": "TAMARIUM103",
    }

    for model_entry in audit.get("results", []):
        model = str(model_entry.get("model", "unknown"))
        baseline: dict[str, Any] = dict(model_entry.get("baseline", {}))
        uri = _case_source_uri(
            {**baseline, "model": model} if "model" not in baseline else baseline
        )
        source = _load_case_source(baseline, report_path)

        if not baseline.get("passed", False):
            baseline_errors = "; ".join(baseline.get("errors", [])) or "baseline proof failed"
            used_rules.append("TAMARIUM104")
            results.append(
                _make_result(
                    rule_id="TAMARIUM104",
                    message=(
                        f"{model}/reference: mutation audit baseline failed ({baseline_errors})."
                    ),
                    uri=uri,
                    line=1,
                    fingerprint_key=f"audit-baseline:{model}:{baseline_errors}",
                    properties={
                        "model": model,
                        "stage": "baseline",
                        "errors": baseline.get("errors", []),
                    },
                )
            )

        for experiment in model_entry.get("experiments", []):
            exp_id = str(experiment.get("id", "unknown"))
            outcome = str(experiment.get("outcome", "inconclusive"))
            if outcome == "detected":
                continue
            rule_id = outcome_map.get(outcome, "TAMARIUM104")
            used_rules.append(rule_id)
            transformation: dict[str, Any] = dict(experiment.get("transformation") or {})
            rule_name = transformation.get("rule")
            removed = transformation.get("removed")
            targets: list[str] = list(experiment.get("targets", []))
            line = _find_rule_line(source, str(rule_name)) if rule_name else 1
            observed = experiment.get("observed") or {}
            actual: dict[str, str] = dict(observed.get("actual", {}))
            if outcome == "survived":
                msg = (
                    f"{model}/{exp_id}: mutant survived; removing '{removed or rule_name}' "
                    f"did not falsify target claims {targets}."
                )
            elif outcome == "partially-detected":
                still_verified = [name for name in targets if actual.get(name) != "falsified"]
                msg = (
                    f"{model}/{exp_id}: mutant only partially detected; "
                    f"targets still unbroken: {still_verified}."
                )
            elif outcome == "execution-blocked":
                msg = (
                    f"{model}/{exp_id}: removing '{removed or rule_name}' blocked an "
                    "execution witness, invalidating security falsification."
                )
            else:
                err_detail = experiment.get("error") or "; ".join(observed.get("errors", []))
                msg = f"{model}/{exp_id}: mutation experiment outcome '{outcome}'" + (
                    f" ({err_detail})" if err_detail else "."
                )
            results.append(
                _make_result(
                    rule_id=rule_id,
                    message=msg,
                    uri=uri,
                    line=line,
                    fingerprint_key=f"audit:{model}:{exp_id}:{outcome}",
                    properties={
                        "model": model,
                        "experiment": exp_id,
                        "outcome": outcome,
                        "targets": targets,
                        "actual": actual,
                        "rule": rule_name,
                        "removed": removed,
                    },
                )
            )

    return _wrap_sarif(results, used_rules)


def to_sarif(data: dict[str, Any], report_path: Path | None = None) -> dict[str, Any]:
    """Export either a proof report or a mutation audit receipt as SARIF 2.1.0."""
    if "cases" in data:
        return sarif_from_report(data, report_path)
    if "results" in data and "policy" in data:
        return sarif_from_audit(data, report_path)
    raise ValueError("Unsupported report format for SARIF export")


def sarif_json(data: dict[str, Any], report_path: Path | None = None) -> str:
    """Serialize a proof report or mutation audit receipt as formatted SARIF 2.1.0 JSON."""
    return json.dumps(to_sarif(data, report_path), indent=2) + "\n"
