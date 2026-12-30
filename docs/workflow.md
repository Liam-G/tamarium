# A repeatable model review workflow

Use Tamarium when a Tamarin theory is already useful and you want to notice
changes to its behavior. Prover installation is required for `prove` and `audit`;
initialization, manifest validation, report comparison, JUnit export, SARIF 2.1.0
export, and evidence verification do not invoke the prover.

All commands below can be invoked as `tamarium ...`, `proofctl ...`, or
`python3 proofctl.py ...`.

## Start with a contract

`tamarium init ../my-models --example pkce` (or `message`, `replay`, `secrecy`)
creates a standalone starter project. Run commands with `--project ../my-models`
(or `cd ../my-models` and run `tamarium ...` directly). Installed tools are
searched first in the selected project's `.tools/`, then in the runner's checkout,
then on `PATH`, and on macOS last in the Homebrew directories. `bootstrap --check`,
`doctor`, `prove` and `audit` all use this order. Versions must match the project's
`toolchain.json`.

`tamarium bootstrap` installs into the `.tools/` directory of the project. Outside a
project, name one with `--project`; only `bootstrap --check` works without.

Edit the model and describe every expected lemma in `suite.json`:

```json
{
  "schema": 1,
  "models": [{
    "id": "synthetic-message",
    "path": "protocols/synthetic/message.spthy",
    "cases": [
      {"id": "reference", "defines": [], "expect": {
        "executable": "verified", "message_authentication": "verified"
      }},
      {"id": "omit-check", "defines": ["OMIT_CHECK"], "expect": {
        "executable": "verified", "message_authentication": "falsified"
      }}
    ]
  }]
}
```

Paths must resolve inside `protocols/`. IDs are lowercase words separated by
hyphens; preprocessor definitions are uppercase identifiers. Every model needs
a `reference` case and an `executable` witness expected to verify in every case.
Reference cases use no definitions and require verified safety properties.
Explicitly unreachable exists-trace controls may be expected to falsify.

Validate before invoking Tamarin:

```sh
tamarium validate --project ../my-models
tamarium prove --project ../my-models --jobs 2 --timeout 60 --output ../my-models/results/before
```

Each selected case has its own timeout, including derivation checks and artifact
export. A timeout terminates the prover process group. A partially completed run
has `complete: false` and fails. Output directories must be new.

## Review changes

After editing, run into `results/after`, then compare the two `report.json` files.
The baseline must be complete and passing. Exit zero means case coverage,
expected results, actual results, lemma formula fingerprints and recorded
quantifiers are unchanged, and the current report passes. Added/removed cases
and any of those changes exit one. Invalid reports or an unusable baseline exit two.

```sh
tamarium compare ../my-models/results/before/report.json ../my-models/results/after/report.json --output comparison.json
```

## Check claim sensitivity

An assurance policy names the execution witnesses to preserve and the properties
that must fail when a selected action is removed:

```json
{
  "schema": 1,
  "models": {"oauth-pkce": {
    "witnesses": ["executable"],
    "experiments": [{
      "id": "remove-pkce-verifier-check",
      "remove_action": {"rule": "AS_Redeem_Token", "predicate": "Eq", "contains_function": "h"},
      "must_break": ["pkce_code_interception", "token_secrecy_for_honest_session"]
    }]
  }}
}
```

`tamarium audit --project ../my-models --output ../my-models/results/audit`
first proves the reference, removes exactly one selected action from its closed
theory, discards existing proof scripts, and reruns the obligations. Ambiguous
selections fail. Surviving mutations, blocked executions, partially detected
targets and inconclusive searches all fail the selected policy gate.

## Export and verify evidence

- `tamarium junit REPORT --output FILE` exports one test per case and failing
  placeholders for expected cases that did not finish.
- `tamarium sarif REPORT --output FILE` exports SARIF 2.1.0 for **either** a
  proof report (`report.json`) or a mutation audit receipt (`assurance.json` /
  `audit.json`), mapping failed contracts, timeouts, incomplete analyses,
  warnings, and non-detected mutants to source `.spthy` files and line numbers
  for GitHub Code Scanning. Line numbers refer to the preprocessor branch that was
  proved.
- Both exporters write the file and then exit 1 if the report records a failure, and
  exit 2 if they could not read it. In CI, accept exit code 1 so that a failed proof
  does not stop the remaining exports.
- `tamarium verify-evidence REPORT` checks retained evidence offline for
  **either** a proof report or a mutation audit receipt:
  - Proof reports: verifies source/metadata/artifact SHA-256 hashes, case
    declarations, prover summary replay, and required execution/counterexample
    traces.
  - Mutation audit receipts: verifies top-level and per-case metadata hashes and
    baseline evidence; that the policy in the receipt is the saved
    `inputs/assurance.json`; that every policy model has a result or is listed in
    `unselected_models` (an audit run with `--model`), which the output repeats; that
    `baseline-reset.spthy` follows from the baseline proof, and each `input.spthy`
    from it by removing exactly the action the policy selects; mutated execution logs
    and traces; and recomputed mutation outcomes, which must all be `detected`.

It exits 1 for inconsistent evidence, and for a run that is incomplete or did not
pass. The HTML pages, `mutation.diff` and SVG files are for reading only and are not
checked.

Receipts are unsigned. Keep an independently trusted copy or hash if you need
to detect deliberate rewriting of both artifacts and receipts.
