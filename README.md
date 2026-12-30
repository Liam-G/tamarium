# Tamarium

[![CI](https://github.com/Liam-G/tamarium/actions/workflows/proofs.yml/badge.svg)](https://github.com/Liam-G/tamarium/actions/workflows/proofs.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Regression tests, claim-sensitivity mutation audits, and SARIF 2.1.0 reporting
for [Tamarin Prover](https://tamarin-prover.com/) protocol models: declare the
outcomes you expect, check them after every edit, verify retained proof and
mutation evidence offline, and upload findings to GitHub Code Scanning.

Tamarium is for engineers and researchers who write Tamarin theories and want
repeatable checks locally and in CI. It catches changed properties,
accidentally weakened claims, missing execution witnesses, incomplete prover
runs, and security claims insensitive to mechanism removal. You still need to
justify your model's assumptions and its relationship to the real system.

## Installation

Requires Python 3.10 or later with **zero mandatory runtime dependencies**.

The package is not on PyPI. Install the wheel from the
[GitHub Release](https://github.com/Liam-G/tamarium/releases), or build it from the tag:

```sh
pip install https://github.com/Liam-G/tamarium/releases/download/v0.2.1/tamarium-0.2.1-py3-none-any.whl
# or
pip install git+https://github.com/Liam-G/tamarium.git@v0.2.1
```

Each release lists the SHA-256 sums of its files in `SHA256SUMS`.

Or work from a local checkout (editable install with dev tools):

```sh
git clone https://github.com/Liam-G/tamarium.git
cd tamarium
pip install -e '.[dev]'
```

All commands work via `tamarium ...`, `proofctl ...`, and the backward-compatible
checkout script `python3 proofctl.py ...`.

## Quick start

### Linux x86_64 (checksum-pinned bootstrap)

```sh
tamarium init my-models --example pkce
cd my-models
tamarium bootstrap                  # installs the proof tools into my-models/.tools
tamarium prove --output results/baseline
tamarium audit --output results/audit
```

Commands use the project in the current directory, or the one given with
`--project DIRECTORY`. In a checkout of this repository they fall back to its
bundled models, and `python3 tools/bootstrap.py` works without installing.

Open `results/baseline/index.html` for the proof report and causal trace links,
and `results/audit/index.html` for the mutation sensitivity report.

### macOS (Apple Silicon / Intel) and cross-platform Docker runner

On macOS, `tamarium bootstrap` checks Homebrew and `PATH` for `tamarin-prover`
and `maude` against `toolchain.json` and prints actionable install commands:

```sh
tamarium bootstrap
# Native Homebrew option:
brew install tamarin-prover/tap/tamarin-prover maude graphviz
```

For bit-for-bit reproducible runs using the SHA-256-pinned Linux x86_64
Tamarin 1.12.0 + Maude 3.5.1 toolchain on **macOS, Windows (WSL2), or ARM64**,
from a checkout of this repository:

```sh
./scripts/run-in-docker.sh doctor
./scripts/run-in-docker.sh prove --project /workspace --output /workspace/results/docker
./scripts/run-in-docker.sh audit --project /workspace --output /workspace/results/docker-audit
```

## Bundled protocol examples

Tamarium includes three synthetic teaching models and one realistic OAuth 2.0
protocol model, each with a passing reference, a deliberately weakened variant
with expected counterexamples, and an independent mutation audit policy:

| `--example` | Model path | Security focus |
|---|---|---|
| `message` | `protocols/synthetic/message.spthy` | Message authentication via digital signature verification |
| `replay` | `protocols/synthetic/replay.spthy` | Fresh challenge-nonce binding and cross-challenge replay resistance |
| `secrecy` | `protocols/synthetic/secrecy.spthy` | Recipient public-key binding and message confidentiality |
| `pkce` | `protocols/examples/pkce_oauth.spthy` | OAuth 2.0 Authorization Code + PKCE (RFC 7636) code interception and token secrecy, [excluding challenge substitution](docs/examples.md#what-the-pkce-lemmas-do-not-cover) |

## Use Tamarium with your own project

Scaffold a standalone starter project (without overwriting an existing directory):

```sh
tamarium init ../my-models --example pkce
tamarium validate --project ../my-models
tamarium prove --project ../my-models --output ../my-models/results/before
# Edit the theory in ../my-models/protocols/.
tamarium prove --project ../my-models --output ../my-models/results/after
tamarium compare ../my-models/results/before/report.json ../my-models/results/after/report.json
```

`compare` flags changed lemma formulas, outcomes, expected contracts,
quantifiers, and added/removed cases. Updating an expectation cannot conceal an
outcome change. Source/configuration hashes and tool changes are reported
separately; timing noise is ignored.

## CI, SARIF 2.1.0, and retained evidence

Export proof reports and mutation audit receipts for CI test runners and GitHub
Code Scanning, and verify retained evidence offline (no prover required):

```sh
# JUnit XML for CI test summaries
tamarium junit results/baseline/report.json --output results/junit.xml

# SARIF 2.1.0 for GitHub Code Scanning (supports BOTH proof reports and mutation audits)
tamarium sarif results/baseline/report.json --output results/proofs.sarif
tamarium sarif results/audit/assurance.json --output results/audit.sarif

# Offline integrity & replay verification (supports BOTH proof reports and mutation audits)
tamarium verify-evidence results/baseline/report.json
tamarium verify-evidence results/audit/assurance.json
```

- **SARIF 2.1.0 export** maps failed contracts (`TAMARIUM001`), timeouts
  (`TAMARIUM002`), incomplete analyses/runs (`TAMARIUM003`), prover warnings
  (`TAMARIUM004`), and survived / partially detected / execution-blocked /
  inconclusive mutants (`TAMARIUM101`–`TAMARIUM105`) directly to `.spthy`
  source files and lemma/rule line numbers.
- **JUnit XML** treats an expected counterexample as success; failed contracts
  and unfinished cases become failing tests.
- **Exit codes:** `junit` and `sarif` exit 1 when the report records a failure, after
  writing the file. A CI step that runs both must continue after exit code 1, or a
  failed proof stops the export that should show it:
  `tamarium junit REPORT --output FILE || [ $? -eq 1 ]`.
- **`verify-evidence`** checks stored source, configuration and proof/trace
  artifact hashes, and replays prover summary checks and required
  execution/counterexample traces. For audit receipts it also derives every mutant
  again from the saved policy and baseline proof, and recomputes the outcomes. It
  exits 1 for inconsistent evidence and for runs that did not pass. Hashes establish
  consistency with the receipt; they do not authenticate its author.

| Result | Interpretation |
|---|---|
| Verified `all-traces` lemma | Property holds in the symbolic model |
| Falsified `all-traces` lemma | A counterexample exists in the model |
| Verified `exists-trace` lemma | Requested execution has a witness |
| Falsified `exists-trace` lemma | Requested execution is unreachable |
| Timeout or incomplete analysis | Inconclusive; contract fails |

See [the workflow and contract format](docs/workflow.md),
[example models and assumptions](docs/examples.md), and the executable
[GitHub Actions workflow](.github/workflows/proofs.yml).

## Development

```sh
ruff check .
ruff format --check .
mypy src
pytest
python3 -m unittest discover -s tests -v
tamarium validate
```

## Related Webcracy security tools

Tamarium is part of the [Webcracy.ch](https://webcracy.ch) open-source security
engineering toolkit:

- [jwt-audit](https://github.com/Liam-G/jwt-audit) — Authorization-first JWT security auditor with text, JSON, and SARIF output
- [oidc-audit](https://github.com/Liam-G/oidc-audit) — Offline-first OAuth 2.0 and OpenID Connect configuration auditor
- [webauthn-audit](https://github.com/Liam-G/webauthn-audit) — Offline-first WebAuthn and passkey ceremony security auditor
- [noirspect](https://github.com/Liam-G/noirspect) — Static analyzer for under-constrained values in Noir zero-knowledge circuits
- [php2shell-audit](https://github.com/Liam-G/php2shell-audit) — Non-destructive exposure scanner for PHP-core vulnerabilities
- [privacy-shield-ai-chat](https://github.com/Liam-G/privacy-shield-ai-chat) — Browser extension for local PII redaction in AI chat interfaces

## License

MIT — see [LICENSE](LICENSE). Official Tamarin and Maude binaries installed
under `.tools/` retain their respective upstream licenses.
