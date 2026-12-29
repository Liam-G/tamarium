# Contributing to Tamarium

Thanks for helping improve Tamarium!

## Development setup

Requires Python 3.10 or later:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

To run live Tamarin proofs and mutation audits locally:

- **Linux x86_64**: `python3 tools/bootstrap.py` (downloads SHA-256-pinned
  Tamarin 1.12.0 and Maude 3.5.1 into `.tools/`).
- **macOS (Apple Silicon / Intel)**: `python3 tools/bootstrap.py` checks
  Homebrew and `PATH` and prints installation steps, or use the reproducible
  container runner `./scripts/run-in-docker.sh prove`.

## Checks before opening a pull request

Run all static checks and unit tests:

```sh
ruff check .
ruff format --check .
mypy src
pytest
python3 -m unittest discover -s tests -v
tamarium validate
python3 proofctl.py validate
```

If you modify `.spthy` protocol models, `suite.json`, or `assurance.json`, also
run the live proof and mutation suite (locally or via `./scripts/run-in-docker.sh`):

```sh
tamarium prove --jobs 2 --timeout 60 --output results/dev-proofs
tamarium audit --jobs 1 --timeout 60 --output results/dev-audit
tamarium verify-evidence results/dev-proofs/report.json
tamarium verify-evidence results/dev-audit/assurance.json
```

## Guidelines

- Keep zero mandatory runtime dependencies in `pyproject.toml`.
- Preserve backward compatibility with `python3 proofctl.py ...` and root-level
  module imports.
- Maintain strict `mypy` typing (`strict = true`) for all modules in `src/tamarium/`.
- Fail closed on malformed reports, unsafe paths, prover warnings, and
  ambiguous mutation selectors.
