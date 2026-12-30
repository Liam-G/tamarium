# Changelog

All notable changes to Tamarium are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-30

First tagged release; 0.2.0 was never tagged or published.

### Fixed
- `tamarium verify-evidence` accepted mutation audit receipts that contradict themselves although every hash matches: a policy that differs from the saved `inputs/assurance.json`, policy models without a result, a transformation record for another rule or source form, a mutant with changes other than the removed action, a `baseline-reset.spthy` that does not follow from the baseline proof, and a wrong list of auxiliary lemmas. It now derives every mutant again and compares. A `source.spthy` that is not the theory given to the prover is also rejected, in both kinds of report.
- `tamarium verify-evidence` exited 0 for a proof report whose contract failed, and stopped with a traceback on some malformed receipts.
- The project's own CI stopped at the first export when a proof failed, so the SARIF files were missing exactly when they mattered.
- The `pkce` example claimed that only the honest client can redeem an authorization code. Its lemmas do not cover an attacker that substitutes its own `code_challenge` for the honest `cid` and redeems with its own verifier. The model comment and `docs/examples.md` now say so. The rules and lemmas are unchanged.
- An installed wheel failed outside a project with a message about a missing `suite.json` in `site-packages`, and `tamarium bootstrap` installed the proof tools there. Commands now explain how to create or select a project, and bootstrap reports download and file errors without a traceback.
- `tamarium bootstrap --check` ignored tools installed in `.tools/`, and on macOS it accepted Homebrew tools that `doctor` and `prove` then did not find. All commands now search the same directories.
- SARIF results for mutants could point to a rule in an `#ifdef` branch that was not proved, or to a rule inside a comment.
- `scripts/run-in-docker.sh` left results owned by root, and mounted an empty volume when `TAMARIUM_WORKSPACE` was a relative path.
- The README told readers to run `pip install tamarium`, but the package is not on PyPI.

### Changed
- Audit receipts list the policy models left out with `--model` in `unselected_models`, and `verify-evidence` prints them. Receipts written by 0.2.0 with `--model` lack that list and no longer verify.
- `tamarium bootstrap` on Linux outside a project needs `--project DIRECTORY`, and the directory must exist.
- On macOS, tools on `PATH` come before those in the Homebrew directories.
- The GitHub Release no longer waits for PyPI. It includes `SHA256SUMS` and stops when the tag is not the package version. PyPI is a separate job, enabled with the repository variable `PYPI_PUBLISH`, which can also be started later for an existing tag. Both upload only files built from the tag in the same run.

## [0.2.0] - 2026-12-29

### Added
- Standard Python packaging (`pyproject.toml` using `hatchling`) with `src/tamarium/` layout, zero mandatory runtime dependencies, and `tamarium` + `proofctl` console entry points while keeping root-level `proofctl.py`, `assurance.py`, `workflows.py`, and `tamarin_text.py` backward-compatible shims.
- SARIF 2.1.0 export (`tamarium sarif <report.json|assurance.json> --output <out.sarif>`) for both proof-contract reports and mutation audit receipts, mapping failed contracts, timeouts, incomplete proofs, warnings, and survived/blocked/inconclusive mutants to source `.spthy` locations for GitHub Code Scanning.
- Unified offline evidence verification: `tamarium verify-evidence` now validates both proof reports (`report.json`) and mutation audit receipts (`assurance.json` / `audit.json`), checking metadata/artifact/transformation hashes, replaying prover summaries and trace exports, and asserting expected mutation kill outcomes.
- Cross-platform support: enhanced `tools/bootstrap.py` and `tamarium bootstrap` with macOS (`Darwin` arm64/x86_64) Homebrew and `PATH` diagnostics, plus a `Dockerfile` (`ubuntu:24.04` with SHA-256-pinned bootstrap) and `scripts/run-in-docker.sh` container runner.
- Realistic OAuth 2.0 Authorization Code + PKCE (RFC 7636) protocol example (`protocols/examples/pkce_oauth.spthy`) with `pkce_code_interception` and `token_secrecy_for_honest_session` contracts, mutation policy, and `tamarium init <dir> --example pkce`.
- CI linting (`ruff check`, `ruff format --check`), strict typing (`mypy src`), `pytest`, release workflow (`.github/workflows/release.yml` with PyPI Trusted Publishing), `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

### Fixed
- Source snapshot keys in `snapshot_sources` now always use safe relative POSIX paths even when `audit` or `prove` writes outputs outside the project root, ensuring `verify-evidence` succeeds across arbitrary `--output` locations.

## [0.1.0] - 2026-04-01

### Added
- Initial release of the Tamarium proof-contract runner, claim-to-mechanism mutation audit gate, project scaffolding (`init`), report comparison (`compare`), JUnit XML export (`junit`), and offline proof evidence verification (`verify-evidence`).
- Three synthetic teaching examples (`message`, `replay`, `secrecy`) and checksum-pinned Linux x86_64 bootstrap for Tamarin 1.12.0 and Maude 3.5.1.
