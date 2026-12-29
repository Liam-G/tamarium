# Changelog

All notable changes to Tamarium are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
