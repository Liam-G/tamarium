# Security policy

## Supported versions

Until the first stable release (`1.0.0`), security fixes are provided on the
latest minor release only.

## Reporting a vulnerability

Please use GitHub's **Security** tab and select **Report a vulnerability** to
start a private advisory. Include the affected version, reproduction steps
using synthetic models or reports, impact, and a suggested fix if available.
Never include proprietary protocol models, private keys, or live credentials.

Maintainers aim to acknowledge complete reports within seven days and
coordinate a fix and disclosure timeline with the reporter.

## Scope and trust boundaries

In scope:
- Path traversal or symlink escape in evidence verification, include
  snapshotting, or archive extraction during bootstrap.
- SHA-256 verification bypass for downloaded toolchains or retained evidence.
- Command injection or uncontrolled process execution when invoking Tamarin,
  Maude, or Graphviz.
- HTML, XML, or SARIF injection in generated reports.
- Logic bugs that allow failed proofs, timeouts, prover warnings, or survived
  mutants to be misreported as passing.

Out of scope:
- Soundness or completeness bugs in upstream Tamarin Prover or Maude (report
  those directly to their respective upstream projects).
- Executing untrusted `.spthy` theories or untrusted `toolchain.json` URLs:
  Tamarium runs the configured Tamarin/Maude binaries on the selected project.
  Review theories and toolchain pins before executing them.
- Deliberate offline rewriting of both evidence artifacts and their unsigned
  receipt hashes; retain an independent digest of `report.json` or
  `assurance.json` if tamper-evident archiving is required.
