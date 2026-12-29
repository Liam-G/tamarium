"""Tests for cross-platform bootstrap diagnostics (macOS, Linux, unsupported OS)."""

from __future__ import annotations

import io
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from tamarium import bootstrap, proofctl


def _fake_completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["tool", "--version"], returncode=returncode, stdout=stdout, stderr=""
    )


class BootstrapTests(unittest.TestCase):
    def test_macos_detects_ready_homebrew_tools(self) -> None:
        def fake_which(name: str, path: str | None = None) -> str | None:
            self.assertIsNotNone(path)
            assert path is not None
            self.assertIn("/opt/homebrew/bin", path)
            return f"/opt/homebrew/bin/{name}"

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "tamarin-prover" in cmd[0]:
                return _fake_completed("tamarin-prover 1.12.0")
            return _fake_completed("3.5.1")

        out = io.StringIO()
        with patch("sys.stdout", out):
            code = bootstrap.install(
                root=proofctl.CODE_ROOT,
                system="Darwin",
                machine="arm64",
                which_fn=fake_which,
                run_fn=fake_run,
            )
        self.assertEqual(code, 0)
        self.assertIn("Detected macOS (arm64)", out.getvalue())
        self.assertIn("Ready: tamarin-prover 1.12.0", out.getvalue())
        self.assertIn("Ready: maude 3.5.1", out.getvalue())

    def test_macos_missing_tools_prints_homebrew_and_docker_guidance(self) -> None:
        def fake_which(name: str, path: str | None = None) -> str | None:
            return "/opt/homebrew/bin/brew" if name == "brew" else None

        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = bootstrap.install(
                root=proofctl.CODE_ROOT,
                system="Darwin",
                machine="arm64",
                which_fn=fake_which,
            )
        self.assertEqual(code, 1)
        self.assertIn("brew install tamarin-prover/tap/tamarin-prover maude", err.getvalue())
        self.assertIn("./scripts/run-in-docker.sh prove", err.getvalue())

    def test_macos_version_mismatch_fails_with_clear_message(self) -> None:
        def fake_which(name: str, path: str | None = None) -> str | None:
            return f"/usr/local/bin/{name}"

        def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "tamarin-prover" in cmd[0]:
                return _fake_completed("tamarin-prover 1.10.0")
            return _fake_completed("3.5.1")

        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = bootstrap.install(
                root=proofctl.CODE_ROOT,
                system="Darwin",
                machine="x86_64",
                which_fn=fake_which,
                run_fn=fake_run,
            )
        self.assertEqual(code, 1)
        self.assertIn("Version mismatch: tamarin-prover", out.getvalue())
        self.assertIn("./scripts/run-in-docker.sh prove", err.getvalue())

    def test_unsupported_os_without_tools_points_to_docker(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            code = bootstrap.install(
                root=proofctl.CODE_ROOT,
                system="Windows",
                machine="AMD64",
                which_fn=lambda _name, path=None: None,
            )
        self.assertEqual(code, 1)
        self.assertIn("Linux x86_64", err.getvalue())
        self.assertIn("./scripts/run-in-docker.sh prove", err.getvalue())

    def test_dockerfile_and_docker_script_exist(self) -> None:
        dockerfile = proofctl.CODE_ROOT / "Dockerfile"
        script = proofctl.CODE_ROOT / "scripts" / "run-in-docker.sh"
        self.assertTrue(dockerfile.is_file())
        self.assertIn("ubuntu:24.04", dockerfile.read_text())
        self.assertIn("tools/bootstrap.py", dockerfile.read_text())
        self.assertTrue(script.is_file())
        self.assertIn("linux/amd64", script.read_text())
        self.assertTrue(Path(script).stat().st_mode & 0o111)


if __name__ == "__main__":
    unittest.main()
