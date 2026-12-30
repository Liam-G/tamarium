"""Tests for cross-platform bootstrap diagnostics (macOS, Linux, unsupported OS)."""

from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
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

    def test_check_and_doctor_search_the_same_directories(self) -> None:
        """Tools in .tools must count, before PATH, and Homebrew counts for both on macOS."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            searched: list[str] = []
            environments: list[dict[str, str]] = []

            def fake_which(name: str, path: str | None = None) -> str | None:
                assert path is not None
                searched.append(path)
                return f"/tools/{name}"

            def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                environments.append(kwargs["env"])
                return _fake_completed("1.12.0" if "tamarin" in cmd[0] else "3.5.1")

            for system in ("Linux", "Darwin"):
                with (
                    self.subTest(system=system),
                    patch.dict("os.environ", {"PATH": "/on/path"}),
                    patch("sys.stdout", io.StringIO()),
                ):
                    code = bootstrap.install(
                        root,
                        system=system,
                        machine="x86_64",
                        check_only=True,
                        which_fn=fake_which,
                        run_fn=fake_run,
                    )
                    self.assertEqual(code, 0)
                    with (
                        patch.object(proofctl, "ROOT", root),
                        patch("platform.system", return_value=system),
                    ):
                        doctor = proofctl.tool_env()
                    self.assertEqual(set(searched), {doctor["PATH"]})
                    self.assertEqual(environments[-1]["PATH"], doctor["PATH"])
                    entries = doctor["PATH"].split(":")
                    self.assertEqual(
                        entries[:2], [str(root / ".tools/bin"), str(root / ".tools/maude")]
                    )
                    self.assertIn("/on/path", entries)
                    self.assertEqual("/opt/homebrew/bin" in entries, system == "Darwin")
                    searched.clear()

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
