"""Workflows, the container runner and the installed layout, exercised as users meet them."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tamarium import __version__, bootstrap, proofctl

ROOT = proofctl.CODE_ROOT
RELEASE = (ROOT / ".github/workflows/release.yml").read_text()
PROOFS = (ROOT / ".github/workflows/proofs.yml").read_text()


def script(source: str, marker: str) -> str:
    """Return the only `run: |` block containing the marker."""
    blocks = re.findall(r"^( *)(?:- )?run: \|\n((?:\1 +.*\n|\n)+)", source, re.M)
    matches = [textwrap.dedent(body) for _, body in blocks if marker in body]
    if len(matches) != 1:
        raise AssertionError(f"{len(matches)} run blocks contain {marker!r}")
    return matches[0]


def job(name: str) -> str:
    jobs = re.split(r"^  (?=[\w-]+:\n)", RELEASE.split("\njobs:\n")[1], flags=re.M)
    return next(item for item in jobs if item.startswith(f"{name}:"))


def run(
    code: str, cwd: Path, stubs: dict[str, str], **env: str
) -> subprocess.CompletedProcess[str]:
    """Run a script the way GitHub does, with stub commands first on PATH."""
    folder = cwd / "stubs"
    folder.mkdir(exist_ok=True)
    for name, body in stubs.items():
        (folder / name).write_text(f"#!/bin/bash\n{body}\n")
        (folder / name).chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", code],
        cwd=cwd,
        env={"PATH": f"{folder}{os.pathsep}{os.environ['PATH']}"} | env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


class ProofWorkflowTests(unittest.TestCase):
    def export(self, codes: str) -> tuple[int, set[str]]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("ci-proofs/report.json", "ci-audit/assurance.json"):
                (root / "results" / name).parent.mkdir(parents=True)
                (root / "results" / name).write_text("{}")
            stub = f'{codes}\necho report > "${{@: -1}}"; exit "$code"'
            result = run(script(PROOFS, "results/proofs.sarif"), root, {"tamarium": stub})
            return result.returncode, {item.name for item in (root / "results").glob("*.*")}

    def test_failed_proofs_still_export_every_report(self) -> None:
        exported = {"junit.xml", "proofs.sarif", "audit.sarif"}
        self.assertEqual(self.export("code=1"), (0, exported))
        self.assertEqual(self.export("code=0"), (0, exported))

    def test_an_exporter_that_breaks_fails_the_step(self) -> None:
        self.assertEqual(self.export("code=2")[0], 2)
        # An uncaught exception also exits 1, but leaves no report behind.
        self.assertNotEqual(self.export("exit 1")[0], 0)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_release_stops_when_the_tag_is_not_the_package_version(self) -> None:
        check = script(job("build"), "pyproject.toml")
        for tag in (f"v{__version__}", "v9.9.9", __version__, f"v{__version__}.1", ""):
            with self.subTest(tag=tag):
                self.assertEqual(self.check_tag(check, tag) == 0, tag == f"v{__version__}")

    def check_tag(self, check: str, tag: str) -> int:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text((ROOT / "pyproject.toml").read_text())
            return run(check, root, {}, TAG=tag).returncode

    def test_github_release_does_not_depend_on_pypi(self) -> None:
        release = job("github-release")
        self.assertIn("needs: build\n", release)
        self.assertIn("if: github.event_name == 'push'\n", release)
        self.assertIn("GH_REPO: ${{ github.repository }}", release)
        self.assertIn("SHA256SUMS", release)

    def test_pypi_is_optional_and_gets_only_files_built_in_the_same_run(self) -> None:
        pypi = job("publish-pypi")
        condition = "github.event_name == 'workflow_dispatch' || vars.PYPI_PUBLISH == 'true'"
        self.assertIn(f"if: {condition}\n", pypi)
        self.assertIn("needs: build\n", pypi)
        self.assertIn("actions/download-artifact@", pypi)
        self.assertNotIn("run:", pypi)
        self.assertIn("ref: refs/tags/${{ inputs.tag || github.ref_name }}\n", job("build"))
        self.assertIn("workflow_dispatch:\n    inputs:\n      tag:\n", RELEASE)

    def test_readme_installs_from_github_and_not_from_pypi(self) -> None:
        readme = (ROOT / "README.md").read_text()
        self.assertIsNone(re.search(r"pip install (?:-U |--upgrade )?tamarium", readme))
        wheel = f"releases/download/v{__version__}/tamarium-{__version__}-py3-none-any.whl"
        self.assertIn(wheel, readme)
        self.assertIn(f"Liam-G/tamarium.git@v{__version__}", readme)


class DockerRunnerTests(unittest.TestCase):
    def docker_arguments(self, security: str, info_status: int = 0) -> str:
        stub = f"""
        case "$1" in
          info) echo '{security}'; exit {info_status} ;;
          image) exit 0 ;;
          run) printf '%s ' "$@" ;;
        esac
        """
        runner = str(ROOT / "scripts/run-in-docker.sh")
        with tempfile.TemporaryDirectory() as directory:
            result = run(f"'{runner}' doctor", Path(directory), {"docker": stub})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.endswith("tamarium:local doctor "), result.stdout)
        return result.stdout

    def test_results_belong_to_the_calling_user(self) -> None:
        arguments = self.docker_arguments("[name=seccomp,profile=builtin]")
        self.assertIn(f"--user {os.getuid()}:{os.getgid()} -e HOME=/tmp", arguments)

    def test_rootless_engines_already_map_root_to_the_calling_user(self) -> None:
        self.assertNotIn("--user", self.docker_arguments("[name=seccomp name=rootless]"))
        # podman's docker command rejects this template.
        self.assertNotIn("--user", self.docker_arguments("", info_status=125))

    def test_a_relative_workspace_is_a_directory_and_not_a_volume(self) -> None:
        stub = """[[ "$1" == run ]] && printf '%s ' "$@"; exit 0"""
        runner = str(ROOT / "scripts/run-in-docker.sh")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "models").mkdir()
            result = run(f"'{runner}'", root, {"docker": stub}, TAMARIUM_WORKSPACE="models")
            self.assertIn(f"-v {root}/models:/workspace ", result.stdout)
            result = run(f"'{runner}'", root, {"docker": stub}, TAMARIUM_WORKSPACE="missing")
            self.assertEqual((result.returncode, result.stdout), (1, ""))
            self.assertIn("not a directory: missing", result.stderr)


class InstalledLayoutTests(unittest.TestCase):
    """A wheel has no suite.json next to the package, only bundled templates."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.package = Path(temporary.name).resolve() / "site-packages/tamarium"
        self.outside = Path(temporary.name).resolve() / "work"
        self.outside.mkdir()
        (self.package / "_data").mkdir(parents=True)
        for name in ("suite.json", "toolchain.json", "assurance.json"):
            (self.package / "_data" / name).write_bytes((ROOT / name).read_bytes())
        for name in ("CODE_ROOT", "PACKAGE_ROOT", "ROOT"):
            patcher = patch.object(proofctl, name, self.package)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("RUNTIME_INPUTS", "RUNTIME_PATHS"):
            patcher = patch.object(proofctl, name, {})
            patcher.start()
            self.addCleanup(patcher.stop)
        previous = Path.cwd()
        os.chdir(self.outside)
        self.addCleanup(os.chdir, previous)

    def call(self, *arguments: str) -> tuple[int, str]:
        output = io.StringIO()
        with (
            redirect_stdout(output),
            redirect_stderr(output),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
        ):
            return proofctl.main(list(arguments)), output.getvalue()

    def test_commands_outside_a_project_say_what_to_do(self) -> None:
        for command in ("list", "validate", "doctor", "prove", "audit", "bootstrap"):
            with (
                self.subTest(command=command),
                patch.object(
                    bootstrap, "_install_linux_x86_64", side_effect=AssertionError("installed")
                ),
            ):
                code, output = self.call(command)
                self.assertEqual(code, 2)
                self.assertIn("tamarium init", output)
                self.assertIn("--project", output)
                self.assertNotIn("site-packages", output)

    def test_bootstrap_installs_into_the_project(self) -> None:
        project = self.outside / "project"
        project.mkdir()
        (project / "suite.json").write_text(json.dumps({"schema": 1, "models": []}))
        with patch.object(bootstrap, "_install_linux_x86_64") as install:
            self.assertEqual(self.call("bootstrap", "--project", str(project))[0], 0)
            self.assertEqual(install.call_args.args[0], project)
            os.chdir(project)
            self.assertEqual(self.call("bootstrap")[0], 0)
            self.assertEqual(install.call_args.args[0], project)

    def test_bootstrap_rejects_a_missing_project_and_reports_system_errors(self) -> None:
        code, output = self.call("bootstrap", "--project", str(self.outside / "absent"))
        self.assertEqual(code, 2)
        self.assertIn("absent", output)
        self.assertFalse((self.outside / "absent").exists())
        with patch.object(bootstrap, "_install_linux_x86_64", side_effect=OSError("offline")):
            code, output = self.call("bootstrap", "--project", str(self.outside))
        self.assertEqual((code, output.strip()), (2, "tamarium: offline"))

    def test_bootstrap_check_works_anywhere(self) -> None:
        with patch.dict("os.environ", {"PATH": str(self.outside)}):
            code, output = self.call("bootstrap", "--check")
        self.assertEqual(code, 1)
        self.assertIn("Missing: tamarin-prover", output)


if __name__ == "__main__":
    unittest.main()
