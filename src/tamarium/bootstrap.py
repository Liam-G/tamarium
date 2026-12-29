"""Cross-platform proof-tool bootstrap and environment diagnostics.

Supports checksum-pinned Linux x86_64 installation into `.tools/`, macOS
Homebrew / PATH detection with actionable installation commands, and container
runner guidance on unsupported platforms.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tamarium import proofctl

HOMEBREW_PATHS: tuple[str, ...] = ("/opt/homebrew/bin", "/usr/local/bin")


def _search_path(include_homebrew: bool = False) -> str:
    entries: list[str] = []
    if include_homebrew:
        entries.extend(HOMEBREW_PATHS)
    current = os.environ.get("PATH", "")
    if current:
        entries.append(current)
    return os.pathsep.join(entries)


def _version_matches(expected: str, output: str) -> bool:
    return re.search(r"(?<![\d.])" + re.escape(expected) + r"(?![\d.])", output) is not None


def _check_system_tools(
    pins: dict[str, Any],
    *,
    include_homebrew: bool = False,
    which_fn: Callable[..., str | None] = shutil.which,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[bool, list[str]]:
    search_path = _search_path(include_homebrew=include_homebrew)
    messages: list[str] = []
    all_ready = True
    for name, executable in (("tamarin", "tamarin-prover"), ("maude", "maude")):
        expected_version = str(pins[name]["version"])
        binary = which_fn(executable, path=search_path)
        if not binary:
            all_ready = False
            messages.append(f"Missing: {executable} (expected {expected_version})")
            continue
        try:
            proc = run_fn(
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            output = (proc.stdout + proc.stderr).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            all_ready = False
            messages.append(f"Failed to execute {binary}: {exc}")
            continue
        if proc.returncode == 0 and _version_matches(expected_version, output):
            messages.append(f"Ready: {executable} {expected_version} ({binary})")
        else:
            all_ready = False
            first_line = output.splitlines()[0] if output else f"exit {proc.returncode}"
            messages.append(
                f"Version mismatch: {executable} at {binary} reported '{first_line}' "
                f"(expected {expected_version})"
            )
    return all_ready, messages


def _install_linux_x86_64(root: Path, pins: dict[str, Any]) -> None:
    for name, pin in pins.items():
        destination = root / ".tools" / ("bin" if name == "tamarin" else "maude")
        cache = (
            root / ".tools" / "downloads" / ("tamarin.tar.gz" if name == "tamarin" else "maude.zip")
        )
        cache.parent.mkdir(parents=True, exist_ok=True)
        if cache.exists():
            data = cache.read_bytes()
        else:
            print(f"Downloading {name} {pin['version']}", flush=True)
            request = urllib.request.Request(
                pin["url"], headers={"User-Agent": "Tamarium-bootstrap"}
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(100_000_001)
            if len(data) > 100_000_000:
                raise SystemExit(f"Oversized {name} archive")
        if hashlib.sha256(data).hexdigest() != pin["sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {name}; archive was not extracted")
        cache.write_bytes(data)
        destination.mkdir(parents=True, exist_ok=True)
        if name == "tamarin":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                member = archive.getmember("tamarin-prover")
                if not member.isfile():
                    raise SystemExit("Tamarin executable is not a regular file")
                executable = archive.extractfile(member)
                assert executable is not None
                (destination / "tamarin-prover").write_bytes(executable.read())
            (destination / "tamarin-prover").chmod(0o755)
        else:
            with zipfile.ZipFile(io.BytesIO(data)) as zarchive:
                for zip_member in zarchive.infolist():
                    relative = Path(zip_member.filename)
                    if relative.is_absolute() or ".." in relative.parts or len(relative.parts) != 1:
                        raise SystemExit(f"Unexpected Maude archive path: {relative}")
                    if zip_member.is_dir():
                        continue
                    (destination / relative).write_bytes(zarchive.read(zip_member))
            (destination / "maude").chmod(0o755)
        print(f"Ready: {name} {pin['version']} (SHA-256 verified)")
    if not os.access(root / ".tools/bin/tamarin-prover", os.X_OK):
        raise SystemExit("Tamarin executable is unavailable")


def install(
    root: Path | None = None,
    *,
    system: str | None = None,
    machine: str | None = None,
    check_only: bool = False,
    which_fn: Callable[..., str | None] = shutil.which,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    """Install pinned proof tools on Linux x86_64 or diagnose local tools on macOS/other OS."""
    target_root = (root or proofctl.default_project_root()).resolve()
    toolchain_path = target_root / "toolchain.json"
    if not toolchain_path.is_file():
        toolchain_path = proofctl.template_root() / "toolchain.json"
    pins: dict[str, Any] = json.loads(toolchain_path.read_text())

    os_name = system or platform.system()
    arch = machine or platform.machine()

    if os_name == "Linux" and arch in ("x86_64", "AMD64"):
        if check_only:
            ready, messages = _check_system_tools(
                pins, include_homebrew=False, which_fn=which_fn, run_fn=run_fn
            )
            for msg in messages:
                print(msg)
            return 0 if ready else 1
        _install_linux_x86_64(target_root, pins)
        return 0

    if os_name == "Darwin":
        ready, messages = _check_system_tools(
            pins, include_homebrew=True, which_fn=which_fn, run_fn=run_fn
        )
        print(f"Detected macOS ({arch}). Checking Homebrew and PATH for proof tools:")
        for msg in messages:
            print(f"  {msg}")
        if ready:
            return 0
        has_brew = which_fn("brew", path=_search_path(include_homebrew=True)) is not None
        print("\nNext steps for macOS:", file=sys.stderr)
        if has_brew:
            print(
                "  1. Install via Homebrew:\n"
                "       brew install tamarin-prover/tap/tamarin-prover maude\n"
                "       brew install graphviz  # optional, for SVG causal graphs",
                file=sys.stderr,
            )
        else:
            print(
                "  1. Install Homebrew (https://brew.sh) and then run:\n"
                "       brew install tamarin-prover/tap/tamarin-prover maude",
                file=sys.stderr,
            )
        print(
            "  2. Or run the reproducible SHA-256-pinned Linux toolchain in Docker:\n"
            "       ./scripts/run-in-docker.sh prove",
            file=sys.stderr,
        )
        return 1

    ready, messages = _check_system_tools(
        pins, include_homebrew=False, which_fn=which_fn, run_fn=run_fn
    )
    if ready:
        for msg in messages:
            print(msg)
        return 0
    print(
        f"Pinned binary bootstrap supports Linux x86_64 (detected {os_name} {arch}).",
        file=sys.stderr,
    )
    for msg in messages:
        print(f"  {msg}", file=sys.stderr)
    print(
        "\nInstall Tamarin and Maude via Tamarin's official instructions, or run the\n"
        "reproducible container runner:\n"
        "  ./scripts/run-in-docker.sh prove",
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--project",
        type=Path,
        default=None,
        help="Project directory containing toolchain.json (default: cwd or package root)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only check installed tools without downloading binaries",
    )
    args = parser.parse_args(argv)
    return install(root=args.project, check_only=args.check)
