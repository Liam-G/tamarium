"""Command-line entry point for the `tamarium` and `proofctl` scripts."""

from __future__ import annotations

import sys

from tamarium import __version__, proofctl


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--version"], ["-V"]):
        print(f"tamarium {__version__}")
        return 0
    return proofctl.main(args)


if __name__ == "__main__":
    raise SystemExit(main())
