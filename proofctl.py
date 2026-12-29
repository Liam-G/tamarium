#!/usr/bin/env python3
"""Backward-compatible entry point and module shim for `tamarium.proofctl`."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import tamarium.proofctl as _impl  # noqa: E402

if __name__ == "__main__":
    sys.modules["proofctl"] = _impl
    raise SystemExit(_impl.main())

sys.modules[__name__] = _impl
