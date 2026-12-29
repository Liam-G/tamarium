"""Backward-compatible module shim for `tamarium.assurance`."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import tamarium.assurance as _impl  # noqa: E402

sys.modules[__name__] = _impl
