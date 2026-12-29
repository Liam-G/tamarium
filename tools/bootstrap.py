#!/usr/bin/env python3
"""Cross-platform proof-tool bootstrap script (delegates to `tamarium.bootstrap`)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SRC = str(ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from tamarium.bootstrap import install, main  # noqa: E402

__all__ = ["ROOT", "install", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
