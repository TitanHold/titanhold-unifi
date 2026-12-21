#!/usr/bin/env python3
"""List UniFi Site Magic / SD-WAN configs and optional status."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from unifiui.cli import run_sdwan  # noqa: E402
from unifiui.client import UniFiError  # noqa: E402

if __name__ == "__main__":
    try:
        raise SystemExit(run_sdwan())
    except UniFiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
