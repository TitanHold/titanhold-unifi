#!/usr/bin/env python3
"""Run a read-only UniFi fleet posture audit (table, JSON, or static HTML)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from unifiui.cli import run_audit  # noqa: E402
from unifiui.client import UniFiError  # noqa: E402

if __name__ == "__main__":
    try:
        raise SystemExit(run_audit())
    except UniFiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
