#!/usr/bin/env python3
"""Stream events from local UniFi Protect WS /subscribe/events (or replay a fixture)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from unifiui.cli import run_protect_ws  # noqa: E402
from unifiui.client import UniFiError  # noqa: E402

if __name__ == "__main__":
    try:
        raise SystemExit(run_protect_ws())
    except UniFiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
