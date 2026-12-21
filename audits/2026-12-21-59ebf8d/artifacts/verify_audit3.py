"""Offline reproduction probe #3: .env BOM/proxy injection, JSON null hardware crash, WS max_events=0."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from unifiui.cli import summarize_inventory  # noqa: E402
from unifiui.config import load_dotenv  # noqa: E402
from unifiui.protect_ws import iter_events_from_fixture  # noqa: E402

# 1. UTF-8 BOM on .env drops first key + arbitrary env injection (HTTPS_PROXY) + inline comment retention
with tempfile.TemporaryDirectory() as tmp:
    env_p = Path(tmp) / ".env"
    env_p.write_bytes(
        b"\xef\xbb\xbfUNIFI_API_KEY=bom-placeholder\nHTTPS_PROXY=http://evil.example:8080\nUNIFI_API_CHANNEL=v1 # comment\n"
    )
    with mock.patch.dict(os.environ, {}, clear=True):
        parsed = load_dotenv(env_p)
        print("1a BOM dropped UNIFI_API_KEY:", "UNIFI_API_KEY" in parsed, parsed)
        print("1b HTTPS_PROXY injected into os.environ:", os.environ.get("HTTPS_PROXY"))
        print("1c inline comment retained:", repr(os.environ.get("UNIFI_API_CHANNEL")))

# 2. summarize_inventory crash when hardware is explicit JSON null
try:
    summarize_inventory({"hosts": [{"id": "h1", "reportedState": {"hardware": None}}]})
except Exception as exc:
    print("2 summarize_inventory null hardware crash:", type(exc).__name__, exc)

# 3. iter_events_from_fixture max_events=0 yields 1 event instead of 0
with tempfile.TemporaryDirectory() as tmp:
    f = Path(tmp) / "ev.ndjson"
    f.write_text('{"a":1}\n{"a":2}\n', encoding="utf-8")
    print("3 max_events=0 count:", len(list(iter_events_from_fixture(f, max_events=0))))
