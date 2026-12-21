"""Offline reproduction probe #2: stock Windows cp1252 stdio crash when PYTHONUTF8 is not set."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
print(
    "Current env PYTHONUTF8:",
    os.environ.get("PYTHONUTF8"),
    "PYTHONIOENCODING:",
    os.environ.get("PYTHONIOENCODING"),
    "stdout:",
    sys.stdout.encoding,
)

clean_env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
payload = (
    json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "unifi_search", "arguments": {"query": "Parity Matrix", "scope": "knowledge"}},
        }
    ).encode("utf-8")
    + b"\n"
)

p = subprocess.run(
    [sys.executable, str(REPO / "scripts" / "unifi_mcp_server.py"), "--env-file", "missing.env"],
    cwd=REPO,
    input=payload,
    capture_output=True,
    env=clean_env,
    check=False,
)
print("clean_env MCP rc:", p.returncode)
if p.returncode != 0:
    print("clean_env MCP stderr:\n", p.stderr.decode("utf-8", "replace")[-400:])

p_search = subprocess.run(
    [sys.executable, str(REPO / "scripts" / "unifi_search.py"), "--query", "Parity Matrix", "--scope", "knowledge"],
    cwd=REPO,
    capture_output=True,
    env=clean_env,
    check=False,
)
print("clean_env unifi_search.py rc:", p_search.returncode)
if p_search.returncode != 0:
    print("clean_env unifi_search.py stderr:\n", p_search.stderr.decode("utf-8", "replace")[-400:])
