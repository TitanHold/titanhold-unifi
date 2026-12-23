#!/usr/bin/env sh
# UniFi OS & Device Read-Only SSH Diagnostics
# Intended for human inspection on an authorized management VLAN.
# Contains NO mutating or destructive commands (no set-inform, no set-default).
# Usage: source this file, or copy individual commands into an SSH session.
# Safe to source: does NOT modify caller shell options, traps, or variables.

_unifi_validate_ssh_target() {
  case "$1" in
    ""|-*)
      printf '%s\n' "ERROR: SSH target must be non-empty and must not start with '-'." >&2
      return 1
      ;;
  esac
}

# Reusable stdin redactor for mca-dump output (POSIX-portable; no GNU sed /gi flag).
# Prefers Python JSON-aware recursive redaction covering compound UniFi keys
# (x_password, x_psk, x_iapp_key, x_mgmt_key, x_ssh_keys, wpa_psk, radius_secret,
# snmp_community, etc.), with escaped-quote regex fallback for non-JSON input.
unifi_redact_mca_dump() {
  (
    set -eu
    _py=""
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1 </dev/null; then
      _py="python3"
    elif command -v python >/dev/null 2>&1 && python -c 'import sys' >/dev/null 2>&1 </dev/null; then
      _py="python"
    fi
    if [ -n "${_py}" ]; then
      "${_py}" -c '
# UNIFI_REDACT_PY_START
import json
import re
import sys

SECRET_KEY_RE = re.compile(
    r"(pass|secret|psk|token|key|auth|community|shadow|priv)",
    re.IGNORECASE,
)
RAW_FALLBACK_RE = re.compile(
    "(\"[^\"]*(?:pass|secret|psk|token|key|auth|community|shadow|priv)[^\"]*\"\\s*:\\s*)\"(?:\\\\.|[^\"\\\\])*\"",
    re.IGNORECASE,
)

def scrub(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k):
                if isinstance(v, list):
                    out[k] = ["[REDACTED]" for _ in v]
                elif isinstance(v, dict):
                    out[k] = {sk: "[REDACTED]" for sk in v}
                else:
                    out[k] = "[REDACTED]"
            else:
                out[k] = scrub(v)
        return out
    if isinstance(obj, list):
        return [scrub(item) for item in obj]
    return obj

raw = sys.stdin.read()
try:
    parsed = json.loads(raw)
except (ValueError, json.JSONDecodeError):
    sys.stdout.write(RAW_FALLBACK_RE.sub("\\1\"[REDACTED]\"", raw))
else:
    sys.stdout.write(json.dumps(scrub(parsed), indent=2) + "\n")
# UNIFI_REDACT_PY_END
'
    else
      awk '
        {
          line = $0
          low = tolower(line)
          if (low ~ /"(pass|secret|psk|token|key|auth|community|shadow|priv)/ && line ~ /:/) {
            gsub(/:[[:space:]]*"(\\.|[^"\\])*"/, ": \"[REDACTED]\"", line)
          }
          print line
        }
      '
    fi
  )
}

# 1. UniFi OS console read-only vitals (UDM / UCG / Cloud Key / UNVR)
unifi_ssh_console_vitals() {
  (
    set -eu
    target="${1:?Usage: unifi_ssh_console_vitals user@console-ip}"
    _unifi_validate_ssh_target "${target}"
    ssh -- "${target}" '
      echo "=== ubnt-device-info summary ==="
      command -v ubnt-device-info >/dev/null 2>&1 && ubnt-device-info summary || echo "(ubnt-device-info unavailable)"
      echo "=== ubnt-systool cputemp / cpuload / portstatus ==="
      if command -v ubnt-systool >/dev/null 2>&1; then
        ubnt-systool cputemp || true
        ubnt-systool cpuload || true
        ubnt-systool portstatus || true
      else
        echo "(ubnt-systool unavailable)"
      fi
    '
  )
}

# 2. Managed AP / Switch read-only adoption info
unifi_ssh_device_info() {
  (
    set -eu
    target="${1:?Usage: unifi_ssh_device_info user@device-ip}"
    _unifi_validate_ssh_target "${target}"
    ssh -- "${target}" 'command -v info >/dev/null 2>&1 && info || mca-cli-op info'
  )
}

# 3. Redacted mca-dump helper (masks secret/key/PSK/community fields before printing)
# Review output manually before pasting into tickets, docs, or chat!
unifi_ssh_mca_dump_redacted() {
  (
    set -eu
    target="${1:?Usage: unifi_ssh_mca_dump_redacted user@device-ip}"
    _unifi_validate_ssh_target "${target}"
    _rc=0
    _dump="$(ssh -- "${target}" 'mca-dump')" || _rc=$?
    if [ "${_rc}" -ne 0 ]; then
      exit "${_rc}"
    fi
    if [ -n "${_dump}" ]; then
      printf '%s\n' "${_dump}" | unifi_redact_mca_dump
    fi
  )
}
