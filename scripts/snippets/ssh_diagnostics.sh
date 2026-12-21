#!/usr/bin/env sh
# UniFi OS & Device Read-Only SSH Diagnostics
# Intended for human inspection on an authorized management VLAN.
# Contains NO mutating or destructive commands (no set-inform, no set-default).
# Usage: source this file, or copy individual commands into an SSH session.

set -eu

# 1. UniFi OS console read-only vitals (UDM / UCG / Cloud Key / UNVR)
unifi_ssh_console_vitals() {
  target="${1:?Usage: unifi_ssh_console_vitals user@console-ip}"
  ssh "${target}" '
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
}

# 2. Managed AP / Switch read-only adoption info
unifi_ssh_device_info() {
  target="${1:?Usage: unifi_ssh_device_info user@device-ip}"
  ssh "${target}" 'command -v info >/dev/null 2>&1 && info || mca-cli-op info'
}

# 3. Redacted mca-dump helper (masks common secret/key/PSK fields before printing)
# Review output manually before pasting into tickets, docs, or chat!
unifi_ssh_mca_dump_redacted() {
  target="${1:?Usage: unifi_ssh_mca_dump_redacted user@device-ip}"
  ssh "${target}" 'mca-dump' | sed -E \
    's/("(passphrase|x_passphrase|password|secret|authkey|psk|token|key)"[[:space:]]*:[[:space:]]*)"[^"]*"/\1"[REDACTED]"/gi'
}
