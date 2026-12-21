# Shell Snippets & SSH Diagnostics

- `scripts/snippets/curl.sh` — POSIX `sh` curl helpers (validated with `shellcheck -s sh`).
- `scripts/snippets/ssh_diagnostics.sh` — read-only SSH vitals and redacted `mca-dump` helper.
- `scripts/snippets/powershell.ps1` — Windows PowerShell 5.1 & 7+ compatible helper snippets (UTF-8 without BOM, LF endings).

Always verify TLS certificates on `api.ui.com` and scrub hostnames, MACs, serial numbers, and tokens before sharing outputs. See [knowledge/legacy-and-ssh.md](../knowledge/legacy-and-ssh.md).
