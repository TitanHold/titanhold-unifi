#!/usr/bin/env sh
# UniFi API Snippets — POSIX sh / curl
# Usage: export UNIFI_API_KEY=... before running individual commands.
# Do NOT pass -v (verbose) when X-API-Key is set so secrets are not echoed.

set -eu

# 1. Verify Site Manager API key identity
unifi_whoami() {
  : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
  curl -fsSL "https://api.ui.com/v1/whoami" \
    -H "Accept: application/json" \
    -H "X-API-Key: ${UNIFI_API_KEY}"
}

# 2. List hosts (paginated)
unifi_hosts() {
  : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
  page_size="${1:-50}"
  curl -fsSL "https://api.ui.com/v1/hosts?pageSize=${page_size}" \
    -H "Accept: application/json" \
    -H "X-API-Key: ${UNIFI_API_KEY}"
}

# 3. List sites
unifi_sites() {
  : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
  page_size="${1:-50}"
  curl -fsSL "https://api.ui.com/v1/sites?pageSize=${page_size}" \
    -H "Accept: application/json" \
    -H "X-API-Key: ${UNIFI_API_KEY}"
}

# 4. ISP metrics (type: 5m or 1h, duration e.g. 24h / 7d / 30d)
unifi_isp_metrics() {
  : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
  metric_type="${1:-1h}"
  duration="${2:-7d}"
  curl -fsSL "https://api.ui.com/v1/isp-metrics/${metric_type}?duration=${duration}" \
    -H "Accept: application/json" \
    -H "X-API-Key: ${UNIFI_API_KEY}"
}

# 5. Cloud Connector proxy (requires UniFi OS >= 5.0.3; 100 req/min/console; 25s timeout)
unifi_proxy_get() {
  : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
  console_id="${1:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
  app="${2:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
  subpath="${3:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
  curl -fsSL --max-time 25 \
    "https://api.ui.com/v1/connector/consoles/${console_id}/proxy/${app}/integration/v1/${subpath}" \
    -H "Accept: application/json" \
    -H "X-API-Key: ${UNIFI_API_KEY}"
}

# 6. Local Network Integration API (pass UNIFI_CA_BUNDLE for self-signed console certs)
unifi_local_network_sites() {
  : "${UNIFI_CONSOLE_URL:?Set UNIFI_CONSOLE_URL (e.g. https://192.168.1.1)}"
  : "${UNIFI_LOCAL_API_KEY:?Set UNIFI_LOCAL_API_KEY}"
  if [ -n "${UNIFI_CA_BUNDLE:-}" ]; then
    curl -fsSL --cacert "${UNIFI_CA_BUNDLE}" \
      "${UNIFI_CONSOLE_URL%/}/proxy/network/integration/v1/sites" \
      -H "Accept: application/json" \
      -H "X-API-Key: ${UNIFI_LOCAL_API_KEY}"
  else
    curl -fsSL \
      "${UNIFI_CONSOLE_URL%/}/proxy/network/integration/v1/sites" \
      -H "Accept: application/json" \
      -H "X-API-Key: ${UNIFI_LOCAL_API_KEY}"
  fi
}

# 7. UniFi Access local developer API (port 12445, Bearer token)
unifi_access_doors() {
  : "${UNIFI_ACCESS_URL:?Set UNIFI_ACCESS_URL (e.g. https://192.168.1.1:12445)}"
  : "${UNIFI_ACCESS_TOKEN:?Set UNIFI_ACCESS_TOKEN}"
  curl -fsSL \
    "${UNIFI_ACCESS_URL%/}/api/v1/developer/doors" \
    -H "Accept: application/json" \
    -H "Authorization: Bearer ${UNIFI_ACCESS_TOKEN}"
}
