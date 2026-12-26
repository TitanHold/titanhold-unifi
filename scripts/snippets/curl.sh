#!/usr/bin/env sh
# UniFi API Snippets — POSIX sh / curl
# Usage: source this file, export UNIFI_API_KEY=... (and any other UNIFI_* vars),
# then call individual functions.
# Safe to source: does NOT modify caller shell options, traps, or variables.
# Secrets are passed via curl stdin config (-K -), never in process argv/ps.

_unifi_reject_ctl() {
  _cr="$(printf '\r')"
  case "$1" in
    *'
'*|*"${_cr}"*)
      printf '%s\n' "ERROR: $2 contains control characters." >&2
      return 1
      ;;
  esac
  _cleaned="$(printf '%sX' "$1" | LC_ALL=C tr -d '\001-\037\177')"
  if [ "${_cleaned}" != "${1}X" ]; then
    printf '%s\n' "ERROR: $2 contains control characters." >&2
    return 1
  fi
}

_unifi_escape_curl_cfg() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

_unifi_curl_header_cfg() {
  _h_name="$1"
  _h_val="$2"
  _unifi_reject_ctl "${_h_val}" "${_h_name}" || return 1
  _h_esc="$(_unifi_escape_curl_cfg "${_h_val}")"
  printf 'header = "Accept: application/json"\nheader = "%s: %s"\n' "${_h_name}" "${_h_esc}"
}

_unifi_validate_https_url() {
  _u="$1"
  _u_label="${2:-URL}"
  _unifi_reject_ctl "${_u}" "${_u_label}" || return 1
  case "${_u}" in
    https://*) ;;
    *)
      printf '%s\n' "ERROR: ${_u_label} must use https:// scheme." >&2
      return 1
      ;;
  esac
  _u_bs="$(printf '\134')"
  case "${_u}" in
    *"${_u_bs}"*|*'?'*|*'#'*|*' '*)
      printf '%s\n' "ERROR: ${_u_label} must not contain query strings, fragments, backslashes, or whitespace." >&2
      return 1
      ;;
  esac
  _u_rest="${_u#https://}"
  _u_auth="${_u_rest%%/*}"
  case "${_u_auth}" in
    ""|*@*|:*)
      printf '%s\n' "ERROR: ${_u_label} must contain a valid hostname without credentials." >&2
      return 1
      ;;
    "[]"|"[]":*)
      printf '%s\n' "ERROR: ${_u_label} contains an empty IPv6 hostname." >&2
      return 1
      ;;
  esac
}

_unifi_curl() {
  curl -g --proto '=https' --proto-redir '=https' --max-redirs 0 --connect-timeout 10 --max-time 25 -fsS "$@"
}

_unifi_validate_id() {
  _unifi_reject_ctl "$1" "$2" || return 1
  case "$1" in
    ""|"."|".."|*[!A-Za-z0-9._:@-]*)
      printf '%s\n' "ERROR: Invalid $2." >&2
      return 1
      ;;
  esac
}

_unifi_validate_subpath() {
  _unifi_reject_ctl "$1" "subpath" || return 1
  _sp="${1#/}"
  _bs="$(printf '\134')"
  case "${_sp}" in
    ""|*"${_bs}"*|*'?'*|*'#'*|*'['*|*']'*|*'{'*|*'}'*|*//*|*"/./"*|*"/../"*|"./"*|"../"*|*"/."|*"/.."|"."|"..")
      printf '%s\n' "ERROR: Invalid subpath." >&2
      return 1
      ;;
  esac
  # Reject percent-encoding recursion (%25), dots, slashes, backslashes, query/fragment, DEL, and control bytes
  _sp_lc="$(printf '%s' "${_sp}" | tr '[:upper:]' '[:lower:]')"
  case "${_sp_lc}" in
    *%25*|*%2e*|*%2f*|*%5c*|*%3f*|*%23*|*%7f*|*%0[0-9a-f]*|*%1[0-9a-f]*)
      printf '%s\n' "ERROR: Subpath contains forbidden percent-encoded sequence." >&2
      return 1
      ;;
  esac
}

# 1. Verify Site Manager API key identity
unifi_whoami() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - "https://api.ui.com/v1/whoami"
  )
}

# 2. List hosts (paginated)
unifi_hosts() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    page_size="${1:-50}"
    _unifi_validate_id "${page_size}" "page_size"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - "https://api.ui.com/v1/hosts?pageSize=${page_size}"
  )
}

# 3. List sites
unifi_sites() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    page_size="${1:-50}"
    _unifi_validate_id "${page_size}" "page_size"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - "https://api.ui.com/v1/sites?pageSize=${page_size}"
  )
}

# 4. ISP metrics (type: 5m or 1h, duration e.g. 24h / 7d / 30d)
unifi_isp_metrics() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    metric_type="${1:-1h}"
    duration="${2:-7d}"
    case "${metric_type}" in
      5m|1h) ;;
      *) printf '%s\n' "ERROR: metric_type must be 5m or 1h." >&2; exit 1 ;;
    esac
    _unifi_validate_id "${duration}" "duration"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - "https://api.ui.com/v1/isp-metrics/${metric_type}?duration=${duration}"
  )
}

# 5. Cloud Connector proxy (requires UniFi OS >= 5.0.3; 100 req/min/console; 25s timeout)
unifi_proxy_get() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    console_id="${1:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
    app="${2:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
    subpath="${3:?Usage: unifi_proxy_get <consoleId> <app> <path>}"
    _unifi_validate_id "${console_id}" "console_id"
    case "${app}" in
      network|protect|access|talk|connect|innerspace) ;;
      *) printf '%s\n' "ERROR: Unsupported app '${app}'." >&2; exit 1 ;;
    esac
    _unifi_validate_subpath "${subpath}"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - \
        "https://api.ui.com/v1/connector/consoles/${console_id}/proxy/${app}/integration/v1/${subpath#/}"
  )
}

# 6. Local Network Integration API (pass UNIFI_LOCAL_CA_BUNDLE or UNIFI_CA_BUNDLE for self-signed console certs)
unifi_local_network_sites() {
  (
    set -eu
    : "${UNIFI_CONSOLE_URL:?Set UNIFI_CONSOLE_URL (e.g. https://192.168.1.1)}"
    : "${UNIFI_LOCAL_API_KEY:?Set UNIFI_LOCAL_API_KEY}"
    _unifi_validate_https_url "${UNIFI_CONSOLE_URL}" "UNIFI_CONSOLE_URL"
    _ca_bundle="${UNIFI_LOCAL_CA_BUNDLE:-${UNIFI_CA_BUNDLE:-}}"
    set -- -K - "${UNIFI_CONSOLE_URL%/}/proxy/network/integration/v1/sites"
    if [ -n "${_ca_bundle}" ]; then
      _unifi_reject_ctl "${_ca_bundle}" "UNIFI_LOCAL_CA_BUNDLE/UNIFI_CA_BUNDLE"
      set -- --cacert "${_ca_bundle}" "$@"
    fi
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_LOCAL_API_KEY}" | _unifi_curl "$@"
  )
}

# 7. UniFi Access local developer API (port 12445, Bearer token)
unifi_access_doors() {
  (
    set -eu
    : "${UNIFI_ACCESS_URL:?Set UNIFI_ACCESS_URL (e.g. https://192.168.1.1:12445)}"
    : "${UNIFI_ACCESS_TOKEN:?Set UNIFI_ACCESS_TOKEN}"
    _unifi_validate_https_url "${UNIFI_ACCESS_URL}" "UNIFI_ACCESS_URL"
    _ca_bundle="${UNIFI_LOCAL_CA_BUNDLE:-${UNIFI_CA_BUNDLE:-}}"
    set -- -K - "${UNIFI_ACCESS_URL%/}/api/v1/developer/doors"
    if [ -n "${_ca_bundle}" ]; then
      _unifi_reject_ctl "${_ca_bundle}" "UNIFI_LOCAL_CA_BUNDLE/UNIFI_CA_BUNDLE"
      set -- --cacert "${_ca_bundle}" "$@"
    fi
    _unifi_curl_header_cfg "Authorization" "Bearer ${UNIFI_ACCESS_TOKEN}" | _unifi_curl "$@"
  )
}

# 8. Site Magic / SD-WAN configs (Site Manager API)
unifi_sdwan_configs() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    _unifi_curl_header_cfg "X-API-Key" "${UNIFI_API_KEY}" | \
      _unifi_curl -K - "https://api.ui.com/v1/sd-wan-configs"
  )
}

# 9. InnerSpace floor plans via Cloud Connector (UniFi OS >= 5.0.3)
unifi_innerspace_floor_plans() {
  (
    set -eu
    : "${UNIFI_API_KEY:?Set UNIFI_API_KEY first}"
    console_id="${1:?Usage: unifi_innerspace_floor_plans <consoleId>}"
    unifi_proxy_get "${console_id}" "innerspace" "floor_plans"
  )
}

# 10. Legacy unofficial Network controller GET (cookie + X-CSRF-Token)
# Use ONLY when official integration/v1 lacks the needed field.
# Runs inside a subshell so temp files, trap, variables, and set -eu never leak.
unifi_legacy_get() {
  (
    set -eu
    umask 077
    : "${UNIFI_CONSOLE_URL:?Set UNIFI_CONSOLE_URL (e.g. https://192.168.1.1)}"
    : "${UNIFI_LEGACY_USER:?Set UNIFI_LEGACY_USER}"
    : "${UNIFI_LEGACY_PASS:?Set UNIFI_LEGACY_PASS}"
    _unifi_validate_https_url "${UNIFI_CONSOLE_URL}" "UNIFI_CONSOLE_URL"
    subpath="${1:?Usage: unifi_legacy_get <api-path-after-/api/s/site/>}"
    site="${UNIFI_LEGACY_SITE:-default}"
    _unifi_validate_id "${site}" "site"
    _unifi_validate_subpath "${subpath}"
    cookie_jar="$(mktemp)"
    hdr_file="$(mktemp)"
    trap 'rm -f -- "${cookie_jar}" "${hdr_file}"' EXIT INT TERM

    _ca_bundle="${UNIFI_LOCAL_CA_BUNDLE:-${UNIFI_CA_BUNDLE:-}}"
    set --
    if [ -n "${_ca_bundle}" ]; then
      _unifi_reject_ctl "${_ca_bundle}" "UNIFI_LOCAL_CA_BUNDLE/UNIFI_CA_BUNDLE"
      set -- --cacert "${_ca_bundle}"
    fi

    python3 -c 'import json,os; print(json.dumps({"username": os.environ["UNIFI_LEGACY_USER"], "password": os.environ["UNIFI_LEGACY_PASS"]}))' | \
      _unifi_curl "$@" -c "${cookie_jar}" -D "${hdr_file}" \
        -X POST "${UNIFI_CONSOLE_URL%/}/api/auth/login" \
        -H "Content-Type: application/json" --data-binary @- >/dev/null

    csrf="$(awk 'tolower($1)=="x-csrf-token:" {val=$2} END {gsub("\r", "", val); if (val != "") print val}' "${hdr_file}")"
    if [ -n "${csrf}" ]; then
      _unifi_curl_header_cfg "X-CSRF-Token" "${csrf}" | \
        _unifi_curl "$@" -b "${cookie_jar}" -K - \
          "${UNIFI_CONSOLE_URL%/}/proxy/network/api/s/${site}/${subpath#/}"
    else
      _unifi_curl "$@" -b "${cookie_jar}" -H "Accept: application/json" \
        "${UNIFI_CONSOLE_URL%/}/proxy/network/api/s/${site}/${subpath#/}"
    fi
  )
}
