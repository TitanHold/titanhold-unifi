"""Stdlib-only verifier for containerized self-hosted UniFi stacks.

Exercises real HTTPS readiness (/status or /api/ping), live TLS certificate
inspection/export, strict default TLS rejection of self-signed certs,
unauthenticated API boundary behavior (no redirect leakage), and optional
authenticated /proxy/network/integration/v1/ probes when UNIFI_LOCAL_API_KEY
is supplied.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import socket
import ssl
import time
from typing import Any
import urllib.parse

from .client import (
    InvalidTargetError,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    is_allowed_insecure_local_host,
    is_ubiquiti_cloud_host,
    redact_secret,
    validate_https_url,
)

_ALLOWED_MODES = ("unifi-network", "unifi-os-server")


def _has_ssl_error_cause(exc: BaseException) -> bool:
    """Return True if exc or any chained cause/context/URLError.reason is an SSL error."""
    seen: set[int] = set()
    stack: list[BaseException | None] = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, (ssl.SSLCertVerificationError, ssl.SSLError)):
            return True
        reason = getattr(cur, "reason", None)
        if isinstance(reason, BaseException):
            stack.append(reason)
        if cur.__cause__ is not None:
            stack.append(cur.__cause__)
        if cur.__context__ is not None:
            stack.append(cur.__context__)
    return False


def _validate_container_url(url: str, *, insecure_local: bool = False) -> str:
    safe_url = validate_https_url(url, allow_http=False)
    if insecure_local:
        if is_ubiquiti_cloud_host(safe_url):
            raise InvalidTargetError("Refusing insecure_local for Ubiquiti cloud hosts (*.ui.com / ui.com).")
        if not is_allowed_insecure_local_host(safe_url):
            raise InvalidTargetError(
                f"Refusing insecure_local for non-local host in '{safe_url}'. "
                "Only loopback, private/link-local IPs, single-label, or .local/.lan/.home.arpa/.internal hosts are allowed."
            )
    return safe_url


def inspect_server_certificate(
    url: str,
    *,
    timeout: float = 10.0,
    export_pem: str | Path | None = None,
) -> dict[str, Any]:
    """Retrieve and optionally export a local container's TLS leaf certificate (metadata only)."""
    safe_url = _validate_container_url(url, insecure_local=True)
    parsed = urllib.parse.urlparse(safe_url)
    host = parsed.hostname
    if not host:
        raise InvalidTargetError("Container URL is missing a hostname.")
    port = parsed.port or 443

    ctx = ssl._create_unverified_context()  # noqa: SLF001 - intentional cert inspection for local container
    try:
        with socket.create_connection((host, port), timeout=max(1.0, float(timeout))) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                protocol = tls_sock.version()
    except (OSError, ssl.SSLError) as exc:
        raise UniFiError(f"Failed inspecting TLS certificate at {safe_url}: {exc}") from exc

    if not der:
        raise UniFiError(f"Server at {safe_url} did not present a TLS certificate.")

    fingerprint = hashlib.sha256(der).hexdigest()
    pem_text = ssl.DER_cert_to_PEM_cert(der)
    exported_to: str | None = None
    if export_pem is not None:
        out_path = Path(export_pem)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(pem_text, encoding="utf-8")
        exported_to = str(out_path)

    return {
        "host": host,
        "port": port,
        "tls_version": protocol,
        "sha256_fingerprint": fingerprint,
        "exported_pem": exported_to,
    }


def wait_for_container_ready(
    url: str,
    *,
    mode: str = "unifi-network",
    wait_seconds: float = 120.0,
    poll_interval: float = 2.0,
    ca_bundle: str | None = None,
    insecure_local: bool = False,
) -> dict[str, Any]:
    """Poll a containerized UniFi endpoint until HTTPS readiness probe succeeds."""
    if mode not in _ALLOWED_MODES:
        raise InvalidTargetError(f"Unsupported mode '{mode}'; expected one of {list(_ALLOWED_MODES)}.")
    safe_url = _validate_container_url(url, insecure_local=insecure_local)
    probe_path = "/status" if mode == "unifi-network" else "/api/ping"

    client = UniFiClient(
        api_key="",
        base_url=safe_url,
        max_retries=0,
        timeout_seconds=10.0,
        ca_bundle=ca_bundle,
        insecure=insecure_local,
    )
    deadline = time.monotonic() + max(0.0, float(wait_seconds))
    last_error = "no attempt made"

    while True:
        try:
            payload = client.request("GET", probe_path)
            if mode == "unifi-network":
                meta = payload.get("meta") if isinstance(payload, dict) else None
                if isinstance(meta, dict) and (meta.get("up") is True or meta.get("rc") == "ok"):
                    return {"probe_path": probe_path, "http_status": 200, "payload": payload}
                last_error = f"unexpected /status payload: {payload!r}"
            else:
                return {"probe_path": probe_path, "http_status": 200, "payload": payload}
        except UniFiAPIError as exc:
            # Some UniFi OS Server builds return empty or non-JSON 200 on /api/ping
            if exc.status_code == 200 and mode == "unifi-os-server":
                return {"probe_path": probe_path, "http_status": 200, "payload": {}}
            last_error = str(exc)
        except UniFiError as exc:
            last_error = str(exc)

        if time.monotonic() >= deadline:
            raise UniFiError(
                f"Container at {safe_url} ({mode}) did not become ready within {wait_seconds}s: {last_error}"
            )
        time.sleep(max(0.1, min(float(poll_interval), max(0.1, deadline - time.monotonic()))))


def verify_container_stack(
    url: str,
    *,
    mode: str = "unifi-network",
    wait_seconds: float = 120.0,
    poll_interval: float = 2.0,
    ca_bundle: str | None = None,
    insecure_local: bool = False,
    export_cert: str | Path | None = None,
    local_api_key: str = "",
) -> dict[str, Any]:
    """Run end-to-end verification checks against a running self-hosted UniFi container."""
    if mode not in _ALLOWED_MODES:
        raise InvalidTargetError(f"Unsupported mode '{mode}'; expected one of {list(_ALLOWED_MODES)}.")
    safe_url = _validate_container_url(url, insecure_local=insecure_local)
    cleaned_key = local_api_key.strip()
    secrets = (cleaned_key,) if cleaned_key else ()

    readiness = wait_for_container_ready(
        safe_url,
        mode=mode,
        wait_seconds=wait_seconds,
        poll_interval=poll_interval,
        ca_bundle=ca_bundle,
        insecure_local=insecure_local,
    )
    cert_info = inspect_server_certificate(safe_url, export_pem=export_cert)

    # Confirm strict default TLS verification rejects self-signed container cert.
    probe_path = "/status" if mode == "unifi-network" else "/api/ping"
    strict_client = UniFiClient(
        api_key="",
        base_url=safe_url,
        max_retries=0,
        timeout_seconds=10.0,
        ca_bundle=None,
        insecure=False,
    )
    default_tls_rejected = False
    default_tls_detail = "tls-verification-accepted"
    try:
        strict_client.request("GET", probe_path)
    except UniFiAPIError as exc:
        default_tls_rejected = False
        default_tls_detail = f"tls-accepted-http-{exc.status_code}"
    except UniFiError as exc:
        if _has_ssl_error_cause(exc):
            default_tls_rejected = True
            default_tls_detail = "tls-verification-rejected"
        else:
            default_tls_rejected = False
            default_tls_detail = f"non-tls-error: {redact_secret(str(exc), secrets)}"

    # Probe unauthenticated API boundary (must return structured HTTP 4xx/3xx without redirect leak).
    unauth_path = (
        "/proxy/network/integration/v1/info"
        if mode == "unifi-os-server"
        else "/api/s/default/stat/device"
    )
    unauth_client = UniFiClient(
        api_key="",
        base_url=safe_url,
        max_retries=0,
        timeout_seconds=10.0,
        ca_bundle=ca_bundle,
        insecure=insecure_local,
    )
    unauth_status: int | None = None
    unauth_detail = ""
    unauth_json_leaked = False
    try:
        unauth_client.request("GET", unauth_path)
        unauth_status = 200
        unauth_detail = "unexpected-200"
        unauth_json_leaked = True
    except UniFiAPIError as exc:
        unauth_status = exc.status_code
        if exc.status_code == 200:
            # Fresh unconfigured UniFi containers serve an HTML login/setup wizard page with HTTP 200.
            unauth_detail = "non-json-200-login-or-setup-page"
            unauth_json_leaked = False
        else:
            unauth_detail = redact_secret(exc.message, secrets)
    except UniFiError as exc:
        unauth_status = None
        unauth_detail = redact_secret(str(exc), secrets)

    server_version: str | None = None
    status_payload = readiness.get("payload")
    if isinstance(status_payload, dict):
        meta = status_payload.get("meta")
        if isinstance(meta, dict) and meta.get("server_version") is not None:
            server_version = str(meta["server_version"])

    issues: list[str] = []
    status = "ok"
    if unauth_json_leaked:
        issues.append(f"Unauthenticated probe {unauth_path} unexpectedly returned JSON HTTP 200.")
        status = "fail"
    elif unauth_status is None:
        issues.append(f"Unauthenticated probe {unauth_path} did not return an HTTP status: {unauth_detail}")
        status = "fail"
    if not default_tls_rejected:
        issues.append(f"Default strict TLS check did not reject certificate ({default_tls_detail}).")
        status = "fail"

    report: dict[str, Any] = {
        "status": status,
        "mode": mode,
        "url": safe_url,
        "server_version": server_version,
        "readiness": {
            "probe_path": readiness["probe_path"],
            "http_status": readiness["http_status"],
        },
        "certificate": cert_info,
        "default_tls_rejected_self_signed": default_tls_rejected,
        "default_tls_check_detail": default_tls_detail,
        "unauthenticated_probe": {
            "path": unauth_path,
            "http_status": unauth_status,
            "detail": unauth_detail,
            "api_json_leaked": unauth_json_leaked,
        },
    }

    if cleaned_key:
        auth_client = UniFiClient(
            api_key=cleaned_key,
            base_url=safe_url,
            max_retries=1,
            timeout_seconds=15.0,
            ca_bundle=ca_bundle,
            insecure=insecure_local,
        )
        try:
            info = auth_client.request("GET", "/proxy/network/integration/v1/info")
            sites = auth_client.request("GET", "/proxy/network/integration/v1/sites")
            site_items = sites.get("data", []) if isinstance(sites, dict) else []
            report["authenticated_integration_v1"] = {
                "info_ok": isinstance(info, dict),
                "application_version": info.get("applicationVersion") if isinstance(info, dict) else None,
                "sites_count": len(site_items) if isinstance(site_items, list) else None,
            }
            if not isinstance(info, dict):
                issues.append("Authenticated /info response was not a JSON object.")
                status = "fail"
        except UniFiAPIError as exc:
            report["authenticated_integration_v1"] = {
                "info_ok": False,
                "http_status": exc.status_code,
                "error": redact_secret(str(exc), secrets),
            }
            issues.append(f"Authenticated probe failed with HTTP {exc.status_code}.")
            status = "fail"
        except UniFiError as exc:
            report["authenticated_integration_v1"] = {
                "info_ok": False,
                "http_status": None,
                "error": redact_secret(str(exc), secrets),
            }
            issues.append(f"Authenticated probe failed: {redact_secret(str(exc), secrets)}")
            status = "fail"

    report["status"] = status
    if issues:
        report["issues"] = issues
    return report
