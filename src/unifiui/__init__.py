"""Zero-dependency UniFi Site Manager & Integration API toolkit."""

from .client import (
    InvalidTargetError,
    ReadOnlyViolationError,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    is_allowed_insecure_local_host,
    is_ubiquiti_cloud_host,
    redact_payload,
    redact_secret,
    validate_api_path,
    validate_https_url,
    validate_identifier,
    validate_proxy_subpath,
)
from .audit import audit_inventory, format_audit_table, render_audit_html
from .config import UniFiConfig, load_config, load_dotenv
from .openapi import diff_openapi_specs, fetch_openapi_spec, load_openapi_spec, search_openapi_spec
from .webhook import WebhookVerificationResult, verify_access_webhook_signature

__version__ = "0.1.0"

__all__ = [
    "InvalidTargetError",
    "ReadOnlyViolationError",
    "UniFiAPIError",
    "UniFiClient",
    "UniFiConfig",
    "UniFiError",
    "WebhookVerificationResult",
    "__version__",
    "audit_inventory",
    "diff_openapi_specs",
    "fetch_openapi_spec",
    "format_audit_table",
    "is_allowed_insecure_local_host",
    "is_ubiquiti_cloud_host",
    "load_config",
    "load_dotenv",
    "load_openapi_spec",
    "redact_payload",
    "redact_secret",
    "render_audit_html",
    "search_openapi_spec",
    "validate_api_path",
    "validate_https_url",
    "validate_identifier",
    "validate_proxy_subpath",
    "verify_access_webhook_signature",
]
