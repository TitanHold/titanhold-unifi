"""Zero-dependency UniFi Site Manager & Integration API toolkit."""

from .client import (
    InvalidTargetError,
    ReadOnlyViolationError,
    UniFiAPIError,
    UniFiClient,
    UniFiError,
    redact_secret,
    validate_https_url,
    validate_identifier,
    validate_proxy_subpath,
)
from .config import UniFiConfig, load_config, load_dotenv
from .openapi import diff_openapi_specs, fetch_openapi_spec, load_openapi_spec, search_openapi_spec

__version__ = "0.1.0"

__all__ = [
    "InvalidTargetError",
    "ReadOnlyViolationError",
    "UniFiAPIError",
    "UniFiClient",
    "UniFiConfig",
    "UniFiError",
    "__version__",
    "diff_openapi_specs",
    "fetch_openapi_spec",
    "load_config",
    "load_dotenv",
    "load_openapi_spec",
    "redact_secret",
    "search_openapi_spec",
    "validate_https_url",
    "validate_identifier",
    "validate_proxy_subpath",
]
