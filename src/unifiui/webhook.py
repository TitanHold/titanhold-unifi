"""Constant-time HMAC-SHA256 webhook signature verifier (stdlib-only).

Supports common header encodings seen across UniFi Access webhook setups:
1. Timestamped:  t=<unix_seconds>,v1=<hex_digest>  (signs "<t>.<raw_body>")
2. Prefixed hex: sha256=<hex_digest>               (signs "<raw_body>")
3. Bare hex:     <hex_digest>                      (signs "<raw_body>")

Always confirm the exact header name and signing format against your installed
UniFi Access application version's developer documentation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import time


@dataclass(frozen=True)
class WebhookVerificationResult:
    valid: bool
    mode: str
    reason: str
    timestamp: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "mode": self.mode,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


def _hmac_hex(secret: str, message: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_access_webhook_signature(
    raw_body: bytes,
    signature_header: str,
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now: float | None = None,
) -> WebhookVerificationResult:
    """Verify an HMAC-SHA256 webhook signature over exact raw request bytes."""
    if not secret:
        return WebhookVerificationResult(False, "none", "Webhook secret must not be empty.")
    header = (signature_header or "").strip()
    if not header:
        return WebhookVerificationResult(False, "none", "Signature header is empty.")

    # Format 1: timestamped "t=<unix>,v1=<hex>"
    if "t=" in header and "v1=" in header:
        parsed: dict[str, str] = {}
        for part in header.split(","):
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            parsed[k.strip()] = v.strip()
        ts_raw = parsed.get("t", "")
        sig_hex = parsed.get("v1", "").lower()
        if not ts_raw.isdigit() or not sig_hex:
            return WebhookVerificationResult(False, "timestamped_v1", "Malformed t=/v1= signature header.")
        ts_val = int(ts_raw)
        if tolerance_seconds > 0:
            ref = time.time() if now is None else now
            if abs(ref - ts_val) > tolerance_seconds:
                return WebhookVerificationResult(
                    False,
                    "timestamped_v1",
                    f"Timestamp outside replay tolerance window ({tolerance_seconds}s).",
                    timestamp=ts_val,
                )
        expected = _hmac_hex(secret, ts_raw.encode("ascii") + b"." + raw_body)
        if hmac.compare_digest(sig_hex, expected):
            return WebhookVerificationResult(True, "timestamped_v1", "Signature matched.", timestamp=ts_val)
        return WebhookVerificationResult(False, "timestamped_v1", "Signature mismatch.", timestamp=ts_val)

    # Format 2: "sha256=<hex>"
    if header.lower().startswith("sha256="):
        sig_hex = header.split("=", 1)[1].strip().lower()
        expected = _hmac_hex(secret, raw_body)
        if hmac.compare_digest(sig_hex, expected):
            return WebhookVerificationResult(True, "sha256_prefix", "Signature matched.")
        return WebhookVerificationResult(False, "sha256_prefix", "Signature mismatch.")

    # Format 3: bare hex digest
    sig_hex = header.lower()
    if len(sig_hex) == 64 and all(ch in "0123456789abcdef" for ch in sig_hex):
        expected = _hmac_hex(secret, raw_body)
        if hmac.compare_digest(sig_hex, expected):
            return WebhookVerificationResult(True, "raw_hex", "Signature matched.")
        return WebhookVerificationResult(False, "raw_hex", "Signature mismatch.")

    return WebhookVerificationResult(False, "unknown", "Unrecognized signature header format.")
