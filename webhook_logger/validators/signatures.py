"""
webhook_logger/validators/signatures.py
-----------------------------------------
Webhook signature validation for GitHub, Stripe, and generic HMAC.

Each provider signs webhook payloads differently:
  - GitHub:  HMAC-SHA256 of the raw body, hex-encoded, prefixed with "sha256="
  - Stripe:  timestamp + HMAC-SHA256, prefixed with "v1=", in "Stripe-Signature" header
  - Generic: HMAC-SHA256 of raw body in a configurable header

All comparisons use hmac.compare_digest to prevent timing attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time

from webhook_logger.models import ValidationStatus

logger = logging.getLogger("webhook_logger.validators")


def validate_github(
    payload:   bytes,
    headers:   dict[str, str],
    secret:    str,
) -> ValidationStatus:
    """
    Validate a GitHub webhook signature.

    GitHub signs the raw request body with HMAC-SHA256 using the configured
    secret and sends the result in the X-Hub-Signature-256 header as:
        sha256=<hex_digest>

    Args:
        payload: Raw request body bytes.
        headers: Request headers (case-insensitive lookup done internally).
        secret:  The webhook secret configured in GitHub settings.

    Returns:
        ValidationStatus.VALID / INVALID / SKIPPED
    """
    if not secret:
        return ValidationStatus.SKIPPED

    # Normalise header keys to lowercase for consistent lookup
    headers_lower = {k.lower(): v for k, v in headers.items()}
    signature     = headers_lower.get("x-hub-signature-256", "")

    if not signature:
        logger.warning("GitHub webhook missing X-Hub-Signature-256 header")
        return ValidationStatus.INVALID

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()

    if hmac.compare_digest(expected, signature):
        return ValidationStatus.VALID

    logger.warning("GitHub webhook signature mismatch")
    return ValidationStatus.INVALID


def validate_stripe(
    payload:   bytes,
    headers:   dict[str, str],
    secret:    str,
    tolerance: int = 300,  # seconds — reject events older than this
) -> ValidationStatus:
    """
    Validate a Stripe webhook signature.

    Stripe sends a Stripe-Signature header containing:
        t=<timestamp>,v1=<hmac_hex>[,v1=<hmac_hex>...]

    The HMAC is computed over: f"{timestamp}.{payload}"

    Args:
        payload:   Raw request body bytes.
        headers:   Request headers.
        secret:    Stripe webhook signing secret (starts with "whsec_").
        tolerance: Reject events older than this many seconds (replay protection).

    Returns:
        ValidationStatus.VALID / INVALID / SKIPPED
    """
    if not secret:
        return ValidationStatus.SKIPPED

    headers_lower = {k.lower(): v for k, v in headers.items()}
    sig_header    = headers_lower.get("stripe-signature", "")

    if not sig_header:
        logger.warning("Stripe webhook missing Stripe-Signature header")
        return ValidationStatus.INVALID

    # Parse the header: t=...,v1=...
    parts     = dict(item.split("=", 1) for item in sig_header.split(",") if "=" in item)
    timestamp = parts.get("t", "")
    v1_sig    = parts.get("v1", "")

    if not timestamp or not v1_sig:
        logger.warning("Stripe webhook malformed Stripe-Signature header")
        return ValidationStatus.INVALID

    # Replay protection — reject stale events
    try:
        event_time = int(timestamp)
        if abs(time.time() - event_time) > tolerance:
            logger.warning(
                "Stripe webhook timestamp too old",
                extra={"age_seconds": abs(time.time() - event_time)},
            )
            return ValidationStatus.INVALID
    except ValueError:
        return ValidationStatus.INVALID

    # Compute expected signature
    signed_payload = f"{timestamp}.".encode() + payload
    expected = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    if hmac.compare_digest(expected, v1_sig):
        return ValidationStatus.VALID

    logger.warning("Stripe webhook signature mismatch")
    return ValidationStatus.INVALID


def validate_generic(
    payload:    bytes,
    headers:    dict[str, str],
    secret:     str,
    header_name: str = "X-Webhook-Signature",
) -> ValidationStatus:
    """
    Validate a generic HMAC-SHA256 webhook signature.

    Expects the signature as a plain hex digest in the configured header.

    Args:
        payload:     Raw request body bytes.
        headers:     Request headers.
        secret:      Shared secret for HMAC.
        header_name: Header containing the signature.

    Returns:
        ValidationStatus.VALID / INVALID / SKIPPED
    """
    if not secret:
        return ValidationStatus.SKIPPED

    headers_lower = {k.lower(): v for k, v in headers.items()}
    signature     = headers_lower.get(header_name.lower(), "")

    if not signature:
        return ValidationStatus.INVALID

    expected = hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()

    if hmac.compare_digest(expected, signature):
        return ValidationStatus.VALID

    logger.warning(
        "Generic webhook signature mismatch",
        extra={"header": header_name},
    )
    return ValidationStatus.INVALID
