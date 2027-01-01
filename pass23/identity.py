"""23Pass Identity Verification Sessions & HMAC-SHA256 Webhook Verification helpers (zero dependencies)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .client import SDK_VERSION, _SAFE_URL_OPENER, _validate_outbound_origin

DEFAULT_IDENTITY_API_ORIGIN = "https://app.23pass.com.au"


class Pass23IdentityError(RuntimeError):
    """Raised when a 23Pass Identity API call returns a non-2xx error."""

    def __init__(self, message: str, status: Optional[int] = None, code: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def _api_request(
    method: str,
    path: str,
    secret_key: str,
    body: Optional[Dict[str, Any]] = None,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    clean_key = (secret_key or "").strip()
    if not clean_key:
        raise ValueError("23Pass Identity requires a non-empty secret_key")
    base = _validate_outbound_origin(api_origin or DEFAULT_IDENTITY_API_ORIGIN)
    url = f"{base}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {clean_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"pass23-python/{SDK_VERSION}",
        },
    )
    try:
        with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")
        err_payload: Dict[str, Any] = {}
        try:
            err_payload = json.loads(raw_err)
        except Exception:
            pass
        raise Pass23IdentityError(
            err_payload.get("error") or f"23Pass Identity API error (HTTP {exc.code})",
            status=exc.code,
            code=err_payload.get("code"),
        ) from exc


def create_identity_session(
    *,
    secret_key: str,
    type: str = "document_selfie",
    required_strength: Optional[str] = None,
    require_hardware_key: Optional[bool] = None,
    require_medicare: Optional[bool] = None,
    max_id_age_days: Optional[int] = None,
    dvs_consent: Optional[Dict[str, Any]] = None,
    disclosed_claims_ttl_minutes: Optional[int] = None,
    allow_biometric: Optional[bool] = None,
    biometric_only: Optional[bool] = None,
    allowed_countries: Optional[List[str]] = None,
    allowed_physical_countries: Optional[List[str]] = None,
    allowed_ip_ranges: Optional[List[str]] = None,
    ip_allowlist: Optional[List[str]] = None,
    email_filter: Optional[Dict[str, Any]] = None,
    min_age: Optional[int] = None,
    required_scopes: Optional[List[str]] = None,
    expected_full_name: Optional[str] = None,
    expected_birth_ym: Optional[str] = None,
    expected_dob: Optional[str] = None,
    expected_mobile: Optional[str] = None,
    expected_bsb: Optional[str] = None,
    expected_account_number: Optional[str] = None,
    expected_email: Optional[str] = None,
    expected_medicare_number: Optional[str] = None,
    expected_medicare_irn: Optional[str] = None,
    expected_medicare_allow_reissued: Optional[bool] = None,
    expected_pairwise_sub: Optional[str] = None,
    on_behalf_of: Optional[str] = None,
    max_verification_tier: Optional[str] = None,
    return_url: Optional[str] = None,
    webhook_url: Optional[str] = None,
    client_reference_id: Optional[str] = None,
    metadata: Optional[Dict[str, str]] = None,
    options: Optional[Dict[str, Any]] = None,
    expires_in_minutes: Optional[int] = None,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Create a hosted/modal 23Pass Identity verification session (zero metering on paid plans)."""
    payload: Dict[str, Any] = {"type": type}
    if required_strength:
        payload["required_strength"] = required_strength
    if require_hardware_key is not None:
        payload["require_hardware_key"] = require_hardware_key
    if require_medicare is not None:
        payload["require_medicare"] = require_medicare
    if max_id_age_days is not None:
        payload["max_id_age_days"] = max_id_age_days
    if dvs_consent:
        payload["dvs_consent"] = dvs_consent
    if disclosed_claims_ttl_minutes is not None:
        payload["disclosed_claims_ttl_minutes"] = disclosed_claims_ttl_minutes
    if allow_biometric is not None:
        payload["allow_biometric"] = allow_biometric
    if biometric_only is not None:
        payload["biometric_only"] = biometric_only
    if allowed_countries is not None:
        payload["allowed_countries"] = allowed_countries
    if allowed_physical_countries is not None:
        payload["allowed_physical_countries"] = allowed_physical_countries
    if allowed_ip_ranges is not None:
        payload["allowed_ip_ranges"] = allowed_ip_ranges
    if ip_allowlist is not None:
        payload["ip_allowlist"] = ip_allowlist
    if email_filter:
        payload["email_filter"] = email_filter
    if min_age is not None:
        payload["min_age"] = min_age
    if required_scopes is not None:
        payload["required_scopes"] = required_scopes
    if expected_full_name:
        payload["expected_full_name"] = expected_full_name
    if expected_birth_ym:
        payload["expected_birth_ym"] = expected_birth_ym
    if expected_dob:
        payload["expected_dob"] = expected_dob
    if expected_mobile:
        payload["expected_mobile"] = expected_mobile
    if expected_bsb:
        payload["expected_bsb"] = expected_bsb
    if expected_account_number:
        payload["expected_account_number"] = expected_account_number
    if expected_email:
        payload["expected_email"] = expected_email
    if expected_medicare_number:
        payload["expected_medicare_number"] = expected_medicare_number
    if expected_medicare_irn:
        payload["expected_medicare_irn"] = expected_medicare_irn
    if expected_medicare_allow_reissued is not None:
        payload["expected_medicare_allow_reissued"] = expected_medicare_allow_reissued
    if expected_pairwise_sub:
        payload["expected_pairwise_sub"] = expected_pairwise_sub
    if on_behalf_of:
        payload["on_behalf_of"] = on_behalf_of
    if max_verification_tier:
        payload["max_verification_tier"] = max_verification_tier
    if return_url:
        payload["return_url"] = return_url
    if webhook_url:
        payload["webhook_url"] = webhook_url
    if client_reference_id:
        payload["client_reference_id"] = client_reference_id
    if metadata:
        payload["metadata"] = metadata
    if options:
        payload["options"] = options
    if expires_in_minutes is not None:
        payload["expires_in_minutes"] = expires_in_minutes

    return _api_request(
        "POST",
        "/api/v1/identity/sessions",
        secret_key=secret_key,
        body=payload,
        api_origin=api_origin,
        timeout=timeout,
    )


def get_identity_session(
    *,
    secret_key: str,
    session_id: str,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Retrieve a 23Pass Identity session and its structured Verification Report."""
    encoded = urllib.parse.quote(session_id.strip(), safe="")
    return _api_request(
        "GET",
        f"/api/v1/identity/sessions/{encoded}",
        secret_key=secret_key,
        api_origin=api_origin,
        timeout=timeout,
    )


def list_identity_sessions(
    *,
    secret_key: str,
    status: Optional[str] = None,
    client_reference_id: Optional[str] = None,
    limit: Optional[int] = None,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """List recent 23Pass Identity sessions for your organisation."""
    params: Dict[str, str] = {}
    if status:
        params["status"] = status
    if client_reference_id:
        params["client_reference_id"] = client_reference_id
    if limit is not None:
        params["limit"] = str(limit)
    suffix = f"?{urllib.parse.urlencode(params)}" if params else ""
    return _api_request(
        "GET",
        f"/api/v1/identity/sessions{suffix}",
        secret_key=secret_key,
        api_origin=api_origin,
        timeout=timeout,
    )


def cancel_identity_session(
    *,
    secret_key: str,
    session_id: str,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Cancel an active `requires_input` 23Pass Identity session."""
    encoded = urllib.parse.quote(session_id.strip(), safe="")
    return _api_request(
        "POST",
        f"/api/v1/identity/sessions/{encoded}/cancel",
        secret_key=secret_key,
        body={},
        api_origin=api_origin,
        timeout=timeout,
    )


def redact_identity_session(
    *,
    secret_key: str,
    session_id: str,
    api_origin: str = DEFAULT_IDENTITY_API_ORIGIN,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Immediately redact ephemeral disclosed claims and masked hints on an Identity session."""
    encoded = urllib.parse.quote(session_id.strip(), safe="")
    return _api_request(
        "POST",
        f"/api/v1/identity/sessions/{encoded}/redact",
        secret_key=secret_key,
        body={},
        api_origin=api_origin,
        timeout=timeout,
    )


_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_WEBHOOK_V1_SIGNATURES = 8


def verify_webhook_signature(
    raw_body: str | bytes,
    signature_header: Optional[str],
    webhook_secret: str,
    *,
    tolerance_seconds: int = 300,
    now_unix_seconds: Optional[int] = None,
) -> Tuple[bool, Optional[str]]:
    """Verify the HMAC-SHA256 `X-23Pass-Signature` header (`t=<unix>,v1=<hex>`)."""
    if not signature_header or not signature_header.strip():
        return False, "missing_signature_header"
    clean_secret = webhook_secret.strip() if isinstance(webhook_secret, str) else ""
    if not clean_secret:
        return False, "missing_webhook_secret"

    timestamp: Optional[int] = None
    signatures: List[str] = []
    for part in signature_header.split(","):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "t":
            # LOW-08 (Internal Pentest #11): Require strict 1-12 ASCII digits and reject duplicate `t=`.
            if timestamp is not None or not (val.isascii() and val.isdigit() and 1 <= len(val) <= 12):
                return False, "malformed_signature_header"
            parsed_ts = int(val)
            if parsed_ts <= 0:
                return False, "malformed_signature_header"
            timestamp = parsed_ts
        elif key == "v1" and _HEX64_RE.match(val):
            if len(signatures) < _MAX_WEBHOOK_V1_SIGNATURES:
                signatures.append(val.lower())

    if not timestamp or not signatures:
        return False, "malformed_signature_header"

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, (int, float))
        or not math.isfinite(tolerance_seconds)
        or tolerance_seconds < 0
    ):
        return False, "timestamp_out_of_tolerance"

    now = int(now_unix_seconds if now_unix_seconds is not None else time.time())
    if abs(now - timestamp) > tolerance_seconds:
        return False, "timestamp_out_of_tolerance"

    body_bytes = (
        raw_body
        if isinstance(raw_body, bytes)
        else bytes(raw_body)
        if isinstance(raw_body, bytearray)
        else raw_body.encode("utf-8")
    )
    expected = hmac.new(
        clean_secret.encode("utf-8"),
        f"{timestamp}.".encode("ascii") + body_bytes,
        hashlib.sha256,
    ).hexdigest()

    if any(hmac.compare_digest(sig, expected) for sig in signatures):
        return True, None
    return False, "signature_mismatch"
