"""Zero-dependency 23Pass Login (OIDC + PKCE S256 + RS256 JWKS verification) helpers for Python."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .client import (
    DEFAULT_AUTH_ORIGIN,
    _SAFE_URL_OPENER,
    _normalize_strength,
    _satisfies_strength,
    _validate_outbound_origin,
)

# RFC 8017 §9.2 ASN.1 DER DigestInfo prefix for SHA-256
_RS256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_STRICT_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_JWKS_TTL_SECONDS = 300.0
_JWKS_FORCED_REFRESH_COOLDOWN_SECONDS = 30.0
_JWKS_CACHE_MAX_ISSUERS = 32

_jwks_lock = threading.Lock()
# issuer -> (keys_list, fetched_at, last_forced_refresh_at)
_jwks_cache: "OrderedDict[str, Tuple[List[Dict[str, Any]], float, float]]" = OrderedDict()


def clear_login_jwks_cache() -> None:
    """Clear the cached 23Pass Login OIDC JWKS keys (useful in tests)."""
    with _jwks_lock:
        _jwks_cache.clear()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_bytes(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment or not _STRICT_B64URL_RE.match(segment):
        raise ValueError("Invalid base64url segment")
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_decode_json(segment: str) -> Dict[str, Any]:
    raw = _b64url_decode_bytes(segment)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JWT segment must decode to a JSON object")
    return parsed


def _normalize_issuer(auth_origin: Optional[str]) -> str:
    return _validate_outbound_origin(auth_origin or DEFAULT_AUTH_ORIGIN)


def _verify_rs256_jwk(signing_input: bytes, signature: bytes, jwk: Dict[str, Any]) -> bool:
    """Pure-Python RFC 8017 RSASSA-PKCS1-v1_5 SHA-256 verification against an RSA JWK."""
    if jwk.get("kty") != "RSA":
        return False
    use = jwk.get("use")
    if use is not None and use != "sig":
        return False
    alg = jwk.get("alg")
    if alg is not None and alg != "RS256":
        return False
    n_b64 = jwk.get("n")
    e_b64 = jwk.get("e")
    if not isinstance(n_b64, str) or not isinstance(e_b64, str):
        return False
    try:
        n_bytes = _b64url_decode_bytes(n_b64)
        e_bytes = _b64url_decode_bytes(e_b64)
    except Exception:
        return False

    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    if n.bit_length() < 2048 or e < 3 or (e % 2) == 0 or e >= n:
        return False

    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False

    digest_info = _RS256_DIGEST_INFO_PREFIX + hashlib.sha256(signing_input).digest()
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False

    m = pow(s, e, n)
    em = m.to_bytes(k, "big")
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected_em)


def _fetch_login_jwks(
    issuer: str,
    *,
    force_refresh: bool = False,
    timeout_seconds: float = 5.0,
    http_get: Optional[Callable[[str, Dict[str, str], float], Tuple[int, bytes]]] = None,
) -> List[Dict[str, Any]]:
    now = time.time()
    with _jwks_lock:
        entry = _jwks_cache.get(issuer)
        if entry is not None:
            keys, fetched_at, last_forced_at = entry
            if not force_refresh and (now - fetched_at) < _JWKS_TTL_SECONDS:
                _jwks_cache.move_to_end(issuer)
                return list(keys)
            if force_refresh and (now - last_forced_at) < _JWKS_FORCED_REFRESH_COOLDOWN_SECONDS:
                _jwks_cache.move_to_end(issuer)
                return list(keys)

    jwks_url = f"{issuer}/.well-known/oidc-jwks.json"
    headers = {"Accept": "application/json"}
    if http_get is not None:
        status, resp_bytes = http_get(jwks_url, headers, timeout_seconds)
    else:
        req = urllib.request.Request(jwks_url, headers=headers, method="GET")
        try:
            with _SAFE_URL_OPENER.open(req, timeout=timeout_seconds) as resp:
                status = resp.status
                resp_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_bytes = exc.read()

    if status < 200 or status >= 300:
        raise ValueError(f"23Pass Login JWKS fetch failed (HTTP {status})")
    try:
        parsed = json.loads(resp_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError("23Pass Login JWKS response is not valid JSON") from exc

    raw_keys = parsed.get("keys") if isinstance(parsed, dict) else None
    if not isinstance(raw_keys, list):
        raise ValueError("23Pass Login JWKS response is missing keys array")
    keys_list = [k for k in raw_keys if isinstance(k, dict)]

    now_after = time.time()
    with _jwks_lock:
        prev = _jwks_cache.get(issuer)
        prev_forced = prev[2] if prev is not None else 0.0
        _jwks_cache[issuer] = (
            keys_list,
            now_after,
            now_after if force_refresh else prev_forced,
        )
        _jwks_cache.move_to_end(issuer)
        while len(_jwks_cache) > _JWKS_CACHE_MAX_ISSUERS:
            _jwks_cache.popitem(last=False)
    return list(keys_list)


@dataclass(frozen=True)
class Pass23PkcePair:
    code_verifier: str
    code_challenge: str
    code_challenge_method: str = "S256"


@dataclass(frozen=True)
class Pass23LoginRequest:
    authorize_url: str
    issuer: str
    code_verifier: str
    code_challenge: str
    code_challenge_method: str
    state: str
    nonce: str


@dataclass(frozen=True)
class Pass23LoginClaims:
    sub: str
    iss: str
    aud: str
    exp: int
    iat: int
    kyc_verified: bool
    kyc_strength: str
    kyc_lane: str
    country: str
    auth_time: Optional[int] = None
    nonce: Optional[str] = None
    acr: Optional[str] = None
    amr: List[str] = field(default_factory=list)
    verified_factors: List[str] = field(default_factory=list)
    records_match_status: Optional[str] = None
    hardware_key_verified: bool = False
    email: Optional[str] = None
    email_verified: Optional[bool] = None
    name: Optional[str] = None
    sso_authenticated: bool = False
    social_provider: Optional[str] = None
    org_id: Optional[str] = None
    external_org_id: Optional[str] = None
    org_name: Optional[str] = None
    org_slug: Optional[str] = None
    org_verification_tier: Optional[str] = None
    idp_provider: Optional[str] = None
    idp_protocol: Optional[str] = None
    groups: List[str] = field(default_factory=list)
    roles: List[str] = field(default_factory=list)
    org_roles: List[str] = field(default_factory=list)
    org_role: Optional[str] = None
    idp_groups: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class Pass23LoginTokenResult:
    access_token: str
    token_type: str
    expires_in: int
    id_token: str
    scope: str
    claims: Pass23LoginClaims


_ALLOWED_SOCIAL_PROVIDERS = frozenset({"google", "microsoft", "github"})


def _normalize_social_provider(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    return cleaned if cleaned in _ALLOWED_SOCIAL_PROVIDERS else None


def _resolve_social_provider_claim(payload: Dict[str, Any]) -> Optional[str]:
    direct = _normalize_social_provider(payload.get("social_provider"))
    if direct:
        return direct
    lane = payload.get("kyc_lane")
    if isinstance(lane, str):
        cleaned_lane = lane.strip().lower()
        if cleaned_lane.startswith("social_"):
            from_lane = _normalize_social_provider(cleaned_lane[len("social_") :])
            if from_lane:
                return from_lane
    acr = payload.get("acr")
    if isinstance(acr, str):
        cleaned_acr = acr.strip().lower()
        if cleaned_acr.startswith("urn:23pass:social:"):
            from_acr = _normalize_social_provider(cleaned_acr[len("urn:23pass:social:") :])
            if from_acr:
                return from_acr
    return None


def is_kyc_verified_claims(claims: Pass23LoginClaims) -> bool:
    """Return True strictly for KYC-verified human sessions (rejecting social-only and IdP-only SSO)."""
    return claims.kyc_verified is True and claims.kyc_strength in ("lite", "standard", "strong")


def satisfies_login_step_up(
    claims: Pass23LoginClaims,
    *,
    min_strength: str = "lite",
    require_hardware_key: bool = False,
) -> bool:
    """Return True when verified claims satisfy KYC verification, min_strength, and optional FIDO2 key."""
    if not is_kyc_verified_claims(claims):
        return False
    req_strength = _normalize_strength(min_strength, "lite")
    if not _satisfies_strength(claims.kyc_strength, req_strength):
        return False
    if require_hardware_key and not claims.hardware_key_verified:
        return False
    return True


def generate_pkce_pair() -> Pass23PkcePair:
    """Generate an RFC 7636 PKCE S256 code_verifier and code_challenge pair."""
    verifier = _b64url_encode(secrets.token_bytes(32))
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return Pass23PkcePair(
        code_verifier=verifier,
        code_challenge=challenge,
        code_challenge_method="S256",
    )


def build_login_url(
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    nonce: Optional[str] = None,
    scope: str = "openid profile pass23:assurance",
    min_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    prompt: Optional[str] = None,
    social_provider: Optional[str] = None,
    organization: Optional[str] = None,
    login_hint: Optional[str] = None,
    auth_origin: Optional[str] = None,
) -> str:
    """Build a 23Pass Login ('Continue with 23Pass') OIDC authorization URL with PKCE S256."""
    cid = client_id.strip()
    redir = redirect_uri.strip()
    challenge = code_challenge.strip()
    st = state.strip()
    if not cid:
        raise ValueError("23Pass Login requires a non-empty client_id")
    if not redir:
        raise ValueError("23Pass Login requires a non-empty redirect_uri")
    if not challenge:
        raise ValueError("23Pass Login requires a non-empty PKCE S256 code_challenge")
    if not st:
        raise ValueError("23Pass Login requires a non-empty CSRF state")

    issuer = _normalize_issuer(auth_origin)
    scope_tokens = [tok for tok in (scope or "openid").split() if tok]
    if "openid" not in scope_tokens:
        scope_tokens.insert(0, "openid")

    params: List[Tuple[str, str]] = [
        ("response_type", "code"),
        ("client_id", cid),
        ("redirect_uri", redir),
        ("scope", " ".join(scope_tokens)),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", st),
    ]
    if nonce and nonce.strip():
        params.append(("nonce", nonce.strip()))
    if min_strength:
        normalized = _normalize_strength(min_strength, "lite")
        acr_val = f"urn:23pass:strength:{normalized}:hwk" if require_hardware_key else f"urn:23pass:strength:{normalized}"
        params.append(("acr_values", acr_val))
    elif require_hardware_key:
        params.append(("acr_values", "urn:23pass:aal:3"))
    if prompt and prompt.strip():
        params.append(("prompt", prompt.strip()))
    if social_provider is not None:
        normalized_social = _normalize_social_provider(social_provider)
        if not normalized_social:
            raise ValueError(
                f"23Pass Login social_provider must be one of 'google', 'microsoft', or 'github' (got {social_provider!r})"
            )
        params.append(("social_provider", normalized_social))
    if organization and organization.strip():
        params.append(("organization", organization.strip()))
    if login_hint and login_hint.strip():
        params.append(("login_hint", login_hint.strip()))

    return f"{issuer}/oidc/authorize?{urllib.parse.urlencode(params)}"


def create_login_request(
    *,
    client_id: str,
    redirect_uri: str,
    scope: str = "openid profile pass23:assurance",
    min_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    prompt: Optional[str] = None,
    social_provider: Optional[str] = None,
    organization: Optional[str] = None,
    login_hint: Optional[str] = None,
    state: Optional[str] = None,
    nonce: Optional[str] = None,
    auth_origin: Optional[str] = None,
) -> Pass23LoginRequest:
    """Generate PKCE S256, CSRF state, OIDC nonce, and a full 23Pass Login authorize URL."""
    issuer = _normalize_issuer(auth_origin)
    pkce = generate_pkce_pair()
    resolved_state = (state or "").strip() or _b64url_encode(secrets.token_bytes(24))
    resolved_nonce = (nonce or "").strip() or _b64url_encode(secrets.token_bytes(24))
    authorize_url = build_login_url(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=pkce.code_challenge,
        state=resolved_state,
        nonce=resolved_nonce,
        scope=scope,
        min_strength=min_strength,
        require_hardware_key=require_hardware_key,
        prompt=prompt,
        social_provider=social_provider,
        organization=organization,
        login_hint=login_hint,
        auth_origin=issuer,
    )
    return Pass23LoginRequest(
        authorize_url=authorize_url,
        issuer=issuer,
        code_verifier=pkce.code_verifier,
        code_challenge=pkce.code_challenge,
        code_challenge_method=pkce.code_challenge_method,
        state=resolved_state,
        nonce=resolved_nonce,
    )


def _validate_id_token_header(header: Dict[str, Any]) -> None:
    """Validate JWS protected header for 23Pass Login RS256 ID Tokens (RFC 7515 / RFC 7797)."""
    alg = header.get("alg")
    if alg != "RS256":
        raise ValueError(f"Unexpected 23Pass Login id_token alg: {alg!r} (expected 'RS256')")
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise ValueError(f"Unexpected 23Pass Login id_token typ: {typ!r} (expected 'JWT')")
    # LOW-03 (Internal Pentest #10): Reject unsupported critical header extensions (RFC 7515 §4.1.11)
    # and unencoded payload claims (`b64: false` or non-boolean `b64`, RFC 7797).
    if "crit" in header:
        raise ValueError("Unsupported 23Pass Login id_token critical header parameter (crit)")
    if "b64" in header and header.get("b64") is not True:
        raise ValueError("Unsupported 23Pass Login id_token b64 header parameter (RFC 7797)")


def _validate_id_token_claims(
    id_token: str,
    *,
    expected_issuer: str,
    expected_client_id: str,
    expected_nonce: Optional[str] = None,
    min_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    allow_idp_only_sso: bool = False,
    allow_social_login: bool = False,
    now_ts: Optional[int] = None,
) -> Pass23LoginClaims:
    """Internal claim validation helper — always verify RS256 signature via verify_login_id_token."""
    parts = id_token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("23Pass Login id_token is not a valid 3-part JWT")
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])

    _validate_id_token_header(header)

    iss = str(payload.get("iss") or "").rstrip("/")
    if iss != expected_issuer:
        raise ValueError(f"23Pass Login id_token issuer mismatch: {iss!r} != {expected_issuer!r}")

    aud_raw = payload.get("aud")
    if isinstance(aud_raw, list):
        aud_list = [str(a) for a in aud_raw]
        aud_matches = expected_client_id in aud_list
        aud_str = expected_client_id if aud_matches else (aud_list[0] if aud_list else "")
        multi_aud = len(aud_list) > 1
    else:
        aud_str = str(aud_raw or "")
        aud_matches = aud_str == expected_client_id
        multi_aud = False
    if not aud_matches:
        raise ValueError("23Pass Login id_token audience mismatch")

    azp_raw = payload.get("azp")
    if multi_aud:
        if not isinstance(azp_raw, str) or azp_raw != expected_client_id:
            raise ValueError("23Pass Login id_token azp claim is required and must match client_id for multi-audience tokens")
    elif azp_raw is not None:
        if not isinstance(azp_raw, str) or azp_raw != expected_client_id:
            raise ValueError("23Pass Login id_token azp mismatch")

    now = int(time.time()) if now_ts is None else int(now_ts)
    raw_exp = payload.get("exp")
    raw_iat = payload.get("iat")
    if isinstance(raw_exp, bool) or not isinstance(raw_exp, (int, float)):
        raise ValueError("23Pass Login id_token is missing numeric exp claim")
    if isinstance(raw_iat, bool) or not isinstance(raw_iat, (int, float)):
        raise ValueError("23Pass Login id_token is missing numeric iat claim")
    exp = int(raw_exp)
    iat = int(raw_iat)
    if exp <= now - 30:
        raise ValueError("23Pass Login id_token has expired")
    if iat <= 0 or iat > now + 30:
        raise ValueError("23Pass Login id_token iat is invalid or in the future")

    if "nbf" in payload and payload["nbf"] is not None:
        raw_nbf = payload["nbf"]
        if isinstance(raw_nbf, bool) or not isinstance(raw_nbf, (int, float)):
            raise ValueError("23Pass Login id_token has invalid nbf claim")
        if int(raw_nbf) > now + 30:
            raise ValueError("23Pass Login id_token is not yet valid (nbf)")

    sub = str(payload.get("sub") or "").strip()
    if not sub:
        raise ValueError("23Pass Login id_token is missing sub")

    if expected_nonce is not None:
        actual_nonce = str(payload.get("nonce") or "")
        if not actual_nonce or not hmac.compare_digest(actual_nonce, expected_nonce):
            raise ValueError("23Pass Login id_token nonce mismatch")

    social_provider = _resolve_social_provider_claim(payload)
    sso_authenticated = payload.get("sso_authenticated") is True
    is_idp_only_sso = allow_idp_only_sso and sso_authenticated
    is_social_only_candidate = allow_social_login and social_provider is not None
    kyc_verified = payload.get("kyc_verified") is True
    if not kyc_verified and not is_idp_only_sso:
        if not is_social_only_candidate:
            raise ValueError("23Pass Login id_token is not kyc_verified")
        if payload.get("email_verified") is False:
            raise ValueError("23Pass Login social id_token requires a verified email address")

    kyc_strength = "none" if not kyc_verified else _normalize_strength(payload.get("kyc_strength"), "lite")
    # MED-13 (Internal Pentest #11): Enforce min_strength unconditionally whenever specified so
    # combining allow_idp_only_sso=True with min_strength never accepts unverified IdP-only SSO
    # while rejecting stronger Lite/Standard KYC+SSO tokens.
    if min_strength:
        req_strength = _normalize_strength(min_strength, "lite")
        if not kyc_verified or kyc_strength == "none" or not _satisfies_strength(kyc_strength, req_strength):
            raise ValueError(
                f"23Pass Login assurance strength '{kyc_strength}' does not meet required '{req_strength}'"
            )

    hardware_key_verified = payload.get("hardware_key_verified") is True
    if require_hardware_key and not hardware_key_verified:
        raise ValueError(
            "23Pass Login requires a verified physical FIDO2 security key (hardware_key_verified)"
        )

    raw_records_match = payload.get("records_match_status")
    records_match_status = (
        raw_records_match
        if raw_records_match in ("none", "no_match", "close_match", "match")
        else None
    )
    raw_email = payload.get("email")
    parsed_email = raw_email.strip() if isinstance(raw_email, str) and raw_email.strip() else None
    raw_email_verified = payload.get("email_verified")
    parsed_email_verified = raw_email_verified if isinstance(raw_email_verified, bool) else None
    raw_name = payload.get("name")
    parsed_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    raw_org_id = payload.get("org_id")
    parsed_org_id = raw_org_id.strip() if isinstance(raw_org_id, str) and raw_org_id.strip() else None
    raw_ext_org_id = payload.get("external_org_id")
    parsed_ext_org_id = raw_ext_org_id if isinstance(raw_ext_org_id, str) else None
    raw_org_name = payload.get("org_name")
    parsed_org_name = raw_org_name.strip() if isinstance(raw_org_name, str) and raw_org_name.strip() else None
    raw_org_slug = payload.get("org_slug")
    parsed_org_slug = raw_org_slug.strip() if isinstance(raw_org_slug, str) and raw_org_slug.strip() else None
    raw_org_tier = payload.get("org_verification_tier")
    parsed_org_tier = (
        raw_org_tier
        if raw_org_tier in ("standard", "kyb_verified", "regulated_enterprise")
        else None
    )
    raw_idp_provider = payload.get("idp_provider")
    parsed_idp_provider = (
        raw_idp_provider.strip()
        if isinstance(raw_idp_provider, str) and raw_idp_provider.strip()
        else None
    )
    raw_idp_protocol = payload.get("idp_protocol")
    parsed_idp_protocol = raw_idp_protocol if raw_idp_protocol in ("oidc", "saml") else None
    raw_groups = payload.get("groups")
    raw_idp_groups = payload.get("idp_groups")
    parsed_groups = (
        [str(x) for x in raw_groups if isinstance(x, str)]
        if isinstance(raw_groups, list)
        else (
            [str(x) for x in raw_idp_groups if isinstance(x, str)]
            if isinstance(raw_idp_groups, list)
            else []
        )
    )
    parsed_idp_groups = (
        [str(x) for x in raw_idp_groups if isinstance(x, str)]
        if isinstance(raw_idp_groups, list)
        else list(parsed_groups)
    )
    raw_roles = payload.get("roles")
    raw_org_roles = payload.get("org_roles")
    parsed_roles = (
        [str(x) for x in raw_roles if isinstance(x, str)]
        if isinstance(raw_roles, list)
        else (
            [str(x) for x in raw_org_roles if isinstance(x, str)]
            if isinstance(raw_org_roles, list)
            else []
        )
    )
    parsed_org_roles = (
        [str(x) for x in raw_org_roles if isinstance(x, str)]
        if isinstance(raw_org_roles, list)
        else list(parsed_roles)
    )
    raw_org_role = payload.get("org_role")
    parsed_org_role = (
        raw_org_role.strip()
        if isinstance(raw_org_role, str) and raw_org_role.strip()
        else (parsed_org_roles[0] if parsed_org_roles else None)
    )

    amr_raw = payload.get("amr")
    factors_raw = payload.get("verified_factors")
    auth_time_raw = payload.get("auth_time")

    raw_kyc_lane = payload.get("kyc_lane")
    parsed_kyc_lane = (
        raw_kyc_lane.strip()
        if isinstance(raw_kyc_lane, str) and raw_kyc_lane.strip()
        else ("default_id_sms" if kyc_verified else "none")
    )

    return Pass23LoginClaims(
        sub=sub,
        iss=iss,
        aud=aud_str,
        exp=exp,
        iat=iat,
        auth_time=int(auth_time_raw) if isinstance(auth_time_raw, (int, float)) else None,
        nonce=str(payload["nonce"]) if isinstance(payload.get("nonce"), str) else None,
        acr=str(payload["acr"]) if isinstance(payload.get("acr"), str) else None,
        amr=[str(x) for x in amr_raw if isinstance(x, str)] if isinstance(amr_raw, list) else [],
        kyc_verified=kyc_verified,
        kyc_strength=kyc_strength,
        kyc_lane=parsed_kyc_lane,
        country=str(payload.get("country") or ("AU" if kyc_verified else "")),
        verified_factors=(
            [str(x) for x in factors_raw if isinstance(x, str)]
            if isinstance(factors_raw, list)
            else []
        ),
        records_match_status=records_match_status,
        hardware_key_verified=hardware_key_verified,
        email=parsed_email,
        email_verified=parsed_email_verified,
        name=parsed_name,
        sso_authenticated=sso_authenticated,
        social_provider=social_provider,
        org_id=parsed_org_id,
        external_org_id=parsed_ext_org_id,
        org_name=parsed_org_name,
        org_slug=parsed_org_slug,
        org_verification_tier=parsed_org_tier,
        idp_provider=parsed_idp_provider,
        idp_protocol=parsed_idp_protocol,
        groups=parsed_groups,
        roles=parsed_roles,
        org_roles=parsed_org_roles,
        org_role=parsed_org_role,
        idp_groups=parsed_idp_groups,
    )


def verify_login_id_token(
    id_token: str,
    *,
    client_id: str,
    expected_nonce: Optional[str] = None,
    min_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    allow_idp_only_sso: bool = False,
    allow_social_login: bool = False,
    auth_origin: Optional[str] = None,
    now_ts: Optional[int] = None,
    timeout_seconds: float = 5.0,
    jwks: Optional[Dict[str, Any]] = None,
    http_get: Optional[Callable[[str, Dict[str, str], float], Tuple[int, bytes]]] = None,
) -> Pass23LoginClaims:
    """Cryptographically verify a 23Pass Login RS256 ID Token against /.well-known/oidc-jwks.json."""
    cid = client_id.strip()
    if not cid:
        raise ValueError("23Pass Login requires a non-empty client_id")
    issuer = _normalize_issuer(auth_origin)

    parts = id_token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("23Pass Login id_token is not a valid 3-part JWT")
    header = _b64url_decode_json(parts[0])
    _validate_id_token_header(header)

    kid = header.get("kid")
    kid_str = str(kid) if isinstance(kid, str) and kid.strip() else None
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    sig_bytes = _b64url_decode_bytes(parts[2])

    if jwks is not None:
        raw_keys = jwks.get("keys") if isinstance(jwks, dict) else None
        keys = [k for k in raw_keys if isinstance(k, dict)] if isinstance(raw_keys, list) else []
    else:
        keys = _fetch_login_jwks(issuer, force_refresh=False, timeout_seconds=timeout_seconds, http_get=http_get)

    def _select_candidates(key_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if kid_str is not None:
            return [k for k in key_list if k.get("kid") == kid_str]
        return list(key_list)

    candidates = _select_candidates(keys)
    if not candidates and jwks is None:
        keys = _fetch_login_jwks(issuer, force_refresh=True, timeout_seconds=timeout_seconds, http_get=http_get)
        candidates = _select_candidates(keys)

    if not candidates:
        raise ValueError(f"23Pass Login JWKS contains no matching signing key for kid={kid_str!r}")

    if not any(_verify_rs256_jwk(signing_input, sig_bytes, k) for k in candidates):
        if jwks is None:
            keys = _fetch_login_jwks(issuer, force_refresh=True, timeout_seconds=timeout_seconds, http_get=http_get)
            candidates = _select_candidates(keys)
            if not any(_verify_rs256_jwk(signing_input, sig_bytes, k) for k in candidates):
                raise ValueError("23Pass Login id_token RS256 signature verification failed")
        else:
            raise ValueError("23Pass Login id_token RS256 signature verification failed")

    return _validate_id_token_claims(
        id_token,
        expected_issuer=issuer,
        expected_client_id=cid,
        expected_nonce=expected_nonce,
        min_strength=min_strength,
        require_hardware_key=require_hardware_key,
        allow_idp_only_sso=allow_idp_only_sso,
        allow_social_login=allow_social_login,
        now_ts=now_ts,
    )


def exchange_login_code(
    *,
    client_id: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_secret: Optional[str] = None,
    expected_nonce: Optional[str] = None,
    min_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    allow_idp_only_sso: bool = False,
    allow_social_login: bool = False,
    auth_origin: Optional[str] = None,
    timeout_seconds: float = 8.0,
    now_ts: Optional[int] = None,
    jwks: Optional[Dict[str, Any]] = None,
    http_post: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, bytes]]] = None,
    http_get: Optional[Callable[[str, Dict[str, str], float], Tuple[int, bytes]]] = None,
) -> Pass23LoginTokenResult:
    """Exchange a single-use 23Pass Login authorization code + PKCE verifier at POST /oidc/token.

    Verifies the returned ID Token's RS256 cryptographic signature against
    `/.well-known/oidc-jwks.json` as well as issuer, audience, azp, expiry, nbf,
    optional nonce, kyc_verified, and minimum assurance strength.
    """
    cid = client_id.strip()
    auth_code = code.strip()
    redir = redirect_uri.strip()
    verifier = code_verifier.strip()
    if not cid:
        raise ValueError("23Pass Login requires a non-empty client_id")
    if not auth_code:
        raise ValueError("23Pass Login requires a non-empty code")
    if not redir:
        raise ValueError("23Pass Login requires a non-empty redirect_uri")
    if not verifier:
        raise ValueError("23Pass Login requires a non-empty PKCE code_verifier")

    issuer = _normalize_issuer(auth_origin)
    token_url = f"{issuer}/oidc/token"
    form_bytes = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": auth_code,
            "redirect_uri": redir,
            "code_verifier": verifier,
            "client_id": cid,
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    if client_secret and client_secret.strip():
        basic = base64.b64encode(f"{cid}:{client_secret.strip()}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {basic}"

    if http_post is not None:
        status, resp_bytes = http_post(token_url, form_bytes, headers, timeout_seconds)
    else:
        req = urllib.request.Request(token_url, data=form_bytes, headers=headers, method="POST")
        try:
            with _SAFE_URL_OPENER.open(req, timeout=timeout_seconds) as resp:
                status = resp.status
                resp_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_bytes = exc.read()

    try:
        data = json.loads(resp_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"23Pass Login token endpoint returned invalid JSON (HTTP {status})") from exc

    if status < 200 or status >= 300:
        err = data.get("error") if isinstance(data, dict) else f"http_{status}"
        desc = data.get("error_description") if isinstance(data, dict) else f"HTTP {status}"
        raise ValueError(f"23Pass Login token exchange failed ({err}): {desc}")

    access_token = str(data.get("access_token") or "")
    id_token = str(data.get("id_token") or "")
    if not access_token or not id_token:
        raise ValueError("23Pass Login token response is missing access_token or id_token")

    claims = verify_login_id_token(
        id_token,
        client_id=cid,
        expected_nonce=expected_nonce,
        min_strength=min_strength,
        require_hardware_key=require_hardware_key,
        allow_idp_only_sso=allow_idp_only_sso,
        allow_social_login=allow_social_login,
        auth_origin=issuer,
        now_ts=now_ts,
        timeout_seconds=timeout_seconds,
        jwks=jwks,
        http_get=http_get,
    )
    return Pass23LoginTokenResult(
        access_token=access_token,
        token_type=str(data.get("token_type") or "Bearer"),
        expires_in=int(data.get("expires_in") or 3600),
        id_token=id_token,
        scope=str(data.get("scope") or "openid"),
        claims=claims,
    )


def fetch_login_userinfo(
    *,
    access_token: str,
    auth_origin: Optional[str] = None,
    timeout_seconds: float = 5.0,
    http_get: Optional[Callable[[str, Dict[str, str], float], Tuple[int, bytes]]] = None,
) -> Dict[str, Any]:
    """Fetch verified 23Pass Login claims from GET /oidc/userinfo."""
    token = access_token.strip()
    if not token:
        raise ValueError("23Pass Login access_token is required")
    issuer = _normalize_issuer(auth_origin)
    userinfo_url = f"{issuer}/oidc/userinfo"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if http_get is not None:
        status, resp_bytes = http_get(userinfo_url, headers, timeout_seconds)
    else:
        req = urllib.request.Request(userinfo_url, headers=headers, method="GET")
        try:
            with _SAFE_URL_OPENER.open(req, timeout=timeout_seconds) as resp:
                status = resp.status
                resp_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_bytes = exc.read()

    try:
        data = json.loads(resp_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"23Pass Login userinfo returned invalid JSON (HTTP {status})") from exc

    if status < 200 or status >= 300 or not isinstance(data, dict) or not data.get("sub"):
        desc = data.get("error_description") if isinstance(data, dict) else f"HTTP {status}"
        raise ValueError(f"23Pass Login userinfo request failed: {desc}")
    return data
