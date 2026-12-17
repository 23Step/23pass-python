"""Zero-dependency 23Pass Login (OIDC + PKCE S256) helpers for Python."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .client import DEFAULT_AUTH_ORIGIN, _normalize_strength, _satisfies_strength


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_json(segment: str) -> Dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JWT segment must decode to a JSON object")
    return parsed


def _normalize_issuer(auth_origin: Optional[str]) -> str:
    return (auth_origin or DEFAULT_AUTH_ORIGIN).strip().rstrip("/")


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


@dataclass(frozen=True)
class Pass23LoginTokenResult:
    access_token: str
    token_type: str
    expires_in: int
    id_token: str
    scope: str
    claims: Pass23LoginClaims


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
    prompt: Optional[str] = None,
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
        params.append(("acr_values", f"urn:23pass:strength:{normalized}"))
    if prompt and prompt.strip():
        params.append(("prompt", prompt.strip()))

    return f"{issuer}/oidc/authorize?{urllib.parse.urlencode(params)}"


def create_login_request(
    *,
    client_id: str,
    redirect_uri: str,
    scope: str = "openid profile pass23:assurance",
    min_strength: Optional[str] = None,
    prompt: Optional[str] = None,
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
        prompt=prompt,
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


def _validate_id_token_claims(
    id_token: str,
    *,
    expected_issuer: str,
    expected_client_id: str,
    expected_nonce: Optional[str] = None,
    min_strength: Optional[str] = None,
    now_ts: Optional[int] = None,
) -> Pass23LoginClaims:
    parts = id_token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("23Pass Login id_token is not a valid 3-part JWT")
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])

    alg = header.get("alg")
    if alg != "RS256":
        raise ValueError(f"Unexpected 23Pass Login id_token alg: {alg!r} (expected 'RS256')")

    iss = str(payload.get("iss") or "").rstrip("/")
    if iss != expected_issuer:
        raise ValueError(f"23Pass Login id_token issuer mismatch: {iss!r} != {expected_issuer!r}")

    aud_raw = payload.get("aud")
    if isinstance(aud_raw, list):
        aud_matches = expected_client_id in [str(a) for a in aud_raw]
        aud_str = expected_client_id if aud_matches else str(aud_raw[0] if aud_raw else "")
    else:
        aud_str = str(aud_raw or "")
        aud_matches = aud_str == expected_client_id
    if not aud_matches:
        raise ValueError("23Pass Login id_token audience mismatch")

    now = int(time.time()) if now_ts is None else int(now_ts)
    exp = int(payload.get("exp") or 0)
    iat = int(payload.get("iat") or 0)
    if exp <= now - 30:
        raise ValueError("23Pass Login id_token has expired")

    sub = str(payload.get("sub") or "").strip()
    if not sub:
        raise ValueError("23Pass Login id_token is missing sub")

    if expected_nonce is not None:
        actual_nonce = str(payload.get("nonce") or "")
        if not actual_nonce or not hmac.compare_digest(actual_nonce, expected_nonce):
            raise ValueError("23Pass Login id_token nonce mismatch")

    if payload.get("kyc_verified") is not True:
        raise ValueError("23Pass Login id_token is not kyc_verified")

    kyc_strength = _normalize_strength(payload.get("kyc_strength"), "lite")
    if min_strength:
        req_strength = _normalize_strength(min_strength, "lite")
        if not _satisfies_strength(kyc_strength, req_strength):
            raise ValueError(
                f"23Pass Login assurance strength '{kyc_strength}' does not meet required '{req_strength}'"
            )

    amr_raw = payload.get("amr")
    factors_raw = payload.get("verified_factors")
    auth_time_raw = payload.get("auth_time")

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
        kyc_verified=True,
        kyc_strength=kyc_strength,
        kyc_lane=str(payload.get("kyc_lane") or "default_id_sms"),
        country=str(payload.get("country") or "AU"),
        verified_factors=(
            [str(x) for x in factors_raw if isinstance(x, str)]
            if isinstance(factors_raw, list)
            else []
        ),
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
    auth_origin: Optional[str] = None,
    timeout_seconds: float = 8.0,
    now_ts: Optional[int] = None,
    http_post: Optional[Callable[[str, bytes, Dict[str, str], float], Tuple[int, bytes]]] = None,
) -> Pass23LoginTokenResult:
    """Exchange a single-use 23Pass Login authorization code + PKCE verifier at POST /oidc/token.

    Per OpenID Connect Core 1.0 §3.1.3.7, the returned ID Token is received directly over TLS
    from the Authorization Server token endpoint and validated for RS256 header, issuer,
    audience, expiry, optional nonce, kyc_verified, and minimum assurance strength.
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
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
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

    claims = _validate_id_token_claims(
        id_token,
        expected_issuer=issuer,
        expected_client_id=cid,
        expected_nonce=expected_nonce,
        min_strength=min_strength,
        now_ts=now_ts,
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
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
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
