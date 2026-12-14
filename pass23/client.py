from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import posixpath
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_AUTH_ORIGIN = "https://auth.23pass.com.au"
SESSION_COOKIE_NAME = "__Host-23pass_session"
DEV_SESSION_COOKIE_NAME = "23pass_session"
CALLBACK_PATH = "/__23pass/callback"
_INTERACTIVE_SESSION_LANES = frozenset(
    {"default_id_sms", "default_id_bank", "lite_sms", "lite_bank", "strong_id_sms_bank"}
)
_LITE_SESSION_LANES = frozenset({"lite_sms", "lite_bank"})
_KYC_STRENGTH_RANK: Dict[str, int] = {"lite": 1, "standard": 2, "strong": 3}


def _normalize_strength(raw: Any, fallback: str = "standard") -> str:
    if isinstance(raw, str) and raw in _KYC_STRENGTH_RANK:
        return raw
    return fallback


def _infer_claim_strength(strength: Any, lane: Any) -> str:
    if isinstance(strength, str) and strength in _KYC_STRENGTH_RANK:
        return strength
    if lane == "strong_id_sms_bank":
        return "strong"
    if lane in _LITE_SESSION_LANES:
        return "lite"
    return "standard"


def _satisfies_strength(actual: Optional[str], required: str) -> bool:
    if not actual or actual not in _KYC_STRENGTH_RANK:
        return False
    return _KYC_STRENGTH_RANK[actual] >= _KYC_STRENGTH_RANK.get(required, 2)


def _read_valid_iso_country(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    val = raw.strip().upper()
    if len(val) == 2 and val.isascii() and val.isalpha():
        return val
    return None


def _parse_positive_int(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    s = raw.strip()
    if s.isdigit():
        val = int(s)
        if val > 0:
            return val
    return None


def _extract_client_geo(
    lower_headers: Dict[str, str],
    allow_dev_headers: bool,
    trusted_geo_provider: str = "auto",
) -> Tuple[str, List[int], bool]:
    provider = (trusted_geo_provider or "auto").strip().lower()
    dev_country = _read_valid_iso_country(lower_headers.get("x-23pass-dev-country")) if allow_dev_headers else None

    country = "XX"
    geo_conflict = False
    if dev_country:
        country = dev_country
    elif provider == "none":
        country = "XX"
    else:
        if provider == "cloudflare":
            country_headers = ("cf-ipcountry", "x-23pass-cf-country")
        elif provider == "vercel":
            country_headers = ("x-vercel-ip-country",)
        elif provider == "cloudfront":
            country_headers = ("cloudfront-viewer-country",)
        elif provider == "gcp":
            country_headers = ("x-client-geo-country", "x-appengine-country")
        else:
            country_headers = (
                "cf-ipcountry",
                "x-23pass-cf-country",
                "x-vercel-ip-country",
                "cloudfront-viewer-country",
                "x-client-geo-country",
                "x-appengine-country",
            )
        distinct: List[str] = []
        for hdr in country_headers:
            val = _read_valid_iso_country(lower_headers.get(hdr))
            if val and val not in distinct:
                distinct.append(val)
        if len(distinct) == 1:
            country = distinct[0]
        elif len(distinct) > 1:
            geo_conflict = True
            non_au = next((c for c in distinct if c not in ("AU", "XX")), None)
            country = non_au or "XX"

    asns: List[int] = []
    dev_asn = _parse_positive_int(lower_headers.get("x-23pass-dev-asn")) if allow_dev_headers else None
    if dev_asn is not None:
        asns.append(dev_asn)
    elif provider == "none":
        pass
    else:
        if provider == "cloudflare":
            asn_headers: Tuple[str, ...] = ("x-23pass-cf-asn",)
        elif provider in ("vercel", "cloudfront", "gcp"):
            asn_headers = ("x-client-asn",)
        else:
            asn_headers = ("x-23pass-cf-asn", "x-client-asn")
        for hdr in asn_headers:
            parsed = _parse_positive_int(lower_headers.get(hdr))
            if parsed is not None and parsed not in asns:
                asns.append(parsed)

    return country, asns, geo_conflict


_UNSAFE_HOST_RE = re.compile(r"[\s/\\?#@]")


def _normalize_hostname(raw: str) -> str:
    trimmed = raw.strip().lower().rstrip(".")
    if not trimmed:
        return ""
    if trimmed.endswith(":80"):
        return trimmed[:-3]
    if trimmed.endswith(":443"):
        return trimmed[:-4]
    return trimmed


def _is_safe_host_header(host: str) -> bool:
    return 0 < len(host) <= 255 and not _UNSAFE_HOST_RE.search(host)


def _is_local_hostname(host: str) -> bool:
    lower = host.strip().lower()
    return (
        lower in ("localhost", "127.0.0.1", "[::1]")
        or lower.startswith(("localhost:", "127.0.0.1:", "[::1]:"))
    )


def _resolve_effective_scheme_and_host(
    scheme: str,
    host: str,
    lower_headers: Dict[str, str],
    policy_hostname: Optional[str],
    trust_forwarded_host: bool,
) -> Tuple[str, str]:
    eff_scheme = (scheme or "https").lower()
    eff_host = host or "localhost"
    raw_fwd_host = (lower_headers.get("x-forwarded-host") or "").split(",")[0].strip()
    raw_fwd_proto = (lower_headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()

    trusted_host_applied = False
    if raw_fwd_host and _is_safe_host_header(raw_fwd_host):
        if trust_forwarded_host:
            eff_host = raw_fwd_host
            trusted_host_applied = True
        elif policy_hostname:
            norm_fwd = _normalize_hostname(raw_fwd_host)
            norm_policy = _normalize_hostname(policy_hostname)
            bare_fwd = norm_fwd[4:] if norm_fwd.startswith("www.") else norm_fwd
            bare_policy = norm_policy[4:] if norm_policy.startswith("www.") else norm_policy
            if norm_fwd == norm_policy or bare_fwd == bare_policy:
                eff_host = raw_fwd_host
                trusted_host_applied = True

    if raw_fwd_proto in ("https", "http"):
        if (
            trust_forwarded_host
            or trusted_host_applied
            or (eff_scheme == "http" and raw_fwd_proto == "https" and not _is_local_hostname(eff_host))
        ):
            eff_scheme = raw_fwd_proto

    return eff_scheme, eff_host


def _is_ip_in_allowlist(client_ip: Optional[str], allowlist: List[str]) -> bool:
    if not client_ip or not allowlist:
        return False
    ip_str = client_ip.strip()
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        addr = None
    lower_ip = ip_str.lower()
    for raw_entry in allowlist:
        entry = str(raw_entry).strip()
        if not entry:
            continue
        if "/" not in entry:
            if lower_ip == entry.lower():
                return True
            continue
        if addr is None:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if addr.version == net.version and addr in net:
                return True
        except ValueError:
            continue
    return False


@dataclass
class Pass23Config:
    site_key: str
    secret_key: str
    auth_origin: str = DEFAULT_AUTH_ORIGIN
    cookie_secret: Optional[str] = None
    session_days: Optional[int] = None
    fail_open: Optional[bool] = None
    policy_sync_interval_seconds: int = 60
    timeout_seconds: float = 2.5
    local_only: bool = False
    fallback_policy: Optional[Dict[str, Any]] = None
    allow_insecure_local_cookie: bool = False
    trust_forwarded_host: bool = False
    trusted_geo_provider: str = "auto"


@dataclass
class Pass23VerifyResult:
    valid: bool
    error: Optional[str] = None
    code: Optional[str] = None
    tenant_hostname: Optional[str] = None
    site_key: Optional[str] = None
    user_id: Optional[str] = None
    country: Optional[str] = None
    kyc_lane: Optional[str] = None
    kyc_strength: Optional[str] = None
    token_use: Optional[str] = None
    jti: Optional[str] = None
    expires_at: Optional[str] = None


@dataclass
class Pass23RequestContext:
    verified: bool
    decision: str
    country: str
    asn: Optional[int]
    route: str
    lane: Optional[str] = None
    strength: Optional[str] = None
    user_id: Optional[str] = None


def canonicalize_pathname(raw_path: str) -> str:
    decoded = raw_path or "/"
    for _ in range(2):
        if "%" not in decoded:
            break
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    decoded = decoded.replace("\\", "/")
    norm = posixpath.normpath(decoded)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _match_pattern(path: str, pattern: str) -> bool:
    pat = canonicalize_pathname(pattern)
    if pat == "/*" or pat == "*":
        return True
    if pat.endswith("/*"):
        prefix = pat[:-2] or "/"
        return path == prefix or path.startswith(prefix + "/")
    return path == pat


def verify_token(
    token: str,
    secret_key: str,
    auth_origin: str = DEFAULT_AUTH_ORIGIN,
    ip: Optional[str] = None,
    expected_hostname: Optional[str] = None,
    required_strength: Optional[str] = None,
    timeout_seconds: float = 3.0,
    opener: Optional[Callable[..., Any]] = None,
) -> Pass23VerifyResult:
    """Action Widget verifier: validates and consumes a one-time 23pass_token via POST /api/v1/verify."""
    clean_token = (token or "").strip()
    if not clean_token:
        return Pass23VerifyResult(valid=False, code="missing_token", error="Missing 23pass_token")

    payload: Dict[str, Any] = {"token": clean_token}
    if ip:
        payload["ip"] = ip
    if expected_hostname:
        payload["expected_hostname"] = expected_hostname
    if required_strength:
        payload["required_strength"] = required_strength

    url = f"{auth_origin.rstrip('/')}/api/v1/verify"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {secret_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    do_open = opener or urllib.request.urlopen
    try:
        with do_open(req, timeout=timeout_seconds) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            data = json.loads(exc.read().decode("utf-8"))
        except Exception:
            return Pass23VerifyResult(
                valid=False, code="http_error", error=f"23Pass verify returned HTTP {exc.code}"
            )
    except Exception as exc:
        return Pass23VerifyResult(valid=False, code="network_error", error=str(exc))

    return Pass23VerifyResult(
        valid=bool(data.get("valid")),
        error=data.get("error"),
        code=data.get("code"),
        tenant_hostname=data.get("tenant_hostname"),
        site_key=data.get("site_key"),
        user_id=data.get("user_id"),
        country=data.get("country"),
        kyc_lane=data.get("kyc_lane"),
        kyc_strength=data.get("kyc_strength"),
        token_use=data.get("token_use"),
        jti=data.get("jti"),
        expires_at=data.get("expires_at"),
    )


class Pass23Guard:
    """Stateful Route Guard engine with background ETag policy sync and local HMAC cookies."""

    def __init__(self, config: Pass23Config, opener: Optional[Callable[..., Any]] = None) -> None:
        self.config = config
        self.auth_origin = config.auth_origin.rstrip("/")
        self.cookie_secret = (config.cookie_secret or config.secret_key).encode("utf-8")
        self._opener = opener
        self._lock = threading.Lock()
        self._policy: Optional[Dict[str, Any]] = config.fallback_policy
        self._etag: Optional[str] = None
        self._fetched_at: float = time.time() if (config.local_only and config.fallback_policy) else 0.0

    def _sign_cookie(self, claims: Dict[str, Any]) -> str:
        raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self.cookie_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"v2py.{b64}.{sig}"

    def _verify_cookie(self, value: str, expected_host: str) -> Optional[Dict[str, Any]]:
        parts = value.split(".")
        if len(parts) != 3 or parts[0] != "v2py":
            return None
        _, b64, sig = parts
        expected_sig = hmac.new(self.cookie_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        try:
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(claims, dict):
            return None
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        if claims.get("aud") != expected_host:
            return None
        lane = claims.get("lane")
        if lane not in _INTERACTIVE_SESSION_LANES:
            return None
        strength = claims.get("strength")
        if lane in _LITE_SESSION_LANES and strength is not None and strength != "lite":
            return None
        return claims

    def sync_policy(self, force: bool = False) -> Optional[Dict[str, Any]]:
        if self.config.local_only:
            return self._policy
        now = time.time()
        if not force and self._policy and (now - self._fetched_at) < self.config.policy_sync_interval_seconds:
            return self._policy

        with self._lock:
            now = time.time()
            if not force and self._policy and (now - self._fetched_at) < self.config.policy_sync_interval_seconds:
                return self._policy
            headers = {
                "Authorization": f"Bearer {self.config.secret_key}",
                "Accept": "application/json",
            }
            if self._etag:
                headers["If-None-Match"] = self._etag
            req = urllib.request.Request(f"{self.auth_origin}/api/v1/policy", headers=headers, method="GET")
            do_open = self._opener or urllib.request.urlopen
            try:
                with do_open(req, timeout=self.config.timeout_seconds) as resp:
                    status = getattr(resp, "status", 200)
                    if status == 304 and self._policy:
                        self._fetched_at = time.time()
                        return self._policy
                    data = json.loads(resp.read().decode("utf-8"))
                    self._policy = data
                    self._etag = resp.headers.get("ETag") if hasattr(resp, "headers") else None
                    self._fetched_at = time.time()
            except urllib.error.HTTPError as exc:
                if exc.code == 304 and self._policy:
                    self._fetched_at = time.time()
            except Exception:
                # Stale-while-error during 23Pass outage
                pass
            return self._policy

    def evaluate(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        scheme: str,
        host: str,
        headers: Dict[str, str],
        body_bytes: bytes = b"",
    ) -> Tuple[Optional[Pass23RequestContext], Optional[Tuple[int, List[Tuple[str, str]], bytes]]]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        policy = self.sync_policy(force=False)
        fail_open = (
            self.config.fail_open
            if self.config.fail_open is not None
            else bool((policy or {}).get("fail_open", False))
        )
        country, asns, geo_conflict = _extract_client_geo(
            lower_headers,
            self.config.allow_insecure_local_cookie,
            self.config.trusted_geo_provider,
        )
        asn: Optional[int] = asns[0] if asns else None

        if not policy:
            if fail_open:
                return Pass23RequestContext(False, "fail_open", country, asn, "/*"), None
            return None, (
                503,
                [("content-type", "application/json"), ("cache-control", "no-store")],
                json.dumps({"error": "23pass_policy_unavailable"}).encode("utf-8"),
            )

        expected_host = _normalize_hostname(str(policy.get("hostname", host)))
        eff_scheme, eff_host = _resolve_effective_scheme_and_host(
            scheme,
            host,
            lower_headers,
            expected_host,
            self.config.trust_forwarded_host,
        )
        canonical = canonicalize_pathname(path)

        if policy.get("status") == "disabled":
            return Pass23RequestContext(False, "unmatched_passthrough", country, asn, "disabled"), None

        # Dedicated callback redemption
        if canonical == CALLBACK_PATH:
            qs = urllib.parse.parse_qs(query_string)
            token = (qs.get("pass_token") or [""])[0].strip()
            next_path = (qs.get("next") or ["/"])[0].strip()
            if method.upper() == "POST" and body_bytes:
                ct = lower_headers.get("content-type", "").lower()
                if "application/x-www-form-urlencoded" in ct:
                    form = urllib.parse.parse_qs(body_bytes.decode("utf-8", errors="ignore"))
                    token = (form.get("pass_token") or [token])[0].strip()
                    next_path = (form.get("next") or [next_path])[0].strip()
                elif "application/json" in ct:
                    try:
                        jbody = json.loads(body_bytes.decode("utf-8"))
                        token = str(jbody.get("pass_token") or token).strip()
                        next_path = str(jbody.get("next") or next_path).strip()
                    except Exception:
                        pass
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = "/"

            res = verify_token(
                token=token,
                secret_key=self.config.secret_key,
                auth_origin=self.auth_origin,
                expected_hostname=expected_host,
                required_strength="lite",
                timeout_seconds=self.config.timeout_seconds,
                opener=self._opener,
            )
            if not res.valid:
                return None, (
                    403,
                    [("content-type", "application/json"), ("cache-control", "no-store")],
                    json.dumps({"error": res.error or "Invalid 23Pass token", "code": res.code}).encode("utf-8"),
                )
            if res.kyc_lane not in _INTERACTIVE_SESSION_LANES or res.token_use == "sdk_action":
                return None, (
                    403,
                    [("content-type", "application/json"), ("cache-control", "no-store")],
                    json.dumps(
                        {
                            "error": "Only interactive 23Pass verification tokens can establish a session cookie",
                            "code": "invalid_token_lane",
                        }
                    ).encode("utf-8"),
                )

            days = max(1, min(90, int(self.config.session_days or policy.get("session_ttl_days", 30))))
            max_age = days * 86400
            session_strength = (
                "lite"
                if res.kyc_lane in _LITE_SESSION_LANES
                else (
                    "strong"
                    if res.kyc_lane == "strong_id_sms_bank"
                    else _normalize_strength(res.kyc_strength, "standard")
                )
            )
            sealed = self._sign_cookie(
                {
                    "sub": res.user_id or "verified",
                    "aud": expected_host,
                    "country": res.country or "AU",
                    "lane": res.kyc_lane,
                    "strength": session_strength,
                    "exp": int(time.time()) + max_age,
                }
            )
            is_local = self.config.allow_insecure_local_cookie or (
                eff_scheme == "http" and _is_local_hostname(eff_host)
            )
            cookie_name = DEV_SESSION_COOKIE_NAME if is_local else SESSION_COOKIE_NAME
            cookie = f"{cookie_name}={sealed}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"
            if not is_local:
                cookie += "; Secure"
            return None, (
                303 if method.upper() == "POST" else 302,
                [("location", next_path), ("set-cookie", cookie), ("cache-control", "no-store")],
                b"",
            )

        # Selective route matching
        matched_rule: Optional[Dict[str, Any]] = None
        if policy.get("route_strategy", "protect_listed") == "protect_listed":
            for rule in policy.get("protected_routes") or []:
                methods = [m.upper() for m in (rule.get("methods") or [])]
                if methods and method.upper() not in methods:
                    continue
                if _match_pattern(canonical, str(rule.get("pattern", ""))):
                    matched_rule = rule
                    break
            if matched_rule is None:
                return Pass23RequestContext(False, "unmatched_passthrough", country, asn, "public"), None

        route_label = str(matched_rule.get("pattern")) if matched_rule else "/*"

        for bp in policy.get("bypass_paths") or []:
            if _match_pattern(canonical, str(bp)):
                return Pass23RequestContext(False, "bypass_path", country, asn, route_label), None

        client_ip = (
            lower_headers.get("cf-connecting-ip")
            or lower_headers.get("x-real-ip")
            or (lower_headers.get("x-forwarded-for") or "").split(",")[0].strip()
            or None
        )
        if _is_ip_in_allowlist(client_ip, policy.get("ip_allowlist") or []):
            return Pass23RequestContext(False, "ip_allowlist", country, asn, route_label), None

        gate_policy = (matched_rule or {}).get("gate_policy") or policy.get("gate_policy", "foreign_only")
        required_strength = _normalize_strength(
            (matched_rule or {}).get("min_identity_strength") or policy.get("min_identity_strength"),
            "standard",
        )
        au_vpn_asns = set(int(x) for x in (policy.get("au_vpn_asns") or []))
        matched_vpn_asn = next((a for a in asns if a in au_vpn_asns), None)
        effective_asn = matched_vpn_asn if matched_vpn_asn is not None else asn
        is_au_vpn = country == "AU" and bool(policy.get("block_au_vpns", True)) and (matched_vpn_asn is not None)

        # Check local cookie (<0.1 ms) with geo-jump revocation & monotonic strength enforcement
        cookie_hdr = lower_headers.get("cookie", "")
        cookies: Dict[str, str] = {}
        for part in cookie_hdr.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                cookies[k.strip()] = v.strip()
        raw_cookie = cookies.get(SESSION_COOKIE_NAME) or cookies.get(DEV_SESSION_COOKIE_NAME)
        if raw_cookie:
            claims = self._verify_cookie(raw_cookie, expected_host)
            if claims:
                jumped = claims.get("country") == "AU" and (
                    geo_conflict or (country not in ("XX", "AU")) or is_au_vpn
                )
                claim_strength = _infer_claim_strength(claims.get("strength"), claims.get("lane"))
                if not jumped and _satisfies_strength(claim_strength, required_strength):
                    return (
                        Pass23RequestContext(
                            verified=True,
                            decision="verified_cookie",
                            country=str(claims.get("country", "AU")),
                            asn=effective_asn,
                            route=route_label,
                            lane=str(claims.get("lane", "default_id_sms")),
                            strength=claim_strength,
                            user_id=str(claims.get("sub", "")),
                        ),
                        None,
                    )

        if gate_policy == "foreign_only" and not geo_conflict and country == "AU" and not is_au_vpn:
            return Pass23RequestContext(False, "domestic_fastpath", "AU", effective_asn, route_label), None

        if policy.get("mode") == "monitor":
            return Pass23RequestContext(False, "monitor_would_gate", country, asn, route_label), None

        full_url = f"{eff_scheme}://{eff_host}{path}" + (f"?{query_string}" if query_string else "")
        params_dict: Dict[str, str] = {"return_to": full_url, "site_key": self.config.site_key}
        if country and country != "XX":
            params_dict["country"] = country
        params_dict["reason"] = (
            "au_vpn"
            if is_au_vpn
            else ("all_traffic" if gate_policy == "all_traffic" else "foreign_ip")
        )
        params = urllib.parse.urlencode(params_dict)
        verify_url = f"{self.auth_origin}/verify?{params}"

        accept = lower_headers.get("accept", "").lower()
        is_nav = method.upper() in ("GET", "HEAD") and "text/html" in accept
        unauth_action = (matched_rule or {}).get("unauth_action", "auto")
        if unauth_action == "redirect" or (unauth_action == "auto" and is_nav):
            return None, (302, [("location", verify_url), ("cache-control", "no-store")], b"")

        status = 403 if unauth_action == "block_403" else 401
        return None, (
            status,
            [("content-type", "application/json"), ("cache-control", "no-store")],
            json.dumps(
                {
                    "error": "23pass_verification_required",
                    "verify_url": verify_url,
                    "route": route_label,
                }
            ).encode("utf-8"),
        )
