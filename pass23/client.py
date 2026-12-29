from __future__ import annotations

import base64
import hashlib
import hmac
import html as _html
import ipaddress
import json
import posixpath
import random
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple, Union

DEFAULT_AUTH_ORIGIN = "https://auth.23pass.com"
SDK_NAME = "pass23-python"
SDK_VERSION = "2.6.0"
SESSION_COOKIE_NAME = "__Host-23pass_session"
DEV_SESSION_COOKIE_NAME = "23pass_session"
CALLBACK_STATE_COOKIE_NAME = "__Host-23pass_cb_state"
DEV_CALLBACK_STATE_COOKIE_NAME = "23pass_cb_state"
CALLBACK_STATE_TTL_SECONDS = 1800
CALLBACK_PATH = "/__23pass/callback"
_COMPACT_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
DEFAULT_ACTION_SESSION_TTL_SECONDS = 900  # 15-minute step-up window when session_ttl_days = 0
MIN_ACTION_SESSION_TTL_SECONDS = 60
MAX_ACTION_SESSION_TTL_SECONDS = 3600
_PROBE_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_PROBE_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
_PROBE_MAX_CLOCK_SKEW_SECONDS = 300
_INTERACTIVE_SESSION_LANES = frozenset(
    {"default_id_sms", "default_id_bank", "default_id_biometric", "lite_sms", "lite_bank", "strong_id_sms_bank"}
)
_BREAK_GLASS_SESSION_LANES = frozenset({"break_glass_id", "break_glass_unverified"})
_LITE_SESSION_LANES = frozenset({"lite_sms", "lite_bank"})
_KYC_STRENGTH_RANK: Dict[str, int] = {"lite": 1, "standard": 2, "strong": 3}
_AGE_SCOPE_RE = re.compile(r"^age:([1-9]\d{0,2})\+$")
_DECLARED_AGE_SCOPE_RE = re.compile(r"^age_declared:([1-9]\d{0,2})\+$")


def _parse_age_scope(raw: Any) -> Optional[int]:
    if not isinstance(raw, str):
        return None
    m = _AGE_SCOPE_RE.match(raw.strip())
    if not m:
        return None
    age = int(m.group(1))
    return age if 1 <= age <= 120 else None


def _parse_declared_age_scope(raw: Any) -> Optional[int]:
    if not isinstance(raw, str):
        return None
    m = _DECLARED_AGE_SCOPE_RE.match(raw.strip())
    if not m:
        return None
    age = int(m.group(1))
    return age if 1 <= age <= 120 else None


def _parse_min_age(raw: Any) -> Optional[int]:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int) and 1 <= raw <= 120:
        return raw
    return None


def _resolve_route_required_scopes(
    policy: Dict[str, Any],
    matched_rule: Optional[Dict[str, Any]],
    age_require_id: bool = False,
    base_strength: str = "standard",
) -> Tuple[List[str], Optional[int]]:
    non_age: List[str] = []
    explicit_verified_rule_age: Optional[int] = None
    explicit_declared_rule_age: Optional[int] = None
    raw_rule_scopes = (matched_rule or {}).get("required_scopes")
    if isinstance(raw_rule_scopes, list):
        for item in raw_rule_scopes:
            if not isinstance(item, str):
                continue
            clean = item.strip()
            if not clean:
                continue
            parsed_verified = _parse_age_scope(clean)
            if parsed_verified is not None:
                if explicit_verified_rule_age is None or parsed_verified > explicit_verified_rule_age:
                    explicit_verified_rule_age = parsed_verified
                continue
            parsed_declared = _parse_declared_age_scope(clean)
            if parsed_declared is not None:
                if explicit_declared_rule_age is None or parsed_declared > explicit_declared_rule_age:
                    explicit_declared_rule_age = parsed_declared
                continue
            if clean not in non_age:
                non_age.append(clean)

    if explicit_verified_rule_age is not None and explicit_declared_rule_age is not None:
        explicit_any_rule_age: Optional[int] = max(explicit_verified_rule_age, explicit_declared_rule_age)
    else:
        explicit_any_rule_age = explicit_verified_rule_age if explicit_verified_rule_age is not None else explicit_declared_rule_age

    effective_min_age: Optional[int] = None
    rule_has_min_age = isinstance(matched_rule, dict) and "min_age" in matched_rule
    rule_min_age = _parse_min_age((matched_rule or {}).get("min_age"))
    site_min_age = _parse_min_age(policy.get("min_age"))

    if rule_min_age is not None:
        effective_min_age = max(rule_min_age, explicit_any_rule_age) if explicit_any_rule_age is not None else rule_min_age
    elif rule_has_min_age and (matched_rule or {}).get("min_age") is None:
        effective_min_age = explicit_any_rule_age
    elif explicit_any_rule_age is not None:
        effective_min_age = explicit_any_rule_age
    elif site_min_age is not None:
        effective_min_age = site_min_age

    scopes = list(non_age)
    if effective_min_age is not None:
        use_declared = (not age_require_id) and (base_strength == "lite") and (explicit_verified_rule_age is None)
        scopes.append(f"age_declared:{effective_min_age}+" if use_declared else f"age:{effective_min_age}+")
    return scopes, effective_min_age


def _find_missing_scopes(granted: List[str], required: List[str]) -> List[str]:
    if not required:
        return []
    granted_set = {s.strip() for s in granted if isinstance(s, str)}
    max_granted_age: Optional[int] = None
    max_declared_age: Optional[int] = None
    for s in granted:
        age_v = _parse_age_scope(s)
        if age_v is not None:
            if max_granted_age is None or age_v > max_granted_age:
                max_granted_age = age_v
            if max_declared_age is None or age_v > max_declared_age:
                max_declared_age = age_v
        else:
            age_d = _parse_declared_age_scope(s)
            if age_d is not None and (max_declared_age is None or age_d > max_declared_age):
                max_declared_age = age_d
    missing: List[str] = []
    for req in required:
        req_verified = _parse_age_scope(req)
        req_declared = _parse_declared_age_scope(req) if req_verified is None else None
        if req_verified is not None:
            ok = max_granted_age is not None and max_granted_age >= req_verified
        elif req_declared is not None:
            ok = max_declared_age is not None and max_declared_age >= req_declared
        elif req == "au_human":
            ok = ("au_human" in granted_set) or (
                "verified_human" in granted_set and "country:AU" in granted_set
            )
        else:
            ok = req in granted_set
        if not ok and req not in missing:
            missing.append(req)
    return missing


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
    # HIGH-06: Preserve Cloudflare Tor sentinel 'T1' so Tor replay triggers geo-jump revocation.
    if val == "T1" or (len(val) == 2 and val.isascii() and val.isalpha()):
        return val
    return None


def _parse_positive_int(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    s = raw.strip()
    if s.isascii() and s.isdigit():
        val = int(s)
        if val > 0:
            return val
    return None


def _extract_client_geo(
    lower_headers: Dict[str, str],
    allow_dev_headers: bool,
    trusted_geo_provider: str = "auto",
) -> Tuple[str, List[int], bool, bool]:
    provider = (trusted_geo_provider or "auto").strip().lower()
    dev_country = _read_valid_iso_country(lower_headers.get("x-23pass-dev-country")) if allow_dev_headers else None

    country = "XX"
    geo_conflict = False
    if dev_country:
        country = dev_country
    elif provider in ("none", "edge"):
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
    elif provider in ("none", "edge"):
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

    used_dev = bool(dev_country or dev_asn is not None)
    return country, asns, geo_conflict, used_dev


_PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_PRIVATE_V6_NETS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)


def _normalize_ip_to_geo_prefix(raw: Optional[str]) -> Optional[Tuple[str, str, bool]]:
    """Returns (normalized_ip, /24_or_/48_prefix, is_private) or None."""
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if "/" in s:
        s = s.split("/", 1)[0].strip()
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        is_priv = any(addr in net for net in _PRIVATE_V4_NETS)
        net24 = ipaddress.IPv4Network(f"{addr}/24", strict=False)
        return str(addr), str(net24), is_priv
    is_priv = any(addr in net for net in _PRIVATE_V6_NETS)
    hi_int = int(addr) >> 80
    h0 = (hi_int >> 32) & 0xFFFF
    h1 = (hi_int >> 16) & 0xFFFF
    h2 = hi_int & 0xFFFF
    return str(addr), f"{h0:x}:{h1:x}:{h2:x}::/48", is_priv


def _pick_rightmost_public_from_chain(header_val: Optional[str]) -> Optional[Tuple[str, str, bool]]:
    if not header_val:
        return None
    fallback: Optional[Tuple[str, str, bool]] = None
    for part in reversed(header_val.split(",")):
        parsed = _normalize_ip_to_geo_prefix(part)
        if parsed is None:
            continue
        if not parsed[2]:
            return parsed
        if fallback is None:
            fallback = parsed
    return fallback


def _resolve_trusted_client_ip(
    lower_headers: Dict[str, str],
    peer_ip: Optional[str],
    trusted_geo_provider: str,
    trust_forwarded_without_peer_ip: bool = False,
) -> Optional[Tuple[str, str, bool]]:
    provider = (trusted_geo_provider or "auto").strip().lower()
    parsed_peer = _normalize_ip_to_geo_prefix(peer_ip)

    if provider == "cloudflare":
        return (
            _normalize_ip_to_geo_prefix(lower_headers.get("cf-connecting-ip"))
            or parsed_peer
            or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
            or _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
        )
    if provider == "vercel":
        return (
            _pick_rightmost_public_from_chain(lower_headers.get("x-vercel-forwarded-for"))
            or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
            or _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
            or parsed_peer
        )
    if provider == "cloudfront":
        return (
            _normalize_ip_to_geo_prefix(lower_headers.get("cloudfront-viewer-address"))
            or _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
            or parsed_peer
        )
    if provider == "gcp":
        return (
            _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
            or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
            or parsed_peer
        )

    # Unpinned origin ("auto", "edge", "none"): trust direct public peer_ip over client headers
    if parsed_peer is not None:
        if not parsed_peer[2]:
            return parsed_peer
        xff = _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
        if xff is not None and not xff[2]:
            return xff
        real_ip = _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
        if real_ip is not None and not real_ip[2]:
            return real_ip
        return parsed_peer

    # Fail closed on unpinned origins when no socket peer_ip is available unless explicitly opted in.
    if not trust_forwarded_without_peer_ip:
        return None
    return (
        _pick_rightmost_public_from_chain(lower_headers.get("x-forwarded-for"))
        or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled ({msg})", headers, fp)


_SAFE_URL_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _validate_outbound_origin(raw_origin: str) -> str:
    cleaned = (raw_origin or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    is_local = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "https" and host and not parsed.username and not parsed.password:
        return cleaned
    if parsed.scheme == "http" and is_local and not parsed.username and not parsed.password:
        return cleaned
    raise ValueError(f"Unsafe 23Pass origin URL (https:// required): {raw_origin!r}")


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _sanitize_next_path(raw_next: Any) -> str:
    if not isinstance(raw_next, str):
        return "/"
    trimmed = raw_next.strip()
    if (
        not trimmed
        or len(trimmed) > 2048
        or not trimmed.startswith("/")
        or trimmed.startswith("//")
        or trimmed.startswith("/\\")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed)
    ):
        return "/"
    return trimmed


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


def _normalize_origin_header(raw_origin: str) -> Optional[str]:
    trimmed = (raw_origin or "").strip()
    if not trimmed or trimmed.lower() == "null" or any(ord(c) < 32 or ord(c) == 127 for c in trimmed):
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
    except Exception:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    norm_host = _normalize_hostname(parsed.netloc)
    if not norm_host:
        return None
    return f"{scheme}://{norm_host}"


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
    fwd_host_parts = [p.strip() for p in (lower_headers.get("x-forwarded-host") or "").split(",") if p.strip()]
    raw_fwd_host = fwd_host_parts[-1] if fwd_host_parts else ""
    fwd_proto_parts = [
        p.strip().lower() for p in (lower_headers.get("x-forwarded-proto") or "").split(",") if p.strip()
    ]
    raw_fwd_proto = fwd_proto_parts[-1] if fwd_proto_parts else ""
    is_policy_non_local = bool(policy_hostname and not _is_local_hostname(policy_hostname))

    trusted_host_applied = False
    if raw_fwd_host and _is_safe_host_header(raw_fwd_host):
        norm_fwd = _normalize_hostname(raw_fwd_host)
        matches_policy_or_subdomain = False
        if policy_hostname:
            norm_policy = _normalize_hostname(policy_hostname)
            bare_fwd = norm_fwd[4:] if norm_fwd.startswith("www.") else norm_fwd
            bare_policy = norm_policy[4:] if norm_policy.startswith("www.") else norm_policy
            matches_policy_or_subdomain = (
                norm_fwd == norm_policy
                or bare_fwd == bare_policy
                or norm_fwd.endswith(f".{bare_policy}")
            )
        if trust_forwarded_host:
            # MED-20: Even with trust_forwarded_host=True, reject spoofed X-Forwarded-Host values
            # outside the site's registered policy hostname / subdomains (matching Node SDK).
            if (not policy_hostname or matches_policy_or_subdomain) and (
                not is_policy_non_local or not _is_local_hostname(raw_fwd_host)
            ):
                eff_host = raw_fwd_host
                trusted_host_applied = True
        elif policy_hostname and matches_policy_or_subdomain:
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


_GEO_NEGATIVE_TTL_SECONDS = 60.0
_GEO_NEGATIVE_MAX_ENTRIES = 1024
_SYNC_BACKOFF_BASE_SECONDS = 5.0
_SYNC_BACKOFF_MAX_SECONDS = 60.0


def _compile_ip_allowlist(allowlist: List[str]) -> Tuple[FrozenSet[str], Tuple[Any, ...]]:
    exact_ips: List[str] = []
    cidrs: List[Any] = []
    for raw_entry in allowlist:
        entry = str(raw_entry).strip()
        if not entry:
            continue
        if "/" not in entry:
            try:
                addr = ipaddress.ip_address(entry)
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                    addr = addr.ipv4_mapped
                exact_ips.append(str(addr).lower())
            except ValueError:
                exact_ips.append(entry.lower())
            continue
        try:
            cidrs.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return frozenset(exact_ips), tuple(cidrs)


def _is_ip_in_compiled_allowlist(
    client_ip: Optional[str],
    compiled: Tuple[FrozenSet[str], Tuple[Any, ...]],
) -> bool:
    if not client_ip:
        return False
    exact_ips, cidrs = compiled
    if not exact_ips and not cidrs:
        return False
    ip_str = client_ip.strip()
    if ip_str.lower() in exact_ips:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if str(addr).lower() in exact_ips:
        return True
    for net in cidrs:
        if addr.version == net.version and addr in net:
            return True
    return False


def _is_ip_in_allowlist(client_ip: Optional[str], allowlist: List[str]) -> bool:
    if not client_ip or not allowlist:
        return False
    return _is_ip_in_compiled_allowlist(client_ip, _compile_ip_allowlist(allowlist))


def _parse_cookie_header(raw_cookie_header: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for part in (raw_cookie_header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def _sign_callback_state_cookie(
    secret: Union[str, bytes],
    expected_host: str,
    now_sec: Optional[int] = None,
) -> str:
    now = int(time.time()) if now_sec is None else int(now_sec)
    secret_bytes = secret if isinstance(secret, bytes) else secret.encode("utf-8")
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")
    exp = now + CALLBACK_STATE_TTL_SECONDS
    payload = f"v1.{nonce}.{exp}"
    sig_raw = hmac.new(
        secret_bytes,
        f"cb_state:{_normalize_hostname(expected_host)}:{payload}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    sig = base64.urlsafe_b64encode(sig_raw).rstrip(b"=").decode("ascii")
    return f"{payload}.{sig}"


def _verify_callback_state_cookie(
    raw_value: str,
    secret: Union[str, bytes],
    expected_host: str,
    now_sec: Optional[int] = None,
) -> bool:
    now = int(time.time()) if now_sec is None else int(now_sec)
    secret_bytes = secret if isinstance(secret, bytes) else secret.encode("utf-8")
    parts = (raw_value or "").strip().split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return False
    _, nonce, exp_str, sig_b64 = parts
    if not nonce or not exp_str.isdigit() or not sig_b64:
        return False
    exp = int(exp_str)
    if exp < now or exp > now + CALLBACK_STATE_TTL_SECONDS + 60:
        return False
    expected_sig_raw = hmac.new(
        secret_bytes,
        f"cb_state:{_normalize_hostname(expected_host)}:v1.{nonce}.{exp_str}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    expected_sig = base64.urlsafe_b64encode(expected_sig_raw).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected_sig, sig_b64)


def _is_compact_jwt_syntax(token: str) -> bool:
    return bool(token) and len(token) <= 16_384 and bool(_COMPACT_JWT_RE.match(token))


def _is_html_browser_callback_nav(lower_headers: Dict[str, str]) -> bool:
    accept_hdr = lower_headers.get("accept", "").lower()
    if "text/html" not in accept_hdr:
        return False
    sec_fetch_dest = lower_headers.get("sec-fetch-dest", "").strip().lower()
    return sec_fetch_dest in ("", "document")


def _build_same_origin_callback_retry_response(
    token: str,
    next_path: str,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(16)).rstrip(b"=").decode("ascii")
    esc_token = _html.escape(token, quote=True)
    esc_next = _html.escape(next_path, quote=True)
    body = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Completing verification…</title>"
        '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:380px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}p{margin:0 0 16px;font-size:14px;color:#475569}button{appearance:none;border:0;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 18px;cursor:pointer}</style>'
        "</head><body><main><p>Completing your 23Pass verification…</p>"
        f'<form id="p23cb" method="POST" action="{CALLBACK_PATH}">'
        f'<input type="hidden" name="pass_token" value="{esc_token}">'
        f'<input type="hidden" name="next" value="{esc_next}">'
        '<input type="hidden" name="cb_retry" value="1">'
        '<button type="submit">Continue</button></form></main>'
        f'<script nonce="{nonce}">document.getElementById(\'p23cb\').submit();</script></body></html>'
    )
    headers: List[Tuple[str, str]] = [
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    ]
    return 200, headers, body.encode("utf-8")


def _build_callback_state_error_response(
    *,
    code: str,
    error: str,
    next_path: str,
    expected_host: str,
    is_html_browser: bool,
    extra_headers: Optional[List[Tuple[str, str]]] = None,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    extra = list(extra_headers or [])
    if not is_html_browser:
        return (
            403,
            [("content-type", "application/json"), ("cache-control", "no-store"), *extra],
            json.dumps({"error": error, "code": code}).encode("utf-8"),
        )
    safe_host = _html.escape(expected_host, quote=True)
    safe_next = _html.escape(next_path, quote=True)
    body = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Continue to {safe_host}</title>"
        '<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}main{max-width:420px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px 24px;text-align:center;box-shadow:0 4px 16px rgba(15,23,42,.06)}h1{margin:0 0 10px;font-size:19px;line-height:1.3}p{margin:0 0 20px;font-size:14px;line-height:1.5;color:#475569}a{display:inline-block;text-decoration:none;border-radius:10px;background:#f38020;color:#fff;font-weight:600;font-size:14px;padding:11px 20px}</style>'
        f"</head><body><main><h1>Continue from {safe_host}</h1>"
        f"<p>This browser did not have an active verification session for <strong>{safe_host}</strong> (for example, if you verified on another device or your session timed out). Tap below to continue.</p>"
        f'<a href="{safe_next}">Continue to {safe_host}</a></main></body></html>'
    )
    headers: List[Tuple[str, str]] = [
        ("content-type", "text/html; charset=utf-8"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
        *extra,
    ]
    return 403, headers, body.encode("utf-8")


def _peek_unverified_jwt_lane(token: str) -> Optional[str]:
    parts = (token or "").split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        pad = "=" * ((4 - len(parts[1]) % 4) % 4)
        decoded = base64.urlsafe_b64decode((parts[1] + pad).encode("ascii"))
        parsed = json.loads(decoded.decode("utf-8"))
        lane = parsed.get("kyc_lane") if isinstance(parsed, dict) else None
        return lane if isinstance(lane, str) else None
    except Exception:
        return None


@dataclass
class Pass23Config:
    site_key: str
    secret_key: str
    auth_origin: str = DEFAULT_AUTH_ORIGIN
    cookie_secret: Optional[str] = None
    session_days: Optional[int] = None
    action_session_ttl_seconds: int = DEFAULT_ACTION_SESSION_TTL_SECONDS
    fail_open: Optional[bool] = None
    policy_sync_interval_seconds: int = 60
    timeout_seconds: float = 2.5
    local_only: bool = False
    fallback_policy: Optional[Dict[str, Any]] = None
    allow_insecure_local_cookie: bool = False
    trust_forwarded_host: bool = False
    trust_forwarded_headers_without_peer_ip: bool = False
    require_callback_state: bool = True
    trusted_geo_provider: str = "auto"
    geo_lookup: bool = True
    fail_closed_on_geo_lookup_error: bool = False
    geo_lookup_timeout_seconds: float = 0.8
    geo_cache_ttl_seconds: int = 900
    geo_cache_max_entries: int = 4096
    report_metrics: bool = True
    metrics_flush_interval_seconds: float = 15.0
    metrics_flush_threshold: int = 25
    metrics_timeout_seconds: float = 2.5


@dataclass
class Pass23VerifyResult:
    valid: bool
    error: Optional[str] = None
    code: Optional[str] = None
    tenant_hostname: Optional[str] = None
    site_key: Optional[str] = None
    user_id: Optional[str] = None
    country: Optional[str] = None
    kyc_verified: Optional[bool] = None
    kyc_lane: Optional[str] = None
    kyc_strength: Optional[str] = None
    records_match_status: Optional[str] = None
    hardware_key_verified: Optional[bool] = None
    email_verified: Optional[bool] = None
    email_policy_hash: Optional[str] = None
    scopes: Optional[List[str]] = None
    session_max_age: Optional[int] = None
    allowed_routes: Optional[List[str]] = None
    break_glass_code: Optional[str] = None
    token_use: Optional[str] = None
    jti: Optional[str] = None
    expires_at: Optional[str] = None
    fail_open: Optional[bool] = None


@dataclass
class Pass23RequestContext:
    verified: bool
    decision: str
    country: str
    asn: Optional[int]
    route: str
    lane: Optional[str] = None
    strength: Optional[str] = None
    records_match_status: Optional[str] = None
    hardware_key_verified: bool = False
    scopes: Optional[List[str]] = None
    user_id: Optional[str] = None
    break_glass_code: Optional[str] = None
    clear_cookies: List[Tuple[str, str]] = field(default_factory=list)


_RAW_SUSPICIOUS_PATH_RE = re.compile(r"\.\.|\\|%25|%2e|%2f|%5c|%3b|%00|\x00|;", re.IGNORECASE)


def has_suspicious_raw_path_syntax(raw_path: str) -> bool:
    return bool(_RAW_SUSPICIOUS_PATH_RE.search(raw_path or ""))


def _decode_pathname_rounds(raw_path: str) -> str:
    decoded = (raw_path or "/").replace("\x00", "")
    for _ in range(3):
        if "%" not in decoded:
            break
        nxt = urllib.parse.unquote(decoded).replace("\x00", "")
        if nxt == decoded:
            break
        decoded = nxt
    return decoded.replace("\x00", "")


def canonicalize_pathname(raw_path: str) -> str:
    decoded = _decode_pathname_rounds(raw_path).replace("\\", "/")
    # Strip matrix parameters (`;...`) per segment before normalizing
    cleaned_segments = []
    for seg in decoded.split("/"):
        semi = seg.find(";")
        cleaned_segments.append(seg[:semi] if semi >= 0 else seg)
    decoded = "/".join(cleaned_segments)
    norm = posixpath.normpath(decoded)
    # Collapse POSIX leading `//` (posixpath.normpath("//admin") returns "//admin")
    norm = "/" + norm.lstrip("/")
    return norm


def normalize_uncollapsed_pathname(raw_path: str) -> str:
    """Normalizes a raw pathname WITHOUT stripping `;...` matrix parameters or popping `..` segments.

    Used alongside `canonicalize_pathname` for `protect_listed` route matching to defeat
    proxy/origin canonicalization discrepancies (`/admin/..;x/users`, `/api/users/%2e%2e/profile`).
    NEVER pass this value to `bypass_paths`.
    """
    cleaned = (raw_path or "/").replace("\x00", "").replace("\\", "/")
    collapsed = re.sub(r"/{2,}", "/", cleaned)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    if len(collapsed) > 1 and collapsed.endswith("/"):
        collapsed = collapsed[:-1]
    return collapsed


def _build_protected_route_match_paths(
    raw_path: str,
    canonical_path: Optional[str] = None,
    extra_raw_path: Optional[str] = None,
) -> List[str]:
    paths: List[str] = []

    def _push(cand: str) -> None:
        if cand and cand not in paths:
            paths.append(cand)

    _push(canonical_path if canonical_path is not None else canonicalize_pathname(raw_path))
    raw_sources = [raw_path]
    if extra_raw_path is not None and extra_raw_path != raw_path:
        _push(canonicalize_pathname(extra_raw_path))
        raw_sources.append(extra_raw_path)

    for src in raw_sources:
        _push(normalize_uncollapsed_pathname(src))
        if has_suspicious_raw_path_syntax(src):
            decoded = _decode_pathname_rounds(src)
            _push(normalize_uncollapsed_pathname(decoded))
            no_matrix_segs = [
                (seg[: seg.find(";")] if ";" in seg else seg)
                for seg in decoded.replace("\\", "/").split("/")
            ]
            no_matrix_segs = [s for s in no_matrix_segs if s]
            _push("/" + "/".join(no_matrix_segs))
    return paths


_UNAUTH_ACTION_RANK: Dict[str, int] = {
    "auto": 0,
    "redirect": 1,
    "json_401": 2,
    "block_403": 3,
}

CONFLICTING_EMAIL_POLICY_HASH_SENTINEL = "__pass23_conflicting_email_policy__"


def _merge_protected_route_rules(
    matched_rules: List[Dict[str, Any]],
    policy: Dict[str, Any],
) -> Dict[str, Any]:
    first = dict(matched_rules[0])
    if len(matched_rules) <= 1:
        return first

    policy_gate = "all_traffic" if policy.get("gate_policy") == "all_traffic" else "foreign_only"
    policy_strength = _normalize_strength(policy.get("min_identity_strength"), "standard")
    policy_hwk = bool(policy.get("require_hardware_key", False))
    policy_biometric_only = bool(policy.get("biometric_only", False))
    raw_policy_countries = policy.get("allowed_countries")
    policy_countries = (
        [str(c).strip().upper() for c in raw_policy_countries if isinstance(c, str) and c.strip()]
        if isinstance(raw_policy_countries, list)
        else ["AU"]
    )
    raw_policy_physical = policy.get("allowed_physical_countries")
    policy_physical_countries = (
        [str(c).strip().upper() for c in raw_policy_physical if isinstance(c, str) and c.strip()]
        if isinstance(raw_policy_physical, list)
        else ["*"]
    )
    policy_email_hash = (
        str(policy.get("email_policy_hash")).strip()
        if isinstance(policy.get("email_policy_hash"), str) and str(policy.get("email_policy_hash")).strip()
        else None
    )
    raw_policy_age = policy.get("min_age")
    policy_min_age = (
        int(raw_policy_age)
        if isinstance(raw_policy_age, int) and not isinstance(raw_policy_age, bool) and 1 <= raw_policy_age <= 120
        else None
    )

    merged_gate = "foreign_only"
    merged_strength = "lite"
    merged_strength_rank = 0
    merged_hwk = False
    merged_biometric_only = False
    merged_countries: Optional[List[str]] = None
    merged_physical_countries: Optional[List[str]] = None
    merged_email_hash: Optional[str] = None
    merged_scopes: List[str] = []
    max_min_age: Optional[int] = None
    all_explicit_null_age = True
    merged_action = "auto"
    merged_action_rank = 0

    for rule in matched_rules:
        eff_gate = rule.get("gate_policy") or policy_gate
        if eff_gate == "all_traffic":
            merged_gate = "all_traffic"

        eff_strength = _normalize_strength(
            rule.get("min_identity_strength") or policy_strength,
            policy_strength,
        )
        s_rank = _KYC_STRENGTH_RANK.get(eff_strength, 0)
        if s_rank > merged_strength_rank:
            merged_strength_rank = s_rank
            merged_strength = eff_strength

        eff_hwk = (
            bool(rule.get("require_hardware_key"))
            if rule.get("require_hardware_key") is not None
            else policy_hwk
        )
        if eff_hwk:
            merged_hwk = True

        eff_bio = (
            bool(rule.get("biometric_only"))
            if rule.get("biometric_only") is not None
            else policy_biometric_only
        )
        if eff_bio:
            merged_biometric_only = True

        raw_r_countries = rule.get("allowed_countries")
        eff_countries = (
            [str(c).strip().upper() for c in raw_r_countries if isinstance(c, str) and c.strip()]
            if isinstance(raw_r_countries, list)
            else policy_countries
        )
        if merged_countries is None:
            merged_countries = list(eff_countries)
        elif "*" in merged_countries:
            merged_countries = list(eff_countries)
        elif "*" not in eff_countries:
            # HIGH-09: Preserve empty intersection [] (fail-closed deny-all) instead of falling back to ["AU"].
            merged_countries = [c for c in merged_countries if c in eff_countries]

        raw_r_physical = rule.get("allowed_physical_countries")
        eff_physical = (
            [str(c).strip().upper() for c in raw_r_physical if isinstance(c, str) and c.strip()]
            if isinstance(raw_r_physical, list)
            else policy_physical_countries
        )
        if merged_physical_countries is None:
            merged_physical_countries = list(eff_physical)
        elif "*" in merged_physical_countries:
            merged_physical_countries = list(eff_physical)
        elif "*" not in eff_physical:
            merged_physical_countries = [c for c in merged_physical_countries if c in eff_physical]

        if "email_policy_hash" in rule:
            r_eh = rule.get("email_policy_hash")
            eff_eh = str(r_eh).strip() if isinstance(r_eh, str) and r_eh.strip() else None
        else:
            eff_eh = policy_email_hash
        if eff_eh:
            if merged_email_hash is None:
                merged_email_hash = eff_eh
            elif merged_email_hash != eff_eh:
                # MED-18: Fail closed on conflicting email_policy_hash digests across overlapping rules.
                merged_email_hash = CONFLICTING_EMAIL_POLICY_HASH_SENTINEL

        raw_scopes = rule.get("required_scopes")
        if isinstance(raw_scopes, list):
            for sc in raw_scopes:
                if isinstance(sc, str) and sc.strip() and sc.strip() not in merged_scopes:
                    merged_scopes.append(sc.strip())

        if "min_age" in rule:
            r_age = rule["min_age"]
            if r_age is None:
                pass
            elif isinstance(r_age, int) and not isinstance(r_age, bool) and 1 <= r_age <= 120:
                all_explicit_null_age = False
                if max_min_age is None or r_age > max_min_age:
                    max_min_age = r_age
            else:
                all_explicit_null_age = False
        else:
            all_explicit_null_age = False
            if policy_min_age is not None and (max_min_age is None or policy_min_age > max_min_age):
                max_min_age = policy_min_age

        r_act = str(rule.get("unauth_action") or "auto")
        r_act_rank = _UNAUTH_ACTION_RANK.get(r_act, 0)
        if r_act_rank > merged_action_rank:
            merged_action_rank = r_act_rank
            merged_action = r_act

    first["gate_policy"] = merged_gate
    first["min_identity_strength"] = merged_strength
    first["require_hardware_key"] = merged_hwk
    first["biometric_only"] = merged_biometric_only
    if merged_countries is not None:
        first["allowed_countries"] = merged_countries
    if merged_physical_countries is not None:
        first["allowed_physical_countries"] = merged_physical_countries
    if merged_email_hash is not None:
        first["email_policy_hash"] = merged_email_hash
    else:
        first["email_policy_hash"] = None
    if merged_scopes:
        first["required_scopes"] = merged_scopes
    else:
        first.pop("required_scopes", None)
    if max_min_age is not None:
        first["min_age"] = max_min_age
    elif all_explicit_null_age:
        first["min_age"] = None
    else:
        first.pop("min_age", None)
    first["unauth_action"] = merged_action
    return first


def _tokenize_glob(pattern: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "*":
            stars = 0
            while i < n and pattern[i] == "*":
                stars += 1
                i += 1
            if stars >= 2:
                if i < n and pattern[i] == "/":
                    tokens.append(("globstar_slash", ""))
                    i += 1
                else:
                    tokens.append(("double_star", ""))
            else:
                tokens.append(("single_star", ""))
        else:
            tokens.append(("literal", pattern[i]))
            i += 1
    return tokens


def _match_glob_pattern(pattern: str, target: str) -> bool:
    tokens = _tokenize_glob(pattern)
    m = len(tokens)
    state_count = 2 * m + 1
    accept = 2 * m
    cur = bytearray(state_count)
    nxt = bytearray(state_count)
    cur[0] = 1

    def close_eps(states: bytearray) -> None:
        changed = True
        while changed:
            changed = False
            for t in range(m):
                if not states[2 * t]:
                    continue
                kind = tokens[t][0]
                if kind in ("single_star", "double_star", "globstar_slash"):
                    if not states[2 * (t + 1)]:
                        states[2 * (t + 1)] = 1
                        changed = True

    close_eps(cur)
    for ch in target:
        nxt[:] = bytes(state_count)
        any_active = False
        for t in range(m):
            kind, lit = tokens[t]
            main_s = 2 * t
            in_s = main_s + 1
            next_main = 2 * (t + 1)
            if cur[main_s]:
                if kind == "literal":
                    if ch == lit:
                        nxt[next_main] = 1
                        any_active = True
                elif kind == "single_star":
                    if ch != "/":
                        nxt[main_s] = 1
                        any_active = True
                elif kind == "double_star":
                    nxt[main_s] = 1
                    any_active = True
                elif kind == "globstar_slash":
                    nxt[in_s] = 1
                    if ch == "/":
                        nxt[next_main] = 1
                    any_active = True
            if kind == "globstar_slash" and cur[in_s]:
                nxt[in_s] = 1
                if ch == "/":
                    nxt[next_main] = 1
                any_active = True
        if not any_active:
            return False
        close_eps(nxt)
        cur, nxt = nxt, cur

    return cur[accept] == 1


def _match_pattern(path: str, pattern: str, *, case_insensitive: bool = True) -> bool:
    raw = (pattern or "").strip()
    if not raw:
        return False
    normalized = raw if raw.startswith("/") else "/" + raw
    cand_path = path.lower() if case_insensitive else path
    if normalized in ("/*", "/**"):
        return True
    if normalized.endswith("/*") and "*" not in normalized[:-2]:
        base = canonicalize_pathname(normalized[:-2])
        if case_insensitive:
            base = base.lower()
        prefix = "/" if base == "/" else base + "/"
        return cand_path == base or cand_path.startswith(prefix)
    if normalized.endswith("/**") and "*" not in normalized[:-3]:
        base = canonicalize_pathname(normalized[:-3])
        if case_insensitive:
            base = base.lower()
        prefix = "/" if base == "/" else base + "/"
        return cand_path == base or cand_path.startswith(prefix)
    if "*" in normalized:
        pat_glob = normalized.lower() if case_insensitive else normalized
        return _match_glob_pattern(pat_glob, cand_path)
    exact = canonicalize_pathname(normalized)
    if case_insensitive:
        exact = exact.lower()
    return cand_path == exact


_MAX_CACHED_VERIFY_FAIL_OPEN_KEYS = 32
_VERIFY_FAIL_OPEN_LOCK = threading.Lock()
_LAST_VERIFY_FAIL_OPEN: "OrderedDict[str, bool]" = OrderedDict()


def _remember_verify_fail_open(cache_key: str, value: bool) -> None:
    with _VERIFY_FAIL_OPEN_LOCK:
        if cache_key in _LAST_VERIFY_FAIL_OPEN:
            _LAST_VERIFY_FAIL_OPEN.move_to_end(cache_key)
        _LAST_VERIFY_FAIL_OPEN[cache_key] = value
        while len(_LAST_VERIFY_FAIL_OPEN) > _MAX_CACHED_VERIFY_FAIL_OPEN_KEYS:
            _LAST_VERIFY_FAIL_OPEN.popitem(last=False)


def _get_cached_verify_fail_open(cache_key: str) -> bool:
    with _VERIFY_FAIL_OPEN_LOCK:
        return bool(_LAST_VERIFY_FAIL_OPEN.get(cache_key, False))


def verify_token(
    token: str,
    secret_key: str,
    auth_origin: str = DEFAULT_AUTH_ORIGIN,
    ip: Optional[str] = None,
    expected_hostname: Optional[str] = None,
    required_strength: Optional[str] = None,
    require_hardware_key: bool = False,
    fail_open: Optional[bool] = None,
    timeout_seconds: float = 3.0,
    opener: Optional[Callable[..., Any]] = None,
) -> Pass23VerifyResult:
    """Action Guard verifier: validates and consumes a one-time 23pass_token via POST /api/v1/verify."""
    clean_secret = (secret_key or "").strip()
    if not clean_secret:
        return Pass23VerifyResult(
            valid=False, code="missing_secret_key", error="Missing 23Pass secret key"
        )
    clean_token = (token or "").strip()

    try:
        safe_origin = _validate_outbound_origin(auth_origin)
    except ValueError as exc:
        return Pass23VerifyResult(valid=False, code="invalid_origin", error=str(exc))

    cache_key = f"{safe_origin}:{clean_secret}"
    effective_fail_open = (
        bool(fail_open) if fail_open is not None else _get_cached_verify_fail_open(cache_key)
    )

    payload: Dict[str, Any] = {"token": clean_token}
    if ip:
        payload["ip"] = ip
    if expected_hostname:
        payload["expected_hostname"] = expected_hostname
    if required_strength:
        payload["required_strength"] = required_strength
    if require_hardware_key:
        payload["require_hardware_key"] = True

    url = f"{safe_origin}/api/v1/verify"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {clean_secret}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    do_open = opener or _SAFE_URL_OPENER.open
    try:
        with do_open(req, timeout=timeout_seconds) as resp:
            status_code = getattr(resp, "status", 200)
            if isinstance(status_code, int) and status_code >= 500:
                if effective_fail_open:
                    return Pass23VerifyResult(
                        valid=True,
                        code="fail_open_upstream_error",
                        kyc_verified=False,
                        fail_open=True,
                        error=f"23Pass verify returned HTTP {status_code} (fail-open active)",
                    )
                return Pass23VerifyResult(
                    valid=False,
                    code="http_error",
                    error=f"23Pass verify returned HTTP {status_code}",
                )
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            if exc.code >= 500 and effective_fail_open:
                return Pass23VerifyResult(
                    valid=True,
                    code="fail_open_upstream_error",
                    kyc_verified=False,
                    fail_open=True,
                    error=f"23Pass verify returned HTTP {exc.code} (fail-open active)",
                )
            try:
                data = json.loads(exc.read().decode("utf-8"))
            except Exception:
                return Pass23VerifyResult(
                    valid=False, code="http_error", error=f"23Pass verify returned HTTP {exc.code}"
                )
        finally:
            try:
                exc.close()
            except Exception:
                pass
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if effective_fail_open:
            return Pass23VerifyResult(
                valid=True,
                code="fail_open_network_error",
                kyc_verified=False,
                fail_open=True,
                error=str(exc),
            )
        return Pass23VerifyResult(valid=False, code="network_error", error=str(exc))
    except Exception as exc:
        return Pass23VerifyResult(valid=False, code="network_error", error=str(exc))

    if not isinstance(data, dict):
        return Pass23VerifyResult(valid=False, code="invalid_response", error="Invalid verify response")

    resp_fail_open = data.get("fail_open") if isinstance(data.get("fail_open"), bool) else None
    if resp_fail_open is not None:
        _remember_verify_fail_open(cache_key, resp_fail_open)

    raw_scopes = data.get("scopes")
    clean_scopes = (
        [s.strip() for s in raw_scopes if isinstance(s, str) and s.strip()]
        if isinstance(raw_scopes, list)
        else None
    )
    raw_allowed_routes = data.get("allowed_routes")
    clean_allowed_routes = (
        [r.strip() for r in raw_allowed_routes if isinstance(r, str) and r.strip().startswith("/")]
        if isinstance(raw_allowed_routes, list)
        else None
    )
    raw_max_age = data.get("session_max_age")
    clean_max_age = (
        int(raw_max_age)
        if isinstance(raw_max_age, int) and not isinstance(raw_max_age, bool) and 60 <= raw_max_age <= 86400
        else None
    )
    return Pass23VerifyResult(
        valid=bool(data.get("valid")),
        error=data.get("error"),
        code=data.get("code"),
        tenant_hostname=data.get("tenant_hostname"),
        site_key=data.get("site_key"),
        user_id=data.get("user_id"),
        country=data.get("country"),
        kyc_verified=data.get("kyc_verified") if isinstance(data.get("kyc_verified"), bool) else None,
        kyc_lane=data.get("kyc_lane"),
        kyc_strength=data.get("kyc_strength"),
        records_match_status=(
            data.get("records_match_status")
            if data.get("records_match_status") in ("none", "no_match", "close_match", "match")
            else None
        ),
        hardware_key_verified=(
            data.get("hardware_key_verified")
            if isinstance(data.get("hardware_key_verified"), bool)
            else None
        ),
        email_verified=(
            data.get("email_verified")
            if isinstance(data.get("email_verified"), bool)
            else None
        ),
        email_policy_hash=(
            data.get("email_policy_hash").strip()
            if isinstance(data.get("email_policy_hash"), str) and data.get("email_policy_hash").strip()
            else None
        ),
        scopes=clean_scopes,
        session_max_age=clean_max_age,
        allowed_routes=clean_allowed_routes,
        break_glass_code=data.get("break_glass_code") if isinstance(data.get("break_glass_code"), str) else None,
        token_use=data.get("token_use"),
        jti=data.get("jti"),
        expires_at=data.get("expires_at"),
        fail_open=resp_fail_open,
    )


class Pass23Guard:
    """Stateful Route Guard engine with background ETag policy sync and local HMAC cookies."""

    def __init__(self, config: Pass23Config, opener: Optional[Callable[..., Any]] = None) -> None:
        self.config = config
        self.auth_origin = _validate_outbound_origin(config.auth_origin)
        self.cookie_secret = (config.cookie_secret or config.secret_key).encode("utf-8")
        self._cookie_key_v3 = _hkdf_sha256(
            self.cookie_secret,
            b"23pass:session:v3py:salt",
            b"23pass:session:v3py:hmac-sha256",
            32,
        )
        self._opener = opener
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._geo_lock = threading.Lock()
        self._geo_cache: "OrderedDict[str, Tuple[str, Optional[int], bool, float]]" = OrderedDict()
        self._geo_negative_cache: "OrderedDict[str, float]" = OrderedDict()
        self._geo_inflight: Dict[str, threading.Event] = {}
        self._policy: Optional[Dict[str, Any]] = None
        self._compiled_policy_id: Optional[int] = None
        self._compiled_au_vpn_asns: FrozenSet[int] = frozenset()
        self._compiled_ip_allowlist: Tuple[FrozenSet[str], Tuple[Any, ...]] = (frozenset(), ())
        self._set_policy_unlocked(config.fallback_policy)
        self._etag: Optional[str] = None
        self._fetched_at: float = time.time() if (config.local_only and config.fallback_policy) else 0.0
        self._sync_failures: int = 0
        self._next_sync_retry_at: float = 0.0
        self._report_metrics_enabled: bool = (
            bool(config.report_metrics)
            and not bool(config.local_only)
            and bool(str(config.secret_key or "").strip())
        )
        self._metrics_lock = threading.Lock()
        self._metrics_routes: Dict[str, Dict[str, Any]] = {}
        self._metrics_geos: Dict[str, Dict[str, Any]] = {}
        self._metrics_pending_events: int = 0
        self._metrics_last_flush_at: float = time.monotonic()
        self._metrics_flushing: bool = False

    def _set_policy_unlocked(self, policy: Optional[Dict[str, Any]]) -> None:
        self._policy = policy
        if isinstance(policy, dict):
            self._compiled_policy_id = id(policy)
            raw_asns = policy.get("au_vpn_asns") or []
            parsed_asns: List[int] = []
            for x in raw_asns:
                try:
                    parsed_asns.append(int(x))
                except (TypeError, ValueError):
                    continue
            self._compiled_au_vpn_asns = frozenset(parsed_asns)
            self._compiled_ip_allowlist = _compile_ip_allowlist(list(policy.get("ip_allowlist") or []))
        else:
            self._compiled_policy_id = None
            self._compiled_au_vpn_asns = frozenset()
            self._compiled_ip_allowlist = (frozenset(), ())

    def _get_compiled_policy_helpers(
        self, policy: Dict[str, Any]
    ) -> Tuple[FrozenSet[int], Tuple[FrozenSet[str], Tuple[Any, ...]]]:
        if id(policy) == self._compiled_policy_id:
            return self._compiled_au_vpn_asns, self._compiled_ip_allowlist
        asns = frozenset(int(x) for x in (policy.get("au_vpn_asns") or []))
        allowlist = _compile_ip_allowlist(list(policy.get("ip_allowlist") or []))
        return asns, allowlist

    def _record_geo_negative(self, prefix: str, now: float) -> None:
        self._geo_negative_cache[prefix] = now + _GEO_NEGATIVE_TTL_SECONDS
        self._geo_negative_cache.move_to_end(prefix)
        while len(self._geo_negative_cache) > _GEO_NEGATIVE_MAX_ENTRIES:
            self._geo_negative_cache.popitem(last=False)

    def _lookup_edge_geo(
        self,
        prefix: str,
        policy: Dict[str, Any],
    ) -> Optional[Tuple[str, Optional[int], bool]]:
        geo_token = str(policy.get("geo_token") or "").strip()
        if not geo_token:
            return None

        now = time.time()
        inflight_wait: Optional[threading.Event] = None
        own_event: Optional[threading.Event] = None
        with self._geo_lock:
            cached = self._geo_cache.get(prefix)
            if cached is not None:
                if cached[3] > now:
                    self._geo_cache.move_to_end(prefix)
                    return cached[0], cached[1], cached[2]
                del self._geo_cache[prefix]

            neg_exp = self._geo_negative_cache.get(prefix)
            if neg_exp is not None:
                if neg_exp > now:
                    self._geo_negative_cache.move_to_end(prefix)
                    return None
                del self._geo_negative_cache[prefix]

            existing_evt = self._geo_inflight.get(prefix)
            if existing_evt is not None:
                inflight_wait = existing_evt
            else:
                own_event = threading.Event()
                self._geo_inflight[prefix] = own_event

        if inflight_wait is not None:
            inflight_wait.wait(timeout=max(0.2, float(self.config.geo_lookup_timeout_seconds) + 0.25))
            now2 = time.time()
            with self._geo_lock:
                cached2 = self._geo_cache.get(prefix)
                if cached2 is not None and cached2[3] > now2:
                    self._geo_cache.move_to_end(prefix)
                    return cached2[0], cached2[1], cached2[2]
            return None

        try:
            try:
                origin = _validate_outbound_origin(str(policy.get("auth_origin") or self.auth_origin))
            except ValueError:
                with self._geo_lock:
                    self._record_geo_negative(prefix, time.time())
                return None
            body = json.dumps({"prefix": prefix}).encode("utf-8")
            req = urllib.request.Request(
                f"{origin}/api/v1/geo",
                data=body,
                headers={
                    "Authorization": f"Bearer {geo_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            do_open = self._opener or _SAFE_URL_OPENER.open
            try:
                with do_open(req, timeout=self.config.geo_lookup_timeout_seconds) as resp:
                    status = getattr(resp, "status", 200)
                    if status != 200:
                        with self._geo_lock:
                            self._record_geo_negative(prefix, time.time())
                        return None
                    data = json.loads(resp.read().decode("utf-8"))
            except Exception:
                with self._geo_lock:
                    self._record_geo_negative(prefix, time.time())
                return None

            if not isinstance(data, dict):
                with self._geo_lock:
                    self._record_geo_negative(prefix, time.time())
                return None
            country = _read_valid_iso_country(data.get("country")) or "XX"
            raw_asn = data.get("asn")
            asn: Optional[int] = (
                raw_asn
                if isinstance(raw_asn, int) and raw_asn > 0
                else _parse_positive_int(str(raw_asn) if raw_asn is not None else None)
            )
            is_au_vpn = bool(data.get("is_au_vpn", False))

            ttl = max(1, int(self.config.geo_cache_ttl_seconds))
            max_entries = max(16, int(self.config.geo_cache_max_entries))
            with self._geo_lock:
                self._geo_negative_cache.pop(prefix, None)
                self._geo_cache[prefix] = (country, asn, is_au_vpn, time.time() + ttl)
                self._geo_cache.move_to_end(prefix)
                while len(self._geo_cache) > max_entries:
                    self._geo_cache.popitem(last=False)

            return country, asn, is_au_vpn
        finally:
            if own_event is not None:
                with self._geo_lock:
                    if self._geo_inflight.get(prefix) is own_event:
                        del self._geo_inflight[prefix]
                own_event.set()

    def _sign_cookie(self, claims: Dict[str, Any]) -> str:
        raw = json.dumps(claims, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._cookie_key_v3, f"v3py.{b64}".encode("ascii"), hashlib.sha256).hexdigest()
        return f"v3py.{b64}.{sig}"

    def _verify_cookie(self, value: str, expected_host: str) -> Optional[Dict[str, Any]]:
        parts = value.split(".")
        if len(parts) != 3 or parts[0] not in ("v3py", "v2py"):
            return None
        ver, b64, sig = parts
        if not b64 or not sig:
            return None
        if ver == "v3py":
            expected_sig = hmac.new(
                self._cookie_key_v3, f"v3py.{b64}".encode("ascii"), hashlib.sha256
            ).hexdigest()
        else:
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
        if claims.get("token_use") in ("callback", "sdk_action"):
            return None
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        if claims.get("aud") != expected_host:
            return None
        lane = claims.get("lane")
        if lane not in _INTERACTIVE_SESSION_LANES and lane not in _BREAK_GLASS_SESSION_LANES:
            return None
        if lane in _BREAK_GLASS_SESSION_LANES:
            routes = claims.get("allowed_routes")
            if not isinstance(routes, list) or not any(isinstance(r, str) and r.startswith("/") for r in routes):
                return None
            if int(claims.get("exp", 0)) - int(claims.get("iat", 0)) > 86460:
                return None
        strength = claims.get("strength")
        if lane in _LITE_SESSION_LANES and strength is not None and strength != "lite":
            return None
        return claims

    def _is_valid_policy_document(self, data: Any) -> bool:
        if not isinstance(data, dict):
            return False
        raw_origin = data.get("auth_origin")
        if raw_origin is not None:
            if not isinstance(raw_origin, str):
                return False
            try:
                _validate_outbound_origin(raw_origin)
            except ValueError:
                return False
        raw_host = data.get("hostname")
        if raw_host is not None and (not isinstance(raw_host, str) or not _is_safe_host_header(raw_host.strip())):
            return False
        raw_routes = data.get("protected_routes")
        if raw_routes is not None and not isinstance(raw_routes, list):
            return False
        return True

    def _fetch_policy_network(self) -> Optional[Dict[str, Any]]:
        etag = self._etag
        headers = {
            "Authorization": f"Bearer {self.config.secret_key}",
            "Accept": "application/json",
            "X-23Pass-SDK": f"{SDK_NAME}/{SDK_VERSION}",
        }
        if etag:
            headers["If-None-Match"] = etag
        req = urllib.request.Request(f"{self.auth_origin}/api/v1/policy", headers=headers, method="GET")
        do_open = self._opener or _SAFE_URL_OPENER.open
        try:
            with do_open(req, timeout=self.config.timeout_seconds) as resp:
                status = getattr(resp, "status", 200)
                if status == 304 and self._policy:
                    with self._lock:
                        self._fetched_at = time.time()
                        self._sync_failures = 0
                        self._next_sync_retry_at = 0.0
                    return self._policy
                data = json.loads(resp.read().decode("utf-8"))
                if self._is_valid_policy_document(data):
                    new_etag = resp.headers.get("ETag") if hasattr(resp, "headers") else None
                    with self._lock:
                        self._set_policy_unlocked(data)
                        self._etag = new_etag
                        self._fetched_at = time.time()
                        self._sync_failures = 0
                        self._next_sync_retry_at = 0.0
                else:
                    self._record_sync_failure()
        except urllib.error.HTTPError as exc:
            if exc.code == 304 and self._policy:
                with self._lock:
                    self._fetched_at = time.time()
                    self._sync_failures = 0
                    self._next_sync_retry_at = 0.0
            else:
                self._record_sync_failure()
        except Exception:
            # Stale-while-error during 23Pass outage with exponential failure backoff + jitter
            self._record_sync_failure()
        return self._policy

    def _record_sync_failure(self) -> None:
        with self._lock:
            self._sync_failures = min(self._sync_failures + 1, 10)
            exp_delay = min(
                _SYNC_BACKOFF_MAX_SECONDS,
                _SYNC_BACKOFF_BASE_SECONDS * (2 ** (self._sync_failures - 1)),
            )
            jitter = exp_delay * random.uniform(0.0, 0.25)
            self._next_sync_retry_at = time.time() + exp_delay + jitter

    def _run_background_refresh(self) -> None:
        try:
            self._fetch_policy_network()
        finally:
            self._refresh_lock.release()

    def sync_policy(self, force: bool = False) -> Optional[Dict[str, Any]]:
        if self.config.local_only:
            return self._policy
        now = time.time()
        cached_policy = self._policy
        if not force and cached_policy is not None:
            if (now - self._fetched_at) < self.config.policy_sync_interval_seconds:
                return cached_policy
            if now < self._next_sync_retry_at:
                return cached_policy
            # Non-blocking stale-while-revalidate: never stall hot request threads on policy refresh
            if self._refresh_lock.acquire(blocking=False):
                t = threading.Thread(target=self._run_background_refresh, daemon=True)
                t.start()
            return cached_policy

        if not force and now < self._next_sync_retry_at:
            return self._policy

        with self._refresh_lock:
            now = time.time()
            if not force and self._policy is not None:
                if (now - self._fetched_at) < self.config.policy_sync_interval_seconds:
                    return self._policy
                if now < self._next_sync_retry_at:
                    return self._policy
            if not force and now < self._next_sync_retry_at:
                return self._policy
            return self._fetch_policy_network()

    def _handle_signed_probe(
        self,
        lower_headers: Dict[str, str],
        policy: Optional[Dict[str, Any]],
    ) -> Optional[Tuple[int, List[Tuple[str, str]], bytes]]:
        probe_header = (lower_headers.get("x-23pass-probe") or "").strip()
        if not probe_header or not self.config.secret_key:
            return None
        parts = probe_header.split(".")
        if len(parts) != 4 or parts[0] != "v1":
            return None
        ts_raw, nonce, sig_raw = parts[1], parts[2], parts[3]
        if (
            not (ts_raw.isascii() and ts_raw.isdigit())
            or len(ts_raw) < 9
            or len(ts_raw) > 12
            or not _PROBE_NONCE_RE.match(nonce)
            or not _PROBE_SIG_RE.match(sig_raw)
        ):
            return None
        ts_sec = int(ts_raw)
        if abs(int(time.time()) - ts_sec) > _PROBE_MAX_CLOCK_SKEW_SECONDS:
            return None
        expected_req_sig = base64.urlsafe_b64encode(
            hmac.new(
                self.config.secret_key.encode("utf-8"),
                f"23pass-probe:v1:req:{ts_sec}:{nonce}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii").rstrip("=")
        if not hmac.compare_digest(expected_req_sig, sig_raw):
            return None

        mode = str(policy.get("mode", "enforce")) if isinstance(policy, dict) else "unknown"
        policy_etag = self._etag or ""
        proof = base64.urlsafe_b64encode(
            hmac.new(
                self.config.secret_key.encode("utf-8"),
                f"23pass-probe:v1:res:{ts_sec}:{nonce}:{self.config.site_key}:{mode}:{policy_etag}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii").rstrip("=")

        protected_routes = policy.get("protected_routes") if isinstance(policy, dict) else None
        payload = {
            "ok": True,
            "probe_version": 1,
            "nonce": nonce,
            "sdk": SDK_NAME,
            "sdk_version": SDK_VERSION,
            "site_key": self.config.site_key,
            "hostname": str(policy.get("hostname", "")) if isinstance(policy, dict) else "",
            "status": str(policy.get("status", "active")) if isinstance(policy, dict) else "policy_unavailable",
            "mode": mode,
            "route_strategy": policy.get("route_strategy") if isinstance(policy, dict) else None,
            "protected_routes_count": len(protected_routes) if isinstance(protected_routes, list) else 0,
            "gate_policy": policy.get("gate_policy") if isinstance(policy, dict) else None,
            "policy_etag": self._etag,
            "policy_synced": bool(isinstance(policy, dict) and self._fetched_at > 0),
            "local_only": bool(self.config.local_only),
            "trusted_geo_provider": (self.config.trusted_geo_provider or "auto").strip().lower(),
            "geo_lookup_enabled": bool(
                self.config.geo_lookup
                and not self.config.local_only
                and isinstance(policy, dict)
                and policy.get("geo_token")
            ),
            "proof": proof,
        }
        return (
            200,
            [("content-type", "application/json"), ("cache-control", "no-store")],
            json.dumps(payload).encode("utf-8"),
        )

    def flush_metrics(self) -> None:
        """Flushes any buffered Route Guard route/geo metrics to `POST /api/v1/metrics` (fail-silent)."""
        if not self._report_metrics_enabled:
            return
        with self._metrics_lock:
            if self._metrics_flushing or (not self._metrics_routes and not self._metrics_geos):
                return
            self._metrics_flushing = True
            routes_batch = list(self._metrics_routes.values())
            geos_batch = list(self._metrics_geos.values())
            self._metrics_routes.clear()
            self._metrics_geos.clear()
            self._metrics_pending_events = 0
            self._metrics_last_flush_at = time.monotonic()

        try:
            with self._lock:
                policy_origin = (
                    str(self._policy.get("auth_origin") or "").strip()
                    if isinstance(self._policy, dict)
                    else ""
                )
            target_origin = self.auth_origin
            if policy_origin:
                try:
                    target_origin = _validate_outbound_origin(policy_origin)
                except ValueError:
                    target_origin = self.auth_origin
            payload = json.dumps(
                {
                    "source": "python-sdk",
                    "routes": routes_batch,
                    "geos": geos_batch,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{target_origin}/api/v1/metrics",
                data=payload,
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.config.secret_key}",
                    "Content-Type": "application/json",
                    "X-23Pass-SDK": f"{SDK_NAME}/{SDK_VERSION}",
                    "User-Agent": f"{SDK_NAME}/{SDK_VERSION}",
                },
            )
            timeout = max(0.25, float(self.config.metrics_timeout_seconds))
            if self._opener is not None:
                resp = self._opener(req, timeout=timeout)
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    close_fn()
            else:
                with _SAFE_URL_OPENER.open(req, timeout=timeout) as resp:
                    resp.read(256)
        except Exception:
            # Strictly fail-silent: telemetry transport failures must never affect application traffic.
            pass
        finally:
            with self._metrics_lock:
                self._metrics_flushing = False

    def _record_evaluation_metric(
        self,
        ctx: Optional[Pass23RequestContext],
        resp: Optional[Tuple[int, List[Tuple[str, str]], bytes]],
        meta: Dict[str, Any],
        duration_ms: int,
    ) -> None:
        if not self._report_metrics_enabled or meta.get("skip"):
            return

        visitors = 0
        blocks_total = 0
        blocks_redirect = 0
        blocks_api = 0
        monitor_would_block = 0
        verified_passes = 0
        domestic_fastpath = 0
        bypass_passes = 0
        callback_redeemed = 0
        fail_open_passes = 0
        edge_errors = 0
        reason: Optional[str] = None

        if meta.get("is_callback") and resp is not None:
            status_code = int(resp[0])
            if 200 <= status_code < 400:
                callback_redeemed = 1
            else:
                blocks_total = 1
                blocks_api = 1
                visitors = 1
                reason = "callback_rejected"
        elif ctx is not None:
            dec = ctx.decision
            if dec == "unmatched_passthrough":
                return
            elif dec in ("bypass_path", "ip_allowlist", "verified_bot"):
                bypass_passes = 1
            elif dec in ("verified_cookie", "verified_token", "break_glass_id", "break_glass_unverified"):
                verified_passes = 1
                visitors = 1
            elif dec == "domestic_fastpath":
                domestic_fastpath = 1
                visitors = 1
            elif dec == "monitor_would_gate":
                monitor_would_block = 1
                visitors = 1
                reason = meta.get("reason")
            elif dec == "fail_open":
                fail_open_passes = 1
                visitors = 1
        elif resp is not None:
            status_code = int(resp[0])
            if status_code >= 500:
                edge_errors = 1
            elif status_code == 302:
                blocks_total = 1
                blocks_redirect = 1
                visitors = 1
                reason = meta.get("reason")
            else:
                blocks_total = 1
                blocks_api = 1
                visitors = 1
                reason = meta.get("reason")
        else:
            return

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        bucket_hour = f"{now_iso[:13]}:00:00.000Z"
        clean_duration = min(600_000, max(0, int(duration_ms)))
        raw_pattern = str(meta.get("route_pattern") or "/*")
        route_pattern = re.sub(r"[\r\n\x00-\x1f\x7f]", "", raw_pattern).split("?", 1)[0].split("#", 1)[0].strip()[:120] or "/*"
        raw_country = str(meta.get("country") or "XX").strip().upper()
        country = raw_country if re.fullmatch(r"[A-Z]{2}", raw_country) else "XX"

        r_foreign = 1 if reason == "foreign" else 0
        r_au_vpn = 1 if reason == "au_vpn" else 0
        r_all_traffic = 1 if reason == "all_traffic" else 0
        r_strength = 1 if reason == "insufficient_strength" else 0
        r_callback = 1 if reason == "callback_rejected" else 0
        r_asn_unavail = 1 if reason == "asn_unavailable" else 0
        au_vpn_blocks = r_au_vpn if blocks_total > 0 else 0

        should_flush = False
        with self._metrics_lock:
            route_key = f"{bucket_hour}\0{route_pattern}"
            if route_key not in self._metrics_routes and len(self._metrics_routes) >= 48:
                route_pattern = "/*"
                route_key = f"{bucket_hour}\0{route_pattern}"
            existing_r = self._metrics_routes.get(route_key)
            if existing_r is not None:
                existing_r["total_requests"] += 1
                existing_r["visitors_count"] += visitors
                existing_r["blocks_total"] += blocks_total
                existing_r["blocks_redirect"] += blocks_redirect
                existing_r["blocks_api"] += blocks_api
                existing_r["monitor_would_block"] += monitor_would_block
                existing_r["verified_passes"] += verified_passes
                existing_r["domestic_fastpath"] += domestic_fastpath
                existing_r["bypass_passes"] += bypass_passes
                existing_r["callback_redeemed"] += callback_redeemed
                existing_r["fail_open_passes"] += fail_open_passes
                existing_r["edge_errors"] += edge_errors
                existing_r["reason_foreign"] += r_foreign
                existing_r["reason_au_vpn"] += r_au_vpn
                existing_r["reason_all_traffic"] += r_all_traffic
                existing_r["reason_insufficient_strength"] += r_strength
                existing_r["reason_callback_rejected"] += r_callback
                existing_r["reason_asn_unavailable"] += r_asn_unavail
                existing_r["duration_ms_sum"] += clean_duration
                if clean_duration > existing_r["duration_ms_max"]:
                    existing_r["duration_ms_max"] = clean_duration
                existing_r["duration_ms_count"] += 1
                existing_r["last_seen_at"] = now_iso
            elif len(self._metrics_routes) < 48 or route_pattern == "/*":
                self._metrics_routes[route_key] = {
                    "bucket_hour": bucket_hour,
                    "route_pattern": route_pattern,
                    "total_requests": 1,
                    "visitors_count": visitors,
                    "blocks_total": blocks_total,
                    "blocks_redirect": blocks_redirect,
                    "blocks_api": blocks_api,
                    "monitor_would_block": monitor_would_block,
                    "verified_passes": verified_passes,
                    "domestic_fastpath": domestic_fastpath,
                    "bypass_passes": bypass_passes,
                    "callback_redeemed": callback_redeemed,
                    "fail_open_passes": fail_open_passes,
                    "edge_errors": edge_errors,
                    "reason_foreign": r_foreign,
                    "reason_au_vpn": r_au_vpn,
                    "reason_all_traffic": r_all_traffic,
                    "reason_insufficient_strength": r_strength,
                    "reason_callback_rejected": r_callback,
                    "reason_asn_unavailable": r_asn_unavail,
                    "duration_ms_sum": clean_duration,
                    "duration_ms_max": clean_duration,
                    "duration_ms_count": 1,
                    "last_seen_at": now_iso,
                }

            geo_key = f"{bucket_hour}\0{country}"
            if geo_key not in self._metrics_geos and len(self._metrics_geos) >= 48:
                country = "XX"
                geo_key = f"{bucket_hour}\0{country}"
            existing_g = self._metrics_geos.get(geo_key)
            if existing_g is not None:
                existing_g["requests_total"] += 1
                existing_g["visitors_count"] += visitors
                existing_g["blocks_total"] += blocks_total
                existing_g["monitor_would_block"] += monitor_would_block
                existing_g["verified_passes"] += verified_passes
                existing_g["domestic_fastpath"] += domestic_fastpath
                existing_g["au_vpn_blocks"] += au_vpn_blocks
                existing_g["fail_open_passes"] += fail_open_passes
            elif len(self._metrics_geos) < 48 or country == "XX":
                self._metrics_geos[geo_key] = {
                    "bucket_hour": bucket_hour,
                    "country": country,
                    "requests_total": 1,
                    "visitors_count": visitors,
                    "blocks_total": blocks_total,
                    "monitor_would_block": monitor_would_block,
                    "verified_passes": verified_passes,
                    "domestic_fastpath": domestic_fastpath,
                    "au_vpn_blocks": au_vpn_blocks,
                    "fail_open_passes": fail_open_passes,
                }

            self._metrics_pending_events += 1
            threshold = max(1, int(self.config.metrics_flush_threshold))
            interval = max(0.0, float(self.config.metrics_flush_interval_seconds))
            if not self._metrics_flushing and (
                self._metrics_pending_events >= threshold
                or (interval == 0.0)
                or (time.monotonic() - self._metrics_last_flush_at >= interval)
            ):
                should_flush = True

        if should_flush:
            t = threading.Thread(target=self.flush_metrics, name="pass23-metrics-flush", daemon=True)
            t.start()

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
        peer_ip: Optional[str] = None,
        raw_path: Optional[str] = None,
    ) -> Tuple[Optional[Pass23RequestContext], Optional[Tuple[int, List[Tuple[str, str]], bytes]]]:
        started = time.monotonic()
        meta: Dict[str, Any] = {
            "route_pattern": "/*",
            "country": "XX",
            "reason": None,
            "skip": False,
            "is_callback": False,
        }
        ctx, resp = self._evaluate_internal(
            method=method,
            path=path,
            query_string=query_string,
            scheme=scheme,
            host=host,
            headers=headers,
            body_bytes=body_bytes,
            peer_ip=peer_ip,
            raw_path=raw_path,
            meta=meta,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        self._record_evaluation_metric(ctx, resp, meta, duration_ms)
        return ctx, resp

    def _evaluate_internal(
        self,
        *,
        method: str,
        path: str,
        query_string: str,
        scheme: str,
        host: str,
        headers: Dict[str, str],
        body_bytes: bytes,
        peer_ip: Optional[str],
        raw_path: Optional[str],
        meta: Dict[str, Any],
    ) -> Tuple[Optional[Pass23RequestContext], Optional[Tuple[int, List[Tuple[str, str]], bytes]]]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        policy = self.sync_policy(force=False)
        canonical = canonicalize_pathname(path)
        raw_path_is_suspicious = has_suspicious_raw_path_syntax(path) or (
            raw_path is not None and has_suspicious_raw_path_syntax(raw_path)
        )

        # Authenticated 23Pass integration probe (unauthenticated/invalid probes silently fall through)
        if method.upper() == "GET" and canonical == CALLBACK_PATH:
            probe_resp = self._handle_signed_probe(lower_headers, policy)
            if probe_resp is not None:
                meta["skip"] = True
                return None, probe_resp

        fail_open = (
            self.config.fail_open
            if self.config.fail_open is not None
            else bool((policy or {}).get("fail_open", False))
        )
        provider = (self.config.trusted_geo_provider or "auto").strip().lower()
        country, asns, geo_conflict, used_dev_geo = _extract_client_geo(
            lower_headers,
            self.config.allow_insecure_local_cookie,
            provider,
        )
        meta["country"] = country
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

        if policy.get("status") == "disabled":
            meta["skip"] = True
            return Pass23RequestContext(False, "unmatched_passthrough", country, asn, "disabled"), None

        # Dedicated callback redemption
        if canonical == CALLBACK_PATH:
            meta["is_callback"] = True
            meta["route_pattern"] = CALLBACK_PATH
            qs = urllib.parse.parse_qs(query_string)
            token = (qs.get("pass_token") or [""])[0].strip()
            next_path = (qs.get("next") or ["/"])[0].strip()
            cb_retry = ""
            if method.upper() == "POST" and body_bytes:
                ct = lower_headers.get("content-type", "").lower()
                if "application/x-www-form-urlencoded" in ct:
                    form = urllib.parse.parse_qs(body_bytes.decode("utf-8", errors="ignore"))
                    token = (form.get("pass_token") or [token])[0].strip()
                    next_path = (form.get("next") or [next_path])[0].strip()
                    cb_retry = (form.get("cb_retry") or [""])[0].strip()
                elif "application/json" in ct:
                    try:
                        jbody = json.loads(body_bytes.decode("utf-8"))
                        token = str(jbody.get("pass_token") or token).strip()
                        next_path = str(jbody.get("next") or next_path).strip()
                    except Exception:
                        pass
            next_path = _sanitize_next_path(next_path)

            accept_hdr = lower_headers.get("accept", "").lower()
            token_mode_hdr = lower_headers.get("x-23pass-token-mode", "").strip().lower()
            wants_token_json = token_mode_hdr in ("header", "token", "json") or (
                "application/json" in accept_hdr and "text/html" not in accept_hdr
            )
            req_ct = lower_headers.get("content-type", "").lower()
            is_html_browser_nav = (
                not wants_token_json
                and "application/json" not in req_ct
                and _is_html_browser_callback_nav(lower_headers)
            )

            is_local_cb = self.config.allow_insecure_local_cookie or (
                eff_scheme == "http"
                and _is_local_hostname(eff_host)
                and _is_local_hostname(expected_host)
            )
            cb_cookies = _parse_cookie_header(lower_headers.get("cookie", ""))
            raw_state_cookie = cb_cookies.get(CALLBACK_STATE_COOKIE_NAME)
            if raw_state_cookie is None and is_local_cb:
                raw_state_cookie = cb_cookies.get(DEV_CALLBACK_STATE_COOKIE_NAME)
            state_clear_headers: List[Tuple[str, str]] = []
            if CALLBACK_STATE_COOKIE_NAME in cb_cookies:
                state_clear_headers.append(
                    (
                        "set-cookie",
                        f"{CALLBACK_STATE_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=None; Secure",
                    )
                )
            if DEV_CALLBACK_STATE_COOKIE_NAME in cb_cookies:
                state_clear_headers.append(
                    (
                        "set-cookie",
                        f"{DEV_CALLBACK_STATE_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
                    )
                )
            if raw_state_cookie is not None:
                if not _verify_callback_state_cookie(raw_state_cookie, self.cookie_secret, expected_host):
                    return None, _build_callback_state_error_response(
                        code="invalid_callback_state",
                        error="Invalid or expired callback state cookie",
                        next_path=next_path,
                        expected_host=expected_host,
                        is_html_browser=is_html_browser_nav,
                        extra_headers=state_clear_headers,
                    )

            sec_fetch_site = lower_headers.get("sec-fetch-site", "").strip().lower()
            raw_origin_hdr = lower_headers.get("origin", "").strip()
            norm_origin = _normalize_origin_header(raw_origin_hdr)
            canonical_cb_scheme = "http" if (is_local_cb and eff_scheme == "http") else "https"
            expected_site_origin = f"{canonical_cb_scheme}://{_normalize_hostname(expected_host)}"
            origin_matches = norm_origin is not None and norm_origin == expected_site_origin
            origin_mismatch = bool(raw_origin_hdr) and not origin_matches
            is_same_origin_json_post = (
                method.upper() == "POST"
                and "application/json" in req_ct
                and not origin_mismatch
                and (sec_fetch_site == "same-origin" or (sec_fetch_site == "" and origin_matches))
            )
            missing_required_state_cookie = (
                self.config.require_callback_state
                and not wants_token_json
                and not is_same_origin_json_post
                and raw_state_cookie is None
            )
            can_attempt_same_origin_retry = (
                missing_required_state_cookie
                and method.upper() == "POST"
                and "application/x-www-form-urlencoded" in req_ct
                and is_html_browser_nav
                and sec_fetch_site != "same-origin"
                and cb_retry != "1"
                and _is_compact_jwt_syntax(token)
            )
            if (
                can_attempt_same_origin_retry
                and (_peek_unverified_jwt_lane(token) or "") not in _BREAK_GLASS_SESSION_LANES
            ):
                meta["skip"] = True
                return None, _build_same_origin_callback_retry_response(token, next_path)

            # Fail closed on missing callback state BEFORE calling /api/v1/verify for real JWT tokens
            # so unauthenticated requests never prematurely consume a victim's single-use JTI.
            if (
                missing_required_state_cookie
                and _is_compact_jwt_syntax(token)
                and (_peek_unverified_jwt_lane(token) or "") not in _BREAK_GLASS_SESSION_LANES
            ):
                return None, _build_callback_state_error_response(
                    code="missing_callback_state",
                    error="Missing required callback state cookie (restart verification from the protected site)",
                    next_path=next_path,
                    expected_host=expected_host,
                    is_html_browser=is_html_browser_nav,
                )

            cb_client_ip_info = _resolve_trusted_client_ip(
                lower_headers,
                peer_ip,
                provider,
                self.config.trust_forwarded_headers_without_peer_ip,
            )
            res = verify_token(
                token=token,
                secret_key=self.config.secret_key,
                auth_origin=self.auth_origin,
                ip=cb_client_ip_info[0] if cb_client_ip_info is not None else None,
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
            is_break_glass = res.kyc_lane in _BREAK_GLASS_SESSION_LANES
            if missing_required_state_cookie and not is_break_glass:
                return None, _build_callback_state_error_response(
                    code="missing_callback_state",
                    error="Missing required callback state cookie (restart verification from the protected site)",
                    next_path=next_path,
                    expected_host=expected_host,
                    is_html_browser=is_html_browser_nav,
                )
            if (res.kyc_lane not in _INTERACTIVE_SESSION_LANES and not is_break_glass) or res.token_use == "sdk_action":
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

            if is_break_glass:
                if (
                    res.session_max_age is None
                    or res.session_max_age < 60
                    or res.session_max_age > 86400
                    or not res.allowed_routes
                ):
                    return None, (
                        403,
                        [("content-type", "application/json"), ("cache-control", "no-store")],
                        json.dumps(
                            {
                                "error": "Break-glass handoff token missing valid session_max_age or allowed_routes",
                                "code": "invalid_break_glass_claims",
                            }
                        ).encode("utf-8"),
                    )

            raw_configured_days = (
                self.config.session_days
                if self.config.session_days is not None
                else policy.get("session_ttl_days", 30)
            )
            configured_days = max(0, min(90, int(raw_configured_days)))
            is_action_only = (not is_break_glass) and configured_days == 0
            action_ttl = max(
                MIN_ACTION_SESSION_TTL_SECONDS,
                min(MAX_ACTION_SESSION_TTL_SECONDS, int(self.config.action_session_ttl_seconds)),
            )
            default_max_age = action_ttl if is_action_only else max(1, configured_days) * 86400
            max_age = (
                max(60, min(86400, int(res.session_max_age)))
                if is_break_glass and res.session_max_age is not None
                else (
                    min(default_max_age, int(res.session_max_age))
                    if res.session_max_age is not None and res.session_max_age >= 60
                    else default_max_age
                )
            )
            session_strength = (
                "lite"
                if res.kyc_lane in _LITE_SESSION_LANES
                else (
                    "strong"
                    if res.kyc_lane == "strong_id_sms_bank"
                    else _normalize_strength(res.kyc_strength, "standard")
                )
            )
            cb_country = country
            cb_geo_conflict = geo_conflict
            cb_asns = list(asns)
            cb_edge_is_au_vpn = (
                not used_dev_geo
                and provider in ("cloudflare", "auto")
                and lower_headers.get("x-23pass-cf-au-vpn", "").strip() == "1"
            )
            cb_block_au_vpns = bool(policy.get("block_au_vpns", True))
            cb_public_prefix = (
                cb_client_ip_info[1]
                if (cb_client_ip_info is not None and not cb_client_ip_info[2])
                else None
            )
            cb_geo_lookup_enabled = (
                self.config.geo_lookup
                and not self.config.local_only
                and bool(str(policy.get("geo_token") or "").strip())
            )
            cb_is_pinned_cdn = provider in ("cloudflare", "vercel", "cloudfront", "gcp")
            cb_edge_geo_confirmed = False
            if (
                cb_geo_lookup_enabled
                and not used_dev_geo
                and provider != "none"
                and cb_public_prefix is not None
                and (
                    provider in ("edge", "auto")
                    or (
                        cb_is_pinned_cdn
                        and cb_country == "AU"
                        and cb_block_au_vpns
                        and not cb_edge_is_au_vpn
                    )
                )
            ):
                cb_edge_hit = self._lookup_edge_geo(cb_public_prefix, policy)
                if cb_edge_hit is not None:
                    cb_edge_geo_confirmed = True
                    e_country, e_asn, e_vpn = cb_edge_hit
                    if provider in ("edge", "auto"):
                        cb_country = e_country
                        cb_geo_conflict = False
                        cb_asns = []
                    if e_asn is not None and e_asn not in cb_asns:
                        cb_asns.append(e_asn)
                    cb_edge_is_au_vpn = cb_edge_is_au_vpn or e_vpn
                elif provider in ("edge", "auto"):
                    cb_country = "XX"
            if (
                provider == "auto"
                and not used_dev_geo
                and not cb_edge_geo_confirmed
                and cb_country == "AU"
            ):
                cb_country = "XX"
            cb_au_vpn_asns, _ = self._get_compiled_policy_helpers(policy)
            cb_is_au_vpn = cb_country == "AU" and cb_block_au_vpns and (
                cb_edge_is_au_vpn or any(a in cb_au_vpn_asns for a in cb_asns)
            )
            if not isinstance(res.user_id, str) or not res.user_id.strip():
                return None, _build_callback_state_error_response(
                    code="missing_user_id",
                    error="Verification response did not contain a valid user identifier.",
                    next_path=next_path,
                    expected_host=expected_host,
                    is_html_browser=is_html_browser_nav,
                )
            now_ts = int(time.time())
            cookie_payload: Dict[str, Any] = {
                "sub": res.user_id.strip(),
                "aud": expected_host,
                "country": res.country or "AU",
                "lane": res.kyc_lane,
                "strength": session_strength,
                "token_use": "session",
                "iat": now_ts,
                "exp": now_ts + max_age,
            }
            if res.hardware_key_verified is True:
                cookie_payload["hwk"] = True
            if res.records_match_status and res.kyc_lane != "break_glass_unverified":
                cookie_payload["records_match_status"] = res.records_match_status
            if res.email_policy_hash and res.kyc_lane != "break_glass_unverified":
                cookie_payload["email_policy_hash"] = res.email_policy_hash
            if res.scopes and res.kyc_lane != "break_glass_unverified":
                cookie_payload["scopes"] = list(res.scopes)
            if is_break_glass:
                cookie_payload["session_max_age"] = max_age
                cookie_payload["allowed_routes"] = list(res.allowed_routes or [])
                if res.break_glass_code:
                    cookie_payload["break_glass_code"] = res.break_glass_code
            if not cb_geo_conflict and cb_country and cb_country != "XX" and len(cb_country) == 2:
                cookie_payload["session_country"] = cb_country
                if cb_country == "AU" and cb_is_au_vpn:
                    cookie_payload["session_au_vpn"] = True
            sealed = self._sign_cookie(cookie_payload)
            accept_hdr = lower_headers.get("accept", "").lower()
            token_mode_hdr = lower_headers.get("x-23pass-token-mode", "").strip().lower()
            wants_token_json = token_mode_hdr in ("header", "token", "json") or (
                "application/json" in accept_hdr and "text/html" not in accept_hdr
            )
            if wants_token_json:
                expires_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(cookie_payload["exp"])))
                return None, (
                    200,
                    [("content-type", "application/json"), ("cache-control", "no-store")],
                    json.dumps(
                        {
                            "ok": True,
                            "token_type": "23pass",
                            "header": "X-23Pass-Token",
                            "session_token": sealed,
                            "expires_at": expires_iso,
                            "user_id": cookie_payload["sub"],
                            "kyc_lane": cookie_payload["lane"],
                            "kyc_strength": cookie_payload["strength"],
                            "hardware_key_verified": cookie_payload.get("hwk") is True,
                            "country": cookie_payload.get("session_country") or cookie_payload["country"],
                        }
                    ).encode("utf-8"),
                )
            is_local = self.config.allow_insecure_local_cookie or (
                eff_scheme == "http"
                and _is_local_hostname(eff_host)
                and _is_local_hostname(expected_host)
            )
            cookie_name = DEV_SESSION_COOKIE_NAME if is_local else SESSION_COOKIE_NAME
            cookie_parts = [f"{cookie_name}={sealed}", "Path=/"]
            if not is_action_only:
                cookie_parts.append(f"Max-Age={max_age}")
            cookie_parts.extend(["HttpOnly", "SameSite=Lax"])
            if not is_local:
                cookie_parts.append("Secure")
            cookie = "; ".join(cookie_parts)
            return None, (
                303 if method.upper() == "POST" else 302,
                [
                    ("location", next_path),
                    *state_clear_headers,
                    ("set-cookie", cookie),
                    ("cache-control", "no-store"),
                ],
                b"",
            )

        # Selective route matching across canonical AND uncollapsed raw/decoded path variants (MED-08)
        matched_rule: Optional[Dict[str, Any]] = None
        if policy.get("route_strategy", "protect_listed") == "protect_listed":
            protected_match_paths = _build_protected_route_match_paths(path, canonical, raw_path)
            matched_rules: List[Dict[str, Any]] = []
            for rule in policy.get("protected_routes") or []:
                methods = [m.upper() for m in (rule.get("methods") or [])]
                if methods and method.upper() not in methods:
                    continue
                rule_pattern = str(rule.get("pattern", ""))
                if any(_match_pattern(cand_p, rule_pattern) for cand_p in protected_match_paths):
                    matched_rules.append(rule)
            if not matched_rules:
                return Pass23RequestContext(False, "unmatched_passthrough", country, asn, "public"), None
            matched_rule = _merge_protected_route_rules(matched_rules, policy)

        route_label = str(matched_rule.get("pattern")) if matched_rule else "/*"

        if not raw_path_is_suspicious:
            for bp in policy.get("bypass_paths") or []:
                if _match_pattern(canonical, str(bp), case_insensitive=False):
                    return Pass23RequestContext(False, "bypass_path", country, asn, route_label), None

        compiled_au_vpn_asns, compiled_ip_allowlist = self._get_compiled_policy_helpers(policy)
        client_ip_info = _resolve_trusted_client_ip(
            lower_headers,
            peer_ip,
            provider,
            self.config.trust_forwarded_headers_without_peer_ip,
        )
        client_ip = client_ip_info[0] if client_ip_info is not None else None
        if _is_ip_in_compiled_allowlist(client_ip, compiled_ip_allowlist):
            return Pass23RequestContext(False, "ip_allowlist", country, asn, route_label), None

        gate_policy = (matched_rule or {}).get("gate_policy") or policy.get("gate_policy", "foreign_only")
        age_require_id = bool(policy.get("age_require_id", False))
        raw_required_strength = _normalize_strength(
            (matched_rule or {}).get("min_identity_strength") or policy.get("min_identity_strength"),
            "standard",
        )
        base_strength = "standard" if (age_require_id and raw_required_strength == "lite") else raw_required_strength
        required_scopes, required_min_age = _resolve_route_required_scopes(
            policy, matched_rule, age_require_id=age_require_id, base_strength=base_strength
        )
        requires_id_for_scopes = any(
            (_parse_age_scope(s) is not None) or s.startswith("au_state:") or s == "bank:name_matched"
            for s in required_scopes
        )
        required_strength = (
            "standard" if (requires_id_for_scopes and base_strength == "lite") else base_strength
        )
        required_hardware_key = (
            bool(matched_rule.get("require_hardware_key"))
            if (matched_rule is not None and matched_rule.get("require_hardware_key") is not None)
            else bool(policy.get("require_hardware_key", False))
        )
        raw_rule_countries = matched_rule.get("allowed_countries") if matched_rule is not None else None
        raw_site_countries = policy.get("allowed_countries")
        # HIGH-09: Honor explicit empty lists [] from disjoint overlapping rules as fail-closed deny-all.
        if isinstance(raw_rule_countries, list):
            effective_allowed_countries = [
                str(c).strip().upper() for c in raw_rule_countries if isinstance(c, str) and c.strip()
            ]
        elif isinstance(raw_site_countries, list):
            effective_allowed_countries = [
                str(c).strip().upper() for c in raw_site_countries if isinstance(c, str) and c.strip()
            ]
        else:
            effective_allowed_countries = ["AU"]

        raw_rule_physical = (
            matched_rule.get("allowed_physical_countries") if matched_rule is not None else None
        )
        raw_site_physical = policy.get("allowed_physical_countries")
        if isinstance(raw_rule_physical, list):
            effective_allowed_physical_countries = [
                str(c).strip().upper() for c in raw_rule_physical if isinstance(c, str) and c.strip()
            ]
        elif isinstance(raw_site_physical, list):
            effective_allowed_physical_countries = [
                str(c).strip().upper() for c in raw_site_physical if isinstance(c, str) and c.strip()
            ]
        else:
            effective_allowed_physical_countries = ["*"]

        if matched_rule is not None and "email_policy_hash" in matched_rule:
            raw_eh = matched_rule.get("email_policy_hash")
        else:
            raw_eh = policy.get("email_policy_hash")
        effective_email_policy_hash: Optional[str] = (
            raw_eh.strip() if isinstance(raw_eh, str) and raw_eh.strip() else None
        )
        effective_biometric_only = (
            bool(matched_rule.get("biometric_only"))
            if (matched_rule is not None and matched_rule.get("biometric_only") is not None)
            else bool(policy.get("biometric_only", False))
        )
        effective_required_strength = (
            "standard" if (effective_biometric_only and required_strength == "lite") else required_strength
        )

        # Authoritative Cloudflare-edge /api/v1/geo lookup (cached by /24 or /48 prefix)
        resolved_country = country
        resolved_geo_conflict = geo_conflict
        resolved_asns = list(asns)
        edge_is_au_vpn = (
            not used_dev_geo
            and provider in ("cloudflare", "auto")
            and lower_headers.get("x-23pass-cf-au-vpn", "").strip() == "1"
        )
        geo_lookup_failed_closed = False
        edge_geo_lookup_errored = False
        block_au_vpns = bool(policy.get("block_au_vpns", True))
        is_pinned_cdn = provider in ("cloudflare", "vercel", "cloudfront", "gcp")
        geo_lookup_enabled = (
            self.config.geo_lookup
            and not self.config.local_only
            and bool(str(policy.get("geo_token") or "").strip())
        )
        public_prefix = client_ip_info[1] if (client_ip_info is not None and not client_ip_info[2]) else None
        edge_geo_confirmed = False
        needs_edge_lookup = (
            geo_lookup_enabled
            and not used_dev_geo
            and provider != "none"
            and public_prefix is not None
            and (
                provider in ("edge", "auto")
                or (
                    is_pinned_cdn
                    and resolved_country == "AU"
                    and block_au_vpns
                    and not edge_is_au_vpn
                )
            )
        )
        if needs_edge_lookup and public_prefix is not None:
            edge_hit = self._lookup_edge_geo(public_prefix, policy)
            if edge_hit is not None:
                edge_geo_confirmed = True
                edge_country, edge_asn, edge_vpn = edge_hit
                if provider in ("edge", "auto"):
                    resolved_country = edge_country
                    resolved_geo_conflict = False
                    resolved_asns = []
                if edge_asn is not None and edge_asn not in resolved_asns:
                    resolved_asns.append(edge_asn)
                edge_is_au_vpn = edge_is_au_vpn or edge_vpn
            elif (
                provider in ("edge", "auto")
                or (is_pinned_cdn and self.config.fail_closed_on_geo_lookup_error and not fail_open)
            ):
                resolved_country = "XX"
                geo_lookup_failed_closed = True
                if provider in ("edge", "auto"):
                    edge_geo_lookup_errored = True
        if (
            provider == "auto"
            and not used_dev_geo
            and not edge_geo_confirmed
            and resolved_country == "AU"
        ):
            resolved_country = "XX"
            geo_lookup_failed_closed = True

        au_vpn_asns = compiled_au_vpn_asns
        matched_vpn_asn = next((a for a in resolved_asns if a in au_vpn_asns), None)
        effective_asn = matched_vpn_asn if matched_vpn_asn is not None else (resolved_asns[0] if resolved_asns else None)
        is_au_vpn = resolved_country == "AU" and block_au_vpns and (edge_is_au_vpn or matched_vpn_asn is not None)
        meta["route_pattern"] = route_label
        meta["country"] = resolved_country

        # Check local header token (`X-23Pass-Token` / `Authorization: Bearer v3py.` or `v2py.`) or cookie (<0.1 ms)
        # with identical geo-jump revocation, monotonic strength & hardware-key enforcement
        header_token = lower_headers.get("x-23pass-token", "").strip()
        if not header_token:
            auth_hdr = lower_headers.get("authorization", "").strip()
            if auth_hdr.lower().startswith("bearer "):
                cand = auth_hdr[7:].strip()
                if cand.startswith(("v3py.", "v2py.")):
                    header_token = cand

        cookie_hdr = lower_headers.get("cookie", "")
        if "*" not in effective_allowed_physical_countries:
            phys_ok = (
                not resolved_geo_conflict
                and len(resolved_country) == 2
                and resolved_country.isalpha()
                and resolved_country != "XX"
                and resolved_country in effective_allowed_physical_countries
            )
            if not phys_ok:
                meta["reason"] = "foreign"
                if policy.get("mode") == "monitor":
                    return (
                        Pass23RequestContext(
                            False,
                            "monitor_would_gate",
                            resolved_country,
                            effective_asn,
                            route_label,
                        ),
                        None,
                    )
                return None, (
                    403,
                    [
                        ("content-type", "application/json; charset=utf-8"),
                        ("cache-control", "no-store"),
                        ("x-23pass-block-reason", "physical_country_not_allowed"),
                    ],
                    json.dumps(
                        {
                            "error": "physical_country_not_allowed",
                            "message": f"Physical location ({resolved_country}) is not permitted by this policy.",
                            "allowed_physical_countries": effective_allowed_physical_countries,
                            "country": resolved_country,
                        }
                    ).encode("utf-8"),
                )
        cookies: Dict[str, str] = {}
        for part in cookie_hdr.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                cookies[k.strip()] = v.strip()
        allow_dev_cookie = self.config.allow_insecure_local_cookie or (
            eff_scheme == "http"
            and _is_local_hostname(eff_host)
            and _is_local_hostname(expected_host)
        )
        raw_cookie = cookies.get(SESSION_COOKIE_NAME) or (
            cookies.get(DEV_SESSION_COOKIE_NAME) if allow_dev_cookie else None
        )

        candidates: List[Tuple[str, str]] = []
        if header_token:
            candidates.append((header_token, "verified_token"))
        if raw_cookie:
            candidates.append((raw_cookie, "verified_cookie"))

        revoked_users = policy.get("revoked_users")
        revoked_map = revoked_users if isinstance(revoked_users, dict) else {}
        clear_cookie_headers: List[Tuple[str, str]] = []
        missing_scopes_from_session: List[str] = []
        missing_hardware_key_from_session = False

        for raw_session, decision_label in candidates:
            claims = self._verify_cookie(raw_session, expected_host)
            if claims:
                claim_sub = str(claims.get("sub") or "")
                raw_revoked_at = revoked_map.get(claim_sub) if claim_sub else None
                if isinstance(raw_revoked_at, (int, float)) and int(raw_revoked_at) > 0:
                    claim_iat = int(claims.get("iat") or 0)
                    if claim_iat <= int(raw_revoked_at):
                        if decision_label == "verified_cookie":
                            if SESSION_COOKIE_NAME in cookies:
                                clear_cookie_headers.append(
                                    (
                                        "set-cookie",
                                        f"{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
                                    )
                                )
                            if DEV_SESSION_COOKIE_NAME in cookies:
                                clear_cookie_headers.append(
                                    (
                                        "set-cookie",
                                        f"{DEV_SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
                                    )
                                )
                        continue
                bound_country = str(claims.get("session_country") or claims.get("country") or "AU")
                bound_on_au_vpn = claims.get("session_au_vpn") is True
                # MED-19: Treat Tor ('T1') as a geo-jump when leaving/entering Tor, while
                # allowing legitimate Tor-bound sessions to continue on Tor without looping.
                if (
                    resolved_geo_conflict
                    or (bound_country != "XX" and edge_geo_lookup_errored)
                    or (bound_country != "XX" and bound_country != "T1" and resolved_country == "T1")
                    or (bound_country == "T1" and resolved_country not in ("XX", "T1"))
                ):
                    jumped = True
                elif bound_country == "AU":
                    jumped = (resolved_country not in ("XX", "AU")) or (not bound_on_au_vpn and is_au_vpn)
                else:
                    jumped = (
                        bound_country != "XX"
                        and bound_country != "T1"
                        and resolved_country != "XX"
                        and resolved_country != bound_country
                        and not (resolved_country == "AU" and not is_au_vpn)
                    )
                claim_lane = str(claims.get("lane", "default_id_sms"))
                if claim_lane in _BREAK_GLASS_SESSION_LANES:
                    if jumped or raw_path_is_suspicious:
                        continue
                    raw_allowed = claims.get("allowed_routes")
                    allowed_routes = (
                        [r.strip() for r in raw_allowed if isinstance(r, str) and r.strip().startswith("/")]
                        if isinstance(raw_allowed, list)
                        else []
                    )
                    if not allowed_routes or not any(_match_pattern(canonical, pat) for pat in allowed_routes):
                        continue
                    bg_code = claims.get("break_glass_code")
                    bg_code_str = str(bg_code) if isinstance(bg_code, str) and bg_code.strip() else None
                    if claim_lane == "break_glass_unverified":
                        if required_scopes:
                            missing_scopes_from_session = list(required_scopes)
                            continue
                        return (
                            Pass23RequestContext(
                                verified=False,
                                decision="break_glass_unverified",
                                country=resolved_country if resolved_country != "XX" else str(claims.get("country", "AU")),
                                asn=effective_asn,
                                route=route_label,
                                lane="break_glass_unverified",
                                user_id=str(claims.get("sub", "")),
                                break_glass_code=bg_code_str,
                                clear_cookies=list(clear_cookie_headers),
                            ),
                            None,
                        )
                    raw_claim_scopes = claims.get("scopes")
                    claim_scopes = (
                        [s.strip() for s in raw_claim_scopes if isinstance(s, str) and s.strip()]
                        if isinstance(raw_claim_scopes, list)
                        else []
                    )
                    missing_for_route = _find_missing_scopes(claim_scopes, required_scopes)
                    if missing_for_route:
                        missing_scopes_from_session = missing_for_route
                        continue
                    claim_strength = _normalize_strength(claims.get("strength"), "standard")
                    return (
                        Pass23RequestContext(
                            verified=True,
                            decision="break_glass_id",
                            country=resolved_country if resolved_country != "XX" else str(claims.get("country", "AU")),
                            asn=effective_asn,
                            route=route_label,
                            lane="break_glass_id",
                            strength=claim_strength,
                            scopes=claim_scopes if claim_scopes else None,
                            user_id=str(claims.get("sub", "")),
                            break_glass_code=bg_code_str,
                            clear_cookies=list(clear_cookie_headers),
                        ),
                        None,
                    )

                claim_strength = _infer_claim_strength(claims.get("strength"), claims.get("lane"))
                raw_claim_scopes = claims.get("scopes")
                claim_scopes = (
                    [s.strip() for s in raw_claim_scopes if isinstance(s, str) and s.strip()]
                    if isinstance(raw_claim_scopes, list)
                    else []
                )
                missing_for_route = _find_missing_scopes(claim_scopes, required_scopes)
                if missing_for_route:
                    missing_scopes_from_session = missing_for_route
                claim_hwk = claims.get("hwk") is True
                if required_hardware_key and not claim_hwk:
                    missing_hardware_key_from_session = True
                claim_country = str(claims.get("country") or "AU").strip().upper()
                country_satisfied = (
                    "*" in effective_allowed_countries or claim_country in effective_allowed_countries
                )
                email_policy_satisfied = (
                    not effective_email_policy_hash
                    or (
                        effective_email_policy_hash != CONFLICTING_EMAIL_POLICY_HASH_SENTINEL
                        and claims.get("email_policy_hash") == effective_email_policy_hash
                    )
                )
                raw_rms = claims.get("records_match_status")
                claim_rms = (
                    str(raw_rms)
                    if raw_rms in ("none", "no_match", "close_match", "match")
                    else None
                )
                if (
                    not jumped
                    and _satisfies_strength(claim_strength, effective_required_strength)
                    and (not required_hardware_key or claim_hwk)
                    and country_satisfied
                    and email_policy_satisfied
                    and not missing_for_route
                ):
                    return (
                        Pass23RequestContext(
                            verified=True,
                            decision=decision_label,
                            country=resolved_country if resolved_country != "XX" else str(claims.get("country", "AU")),
                            asn=effective_asn,
                            route=route_label,
                            lane=str(claims.get("lane", "default_id_sms")),
                            strength=claim_strength,
                            records_match_status=claim_rms,
                            hardware_key_verified=claim_hwk,
                            scopes=claim_scopes if claim_scopes else None,
                            user_id=str(claims.get("sub", "")),
                            clear_cookies=list(clear_cookie_headers),
                        ),
                        None,
                    )

        if (
            gate_policy == "foreign_only"
            and not required_scopes
            and not effective_email_policy_hash
            and not resolved_geo_conflict
            and resolved_country == "AU"
            and not is_au_vpn
        ):
            return (
                Pass23RequestContext(
                    False,
                    "domestic_fastpath",
                    "AU",
                    effective_asn,
                    route_label,
                    clear_cookies=list(clear_cookie_headers),
                ),
                None,
            )

        meta["reason"] = (
            "insufficient_strength"
            if (missing_scopes_from_session or required_scopes or missing_hardware_key_from_session)
            else (
                "all_traffic"
                if gate_policy == "all_traffic"
                else (
                    "au_vpn"
                    if is_au_vpn
                    else ("asn_unavailable" if geo_lookup_failed_closed else "foreign")
                )
            )
        )

        if policy.get("mode") == "monitor":
            return (
                Pass23RequestContext(
                    False,
                    "monitor_would_gate",
                    resolved_country,
                    effective_asn,
                    route_label,
                    clear_cookies=list(clear_cookie_headers),
                ),
                None,
            )

        safe_host = re.sub(r"[\r\n\x00-\x1f\x7f]", "", eff_host)
        safe_path = re.sub(r"[\r\n\x00-\x1f\x7f]", "", path)
        safe_qs = re.sub(r"[\r\n\x00-\x1f\x7f]", "", query_string)
        full_url = f"{eff_scheme}://{safe_host}{safe_path}" + (f"?{safe_qs}" if safe_qs else "")
        params_dict: Dict[str, str] = {"return_to": full_url, "site_key": self.config.site_key}
        if resolved_country and resolved_country != "XX":
            params_dict["country"] = resolved_country
        if required_scopes:
            params_dict["required_scopes"] = ",".join(required_scopes)
        if required_hardware_key:
            params_dict["require_hwk"] = "1"
        params_dict["reason"] = (
            "scope_required"
            if (missing_scopes_from_session or required_scopes)
            else (
                "all_traffic"
                if gate_policy == "all_traffic"
                else (
                    "au_vpn"
                    if is_au_vpn
                    else ("geo_unverified" if geo_lookup_failed_closed else "foreign_ip")
                )
            )
        )
        params = urllib.parse.urlencode(params_dict)
        verify_origin = self.auth_origin
        if isinstance(policy.get("auth_origin"), str):
            try:
                verify_origin = _validate_outbound_origin(str(policy["auth_origin"]))
            except ValueError:
                verify_origin = self.auth_origin
        verify_url = f"{verify_origin}/verify?{params}"

        accept = lower_headers.get("accept", "").lower()
        is_nav = method.upper() in ("GET", "HEAD") and "text/html" in accept
        unauth_action = (matched_rule or {}).get("unauth_action", "auto")
        if unauth_action == "redirect" or (unauth_action == "auto" and is_nav):
            cb_state_val = _sign_callback_state_cookie(self.cookie_secret, expected_host)
            state_cookie_name = DEV_CALLBACK_STATE_COOKIE_NAME if allow_dev_cookie else CALLBACK_STATE_COOKIE_NAME
            state_cookie_parts = [
                f"{state_cookie_name}={cb_state_val}",
                "Path=/",
                f"Max-Age={CALLBACK_STATE_TTL_SECONDS}",
                "HttpOnly",
                "SameSite=Lax" if allow_dev_cookie else "SameSite=None",
            ]
            if not allow_dev_cookie:
                state_cookie_parts.append("Secure")
            state_cookie_hdr = ("set-cookie", "; ".join(state_cookie_parts))
            return None, (
                302,
                [("location", verify_url), ("cache-control", "no-store"), *clear_cookie_headers, state_cookie_hdr],
                b"",
            )

        status = 403 if unauth_action == "block_403" else 401
        err_body: Dict[str, Any] = {
            "error": (
                "23pass_hardware_key_required"
                if missing_hardware_key_from_session
                else (
                    "23pass_scope_required"
                    if missing_scopes_from_session
                    else "23pass_verification_required"
                )
            ),
            "verify_url": verify_url,
            "route": route_label,
        }
        if required_hardware_key:
            err_body["require_hardware_key"] = True
        if required_scopes:
            err_body["required_scopes"] = required_scopes
        if required_min_age is not None:
            err_body["required_min_age"] = required_min_age
        if missing_scopes_from_session:
            err_body["missing_scopes"] = missing_scopes_from_session
        return None, (
            status,
            [("content-type", "application/json"), ("cache-control", "no-store"), *clear_cookie_headers],
            json.dumps(err_body).encode("utf-8"),
        )
