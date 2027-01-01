from __future__ import annotations

import base64
import hashlib
import hmac
import html as _html
import ipaddress
import json
import math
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
from datetime import datetime, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple, Union

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    _AESGCM = None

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
_CB_STATE_HASH_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_ALLOWED_OVERRIDE_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
_METHOD_OVERRIDE_HEADERS = (
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
)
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

# #503: Edge TCP RTT & PoP colo stealth-VPN / residential-proxy latency heuristics (matching @23pass/node)
AU_CLOUDFLARE_COLOS: FrozenSet[str] = frozenset(
    {"SYD", "MEL", "BNE", "PER", "ADL", "CBR", "HBA", "DRW", "OOL", "CNS"}
)
TRANS_TASMAN_CLOUDFLARE_COLOS: FrozenSet[str] = frozenset({"AKL", "CHC"})
AU_GEO_SATELLITE_ASNS: FrozenSet[int] = frozenset(
    {38285, 132839, 23974, 133480, 131199, 135262}
)
AU_EDGE_TCP_RTT_ELEVATED_MS = 90
AU_EDGE_TCP_RTT_HIGH_MS = 140


def _parse_bounded_rtt_ms(raw: Any) -> Optional[int]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        num = float(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            num = float(s)
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(num) or num < 0 or num > 60_000:
        return None
    return int(round(num))


def _normalize_edge_colo(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    upper = raw.strip().upper()
    return upper if (len(upper) == 3 and upper.isascii() and upper.isalpha()) else None


def evaluate_edge_latency_anomaly(
    *,
    country: str,
    asn: Optional[int],
    edge_tcp_rtt_ms: Optional[int],
    edge_colo: Optional[str],
) -> Tuple[str, bool]:
    """Classify Cloudflare edge TCP RTT & PoP colo anomalies for AU stealth-VPN detection (#503)."""
    is_au = country == "AU"
    is_geo_sat = asn is not None and asn in AU_GEO_SATELLITE_ASNS
    anomaly = "none"

    if is_au:
        if edge_colo and edge_colo not in AU_CLOUDFLARE_COLOS:
            anomaly = "elevated" if edge_colo in TRANS_TASMAN_CLOUDFLARE_COLOS else "non_au_colo"
        if not is_geo_sat and edge_tcp_rtt_ms is not None:
            if edge_tcp_rtt_ms >= AU_EDGE_TCP_RTT_HIGH_MS:
                if anomaly != "non_au_colo":
                    anomaly = "high_for_au"
            elif edge_tcp_rtt_ms >= AU_EDGE_TCP_RTT_ELEVATED_MS and anomaly == "none":
                anomaly = "elevated"
    elif (
        edge_colo
        and edge_tcp_rtt_ms is not None
        and edge_tcp_rtt_ms >= AU_EDGE_TCP_RTT_HIGH_MS
    ):
        anomaly = "elevated"

    suspected_stealth_vpn = (
        is_au and not is_geo_sat and anomaly in ("non_au_colo", "high_for_au")
    )
    return anomaly, suspected_stealth_vpn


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
        elif req == "verified_human":
            ok = ("verified_human" in granted_set) or ("au_human" in granted_set)
        elif req == "country:AU":
            ok = ("country:AU" in granted_set) or ("au_human" in granted_set)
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
    trust_23pass_worker_headers: bool = False,
) -> Tuple[str, List[int], bool, bool, Optional[int], Optional[str]]:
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
            country_headers: Tuple[str, ...] = (
                ("cf-ipcountry", "x-23pass-cf-country")
                if trust_23pass_worker_headers
                else ("cf-ipcountry",)
            )
        elif provider == "vercel":
            country_headers = ("x-vercel-ip-country",)
        elif provider == "cloudfront":
            country_headers = ("cloudfront-viewer-country",)
        elif provider == "gcp":
            country_headers = ("x-client-geo-country", "x-appengine-country")
        else:
            country_headers = (
                (
                    "cf-ipcountry",
                    "x-23pass-cf-country",
                    "x-vercel-ip-country",
                    "cloudfront-viewer-country",
                    "x-client-geo-country",
                    "x-appengine-country",
                )
                if trust_23pass_worker_headers
                else (
                    "cf-ipcountry",
                    "x-vercel-ip-country",
                    "cloudfront-viewer-country",
                    "x-client-geo-country",
                    "x-appengine-country",
                )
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
            # MED-04: Standard orange-cloud Cloudflare passes client-supplied X-23Pass-CF-ASN straight through;
            # only trust it when explicitly deployed behind an authenticated 23Pass Worker hop.
            asn_headers: Tuple[str, ...] = ("x-23pass-cf-asn",) if trust_23pass_worker_headers else ()
        elif provider in ("vercel", "cloudfront", "gcp"):
            asn_headers = ("x-client-asn",)
        else:
            asn_headers = (
                ("x-23pass-cf-asn", "x-client-asn")
                if trust_23pass_worker_headers
                else ("x-client-asn",)
            )
        for hdr in asn_headers:
            parsed = _parse_positive_int(lower_headers.get(hdr))
            if parsed is not None and parsed not in asns:
                asns.append(parsed)

    dev_tcp_rtt = (
        _parse_bounded_rtt_ms(lower_headers.get("x-23pass-dev-tcp-rtt"))
        if allow_dev_headers
        else None
    )
    cf_tcp_rtt = (
        _parse_bounded_rtt_ms(lower_headers.get("x-23pass-cf-tcp-rtt"))
        if (trust_23pass_worker_headers and provider in ("cloudflare", "auto"))
        else None
    )
    edge_tcp_rtt_ms = dev_tcp_rtt if dev_tcp_rtt is not None else cf_tcp_rtt

    dev_colo = (
        _normalize_edge_colo(lower_headers.get("x-23pass-dev-colo"))
        if allow_dev_headers
        else None
    )
    cf_colo = (
        _normalize_edge_colo(lower_headers.get("x-23pass-cf-colo"))
        if (trust_23pass_worker_headers and provider in ("cloudflare", "auto"))
        else None
    )
    edge_colo = dev_colo if dev_colo is not None else cf_colo

    used_dev = bool(dev_country or dev_asn is not None)
    return country, asns, geo_conflict, used_dev, edge_tcp_rtt_ms, edge_colo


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


def _pick_trusted_hop_from_chain(
    header_val: Optional[str],
    trusted_proxy_hops: int = 1,
) -> Optional[Tuple[str, str, bool]]:
    if not header_val:
        return None
    parts = [p.strip() for p in header_val.split(",") if p.strip()]
    if not parts:
        return None
    hops = max(1, min(10, int(trusted_proxy_hops))) if isinstance(trusted_proxy_hops, int) else 1
    target_idx = max(0, len(parts) - hops)
    return _normalize_ip_to_geo_prefix(parts[target_idx])


def _pick_rightmost_public_from_chain(
    header_val: Optional[str],
    trusted_proxy_hops: int = 1,
) -> Optional[Tuple[str, str, bool]]:
    return _pick_trusted_hop_from_chain(header_val, trusted_proxy_hops)


def _resolve_trusted_client_ip(
    lower_headers: Dict[str, str],
    peer_ip: Optional[str],
    trusted_geo_provider: str,
    trust_forwarded_without_peer_ip: bool = False,
    trusted_proxy_hops: int = 1,
) -> Optional[Tuple[str, str, bool]]:
    provider = (trusted_geo_provider or "auto").strip().lower()
    parsed_peer = _normalize_ip_to_geo_prefix(peer_ip)

    if provider == "cloudflare":
        return (
            _normalize_ip_to_geo_prefix(lower_headers.get("cf-connecting-ip"))
            or parsed_peer
            or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
            or _pick_trusted_hop_from_chain(lower_headers.get("x-forwarded-for"), trusted_proxy_hops)
        )
    if provider == "vercel":
        return (
            _pick_trusted_hop_from_chain(lower_headers.get("x-vercel-forwarded-for"), trusted_proxy_hops)
            or _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
            or _pick_trusted_hop_from_chain(lower_headers.get("x-forwarded-for"), trusted_proxy_hops)
            or parsed_peer
        )
    if provider == "cloudfront":
        return (
            _normalize_ip_to_geo_prefix(lower_headers.get("cloudfront-viewer-address"))
            or _pick_trusted_hop_from_chain(lower_headers.get("x-forwarded-for"), trusted_proxy_hops)
            or parsed_peer
        )
    if provider == "gcp":
        # P17-MED-09: GCP External HTTP(S) LB and Cloud Run set X-Forwarded-For and do NOT
        # strip client-supplied X-Real-IP — never fall back to X-Real-IP on GCP.
        return (
            _pick_trusted_hop_from_chain(lower_headers.get("x-forwarded-for"), trusted_proxy_hops)
            or parsed_peer
        )

    # Unpinned origin ("auto", "edge", "none"): trust direct public peer_ip over client headers
    if parsed_peer is not None:
        if not parsed_peer[2]:
            return parsed_peer
        # P17-MED-09: If X-Forwarded-For is present and non-empty, fail closed to `parsed_peer`
        # when the target hop fails to parse rather than falling back to spoofable X-Real-IP.
        raw_xff = lower_headers.get("x-forwarded-for") or ""
        if raw_xff.strip():
            return _pick_trusted_hop_from_chain(raw_xff, trusted_proxy_hops) or parsed_peer
        real_ip = _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))
        if real_ip is not None:
            return real_ip
        return parsed_peer

    # Fail closed on unpinned origins when no socket peer_ip is available unless explicitly opted in.
    if not trust_forwarded_without_peer_ip:
        return None
    raw_xff = lower_headers.get("x-forwarded-for") or ""
    if raw_xff.strip():
        return _pick_trusted_hop_from_chain(raw_xff, trusted_proxy_hops)
    return _normalize_ip_to_geo_prefix(lower_headers.get("x-real-ip"))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled ({msg})", headers, fp)


_SAFE_URL_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _validate_outbound_origin(raw_origin: str) -> str:
    # P15-LOW-05: Canonical bare-origin validation (parity with WordPress P14-LOW-08).
    # Reject control/whitespace chars, backslashes, userinfo (`@`), non-root paths,
    # query strings, fragments, and invalid ports, then reconstruct `scheme://host[:port]`.
    if not isinstance(raw_origin, str):
        raise ValueError(f"Unsafe 23Pass origin URL (https:// required): {raw_origin!r}")
    cleaned = raw_origin.strip()
    if not cleaned:
        raise ValueError(f"Unsafe 23Pass origin URL (https:// required): {raw_origin!r}")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(f"Unsafe 23Pass origin URL (control/whitespace disallowed): {raw_origin!r}")
    if any(bad in cleaned for bad in ("\\", "?", "#", "@")):
        raise ValueError(f"Unsafe 23Pass origin URL (must be bare origin): {raw_origin!r}")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Unsafe 23Pass origin URL (invalid host/userinfo): {raw_origin!r}")
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"Unsafe 23Pass origin URL (path/query/fragment disallowed): {raw_origin!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Unsafe 23Pass origin URL (invalid port): {raw_origin!r}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Unsafe 23Pass origin URL (invalid port): {raw_origin!r}")
    is_local = host in ("localhost", "127.0.0.1", "::1")
    if scheme != "https" and not (scheme == "http" and is_local):
        raise ValueError(f"Unsafe 23Pass origin URL (https:// required): {raw_origin!r}")
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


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


_UNSAFE_HOST_RE = re.compile(r"[\s/\\?#@\x00-\x1f\x7f]")
_VALID_HOST_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$"
)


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
    if not host or len(host) > 255 or _UNSAFE_HOST_RE.search(host):
        return False
    m = _VALID_HOST_RE.match(host)
    if not m:
        return False
    if m.group(1) is not None:
        port = int(m.group(1))
        if port < 1 or port > 65535:
            return False
    return True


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
    raw_host = (host or "").strip()
    eff_host = (
        raw_host
        if raw_host and _is_safe_host_header(raw_host)
        else (policy_hostname if policy_hostname and _is_safe_host_header(policy_hostname) else "localhost")
    )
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
        matches_policy_exact_or_www = False
        if policy_hostname:
            norm_policy = _normalize_hostname(policy_hostname)
            bare_fwd = norm_fwd[4:] if norm_fwd.startswith("www.") else norm_fwd
            bare_policy = norm_policy[4:] if norm_policy.startswith("www.") else norm_policy
            matches_policy_exact_or_www = norm_fwd == norm_policy or bare_fwd == bare_policy
            matches_policy_or_subdomain = matches_policy_exact_or_www or norm_fwd.endswith(
                f".{bare_policy}"
            )
        if trust_forwarded_host:
            # MED-20: Even with trust_forwarded_host=True, reject spoofed X-Forwarded-Host values
            # outside the site's registered policy hostname / subdomains (matching Node SDK).
            if (not policy_hostname or matches_policy_or_subdomain) and (
                not is_policy_non_local or not _is_local_hostname(raw_fwd_host)
            ):
                eff_host = raw_fwd_host
                trusted_host_applied = True
        elif policy_hostname and matches_policy_exact_or_www:
            # MED-09 (Internal Pentest #6): When trust_forwarded_host=False, restrict to exact/www
            # matches only (matching @23pass/node); never honor arbitrary `*.policy` subdomains.
            eff_host = raw_fwd_host
            trusted_host_applied = True

    if raw_fwd_proto in ("https", "http"):
        if trust_forwarded_host:
            # Never downgrade a non-local HTTPS request to HTTP even under trust_forwarded_host
            if not (eff_scheme == "https" and raw_fwd_proto == "http" and not _is_local_hostname(eff_host)):
                eff_scheme = raw_fwd_proto
        elif raw_fwd_proto == "https" and eff_scheme == "http" and (
            trusted_host_applied or not _is_local_hostname(eff_host)
        ):
            # MED-09 (Internal Pentest #6): Permit http -> https proxy upgrades only; never allow
            # untrusted X-Forwarded-Proto: http to downgrade an incoming https request.
            eff_scheme = "https"

    return eff_scheme, eff_host


_GEO_NEGATIVE_TTL_SECONDS = 60.0
_GEO_NEGATIVE_MAX_ENTRIES = 1024
_SYNC_BACKOFF_BASE_SECONDS = 5.0
_SYNC_BACKOFF_MAX_SECONDS = 60.0


def _parse_network_for_intersection(raw_entry: str) -> Optional[Any]:
    entry = str(raw_entry).strip()
    if not entry:
        return None
    if "/" in entry:
        addr_part, prefix_part = entry.split("/", 1)
        addr_part = addr_part.strip()
        if addr_part.startswith("[") and addr_part.endswith("]"):
            entry = f"{addr_part[1:-1]}/{prefix_part.strip()}"
    elif entry.startswith("[") and entry.endswith("]"):
        entry = entry[1:-1]
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return None
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96 and net.network_address.ipv4_mapped is not None:
        v4_prefix = net.prefixlen - 96
        if v4_prefix < 1:
            return None
        return ipaddress.IPv4Network(f"{net.network_address.ipv4_mapped}/{v4_prefix}", strict=False)
    return net


def _intersect_ip_ranges(a: List[str], b: List[str]) -> List[str]:
    if not a or not b:
        return []
    if "*" in a:
        return list(b)
    if "*" in b:
        return list(a)
    nets_a = [n for n in (_parse_network_for_intersection(x) for x in a) if n is not None]
    nets_b = [n for n in (_parse_network_for_intersection(x) for x in b) if n is not None]
    seen: set[str] = set()
    out: List[str] = []
    for na in nets_a:
        for nb in nets_b:
            if na.version != nb.version:
                continue
            winner = None
            if na.subnet_of(nb):
                winner = na
            elif nb.subnet_of(na):
                winner = nb
            if winner is not None:
                key = str(winner)
                if key not in seen:
                    seen.add(key)
                    out.append(key)
    return out


def _compile_ip_allowlist(allowlist: List[str]) -> Tuple[FrozenSet[str], Tuple[Any, ...]]:
    exact_ips: List[str] = []
    cidrs: List[Any] = []
    for raw_entry in allowlist:
        entry = str(raw_entry).strip()
        if not entry:
            continue
        if "/" not in entry:
            clean_exact = entry[1:-1] if entry.startswith("[") and entry.endswith("]") else entry
            try:
                addr = ipaddress.ip_address(clean_exact)
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                    addr = addr.ipv4_mapped
                exact_ips.append(str(addr).lower())
            except ValueError:
                continue
            continue
        try:
            net_part, prefix_part = entry.split("/", 1)
            clean_net = net_part.strip()
            if clean_net.startswith("[") and clean_net.endswith("]"):
                clean_net = clean_net[1:-1]
            net = ipaddress.ip_network(f"{clean_net}/{prefix_part.strip()}", strict=False)
            # P16-HIGH-01: Reject /0 catch-alls at runtime and unwrap IPv4-mapped IPv6 CIDRs
            if net.prefixlen < 1:
                continue
            if (
                isinstance(net, ipaddress.IPv6Network)
                and net.prefixlen >= 96
                and net.network_address.ipv4_mapped is not None
            ):
                v4_prefix = net.prefixlen - 96
                if v4_prefix < 1:
                    continue
                net = ipaddress.IPv4Network(
                    f"{net.network_address.ipv4_mapped}/{v4_prefix}",
                    strict=False,
                )
            cidrs.append(net)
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
    # LOW-05 (Internal Pentest #6): Use first-wins parsing (RFC 6265 §5.4 sends more-specific
    # cookies first, matching @23pass/node) so broader trailing cookies cannot shadow primary cookies.
    cookies: Dict[str, str] = {}
    for part in (raw_cookie_header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            key = k.strip()
            if key and key not in cookies:
                cookies[key] = v.strip()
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


def _compute_callback_state_hash(nonce: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(nonce.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )


def _parse_iso_timestamp_sec(raw: Optional[str]) -> Optional[int]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = int(dt.timestamp())
        return ts if ts > 0 else None
    except Exception:
        return None


def _verify_callback_state_cookie(
    raw_value: str,
    secret: Union[str, bytes],
    expected_host: str,
    now_sec: Optional[int] = None,
) -> Optional[str]:
    now = int(time.time()) if now_sec is None else int(now_sec)
    secret_bytes = secret if isinstance(secret, bytes) else secret.encode("utf-8")
    parts = (raw_value or "").strip().split(".")
    if len(parts) != 4 or parts[0] != "v1":
        return None
    _, nonce, exp_str, sig_b64 = parts
    if not nonce or not exp_str.isdigit() or not sig_b64:
        return None
    exp = int(exp_str)
    if exp < now or exp > now + CALLBACK_STATE_TTL_SECONDS + 60:
        return None
    expected_sig_raw = hmac.new(
        secret_bytes,
        f"cb_state:{_normalize_hostname(expected_host)}:v1.{nonce}.{exp_str}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    expected_sig = base64.urlsafe_b64encode(expected_sig_raw).rstrip(b"=").decode("ascii")
    if not hmac.compare_digest(expected_sig, sig_b64):
        return None
    return nonce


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


def _peek_unverified_jwt_payload(token: str) -> Optional[Dict[str, Any]]:
    parts = (token or "").split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        pad = "=" * ((4 - len(parts[1]) % 4) % 4)
        decoded = base64.urlsafe_b64decode((parts[1] + pad).encode("ascii"))
        parsed = json.loads(decoded.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _peek_unverified_jwt_lane(token: str) -> Optional[str]:
    parsed = _peek_unverified_jwt_payload(token)
    lane = parsed.get("kyc_lane") if isinstance(parsed, dict) else None
    return lane if isinstance(lane, str) else None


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
    allow_dev_headers: Optional[bool] = None
    trust_forwarded_host: bool = False
    trust_forwarded_headers_without_peer_ip: bool = False
    trusted_proxy_hops: int = 1
    trust_23pass_worker_headers: bool = False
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
    missing_scopes: Optional[List[str]] = None
    session_max_age: Optional[int] = None
    allowed_routes: Optional[List[str]] = None
    break_glass_code: Optional[str] = None
    cb_state_hash: Optional[str] = None
    token_use: Optional[str] = None
    jti: Optional[str] = None
    issued_at: Optional[str] = None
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
    edge_tcp_rtt_ms: Optional[int] = None
    edge_colo: Optional[str] = None
    latency_anomaly: Optional[str] = None
    suspected_stealth_vpn: bool = False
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


def _normalize_allowed_countries_input(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        return ["AU"]
    if len(raw) == 0:
        return []
    cleaned: List[str] = []
    for item in raw:
        if not isinstance(item, str):
            continue
        code = item.strip().upper()
        if code == "*":
            return ["*"]
        if len(code) == 2 and code.isascii() and code.isalpha() and code not in cleaned:
            cleaned.append(code)
    return cleaned


def _resolve_biometric_and_country_policy(
    *,
    min_identity_strength: Any,
    allow_biometric: Any,
    biometric_only: Any,
    allowed_countries: Any,
) -> Tuple[str, bool, bool, List[str]]:
    """Normalizes the 2-axis Assurance Level x Biometric & Country Filter policy invariant
    (cross-SDK parity with `@23pass/node`), preserving explicit empty deny-all `[]`."""
    raw_strength = _normalize_strength(min_identity_strength, "standard")
    countries = _normalize_allowed_countries_input(allowed_countries)
    includes_au = ("*" in countries) or ("AU" in countries)
    includes_non_au = ("*" in countries) or any(c != "AU" for c in countries)

    if raw_strength == "strong":
        if len(countries) == 0 or not includes_au:
            return "strong", False, False, []
        return "strong", False, False, ["AU"]

    if len(countries) == 0:
        eff_strength = "standard" if (raw_strength == "lite" and bool(biometric_only)) else raw_strength
        return eff_strength, bool(allow_biometric), bool(biometric_only), []

    bio_only = (not includes_au) or bool(biometric_only)
    allow_bio = bio_only or includes_non_au or bool(allow_biometric)
    eff_strength = "standard" if bio_only else raw_strength
    return eff_strength, allow_bio, bio_only, countries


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
    policy_require_medicare = bool(policy.get("require_medicare", False))
    policy_allow_biometric = bool(policy.get("allow_biometric", False))
    policy_biometric_only = bool(policy.get("biometric_only", False))
    policy_countries = _normalize_allowed_countries_input(policy.get("allowed_countries"))
    raw_policy_physical = policy.get("allowed_physical_countries")
    policy_physical_countries = (
        [str(c).strip().upper() for c in raw_policy_physical if isinstance(c, str) and c.strip()]
        if isinstance(raw_policy_physical, list)
        else ["*"]
    )
    raw_policy_ip_ranges = policy.get("allowed_ip_ranges")
    policy_ip_ranges = (
        [str(x).strip() for x in raw_policy_ip_ranges if isinstance(x, str) and x.strip()]
        if isinstance(raw_policy_ip_ranges, list)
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
    merged_require_medicare = False
    merged_allow_biometric = True
    merged_biometric_only = False
    merged_countries: Optional[List[str]] = None
    merged_physical_countries: Optional[List[str]] = None
    merged_ip_ranges: Optional[List[str]] = None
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

        eff_strength_input = _normalize_strength(
            rule.get("min_identity_strength") or policy_strength,
            policy_strength,
        )

        eff_hwk = (
            bool(rule.get("require_hardware_key"))
            if rule.get("require_hardware_key") is not None
            else policy_hwk
        )
        if eff_hwk:
            merged_hwk = True

        eff_medicare = (
            bool(rule.get("require_medicare"))
            if rule.get("require_medicare") is not None
            else policy_require_medicare
        )
        if eff_medicare:
            merged_require_medicare = True

        eff_allow_bio_input = (
            bool(rule.get("allow_biometric"))
            if rule.get("allow_biometric") is not None
            else policy_allow_biometric
        )
        eff_bio_only_input = (
            bool(rule.get("biometric_only"))
            if rule.get("biometric_only") is not None
            else policy_biometric_only
        )
        raw_r_countries = rule.get("allowed_countries")
        eff_countries_input = (
            _normalize_allowed_countries_input(raw_r_countries)
            if isinstance(raw_r_countries, list)
            else policy_countries
        )

        # HIGH-06 (Internal Pentest #9): Normalize each matched rule individually first, then
        # merge `allow_biometric` with restrictive-AND and `biometric_only` with OR.
        rule_strength, rule_allow_bio, rule_bio_only, eff_countries = (
            _resolve_biometric_and_country_policy(
                min_identity_strength=eff_strength_input,
                allow_biometric=eff_allow_bio_input,
                biometric_only=eff_bio_only_input,
                allowed_countries=eff_countries_input,
            )
        )

        s_rank = _KYC_STRENGTH_RANK.get(rule_strength, 0)
        if s_rank > merged_strength_rank:
            merged_strength_rank = s_rank
            merged_strength = rule_strength

        if not rule_allow_bio:
            merged_allow_biometric = False
        if rule_bio_only:
            merged_biometric_only = True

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

        raw_r_ip_ranges = rule.get("allowed_ip_ranges")
        eff_ip_ranges = (
            [str(x).strip() for x in raw_r_ip_ranges if isinstance(x, str) and x.strip()]
            if isinstance(raw_r_ip_ranges, list)
            else policy_ip_ranges
        )
        if merged_ip_ranges is None:
            merged_ip_ranges = list(eff_ip_ranges)
        else:
            merged_ip_ranges = _intersect_ip_ranges(merged_ip_ranges, eff_ip_ranges)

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

    if merged_strength == "strong":
        merged_allow_biometric = False
    if (
        merged_countries is not None
        and len(merged_countries) > 0
        and "*" not in merged_countries
        and "AU" not in merged_countries
    ):
        merged_biometric_only = True
        if merged_strength == "lite":
            merged_strength = "standard"
    # HIGH-06 (Internal Pentest #9): Unsatisfiable overlapping-rule conflict
    # (one rule forbids biometric while another requires biometric-only) -> fail closed deny-all.
    if not merged_allow_biometric and merged_biometric_only:
        merged_countries = []

    first["gate_policy"] = merged_gate
    first["min_identity_strength"] = merged_strength
    first["require_hardware_key"] = merged_hwk
    first["require_medicare"] = merged_require_medicare
    first["allow_biometric"] = merged_allow_biometric
    first["biometric_only"] = merged_biometric_only
    if merged_countries is not None:
        first["allowed_countries"] = merged_countries
    if merged_physical_countries is not None:
        first["allowed_physical_countries"] = merged_physical_countries
    if merged_ip_ranges is not None:
        first["allowed_ip_ranges"] = merged_ip_ranges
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
    # MED-14: Collapse repeated slashes and strip trailing `/` (except `/`) before wildcard/prefix matching.
    normalized = re.sub(r"/{2,}", "/", normalized)
    if len(normalized) > 1 and normalized.endswith("/"):
        normalized = normalized.rstrip("/") or "/"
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
        if _match_glob_pattern(pat_glob, cand_path):
            return True
        if pat_glob.endswith("/**"):
            base_glob = pat_glob
            while base_glob.endswith("/**"):
                base_glob = base_glob[:-3]
            base_glob = (base_glob.rstrip("/") or "/") if base_glob else "/"
            if _match_glob_pattern(base_glob, cand_path):
                return True
        return False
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
    expected_token_use: Optional[str] = None,
    required_scopes: Optional[List[str]] = None,
    pathname: Optional[str] = None,
    method: Optional[str] = None,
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
    effective_expected_token_use = (
        expected_token_use if expected_token_use is not None else "sdk_action"
    )
    if effective_expected_token_use:
        payload["expected_token_use"] = effective_expected_token_use
    if required_strength:
        payload["required_strength"] = required_strength
    if require_hardware_key:
        payload["require_hardware_key"] = True
    if required_scopes:
        clean_req_scopes = [s.strip() for s in required_scopes if isinstance(s, str) and s.strip()]
        if clean_req_scopes:
            payload["required_scopes"] = clean_req_scopes
    if pathname:
        payload["pathname"] = pathname
    if method:
        payload["method"] = method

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
    raw_missing_scopes = data.get("missing_scopes")
    clean_missing_scopes = (
        [s.strip() for s in raw_missing_scopes if isinstance(s, str) and s.strip()]
        if isinstance(raw_missing_scopes, list)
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
        missing_scopes=clean_missing_scopes,
        session_max_age=clean_max_age,
        allowed_routes=clean_allowed_routes,
        break_glass_code=data.get("break_glass_code") if isinstance(data.get("break_glass_code"), str) else None,
        cb_state_hash=data.get("cb_state_hash") if isinstance(data.get("cb_state_hash"), str) else None,
        token_use=data.get("token_use"),
        jti=data.get("jti"),
        issued_at=data.get("issued_at") if isinstance(data.get("issued_at"), str) else None,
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

    def _default_cookie_issuer(self, policy: Optional[Dict[str, Any]] = None) -> str:
        src = policy if isinstance(policy, dict) else self._policy
        raw_origin = str(src.get("auth_origin") or "").strip() if isinstance(src, dict) else ""
        if raw_origin:
            try:
                return _validate_outbound_origin(raw_origin)
            except ValueError:
                pass
        return self.auth_origin

    def _derive_v4_aes_key(self, expected_host: str) -> bytes:
        aud = _normalize_hostname(expected_host)
        return _hkdf_sha256(
            self.cookie_secret,
            b"23pass-pqc-py-session-v4",
            f"23pass:py-session:v4:{aud}".encode("utf-8"),
            32,
        )

    def _sign_cookie(self, claims: Dict[str, Any]) -> str:
        payload = dict(claims)
        raw_iss = payload.get("iss")
        if not isinstance(raw_iss, str) or not raw_iss.strip():
            payload["iss"] = self._default_cookie_issuer()
        else:
            payload["iss"] = raw_iss.strip().rstrip("/")
        raw_aud = payload.get("aud")
        norm_aud = _normalize_hostname(str(raw_aud or ""))
        if norm_aud:
            payload["aud"] = norm_aud
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if _AESGCM is not None:
            key = self._derive_v4_aes_key(norm_aud)
            iv = secrets.token_bytes(12)
            aad = f"v4py:{norm_aud}:{payload['iss']}".encode("utf-8")
            ct = _AESGCM(key).encrypt(iv, raw, aad)
            iv_b64 = base64.urlsafe_b64encode(iv).decode("ascii").rstrip("=")
            ct_b64 = base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")
            return f"v4py.{iv_b64}.{ct_b64}"
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._cookie_key_v3, f"v3py.{b64}".encode("ascii"), hashlib.sha256).hexdigest()
        return f"v3py.{b64}.{sig}"

    def _verify_cookie(
        self,
        value: str,
        expected_host: str,
        expected_issuer: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        parts = value.split(".")
        if len(parts) != 3:
            return None
        ver, seg1, seg2 = parts
        if not seg1 or not seg2:
            return None
        norm_host = _normalize_hostname(expected_host)
        norm_expected_iss = (expected_issuer or self._default_cookie_issuer()).strip().rstrip("/")

        # MED-10: Legacy raw-key v2py. cookies are unconditionally rejected; when `cryptography`
        # AES-256-GCM is available, seal & verify `v4py.` with AEAD AAD bound to `(aud, iss)`.
        if ver == "v4py":
            if _AESGCM is None:
                return None
            try:
                iv = base64.urlsafe_b64decode((seg1 + "=" * (-len(seg1) % 4)).encode("ascii"))
                ct = base64.urlsafe_b64decode((seg2 + "=" * (-len(seg2) % 4)).encode("ascii"))
                if len(iv) != 12 or len(ct) < 17:
                    return None
                key = self._derive_v4_aes_key(norm_host)
                aad = f"v4py:{norm_host}:{norm_expected_iss}".encode("utf-8")
                raw_plain = _AESGCM(key).decrypt(iv, ct, aad)
                claims = json.loads(raw_plain.decode("utf-8"))
            except Exception:
                return None
        elif ver == "v3py" and _AESGCM is None:
            expected_sig = hmac.new(
                self._cookie_key_v3, f"v3py.{seg1}".encode("ascii"), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(seg2, expected_sig):
                return None
            padded = seg1 + "=" * (-len(seg1) % 4)
            try:
                claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            except Exception:
                return None
        else:
            return None

        if not isinstance(claims, dict):
            return None
        if claims.get("token_use") in ("callback", "sdk_action"):
            return None
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        claim_iss = claims.get("iss")
        if not isinstance(claim_iss, str) or claim_iss.strip().rstrip("/") != norm_expected_iss:
            return None
        if _normalize_hostname(str(claims.get("aud") or "")) != norm_host:
            return None
        if claims.get("session_country") == "XX":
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
        raw_rms = claims.get("records_match_status")
        if (lane == "strong_id_sms_bank" or strength == "strong") and raw_rms is not None:
            if raw_rms not in ("match", "close_match"):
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
        raw_ttl = data.get("session_ttl_days")
        if raw_ttl is not None and (
            isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or raw_ttl < 0 or raw_ttl > 90
        ):
            return False
        raw_min_age = data.get("min_age")
        if raw_min_age is not None and (
            isinstance(raw_min_age, bool)
            or not isinstance(raw_min_age, int)
            or raw_min_age < 1
            or raw_min_age > 120
        ):
            return False
        raw_revoked = data.get("revoked_users")
        if raw_revoked is not None and not isinstance(raw_revoked, dict):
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
        # HIGH-02: Refuse suspicious raw path syntax so traversal/matrix paths never hit probe/callback.
        if method.upper() == "GET" and not raw_path_is_suspicious and canonical == CALLBACK_PATH:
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
        allow_dev_headers = (
            bool(self.config.allow_dev_headers)
            if self.config.allow_dev_headers is not None
            else bool(self.config.allow_insecure_local_cookie)
        )
        trust_worker_headers = bool(self.config.trust_23pass_worker_headers)
        country, asns, geo_conflict, used_dev_geo, edge_tcp_rtt_ms, edge_colo = _extract_client_geo(
            lower_headers,
            allow_dev_headers,
            provider,
            trust_worker_headers,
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
        expected_issuer = self._default_cookie_issuer(policy)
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
        if not raw_path_is_suspicious and canonical == CALLBACK_PATH:
            meta["is_callback"] = True
            meta["route_pattern"] = CALLBACK_PATH
            # MED-11: Disallow GET (and other non-POST verbs) for callback token redemption.
            # (Authenticated GET /__23pass/callback with X-23Pass-Probe is already handled above.)
            if method.upper() != "POST":
                return None, (
                    405,
                    [
                        ("content-type", "application/json"),
                        ("allow", "POST"),
                        ("cache-control", "no-store"),
                    ],
                    json.dumps(
                        {
                            "error": "Callback token redemption requires POST.",
                            "code": "callback_post_required",
                        }
                    ).encode("utf-8"),
                )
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
            expected_cb_state_hash: Optional[str] = None
            if raw_state_cookie is not None:
                verified_state_nonce = _verify_callback_state_cookie(
                    raw_state_cookie, self.cookie_secret, expected_host
                )
                if verified_state_nonce is None:
                    return None, _build_callback_state_error_response(
                        code="invalid_callback_state",
                        error="Invalid or expired callback state cookie",
                        next_path=next_path,
                        expected_host=expected_host,
                        is_html_browser=is_html_browser_nav,
                        extra_headers=state_clear_headers,
                    )
                expected_cb_state_hash = _compute_callback_state_hash(verified_state_nonce)

            def _check_cb_state_binding(
                token_cb_hash: Optional[str],
                _token_use_val: Optional[str],
                lane_val: Optional[str],
            ) -> Optional[Tuple[int, List[Tuple[str, str]], bytes]]:
                if (lane_val or "") in _BREAK_GLASS_SESSION_LANES:
                    return None
                has_token_cb_hash = isinstance(token_cb_hash, str) and len(token_cb_hash) > 0
                if expected_cb_state_hash is None and not has_token_cb_hash:
                    return None
                # MED-01 (Internal Pentest #6) & HIGH-05 (Internal Pentest #8): Enforce
                # bidirectional cryptographic cb_state_hash binding on non-break-glass callbacks:
                # 1) Whenever expected_cb_state_hash is present, the token MUST carry a matching hash.
                # 2) Conversely, whenever the token carries a cb_state_hash, a valid matching state
                #    cookie MUST be present — even for JSON/token-mode callbacks, same-origin JSON
                #    POSTs, or require_callback_state=False.
                if (
                    expected_cb_state_hash is None
                    or not has_token_cb_hash
                    or not _CB_STATE_HASH_RE.match(token_cb_hash)
                    or not hmac.compare_digest(expected_cb_state_hash, token_cb_hash)
                ):
                    return _build_callback_state_error_response(
                        code="callback_state_mismatch",
                        error="Callback state binding mismatch (restart verification from the protected site)",
                        next_path=next_path,
                        expected_host=expected_host,
                        is_html_browser=is_html_browser_nav,
                        extra_headers=state_clear_headers,
                    )
                return None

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
            peeked_payload = _peek_unverified_jwt_payload(token) if _is_compact_jwt_syntax(token) else None
            peeked_lane = (
                peeked_payload.get("kyc_lane")
                if isinstance(peeked_payload, dict) and isinstance(peeked_payload.get("kyc_lane"), str)
                else None
            )
            peeked_token_use = (
                peeked_payload.get("token_use")
                if isinstance(peeked_payload, dict) and isinstance(peeked_payload.get("token_use"), str)
                else None
            )
            peeked_cb_hash: Optional[str] = None
            if isinstance(peeked_payload, dict) and "cb_state_hash" in peeked_payload and peeked_payload["cb_state_hash"] is not None:
                raw_ph = peeked_payload["cb_state_hash"]
                peeked_cb_hash = raw_ph if isinstance(raw_ph, str) else ""

            if (
                can_attempt_same_origin_retry
                and (peeked_lane or "") not in _BREAK_GLASS_SESSION_LANES
            ):
                meta["skip"] = True
                return None, _build_same_origin_callback_retry_response(token, next_path)

            # Fail closed on missing callback state BEFORE calling /api/v1/verify for real JWT tokens
            # so unauthenticated requests never prematurely consume a victim's single-use JTI.
            if (
                missing_required_state_cookie
                and _is_compact_jwt_syntax(token)
                and (peeked_lane or "") not in _BREAK_GLASS_SESSION_LANES
            ):
                return None, _build_callback_state_error_response(
                    code="missing_callback_state",
                    error="Missing required callback state cookie (restart verification from the protected site)",
                    next_path=next_path,
                    expected_host=expected_host,
                    is_html_browser=is_html_browser_nav,
                )

            # MED-11: Pre-check cb_state_hash on compact JWT BEFORE remote /api/v1/verify so CSRF cannot burn JTI
            if peeked_payload is not None:
                pre_bind_err = _check_cb_state_binding(peeked_cb_hash, peeked_token_use, peeked_lane)
                if pre_bind_err is not None:
                    return None, pre_bind_err

            cb_client_ip_info = _resolve_trusted_client_ip(
                lower_headers,
                peer_ip,
                provider,
                self.config.trust_forwarded_headers_without_peer_ip,
                self.config.trusted_proxy_hops,
            )
            res = verify_token(
                token=token,
                secret_key=self.config.secret_key,
                auth_origin=self.auth_origin,
                ip=cb_client_ip_info[0] if cb_client_ip_info is not None else None,
                expected_hostname=expected_host,
                expected_token_use="callback",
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
            verified_cb_hash = (
                res.cb_state_hash
                if isinstance(res.cb_state_hash, str) and len(res.cb_state_hash) > 0
                else peeked_cb_hash
            )
            post_bind_err = _check_cb_state_binding(
                verified_cb_hash,
                res.token_use or peeked_token_use,
                res.kyc_lane,
            )
            if post_bind_err is not None:
                return None, post_bind_err
            # INFO-01 (Internal Pentest #7): Enforce strict token_use == "callback" allowlist when present.
            if res.token_use is not None and res.token_use != "callback":
                return None, (
                    403,
                    [("content-type", "application/json"), ("cache-control", "no-store")],
                    json.dumps(
                        {
                            "error": "Only callback handoff tokens can establish a session cookie",
                            "code": "invalid_token_use",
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
                and trust_worker_headers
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
            parsed_issued_at = _parse_iso_timestamp_sec(res.issued_at)
            session_iat = (
                min(parsed_issued_at, now_ts)
                if parsed_issued_at is not None and parsed_issued_at > 0
                else now_ts
            )
            cb_revoked_users = policy.get("revoked_users")
            if isinstance(cb_revoked_users, dict):
                raw_cb_revoked_at = cb_revoked_users.get(res.user_id.strip())
                if isinstance(raw_cb_revoked_at, (int, float)) and int(raw_cb_revoked_at) > 0 and session_iat <= int(raw_cb_revoked_at):
                    return None, (
                        403,
                        [("content-type", "application/json"), ("cache-control", "no-store")],
                        json.dumps(
                            {
                                "error": "This 23Pass verification profile has been cleared and revoked",
                                "code": "session_revoked",
                            }
                        ).encode("utf-8"),
                    )
            session_exp = min(now_ts + max_age, session_iat + 86400) if is_break_glass else (now_ts + max_age)
            cookie_payload: Dict[str, Any] = {
                "iss": expected_issuer,
                "sub": res.user_id.strip(),
                "aud": expected_host,
                "country": res.country or "AU",
                "lane": res.kyc_lane,
                "strength": session_strength,
                "token_use": "session",
                "iat": session_iat,
                "exp": session_exp,
            }
            if res.hardware_key_verified is True and res.kyc_lane != "break_glass_unverified":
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
            cb_country_verified = bool(used_dev_geo or cb_is_pinned_cdn or cb_edge_geo_confirmed)
            if (
                cb_country_verified
                and not cb_geo_conflict
                and cb_country
                and cb_country != "XX"
                and len(cb_country) == 2
            ):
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
                    [
                        ("content-type", "application/json"),
                        *state_clear_headers,
                        ("cache-control", "no-store"),
                    ],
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

        # Selective route matching across canonical AND uncollapsed raw/decoded path variants (MED-08),
        # plus additive HTTP method override headers (MED-13), `?_method=` query overrides (MED-07),
        # and GET -> HEAD equivalence (MED-12).
        effective_methods: List[str] = [method.upper()]
        for override_hdr in _METHOD_OVERRIDE_HEADERS:
            raw_override = lower_headers.get(override_hdr)
            if raw_override:
                for part in raw_override.split(","):
                    norm_override = part.strip().upper()
                    if (
                        norm_override in _ALLOWED_OVERRIDE_HTTP_METHODS
                        and norm_override not in effective_methods
                    ):
                        effective_methods.append(norm_override)
        if query_string:
            for q_override in urllib.parse.parse_qs(query_string, keep_blank_values=False).get(
                "_method", []
            ):
                norm_q_override = q_override.strip().upper()
                if (
                    norm_q_override in _ALLOWED_OVERRIDE_HTTP_METHODS
                    and norm_q_override not in effective_methods
                ):
                    effective_methods.append(norm_q_override)

        matched_rule: Optional[Dict[str, Any]] = None
        if policy.get("route_strategy", "protect_listed") == "protect_listed":
            protected_match_paths = _build_protected_route_match_paths(path, canonical, raw_path)
            matched_rules: List[Dict[str, Any]] = []
            for rule in policy.get("protected_routes") or []:
                methods = {m.upper() for m in (rule.get("methods") or [])}
                if "GET" in methods:
                    methods.add("HEAD")
                if methods and not any(eff_m in methods for eff_m in effective_methods):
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
            self.config.trusted_proxy_hops,
        )
        client_ip = client_ip_info[0] if client_ip_info is not None else None
        if _is_ip_in_compiled_allowlist(client_ip, compiled_ip_allowlist):
            return Pass23RequestContext(False, "ip_allowlist", country, asn, route_label), None

        raw_rule_ip_ranges = (
            matched_rule.get("allowed_ip_ranges") if matched_rule is not None else None
        )
        raw_site_ip_ranges = policy.get("allowed_ip_ranges")
        if isinstance(raw_rule_ip_ranges, list):
            effective_allowed_ip_ranges = [
                str(x).strip() for x in raw_rule_ip_ranges if isinstance(x, str) and x.strip()
            ]
        elif isinstance(raw_site_ip_ranges, list):
            effective_allowed_ip_ranges = [
                str(x).strip() for x in raw_site_ip_ranges if isinstance(x, str) and x.strip()
            ]
        else:
            effective_allowed_ip_ranges = ["*"]

        if "*" not in effective_allowed_ip_ranges:
            ip_range_ok = bool(
                client_ip
                and effective_allowed_ip_ranges
                and _is_ip_in_compiled_allowlist(
                    client_ip, _compile_ip_allowlist(effective_allowed_ip_ranges)
                )
            )
            if not ip_range_ok:
                meta["route_pattern"] = route_label
                meta["country"] = country
                meta["reason"] = "foreign"
                if policy.get("mode") == "monitor":
                    return (
                        Pass23RequestContext(
                            False,
                            "monitor_would_gate",
                            country,
                            asn,
                            route_label,
                        ),
                        None,
                    )
                return None, (
                    403,
                    [
                        ("content-type", "application/json; charset=utf-8"),
                        ("cache-control", "no-store"),
                        ("x-23pass-block-reason", "ip_range_not_allowed"),
                    ],
                    json.dumps(
                        {
                            "error": "ip_range_not_allowed",
                            "message": "Your current IP address is not within an allowed network range for this policy.",
                        }
                    ).encode("utf-8"),
                )

        gate_policy = (matched_rule or {}).get("gate_policy") or policy.get("gate_policy", "foreign_only")
        age_require_id = bool(policy.get("age_require_id", False))
        raw_required_strength = _normalize_strength(
            (matched_rule or {}).get("min_identity_strength") or policy.get("min_identity_strength"),
            "standard",
        )
        base_strength = "standard" if (age_require_id and raw_required_strength == "lite") else raw_required_strength
        raw_rule_countries = matched_rule.get("allowed_countries") if matched_rule is not None else None
        raw_site_countries = policy.get("allowed_countries")
        # HIGH-09 / HIGH-06: Honor explicit empty lists [] from disjoint/conflicting overlapping rules as fail-closed deny-all.
        if isinstance(raw_rule_countries, list):
            raw_allowed_countries: Any = raw_rule_countries
        elif isinstance(raw_site_countries, list):
            raw_allowed_countries = raw_site_countries
        else:
            raw_allowed_countries = ["AU"]
        raw_allow_biometric = (
            bool(matched_rule.get("allow_biometric"))
            if (matched_rule is not None and matched_rule.get("allow_biometric") is not None)
            else bool(policy.get("allow_biometric", False))
        )
        raw_biometric_only = (
            bool(matched_rule.get("biometric_only"))
            if (matched_rule is not None and matched_rule.get("biometric_only") is not None)
            else bool(policy.get("biometric_only", False))
        )
        (
            resolved_bio_strength,
            effective_allow_biometric,
            effective_biometric_only,
            effective_allowed_countries,
        ) = _resolve_biometric_and_country_policy(
            min_identity_strength=base_strength,
            allow_biometric=raw_allow_biometric,
            biometric_only=raw_biometric_only,
            allowed_countries=raw_allowed_countries,
        )

        required_scopes, required_min_age = _resolve_route_required_scopes(
            policy, matched_rule, age_require_id=age_require_id, base_strength=resolved_bio_strength
        )
        requires_id_for_scopes = any(
            (_parse_age_scope(s) is not None)
            or s.startswith("au_state:")
            or s == "bank:name_matched"
            or s == "au_medicare"
            for s in required_scopes
        )
        effective_required_strength = (
            "standard"
            if (requires_id_for_scopes and resolved_bio_strength == "lite")
            else resolved_bio_strength
        )
        # HIGH-05 (Internal Pentest #9): Enforce supplementary Australian Medicare Card verification
        # (`au_medicare`) whenever `require_medicare` is active and ID verification or biometric is enabled.
        effective_require_medicare = (
            bool(matched_rule.get("require_medicare"))
            if (matched_rule is not None and matched_rule.get("require_medicare") is not None)
            else bool(policy.get("require_medicare", False))
        )
        medicare_eligible = (
            effective_required_strength != "lite"
            or effective_allow_biometric
            or effective_biometric_only
        )
        if effective_require_medicare and medicare_eligible:
            if "au_medicare" not in required_scopes:
                required_scopes.append("au_medicare")
            if effective_required_strength == "lite":
                effective_required_strength = "standard"

        required_hardware_key = (
            bool(matched_rule.get("require_hardware_key"))
            if (matched_rule is not None and matched_rule.get("require_hardware_key") is not None)
            else bool(policy.get("require_hardware_key", False))
        )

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

        # Authoritative Cloudflare-edge /api/v1/geo lookup (cached by /24 or /48 prefix)
        resolved_country = country
        resolved_geo_conflict = geo_conflict
        resolved_asns = list(asns)
        edge_is_au_vpn = (
            not used_dev_geo
            and trust_worker_headers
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
        authoritative_edge_asn: Optional[int] = None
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
                if edge_asn is not None:
                    authoritative_edge_asn = edge_asn
                    if edge_asn not in resolved_asns:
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

        # MED-10: Prefer authoritative /api/v1/geo ASN over raw header ASNs (preventing spoofed
        # geo-satellite ASNs from exempting latency checks), while scanning all observed ASNs
        # against au_vpn_asns so known VPN ASNs always fail closed.
        au_vpn_asns = compiled_au_vpn_asns
        matched_vpn_asn = next((a for a in resolved_asns if a in au_vpn_asns), None)
        effective_asn = (
            matched_vpn_asn
            if matched_vpn_asn is not None
            else (
                authoritative_edge_asn
                if authoritative_edge_asn is not None
                else (resolved_asns[0] if resolved_asns else None)
            )
        )
        is_au_vpn = resolved_country == "AU" and block_au_vpns and (edge_is_au_vpn or matched_vpn_asn is not None)
        meta["route_pattern"] = route_label
        meta["country"] = resolved_country

        # #503: Edge latency / PoP colo stealth-VPN anomaly check (demotes silent fast-path only)
        has_edge_latency = edge_tcp_rtt_ms is not None or edge_colo is not None
        latency_anomaly, suspected_stealth_vpn = evaluate_edge_latency_anomaly(
            country=resolved_country,
            asn=effective_asn,
            edge_tcp_rtt_ms=edge_tcp_rtt_ms,
            edge_colo=edge_colo,
        )
        ctx_latency_anomaly = latency_anomaly if has_edge_latency else None
        ctx_stealth_vpn = suspected_stealth_vpn if has_edge_latency else False
        stealth_vpn_fastpath_demote = (
            resolved_country == "AU" and block_au_vpns and suspected_stealth_vpn
        )

        # Check local header token (`X-23Pass-Token` / `Authorization: Bearer v4py.` or `v3py.`) or cookie (<0.1 ms)
        # with identical geo-jump revocation, monotonic strength & hardware-key enforcement
        header_token = lower_headers.get("x-23pass-token", "").strip()
        if not header_token:
            auth_hdr = lower_headers.get("authorization", "").strip()
            if auth_hdr.lower().startswith("bearer "):
                cand = auth_hdr[7:].strip()
                if cand.startswith(("v4py.", "v3py.")):
                    header_token = cand

        country_verified = bool(used_dev_geo or is_pinned_cdn or edge_geo_confirmed)
        cookie_hdr = lower_headers.get("cookie", "")
        if "*" not in effective_allowed_physical_countries:
            phys_ok = (
                country_verified
                and not resolved_geo_conflict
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
        cookies = _parse_cookie_header(cookie_hdr)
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
            claims = self._verify_cookie(raw_session, expected_host, expected_issuer)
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
                    # LOW-07 (Internal Pentest #6): Defense-in-depth per-request break-glass TTL cap (<= 24h + 60s skew).
                    bg_exp = int(claims.get("exp") or 0)
                    bg_iat = int(claims.get("iat") or 0)
                    if jumped or raw_path_is_suspicious or bg_exp <= bg_iat or (bg_exp - bg_iat) > 86460:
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
                # HIGH-06 (Internal Pentest #9): Enforce biometric_only & allow_biometric: false against session lane.
                lane_allowed = (
                    effective_allow_biometric or claim_lane != "default_id_biometric"
                ) and (
                    not effective_biometric_only or claim_lane == "default_id_biometric"
                )
                if (
                    not jumped
                    and _satisfies_strength(claim_strength, effective_required_strength)
                    and lane_allowed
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
                            edge_tcp_rtt_ms=edge_tcp_rtt_ms,
                            edge_colo=edge_colo,
                            latency_anomaly=ctx_latency_anomaly,
                            suspected_stealth_vpn=ctx_stealth_vpn,
                            clear_cookies=list(clear_cookie_headers),
                        ),
                        None,
                    )

        # MED-05 & #503: Domestic fast-path requires foreign_only, no required_scopes, no Email Filter,
        # not biometric_only, AU allowed in allowed_countries, clean AU IP, and no stealth-VPN anomaly.
        if (
            gate_policy == "foreign_only"
            and not required_scopes
            and not effective_email_policy_hash
            and not effective_biometric_only
            and ("*" in effective_allowed_countries or "AU" in effective_allowed_countries)
            and not resolved_geo_conflict
            and resolved_country == "AU"
            and not is_au_vpn
            and not stealth_vpn_fastpath_demote
        ):
            return (
                Pass23RequestContext(
                    False,
                    "domestic_fastpath",
                    "AU",
                    effective_asn,
                    route_label,
                    edge_tcp_rtt_ms=edge_tcp_rtt_ms,
                    edge_colo=edge_colo,
                    latency_anomaly=ctx_latency_anomaly,
                    suspected_stealth_vpn=ctx_stealth_vpn,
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
                    if (is_au_vpn or stealth_vpn_fastpath_demote)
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
                    edge_tcp_rtt_ms=edge_tcp_rtt_ms,
                    edge_colo=edge_colo,
                    latency_anomaly=ctx_latency_anomaly,
                    suspected_stealth_vpn=ctx_stealth_vpn,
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
                    if (is_au_vpn or stealth_vpn_fastpath_demote)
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
        sec_fetch_mode = lower_headers.get("sec-fetch-mode", "").strip().lower()
        is_nav = method.upper() in ("GET", "HEAD") and (
            "text/html" in accept or sec_fetch_mode == "navigate"
        )
        unauth_action = (matched_rule or {}).get("unauth_action", "auto")
        if unauth_action == "redirect" or (unauth_action == "auto" and is_nav):
            cb_state_val = _sign_callback_state_cookie(self.cookie_secret, expected_host)
            cb_nonce = cb_state_val.split(".")[1]
            redirect_params = dict(params_dict)
            redirect_params["cb_state_hash"] = _compute_callback_state_hash(cb_nonce)
            redirect_verify_url = f"{verify_origin}/verify?{urllib.parse.urlencode(redirect_params)}"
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
                [
                    ("location", redirect_verify_url),
                    ("cache-control", "no-store"),
                    ("x-frame-options", "DENY"),
                    ("content-security-policy", "frame-ancestors 'none'"),
                    *clear_cookie_headers,
                    state_cookie_hdr,
                ],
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
